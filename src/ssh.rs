use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::runner::{MAX_OUTPUT_BYTES, RunCliOutput, run_child_capped, run_child_with_caps};
use crate::scrub::scrub_text;
use crate::vault::CredentialEntry;

const MAX_COMMAND_BYTES: usize = 8192;
const MAX_TRANSFER_BYTES: usize = 20 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_TRANSFER_TIMEOUT_SECS: u64 = 60;
const MAX_TIMEOUT_SECS: u64 = 300;
const CONNECT_TIMEOUT_MAX_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshExecInput {
    pub command: String,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshUploadInput {
    pub remote_path: String,
    #[serde(default)]
    pub local_path: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub render_secrets: bool,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshDownloadInput {
    pub remote_path: String,
    pub local_path: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshTransferOutput {
    pub exit_code: i32,
    pub bytes_transferred: usize,
    pub remote_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    #[serde(default)]
    pub secrets_rendered: usize,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Runs a command on a remote host with a vault-stored SSH private key,
/// optionally escalating with `sudo` using the saved or one-time sudo password.
pub fn execute_credential_ssh(
    entry: &CredentialEntry,
    input: &SshExecInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    execute_credential_ssh_with_bin("ssh", entry, input, one_time_sudo_password, all_secrets)
}

/// Testable variant that accepts an explicit `ssh` binary path.
pub fn execute_credential_ssh_with_bin(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshExecInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    let cfg = entry.ssh.as_ref().ok_or_else(|| {
        OpenPassError::SshNotAllowed(format!(
            "credential '{}' has no ssh config; save it with an ssh object containing host and user",
            entry.name
        ))
    })?;

    let command = validate_remote_command(&input.command)?;
    if !cfg.allowed_commands.is_empty()
        && !command_matches_allowlist(&command, &cfg.allowed_commands)
    {
        return Err(OpenPassError::SshNotAllowed(format!(
            "command is not in allowed_commands {:?} for credential '{}'",
            cfg.allowed_commands, entry.name
        )));
    }

    let use_sudo = input.sudo || one_time_sudo_password.is_some();
    let sudo_password = if use_sudo {
        let pw = one_time_sudo_password
            .or_else(|| entry.sudo_password.as_deref().map(String::as_str))
            .ok_or_else(|| {
                OpenPassError::SshNotAllowed(format!(
                    "credential '{}' has no sudo_password configured; add one with openpass_update / openpass_save_from_file or pass one_time_sudo_file",
                    entry.name
                ))
            })?;
        if pw.is_empty()
            || pw.len() > 4096
            || pw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        {
            return Err(OpenPassError::InvalidArgument(
                "sudo_password must be a single line (1-4096 bytes) with no NUL or newline characters"
                    .into(),
            ));
        }
        Some(pw)
    } else {
        None
    };

    let remote_command = if sudo_password.is_some() {
        wrap_sudo_command(&command)
    } else {
        command
    };

    let timeout_secs = input
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let connect_timeout = timeout_secs.min(CONNECT_TIMEOUT_MAX_SECS);

    let mut temp = TempSshDir::new()?;
    let key_path = temp.write_file("id", entry.secret.as_bytes())?;
    let known_hosts_path = match cfg.host_key.as_deref() {
        Some(line) => Some(temp.write_file("known_hosts", format!("{line}\n").as_bytes())?),
        None => cfg.known_hosts.as_deref().map(PathBuf::from),
    };

    let mut cmd = Command::new(ssh_bin);
    cmd.args(["-i"])
        .arg(&key_path)
        .args(["-p", &cfg.port.to_string(), "-F", "/dev/null"])
        .args([
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
        ]);
    if let Some(path) = &known_hosts_path {
        cmd.args([
            "-o",
            &format!(
                "UserKnownHostsFile={}",
                quote_ssh_config(&path.display().to_string())
            ),
        ]);
    }
    cmd.args([
        "-o",
        &format!("ConnectTimeout={connect_timeout}"),
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-T",
        "--",
        &format!("{}@{}", cfg.user, cfg.host),
        &remote_command,
    ])
    .stdin(if sudo_password.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;

    if let Some(pw) = sudo_password
        && let Some(mut stdin_pipe) = child.stdin.take()
    {
        let mut payload = Zeroizing::new(Vec::with_capacity(pw.len() + 1));
        payload.extend_from_slice(pw.as_bytes());
        payload.push(b'\n');
        if let Err(e) = stdin_pipe.write_all(&payload)
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(OpenPassError::Runner(format!(
                "failed to write sudo password to ssh stdin: {e}"
            )));
        }
        // Drop stdin_pipe immediately so remote sudo sees EOF right after the password line.
    }

    let output = run_child_capped(child, Duration::from_secs(timeout_secs))?;

    let mut scrub_pool: Vec<&str> = Vec::with_capacity(all_secrets.len() + 3);
    scrub_pool.push(entry.secret.as_str());
    if let Some(pw) = sudo_password {
        scrub_pool.push(pw);
    }
    if let Some(ref saved_pw) = entry.sudo_password {
        scrub_pool.push(saved_pw.as_str());
    }
    scrub_pool.extend(all_secrets.iter().map(|s| s.as_str()));
    let stdout = scrub_text(&output.stdout, &scrub_pool, MAX_OUTPUT_BYTES);
    let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);

    if output.exit_code != 0
        && (stderr.contains("Host key verification failed")
            || stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED"))
    {
        return Err(OpenPassError::HostKeyMismatch(format!(
            "host key verification failed for {}@{}:{}. Verify the host key and add it to ~/.ssh/known_hosts, or set ssh.host_key on the credential. OpenPass never disables StrictHostKeyChecking. Remote stderr: {stderr}",
            cfg.user, cfg.host, cfg.port
        )));
    }

    Ok(RunCliOutput {
        exit_code: output.exit_code,
        stdout,
        stderr,
        timed_out: output.timed_out,
    })
}

/// Uploads a local file or inline text to a remote host over SSH, optionally
/// rendering `{{cred:<Name>}}` placeholders from the vault and installing with `sudo`.
pub fn execute_credential_ssh_upload(
    entry: &CredentialEntry,
    input: &SshUploadInput,
    one_time_sudo_password: Option<&str>,
    secret_lookup: &BTreeMap<String, Zeroizing<String>>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
) -> Result<SshTransferOutput> {
    execute_credential_ssh_upload_with_bin(
        "ssh",
        entry,
        input,
        one_time_sudo_password,
        secret_lookup,
        all_secrets,
        vault_home_dir,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_credential_ssh_upload_with_bin(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshUploadInput,
    one_time_sudo_password: Option<&str>,
    secret_lookup: &BTreeMap<String, Zeroizing<String>>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
) -> Result<SshTransferOutput> {
    let cfg = transfer_config(entry)?;
    let remote_path = validate_path_arg(&input.remote_path, "remote_path")?;
    let mode = validate_octal_mode(input.mode.as_deref(), input.render_secrets)?;
    let sudo_password = resolve_sudo_password(entry, input.sudo, one_time_sudo_password)?;

    let (raw_bytes, local_path_used) = match (&input.local_path, &input.content) {
        (Some(lp), None) => {
            let clean_lp = validate_path_arg(lp, "local_path")?;
            let path = Path::new(&clean_lp);
            reject_vault_home_path(path, vault_home_dir)?;
            let meta = fs::metadata(path).map_err(|e| {
                OpenPassError::InvalidArgument(format!("cannot read local_path '{clean_lp}': {e}"))
            })?;
            if !meta.is_file() {
                return Err(OpenPassError::InvalidArgument(format!(
                    "local_path '{clean_lp}' is not a regular file"
                )));
            }
            if meta.len() > MAX_TRANSFER_BYTES as u64 {
                return Err(OpenPassError::InvalidArgument(format!(
                    "local_path exceeds {} MiB upload limit",
                    MAX_TRANSFER_BYTES / (1024 * 1024)
                )));
            }
            let bytes = Zeroizing::new(fs::read(path).map_err(|e| {
                OpenPassError::InvalidArgument(format!("cannot read local_path '{clean_lp}': {e}"))
            })?);
            (bytes, Some(clean_lp))
        }
        (None, Some(text)) => {
            if text.len() > MAX_TRANSFER_BYTES {
                return Err(OpenPassError::InvalidArgument(format!(
                    "content exceeds {} MiB upload limit",
                    MAX_TRANSFER_BYTES / (1024 * 1024)
                )));
            }
            (Zeroizing::new(text.as_bytes().to_vec()), None)
        }
        (Some(_), Some(_)) => {
            return Err(OpenPassError::InvalidArgument(
                "specify either 'local_path' or 'content', not both".into(),
            ));
        }
        (None, None) => {
            return Err(OpenPassError::InvalidArgument(
                "specify either 'local_path' or 'content'".into(),
            ));
        }
    };

    let (payload, secrets_rendered) = if input.render_secrets {
        let text = std::str::from_utf8(&raw_bytes).map_err(|_| {
            OpenPassError::InvalidArgument("render_secrets requires UTF-8 text input".into())
        })?;
        render_secret_placeholders(text, secret_lookup)?
    } else {
        (raw_bytes, 0)
    };
    let bytes_len = payload.len();

    let q_remote = shell_quote_remote_path(&remote_path);
    let q_mode = shell_single_quote(&mode);
    let remote_command = if sudo_password.is_some() {
        format!(
            "umask 077; IFS= read -r _op_pw || exit 1; _op_stage=$(mktemp \"${{TMPDIR:-/tmp}}/.openpass-up.XXXXXX\") || exit 1; trap 'rm -f \"$_op_stage\"' EXIT; cat > \"$_op_stage\" || exit 1; if sudo -n -- sh -c true </dev/null 2>/dev/null; then unset _op_pw; sudo -n -- sh -c 'dir=$(dirname \"$1\"); mkdir -p \"$dir\" && tmp=$(mktemp \"$dir/.openpass.XXXXXX\") && {{ cat \"$2\" > \"$tmp\" && chmod \"$3\" \"$tmp\" && mv -f \"$tmp\" \"$1\" || {{ rm -f \"$tmp\"; exit 1; }}; }}' _ {q_remote} \"$_op_stage\" {q_mode} </dev/null; else printf '%s\\n' \"$_op_pw\" | sudo -k -S -p '' -- sh -c 'dir=$(dirname \"$1\"); mkdir -p \"$dir\" && tmp=$(mktemp \"$dir/.openpass.XXXXXX\") && {{ cat \"$2\" > \"$tmp\" && chmod \"$3\" \"$tmp\" && mv -f \"$tmp\" \"$1\" || {{ rm -f \"$tmp\"; exit 1; }}; }}' _ {q_remote} \"$_op_stage\" {q_mode}; _rc=$?; unset _op_pw; sudo -k 2>/dev/null; exit $_rc; fi"
        )
    } else {
        format!(
            "umask 077 && dir=$(dirname {q_remote}) && mkdir -p \"$dir\" && tmp=$(mktemp \"$dir/.openpass.XXXXXX\") && {{ cat > \"$tmp\" && chmod {q_mode} \"$tmp\" && mv -f \"$tmp\" {q_remote} || {{ rm -f \"$tmp\"; exit 1; }}; }}"
        )
    };

    let timeout_secs = input
        .timeout_secs
        .unwrap_or(DEFAULT_TRANSFER_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let connect_timeout = timeout_secs.min(CONNECT_TIMEOUT_MAX_SECS);

    let mut temp = TempSshDir::new()?;
    let mut cmd = build_ssh_command(
        ssh_bin,
        cfg,
        entry.secret.as_bytes(),
        connect_timeout,
        &remote_command,
        true,
        &mut temp,
    )?;

    let mut child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;

    let stdin_payload = if let Some(pw) = sudo_password {
        let mut combined = Zeroizing::new(Vec::with_capacity(pw.len() + 1 + payload.len()));
        combined.extend_from_slice(pw.as_bytes());
        combined.push(b'\n');
        combined.extend_from_slice(&payload);
        combined
    } else {
        payload
    };

    let stdin_writer = child.stdin.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let res = pipe.write_all(&stdin_payload);
            drop(pipe);
            res
        })
    });

    let output = run_child_capped(child, Duration::from_secs(timeout_secs))?;
    if let Some(handle) = stdin_writer
        && let Err(e) = handle
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("upload writer stopped")))
        && output.exit_code == 0
    {
        return Err(OpenPassError::Runner(format!(
            "failed to stream upload data to ssh stdin: {e}"
        )));
    }

    let mut scrub_pool: Vec<&str> = Vec::with_capacity(all_secrets.len() + 3);
    scrub_pool.push(entry.secret.as_str());
    if let Some(pw) = sudo_password {
        scrub_pool.push(pw);
    }
    if let Some(ref saved_pw) = entry.sudo_password {
        scrub_pool.push(saved_pw.as_str());
    }
    scrub_pool.extend(all_secrets.iter().map(|s| s.as_str()));

    let stdout = scrub_text(&output.stdout, &scrub_pool, MAX_OUTPUT_BYTES);
    let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);

    check_host_key_mismatch(cfg, output.exit_code, &stderr)?;

    Ok(SshTransferOutput {
        exit_code: output.exit_code,
        bytes_transferred: if output.exit_code == 0 && !output.timed_out {
            bytes_len
        } else {
            0
        },
        remote_path,
        local_path: local_path_used,
        secrets_rendered,
        stdout,
        stderr,
        timed_out: output.timed_out,
    })
}

/// Downloads a remote file from a host over SSH to a local file path, optionally using `sudo`.
pub fn execute_credential_ssh_download(
    entry: &CredentialEntry,
    input: &SshDownloadInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
) -> Result<SshTransferOutput> {
    execute_credential_ssh_download_with_bin(
        "ssh",
        entry,
        input,
        one_time_sudo_password,
        all_secrets,
        vault_home_dir,
    )
}

pub fn execute_credential_ssh_download_with_bin(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshDownloadInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
) -> Result<SshTransferOutput> {
    let cfg = transfer_config(entry)?;
    let remote_path = validate_path_arg(&input.remote_path, "remote_path")?;
    let local_path = validate_path_arg(&input.local_path, "local_path")?;
    let local_dest = Path::new(&local_path);
    reject_vault_home_path(local_dest, vault_home_dir)?;
    check_download_destination(local_dest, input.overwrite)?;

    let sudo_password = resolve_sudo_password(entry, input.sudo, one_time_sudo_password)?;
    let base_cmd = format!("cat -- {}", shell_quote_remote_path(&remote_path));
    let remote_command = if sudo_password.is_some() {
        wrap_sudo_command(&base_cmd)
    } else {
        base_cmd
    };

    let timeout_secs = input
        .timeout_secs
        .unwrap_or(DEFAULT_TRANSFER_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let connect_timeout = timeout_secs.min(CONNECT_TIMEOUT_MAX_SECS);

    let mut temp = TempSshDir::new()?;
    let mut cmd = build_ssh_command(
        ssh_bin,
        cfg,
        entry.secret.as_bytes(),
        connect_timeout,
        &remote_command,
        sudo_password.is_some(),
        &mut temp,
    )?;

    let mut child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;

    if let Some(pw) = sudo_password
        && let Some(mut stdin_pipe) = child.stdin.take()
    {
        let mut payload = Zeroizing::new(Vec::with_capacity(pw.len() + 1));
        payload.extend_from_slice(pw.as_bytes());
        payload.push(b'\n');
        if let Err(e) = stdin_pipe.write_all(&payload)
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(OpenPassError::Runner(format!(
                "failed to write sudo password to ssh stdin: {e}"
            )));
        }
    }

    let output = run_child_with_caps(
        child,
        Duration::from_secs(timeout_secs),
        MAX_TRANSFER_BYTES,
        MAX_OUTPUT_BYTES,
    )?;

    let mut scrub_pool: Vec<&str> = Vec::with_capacity(all_secrets.len() + 3);
    scrub_pool.push(entry.secret.as_str());
    if let Some(pw) = sudo_password {
        scrub_pool.push(pw);
    }
    if let Some(ref saved_pw) = entry.sudo_password {
        scrub_pool.push(saved_pw.as_str());
    }
    scrub_pool.extend(all_secrets.iter().map(|s| s.as_str()));
    let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);

    check_host_key_mismatch(cfg, output.exit_code, &stderr)?;

    if output.stdout.len() > MAX_TRANSFER_BYTES {
        return Err(OpenPassError::Runner(format!(
            "remote file exceeds {} MiB download limit",
            MAX_TRANSFER_BYTES / (1024 * 1024)
        )));
    }

    let bytes_transferred = if output.exit_code == 0 && !output.timed_out {
        write_download(local_dest, &output.stdout, input.overwrite, vault_home_dir)?;
        output.stdout.len()
    } else {
        0
    };

    Ok(SshTransferOutput {
        exit_code: output.exit_code,
        bytes_transferred,
        remote_path,
        local_path: Some(local_path),
        secrets_rendered: 0,
        stdout: String::new(),
        stderr,
        timed_out: output.timed_out,
    })
}

fn transfer_config(entry: &CredentialEntry) -> Result<&crate::vault::SshConfig> {
    let cfg = entry.ssh.as_ref().ok_or_else(|| {
        OpenPassError::SshNotAllowed(format!("credential '{}' has no ssh config", entry.name))
    })?;
    if !cfg.allowed_commands.is_empty() {
        return Err(OpenPassError::SshNotAllowed(
            "file transfers require an SSH credential without command restrictions".into(),
        ));
    }
    Ok(cfg)
}

fn check_download_destination(path: &Path, overwrite: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(OpenPassError::InvalidArgument(
            "download destination must be a regular file, not a symlink or directory".into(),
        )),
        Ok(_) if !overwrite => Err(OpenPassError::InvalidArgument(
            "download destination exists. Choose a new path or set overwrite to true".into(),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OpenPassError::Storage(format!(
            "cannot inspect download destination: {e}"
        ))),
    }
}

fn write_download(path: &Path, data: &[u8], overwrite: bool, home: Option<&Path>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| OpenPassError::InvalidArgument("missing download file name".into()))?;
    let storage = |e| OpenPassError::Storage(format!("cannot save download: {e}"));
    fs::create_dir_all(parent).map_err(storage)?;
    let parent = fs::canonicalize(parent).map_err(storage)?;
    let dest = parent.join(name);
    reject_vault_home_path(&dest, home)?;
    check_download_destination(&dest, overwrite)?;
    let mut tmp = tempfile::NamedTempFile::new_in(&parent).map_err(storage)?;
    tmp.write_all(data).map_err(storage)?;
    tmp.as_file().sync_all().map_err(storage)?;
    if overwrite {
        tmp.persist(dest)
    } else {
        tmp.persist_noclobber(dest)
    }
    .map_err(|e| storage(e.error))?;
    Ok(())
}

/// Replaces `{{cred:<Credential Name>}}` placeholders with matching vault secrets.
pub fn render_secret_placeholders(
    template: &str,
    lookup: &BTreeMap<String, Zeroizing<String>>,
) -> Result<(Zeroizing<Vec<u8>>, usize)> {
    const PREFIX: &str = "{{cred:";
    let mut out = Zeroizing::new(String::with_capacity(template.len()));
    let mut rest = template;
    let mut count = 0usize;

    while let Some(start) = rest.find(PREFIX) {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + PREFIX.len()..];
        let Some(end) = after_prefix.find("}}") else {
            return Err(OpenPassError::InvalidArgument(
                "unclosed '{{cred:...}}' placeholder in upload content".into(),
            ));
        };
        let cred_name = after_prefix[..end].trim();
        if cred_name.is_empty() {
            return Err(OpenPassError::InvalidArgument(
                "empty credential name in '{{cred:}}' placeholder".into(),
            ));
        }
        let secret = lookup
            .get(cred_name)
            .ok_or_else(|| OpenPassError::SshNotAllowed(format!(
                "credential '{cred_name}' is not eligible for SSH rendering (personal login passwords require render_targets: [\"*\"] or exact user@host:port; SSH keys can never be rendered)"
            )))?;
        out.push_str(secret.as_str());
        if out.len() > MAX_TRANSFER_BYTES {
            return Err(OpenPassError::InvalidArgument(format!(
                "rendered content exceeds {} MiB upload limit",
                MAX_TRANSFER_BYTES / (1024 * 1024)
            )));
        }
        count += 1;
        rest = &after_prefix[end + 2..];
    }
    out.push_str(rest);
    if out.len() > MAX_TRANSFER_BYTES {
        return Err(OpenPassError::InvalidArgument(format!(
            "rendered content exceeds {} MiB upload limit",
            MAX_TRANSFER_BYTES / (1024 * 1024)
        )));
    }
    Ok((Zeroizing::new(out.as_bytes().to_vec()), count))
}

fn resolve_sudo_password<'a>(
    entry: &'a CredentialEntry,
    sudo: bool,
    one_time_sudo_password: Option<&'a str>,
) -> Result<Option<&'a str>> {
    let use_sudo = sudo || one_time_sudo_password.is_some();
    if !use_sudo {
        return Ok(None);
    }
    let pw = one_time_sudo_password
        .or_else(|| entry.sudo_password.as_deref().map(String::as_str))
        .ok_or_else(|| {
            OpenPassError::SshNotAllowed(format!(
                "credential '{}' has no sudo_password configured; add one with openpass_update / openpass_save_from_file or pass one_time_sudo_file",
                entry.name
            ))
        })?;
    if pw.is_empty() || pw.len() > 4096 || pw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(OpenPassError::InvalidArgument(
            "sudo_password must be a single line (1-4096 bytes) with no NUL or newline characters"
                .into(),
        ));
    }
    Ok(Some(pw))
}

fn build_ssh_command(
    ssh_bin: &str,
    cfg: &crate::vault::SshConfig,
    key_bytes: &[u8],
    connect_timeout: u64,
    remote_command: &str,
    pipe_stdin: bool,
    temp: &mut TempSshDir,
) -> Result<Command> {
    let key_path = temp.write_file("id", key_bytes)?;
    let known_hosts_path = match cfg.host_key.as_deref() {
        Some(line) => Some(temp.write_file("known_hosts", format!("{line}\n").as_bytes())?),
        None => cfg.known_hosts.as_deref().map(PathBuf::from),
    };

    let mut cmd = Command::new(ssh_bin);
    cmd.args(["-i"])
        .arg(&key_path)
        .args(["-p", &cfg.port.to_string(), "-F", "/dev/null"])
        .args([
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
        ]);
    if let Some(path) = &known_hosts_path {
        cmd.args([
            "-o",
            &format!(
                "UserKnownHostsFile={}",
                quote_ssh_config(&path.display().to_string())
            ),
        ]);
    }
    cmd.args([
        "-o",
        &format!("ConnectTimeout={connect_timeout}"),
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-T",
        "--",
        &format!("{}@{}", cfg.user, cfg.host),
        remote_command,
    ])
    .stdin(if pipe_stdin {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    Ok(cmd)
}

fn check_host_key_mismatch(
    cfg: &crate::vault::SshConfig,
    exit_code: i32,
    stderr: &str,
) -> Result<()> {
    if exit_code != 0
        && (stderr.contains("Host key verification failed")
            || stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED"))
    {
        return Err(OpenPassError::HostKeyMismatch(format!(
            "host key verification failed for {}@{}:{}. Verify the host key and add it to ~/.ssh/known_hosts, or set ssh.host_key on the credential. OpenPass never disables StrictHostKeyChecking. Remote stderr: {stderr}",
            cfg.user, cfg.host, cfg.port
        )));
    }
    Ok(())
}

fn validate_path_arg(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(OpenPassError::InvalidArgument(format!(
            "{field} must be 1-4096 bytes with no NUL or newline characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_octal_mode(raw: Option<&str>, render_secrets: bool) -> Result<String> {
    match raw {
        Some(m) => {
            let trimmed = m.trim();
            if !(3..=4).contains(&trimmed.len())
                || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                return Err(OpenPassError::InvalidArgument(format!(
                    "mode must be 3-4 octal digits (e.g. '0600' or '0644'), got '{m}'"
                )));
            }
            Ok(trimmed.to_string())
        }
        None => Ok(if render_secrets {
            "0600".to_string()
        } else {
            "0644".to_string()
        }),
    }
}

fn reject_vault_home_path(path: &Path, vault_home_dir: Option<&Path>) -> Result<()> {
    let Some(home) = vault_home_dir else {
        return Ok(());
    };
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let candidate = if path.exists() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else if let Some(parent) = path.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && let Some(file_name) = path.file_name()
    {
        canon_parent.join(file_name)
    } else {
        path.to_path_buf()
    };
    if candidate.starts_with(&canon_home) {
        return Err(OpenPassError::InvalidArgument(
            "cannot transfer files inside the OpenPass vault directory".into(),
        ));
    }
    Ok(())
}

fn validate_remote_command(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_COMMAND_BYTES || trimmed.bytes().any(|b| b == 0) {
        return Err(OpenPassError::InvalidArgument(format!(
            "SSH command must be 1-{MAX_COMMAND_BYTES} bytes with no NUL bytes"
        )));
    }
    Ok(trimmed.to_string())
}

/// Wraps a remote command so `sudo -S` consumes the single password line from
/// stdin (leaving stdin at EOF) before executing the command, and drains stdin
/// first if `NOPASSWD` or a cached ticket is active so the command never sees
/// the password.
fn wrap_sudo_command(command: &str) -> String {
    let quoted = shell_single_quote(command);
    format!(
        "if sudo -n -- sh -c true </dev/null 2>/dev/null; then cat >/dev/null; sudo -n -- sh -c {quoted} </dev/null; else sudo -k -S -p '' -- sh -c {quoted}; rc=$?; sudo -k 2>/dev/null; exit $rc; fi"
    )
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Quotes a remote path safely while allowing a leading `~` or `~/` to expand to
/// the remote user's home directory in POSIX `sh`.
fn shell_quote_remote_path(path: &str) -> String {
    if path == "~" {
        "~".to_string()
    } else if let Some(rest) = path.strip_prefix("~/") {
        format!("~/{}", shell_single_quote(rest))
    } else {
        shell_single_quote(path)
    }
}

fn command_matches_allowlist(command: &str, allowed: &[String]) -> bool {
    if command.contains("$(")
        || command
            .bytes()
            .any(|b| matches!(b, b';' | b'&' | b'|' | b'`' | b'\n' | b'\r' | b'>' | b'<'))
    {
        return false;
    }
    allowed.iter().any(|p| {
        let p = p.trim();
        !p.is_empty()
            && (command == p
                || command
                    .strip_prefix(p)
                    .is_some_and(|r| r.starts_with(' ') || r.starts_with('\t')))
    })
}

fn quote_ssh_config(value: &str) -> String {
    if value
        .bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\\'))
    {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

/// Private 0700 temp dir whose files are zero-wiped and unlinked on every exit path.
struct TempSshDir {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl TempSshDir {
    fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let dir = base.join(format!("openpass-ssh-{:032x}", random_u128()));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
                    }
                    return Ok(Self {
                        dir,
                        files: Vec::new(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(OpenPassError::Runner(format!(
                        "cannot create SSH temp dir: {e}"
                    )));
                }
            }
        }
        Err(OpenPassError::Runner(
            "cannot create a unique SSH temp dir".into(),
        ))
    }

    fn write_file(&mut self, stem: &str, contents: &[u8]) -> Result<PathBuf> {
        let path = self
            .dir
            .join(format!("{stem}-{:016x}", random_u128() as u64));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| OpenPassError::Runner(format!("cannot create SSH temp file: {e}")))?;
        self.files.push(path.clone());
        file.write_all(contents)
            .and_then(|_| file.sync_all())
            .map_err(|e| OpenPassError::Runner(format!("cannot write SSH temp file: {e}")))?;
        Ok(path)
    }
}

impl Drop for TempSshDir {
    fn drop(&mut self) {
        for path in self.files.drain(..) {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.file_type().is_file()
                && let Ok(mut file) = OpenOptions::new().write(true).open(&path)
            {
                let _ = file.write_all(&vec![0u8; meta.len() as usize]);
                let _ = file.sync_all();
            }
            let _ = fs::remove_file(&path);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn random_u128() -> u128 {
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    u128::from_ne_bytes(buf)
}
