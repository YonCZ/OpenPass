use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::runner::{MAX_OUTPUT_BYTES, RunCliOutput, run_child_capped, run_child_with_caps};
use crate::scrub::scrub_text;
use crate::vault::{CredentialEntry, KerberosConfig, SshAuthMode, SshConfig};

const MAX_COMMAND_BYTES: usize = 8192;
const MAX_TRANSFER_BYTES: usize = 20 * 1024 * 1024;
const DEFAULT_SYNC_MAX_BYTES: usize = 50 * 1024 * 1024;
const HARD_SYNC_MAX_BYTES: usize = 100 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_TRANSFER_TIMEOUT_SECS: u64 = 60;
const DEFAULT_SYNC_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 300;
const CONNECT_TIMEOUT_MAX_SECS: u64 = 15;
const DEFAULT_CONTROL_PERSIST_SECS: u64 = 300;
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;
const ASKPASS_SOCK_ENV: &str = "OPENPASS_ASKPASS_SOCK";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshExecInput {
    pub command: String,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Optional runtime context passed by the broker/tests for SSH execution.
#[derive(Debug, Default, Clone, Copy)]
pub struct SshRuntimeOptions<'a> {
    /// Resolved Kerberos password (from `kinit_password`, linked `password_credential`, or primary password).
    pub kinit_password: Option<&'a str>,
    /// `None` = auto (refresh Kerberos whenever `cfg.kerberos` is configured); `Some(false)` skips Kerberos.
    pub kerberos: Option<bool>,
    /// Optional private directory for OpenSSH `ControlMaster` sockets.
    pub control_dir: Option<&'a Path>,
    /// Optional override path to the `openpass` binary used for `SSH_ASKPASS` (defaults to `current_exe()`).
    pub askpass_bin: Option<&'a Path>,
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SshSyncDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshSyncInput {
    pub direction: SshSyncDirection,
    pub local_dir: String,
    pub remote_dir: String,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshSyncOutput {
    pub exit_code: i32,
    pub direction: SshSyncDirection,
    pub local_dir: String,
    pub remote_dir: String,
    pub bytes_transferred: usize,
    pub files_transferred: usize,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

#[derive(Debug, Clone)]
pub struct SshBootstrapParams {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub known_hosts: Option<String>,
    pub host_key: Option<String>,
    pub key_comment: String,
    pub timeout_secs: Option<u64>,
}

pub struct SshBootstrapArtifacts {
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    pub host_key: Option<String>,
    pub host_key_fingerprint: Option<String>,
}

/// Internal client executed by OpenSSH as `$SSH_ASKPASS` (`openpass __askpass`).
/// Connects to the daemon's private Unix socket, prints the single-line password to stdout,
/// and exits without ever reading a secret from disk or environment variables.
pub fn run_askpass_client() -> Result<()> {
    let sock_path = std::env::var(ASKPASS_SOCK_ENV).map_err(|_| {
        OpenPassError::Runner("OPENPASS_ASKPASS_SOCK is not set for __askpass".into())
    })?;
    let stream = UnixStream::connect(&sock_path)
        .map_err(|e| OpenPassError::Runner(format!("askpass socket connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Zeroizing::new(Vec::new());
    stream
        .take(4098)
        .read_to_end(&mut buf)
        .map_err(|e| OpenPassError::Runner(format!("askpass socket read failed: {e}")))?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&buf)
        .and_then(|_| stdout.flush())
        .map_err(|e| OpenPassError::Runner(format!("askpass stdout write failed: {e}")))?;
    Ok(())
}

/// Runs a command on a remote host using a vault-stored SSH credential (key or password),
/// optionally refreshing Kerberos (`kinit`) and/or escalating with `sudo`.
pub fn execute_credential_ssh(
    entry: &CredentialEntry,
    input: &SshExecInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    execute_credential_ssh_with_options(
        "ssh",
        entry,
        input,
        one_time_sudo_password,
        all_secrets,
        SshRuntimeOptions::default(),
    )
}

/// Testable variant that accepts an explicit `ssh` binary path.
pub fn execute_credential_ssh_with_bin(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshExecInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    execute_credential_ssh_with_options(
        ssh_bin,
        entry,
        input,
        one_time_sudo_password,
        all_secrets,
        SshRuntimeOptions::default(),
    )
}

/// Full SSH command runner supporting password auth, Kerberos auto-refresh, sudo, and ControlMaster.
pub fn execute_credential_ssh_with_options(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshExecInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
    opts: SshRuntimeOptions<'_>,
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

    let sudo_password = resolve_sudo_password(entry, input.sudo, one_time_sudo_password)?;
    let use_kerberos = cfg.kerberos.is_some() && opts.kerberos != Some(false);
    let kinit_password = if use_kerberos {
        let pw = opts
            .kinit_password
            .or_else(|| entry.kinit_password.as_deref().map(String::as_str))
            .or_else(|| (cfg.auth == SshAuthMode::Password).then_some(entry.secret.as_str()));
        if let Some(p) = pw {
            validate_single_line_pw_ref(p, "kinit_password")?;
        }
        pw
    } else {
        None
    };

    let remote_command = if let Some(ref krb) = cfg.kerberos
        && use_kerberos
    {
        wrap_kerberos_command(
            cfg,
            krb,
            &command,
            kinit_password.is_some(),
            sudo_password.is_some(),
        )
    } else if sudo_password.is_some() {
        wrap_sudo_command(&command)
    } else {
        command
    };

    let pipe_stdin = (use_kerberos && kinit_password.is_some()) || sudo_password.is_some();

    let timeout_secs = input
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let connect_timeout = timeout_secs.min(CONNECT_TIMEOUT_MAX_SECS);

    let mut temp = TempSshDir::new()?;
    let (mut cmd, askpass) = prepare_ssh_command(
        ssh_bin,
        &entry.name,
        entry.updated_at,
        cfg,
        entry.secret.as_str(),
        connect_timeout,
        &remote_command,
        pipe_stdin,
        opts.control_dir,
        opts.askpass_bin,
        &mut temp,
    )?;

    let mut child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;
    if let Some(ref ap) = askpass {
        ap.set_ssh_pid(child.id());
    }

    if pipe_stdin && let Some(mut stdin_pipe) = child.stdin.take() {
        let mut payload = Zeroizing::new(Vec::new());
        if use_kerberos && let Some(kpw) = kinit_password {
            payload.extend_from_slice(kpw.as_bytes());
            payload.push(b'\n');
        }
        if let Some(spw) = sudo_password {
            payload.extend_from_slice(spw.as_bytes());
            payload.push(b'\n');
        }
        if let Err(e) = stdin_pipe.write_all(&payload)
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(OpenPassError::Runner(format!(
                "failed to write credentials to ssh stdin: {e}"
            )));
        }
        // Drop stdin_pipe immediately so remote wrapper sees EOF right after the password line(s).
    }

    let output = run_child_capped(child, Duration::from_secs(timeout_secs))?;

    let scrub_pool = build_scrub_pool(entry, sudo_password, kinit_password, all_secrets);
    let stdout = scrub_text(&output.stdout, &scrub_pool, MAX_OUTPUT_BYTES);
    let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);

    check_host_key_mismatch(cfg, output.exit_code, &stderr)?;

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
    execute_credential_ssh_upload_with_options(
        "ssh",
        entry,
        input,
        one_time_sudo_password,
        secret_lookup,
        all_secrets,
        vault_home_dir,
        SshRuntimeOptions::default(),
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
    execute_credential_ssh_upload_with_options(
        ssh_bin,
        entry,
        input,
        one_time_sudo_password,
        secret_lookup,
        all_secrets,
        vault_home_dir,
        SshRuntimeOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_credential_ssh_upload_with_options(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshUploadInput,
    one_time_sudo_password: Option<&str>,
    secret_lookup: &BTreeMap<String, Zeroizing<String>>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
    opts: SshRuntimeOptions<'_>,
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
    let (mut cmd, askpass) = prepare_ssh_command(
        ssh_bin,
        &entry.name,
        entry.updated_at,
        cfg,
        entry.secret.as_str(),
        connect_timeout,
        &remote_command,
        true,
        opts.control_dir,
        opts.askpass_bin,
        &mut temp,
    )?;

    let mut child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;
    if let Some(ref ap) = askpass {
        ap.set_ssh_pid(child.id());
    }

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

    let scrub_pool = build_scrub_pool(entry, sudo_password, None, all_secrets);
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
    execute_credential_ssh_download_with_options(
        "ssh",
        entry,
        input,
        one_time_sudo_password,
        all_secrets,
        vault_home_dir,
        SshRuntimeOptions::default(),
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
    execute_credential_ssh_download_with_options(
        ssh_bin,
        entry,
        input,
        one_time_sudo_password,
        all_secrets,
        vault_home_dir,
        SshRuntimeOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_credential_ssh_download_with_options(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshDownloadInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
    opts: SshRuntimeOptions<'_>,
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
    let (mut cmd, askpass) = prepare_ssh_command(
        ssh_bin,
        &entry.name,
        entry.updated_at,
        cfg,
        entry.secret.as_str(),
        connect_timeout,
        &remote_command,
        sudo_password.is_some(),
        opts.control_dir,
        opts.askpass_bin,
        &mut temp,
    )?;

    let mut child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;
    if let Some(ref ap) = askpass {
        ap.set_ssh_pid(child.id());
    }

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

    let scrub_pool = build_scrub_pool(entry, sudo_password, None, all_secrets);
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

/// Synchronizes a directory tree between local disk and a remote host over SSH using
/// compressed `tar` streaming (with exclude filters and strict archive safety checks).
#[allow(clippy::too_many_arguments)]
pub fn execute_credential_ssh_sync(
    entry: &CredentialEntry,
    input: &SshSyncInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
    opts: SshRuntimeOptions<'_>,
) -> Result<SshSyncOutput> {
    execute_credential_ssh_sync_with_options(
        "ssh",
        entry,
        input,
        one_time_sudo_password,
        all_secrets,
        vault_home_dir,
        opts,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_credential_ssh_sync_with_options(
    ssh_bin: &str,
    entry: &CredentialEntry,
    input: &SshSyncInput,
    one_time_sudo_password: Option<&str>,
    all_secrets: &[Zeroizing<String>],
    vault_home_dir: Option<&Path>,
    opts: SshRuntimeOptions<'_>,
) -> Result<SshSyncOutput> {
    let cfg = transfer_config(entry)?;
    let local_dir = validate_path_arg(&input.local_dir, "local_dir")?;
    let remote_dir = validate_path_arg(&input.remote_dir, "remote_dir")?;
    let excludes = validate_excludes(&input.excludes)?;
    let max_bytes = input
        .max_bytes
        .unwrap_or(DEFAULT_SYNC_MAX_BYTES)
        .clamp(1024, HARD_SYNC_MAX_BYTES);
    let sudo_password = resolve_sudo_password(entry, input.sudo, one_time_sudo_password)?;
    let timeout_secs = input
        .timeout_secs
        .unwrap_or(DEFAULT_SYNC_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let connect_timeout = timeout_secs.min(CONNECT_TIMEOUT_MAX_SECS);

    let local_path = Path::new(&local_dir);
    reject_overlapping_vault_path(local_path, vault_home_dir)?;

    let q_remote = shell_quote_remote_path(&remote_dir);
    let scrub_pool = build_scrub_pool(entry, sudo_password, None, all_secrets);

    match input.direction {
        SshSyncDirection::Upload => {
            let meta = fs::symlink_metadata(local_path).map_err(|e| {
                OpenPassError::InvalidArgument(format!("cannot read local_dir '{local_dir}': {e}"))
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(OpenPassError::InvalidArgument(format!(
                    "local_dir '{local_dir}' must be a real directory (not a symlink or file)"
                )));
            }

            let mut tar_cmd = Command::new("tar");
            tar_cmd.env("COPYFILE_DISABLE", "1").args(["-czf", "-"]);
            for pat in &excludes {
                tar_cmd.arg(format!("--exclude={pat}"));
            }
            tar_cmd
                .args(["-C", &local_dir, "."])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let tar_child = tar_cmd
                .spawn()
                .map_err(|e| OpenPassError::Runner(format!("failed to spawn local 'tar': {e}")))?;
            let tar_out = run_child_with_caps(
                tar_child,
                remaining_timeout(deadline, "local tar archiving")?,
                max_bytes,
                MAX_OUTPUT_BYTES,
            )?;
            if tar_out.timed_out {
                return Err(OpenPassError::Runner(
                    "local tar archiving timed out".into(),
                ));
            }
            if tar_out.exit_code != 0 {
                let err_msg = scrub_text(&tar_out.stderr, &scrub_pool, 2048);
                return Err(OpenPassError::Runner(format!(
                    "local tar failed (exit {}): {err_msg}",
                    tar_out.exit_code
                )));
            }
            if tar_out.stdout.len() > max_bytes {
                return Err(OpenPassError::InvalidArgument(format!(
                    "compressed directory archive exceeds {} MiB sync limit (use excludes or raise max_bytes up to {} MiB)",
                    max_bytes / (1024 * 1024),
                    HARD_SYNC_MAX_BYTES / (1024 * 1024)
                )));
            }
            let files_count = inspect_tar_archive_structured(
                &tar_out.stdout,
                false,
                local_path,
                vault_home_dir,
                max_bytes,
                remaining_timeout(deadline, "archive inspection")?,
            )?;
            let archive_len = tar_out.stdout.len();

            let remote_command = if sudo_password.is_some() {
                format!(
                    "umask 077; IFS= read -r _op_pw || exit 1; _op_stage=$(mktemp \"${{TMPDIR:-/tmp}}/.openpass-sync.XXXXXX\") || exit 1; trap 'rm -f \"$_op_stage\"' EXIT; cat > \"$_op_stage\" || exit 1; if sudo -n -- sh -c true </dev/null 2>/dev/null; then unset _op_pw; sudo -n -- sh -c 'mkdir -p \"$1\" && tar -xzf \"$2\" -C \"$1\"' _ {q_remote} \"$_op_stage\" </dev/null; else printf '%s\\n' \"$_op_pw\" | sudo -k -S -p '' -- sh -c 'mkdir -p \"$1\" && tar -xzf \"$2\" -C \"$1\"' _ {q_remote} \"$_op_stage\"; _rc=$?; unset _op_pw; sudo -k 2>/dev/null; exit $_rc; fi"
                )
            } else {
                format!("mkdir -p {q_remote} && tar -xzf - -C {q_remote}")
            };

            let mut temp = TempSshDir::new()?;
            let (mut cmd, askpass) = prepare_ssh_command(
                ssh_bin,
                &entry.name,
                entry.updated_at,
                cfg,
                entry.secret.as_str(),
                connect_timeout,
                &remote_command,
                true,
                opts.control_dir,
                opts.askpass_bin,
                &mut temp,
            )?;

            let mut child = cmd
                .spawn()
                .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;
            if let Some(ref ap) = askpass {
                ap.set_ssh_pid(child.id());
            }

            let stdin_payload = if let Some(pw) = sudo_password {
                let mut combined =
                    Zeroizing::new(Vec::with_capacity(pw.len() + 1 + tar_out.stdout.len()));
                combined.extend_from_slice(pw.as_bytes());
                combined.push(b'\n');
                combined.extend_from_slice(&tar_out.stdout);
                combined
            } else {
                tar_out.stdout
            };

            let stdin_writer = child.stdin.take().map(|mut pipe| {
                std::thread::spawn(move || {
                    let res = pipe.write_all(&stdin_payload);
                    drop(pipe);
                    res
                })
            });

            let output = run_child_capped(child, remaining_timeout(deadline, "ssh upload sync")?)?;
            if let Some(handle) = stdin_writer
                && let Err(e) = handle
                    .join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("sync writer stopped")))
                && output.exit_code == 0
            {
                return Err(OpenPassError::Runner(format!(
                    "failed to stream directory archive to ssh stdin: {e}"
                )));
            }

            let stdout = scrub_text(&output.stdout, &scrub_pool, MAX_OUTPUT_BYTES);
            let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);
            check_host_key_mismatch(cfg, output.exit_code, &stderr)?;

            Ok(SshSyncOutput {
                exit_code: output.exit_code,
                direction: SshSyncDirection::Upload,
                local_dir,
                remote_dir,
                bytes_transferred: if output.exit_code == 0 && !output.timed_out {
                    archive_len
                } else {
                    0
                },
                files_transferred: if output.exit_code == 0 && !output.timed_out {
                    files_count
                } else {
                    0
                },
                stdout,
                stderr,
                timed_out: output.timed_out,
            })
        }
        SshSyncDirection::Download => {
            check_sync_download_dir(local_path)?;

            let mut exclude_args = String::new();
            for pat in &excludes {
                exclude_args.push(' ');
                exclude_args.push_str(&shell_single_quote(&format!("--exclude={pat}")));
            }
            let base_cmd = format!("tar -czf -{exclude_args} -C {q_remote} .");
            let remote_command = if sudo_password.is_some() {
                wrap_sudo_command(&base_cmd)
            } else {
                base_cmd
            };

            let mut temp = TempSshDir::new()?;
            let (mut cmd, askpass) = prepare_ssh_command(
                ssh_bin,
                &entry.name,
                entry.updated_at,
                cfg,
                entry.secret.as_str(),
                connect_timeout,
                &remote_command,
                sudo_password.is_some(),
                opts.control_dir,
                opts.askpass_bin,
                &mut temp,
            )?;

            let mut child = cmd
                .spawn()
                .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;
            if let Some(ref ap) = askpass {
                ap.set_ssh_pid(child.id());
            }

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
                remaining_timeout(deadline, "ssh download sync")?,
                max_bytes,
                MAX_OUTPUT_BYTES,
            )?;
            let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);
            check_host_key_mismatch(cfg, output.exit_code, &stderr)?;

            if output.stdout.len() > max_bytes {
                return Err(OpenPassError::Runner(format!(
                    "remote directory archive exceeds {} MiB sync limit",
                    max_bytes / (1024 * 1024)
                )));
            }

            let (bytes_transferred, files_transferred) =
                if output.exit_code == 0 && !output.timed_out {
                    let files_count = inspect_tar_archive_structured(
                        &output.stdout,
                        true,
                        local_path,
                        vault_home_dir,
                        max_bytes,
                        remaining_timeout(deadline, "archive inspection")?,
                    )?;
                    extract_tar_archive(
                        &output.stdout,
                        local_path,
                        vault_home_dir,
                        remaining_timeout(deadline, "archive extraction")?,
                    )?;
                    (output.stdout.len(), files_count)
                } else {
                    (0, 0)
                };

            Ok(SshSyncOutput {
                exit_code: output.exit_code,
                direction: SshSyncDirection::Download,
                local_dir,
                remote_dir,
                bytes_transferred,
                files_transferred,
                stdout: String::new(),
                stderr,
                timed_out: output.timed_out,
            })
        }
    }
}

/// Scans a remote host's SSH public host key via `ssh-keyscan` (preferring ed25519)
/// and returns `(known_hosts_line, sha256_fingerprint)`.
pub fn scan_ssh_host_key(host: &str, port: u16, keyscan_bin: &str) -> Result<(String, String)> {
    let mut cmd = Command::new(keyscan_bin);
    cmd.args([
        "-T",
        "10",
        "-p",
        &port.to_string(),
        "-t",
        "ed25519,ecdsa,rsa",
        "--",
        host,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{keyscan_bin}': {e}")))?;
    let out = run_child_capped(child, Duration::from_secs(15))?;
    if out.timed_out || out.exit_code != 0 {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(OpenPassError::Runner(format!(
            "ssh-keyscan failed for {host}:{port}: {}",
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut candidates: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if candidates.is_empty() {
        return Err(OpenPassError::Runner(format!(
            "ssh-keyscan returned no host keys for {host}:{port}"
        )));
    }
    // Prefer ed25519 over ecdsa/rsa.
    candidates.sort_by_key(|line| {
        if line.contains(" ssh-ed25519 ") {
            0
        } else if line.contains(" ecdsa-") {
            1
        } else {
            2
        }
    });
    let line = candidates[0].to_string();
    let fp = ssh_host_key_fingerprint(&line)?;
    Ok((line, fp))
}

/// Computes OpenSSH-format `SHA256:<base64>` fingerprint from a `known_hosts` line
/// (`<host> <keytype> <base64-blob> [comment]`).
pub fn ssh_host_key_fingerprint(known_hosts_line: &str) -> Result<String> {
    let parts: Vec<&str> = known_hosts_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(OpenPassError::InvalidArgument(
            "host_key must be a valid known_hosts line ('<host> <type> <base64>')".into(),
        ));
    }
    let blob = base64::engine::general_purpose::STANDARD
        .decode(parts[2])
        .map_err(|_| OpenPassError::InvalidArgument("host_key contains invalid base64".into()))?;
    let digest = Sha256::digest(&blob);
    Ok(format!("SHA256:{}", STANDARD_NO_PAD.encode(digest)))
}

/// Looks up the first matching host entry in a `known_hosts` file and returns
/// `(pinned_host_key_line, sha256_fingerprint)` so callers can immutably pin the exact key
/// approved by the owner instead of relying on a mutable `known_hosts` file later.
pub fn lookup_known_hosts_entry(
    known_hosts_path: &str,
    host: &str,
    port: u16,
) -> Result<(String, String)> {
    let contents = fs::read_to_string(known_hosts_path).map_err(|e| {
        OpenPassError::InvalidArgument(format!(
            "failed to read known_hosts file '{known_hosts_path}': {e}"
        ))
    })?;
    let target_bracketed = format!("[{host}]:{port}");
    let pinned_host_spec = if port == 22 {
        host.to_string()
    } else {
        target_bracketed.clone()
    };
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let matches = parts[0].split(',').any(|h| {
            if port != 22 {
                h.eq_ignore_ascii_case(&target_bracketed)
            } else {
                h.eq_ignore_ascii_case(host) || h.eq_ignore_ascii_case(&target_bracketed)
            }
        });
        if matches {
            let pinned_line = format!("{} {} {}", pinned_host_spec, parts[1], parts[2]);
            if let Ok(fp) = ssh_host_key_fingerprint(&pinned_line) {
                return Ok((pinned_line, fp));
            }
        }
    }
    Err(OpenPassError::InvalidArgument(format!(
        "no matching host key for '{pinned_host_spec}' found in known_hosts file '{known_hosts_path}'; pass host_key directly or omit known_hosts to scan and pin automatically"
    )))
}

/// Generates an ed25519 SSH keypair inside a private temp dir, installs its public key
/// onto the remote host via password SSH (`SSH_ASKPASS` + strict host-key verification),
/// and verifies the newly installed key authenticates cleanly before returning.
#[allow(clippy::too_many_arguments)]
pub fn bootstrap_ssh_key_with_bins(
    ssh_bin: &str,
    keygen_bin: &str,
    params: &SshBootstrapParams,
    bootstrap_password: &str,
    all_secrets: &[Zeroizing<String>],
    askpass_bin: Option<&Path>,
) -> Result<SshBootstrapArtifacts> {
    validate_single_line_pw_ref(bootstrap_password, "bootstrap password")?;
    let temp = TempSshDir::new()?;
    let key_base = temp.dir.join("id_ed25519");
    let pub_path = temp.dir.join("id_ed25519.pub");

    let mut kg = Command::new(keygen_bin);
    kg.args(["-t", "ed25519", "-N", "", "-C", &params.key_comment, "-f"])
        .arg(&key_base)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let kg_child = kg
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{keygen_bin}': {e}")))?;
    let kg_out = run_child_capped(kg_child, Duration::from_secs(15))?;
    if kg_out.timed_out || kg_out.exit_code != 0 {
        let stderr = String::from_utf8_lossy(&kg_out.stderr);
        return Err(OpenPassError::Runner(format!(
            "ssh-keygen failed: {}",
            stderr.trim()
        )));
    }

    let private_key = Zeroizing::new(fs::read_to_string(&key_base).map_err(|e| {
        OpenPassError::Runner(format!("failed to read generated private key: {e}"))
    })?);
    let public_key = fs::read_to_string(&pub_path)
        .map_err(|e| OpenPassError::Runner(format!("failed to read generated public key: {e}")))?
        .trim()
        .to_string();
    if public_key.is_empty() || public_key.contains('\n') || public_key.contains('\r') {
        return Err(OpenPassError::Runner(
            "generated public key was malformed".into(),
        ));
    }

    // Wipe the generated keypair files from temp dir immediately before connecting.
    wipe_and_remove_file(&key_base);
    wipe_and_remove_file(&pub_path);
    drop(temp);

    let host_key_fingerprint = match params.host_key.as_deref() {
        Some(line) => Some(ssh_host_key_fingerprint(line)?),
        None => params.known_hosts.as_deref().and_then(|kh| {
            lookup_known_hosts_entry(kh, &params.host, params.port)
                .ok()
                .map(|(_, fp)| fp)
        }),
    };

    let q_pub = shell_single_quote(&public_key);
    // Ensure any existing authorized_keys file ends with a newline before appending.
    let install_cmd = format!(
        "umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && if ! grep -qxF {q_pub} ~/.ssh/authorized_keys; then if [ -s ~/.ssh/authorized_keys ] && [ \"$(tail -c 1 ~/.ssh/authorized_keys | wc -l | tr -d ' ')\" = \"0\" ]; then printf '\\n' >> ~/.ssh/authorized_keys; fi; printf '%s\\n' {q_pub} >> ~/.ssh/authorized_keys; fi"
    );

    let temp_cfg = SshConfig {
        host: params.host.clone(),
        port: params.port,
        user: params.user.clone(),
        auth: SshAuthMode::Password,
        known_hosts: params.known_hosts.clone(),
        host_key: params.host_key.clone(),
        allowed_commands: vec![],
        kerberos: None,
        control_persist_secs: Some(0),
    };
    let timeout_secs = params
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let connect_timeout = timeout_secs.min(CONNECT_TIMEOUT_MAX_SECS);

    let mut ssh_temp = TempSshDir::new()?;
    let (mut cmd, askpass) = prepare_ssh_command(
        ssh_bin,
        "bootstrap",
        0,
        &temp_cfg,
        bootstrap_password,
        connect_timeout,
        &install_cmd,
        false,
        None,
        askpass_bin,
        &mut ssh_temp,
    )?;

    let child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{ssh_bin}': {e}")))?;
    if let Some(ref ap) = askpass {
        ap.set_ssh_pid(child.id());
    }
    let output = run_child_capped(child, Duration::from_secs(timeout_secs))?;

    let mut scrub_pool: Vec<&str> = Vec::with_capacity(all_secrets.len() + 2);
    scrub_pool.push(bootstrap_password);
    scrub_pool.push(private_key.as_str());
    scrub_pool.extend(all_secrets.iter().map(|s| s.as_str()));
    let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);
    let stdout = scrub_text(&output.stdout, &scrub_pool, MAX_OUTPUT_BYTES);

    check_host_key_mismatch(&temp_cfg, output.exit_code, &stderr)?;

    if output.timed_out {
        return Err(OpenPassError::Runner(
            "timed out installing SSH public key on remote host".into(),
        ));
    }
    if output.exit_code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(OpenPassError::Runner(format!(
            "failed to install SSH public key on {}@{}:{} (exit {}): {detail}",
            params.user, params.host, params.port, output.exit_code
        )));
    }

    // Verify the newly installed key actually authenticates before saving the credential.
    let verify_cfg = SshConfig {
        auth: SshAuthMode::Key,
        ..temp_cfg.clone()
    };
    let mut verify_temp = TempSshDir::new()?;
    let (mut verify_cmd, _) = prepare_ssh_command(
        ssh_bin,
        "bootstrap-verify",
        0,
        &verify_cfg,
        private_key.as_str(),
        connect_timeout,
        "true",
        false,
        None,
        askpass_bin,
        &mut verify_temp,
    )?;
    let verify_child = verify_cmd.spawn().map_err(|e| {
        OpenPassError::Runner(format!("failed to spawn '{ssh_bin}' for verify: {e}"))
    })?;
    let verify_out = run_child_capped(verify_child, Duration::from_secs(timeout_secs))?;
    let verify_stderr = scrub_text(&verify_out.stderr, &scrub_pool, MAX_OUTPUT_BYTES);
    check_host_key_mismatch(&verify_cfg, verify_out.exit_code, &verify_stderr)?;
    if verify_out.timed_out || verify_out.exit_code != 0 {
        return Err(OpenPassError::Runner(format!(
            "installed SSH key on {}@{}:{} but key-login verification failed (exit {}): {}",
            params.user,
            params.host,
            params.port,
            verify_out.exit_code,
            verify_stderr.trim()
        )));
    }

    Ok(SshBootstrapArtifacts {
        private_key,
        public_key,
        host_key: params.host_key.clone(),
        host_key_fingerprint,
    })
}

/// Closes any open OpenSSH `ControlMaster` background sockets associated with `control_dir`.
pub fn close_control_masters(control_dir: &Path) {
    for dir in candidate_mux_dirs(control_dir) {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("sock") {
                let _ = Command::new("ssh")
                    .args([
                        "-O",
                        "exit",
                        "-o",
                        &format!(
                            "ControlPath={}",
                            quote_ssh_config(&path.display().to_string())
                        ),
                        "openpass-mux-close",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn candidate_mux_dirs(control_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![control_dir.to_path_buf()];
    if let Some(short) = short_mux_fallback_dir(control_dir) {
        dirs.push(short);
    }
    dirs
}

fn short_mux_fallback_dir(control_dir: &Path) -> Option<PathBuf> {
    let mut h = Sha256::new();
    h.update(control_dir.as_os_str().as_encoded_bytes());
    let digest = h.finalize();
    let tag: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    let euid = unsafe { libc::geteuid() };
    Some(PathBuf::from(format!("/tmp/op-mux-{euid}-{tag}")))
}

fn control_socket_path(
    control_dir: &Path,
    entry_name: &str,
    entry_updated_at: u64,
    cfg: &SshConfig,
) -> Result<PathBuf> {
    let mut h = Sha256::new();
    h.update(entry_name.as_bytes());
    h.update(b"\0");
    h.update(entry_updated_at.to_string().as_bytes());
    h.update(b"\0");
    h.update(cfg.user.as_bytes());
    h.update(b"@");
    h.update(cfg.host.as_bytes());
    h.update(b":");
    h.update(cfg.port.to_string().as_bytes());
    h.update(b":");
    h.update(match cfg.auth {
        SshAuthMode::Key => b"key".as_slice(),
        SshAuthMode::Password => b"pw".as_slice(),
    });
    h.update(b"\0");
    if let Some(ref hk) = cfg.host_key {
        h.update(hk.as_bytes());
    }
    h.update(b"\0");
    if let Some(ref kh) = cfg.known_hosts {
        h.update(kh.as_bytes());
    }
    let digest = h.finalize();
    let file_name: String = digest[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        + ".sock";

    let primary = control_dir.join(&file_name);
    let chosen_dir = if primary.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        control_dir.to_path_buf()
    } else {
        short_mux_fallback_dir(control_dir).unwrap_or_else(|| control_dir.to_path_buf())
    };
    ensure_owned_private_dir(&chosen_dir)?;
    Ok(chosen_dir.join(file_name))
}

fn ensure_owned_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .map_err(|e| OpenPassError::Runner(format!("cannot create SSH mux dir: {e}")))?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| OpenPassError::Runner(format!("cannot inspect SSH mux dir: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(OpenPassError::Runner(
            "SSH mux directory path is not a real directory".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(OpenPassError::Runner(
                "SSH mux directory is not owned by the current user".into(),
            ));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| OpenPassError::Runner(format!("cannot chmod SSH mux dir: {e}")))?;
    }
    Ok(())
}

fn build_scrub_pool<'a>(
    entry: &'a CredentialEntry,
    sudo_password: Option<&'a str>,
    kinit_password: Option<&'a str>,
    all_secrets: &'a [Zeroizing<String>],
) -> Vec<&'a str> {
    let mut scrub_pool: Vec<&str> = Vec::with_capacity(all_secrets.len() + 5);
    scrub_pool.push(entry.secret.as_str());
    if let Some(pw) = sudo_password {
        scrub_pool.push(pw);
    }
    if let Some(ref saved_pw) = entry.sudo_password {
        scrub_pool.push(saved_pw.as_str());
    }
    if let Some(kpw) = kinit_password {
        scrub_pool.push(kpw);
    }
    if let Some(ref saved_kpw) = entry.kinit_password {
        scrub_pool.push(saved_kpw.as_str());
    }
    scrub_pool.extend(all_secrets.iter().map(|s| s.as_str()));
    scrub_pool
}

fn transfer_config(entry: &CredentialEntry) -> Result<&SshConfig> {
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

fn check_sync_download_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err(OpenPassError::InvalidArgument(
                "local_dir must be a directory (not an existing file or symlink)".into(),
            ))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OpenPassError::Storage(format!(
            "cannot inspect local_dir: {e}"
        ))),
    }
}

fn validate_excludes(raw: &[String]) -> Result<Vec<String>> {
    if raw.len() > 64 {
        return Err(OpenPassError::InvalidArgument(
            "at most 64 exclude patterns are allowed".into(),
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for pat in raw {
        let trimmed = pat.trim();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || trimmed.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(OpenPassError::InvalidArgument(format!(
                "invalid exclude pattern '{pat}'"
            )));
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

fn remaining_timeout(deadline: Instant, phase: &str) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(OpenPassError::Runner(format!(
            "SSH sync timed out before {phase}"
        )));
    }
    Ok(deadline.saturating_duration_since(now))
}

/// Structurally parses a gzipped tar archive via `gzip -dc` + direct 512-byte USTAR/PAX/GNU
/// tar header decoding (no 1 MiB text listing cap, immune to filenames with spaces or arrows).
/// Rejects device/FIFO nodes, absolute paths, `..` traversal, escaping symlinks/hardlinks,
/// gzip bombs, and any entry overlapping `vault_home_dir`.
fn inspect_tar_archive_structured(
    archive: &[u8],
    strict_safety: bool,
    local_dir: &Path,
    vault_home_dir: Option<&Path>,
    max_compressed_bytes: usize,
    timeout: Duration,
) -> Result<usize> {
    let mut child = Command::new("gzip")
        .args(["-dc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn 'gzip -dc': {e}")))?;

    let data = archive.to_vec();
    let writer = child.stdin.take().map(|mut p| {
        std::thread::spawn(move || {
            let _ = p.write_all(&data);
        })
    });
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| OpenPassError::Runner("missing gzip stdout pipe".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| OpenPassError::Runner("missing gzip stderr pipe".into()))?;
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.by_ref().take(4096).read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let max_decompressed = (max_compressed_bytes as u64)
        .saturating_mul(10)
        .max(100 * 1024 * 1024);

    let parse_res = parse_tar_stream(
        &mut stdout,
        strict_safety,
        local_dir,
        vault_home_dir,
        max_decompressed,
        deadline,
    );

    drop(stdout);
    if parse_res.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    if let Some(h) = writer {
        let _ = h.join();
    }
    let stderr_bytes = stderr_thread.join().unwrap_or_default();

    let count = parse_res?;
    let exit_code = status.ok().and_then(|s| s.code());
    let stderr_text = String::from_utf8_lossy(&stderr_bytes);
    let is_benign_trailing_padding = exit_code == Some(2)
        && stderr_text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .all(|l| l.to_ascii_lowercase().contains("trailing garbage ignored"));
    if exit_code != Some(0) && !is_benign_trailing_padding {
        return Err(OpenPassError::Runner(format!(
            "tar archive decompression failed: {}",
            stderr_text.trim()
        )));
    }
    Ok(count)
}

fn parse_tar_stream<R: Read>(
    reader: &mut R,
    strict_safety: bool,
    local_dir: &Path,
    vault_home_dir: Option<&Path>,
    max_decompressed_bytes: u64,
    deadline: Instant,
) -> Result<usize> {
    let mut count = 0usize;
    let mut total_read = 0u64;
    let mut header = [0u8; 512];
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_linkpath: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut next_gnu_longname: Option<String> = None;
    let mut next_gnu_longlink: Option<String> = None;
    let mut seen_entries: Vec<PathBuf> = Vec::new();
    let mut seen_symlinks: BTreeMap<PathBuf, String> = BTreeMap::new();
    const MAX_TAR_ENTRIES: usize = 200_000;

    loop {
        if Instant::now() >= deadline {
            return Err(OpenPassError::Runner(
                "tar archive inspection timed out".into(),
            ));
        }
        let n = read_full_or_eof(reader, &mut header)?;
        if n == 0 {
            break;
        }
        if n < 512 {
            return Err(OpenPassError::Runner("truncated tar archive header".into()));
        }
        total_read = total_read.saturating_add(512);
        if total_read > max_decompressed_bytes {
            return Err(OpenPassError::Runner(
                "decompressed tar archive exceeds safety limit".into(),
            ));
        }
        if header.iter().all(|&b| b == 0) {
            // Drain remaining trailing zero padding so `gzip -dc` finishes verifying CRC32 cleanly.
            let mut drain_buf = [0u8; 8192];
            loop {
                if Instant::now() >= deadline {
                    return Err(OpenPassError::Runner(
                        "tar archive inspection timed out".into(),
                    ));
                }
                match reader.read(&mut drain_buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        total_read = total_read.saturating_add(k as u64);
                        if total_read > max_decompressed_bytes {
                            return Err(OpenPassError::Runner(
                                "decompressed tar archive exceeds safety limit".into(),
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(OpenPassError::Runner(format!(
                            "failed draining tar stream: {e}"
                        )));
                    }
                }
            }
            break;
        }

        let typeflag = header[156];
        let raw_size = parse_tar_size(&header[124..136])?;
        let entry_size = next_pax_size.take().unwrap_or(raw_size);
        let padded_size = entry_size.div_ceil(512).saturating_mul(512);
        total_read = total_read.saturating_add(padded_size);
        if total_read > max_decompressed_bytes {
            return Err(OpenPassError::Runner(
                "decompressed tar archive exceeds safety limit".into(),
            ));
        }

        match typeflag {
            b'x' | b'g' => {
                if entry_size > 1024 * 1024 {
                    return Err(OpenPassError::Runner("oversized PAX tar header".into()));
                }
                let mut payload = vec![0u8; entry_size as usize];
                reader
                    .read_exact(&mut payload)
                    .map_err(|_| OpenPassError::Runner("truncated PAX tar header".into()))?;
                skip_exact(reader, (padded_size - entry_size) as usize)?;
                if typeflag == b'x' {
                    parse_pax_records(
                        &payload,
                        &mut next_pax_path,
                        &mut next_pax_linkpath,
                        &mut next_pax_size,
                    )?;
                }
                continue;
            }
            b'L' | b'K' => {
                if entry_size > 256 * 1024 {
                    return Err(OpenPassError::Runner("oversized GNU tar name".into()));
                }
                let mut payload = vec![0u8; entry_size as usize];
                reader
                    .read_exact(&mut payload)
                    .map_err(|_| OpenPassError::Runner("truncated GNU tar name".into()))?;
                skip_exact(reader, (padded_size - entry_size) as usize)?;
                let text = String::from_utf8_lossy(&payload)
                    .trim_end_matches('\0')
                    .to_string();
                if typeflag == b'L' {
                    next_gnu_longname = Some(text);
                } else {
                    next_gnu_longlink = Some(text);
                }
                continue;
            }
            _ => {}
        }

        let name = if let Some(p) = next_pax_path.take() {
            next_gnu_longname = None;
            p
        } else if let Some(p) = next_gnu_longname.take() {
            p
        } else {
            let base = cstr_field(&header[0..100]);
            let prefix = cstr_field(&header[345..500]);
            if prefix.is_empty() {
                base
            } else {
                format!("{prefix}/{base}")
            }
        };

        let linkname = if let Some(l) = next_pax_linkpath.take() {
            next_gnu_longlink = None;
            l
        } else if let Some(l) = next_gnu_longlink.take() {
            l
        } else {
            cstr_field(&header[157..257])
        };

        if strict_safety {
            validate_safe_relative_tar_path(&name)?;
            let norm_path = normalize_safe_relative_tar_path(&name);
            match typeflag {
                0 | b'0' | b'5' => {}
                b'1' => {
                    if linkname.is_empty() {
                        return Err(OpenPassError::Runner(
                            "refusing tar archive hardlink with empty target".into(),
                        ));
                    }
                    validate_safe_relative_tar_path(&linkname)?;
                }
                b'2' => {
                    if linkname.is_empty() {
                        return Err(OpenPassError::Runner(
                            "refusing tar archive symlink with empty target".into(),
                        ));
                    }
                    if linkname.contains('\0')
                        || linkname.starts_with('/')
                        || linkname.starts_with('\\')
                    {
                        return Err(OpenPassError::Runner(format!(
                            "refusing tar archive symlink with unsafe target '{linkname}'"
                        )));
                    }
                    if norm_path.as_os_str().is_empty() {
                        return Err(OpenPassError::Runner(
                            "refusing tar archive symlink targeting sync root".into(),
                        ));
                    }
                    let parent = norm_path.parent().unwrap_or(Path::new(""));
                    validate_relative_target_stays_within_root(parent, &linkname)?;
                    seen_symlinks.insert(norm_path.clone(), linkname.clone());
                }
                other => {
                    return Err(OpenPassError::Runner(format!(
                        "refusing tar archive entry '{name}' with unsupported typeflag '{}'",
                        other as char
                    )));
                }
            }
            if !norm_path.as_os_str().is_empty() {
                if seen_entries.len() >= MAX_TAR_ENTRIES {
                    return Err(OpenPassError::Runner(
                        "tar archive exceeds maximum safe entry count".into(),
                    ));
                }
                seen_entries.push(norm_path.clone());
            }
            let dest_candidate = local_dir.join(&norm_path);
            reject_overlapping_vault_path(&dest_candidate, vault_home_dir)?;
        }

        if name != "." && name != "./" {
            count += 1;
        }
        skip_exact(reader, padded_size as usize)?;
    }

    if strict_safety {
        validate_archive_symlink_graph(&seen_entries, &seen_symlinks, local_dir, vault_home_dir)?;
    }

    Ok(count)
}

fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(OpenPassError::Runner(format!(
                    "failed reading tar stream: {e}"
                )));
            }
        }
    }
    Ok(filled)
}

fn skip_exact<R: Read>(reader: &mut R, mut remaining: usize) -> Result<()> {
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        match reader.read(&mut scratch[..to_read]) {
            Ok(0) => {
                return Err(OpenPassError::Runner(
                    "unexpected EOF while reading tar archive payload".into(),
                ));
            }
            Ok(n) => remaining -= n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(OpenPassError::Runner(format!(
                    "failed skipping tar payload: {e}"
                )));
            }
        }
    }
    Ok(())
}

fn cstr_field(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_size(field: &[u8]) -> Result<u64> {
    if field.first().copied().unwrap_or(0) & 0x80 != 0 {
        let mut val = 0u64;
        for &b in &field[1..] {
            val = val
                .checked_shl(8)
                .ok_or_else(|| OpenPassError::Runner("tar entry size overflow".into()))?
                | u64::from(b);
        }
        return Ok(val);
    }
    let s = std::str::from_utf8(field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| OpenPassError::Runner(format!("invalid octal tar entry size '{s}'")))
}

fn parse_pax_records(
    payload: &[u8],
    path: &mut Option<String>,
    linkpath: &mut Option<String>,
    size: &mut Option<u64>,
) -> Result<()> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some(sp_rel) = payload[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = std::str::from_utf8(&payload[pos..pos + sp_rel])
            .map_err(|_| OpenPassError::Runner("invalid PAX record length".into()))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| OpenPassError::Runner("invalid PAX record length".into()))?;
        let Some(end) = pos.checked_add(rec_len) else {
            return Err(OpenPassError::Runner("corrupt PAX record bounds".into()));
        };
        if rec_len <= sp_rel + 1 || end > payload.len() {
            return Err(OpenPassError::Runner("corrupt PAX record bounds".into()));
        }
        let body = &payload[pos + sp_rel + 1..end];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = &body[..eq];
            let val = String::from_utf8_lossy(&body[eq + 1..]).into_owned();
            if key == b"path" {
                *path = Some(val);
            } else if key == b"linkpath" {
                *linkpath = Some(val);
            } else if key == b"size"
                && let Ok(parsed) = val.parse::<u64>()
            {
                *size = Some(parsed);
            }
        }
        pos += rec_len;
    }
    Ok(())
}

fn validate_safe_relative_tar_path(entry: &str) -> Result<()> {
    if entry.contains('\0') {
        return Err(OpenPassError::Runner(
            "refusing tar archive entry containing NUL byte".into(),
        ));
    }
    if entry.starts_with('/') || entry.starts_with('\\') {
        return Err(OpenPassError::Runner(format!(
            "refusing tar archive entry with absolute path '{entry}'"
        )));
    }
    for comp in Path::new(entry).components() {
        if matches!(
            comp,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        ) {
            return Err(OpenPassError::Runner(format!(
                "refusing tar archive entry with path traversal '{entry}'"
            )));
        }
    }
    Ok(())
}

fn normalize_safe_relative_tar_path(entry: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(entry).components() {
        if let std::path::Component::Normal(seg) = comp {
            out.push(seg);
        }
    }
    out
}

fn validate_archive_symlink_graph(
    entries: &[PathBuf],
    symlinks: &BTreeMap<PathBuf, String>,
    local_dir: &Path,
    vault_home_dir: Option<&Path>,
) -> Result<()> {
    // 1. Reject any archive entry whose ancestor directory is a symlink (either in the archive
    //    or already present on disk in `local_dir`), preventing symlink-directory traversal.
    for entry in entries {
        let mut prefix = PathBuf::new();
        let mut disk_cur = local_dir.to_path_buf();
        let comps: Vec<_> = entry.components().collect();
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            if let std::path::Component::Normal(seg) = comp {
                prefix.push(seg);
                if symlinks.contains_key(&prefix) {
                    return Err(OpenPassError::Runner(format!(
                        "refusing tar archive entry '{}' traversing symlink ancestor '{}'",
                        entry.display(),
                        prefix.display()
                    )));
                }
                disk_cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&disk_cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(OpenPassError::Runner(format!(
                        "refusing tar extraction through existing local symlink '{}'",
                        disk_cur.display()
                    )));
                }
            }
        }
    }

    // 2. Resolve every symlink target through the archive's symlink graph (bounded hops) to
    //    ensure composed symlink chains cannot escape `local_dir` or point into the vault.
    const MAX_SYMLINK_HOPS: usize = 32;
    for (link_path, target) in symlinks {
        let mut stack: Vec<OsString> = link_path
            .parent()
            .map(|p| {
                p.components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(s) => Some(s.to_os_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut queue: VecDeque<OsString> = Path::new(target)
            .components()
            .map(|c| c.as_os_str().to_os_string())
            .collect();
        let mut hops = 0usize;

        while let Some(part) = queue.pop_front() {
            if part == "." || part.is_empty() {
                continue;
            }
            if part == ".." {
                if stack.pop().is_none() {
                    return Err(OpenPassError::Runner(format!(
                        "refusing tar archive link target escaping destination: '{target}'"
                    )));
                }
                continue;
            }
            let p_str = part.to_string_lossy();
            if p_str.starts_with('/') || p_str.starts_with('\\') {
                return Err(OpenPassError::Runner(format!(
                    "refusing tar archive link with absolute target '{target}'"
                )));
            }
            stack.push(part);
            let cur_rel: PathBuf = stack.iter().collect();
            let next_target_opt: Option<PathBuf> = if let Some(next_target) = symlinks.get(&cur_rel)
            {
                Some(PathBuf::from(next_target))
            } else {
                let disk_path = local_dir.join(&cur_rel);
                if let Ok(meta) = fs::symlink_metadata(&disk_path)
                    && meta.file_type().is_symlink()
                {
                    let on_disk_target = fs::read_link(&disk_path).map_err(|e| {
                        OpenPassError::Runner(format!(
                            "failed inspecting existing local symlink '{}': {e}",
                            disk_path.display()
                        ))
                    })?;
                    Some(on_disk_target)
                } else {
                    None
                }
            };
            if let Some(next_target) = next_target_opt {
                if next_target.is_absolute() {
                    return Err(OpenPassError::Runner(format!(
                        "refusing tar archive symlink '{}' resolving through absolute symlink target '{}'",
                        link_path.display(),
                        next_target.display()
                    )));
                }
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(OpenPassError::Runner(format!(
                        "refusing tar archive symlink chain exceeding hop limit at '{}'",
                        link_path.display()
                    )));
                }
                stack.pop();
                let expanded: Vec<OsString> = next_target
                    .components()
                    .map(|c| c.as_os_str().to_os_string())
                    .collect();
                for item in expanded.into_iter().rev() {
                    queue.push_front(item);
                }
            }
        }

        let resolved: PathBuf = stack.iter().collect();
        let dest = local_dir.join(&resolved);
        if let Ok(canon_root) = fs::canonicalize(local_dir)
            && let Ok(canon_dest) = fs::canonicalize(&dest)
            && !canon_dest.starts_with(&canon_root)
        {
            return Err(OpenPassError::Runner(format!(
                "refusing tar archive symlink '{}' escaping extraction root",
                link_path.display()
            )));
        }
        reject_overlapping_vault_path(&dest, vault_home_dir)?;
    }
    Ok(())
}

fn validate_relative_target_stays_within_root(parent: &Path, target: &str) -> Result<()> {
    let mut depth: isize = 0;
    for comp in parent.components().chain(Path::new(target).components()) {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(OpenPassError::Runner(format!(
                        "refusing tar archive link target escaping destination: '{target}'"
                    )));
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(OpenPassError::Runner(format!(
                    "refusing tar archive link with absolute target '{target}'"
                )));
            }
        }
    }
    Ok(())
}

fn extract_tar_archive(
    archive: &[u8],
    local_dir: &Path,
    vault_home_dir: Option<&Path>,
    timeout: Duration,
) -> Result<()> {
    fs::create_dir_all(local_dir)
        .map_err(|e| OpenPassError::Storage(format!("cannot create local_dir: {e}")))?;
    let canon = fs::canonicalize(local_dir)
        .map_err(|e| OpenPassError::Storage(format!("cannot canonicalize local_dir: {e}")))?;
    reject_overlapping_vault_path(&canon, vault_home_dir)?;

    let mut child = Command::new("tar")
        .args([
            "-xzf",
            "-",
            "--no-same-owner",
            "--no-same-permissions",
            "-C",
        ])
        .arg(&canon)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn local 'tar -xzf': {e}")))?;

    let data = archive.to_vec();
    let writer = child.stdin.take().map(|mut p| {
        std::thread::spawn(move || {
            let res = p.write_all(&data);
            drop(p);
            res
        })
    });
    let out = run_child_capped(child, timeout)?;
    if let Some(h) = writer {
        let _ = h.join();
    }
    if out.timed_out || out.exit_code != 0 {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(OpenPassError::Runner(format!(
            "failed to extract downloaded directory archive: {}",
            stderr.trim()
        )));
    }
    Ok(())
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
        let secret = lookup.get(cred_name).ok_or_else(|| {
            OpenPassError::SshNotAllowed(format!(
                "credential '{cred_name}' is not eligible for SSH rendering (personal login passwords require render_targets: [\"*\"] or exact user@host:port; SSH keys can never be rendered)"
            ))
        })?;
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

fn validate_single_line_pw_ref(pw: &str, field: &str) -> Result<()> {
    if pw.is_empty() || pw.len() > 4096 || pw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(OpenPassError::InvalidArgument(format!(
            "{field} must be a single line (1-4096 bytes) with no NUL or newline characters"
        )));
    }
    Ok(())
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
    validate_single_line_pw_ref(pw, "sudo_password")?;
    Ok(Some(pw))
}

#[allow(clippy::too_many_arguments)]
fn prepare_ssh_command(
    ssh_bin: &str,
    entry_name: &str,
    entry_updated_at: u64,
    cfg: &SshConfig,
    primary_secret: &str,
    connect_timeout: u64,
    remote_command: &str,
    pipe_stdin: bool,
    control_dir: Option<&Path>,
    askpass_bin: Option<&Path>,
    temp: &mut TempSshDir,
) -> Result<(Command, Option<AskpassServer>)> {
    let known_hosts_path = match cfg.host_key.as_deref() {
        Some(line) => Some(temp.write_file("known_hosts", format!("{line}\n").as_bytes())?),
        None => cfg.known_hosts.as_deref().map(PathBuf::from),
    };

    let mut cmd = Command::new(ssh_bin);
    let askpass_server = match cfg.auth {
        SshAuthMode::Key => {
            let key_path = temp.write_file("id", primary_secret.as_bytes())?;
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
            None
        }
        SshAuthMode::Password => {
            validate_single_line_pw_ref(primary_secret, "SSH password")?;
            let server = AskpassServer::start(primary_secret, temp, askpass_bin)?;
            cmd.args(["-p", &cfg.port.to_string(), "-F", "/dev/null"])
                .args([
                    "-o",
                    "BatchMode=no",
                    "-o",
                    "PubkeyAuthentication=no",
                    "-o",
                    "PreferredAuthentications=password,keyboard-interactive",
                    "-o",
                    "NumberOfPasswordPrompts=1",
                    "-o",
                    "StrictHostKeyChecking=yes",
                ])
                .env("SSH_ASKPASS", &server.wrapper_path)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", "openpass:0")
                .env(ASKPASS_SOCK_ENV, &server.socket_path);
            Some(server)
        }
    };

    if let Some(path) = &known_hosts_path {
        cmd.args([
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            &format!(
                "UserKnownHostsFile={}",
                quote_ssh_config(&path.display().to_string())
            ),
        ]);
    }
    if let Some(dir) = control_dir {
        let persist = cfg
            .control_persist_secs
            .unwrap_or(DEFAULT_CONTROL_PERSIST_SECS);
        if persist > 0 {
            let sock = control_socket_path(dir, entry_name, entry_updated_at, cfg)?;
            cmd.args([
                "-o",
                "ControlMaster=auto",
                "-o",
                &format!(
                    "ControlPath={}",
                    quote_ssh_config(&sock.display().to_string())
                ),
                "-o",
                &format!("ControlPersist={persist}"),
            ]);
        }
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

    Ok((cmd, askpass_server))
}

fn check_host_key_mismatch(cfg: &SshConfig, exit_code: i32, stderr: &str) -> Result<()> {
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
    let candidate = canonicalize_best_effort(path);
    if candidate.starts_with(&canon_home) {
        return Err(OpenPassError::InvalidArgument(
            "cannot transfer files inside the OpenPass vault directory".into(),
        ));
    }
    Ok(())
}

/// Rejects any directory path that is inside OR contains the OpenPass vault directory.
fn reject_overlapping_vault_path(path: &Path, vault_home_dir: Option<&Path>) -> Result<()> {
    let Some(home) = vault_home_dir else {
        return Ok(());
    };
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let candidate = canonicalize_best_effort(path);
    if candidate.starts_with(&canon_home) || canon_home.starts_with(&candidate) {
        return Err(OpenPassError::InvalidArgument(
            "cannot sync a directory inside or containing the OpenPass vault directory".into(),
        ));
    }
    Ok(())
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if path.exists() {
        return fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    }
    // Walk up until an existing ancestor is found, canonicalize it, and rejoin suffix.
    let mut suffix = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.exists()
            && let Ok(mut base) = fs::canonicalize(parent)
        {
            for comp in suffix.into_iter().rev() {
                base.push(comp);
            }
            return base;
        }
        cur = parent;
    }
    path.to_path_buf()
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

/// Computes a deterministic per-user, per-principal default Kerberos ccache path so
/// different principals sharing the same SSH account never collide.
pub fn default_kerberos_ccache(ssh_user: &str, principal: &str) -> String {
    let mut h = Sha256::new();
    h.update(ssh_user.as_bytes());
    h.update(b"\0");
    h.update(principal.as_bytes());
    let digest = h.finalize();
    let tag: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("/tmp/krb5cc_openpass_{ssh_user}_{tag}")
}

/// Wraps a remote command so a per-principal Kerberos ticket cache (`KRB5CCNAME`) is exported
/// and automatically refreshed (fast `klist -s` + principal verification, then `kinit -R`,
/// then password-piped `kinit -f -r <renewable> <principal>`) before running the inner command.
fn wrap_kerberos_command(
    cfg: &SshConfig,
    krb: &KerberosConfig,
    command: &str,
    has_kinit_password: bool,
    with_sudo: bool,
) -> String {
    let ccache = krb
        .ccache
        .clone()
        .unwrap_or_else(|| default_kerberos_ccache(&cfg.user, &krb.principal));
    let q_ccache = shell_single_quote(&ccache);
    let q_principal = shell_single_quote(&krb.principal);
    let q_renewable = shell_single_quote(&krb.renewable);
    let read_pw = if has_kinit_password {
        "IFS= read -r _op_kpw || _op_kpw='';"
    } else {
        "_op_kpw='';"
    };
    let tail = if with_sudo {
        wrap_sudo_command(command)
    } else {
        format!("sh -c {} </dev/null", shell_single_quote(command))
    };
    // Exact match against the default client principal line of `klist` (both MIT Kerberos
    // `Default principal: ...` and Heimdal `Principal: ...`) so substring or service-ticket
    // matches can never falsely reuse another principal's cache.
    let klist_exact_check = format!(
        "(klist -s 2>/dev/null && klist 2>/dev/null | _OP_KRB_PRINC={q_principal} awk '/^[[:space:]]*(Default principal|Principal):[[:space:]]*/ {{ sub(/^[[:space:]]*(Default principal|Principal):[[:space:]]*/, \"\"); sub(/[[:space:]]*$/, \"\"); if ($0 == ENVIRON[\"_OP_KRB_PRINC\"]) found=1; exit }} END {{ exit(found ? 0 : 1) }}')"
    );
    format!(
        "umask 077; export KRB5CCNAME={q_ccache}; {read_pw} if ! {klist_exact_check}; then if ! (kinit -R 2>/dev/null && {klist_exact_check}); then if [ -n \"$_op_kpw\" ]; then printf '%s\\n' \"$_op_kpw\" | kinit -f -r {q_renewable} {q_principal} >/dev/null || {{ unset _op_kpw; echo 'openpass: kerberos kinit failed' >&2; exit 1; }}; else unset _op_kpw; echo 'openpass: kerberos ticket expired and no kinit password is configured' >&2; exit 1; fi; fi; fi; unset _op_kpw; {tail}"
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

/// Single-use in-memory Unix-socket askpass server that delivers an SSH password ONLY
/// to a kernel-verified descendant of the spawned `ssh` child process, then immediately
/// closes and unlinks the socket.
struct AskpassServer {
    wrapper_path: PathBuf,
    socket_path: PathBuf,
    ssh_pid: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl AskpassServer {
    fn start(password: &str, temp: &mut TempSshDir, askpass_bin: Option<&Path>) -> Result<Self> {
        let exe = match askpass_bin {
            Some(p) => p.to_path_buf(),
            None => std::env::current_exe().map_err(|e| {
                OpenPassError::Runner(format!("cannot locate openpass binary for askpass: {e}"))
            })?,
        };
        let wrapper_script = format!(
            "#!/bin/sh\nexec {} __askpass\n",
            shell_single_quote(&exe.display().to_string())
        );
        let wrapper_path = temp.write_executable("askpass", wrapper_script.as_bytes())?;

        let sock_candidate = temp.dir.join("ap.sock");
        let socket_path = if sock_candidate.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
            sock_candidate
        } else {
            PathBuf::from(format!("/tmp/op-ap-{:016x}.sock", random_u128() as u64))
        };
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| OpenPassError::Runner(format!("cannot bind askpass socket: {e}")))?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| OpenPassError::Runner(format!("cannot chmod askpass socket: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| OpenPassError::Runner(format!("askpass set_nonblocking failed: {e}")))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let ssh_pid = Arc::new(AtomicU32::new(0));
        let ssh_pid_bg = Arc::clone(&ssh_pid);
        let sock_bg = socket_path.clone();
        let secret_payload = Zeroizing::new(format!("{password}\n"));
        let expected_euid = unsafe { libc::geteuid() };

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // Wait briefly for `set_ssh_pid` right after `cmd.spawn()` completes.
                        let mut expected_pid = ssh_pid_bg.load(Ordering::Acquire);
                        let wait_start = Instant::now();
                        while expected_pid == 0 && wait_start.elapsed() < Duration::from_millis(200)
                        {
                            std::thread::sleep(Duration::from_millis(2));
                            expected_pid = ssh_pid_bg.load(Ordering::Acquire);
                        }
                        if expected_pid != 0
                            && peer_is_authorized_askpass(&stream, expected_euid, expected_pid)
                        {
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.write_all(secret_payload.as_bytes());
                            let _ = stream.flush();
                            // Single-shot: immediately tear down the socket after authentication!
                            let _ = fs::remove_file(&sock_bg);
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            let _ = fs::remove_file(&sock_bg);
        });

        Ok(Self {
            wrapper_path,
            socket_path,
            ssh_pid,
            stop,
            handle: Some(handle),
        })
    }

    fn set_ssh_pid(&self, pid: u32) {
        self.ssh_pid.store(pid, Ordering::Release);
    }
}

impl Drop for AskpassServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(target_os = "macos")]
fn peer_is_authorized_askpass(
    stream: &UnixStream,
    expected_euid: libc::uid_t,
    expected_ssh_pid: u32,
) -> bool {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 || euid != expected_euid {
        return false;
    }
    let mut peer_pid: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut peer_pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    };
    if rc != 0 || peer_pid <= 0 {
        return false;
    }
    pid_has_ancestor(peer_pid, expected_ssh_pid as libc::pid_t)
}

#[cfg(target_os = "macos")]
fn pid_has_ancestor(mut pid: libc::pid_t, target_ancestor: libc::pid_t) -> bool {
    for _ in 0..6 {
        if pid == target_ancestor {
            return true;
        }
        if pid <= 1 {
            return false;
        }
        let Some(ppid) = parent_pid_of(pid) else {
            return false;
        };
        if ppid == pid {
            return false;
        }
        pid = ppid;
    }
    false
}

#[cfg(target_os = "macos")]
fn parent_pid_of(pid: libc::pid_t) -> Option<libc::pid_t> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size,
        )
    };
    if rc == size {
        Some(info.pbi_ppid as libc::pid_t)
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
fn peer_is_authorized_askpass(
    _stream: &UnixStream,
    _expected_euid: libc::uid_t,
    _expected_ssh_pid: u32,
) -> bool {
    true
}

fn wipe_and_remove_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
        && let Ok(mut file) = OpenOptions::new().write(true).open(path)
    {
        let _ = file.write_all(&vec![0u8; meta.len() as usize]);
        let _ = file.sync_all();
    }
    let _ = fs::remove_file(path);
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
        self.write_file_mode(stem, contents, 0o600)
    }

    fn write_executable(&mut self, stem: &str, contents: &[u8]) -> Result<PathBuf> {
        self.write_file_mode(stem, contents, 0o700)
    }

    fn write_file_mode(&mut self, stem: &str, contents: &[u8], mode: u32) -> Result<PathBuf> {
        let path = self
            .dir
            .join(format!("{stem}-{:016x}", random_u128() as u64));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode)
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
            wipe_and_remove_file(&path);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn random_u128() -> u128 {
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    u128::from_ne_bytes(buf)
}
