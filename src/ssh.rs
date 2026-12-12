use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::runner::{MAX_OUTPUT_BYTES, RunCliOutput, run_child_capped};
use crate::scrub::scrub_text;
use crate::vault::CredentialEntry;

const MAX_COMMAND_BYTES: usize = 8192;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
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
        if pw.is_empty() || pw.len() > 4096 || pw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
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
