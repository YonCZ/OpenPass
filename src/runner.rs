use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::presets::{validate_cli_name, validate_env_var_name};
use crate::scrub::scrub_text;
use crate::vault::CredentialEntry;

pub(crate) const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 60;
const MAX_TIMEOUT_SECS: u64 = 300;

pub(crate) struct ChildOutput {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
}

/// Drains stdout/stderr with a 1 MiB cap and waits for the child, killing it
/// once `timeout` elapses.
pub(crate) fn run_child_capped(mut child: Child, timeout: Duration) -> Result<ChildOutput> {
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| OpenPassError::Runner("missing stdout pipe".into()))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| OpenPassError::Runner("missing stderr pipe".into()))?;

    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Zeroizing::new(Vec::new());
        let _ = stdout_pipe
            .by_ref()
            .take(MAX_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut buf);
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Zeroizing::new(Vec::new());
        let _ = stderr_pipe
            .by_ref()
            .take(MAX_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut buf);
        buf
    });

    let start = Instant::now();
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break -1;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(OpenPassError::Runner(format!("wait failed: {e}")));
            }
        }
    };

    let stdout = stdout_thread
        .join()
        .unwrap_or_else(|_| Zeroizing::new(Vec::new()));
    let stderr = stderr_thread
        .join()
        .unwrap_or_else(|_| Zeroizing::new(Vec::new()));

    Ok(ChildOutput {
        exit_code,
        timed_out,
        stdout,
        stderr,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunCliInput {
    pub binary: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunCliOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Runs an allowlisted CLI binary (e.g. `wrangler`, `supabase`, `gh`) with the
/// credential's secret injected into the child process's environment and all
/// stdout/stderr scrubbed of secrets.
pub fn execute_credential_cli(
    entry: &CredentialEntry,
    input: &RunCliInput,
    extra_secrets_to_scrub: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    let bin = validate_cli_name(&input.binary)?;
    if !entry.allowed_clis.iter().any(|allowed| allowed == &bin) {
        return Err(OpenPassError::CliNotAllowed(format!(
            "binary '{}' is not in allowed_clis {:?} for credential '{}'",
            bin, entry.allowed_clis, entry.name
        )));
    }
    let env_var = entry.env_var.as_deref().ok_or_else(|| {
        OpenPassError::CliNotAllowed(format!(
            "credential '{}' has no env_var configured for CLI execution",
            entry.name
        ))
    })?;
    execute_cli_inner(
        &bin,
        &input.args,
        input.cwd.as_deref(),
        input.timeout_secs,
        env_var,
        entry.secret.as_str(),
        &entry.extra_env,
        extra_secrets_to_scrub,
    )
}

/// Runs an allowlisted CLI binary once with a one-time secret (never saved to vault).
pub fn execute_one_time_cli(
    env_var: &str,
    secret: &str,
    extra_env: &BTreeMap<String, String>,
    input: &RunCliInput,
    extra_secrets_to_scrub: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    let bin = validate_cli_name(&input.binary)?;
    let env_var = validate_env_var_name(env_var)?;
    execute_cli_inner(
        &bin,
        &input.args,
        input.cwd.as_deref(),
        input.timeout_secs,
        &env_var,
        secret,
        extra_env,
        extra_secrets_to_scrub,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_cli_inner(
    bin: &str,
    args: &[String],
    cwd: Option<&str>,
    timeout_secs: Option<u64>,
    env_var: &str,
    secret: &str,
    extra_env: &BTreeMap<String, String>,
    extra_secrets_to_scrub: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    if args.len() > 128 {
        return Err(OpenPassError::InvalidArgument(
            "too many CLI arguments".into(),
        ));
    }
    for a in args {
        if a.bytes().any(|b| b == 0) || a.len() > 32 * 1024 {
            return Err(OpenPassError::InvalidArgument(
                "invalid CLI argument".into(),
            ));
        }
    }

    let timeout = Duration::from_secs(
        timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS),
    );

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env(env_var, secret);

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    if let Some(dir) = cwd {
        let p = Path::new(dir);
        if !p.is_dir() {
            return Err(OpenPassError::InvalidArgument(format!(
                "working directory does not exist: '{dir}'"
            )));
        }
        cmd.current_dir(p);
    }

    let child = cmd
        .spawn()
        .map_err(|e| OpenPassError::Runner(format!("failed to spawn '{bin}': {e}")))?;

    let output = run_child_capped(child, timeout)?;

    let mut scrub_pool: Vec<&str> = Vec::with_capacity(extra_secrets_to_scrub.len() + 1);
    scrub_pool.push(secret);
    for s in extra_secrets_to_scrub {
        scrub_pool.push(s.as_str());
    }

    let stdout = scrub_text(&output.stdout, &scrub_pool, MAX_OUTPUT_BYTES);
    let stderr = scrub_text(&output.stderr, &scrub_pool, MAX_OUTPUT_BYTES);

    Ok(RunCliOutput {
        exit_code: output.exit_code,
        stdout,
        stderr,
        timed_out: output.timed_out,
    })
}
