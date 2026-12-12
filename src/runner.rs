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
pub(crate) fn run_child_capped(child: Child, timeout: Duration) -> Result<ChildOutput> {
    run_child_with_caps(child, timeout, MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES)
}

/// Drains stdout/stderr with explicit per-stream byte caps and waits for the child,
/// killing it once `timeout` elapses.
pub(crate) fn run_child_with_caps(
    mut child: Child,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<ChildOutput> {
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
        stdout_pipe
            .by_ref()
            .take(max_stdout_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .map(|_| buf)
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Zeroizing::new(Vec::new());
        stderr_pipe
            .by_ref()
            .take(max_stderr_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .map(|_| buf)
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
        .map_err(|_| OpenPassError::Runner("output reader stopped".into()))?
        .map_err(|e| OpenPassError::Runner(format!("failed to read output: {e}")))?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| OpenPassError::Runner("output reader stopped".into()))?
        .map_err(|e| OpenPassError::Runner(format!("failed to read output: {e}")))?;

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
    execute_credentials_cli(std::slice::from_ref(entry), input, extra_secrets_to_scrub)
}

/// Runs an allowlisted CLI binary with multiple vault credentials injected into its
/// environment. Every selected credential must allow the binary and use a distinct env var.
pub fn execute_credentials_cli(
    entries: &[CredentialEntry],
    input: &RunCliInput,
    extra_secrets_to_scrub: &[Zeroizing<String>],
) -> Result<RunCliOutput> {
    if entries.is_empty() {
        return Err(OpenPassError::InvalidArgument(
            "at least one credential is required".into(),
        ));
    }
    let bin = validate_cli_name(&input.binary)?;

    let mut secret_envs: Vec<(&str, &str)> = Vec::with_capacity(entries.len());
    let mut merged_extra: BTreeMap<String, String> = BTreeMap::new();

    for entry in entries {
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
        if secret_envs.iter().any(|(k, _)| *k == env_var) {
            return Err(OpenPassError::InvalidArgument(format!(
                "conflicting env_var '{env_var}' across selected credentials"
            )));
        }
        secret_envs.push((env_var, entry.secret.as_str()));
        for (k, v) in &entry.extra_env {
            if let Some(prev) = merged_extra.get(k)
                && prev != v
            {
                return Err(OpenPassError::InvalidArgument(format!(
                    "conflicting extra_env '{k}' across selected credentials"
                )));
            }
            merged_extra.insert(k.clone(), v.clone());
        }
    }

    for (secret_var, _) in &secret_envs {
        if merged_extra.contains_key(*secret_var) {
            return Err(OpenPassError::InvalidArgument(format!(
                "extra_env conflicts with secret env_var '{secret_var}'"
            )));
        }
    }

    execute_cli_inner(
        &bin,
        &input.args,
        input.cwd.as_deref(),
        input.timeout_secs,
        &secret_envs,
        &merged_extra,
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
        &[(env_var.as_str(), secret)],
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
    secret_envs: &[(&str, &str)],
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
        .stderr(Stdio::piped());

    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    for (k, v) in secret_envs {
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

    let mut scrub_pool: Vec<&str> =
        Vec::with_capacity(extra_secrets_to_scrub.len() + secret_envs.len());
    for (_, secret) in secret_envs {
        scrub_pool.push(secret);
    }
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
