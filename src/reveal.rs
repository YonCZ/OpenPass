use std::io::{Read, Write};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::vault::CredentialEntry;

#[derive(Serialize, Deserialize)]
struct RevealPayload {
    name: String,
    description: String,
    username: Option<String>,
    url: Option<String>,
    secret: String,
}

/// Non-secret confirmation returned to agents after launching the local reveal window.
/// Structurally contains NO secret value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevealOutput {
    pub shown_to_user: bool,
    pub name: String,
    pub username: Option<String>,
    pub url: Option<String>,
}

/// Abstraction for presenting a secret locally on the user's screen (never to agents).
pub trait SecretRevealer: Send + Sync {
    fn reveal(&self, entry: &CredentialEntry) -> Result<RevealOutput>;
}

/// Production macOS revealer: spawns a short-lived `openpass reveal-ui` helper process
/// on its own main thread and sends the secret exclusively over a private anonymous stdin pipe.
pub struct NativeMacOsRevealer;

impl SecretRevealer for NativeMacOsRevealer {
    fn reveal(&self, entry: &CredentialEntry) -> Result<RevealOutput> {
        let exe = std::env::current_exe()
            .map_err(|e| OpenPassError::Daemon(format!("cannot locate openpass binary: {e}")))?;

        let payload = RevealPayload {
            name: entry.name.clone(),
            description: entry.description.clone(),
            username: resolve_display_username(entry),
            url: entry.url.clone(),
            secret: entry.secret.to_string(),
        };
        let encoded =
            Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| {
                OpenPassError::Daemon(format!("encode reveal payload failed: {e}"))
            })?);

        let mut child = Command::new(exe)
            .arg("reveal-ui")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| OpenPassError::Daemon(format!("failed to launch reveal window: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&encoded).map_err(|e| {
                OpenPassError::Daemon(format!("failed to send reveal payload: {e}"))
            })?;
            let _ = stdin.flush();
        }

        // Return immediately so the agent doesn't hang while the user views the window.
        Ok(RevealOutput {
            shown_to_user: true,
            name: entry.name.clone(),
            username: entry.username.clone(),
            url: entry.url.clone(),
        })
    }
}

/// Entrypoint for the hidden `openpass reveal-ui` helper process.
/// Reads the JSON payload from stdin (never disk/argv/env) and displays the native macOS panel.
pub fn run_reveal_ui_from_stdin() -> Result<()> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(512 * 1024)
        .read_to_end(&mut raw)
        .map_err(|e| OpenPassError::Daemon(format!("failed to read reveal stdin: {e}")))?;

    let payload: RevealPayload = serde_json::from_slice(&raw)
        .map_err(|e| OpenPassError::InvalidArgument(format!("invalid reveal payload: {e}")))?;

    show_native_window(&payload)
}

#[cfg(target_os = "macos")]
fn show_native_window(payload: &RevealPayload) -> Result<()> {
    use std::ffi::{CString, c_char};

    unsafe extern "C" {
        fn openpass_show_reveal_window(
            name: *const c_char,
            description: *const c_char,
            username: *const c_char,
            url: *const c_char,
            secret: *const c_char,
        ) -> i32;
    }

    let c_name = CString::new(payload.name.as_str())
        .map_err(|_| OpenPassError::InvalidArgument("invalid name".into()))?;
    let c_desc = CString::new(payload.description.as_str())
        .map_err(|_| OpenPassError::InvalidArgument("invalid description".into()))?;
    let c_user = payload
        .username
        .as_deref()
        .map(CString::new)
        .transpose()
        .map_err(|_| OpenPassError::InvalidArgument("invalid username".into()))?;
    let c_url = payload
        .url
        .as_deref()
        .map(CString::new)
        .transpose()
        .map_err(|_| OpenPassError::InvalidArgument("invalid url".into()))?;
    let c_secret = CString::new(payload.secret.as_str())
        .map_err(|_| OpenPassError::InvalidArgument("invalid secret".into()))?;

    let rc = unsafe {
        openpass_show_reveal_window(
            c_name.as_ptr(),
            c_desc.as_ptr(),
            c_user.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            c_url.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            c_secret.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(OpenPassError::Daemon(format!(
            "reveal window exited with status {rc}"
        )))
    }
}

#[cfg(not(target_os = "macos"))]
fn show_native_window(_payload: &RevealPayload) -> Result<()> {
    Err(OpenPassError::Daemon(
        "native reveal window is currently supported on macOS only".into(),
    ))
}

/// Resolves the best display username/email for the reveal window:
/// prefers explicit `username`, then checks `extra_env` (USERNAME/EMAIL/ACCOUNT),
/// then falls back to extracting an email token from `description` for older entries.
fn resolve_display_username(entry: &CredentialEntry) -> Option<String> {
    if let Some(ref u) = entry.username
        && !u.trim().is_empty()
    {
        return Some(u.trim().to_string());
    }
    for (k, v) in &entry.extra_env {
        let upper = k.to_ascii_uppercase();
        if (upper.contains("USER") || upper.contains("EMAIL") || upper.contains("ACCOUNT"))
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_string());
        }
    }
    for token in entry.description.split_whitespace() {
        let cleaned = token
            .trim_matches(|c: char| matches!(c, '(' | ')' | ',' | '.' | ';' | ':' | '"' | '\''));
        if let Some((local, domain)) = cleaned.split_once('@')
            && !local.is_empty()
            && domain.contains('.')
            && !domain.contains('@')
        {
            return Some(cleaned.to_string());
        }
    }
    None
}

/// Test double that records reveals without opening a GUI window.
#[derive(Default)]
pub struct NoopRevealer;

impl SecretRevealer for NoopRevealer {
    fn reveal(&self, entry: &CredentialEntry) -> Result<RevealOutput> {
        Ok(RevealOutput {
            shown_to_user: true,
            name: entry.name.clone(),
            username: entry.username.clone(),
            url: entry.url.clone(),
        })
    }
}
