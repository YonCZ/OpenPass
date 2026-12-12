use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::http::{
    HttpRequestInput, HttpResponseOutput, execute_credential_http, execute_one_time_http,
};
use crate::presets::{ServicePreset, builtin_presets, find_preset, validate_header_map};
use crate::reveal::{NativeMacOsRevealer, RevealOutput, SecretRevealer};
use crate::runner::{RunCliInput, RunCliOutput, execute_credential_cli, execute_one_time_cli};
use crate::secret_file::{read_and_delete_field_file, read_and_delete_secret_file};
use crate::ssh::{SshExecInput, execute_credential_ssh};
use crate::vault::{
    CredentialSummary, SaveCredentialInput, SshConfig, UpdateCredentialInput, VaultManager,
    validate_sudo_password,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusOutput {
    pub running: bool,
    pub pid: u32,
    pub vault_path: String,
    pub credential_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveFromFilesRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub name_file: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub description_file: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub username_file: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub url_file: Option<String>,
    pub secret_file: String,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub env_var: Option<String>,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
    #[serde(default)]
    pub allowed_clis: Option<Vec<String>>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub sudo_password_file: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCredentialRequest {
    pub name: String,
    #[serde(default)]
    pub new_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub extra_env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub sudo_password_file: Option<String>,
    #[serde(default)]
    pub clear_sudo_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyRequest {
    /// Saved credential name (mutually exclusive with `one_time_secret_file`).
    #[serde(default)]
    pub credential: Option<String>,
    /// One-time secret file from T3 `request_secret(delivery: "file")`.
    #[serde(default)]
    pub one_time_secret_file: Option<String>,
    /// Required for one-time mode unless `preset` supplies an origin.
    #[serde(default)]
    pub origin: Option<String>,
    /// Optional preset for one-time mode (supplies default origin & auth headers).
    #[serde(default)]
    pub preset: Option<String>,
    /// Optional auth header template for one-time mode (default: `Authorization: Bearer {{secret}}`).
    #[serde(default)]
    pub auth_headers: Option<BTreeMap<String, String>>,
    pub url_or_path: String,
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

fn default_get() -> String {
    "GET".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliProxyRequest {
    /// Saved credential name (mutually exclusive with `one_time_secret_file`).
    #[serde(default)]
    pub credential: Option<String>,
    /// One-time secret file from T3 `request_secret(delivery: "file")`.
    #[serde(default)]
    pub one_time_secret_file: Option<String>,
    /// Env var name for one-time mode (or inferred from `preset`).
    #[serde(default)]
    pub env_var: Option<String>,
    /// Optional preset for one-time mode.
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
    pub binary: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshExecRequest {
    pub credential: String,
    pub command: String,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub one_time_sudo_file: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Core OpenPass broker service. Holds no plaintext-getter APIs.
pub struct Broker {
    vault: Mutex<VaultManager>,
    revealer: Box<dyn SecretRevealer>,
}

impl Broker {
    pub fn new(vault: VaultManager) -> Self {
        Self::with_revealer(vault, Box::new(NativeMacOsRevealer))
    }

    pub fn with_revealer(vault: VaultManager, revealer: Box<dyn SecretRevealer>) -> Self {
        Self {
            vault: Mutex::new(vault),
            revealer,
        }
    }

    pub fn status(&self) -> Result<StatusOutput> {
        let mgr = self
            .vault
            .lock()
            .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
        let count = mgr.list(None, None)?.len();
        Ok(StatusOutput {
            running: true,
            pid: std::process::id(),
            vault_path: mgr.vault_path().display().to_string(),
            credential_count: count,
        })
    }

    pub fn presets(&self) -> Vec<ServicePreset> {
        builtin_presets()
    }

    pub fn list(&self, tag: Option<&str>, query: Option<&str>) -> Result<Vec<CredentialSummary>> {
        let mgr = self
            .vault
            .lock()
            .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
        mgr.list(tag, query)
    }

    /// Reads secret (and optional name/description) from temporary files,
    /// guarantees deletion of all temp files even on error, authenticates owner,
    /// and saves encrypted to the vault.
    pub fn save_from_files(&self, req: SaveFromFilesRequest) -> Result<CredentialSummary> {
        // Always read & delete all supplied temp files up front so none are left behind
        let name_from_file = match req.name_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_field_file(Path::new(p))),
            _ => None,
        };
        let desc_from_file = match req.description_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_field_file(Path::new(p))),
            _ => None,
        };
        let user_from_file = match req.username_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_field_file(Path::new(p))),
            _ => None,
        };
        let url_from_file = match req.url_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_field_file(Path::new(p))),
            _ => None,
        };
        let secret_res = read_and_delete_secret_file(Path::new(&req.secret_file));
        let sudo_from_file = match req.sudo_password_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_secret_file(Path::new(p))),
            _ => None,
        };

        let name = match name_from_file {
            Some(res) => res?,
            None => req.name.unwrap_or_default(),
        };
        let description = match desc_from_file {
            Some(res) => res?,
            None => req.description.unwrap_or_default(),
        };
        let username = match user_from_file {
            Some(res) => Some(res?),
            None => req.username,
        };
        let url = match url_from_file {
            Some(res) => Some(res?),
            None => req.url,
        };
        let secret = secret_res?;
        let sudo_password = match sudo_from_file {
            Some(res) => Some(res?),
            None => None,
        };

        let input = SaveCredentialInput {
            name,
            description,
            username,
            url,
            preset: req.preset,
            tags: req.tags,
            origins: req.origins,
            headers: req.headers,
            env_var: req.env_var,
            extra_env: req.extra_env,
            allowed_clis: req.allowed_clis,
            ssh: req.ssh,
            sudo_password,
            secret,
            overwrite: req.overwrite,
        };
        let mgr = self
            .vault
            .lock()
            .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
        mgr.save_credential(input)
    }

    /// Direct save for interactive CLI `openpass add`.
    pub fn save_direct(&self, input: SaveCredentialInput) -> Result<CredentialSummary> {
        let mgr = self
            .vault
            .lock()
            .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
        mgr.save_credential(input)
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        let mgr = self
            .vault
            .lock()
            .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
        mgr.delete_credential(name)
    }

    /// Renames or edits metadata (and optional SSH sudo password) on an existing
    /// credential without exposing its secret. Always requires owner authentication.
    pub fn update(&self, req: UpdateCredentialRequest) -> Result<CredentialSummary> {
        let sudo_from_file = match req.sudo_password_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_secret_file(Path::new(p))),
            _ => None,
        };
        if sudo_from_file.is_some() && req.clear_sudo_password {
            return Err(OpenPassError::InvalidArgument(
                "specify either 'sudo_password_file' or 'clear_sudo_password', not both".into(),
            ));
        }
        let sudo_password = match sudo_from_file {
            Some(res) => Some(Some(res?)),
            None if req.clear_sudo_password => Some(None),
            None => None,
        };
        let input = UpdateCredentialInput {
            name: req.name,
            new_name: req.new_name,
            description: req.description,
            username: req.username,
            tags: req.tags,
            extra_env: req.extra_env,
            ssh: req.ssh,
            sudo_password,
        };
        let mgr = self
            .vault
            .lock()
            .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
        mgr.update_credential(input)
    }

    /// Triggers Touch ID and opens a local native reveal window directly on the user's screen.
    /// Never returns the secret value to the caller.
    pub fn reveal(&self, name: &str) -> Result<RevealOutput> {
        let entry = {
            let mgr = self
                .vault
                .lock()
                .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
            mgr.reveal_credential(name)?
        };
        self.revealer.reveal(&entry)
    }

    pub fn http_request(&self, req: HttpProxyRequest) -> Result<HttpResponseOutput> {
        let http_in = HttpRequestInput {
            url_or_path: req.url_or_path,
            method: req.method,
            headers: req.headers,
            body: req.body,
        };

        match (req.credential, req.one_time_secret_file) {
            (Some(cred_name), None) => {
                // Release vault mutex before performing network I/O!
                let (entry, all_secrets) = {
                    let mgr = self
                        .vault
                        .lock()
                        .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
                    mgr.get_with_all_secrets(&cred_name)?
                };
                execute_credential_http(&entry, &http_in, &all_secrets)
            }
            (None, Some(secret_file)) => {
                let secret: Zeroizing<String> =
                    read_and_delete_secret_file(Path::new(&secret_file))?;
                let preset_spec = match req.preset.as_deref() {
                    Some(p) if !p.trim().is_empty() => Some(find_preset(p).ok_or_else(|| {
                        OpenPassError::InvalidArgument(format!("unknown preset '{p}'"))
                    })?),
                    _ => None,
                };
                let origin = req
                    .origin
                    .or_else(|| {
                        preset_spec
                            .as_ref()
                            .and_then(|p| p.origins.first().cloned())
                    })
                    .ok_or_else(|| {
                        OpenPassError::InvalidArgument(
                            "one-time HTTP request requires 'origin' (e.g. 'https://api.cloudflare.com') or a preset with a default origin".into(),
                        )
                    })?;
                let auth_headers = req
                    .auth_headers
                    .or_else(|| preset_spec.as_ref().map(|p| p.headers.clone()))
                    .unwrap_or_else(|| {
                        BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())])
                    });
                validate_header_map(&auth_headers)?;
                let all_secrets = {
                    let mgr = self
                        .vault
                        .lock()
                        .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
                    mgr.all_secrets_for_scrubbing().unwrap_or_default()
                };
                execute_one_time_http(&origin, &auth_headers, &secret, &http_in, &all_secrets)
            }
            (Some(_), Some(_)) => Err(OpenPassError::InvalidArgument(
                "specify either 'credential' or 'one_time_secret_file', not both".into(),
            )),
            (None, None) => Err(OpenPassError::InvalidArgument(
                "specify either 'credential' or 'one_time_secret_file'".into(),
            )),
        }
    }

    /// Runs a remote command over SSH with the credential's private key,
    /// optionally using `sudo` with the saved or one-time sudo password.
    /// The vault mutex is released before any network I/O.
    pub fn ssh_exec(&self, req: SshExecRequest) -> Result<RunCliOutput> {
        // Always read & delete one-time sudo file up front so it is never left behind.
        let one_time_sudo_res = match req.one_time_sudo_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_secret_file(Path::new(p))),
            _ => None,
        };
        let one_time_sudo = match one_time_sudo_res {
            Some(res) => Some(validate_sudo_password(res?)?),
            None => None,
        };

        let (entry, all_secrets) = {
            let mgr = self
                .vault
                .lock()
                .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
            mgr.get_with_all_secrets(&req.credential)?
        };
        let input = SshExecInput {
            command: req.command,
            sudo: req.sudo || one_time_sudo.is_some(),
            timeout_secs: req.timeout_secs,
        };
        execute_credential_ssh(
            &entry,
            &input,
            one_time_sudo.as_deref().map(String::as_str),
            &all_secrets,
        )
    }

    pub fn run_cli(&self, req: CliProxyRequest) -> Result<RunCliOutput> {
        let cli_in = RunCliInput {
            binary: req.binary,
            args: req.args,
            cwd: req.cwd,
            timeout_secs: req.timeout_secs,
        };

        match (req.credential, req.one_time_secret_file) {
            (Some(cred_name), None) => {
                let (entry, all_secrets) = {
                    let mgr = self
                        .vault
                        .lock()
                        .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
                    mgr.get_with_all_secrets(&cred_name)?
                };
                execute_credential_cli(&entry, &cli_in, &all_secrets)
            }
            (None, Some(secret_file)) => {
                let secret: Zeroizing<String> =
                    read_and_delete_secret_file(Path::new(&secret_file))?;
                let preset_spec = match req.preset.as_deref() {
                    Some(p) if !p.trim().is_empty() => Some(find_preset(p).ok_or_else(|| {
                        OpenPassError::InvalidArgument(format!("unknown preset '{p}'"))
                    })?),
                    _ => None,
                };
                let env_var = req
                    .env_var
                    .or_else(|| preset_spec.as_ref().and_then(|p| p.env_var.clone()))
                    .ok_or_else(|| {
                        OpenPassError::InvalidArgument(
                            "one-time CLI run requires 'env_var' or a preset with a default env_var".into(),
                        )
                    })?;
                let all_secrets = {
                    let mgr = self
                        .vault
                        .lock()
                        .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
                    mgr.all_secrets_for_scrubbing().unwrap_or_default()
                };
                execute_one_time_cli(&env_var, &secret, &req.extra_env, &cli_in, &all_secrets)
            }
            (Some(_), Some(_)) => Err(OpenPassError::InvalidArgument(
                "specify either 'credential' or 'one_time_secret_file', not both".into(),
            )),
            (None, None) => Err(OpenPassError::InvalidArgument(
                "specify either 'credential' or 'one_time_secret_file'".into(),
            )),
        }
    }
}
