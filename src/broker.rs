use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::http::{
    HttpRequestInput, HttpResponseOutput, execute_credential_http, execute_one_time_http,
};
use crate::presets::{
    ServicePreset, builtin_presets, find_preset, validate_header_map, validate_query_param_map,
};
use crate::reveal::{NativeMacOsRevealer, RevealOutput, SecretRevealer};
use crate::runner::{
    RunCliInput, RunCliOutput, execute_credential_cli, execute_credentials_cli,
    execute_one_time_cli,
};
use crate::secret_file::{read_and_delete_field_file, read_and_delete_secret_file};
use crate::ssh::{
    SshDownloadInput, SshExecInput, SshTransferOutput, SshUploadInput, execute_credential_ssh,
    execute_credential_ssh_download, execute_credential_ssh_upload,
};
use crate::vault::{
    CredentialSummary, SaveCredentialInput, SshConfig, UpdateCredentialInput, VaultManager,
    validate_sudo_password,
};

const PENDING_SAVE_TTL: Duration = Duration::from_secs(120);
const MAX_PENDING_SAVES: usize = 4;

fn deserialize_string_map_lenient<'de, D>(
    d: D,
) -> std::result::Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(d)?;
    parse_string_map_value(val).map_err(serde::de::Error::custom)
}

fn deserialize_opt_string_map_lenient<'de, D>(
    d: D,
) -> std::result::Result<Option<BTreeMap<String, String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<serde_json::Value>::deserialize(d)?;
    match opt {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(val) => parse_string_map_value(val)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn parse_string_map_value(
    val: serde_json::Value,
) -> std::result::Result<BTreeMap<String, String>, String> {
    let val = match val {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(BTreeMap::new());
            }
            serde_json::from_str::<serde_json::Value>(trimmed)
                .map_err(|e| format!("expected object or JSON-encoded object string: {e}"))?
        }
        other => other,
    };
    serde_json::from_value::<BTreeMap<String, String>>(val)
        .map_err(|e| format!("expected map of string keys to string values: {e}"))
}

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
    #[serde(default)]
    pub secret_file: Option<String>,
    /// One-time token returned after a retriable save error (e.g. duplicate name)
    /// so the caller can retry without asking the user to re-enter the secret.
    #[serde(default)]
    pub retry_token: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub origins: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_string_map_lenient")]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "deserialize_opt_string_map_lenient")]
    pub query_params: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub env_var: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_map_lenient")]
    pub extra_env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub allowed_clis: Option<Vec<String>>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub render_targets: Option<Vec<String>>,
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
    #[serde(default, deserialize_with = "deserialize_opt_string_map_lenient")]
    pub extra_env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub render_targets: Option<Vec<String>>,
    #[serde(default)]
    pub sudo_password_file: Option<String>,
    #[serde(default)]
    pub clear_sudo_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyRequest {
    /// Saved credential name (mutually exclusive with `one_time_secret_file`).
    #[serde(default, alias = "name")]
    pub credential: Option<String>,
    /// One-time secret file from T3 `request_secret(delivery: "file")`.
    #[serde(default)]
    pub one_time_secret_file: Option<String>,
    /// Required for one-time mode unless `preset` supplies an origin.
    #[serde(default)]
    pub origin: Option<String>,
    /// Optional preset for one-time mode (supplies default origin & auth headers/query_params).
    #[serde(default)]
    pub preset: Option<String>,
    /// Optional auth header template for one-time mode (default: `Authorization: Bearer {{secret}}`).
    #[serde(default, deserialize_with = "deserialize_opt_string_map_lenient")]
    pub auth_headers: Option<BTreeMap<String, String>>,
    /// Optional auth query-parameter templates for one-time mode (e.g. `{"key": "{{secret}}"}`).
    #[serde(default, deserialize_with = "deserialize_opt_string_map_lenient")]
    pub auth_query_params: Option<BTreeMap<String, String>>,
    pub url_or_path: String,
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default, deserialize_with = "deserialize_string_map_lenient")]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

fn default_get() -> String {
    "GET".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliProxyRequest {
    /// Saved credential name (mutually exclusive with `credentials` and `one_time_secret_file`).
    #[serde(default, alias = "name")]
    pub credential: Option<String>,
    /// Multiple saved credential names to inject together into an allowlisted CLI.
    #[serde(default)]
    pub credentials: Vec<String>,
    /// One-time secret file from T3 `request_secret(delivery: "file")`.
    #[serde(default)]
    pub one_time_secret_file: Option<String>,
    /// Env var name for one-time mode (or inferred from `preset`).
    #[serde(default)]
    pub env_var: Option<String>,
    /// Optional preset for one-time mode.
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default, deserialize_with = "deserialize_string_map_lenient")]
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
    #[serde(alias = "name")]
    pub credential: String,
    pub command: String,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub one_time_sudo_file: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshUploadRequest {
    #[serde(alias = "name")]
    pub credential: String,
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
    pub one_time_sudo_file: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshDownloadRequest {
    #[serde(alias = "name")]
    pub credential: String,
    pub remote_path: String,
    pub local_path: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub one_time_sudo_file: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

struct PendingSave {
    input: SaveCredentialInput,
    expires_at: Instant,
}

#[derive(Default)]
struct PendingSaves {
    entries: BTreeMap<String, PendingSave>,
    cleaning: bool,
}

/// Core OpenPass broker service. Holds no plaintext-getter APIs.
pub struct Broker {
    vault: Mutex<VaultManager>,
    revealer: Box<dyn SecretRevealer>,
    pending_saves: Arc<Mutex<PendingSaves>>,
}

impl Broker {
    pub fn new(vault: VaultManager) -> Self {
        Self::with_revealer(vault, Box::new(NativeMacOsRevealer))
    }

    pub fn with_revealer(vault: VaultManager, revealer: Box<dyn SecretRevealer>) -> Self {
        Self {
            vault: Mutex::new(vault),
            revealer,
            pending_saves: Arc::default(),
        }
    }

    fn stash_pending_save(&self, pending: PendingSave) -> Option<String> {
        let mut saves = self.pending_saves.lock().ok()?;
        let now = Instant::now();
        if pending.expires_at <= now {
            return None;
        }
        if !saves.cleaning {
            let weak = Arc::downgrade(&self.pending_saves);
            std::thread::Builder::new()
                .spawn(move || {
                    while let Some(store) = weak.upgrade() {
                        let Ok(mut saves) = store.lock() else { break };
                        let now = Instant::now();
                        saves.entries.retain(|_, v| v.expires_at > now);
                        let Some(next) = saves.entries.values().map(|v| v.expires_at).min() else {
                            saves.cleaning = false;
                            break;
                        };
                        drop(saves);
                        drop(store);
                        std::thread::sleep(next.saturating_duration_since(Instant::now()));
                    }
                })
                .ok()?;
            saves.cleaning = true;
        }
        let map = &mut saves.entries;
        map.retain(|_, v| v.expires_at > now);
        while map.len() >= MAX_PENDING_SAVES {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            } else {
                break;
            }
        }
        let mut raw = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let mut token = String::with_capacity(32);
        for b in raw {
            use std::fmt::Write;
            let _ = write!(&mut token, "{b:02x}");
        }
        map.insert(token.clone(), pending);
        Some(token)
    }

    fn take_pending_save(&self, token: &str) -> Result<PendingSave> {
        let mut map = self
            .pending_saves
            .lock()
            .map_err(|_| OpenPassError::Daemon("pending save lock poisoned".into()))?;
        let now = Instant::now();
        map.entries.retain(|_, v| v.expires_at > now);
        map.entries.remove(token.trim()).ok_or_else(|| {
            OpenPassError::InvalidArgument(
                "retry_token is invalid or expired; request the secret again".into(),
            )
        })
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
        let secret_from_file = match req.secret_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_secret_file(Path::new(p))),
            _ => None,
        };
        let sudo_from_file = match req.sudo_password_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_secret_file(Path::new(p))),
            _ => None,
        };

        let name = name_from_file.transpose()?.or(req.name);
        let description = desc_from_file.transpose()?.or(req.description);
        let username = user_from_file.transpose()?.or(req.username);
        let url = url_from_file.transpose()?.or(req.url);
        let sudo_password = sudo_from_file.transpose()?;
        let mut pending = match (secret_from_file, req.retry_token.as_deref()) {
            (Some(res), None) => PendingSave {
                input: SaveCredentialInput {
                    secret: res?,
                    ..Default::default()
                },
                expires_at: Instant::now() + PENDING_SAVE_TTL,
            },
            (None, Some(tok)) if !tok.trim().is_empty() => self.take_pending_save(tok)?,
            _ => {
                return Err(OpenPassError::InvalidArgument(
                    "specify exactly one of 'secret_file' or 'retry_token'".into(),
                ));
            }
        };
        let prev = pending.input;
        pending.input = SaveCredentialInput {
            name: name.unwrap_or(prev.name),
            description: description.unwrap_or(prev.description),
            username: username.or(prev.username),
            url: url.or(prev.url),
            preset: req.preset.or(prev.preset),
            tags: req.tags.unwrap_or(prev.tags),
            origins: req.origins.unwrap_or(prev.origins),
            headers: req.headers.or(prev.headers),
            query_params: req.query_params.or(prev.query_params),
            render_targets: req.render_targets.unwrap_or(prev.render_targets),
            env_var: req.env_var.or(prev.env_var),
            extra_env: req.extra_env.unwrap_or(prev.extra_env),
            allowed_clis: req.allowed_clis.or(prev.allowed_clis),
            ssh: req.ssh.or(prev.ssh),
            sudo_password: sudo_password.or(prev.sudo_password),
            secret: prev.secret,
            overwrite: req.overwrite,
        };
        match self.save_direct(pending.input.clone()) {
            Err(source @ (OpenPassError::AlreadyExists(_) | OpenPassError::InvalidArgument(_))) => {
                match self.stash_pending_save(pending) {
                    Some(retry_token) => Err(OpenPassError::RetryableSave {
                        source: Box::new(source),
                        retry_token,
                    }),
                    None => Err(source),
                }
            }
            result => result,
        }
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
            render_targets: req.render_targets,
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
    pub fn reveal(&self, name: &str, sudo_password: bool) -> Result<RevealOutput> {
        let entry = {
            let mgr = self
                .vault
                .lock()
                .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
            mgr.reveal_credential(name, sudo_password)?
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
                let auth_query_params = req
                    .auth_query_params
                    .or_else(|| preset_spec.as_ref().map(|p| p.query_params.clone()))
                    .unwrap_or_default();
                validate_query_param_map(&auth_query_params)?;
                let auth_headers = req
                    .auth_headers
                    .or_else(|| preset_spec.as_ref().map(|p| p.headers.clone()))
                    .unwrap_or_else(|| {
                        if !auth_query_params.is_empty() {
                            BTreeMap::new()
                        } else {
                            BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())])
                        }
                    });
                validate_header_map(&auth_headers)?;
                let all_secrets = {
                    let mgr = self
                        .vault
                        .lock()
                        .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
                    mgr.all_secrets_for_scrubbing().unwrap_or_default()
                };
                execute_one_time_http(
                    &origin,
                    &auth_headers,
                    &auth_query_params,
                    &secret,
                    &http_in,
                    &all_secrets,
                )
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

    /// Uploads a local file or inline content to a remote host over SSH, optionally
    /// rendering `{{cred:Name}}` placeholders from the vault and installing with `sudo`.
    pub fn ssh_upload(&self, req: SshUploadRequest) -> Result<SshTransferOutput> {
        let one_time_sudo_res = match req.one_time_sudo_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_secret_file(Path::new(p))),
            _ => None,
        };
        let one_time_sudo = match one_time_sudo_res {
            Some(res) => Some(validate_sudo_password(res?)?),
            None => None,
        };

        let (entry, lookup, all_secrets, home_dir) = {
            let mgr = self
                .vault
                .lock()
                .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
            let (entry, lookup, all_secrets) = mgr.get_with_secret_lookup(&req.credential)?;
            (entry, lookup, all_secrets, mgr.home_dir().to_path_buf())
        };
        let input = SshUploadInput {
            remote_path: req.remote_path,
            local_path: req.local_path,
            content: req.content,
            render_secrets: req.render_secrets,
            mode: req.mode,
            sudo: req.sudo || one_time_sudo.is_some(),
            timeout_secs: req.timeout_secs,
        };
        execute_credential_ssh_upload(
            &entry,
            &input,
            one_time_sudo.as_deref().map(String::as_str),
            &lookup,
            &all_secrets,
            Some(&home_dir),
        )
    }

    /// Downloads a remote file from a host over SSH to a local path, optionally using `sudo`.
    pub fn ssh_download(&self, req: SshDownloadRequest) -> Result<SshTransferOutput> {
        let one_time_sudo_res = match req.one_time_sudo_file.as_deref() {
            Some(p) if !p.is_empty() => Some(read_and_delete_secret_file(Path::new(p))),
            _ => None,
        };
        let one_time_sudo = match one_time_sudo_res {
            Some(res) => Some(validate_sudo_password(res?)?),
            None => None,
        };

        let (entry, all_secrets, home_dir) = {
            let mgr = self
                .vault
                .lock()
                .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
            let (entry, all_secrets) = mgr.get_with_all_secrets(&req.credential)?;
            (entry, all_secrets, mgr.home_dir().to_path_buf())
        };
        let input = SshDownloadInput {
            overwrite: req.overwrite,
            remote_path: req.remote_path,
            local_path: req.local_path,
            sudo: req.sudo || one_time_sudo.is_some(),
            timeout_secs: req.timeout_secs,
        };
        execute_credential_ssh_download(
            &entry,
            &input,
            one_time_sudo.as_deref().map(String::as_str),
            &all_secrets,
            Some(&home_dir),
        )
    }

    pub fn run_cli(&self, req: CliProxyRequest) -> Result<RunCliOutput> {
        let cli_in = RunCliInput {
            binary: req.binary,
            args: req.args,
            cwd: req.cwd,
            timeout_secs: req.timeout_secs,
        };

        let has_single = req.credential.is_some();
        let has_multi = !req.credentials.is_empty();
        let has_one_time = req.one_time_secret_file.is_some();
        let mode_count =
            usize::from(has_single) + usize::from(has_multi) + usize::from(has_one_time);
        if mode_count > 1 {
            if let Some(ref p) = req.one_time_secret_file {
                let _ = read_and_delete_secret_file(Path::new(p));
            }
            return Err(OpenPassError::InvalidArgument(
                "specify exactly one of 'credential', 'credentials', or 'one_time_secret_file'"
                    .into(),
            ));
        }

        if let Some(cred_name) = req.credential {
            let (entry, all_secrets) = {
                let mgr = self
                    .vault
                    .lock()
                    .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
                mgr.get_with_all_secrets(&cred_name)?
            };
            execute_credential_cli(&entry, &cli_in, &all_secrets)
        } else if !req.credentials.is_empty() {
            let (entries, all_secrets) = {
                let mgr = self
                    .vault
                    .lock()
                    .map_err(|_| OpenPassError::Daemon("lock poisoned".into()))?;
                mgr.get_many_with_all_secrets(&req.credentials)?
            };
            execute_credentials_cli(&entries, &cli_in, &all_secrets)
        } else if let Some(secret_file) = req.one_time_secret_file {
            let secret: Zeroizing<String> = read_and_delete_secret_file(Path::new(&secret_file))?;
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
                        "one-time CLI run requires 'env_var' or a preset with a default env_var"
                            .into(),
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
        } else {
            Err(OpenPassError::InvalidArgument(
                "specify one of 'credential', 'credentials', or 'one_time_secret_file'".into(),
            ))
        }
    }
}
