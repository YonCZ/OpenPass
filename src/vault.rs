use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::auth::{KeyStore, MASTER_KEY_LEN, OwnerAuthenticator};
use crate::error::{OpenPassError, Result};
use crate::presets::{
    find_preset, normalize_origin, validate_cli_name, validate_credential_name,
    validate_env_var_name, validate_header_map, validate_query_param_map,
};

const VAULT_MAGIC: &[u8; 4] = b"OPV1";
const BACKUP_MAGIC: &[u8; 4] = b"OPB1";
const FORMAT_VERSION: u16 = 1;
const MAX_VAULT_BYTES: usize = 8 * 1024 * 1024;
const MAX_BACKUPS: usize = 10;

fn serialize_zeroizing<S: Serializer>(
    val: &Zeroizing<String>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(val.as_str())
}

fn deserialize_zeroizing<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Zeroizing<String>, D::Error> {
    let raw = String::deserialize(d)?;
    Ok(Zeroizing::new(raw))
}

fn serialize_opt_zeroizing<S: Serializer>(
    val: &Option<Zeroizing<String>>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    match val {
        Some(v) => s.serialize_some(v.as_str()),
        None => s.serialize_none(),
    }
}

fn deserialize_opt_zeroizing<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Zeroizing<String>>, D::Error> {
    let raw = Option::<String>::deserialize(d)?;
    Ok(raw.map(Zeroizing::new))
}

/// SSH target and policy for `openpass_ssh` remote command execution.
/// The private key itself lives in the credential secret, never here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshConfig {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    /// Optional path to a known_hosts file used for host key verification.
    #[serde(default)]
    pub known_hosts: Option<String>,
    /// Optional pinned known_hosts line, e.g. `185.32.162.110 ssh-ed25519 AAAA...`.
    #[serde(default)]
    pub host_key: Option<String>,
    /// Optional command-prefix allowlist; empty allows any remote command.
    #[serde(default)]
    pub allowed_commands: Vec<String>,
}

impl SshConfig {
    pub fn render_target(&self) -> String {
        format!("{}@{}:{}", self.user, self.host, self.port)
    }
}

fn normalize_render_targets(targets: Vec<String>) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for target in targets {
        let trimmed = target.trim();
        if trimmed == "*" {
            return Ok(vec!["*".into()]);
        }
        if trimmed.eq_ignore_ascii_case("none") {
            return Ok(vec!["none".into()]);
        }
        let invalid = || {
            OpenPassError::InvalidArgument(
                "render_targets must contain '*', 'none', or SSH destinations in user@host:port format"
                    .into(),
            )
        };
        let (user, address) = trimmed.split_once('@').ok_or_else(invalid)?;
        let (host, port) = address.rsplit_once(':').ok_or_else(invalid)?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(invalid)?;
        result.push(format!(
            "{}@{}:{port}",
            normalize_ssh_user(user)?,
            normalize_ssh_host(host)?
        ));
    }
    result.sort();
    result.dedup();
    Ok(result)
}

fn is_private_key_secret(secret: &str) -> bool {
    secret
        .lines()
        .any(|line| pem_private_key_footer(line.trim()).is_some())
}

fn validate_render_policy(targets: &[String], ssh: bool, secret: &str) -> Result<()> {
    let allows_any = !targets.is_empty() && targets != ["none"];
    if allows_any && (ssh || is_private_key_secret(secret)) {
        return Err(OpenPassError::InvalidArgument(
            "SSH credentials and private keys cannot be rendered".into(),
        ));
    }
    Ok(())
}

/// Returns true for service/API/CLI/env credentials (eligible for `{{cred:Name}}`
/// rendering by default), and false for personal reveal-only login passwords and SSH keys.
fn is_deployment_credential(entry: &CredentialEntry) -> bool {
    if entry.ssh.is_some()
        || entry.preset.as_deref() == Some("ssh")
        || is_private_key_secret(&entry.secret)
    {
        return false;
    }
    entry.preset.is_some()
        || !entry.origins.is_empty()
        || !entry.allowed_clis.is_empty()
        || entry.env_var.is_some()
        || !entry.query_params.is_empty()
}

fn entry_can_render_to(entry: &CredentialEntry, target: &str) -> bool {
    if entry.ssh.is_some()
        || entry.preset.as_deref() == Some("ssh")
        || is_private_key_secret(&entry.secret)
    {
        return false;
    }
    if entry.render_targets.is_empty() {
        return is_deployment_credential(entry);
    }
    if entry.render_targets.iter().any(|t| t == "none") {
        return false;
    }
    entry.render_targets.iter().any(|t| t == "*" || t == target)
}

fn default_ssh_port() -> u16 {
    22
}

/// Full credential record stored inside the encrypted vault.
/// Never returned directly to MCP clients or CLI stdout.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialEntry {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub query_params: BTreeMap<String, String>,
    #[serde(default)]
    pub render_targets: Vec<String>,
    #[serde(default)]
    pub env_var: Option<String>,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
    #[serde(default)]
    pub allowed_clis: Vec<String>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_zeroizing",
        deserialize_with = "deserialize_opt_zeroizing"
    )]
    pub sudo_password: Option<Zeroizing<String>>,
    #[serde(
        serialize_with = "serialize_zeroizing",
        deserialize_with = "deserialize_zeroizing"
    )]
    pub secret: Zeroizing<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl std::fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("name", &self.name)
            .field("description", &self.description)
            .field("username", &self.username)
            .field("url", &self.url)
            .field("preset", &self.preset)
            .field("tags", &self.tags)
            .field("origins", &self.origins)
            .field("env_var", &self.env_var)
            .field("allowed_clis", &self.allowed_clis)
            .field("ssh", &self.ssh)
            .field("has_sudo_password", &self.sudo_password.is_some())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Non-secret summary returned to agents and CLI listings.
/// Structurally omits the secret value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialSummary {
    pub name: String,
    pub description: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub preset: Option<String>,
    pub tags: Vec<String>,
    pub origins: Vec<String>,
    pub header_names: Vec<String>,
    #[serde(default)]
    pub query_param_names: Vec<String>,
    #[serde(default)]
    pub render_targets: Vec<String>,
    pub env_var: Option<String>,
    pub extra_env: BTreeMap<String, String>,
    pub allowed_clis: Vec<String>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub has_sudo_password: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl From<&CredentialEntry> for CredentialSummary {
    fn from(entry: &CredentialEntry) -> Self {
        Self {
            name: entry.name.clone(),
            description: entry.description.clone(),
            username: entry.username.clone(),
            url: entry.url.clone(),
            preset: entry.preset.clone(),
            tags: entry.tags.clone(),
            origins: entry.origins.clone(),
            header_names: entry.headers.keys().cloned().collect(),
            render_targets: entry.render_targets.clone(),
            query_param_names: entry.query_params.keys().cloned().collect(),
            env_var: entry.env_var.clone(),
            extra_env: entry.extra_env.clone(),
            allowed_clis: entry.allowed_clis.clone(),
            ssh: entry.ssh.clone(),
            has_sudo_password: entry.sudo_password.is_some(),
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        }
    }
}

/// Input specification for creating or updating a credential.
#[derive(Clone, Default)]
pub struct SaveCredentialInput {
    pub name: String,
    pub description: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub preset: Option<String>,
    pub tags: Vec<String>,
    pub origins: Vec<String>,
    pub headers: Option<BTreeMap<String, String>>,
    pub query_params: Option<BTreeMap<String, String>>,
    pub render_targets: Vec<String>,
    pub env_var: Option<String>,
    pub extra_env: BTreeMap<String, String>,
    pub allowed_clis: Option<Vec<String>>,
    pub ssh: Option<SshConfig>,
    pub sudo_password: Option<Zeroizing<String>>,
    pub secret: Zeroizing<String>,
    pub overwrite: bool,
}

/// Input specification for updating non-secret metadata or renaming an existing credential.
/// Intentionally cannot modify the primary secret or widen allowed origins/CLIs/headers.
/// Can optionally set, replace, or clear the companion SSH `sudo_password`.
#[derive(Debug, Clone, Default)]
pub struct UpdateCredentialInput {
    pub name: String,
    pub new_name: Option<String>,
    pub render_targets: Option<Vec<String>>,
    pub description: Option<String>,
    pub username: Option<String>,
    pub tags: Option<Vec<String>>,
    pub extra_env: Option<BTreeMap<String, String>>,
    pub ssh: Option<SshConfig>,
    /// `None` = unchanged, `Some(Some(pw))` = set/replace, `Some(None)` = clear.
    pub sudo_password: Option<Option<Zeroizing<String>>>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct VaultData {
    pub version: u32,
    pub credentials: BTreeMap<String, CredentialEntry>,
}

impl VaultData {
    pub fn empty() -> Self {
        Self {
            version: 1,
            credentials: BTreeMap::new(),
        }
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn encrypt_vault(data: &VaultData, key: &[u8; MASTER_KEY_LEN]) -> Result<Vec<u8>> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(data)
            .map_err(|e| OpenPassError::Crypto(format!("serialize failed: {e}")))?,
    );
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(4 + 2 + 12);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| OpenPassError::Crypto("encryption failed".into()))?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_vault(bytes: &[u8], key: &[u8; MASTER_KEY_LEN]) -> Result<VaultData> {
    if bytes.len() > MAX_VAULT_BYTES || bytes.len() < 4 + 2 + 12 + 16 {
        return Err(OpenPassError::Crypto("invalid vault file size".into()));
    }
    if &bytes[0..4] != VAULT_MAGIC {
        return Err(OpenPassError::Crypto("unrecognized vault magic".into()));
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(OpenPassError::Crypto(format!(
            "unsupported vault format version {version}"
        )));
    }
    let header = &bytes[0..18];
    let nonce = Nonce::from_slice(&bytes[6..18]);
    let ciphertext = &bytes[18..];

    let cipher = ChaCha20Poly1305::new(key.into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| {
                OpenPassError::Crypto("vault decryption or authentication failed".into())
            })?,
    );

    serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| OpenPassError::Crypto(format!("corrupt vault payload: {e}")))
}

fn derive_backup_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    if passphrase.len() < 8 {
        return Err(OpenPassError::InvalidArgument(
            "backup passphrase must be at least 8 characters".into(),
        ));
    }
    let params = Params::new(65_536, 3, 1, Some(MASTER_KEY_LEN))
        .map_err(|_| OpenPassError::Crypto("argon2 params error".into()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| OpenPassError::Crypto("key derivation failed".into()))?;
    Ok(key)
}

/// Encrypts a vault into a portable, passphrase-protected archive (`OPB1`)
/// for transferring to another computer.
pub fn encrypt_portable_backup(data: &VaultData, passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_backup_key(passphrase, &salt)?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(data)
            .map_err(|e| OpenPassError::Crypto(format!("serialize failed: {e}")))?,
    );

    let mut header = Vec::with_capacity(4 + 2 + 16 + 12);
    header.extend_from_slice(BACKUP_MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| OpenPassError::Crypto("backup encryption failed".into()))?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_portable_backup(bytes: &[u8], passphrase: &str) -> Result<VaultData> {
    if bytes.len() > MAX_VAULT_BYTES || bytes.len() < 4 + 2 + 16 + 12 + 16 {
        return Err(OpenPassError::Crypto("invalid backup file size".into()));
    }
    if &bytes[0..4] != BACKUP_MAGIC {
        return Err(OpenPassError::Crypto(
            "unrecognized backup file magic".into(),
        ));
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(OpenPassError::Crypto(format!(
            "unsupported backup version {version}"
        )));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[6..22]);
    let nonce = Nonce::from_slice(&bytes[22..34]);
    let header = &bytes[0..34];
    let ciphertext = &bytes[34..];

    let key = derive_backup_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| OpenPassError::Crypto("wrong passphrase or corrupt backup".into()))?,
    );

    serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| OpenPassError::Crypto(format!("corrupt backup payload: {e}")))
}

pub(crate) type SecretLookup = BTreeMap<String, Zeroizing<String>>;

/// Manages the encrypted vault file on disk, Keychain master key, and Touch ID mutations.
pub struct VaultManager {
    home_dir: PathBuf,
    key_store: Box<dyn KeyStore>,
    authenticator: Box<dyn OwnerAuthenticator>,
    cached_key: Mutex<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>>,
}

impl VaultManager {
    pub fn new(
        home_dir: PathBuf,
        key_store: Box<dyn KeyStore>,
        authenticator: Box<dyn OwnerAuthenticator>,
    ) -> Result<Self> {
        ensure_private_dir(&home_dir)?;
        Ok(Self {
            home_dir,
            key_store,
            authenticator,
            cached_key: Mutex::new(None),
        })
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn vault_path(&self) -> PathBuf {
        self.home_dir.join("vault.enc")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.home_dir.join("backups")
    }

    /// Loads the 32-byte master key from the KeyStore once and caches it in memory
    /// for the lifetime of this VaultManager (prevents repeated macOS Keychain prompts).
    fn master_key(&self) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
        let mut guard = self
            .cached_key
            .lock()
            .map_err(|_| OpenPassError::Keychain("key cache lock poisoned".into()))?;
        if let Some(ref key) = *guard {
            return Ok(key.clone());
        }
        let key = self.key_store.get_or_create_master_key()?;
        *guard = Some(key.clone());
        Ok(key)
    }

    /// Initializes the vault if it doesn't exist yet (creates Keychain key + empty encrypted file).
    pub fn ensure_initialized(&self) -> Result<()> {
        ensure_private_dir(&self.home_dir)?;
        let key = self.master_key()?;
        if !self.vault_path().exists() {
            let empty = VaultData::empty();
            let encrypted = encrypt_vault(&empty, &key)?;
            self.write_atomic(&encrypted)?;
        }
        Ok(())
    }

    pub fn load(&self) -> Result<VaultData> {
        ensure_private_dir(&self.home_dir)?;
        let key = self.master_key()?;
        if !self.vault_path().exists() {
            let empty = VaultData::empty();
            let encrypted = encrypt_vault(&empty, &key)?;
            self.write_atomic(&encrypted)?;
            return Ok(empty);
        }
        let bytes = fs::read(self.vault_path())
            .map_err(|e| OpenPassError::Storage(format!("failed to read vault: {e}")))?;
        decrypt_vault(&bytes, &key)
    }

    fn persist(&self, data: &VaultData) -> Result<()> {
        let key = self.master_key()?;
        let encrypted = encrypt_vault(data, &key)?;
        self.write_atomic(&encrypted)
    }

    /// Lists all credentials (metadata only — never secrets).
    pub fn list(
        &self,
        tag_filter: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<CredentialSummary>> {
        let data = self.load()?;
        let tag_lower = tag_filter.map(|t| t.trim().to_ascii_lowercase());
        let q_lower = query.map(|q| q.trim().to_ascii_lowercase());

        let mut out = Vec::new();
        for entry in data.credentials.values() {
            if let Some(ref tag) = tag_lower {
                if !tag.is_empty()
                    && !entry
                        .tags
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(tag) || t.eq_ignore_ascii_case("global"))
                {
                    continue;
                }
            }
            if let Some(ref q) = q_lower {
                if !q.is_empty() {
                    let matches = entry.name.to_ascii_lowercase().contains(q)
                        || entry.description.to_ascii_lowercase().contains(q)
                        || entry
                            .username
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(q)
                        || entry
                            .url
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(q)
                        || entry
                            .preset
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(q)
                        || entry
                            .tags
                            .iter()
                            .any(|t| t.to_ascii_lowercase().contains(q))
                        || entry
                            .origins
                            .iter()
                            .any(|o| o.to_ascii_lowercase().contains(q));
                    if !matches {
                        continue;
                    }
                }
            }
            out.push(CredentialSummary::from(entry));
        }
        Ok(out)
    }

    /// Single-load helper returning both the target credential and all vault secrets for scrubbing.
    pub(crate) fn get_with_all_secrets(
        &self,
        name: &str,
    ) -> Result<(CredentialEntry, Vec<Zeroizing<String>>)> {
        let data = self.load()?;
        let entry = data
            .credentials
            .get(name)
            .cloned()
            .ok_or_else(|| OpenPassError::NotFound(name.to_string()))?;
        let all_secrets = collect_all_secrets(&data);
        Ok((entry, all_secrets))
    }

    /// Loads multiple named credentials and all vault secrets in a single vault read.
    pub(crate) fn get_many_with_all_secrets(
        &self,
        names: &[String],
    ) -> Result<(Vec<CredentialEntry>, Vec<Zeroizing<String>>)> {
        let data = self.load()?;
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let entry = data
                .credentials
                .get(name)
                .cloned()
                .ok_or_else(|| OpenPassError::NotFound(name.to_string()))?;
            entries.push(entry);
        }
        let all_secrets = collect_all_secrets(&data);
        Ok((entries, all_secrets))
    }

    /// Loads a named credential plus a name->secret lookup map for `{{cred:Name}}` rendering.
    pub(crate) fn get_with_secret_lookup(
        &self,
        name: &str,
    ) -> Result<(CredentialEntry, SecretLookup, Vec<Zeroizing<String>>)> {
        let data = self.load()?;
        let entry = data
            .credentials
            .get(name)
            .cloned()
            .ok_or_else(|| OpenPassError::NotFound(name.to_string()))?;
        let all_secrets = collect_all_secrets(&data);
        let target = entry.ssh.as_ref().map(SshConfig::render_target);
        let lookup = data
            .credentials
            .iter()
            .filter(|(_, v)| {
                target
                    .as_deref()
                    .is_some_and(|t| entry_can_render_to(v, t))
            })
            .map(|(k, v)| (k.clone(), v.secret.clone()))
            .collect();
        Ok((entry, lookup, all_secrets))
    }

    /// Collects all secret strings in the vault (for defense-in-depth scrubbing).
    pub(crate) fn all_secrets_for_scrubbing(&self) -> Result<Vec<Zeroizing<String>>> {
        let data = self.load()?;
        Ok(collect_all_secrets(&data))
    }

    /// Saves or updates a credential. Always requires owner authentication (Touch ID / password).
    pub fn save_credential(&self, input: SaveCredentialInput) -> Result<CredentialSummary> {
        let mut input = input;
        let name = validate_credential_name(&input.name)?;
        let description = input.description.trim().to_string();
        if description.is_empty() || description.len() > 512 {
            return Err(OpenPassError::InvalidArgument(
                "description must be 1-512 characters".into(),
            ));
        }
        if input.secret.is_empty() || input.secret.len() > 256 * 1024 {
            return Err(OpenPassError::InvalidArgument(
                "secret must be 1 byte to 256 KiB".into(),
            ));
        }

        // Apply preset defaults if provided
        let preset_spec = match input.preset.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(find_preset(p).ok_or_else(|| {
                OpenPassError::InvalidArgument(format!(
                    "unknown preset '{p}'; call presets list or use 'custom'"
                ))
            })?),
            _ => None,
        };

        let raw_origins = if !input.origins.is_empty() {
            input.origins
        } else if let Some(ref p) = preset_spec {
            p.origins.clone()
        } else {
            vec![]
        };

        let mut origins = Vec::new();
        for o in &raw_origins {
            let norm = normalize_origin(o)?;
            if !origins.contains(&norm) {
                origins.push(norm);
            }
        }

        let query_params = match input.query_params {
            Some(q) => q,
            None => preset_spec
                .as_ref()
                .map(|p| p.query_params.clone())
                .unwrap_or_default(),
        };
        validate_query_param_map(&query_params)?;

        let headers = match input.headers {
            Some(h) => h,
            None => preset_spec
                .as_ref()
                .map(|p| p.headers.clone())
                .unwrap_or_else(|| {
                    if !query_params.is_empty() {
                        BTreeMap::new()
                    } else {
                        BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())])
                    }
                }),
        };
        validate_header_map(&headers)?;

        let is_ssh = input.ssh.is_some() || preset_spec.as_ref().is_some_and(|p| p.id == "ssh");
        let secret = if is_ssh {
            normalize_ssh_private_key(&input.secret)?
        } else {
            normalize_general_secret(
                std::mem::take(&mut input.secret),
                preset_spec.is_some() || !origins.is_empty(),
            )?
        };
        let render_targets = normalize_render_targets(input.render_targets)?;
        validate_render_policy(&render_targets, is_ssh, &secret)?;
        let ssh = match input.ssh.take() {
            Some(cfg) => Some(validate_ssh_config(&cfg)?),
            None => None,
        };
        let sudo_password = match input.sudo_password.take() {
            Some(pw) => {
                if ssh.is_none() {
                    return Err(OpenPassError::InvalidArgument(
                        "sudo_password requires an ssh config".into(),
                    ));
                }
                Some(validate_sudo_password(pw)?)
            }
            None => None,
        };

        let env_var = match input.env_var {
            Some(ref v) if !v.trim().is_empty() => Some(validate_env_var_name(v)?),
            _ => preset_spec.as_ref().and_then(|p| p.env_var.clone()),
        };

        let mut extra_env = BTreeMap::new();
        for (k, v) in input.extra_env {
            let vk = validate_env_var_name(&k)?;
            if v.len() > 4096 || v.bytes().any(|b| b == 0) {
                return Err(OpenPassError::InvalidArgument(format!(
                    "invalid extra_env value for '{vk}'"
                )));
            }
            extra_env.insert(vk, v);
        }

        let raw_clis = input
            .allowed_clis
            .or_else(|| preset_spec.as_ref().map(|p| p.allowed_clis.clone()))
            .unwrap_or_default();
        let mut allowed_clis = Vec::new();
        for c in &raw_clis {
            let vc = validate_cli_name(c)?;
            if !allowed_clis.contains(&vc) {
                allowed_clis.push(vc);
            }
        }

        let mut tags: Vec<String> = input
            .tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty() && t.len() <= 64)
            .collect();
        if tags.is_empty() {
            tags.push("global".into());
        }
        tags.sort();
        tags.dedup();

        let username = input
            .username
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        if let Some(ref u) = username
            && (u.len() > 256 || u.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n'))
        {
            return Err(OpenPassError::InvalidArgument(
                "username must be a single line up to 256 chars".into(),
            ));
        }
        let url = input
            .url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        if let Some(ref u) = url
            && (u.len() > 512 || u.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n'))
        {
            return Err(OpenPassError::InvalidArgument(
                "url must be a single line up to 512 chars".into(),
            ));
        }

        let mut data = self.load()?;
        let is_overwrite = if let Some(prev) = data.credentials.get(&name) {
            if !input.overwrite {
                let prev_label = match prev.username.as_deref() {
                    Some(u) if !u.is_empty() => format!("'{name}' ({u})"),
                    _ => format!("'{name}'"),
                };
                return Err(OpenPassError::AlreadyExists(format!(
                    "{prev_label} already exists in OpenPass. Ask the user a clear Yes/No question ('Are you sure you want to replace the existing password for {prev_label} with a new one?') before retrying with overwrite: true — or choose a different name."
                )));
            }
            true
        } else {
            false
        };

        // Build clear Touch ID reason showing exact name + targets so rogue edits can't hide
        let target_desc = if let Some(ref s) = ssh {
            if sudo_password.is_some() {
                format!("ssh: {}@{}:{} + sudo", s.user, s.host, s.port)
            } else {
                format!("ssh: {}@{}:{}", s.user, s.host, s.port)
            }
        } else if !origins.is_empty() {
            origins.join(", ")
        } else if !allowed_clis.is_empty() {
            format!("CLI: {}", allowed_clis.join(", "))
        } else if let Some(ref u) = username {
            u.clone()
        } else if let Some(ref u) = url {
            u.clone()
        } else {
            "password".to_string()
        };
        let reason = if is_overwrite {
            format!("REPLACE existing credential '{name}' ({target_desc}) in OpenPass")
        } else {
            format!("save credential '{name}' ({target_desc}) to OpenPass")
        };
        let reason = if render_targets.is_empty() {
            reason
        } else {
            format!(
                "allow secret uploads to {} and {reason}",
                render_targets.join(", ")
            )
        };
        self.authenticator.authenticate(&reason)?;

        let now = now_epoch();
        let created_at = data
            .credentials
            .get(&name)
            .map(|e| e.created_at)
            .unwrap_or(now);

        let entry = CredentialEntry {
            name: name.clone(),
            description,
            username,
            url,
            preset: preset_spec.map(|p| p.id),
            tags,
            origins,
            headers,
            query_params,
            render_targets,
            env_var,
            extra_env,
            allowed_clis,
            ssh,
            sudo_password,
            secret,
            created_at,
            updated_at: now,
        };
        let summary = CredentialSummary::from(&entry);
        data.credentials.insert(name, entry);
        self.persist(&data)?;
        Ok(summary)
    }

    /// Renames or updates non-secret metadata on an existing credential without
    /// touching or exposing its secret. Always requires owner authentication.
    pub fn update_credential(&self, input: UpdateCredentialInput) -> Result<CredentialSummary> {
        let old_name = validate_credential_name(&input.name)?;
        if input.new_name.is_none()
            && input.render_targets.is_none()
            && input.description.is_none()
            && input.username.is_none()
            && input.tags.is_none()
            && input.extra_env.is_none()
            && input.ssh.is_none()
            && input.sudo_password.is_none()
        {
            return Err(OpenPassError::InvalidArgument(
                "provide at least one field to update (new_name, description, username, tags, extra_env, render_targets, ssh, or sudo_password)"
                    .into(),
            ));
        }

        let new_ssh = match input.ssh {
            Some(ref cfg) => Some(validate_ssh_config(cfg)?),
            None => None,
        };
        let new_sudo_password = match input.sudo_password {
            Some(Some(pw)) => Some(Some(validate_sudo_password(pw)?)),
            Some(None) => Some(None),
            None => None,
        };

        let target_name = match input.new_name {
            Some(ref n) => Some(validate_credential_name(n)?),
            None => None,
        };
        let new_description = match input.description {
            Some(ref d) => {
                let trimmed = d.trim().to_string();
                if trimmed.is_empty() || trimmed.len() > 512 {
                    return Err(OpenPassError::InvalidArgument(
                        "description must be 1-512 characters".into(),
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };
        let new_username = match input.username {
            Some(ref u) => {
                let trimmed = u.trim().to_string();
                if trimmed.len() > 256
                    || trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
                {
                    return Err(OpenPassError::InvalidArgument(
                        "username must be a single line up to 256 chars".into(),
                    ));
                }
                Some(if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                })
            }
            None => None,
        };
        let new_tags = input.tags.map(|raw| {
            let mut tags: Vec<String> = raw
                .into_iter()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty() && t.len() <= 64)
                .collect();
            if tags.is_empty() {
                tags.push("global".into());
            }
            tags.sort();
            tags.dedup();
            tags
        });
        let new_extra_env = match input.extra_env {
            Some(raw) => {
                let mut map = BTreeMap::new();
                for (k, v) in raw {
                    let vk = validate_env_var_name(&k)?;
                    if v.len() > 4096 || v.bytes().any(|b| b == 0) {
                        return Err(OpenPassError::InvalidArgument(format!(
                            "invalid extra_env value for '{vk}'"
                        )));
                    }
                    map.insert(vk, v);
                }
                Some(map)
            }
            None => None,
        };

        let mut data = self.load()?;
        let Some(existing) = data.credentials.get(&old_name) else {
            return Err(OpenPassError::NotFound(old_name));
        };
        if matches!(new_sudo_password, Some(Some(_))) && new_ssh.is_none() && existing.ssh.is_none()
        {
            return Err(OpenPassError::InvalidArgument(
                "sudo_password requires an ssh config on the credential".into(),
            ));
        }

        let render_targets = input
            .render_targets
            .map(normalize_render_targets)
            .transpose()?;
        validate_render_policy(
            render_targets.as_ref().unwrap_or(&existing.render_targets),
            new_ssh.is_some()
                || existing.ssh.is_some()
                || existing.preset.as_deref() == Some("ssh"),
            &existing.secret,
        )?;
        let is_rename = match target_name.as_deref() {
            Some(new_n) if new_n != old_name => {
                if data.credentials.contains_key(new_n) {
                    return Err(OpenPassError::AlreadyExists(format!(
                        "'{new_n}' already exists in OpenPass; choose a different name"
                    )));
                }
                true
            }
            _ => false,
        };

        let sudo_suffix = match &new_sudo_password {
            None if existing.sudo_password.is_some()
                && new_ssh
                    .as_ref()
                    .is_some_and(|s| Some(s) != existing.ssh.as_ref()) =>
            {
                " (reuse saved sudo password on this target)"
            }
            Some(Some(_)) => " (+ sudo password)",
            Some(None) => " (clear sudo password)",
            None => "",
        };
        let reason = if is_rename {
            let new_n = target_name.as_deref().unwrap_or(&old_name);
            if let Some(ref s) = new_ssh {
                format!(
                    "rename credential '{old_name}' to '{new_n}' (ssh: {}@{}:{}){sudo_suffix} in OpenPass",
                    s.user, s.host, s.port
                )
            } else {
                format!("rename credential '{old_name}' to '{new_n}'{sudo_suffix} in OpenPass")
            }
        } else if let Some(ref s) = new_ssh {
            format!(
                "update SSH target ({}@{}:{}){sudo_suffix} for credential '{old_name}' in OpenPass",
                s.user, s.host, s.port
            )
        } else if matches!(new_sudo_password, Some(Some(_))) {
            format!("save sudo password for SSH credential '{old_name}' in OpenPass")
        } else if matches!(new_sudo_password, Some(None)) {
            format!("clear sudo password for SSH credential '{old_name}' in OpenPass")
        } else {
            format!("update metadata for credential '{old_name}' in OpenPass")
        };
        let reason = match &render_targets {
            Some(targets) if targets.as_slice() == ["none"] => {
                format!("disable secret uploads and {reason}")
            }
            Some(targets) if targets.is_empty() => {
                format!("reset secret upload scope to default and {reason}")
            }
            Some(targets) if targets.as_slice() == ["*"] => {
                format!("allow secret uploads to any saved SSH server and {reason}")
            }
            Some(targets) => format!(
                "allow secret uploads to {} and {reason}",
                targets.join(", ")
            ),
            None => reason,
        };
        self.authenticator.authenticate(&reason)?;

        let mut entry = data
            .credentials
            .remove(&old_name)
            .ok_or_else(|| OpenPassError::NotFound(old_name.clone()))?;

        if let Some(new_n) = target_name {
            entry.name = new_n;
        }
        if let Some(desc) = new_description {
            entry.description = desc;
        }
        if let Some(user_opt) = new_username {
            entry.username = user_opt;
        }
        if let Some(tags) = new_tags {
            entry.tags = tags;
        }
        if let Some(extra) = new_extra_env {
            entry.extra_env = extra;
        }
        if let Some(targets) = render_targets {
            entry.render_targets = targets;
        }
        if let Some(ssh) = new_ssh {
            entry.ssh = Some(ssh);
        }
        if let Some(sudo_opt) = new_sudo_password {
            entry.sudo_password = sudo_opt;
        }
        entry.updated_at = now_epoch();

        let summary = CredentialSummary::from(&entry);
        let final_name = entry.name.clone();
        data.credentials.insert(final_name, entry);
        self.persist(&data)?;
        Ok(summary)
    }

    /// Looks up a credential for local on-screen reveal ONLY after fresh Touch ID / owner auth.
    /// When `sudo_password` is true, prepares the entry to reveal its saved SSH `sudo_password`.
    pub(crate) fn reveal_credential(
        &self,
        name: &str,
        sudo_password: bool,
    ) -> Result<CredentialEntry> {
        let name = validate_credential_name(name)?;
        let data = self.load()?;
        let mut entry = data
            .credentials
            .get(&name)
            .cloned()
            .ok_or_else(|| OpenPassError::NotFound(name.clone()))?;
        let label = match entry.username.as_deref() {
            Some(u) if !u.is_empty() => format!("'{name}' ({u})"),
            _ => format!("'{name}'"),
        };
        if sudo_password {
            let Some(pw) = entry.sudo_password.clone() else {
                return Err(OpenPassError::InvalidArgument(format!(
                    "credential '{name}' has no saved sudo_password"
                )));
            };
            let reason = format!("reveal sudo password for {label} on your screen");
            self.authenticator.authenticate(&reason)?;
            entry.secret = pw;
            entry.name = format!("{name} (sudo password)");
            Ok(entry)
        } else {
            let reason = format!("reveal password for {label} on your screen");
            self.authenticator.authenticate(&reason)?;
            Ok(entry)
        }
    }

    /// Deletes a credential by name. Always requires owner authentication.
    pub fn delete_credential(&self, name: &str) -> Result<()> {
        let name = validate_credential_name(name)?;
        let mut data = self.load()?;
        if !data.credentials.contains_key(&name) {
            return Err(OpenPassError::NotFound(name));
        }
        let reason = format!("delete credential '{name}' from OpenPass");
        self.authenticator.authenticate(&reason)?;
        data.credentials.remove(&name);
        self.persist(&data)
    }

    /// Exports a passphrase-encrypted portable backup file. Requires owner auth.
    pub fn export_backup(&self, dest: &Path, passphrase: &str) -> Result<()> {
        let reason = "export an encrypted OpenPass vault backup";
        self.authenticator.authenticate(reason)?;
        let data = self.load()?;
        let archive = encrypt_portable_backup(&data, passphrase)?;
        write_file_atomic_0600(dest, &archive)
    }

    /// Imports a passphrase-encrypted portable backup file (merges into current vault).
    /// Requires owner auth.
    pub fn import_backup(&self, src: &Path, passphrase: &str) -> Result<usize> {
        let reason = "import an encrypted OpenPass vault backup";
        self.authenticator.authenticate(reason)?;
        let bytes = fs::read(src)
            .map_err(|e| OpenPassError::Storage(format!("failed to read backup: {e}")))?;
        let incoming = decrypt_portable_backup(&bytes, passphrase)?;
        let mut current = self.load()?;
        let count = incoming.credentials.len();
        for (name, entry) in incoming.credentials {
            current.credentials.insert(name, entry);
        }
        self.persist(&current)?;
        Ok(count)
    }

    fn write_atomic(&self, bytes: &[u8]) -> Result<()> {
        let vault_path = self.vault_path();
        if vault_path.exists() {
            self.rotate_backup(&vault_path)?;
        }
        write_file_atomic_0600(&vault_path, bytes)
    }

    fn rotate_backup(&self, current_path: &Path) -> Result<()> {
        let dir = self.backups_dir();
        ensure_private_dir(&dir)?;
        for i in (1..MAX_BACKUPS).rev() {
            let from = dir.join(format!("vault.enc.bak.{i}"));
            let to = dir.join(format!("vault.enc.bak.{}", i + 1));
            if from.exists() {
                let _ = fs::rename(&from, &to);
            }
        }
        let bytes = fs::read(current_path)
            .map_err(|e| OpenPassError::Storage(format!("backup read failed: {e}")))?;
        write_file_atomic_0600(&dir.join("vault.enc.bak.1"), &bytes)
    }
}

fn collect_all_secrets(data: &VaultData) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    for entry in data.credentials.values() {
        if !entry.secret.is_empty() {
            out.push(entry.secret.clone());
        }
        if let Some(ref sudo_pw) = entry.sudo_password
            && !sudo_pw.is_empty()
        {
            out.push(sudo_pw.clone());
        }
    }
    out
}

pub(crate) fn validate_sudo_password(pw: Zeroizing<String>) -> Result<Zeroizing<String>> {
    if pw.is_empty() || pw.len() > 4096 {
        return Err(OpenPassError::InvalidArgument(
            "sudo_password must be 1-4096 bytes".into(),
        ));
    }
    if pw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(OpenPassError::InvalidArgument(
            "sudo_password must be a single line with no NUL or newline characters".into(),
        ));
    }
    Ok(pw)
}

/// Validates a non-SSH secret. Allows multiline valid JSON objects/arrays (e.g. GCP
/// service account keys) and multiline plain/non-HTTP secrets, while rejecting newlines
/// on non-JSON API token entries to prevent HTTP header/query injection.
fn normalize_general_secret(
    secret: Zeroizing<String>,
    require_single_line_unless_json: bool,
) -> Result<Zeroizing<String>> {
    if secret.bytes().any(|b| b == 0) {
        return Err(OpenPassError::InvalidArgument(
            "secret must not contain NUL bytes".into(),
        ));
    }
    if !secret.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Ok(secret);
    }
    let normalized = Zeroizing::new(secret.replace("\r\n", "\n"));
    if normalized.bytes().any(|b| b == b'\r') {
        return Err(OpenPassError::InvalidArgument(
            "secret must not contain bare CR characters".into(),
        ));
    }
    let trimmed = normalized.trim();
    let is_json_container = (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok();
    if require_single_line_unless_json && !is_json_container {
        return Err(OpenPassError::InvalidArgument(
            "secret must be a single line with no NUL or newline characters (or valid multiline JSON)"
                .into(),
        ));
    }
    Ok(normalized)
}

/// Normalizes and validates an SSH private key secret for storage.
/// Accepts CRLF input, requires PEM framing, strips surrounding whitespace,
/// and guarantees exactly one trailing newline.
fn normalize_ssh_private_key(raw: &str) -> Result<Zeroizing<String>> {
    let normalized = raw.replace("\r\n", "\n");
    if normalized
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && b != b'\n') || b == 0x7f)
    {
        return Err(OpenPassError::InvalidArgument(
            "SSH private key must not contain NUL or control characters other than newlines".into(),
        ));
    }
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err(OpenPassError::InvalidArgument(
            "SSH private key must not be empty".into(),
        ));
    }
    if trimmed.lines().count() < 3 {
        return Err(OpenPassError::InvalidArgument(
            "SSH private key must be a PEM block with a header, body, and footer".into(),
        ));
    }
    let header = trimmed.lines().next().unwrap_or("");
    let footer = trimmed.lines().last().unwrap_or("");
    let Some(expected_footer) = pem_private_key_footer(header) else {
        return Err(OpenPassError::InvalidArgument(
            "SSH private key must start with a PEM header such as '-----BEGIN OPENSSH PRIVATE KEY-----'"
                .into(),
        ));
    };
    if footer != expected_footer {
        return Err(OpenPassError::InvalidArgument(format!(
            "SSH private key footer must be '{expected_footer}'"
        )));
    }
    if header == footer {
        return Err(OpenPassError::InvalidArgument(
            "SSH private key must contain a body between its PEM header and footer".into(),
        ));
    }
    let mut out = trimmed.to_string();
    out.push('\n');
    Ok(Zeroizing::new(out))
}

fn pem_private_key_footer(header: &str) -> Option<String> {
    if header == "-----BEGIN PRIVATE KEY-----" {
        return Some("-----END PRIVATE KEY-----".to_string());
    }
    let rest = header.strip_prefix("-----BEGIN ")?;
    let label = rest.strip_suffix(" PRIVATE KEY-----")?;
    if label.is_empty() || label.contains("-----") {
        return None;
    }
    Some(format!("-----END {label} PRIVATE KEY-----"))
}

/// Validates and normalizes a stored SSH target/policy block.
pub fn validate_ssh_config(cfg: &SshConfig) -> Result<SshConfig> {
    let host = normalize_ssh_host(&cfg.host)?;
    let user = normalize_ssh_user(&cfg.user)?;
    if cfg.port == 0 {
        return Err(OpenPassError::InvalidArgument(
            "ssh port must be between 1 and 65535".into(),
        ));
    }
    let known_hosts = validate_opt_ssh_line(cfg.known_hosts.as_deref(), "known_hosts")?;
    let host_key = validate_opt_ssh_line(cfg.host_key.as_deref(), "host_key")?;
    let mut allowed_commands = Vec::new();
    for cmd in &cfg.allowed_commands {
        let trimmed = cmd.trim();
        if trimmed.is_empty()
            || trimmed.len() > 8192
            || trimmed.bytes().any(|b| b.is_ascii_control())
        {
            return Err(OpenPassError::InvalidArgument(
                "ssh allowed_commands entries must be non-empty single-line prefixes up to 8192 chars"
                    .into(),
            ));
        }
        if !allowed_commands.iter().any(|c| c == trimmed) {
            allowed_commands.push(trimmed.to_string());
        }
    }
    Ok(SshConfig {
        host,
        port: cfg.port,
        user,
        known_hosts,
        host_key,
        allowed_commands,
    })
}

fn validate_opt_ssh_line(raw: Option<&str>, field: &str) -> Result<Option<String>> {
    match raw {
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || trimmed.len() > 4096
                || trimmed.bytes().any(|b| b.is_ascii_control())
            {
                return Err(OpenPassError::InvalidArgument(format!(
                    "ssh {field} must be a non-empty single line up to 4096 chars"
                )));
            }
            Ok(Some(trimmed.to_string()))
        }
        None => Ok(None),
    }
}

fn normalize_ssh_host(raw: &str) -> Result<String> {
    let mut trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(OpenPassError::InvalidArgument(
            "ssh host must be 1-253 characters".into(),
        ));
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .filter(|h| h.parse::<std::net::Ipv6Addr>().is_ok())
            .ok_or_else(|| {
                OpenPassError::InvalidArgument(
                    "bracketed ssh host must be a valid IPv6 address".into(),
                )
            })?;
        trimmed = inner;
    }
    let is_ipv6 = trimmed.parse::<std::net::Ipv6Addr>().is_ok();
    if trimmed.starts_with('-')
        || (!is_ipv6
            && !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
    {
        return Err(OpenPassError::InvalidArgument(
            "ssh host must be a valid hostname, IPv4, or IPv6 address".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_ssh_user(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('-')
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | ':' | '\\'))
    {
        return Err(OpenPassError::InvalidArgument(
            "ssh user must be 1-64 chars with no whitespace, control chars, leading '-', '/', '@', ':', or '\\'"
                .into(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .map_err(|e| OpenPassError::Storage(format!("cannot create dir {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| OpenPassError::Storage(format!("cannot chmod dir: {e}")))?;
    }
    Ok(())
}

fn write_file_atomic_0600(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| OpenPassError::Storage("invalid destination path".into()))?;
    ensure_private_dir(parent)?;

    let mut suffix = [0u8; 6];
    OsRng.fill_bytes(&mut suffix);
    let tmp_name = format!(
        ".{}.tmp.{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("vault"),
        suffix[0],
        suffix[1],
        suffix[2],
        suffix[3],
        suffix[4],
        suffix[5]
    );
    let tmp_path = parent.join(tmp_name);

    let write_result = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| OpenPassError::Storage(format!("cannot create temp file: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| OpenPassError::Storage(format!("write failed: {e}")))?;
        file.sync_all()
            .map_err(|e| OpenPassError::Storage(format!("fsync failed: {e}")))?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        OpenPassError::Storage(format!("atomic rename failed: {e}"))
    })?;

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{FileKeyStore, StaticAuthenticator};

    #[test]
    fn upload_lookup_is_scoped_to_the_approved_user_host_and_port() {
        let home = tempfile::tempdir().unwrap();
        let vault = VaultManager::new(
            home.path().to_path_buf(),
            Box::new(FileKeyStore::new(home.path().join("test.key"))),
            Box::new(StaticAuthenticator { allow: true }),
        )
        .unwrap();
        let key = "-----BEGIN PRIVATE KEY-----\nZHVtbXktdGVzdC1rZXk=\n-----END PRIVATE KEY-----\n";
        let server = |name: &str, user: &str, host: &str, port: u16| SaveCredentialInput {
            name: name.into(),
            description: "Test server".into(),
            secret: Zeroizing::new(key.into()),
            ssh: Some(SshConfig {
                host: host.into(),
                user: user.into(),
                port,
                known_hosts: None,
                host_key: None,
                allowed_commands: vec![],
            }),
            ..Default::default()
        };
        let approved = vec!["deploy@example.org:22".to_string()];
        for input in [
            server("prod", "deploy", "example.org", 22),
            server("other-port", "deploy", "example.org", 2222),
            server("other-user", "user", "example.org", 22),
            server("other-host", "deploy", "example.net", 22),
        ] {
            vault.save_credential(input).unwrap();
        }
        let plain = |name: &str| SaveCredentialInput {
            name: name.into(),
            description: "Test value".into(),
            secret: Zeroizing::new("mock-deployment-value".into()),
            ..Default::default()
        };
        let api_token = |name: &str| SaveCredentialInput {
            name: name.into(),
            description: "API token".into(),
            preset: Some("cloudflare".into()),
            secret: Zeroizing::new("cf_mock_api_token_1234".into()),
            ..Default::default()
        };
        vault.save_credential(plain("login")).unwrap();
        vault.save_credential(plain("plain-secret")).unwrap();
        vault.save_credential(api_token("cf-token")).unwrap();
        let lookup = |name| vault.get_with_secret_lookup(name).unwrap().1;
        // API/service credentials are eligible by default; personal logins and SSH keys are excluded.
        assert_eq!(lookup("prod").keys().collect::<Vec<_>>(), vec!["cf-token"]);
        assert_eq!(
            lookup("other-host").keys().collect::<Vec<_>>(),
            vec!["cf-token"]
        );

        let allow = |name: &str, targets| UpdateCredentialInput {
            name: name.into(),
            render_targets: Some(targets),
            ..Default::default()
        };
        // SSH keys and PEM private keys can never be enabled for rendering.
        assert!(
            vault
                .update_credential(allow("prod", approved.clone()))
                .is_err()
        );
        assert!(
            vault
                .update_credential(allow("prod", vec!["*".into()]))
                .is_err()
        );
        assert!(
            vault
                .save_credential(SaveCredentialInput {
                    render_targets: approved.clone(),
                    secret: Zeroizing::new(key.into()),
                    ..plain("bare-key")
                })
                .is_err()
        );
        // Wildcard `*` opts a plain secret into rendering on any saved SSH host.
        vault
            .update_credential(allow("plain-secret", vec!["*".into()]))
            .unwrap();
        assert!(lookup("prod").contains_key("plain-secret"));
        assert!(lookup("other-host").contains_key("plain-secret"));
        // Exact user@host:port restricts rendering strictly to that destination.
        vault
            .update_credential(allow("plain-secret", approved))
            .unwrap();
        assert!(lookup("prod").contains_key("plain-secret"));
        for name in ["other-port", "other-user", "other-host"] {
            assert!(!lookup(name).contains_key("plain-secret"));
        }
        // `none` explicitly disables rendering even for an API credential.
        vault
            .update_credential(allow("cf-token", vec!["none".into()]))
            .unwrap();
        assert!(!lookup("prod").contains_key("cf-token"));
        // Clearing back to empty restores default behavior (blocked for plain, allowed for API).
        vault
            .update_credential(allow("plain-secret", vec![]))
            .unwrap();
        vault.update_credential(allow("cf-token", vec![])).unwrap();
        assert_eq!(lookup("prod").keys().collect::<Vec<_>>(), vec!["cf-token"]);
    }
}
