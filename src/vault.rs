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

/// Authentication method used by `openpass_ssh*` when connecting to a host.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthMode {
    /// Authenticate with a vault-stored PEM private key (default).
    #[default]
    Key,
    /// Authenticate with a vault-stored password via `SSH_ASKPASS`.
    Password,
}

/// Optional remote Kerberos (`kinit`) auto-refresh configuration for HPC/cluster SSH hosts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KerberosConfig {
    /// Kerberos principal, e.g. `yoncz@META`.
    pub principal: String,
    /// Optional remote ticket cache path (defaults to `/tmp/krb5cc_openpass_<ssh_user>`).
    #[serde(default)]
    pub ccache: Option<String>,
    /// Renewable lifetime passed to `kinit -r`, e.g. `7d` (default `7d`).
    #[serde(default = "default_kerberos_renewable")]
    pub renewable: String,
    /// Optional vault credential name whose secret provides the Kerberos password
    /// (e.g. `einfra cz`). When omitted, uses the SSH entry's `kinit_password`
    /// (or primary secret if `auth == password`).
    #[serde(default)]
    pub password_credential: Option<String>,
}

fn default_kerberos_renewable() -> String {
    "7d".to_string()
}

/// SSH target and policy for `openpass_ssh` remote command execution.
/// The private key (or password) itself lives in the credential secret, never here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshConfig {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    /// SSH authentication mode (`key` or `password`). Defaults to `key`.
    #[serde(default)]
    pub auth: SshAuthMode,
    /// Optional path to a known_hosts file used for host key verification.
    #[serde(default)]
    pub known_hosts: Option<String>,
    /// Optional pinned known_hosts line, e.g. `185.32.162.110 ssh-ed25519 AAAA...`.
    #[serde(default)]
    pub host_key: Option<String>,
    /// Optional command-prefix allowlist; empty allows any remote command.
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    /// Optional Kerberos ticket auto-refresh config (for HPC clusters like MetaCentrum).
    #[serde(default)]
    pub kerberos: Option<KerberosConfig>,
    /// Optional OpenSSH `ControlPersist` seconds (0 disables multiplexing; default 300 when daemon-managed).
    #[serde(default)]
    pub control_persist_secs: Option<u64>,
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
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_zeroizing",
        deserialize_with = "deserialize_opt_zeroizing"
    )]
    pub kinit_password: Option<Zeroizing<String>>,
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
            .field("has_kinit_password", &self.kinit_password.is_some())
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
    #[serde(default)]
    pub has_kinit_password: bool,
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
            has_kinit_password: entry.kinit_password.is_some(),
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
    pub kinit_password: Option<Zeroizing<String>>,
    pub secret: Zeroizing<String>,
    pub overwrite: bool,
}

/// Input specification for updating metadata, rotating the secret, or editing SSH/CLI policy
/// on an existing credential without re-entering unchanged fields.
#[derive(Debug, Clone, Default)]
pub struct UpdateCredentialInput {
    pub name: String,
    pub new_name: Option<String>,
    pub render_targets: Option<Vec<String>>,
    pub description: Option<String>,
    pub username: Option<String>,
    pub tags: Option<Vec<String>>,
    pub extra_env: Option<BTreeMap<String, String>>,
    pub allowed_clis: Option<Vec<String>>,
    pub ssh: Option<SshConfig>,
    pub clear_ssh: bool,
    /// Optional replacement primary secret (from `secret_file` or CLI prompt).
    pub secret: Option<Zeroizing<String>>,
    /// `None` = unchanged, `Some(Some(pw))` = set/replace, `Some(None)` = clear.
    pub sudo_password: Option<Option<Zeroizing<String>>>,
    /// `None` = unchanged, `Some(Some(pw))` = set/replace, `Some(None)` = clear.
    pub kinit_password: Option<Option<Zeroizing<String>>>,
}

/// Which secret field to display on the user's screen during `openpass_reveal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RevealField {
    #[default]
    Secret,
    SudoPassword,
    KinitPassword,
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
pub(crate) type SshExecutionContext = (
    CredentialEntry,
    Option<Zeroizing<String>>,
    Vec<Zeroizing<String>>,
);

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
            .filter(|(_, v)| target.as_deref().is_some_and(|t| entry_can_render_to(v, t)))
            .map(|(k, v)| (k.clone(), v.secret.clone()))
            .collect();
        Ok((entry, lookup, all_secrets))
    }

    /// Single-load helper for SSH execution: returns the target credential,
    /// an optional resolved Kerberos password (from `kinit_password`, linked
    /// `password_credential`, or primary password when `auth == Password`), and
    /// all vault secrets for output scrubbing.
    pub(crate) fn get_ssh_execution_context(
        &self,
        name: &str,
        resolve_kerberos: bool,
    ) -> Result<SshExecutionContext> {
        let data = self.load()?;
        let entry = data
            .credentials
            .get(name)
            .cloned()
            .ok_or_else(|| OpenPassError::NotFound(name.to_string()))?;
        let kinit_pw = if resolve_kerberos {
            resolve_entry_kinit_password(&entry, &data)?
        } else {
            None
        };
        let all_secrets = collect_all_secrets(&data);
        Ok((entry, kinit_pw, all_secrets))
    }

    /// Loads a single-line password from a named vault credential (rejecting SSH private keys)
    /// for use by an already owner-authenticated SSH key bootstrap flow.
    pub(crate) fn get_password_for_bootstrap(
        &self,
        name: &str,
    ) -> Result<(Zeroizing<String>, Vec<Zeroizing<String>>)> {
        let data = self.load()?;
        let entry = data
            .credentials
            .get(name)
            .ok_or_else(|| OpenPassError::NotFound(name.to_string()))?;
        if entry
            .ssh
            .as_ref()
            .is_some_and(|s| s.auth == SshAuthMode::Key)
            || is_private_key_secret(&entry.secret)
        {
            return Err(OpenPassError::InvalidArgument(format!(
                "credential '{name}' stores a private key, not a login password"
            )));
        }
        let pw = validate_single_line_password(entry.secret.clone(), "password_credential")?;
        let all_secrets = collect_all_secrets(&data);
        Ok((pw, all_secrets))
    }

    /// Runs owner authentication (Touch ID / macOS password) with a descriptive prompt.
    pub(crate) fn authenticate_owner(&self, reason: &str) -> Result<()> {
        self.authenticator.authenticate(reason)
    }

    /// Collects all secret strings in the vault (for defense-in-depth scrubbing).
    pub(crate) fn all_secrets_for_scrubbing(&self) -> Result<Vec<Zeroizing<String>>> {
        let data = self.load()?;
        Ok(collect_all_secrets(&data))
    }

    /// Saves or updates a credential. Always requires owner authentication (Touch ID / password).
    pub fn save_credential(&self, input: SaveCredentialInput) -> Result<CredentialSummary> {
        self.save_credential_inner(input, false)
    }

    /// Saves a credential when owner authentication has already been performed for this operation
    /// (e.g. `openpass_ssh_bootstrap`, which authenticates before touching the remote host).
    pub(crate) fn save_credential_preauthenticated(
        &self,
        input: SaveCredentialInput,
    ) -> Result<CredentialSummary> {
        self.save_credential_inner(input, true)
    }

    fn save_credential_inner(
        &self,
        input: SaveCredentialInput,
        preauthenticated: bool,
    ) -> Result<CredentialSummary> {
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

        let ssh = match input.ssh.take() {
            Some(cfg) => Some(validate_ssh_config(&cfg)?),
            None => None,
        };
        let is_ssh_password = ssh
            .as_ref()
            .is_some_and(|cfg| cfg.auth == SshAuthMode::Password);
        let is_ssh_key = ssh.as_ref().is_some_and(|cfg| cfg.auth == SshAuthMode::Key)
            || (ssh.is_none() && preset_spec.as_ref().is_some_and(|p| p.id == "ssh"));
        let is_ssh = ssh.is_some() || is_ssh_key;
        let secret = if is_ssh_key {
            normalize_ssh_private_key(&input.secret)?
        } else if is_ssh_password {
            if is_private_key_secret(&input.secret) {
                return Err(OpenPassError::InvalidArgument(
                    "SSH password auth expects a login password, not a PEM private key (use auth: 'key' for private keys)"
                        .into(),
                ));
            }
            validate_single_line_password(std::mem::take(&mut input.secret), "SSH password")?
        } else {
            normalize_general_secret(
                std::mem::take(&mut input.secret),
                preset_spec.is_some() || !origins.is_empty(),
            )?
        };
        let render_targets = normalize_render_targets(input.render_targets)?;
        validate_render_policy(&render_targets, is_ssh, &secret)?;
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
        let kinit_password = match input.kinit_password.take() {
            Some(pw) => {
                if ssh.is_none() {
                    return Err(OpenPassError::InvalidArgument(
                        "kinit_password requires an ssh config".into(),
                    ));
                }
                Some(validate_kinit_password(pw)?)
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
        if let Some(ref cfg) = ssh {
            validate_kerberos_credential_link(cfg, &name, &data)?;
        }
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

        if !preauthenticated {
            // Build clear Touch ID reason showing exact name + targets so rogue edits can't hide
            let target_desc = if let Some(ref s) = ssh {
                let auth_tag = match s.auth {
                    SshAuthMode::Key => "ssh",
                    SshAuthMode::Password => "ssh password",
                };
                let mut desc = format!("{auth_tag}: {}@{}:{}", s.user, s.host, s.port);
                if sudo_password.is_some() {
                    desc.push_str(" + sudo");
                }
                if let Some(ref krb) = s.kerberos {
                    desc.push_str(&format!(" + kerberos {}", krb.principal));
                    if let Some(ref linked) = krb.password_credential {
                        desc.push_str(&format!(" via '{linked}'"));
                    }
                }
                desc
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
        }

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
            kinit_password,
            secret,
            created_at,
            updated_at: now,
        };
        let summary = CredentialSummary::from(&entry);
        if is_overwrite {
            // Full credential replacement behaves like delete+create for inbound Kerberos links
            // so replacing a login password with an unrelated secret never grants it to old SSH hosts.
            clear_inbound_kerberos_links(&mut data, &name);
        }
        data.credentials.insert(name, entry);
        self.persist(&data)?;
        Ok(summary)
    }

    /// Renames or updates metadata, secret, SSH/Kerberos config, or CLI allowlist on an
    /// existing credential. Always requires owner authentication.
    pub fn update_credential(&self, input: UpdateCredentialInput) -> Result<CredentialSummary> {
        let old_name = validate_credential_name(&input.name)?;
        if input.ssh.is_some() && input.clear_ssh {
            return Err(OpenPassError::InvalidArgument(
                "specify either 'ssh' or 'clear_ssh', not both".into(),
            ));
        }
        if input.new_name.is_none()
            && input.render_targets.is_none()
            && input.description.is_none()
            && input.username.is_none()
            && input.tags.is_none()
            && input.extra_env.is_none()
            && input.allowed_clis.is_none()
            && input.ssh.is_none()
            && !input.clear_ssh
            && input.secret.is_none()
            && input.sudo_password.is_none()
            && input.kinit_password.is_none()
        {
            return Err(OpenPassError::InvalidArgument(
                "provide at least one field to update (new_name, description, username, tags, extra_env, allowed_clis, render_targets, ssh, clear_ssh, secret, sudo_password, or kinit_password)"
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
        let new_kinit_password = match input.kinit_password {
            Some(Some(pw)) => Some(Some(validate_kinit_password(pw)?)),
            Some(None) => Some(None),
            None => None,
        };
        let new_allowed_clis = match input.allowed_clis {
            Some(raw) => {
                let mut clis = Vec::new();
                for c in &raw {
                    let vc = validate_cli_name(c)?;
                    if !clis.contains(&vc) {
                        clis.push(vc);
                    }
                }
                Some(clis)
            }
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
        let effective_ssh: Option<&SshConfig> = if input.clear_ssh {
            None
        } else {
            new_ssh.as_ref().or(existing.ssh.as_ref())
        };
        if matches!(new_sudo_password, Some(Some(_))) && effective_ssh.is_none() {
            return Err(OpenPassError::InvalidArgument(
                "sudo_password requires an ssh config on the credential".into(),
            ));
        }
        if matches!(new_kinit_password, Some(Some(_))) && effective_ssh.is_none() {
            return Err(OpenPassError::InvalidArgument(
                "kinit_password requires an ssh config on the credential".into(),
            ));
        }

        let effective_is_ssh_password =
            effective_ssh.is_some_and(|s| s.auth == SshAuthMode::Password);
        let effective_is_ssh_key = effective_ssh.is_some_and(|s| s.auth == SshAuthMode::Key)
            || (effective_ssh.is_none()
                && !input.clear_ssh
                && existing.preset.as_deref() == Some("ssh"));

        let new_secret = match input.secret {
            Some(raw_secret) => {
                if raw_secret.is_empty() || raw_secret.len() > 256 * 1024 {
                    return Err(OpenPassError::InvalidArgument(
                        "secret must be 1 byte to 256 KiB".into(),
                    ));
                }
                let validated = if effective_is_ssh_key {
                    normalize_ssh_private_key(&raw_secret)?
                } else if effective_is_ssh_password {
                    if is_private_key_secret(&raw_secret) {
                        return Err(OpenPassError::InvalidArgument(
                            "SSH password auth expects a login password, not a PEM private key"
                                .into(),
                        ));
                    }
                    validate_single_line_password(raw_secret, "SSH password")?
                } else {
                    normalize_general_secret(
                        raw_secret,
                        existing.preset.is_some() || !existing.origins.is_empty(),
                    )?
                };
                Some(validated)
            }
            None => None,
        };
        let effective_secret = new_secret.as_ref().unwrap_or(&existing.secret);

        // Validate that attaching or switching SSH auth mode matches the effective secret type.
        if let Some(ref cfg) = new_ssh {
            match cfg.auth {
                SshAuthMode::Key => {
                    normalize_ssh_private_key(effective_secret)?;
                }
                SshAuthMode::Password => {
                    if is_private_key_secret(effective_secret) {
                        return Err(OpenPassError::InvalidArgument(
                            "cannot enable SSH password auth on a credential storing a PEM private key"
                                .into(),
                        ));
                    }
                    validate_single_line_password(effective_secret.clone(), "SSH password")?;
                }
            }
            let effective_name = target_name.as_deref().unwrap_or(&old_name);
            validate_kerberos_credential_link(cfg, effective_name, &data)?;
        }

        let render_targets = input
            .render_targets
            .map(normalize_render_targets)
            .transpose()?;
        validate_render_policy(
            render_targets.as_ref().unwrap_or(&existing.render_targets),
            effective_ssh.is_some() || effective_is_ssh_key,
            effective_secret,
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
        let kinit_suffix = match &new_kinit_password {
            Some(Some(_)) => " (+ kinit password)",
            Some(None) => " (clear kinit password)",
            None => "",
        };
        let clis_suffix = match &new_allowed_clis {
            Some(clis) if clis.is_empty() => " (clear allowed CLIs)".to_string(),
            Some(clis) => format!(" (+ CLIs: {})", clis.join(", ")),
            None => String::new(),
        };
        let secret_prefix = if new_secret.is_some() {
            "REPLACE secret and "
        } else {
            ""
        };
        let ssh_desc = |s: &SshConfig| {
            let mode = match s.auth {
                SshAuthMode::Key => "ssh",
                SshAuthMode::Password => "ssh password",
            };
            let mut d = format!("{mode}: {}@{}:{}", s.user, s.host, s.port);
            if let Some(ref krb) = s.kerberos {
                d.push_str(&format!(" + kerberos {}", krb.principal));
                if let Some(ref linked) = krb.password_credential {
                    d.push_str(&format!(" via '{linked}'"));
                }
            }
            d
        };
        let reason = if is_rename {
            let new_n = target_name.as_deref().unwrap_or(&old_name);
            if let Some(ref s) = new_ssh {
                format!(
                    "{secret_prefix}rename credential '{old_name}' to '{new_n}' ({}){sudo_suffix}{kinit_suffix}{clis_suffix} in OpenPass",
                    ssh_desc(s)
                )
            } else {
                format!(
                    "{secret_prefix}rename credential '{old_name}' to '{new_n}'{sudo_suffix}{kinit_suffix}{clis_suffix} in OpenPass"
                )
            }
        } else if let Some(ref s) = new_ssh {
            format!(
                "{secret_prefix}update SSH target ({}){sudo_suffix}{kinit_suffix}{clis_suffix} for credential '{old_name}' in OpenPass",
                ssh_desc(s)
            )
        } else if input.clear_ssh {
            format!(
                "{secret_prefix}remove SSH config{clis_suffix} for credential '{old_name}' in OpenPass"
            )
        } else if new_secret.is_some() {
            let label = match existing.username.as_deref() {
                Some(u) if !u.is_empty() => format!("'{old_name}' ({u})"),
                _ => format!("'{old_name}'"),
            };
            format!(
                "REPLACE secret for credential {label}{sudo_suffix}{kinit_suffix}{clis_suffix} in OpenPass"
            )
        } else if matches!(new_sudo_password, Some(Some(_))) {
            format!(
                "save sudo password for SSH credential '{old_name}'{kinit_suffix}{clis_suffix} in OpenPass"
            )
        } else if matches!(new_sudo_password, Some(None)) {
            format!(
                "clear sudo password for SSH credential '{old_name}'{kinit_suffix}{clis_suffix} in OpenPass"
            )
        } else if matches!(new_kinit_password, Some(Some(_))) {
            format!(
                "save Kerberos password for SSH credential '{old_name}'{clis_suffix} in OpenPass"
            )
        } else if matches!(new_kinit_password, Some(None)) {
            format!(
                "clear Kerberos password for SSH credential '{old_name}'{clis_suffix} in OpenPass"
            )
        } else if new_allowed_clis.is_some() {
            format!("update allowed CLIs{clis_suffix} for credential '{old_name}' in OpenPass")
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
        let reason = if new_secret.is_some() {
            let linked_ssh = inbound_kerberos_link_descriptions(&data, &old_name);
            if linked_ssh.is_empty() {
                reason
            } else {
                format!(
                    "{reason} (also updates Kerberos password for SSH: {})",
                    linked_ssh.join(", ")
                )
            }
        } else {
            reason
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
        if let Some(clis) = new_allowed_clis {
            entry.allowed_clis = clis;
        }
        if let Some(targets) = render_targets {
            entry.render_targets = targets;
        }
        if input.clear_ssh {
            entry.ssh = None;
            entry.sudo_password = None;
            entry.kinit_password = None;
        } else if let Some(ssh) = new_ssh {
            entry.ssh = Some(ssh);
        }
        if let Some(secret) = new_secret {
            entry.secret = secret;
        }
        if let Some(sudo_opt) = new_sudo_password {
            entry.sudo_password = sudo_opt;
        }
        if let Some(kinit_opt) = new_kinit_password {
            entry.kinit_password = kinit_opt;
        }
        entry.updated_at = now_epoch();

        let summary = CredentialSummary::from(&entry);
        let final_name = entry.name.clone();
        data.credentials.insert(final_name.clone(), entry);

        // Keep any Kerberos `password_credential` links pointing to `old_name` intact on rename.
        if is_rename {
            for other in data.credentials.values_mut() {
                if let Some(ref mut ssh) = other.ssh
                    && let Some(ref mut krb) = ssh.kerberos
                    && krb.password_credential.as_deref() == Some(old_name.as_str())
                {
                    krb.password_credential = Some(final_name.clone());
                }
            }
        }

        self.persist(&data)?;
        Ok(summary)
    }

    /// Looks up a credential for local on-screen reveal ONLY after fresh Touch ID / owner auth.
    pub(crate) fn reveal_credential(
        &self,
        name: &str,
        field: RevealField,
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
        match field {
            RevealField::SudoPassword => {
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
            }
            RevealField::KinitPassword => {
                let Some(pw) = entry.kinit_password.clone() else {
                    return Err(OpenPassError::InvalidArgument(format!(
                        "credential '{name}' has no saved kinit_password"
                    )));
                };
                let reason = format!("reveal Kerberos password for {label} on your screen");
                self.authenticator.authenticate(&reason)?;
                entry.secret = pw;
                entry.name = format!("{name} (kinit password)");
                Ok(entry)
            }
            RevealField::Secret => {
                let reason = format!("reveal password for {label} on your screen");
                self.authenticator.authenticate(&reason)?;
                Ok(entry)
            }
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
        // Clear any inbound Kerberos links so recreating this name later can never
        // silently send a different secret to an existing SSH host.
        clear_inbound_kerberos_links(&mut data, &name);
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
        if let Some(ref kinit_pw) = entry.kinit_password
            && !kinit_pw.is_empty()
        {
            out.push(kinit_pw.clone());
        }
    }
    out
}

pub(crate) fn validate_single_line_password(
    pw: Zeroizing<String>,
    field: &str,
) -> Result<Zeroizing<String>> {
    if pw.is_empty() || pw.len() > 4096 {
        return Err(OpenPassError::InvalidArgument(format!(
            "{field} must be 1-4096 bytes"
        )));
    }
    if pw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(OpenPassError::InvalidArgument(format!(
            "{field} must be a single line with no NUL or newline characters"
        )));
    }
    Ok(pw)
}

pub(crate) fn validate_sudo_password(pw: Zeroizing<String>) -> Result<Zeroizing<String>> {
    validate_single_line_password(pw, "sudo_password")
}

pub(crate) fn validate_kinit_password(pw: Zeroizing<String>) -> Result<Zeroizing<String>> {
    validate_single_line_password(pw, "kinit_password")
}

fn validate_kerberos_credential_link(
    cfg: &SshConfig,
    self_name: &str,
    data: &VaultData,
) -> Result<()> {
    let Some(ref krb) = cfg.kerberos else {
        return Ok(());
    };
    let Some(ref linked_name) = krb.password_credential else {
        return Ok(());
    };
    if linked_name == self_name {
        return Err(OpenPassError::InvalidArgument(
            "ssh.kerberos.password_credential cannot reference the same credential (omit it when using auth: 'password' or kinit_password)".into(),
        ));
    }
    let Some(linked) = data.credentials.get(linked_name) else {
        return Err(OpenPassError::NotFound(format!(
            "kerberos password_credential '{linked_name}'"
        )));
    };
    if linked
        .ssh
        .as_ref()
        .is_some_and(|s| s.auth == SshAuthMode::Key)
        || is_private_key_secret(&linked.secret)
    {
        return Err(OpenPassError::InvalidArgument(format!(
            "kerberos password_credential '{linked_name}' stores a private key, not a login password"
        )));
    }
    validate_single_line_password(linked.secret.clone(), "kerberos password_credential")?;
    Ok(())
}

fn clear_inbound_kerberos_links(data: &mut VaultData, target_name: &str) {
    for other in data.credentials.values_mut() {
        if let Some(ref mut ssh) = other.ssh
            && let Some(ref mut krb) = ssh.kerberos
            && krb.password_credential.as_deref() == Some(target_name)
        {
            krb.password_credential = None;
        }
    }
}

fn inbound_kerberos_link_descriptions(data: &VaultData, target_name: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for other in data.credentials.values() {
        if let Some(ref ssh) = other.ssh
            && let Some(ref krb) = ssh.kerberos
            && krb.password_credential.as_deref() == Some(target_name)
        {
            targets.push(format!(
                "{} ({}@{}:{})",
                other.name, ssh.user, ssh.host, ssh.port
            ));
        }
    }
    targets
}

fn resolve_entry_kinit_password(
    entry: &CredentialEntry,
    data: &VaultData,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(ref pw) = entry.kinit_password {
        return Ok(Some(validate_kinit_password(pw.clone())?));
    }
    let Some(ref ssh) = entry.ssh else {
        return Ok(None);
    };
    if let Some(ref krb) = ssh.kerberos
        && let Some(ref linked_name) = krb.password_credential
    {
        let linked = data.credentials.get(linked_name).ok_or_else(|| {
            OpenPassError::NotFound(format!(
                "linked kerberos password_credential '{linked_name}'"
            ))
        })?;
        if linked
            .ssh
            .as_ref()
            .is_some_and(|s| s.auth == SshAuthMode::Key)
            || is_private_key_secret(&linked.secret)
        {
            return Err(OpenPassError::InvalidArgument(format!(
                "linked kerberos password_credential '{linked_name}' stores a private key"
            )));
        }
        return Ok(Some(validate_kinit_password(linked.secret.clone())?));
    }
    if ssh.auth == SshAuthMode::Password && !is_private_key_secret(&entry.secret) {
        return Ok(Some(validate_kinit_password(entry.secret.clone())?));
    }
    Ok(None)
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
    let kerberos = match cfg.kerberos.as_ref() {
        Some(krb) => Some(validate_kerberos_config(krb)?),
        None => None,
    };
    if let Some(persist) = cfg.control_persist_secs
        && persist > 3600
    {
        return Err(OpenPassError::InvalidArgument(
            "ssh control_persist_secs must be between 0 (disabled) and 3600".into(),
        ));
    }
    Ok(SshConfig {
        host,
        port: cfg.port,
        user,
        auth: cfg.auth,
        known_hosts,
        host_key,
        allowed_commands,
        kerberos,
        control_persist_secs: cfg.control_persist_secs,
    })
}

pub fn validate_kerberos_config(cfg: &KerberosConfig) -> Result<KerberosConfig> {
    let principal = cfg.principal.trim();
    if principal.is_empty()
        || principal.len() > 256
        || principal.starts_with('-')
        || !principal
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '@' | '+' | '-'))
    {
        return Err(OpenPassError::InvalidArgument(
            "kerberos principal must be 1-256 safe chars (e.g. 'user@REALM')".into(),
        ));
    }
    let ccache = match cfg.ccache.as_deref() {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty()
                || t.len() > 512
                || t.starts_with('-')
                || !t
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | ':' | '-'))
            {
                return Err(OpenPassError::InvalidArgument(
                    "kerberos ccache must be a safe path without whitespace or shell characters"
                        .into(),
                ));
            }
            Some(t.to_string())
        }
        None => None,
    };
    let renewable = cfg.renewable.trim();
    let renewable = if renewable.is_empty() {
        default_kerberos_renewable()
    } else {
        let valid_unit = renewable.ends_with(['s', 'm', 'h', 'd']);
        let digits = renewable
            .get(..renewable.len().saturating_sub(1))
            .unwrap_or("");
        if renewable.len() > 16
            || !valid_unit
            || digits.is_empty()
            || !digits.chars().all(|c| c.is_ascii_digit())
        {
            return Err(OpenPassError::InvalidArgument(
                "kerberos renewable lifetime must look like '10h' or '7d'".into(),
            ));
        }
        renewable.to_string()
    };
    let password_credential = match cfg.password_credential.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_credential_name(raw)?),
        _ => None,
    };
    Ok(KerberosConfig {
        principal: principal.to_string(),
        ccache,
        renewable,
        password_credential,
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
                auth: SshAuthMode::Key,
                known_hosts: None,
                host_key: None,
                allowed_commands: vec![],
                kerberos: None,
                control_persist_secs: None,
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

    #[test]
    fn kerberos_resolution_is_deferred_when_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let vault = VaultManager::new(
            dir.path().to_path_buf(),
            Box::new(FileKeyStore::new(dir.path().join("master.key"))),
            Box::new(StaticAuthenticator { allow: true }),
        )
        .unwrap();
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n";
        vault
            .save_credential(SaveCredentialInput {
                name: "krb-pw".into(),
                description: "Kerberos password".into(),
                secret: Zeroizing::new("secret_pw_123".into()),
                ..Default::default()
            })
            .unwrap();
        vault
            .save_credential(SaveCredentialInput {
                name: "hpc".into(),
                description: "HPC".into(),
                preset: Some("ssh".into()),
                ssh: Some(SshConfig {
                    host: "skirit.metacentrum.cz".into(),
                    port: 22,
                    user: "yoncz".into(),
                    auth: SshAuthMode::Key,
                    known_hosts: None,
                    host_key: Some("skirit.metacentrum.cz ssh-ed25519 AAAA".into()),
                    allowed_commands: vec![],
                    kerberos: Some(KerberosConfig {
                        principal: "yoncz@META".into(),
                        ccache: None,
                        renewable: "7d".into(),
                        password_credential: Some("krb-pw".into()),
                    }),
                    control_persist_secs: None,
                }),
                secret: Zeroizing::new(key.into()),
                ..Default::default()
            })
            .unwrap();

        // Simulate a legacy/corrupted vault with a dangling kerberos password_credential link
        let mut data = vault.load().unwrap();
        data.credentials
            .get_mut("hpc")
            .unwrap()
            .ssh
            .as_mut()
            .unwrap()
            .kerberos
            .as_mut()
            .unwrap()
            .password_credential = Some("ghost-missing-cred".into());
        vault.persist(&data).unwrap();

        assert!(vault.get_ssh_execution_context("hpc", false).is_ok());
        assert!(matches!(
            vault.get_ssh_execution_context("hpc", true),
            Err(OpenPassError::NotFound(_))
        ));
    }
}
