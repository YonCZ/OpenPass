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
    validate_env_var_name, validate_header_map,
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
    pub env_var: Option<String>,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
    #[serde(default)]
    pub allowed_clis: Vec<String>,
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
    pub env_var: Option<String>,
    pub extra_env: BTreeMap<String, String>,
    pub allowed_clis: Vec<String>,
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
            env_var: entry.env_var.clone(),
            extra_env: entry.extra_env.clone(),
            allowed_clis: entry.allowed_clis.clone(),
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        }
    }
}

/// Input specification for creating or updating a credential.
#[derive(Debug, Clone)]
pub struct SaveCredentialInput {
    pub name: String,
    pub description: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub preset: Option<String>,
    pub tags: Vec<String>,
    pub origins: Vec<String>,
    pub headers: Option<BTreeMap<String, String>>,
    pub env_var: Option<String>,
    pub extra_env: BTreeMap<String, String>,
    pub allowed_clis: Option<Vec<String>>,
    pub secret: Zeroizing<String>,
    pub overwrite: bool,
}

/// Input specification for updating non-secret metadata or renaming an existing credential.
/// Intentionally cannot modify the secret or widen allowed origins/CLIs/headers.
#[derive(Debug, Clone, Default)]
pub struct UpdateCredentialInput {
    pub name: String,
    pub new_name: Option<String>,
    pub description: Option<String>,
    pub username: Option<String>,
    pub tags: Option<Vec<String>>,
    pub extra_env: Option<BTreeMap<String, String>>,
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
        let all_secrets = data
            .credentials
            .values()
            .filter(|e| !e.secret.is_empty())
            .map(|e| e.secret.clone())
            .collect();
        Ok((entry, all_secrets))
    }

    /// Collects all secret strings in the vault (for defense-in-depth scrubbing).
    pub(crate) fn all_secrets_for_scrubbing(&self) -> Result<Vec<Zeroizing<String>>> {
        let data = self.load()?;
        Ok(data
            .credentials
            .values()
            .filter(|e| !e.secret.is_empty())
            .map(|e| e.secret.clone())
            .collect())
    }

    /// Saves or updates a credential. Always requires owner authentication (Touch ID / password).
    pub fn save_credential(&self, input: SaveCredentialInput) -> Result<CredentialSummary> {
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
        if input
            .secret
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n')
        {
            return Err(OpenPassError::InvalidArgument(
                "secret must be a single line with no NUL or newline characters".into(),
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

        let headers = match input.headers {
            Some(h) => h,
            None => preset_spec
                .as_ref()
                .map(|p| p.headers.clone())
                .unwrap_or_else(|| {
                    BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())])
                }),
        };
        validate_header_map(&headers)?;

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
        let target_desc = if !origins.is_empty() {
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
            env_var,
            extra_env,
            allowed_clis,
            secret: input.secret,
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
            && input.description.is_none()
            && input.username.is_none()
            && input.tags.is_none()
            && input.extra_env.is_none()
        {
            return Err(OpenPassError::InvalidArgument(
                "provide at least one field to update (new_name, description, username, tags, or extra_env)"
                    .into(),
            ));
        }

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
        if !data.credentials.contains_key(&old_name) {
            return Err(OpenPassError::NotFound(old_name));
        }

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

        let reason = if is_rename {
            let new_n = target_name.as_deref().unwrap_or(&old_name);
            format!("rename credential '{old_name}' to '{new_n}' in OpenPass")
        } else {
            format!("update metadata for credential '{old_name}' in OpenPass")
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
        entry.updated_at = now_epoch();

        let summary = CredentialSummary::from(&entry);
        let final_name = entry.name.clone();
        data.credentials.insert(final_name, entry);
        self.persist(&data)?;
        Ok(summary)
    }

    /// Looks up a credential for local on-screen reveal ONLY after fresh Touch ID / owner auth.
    pub(crate) fn reveal_credential(&self, name: &str) -> Result<CredentialEntry> {
        let name = validate_credential_name(name)?;
        let data = self.load()?;
        let entry = data
            .credentials
            .get(&name)
            .cloned()
            .ok_or_else(|| OpenPassError::NotFound(name.clone()))?;
        let label = match entry.username.as_deref() {
            Some(u) if !u.is_empty() => format!("'{name}' ({u})"),
            _ => format!("'{name}'"),
        };
        let reason = format!("reveal password for {label} on your screen");
        self.authenticator.authenticate(&reason)?;
        Ok(entry)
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
