use std::path::{Path, PathBuf};

use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};

pub const MASTER_KEY_LEN: usize = 32;

/// Abstraction for storing/retrieving the 32-byte vault master key.
pub trait KeyStore: Send + Sync {
    fn get_master_key(&self) -> Result<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>>;
    fn set_master_key(&self, key: &[u8; MASTER_KEY_LEN]) -> Result<()>;

    fn get_or_create_master_key(&self) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
        if let Some(existing) = self.get_master_key()? {
            return Ok(existing);
        }
        let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        OsRng.fill_bytes(&mut *key);
        self.set_master_key(&key)?;
        Ok(key)
    }
}

/// Abstraction for verifying interactive owner presence (e.g. Touch ID) on vault mutations.
pub trait OwnerAuthenticator: Send + Sync {
    fn authenticate(&self, reason: &str) -> Result<()>;
}

/// Default vault home directory (`$OPENPASS_HOME` or `~/.openpass`).
pub fn default_home_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("OPENPASS_HOME") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var("HOME")
        .map_err(|_| OpenPassError::Storage("HOME environment variable is not set".into()))?;
    Ok(PathBuf::from(home).join(".openpass"))
}

/// Deterministic account identifier derived from the canonical vault directory path,
/// so separate vault directories (e.g. dev vs production) never collide in Keychain.
pub fn account_id_for_dir(dir: &Path) -> String {
    let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(b"openpass-keychain-account-v1:");
    hasher.update(canonical.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("vault-{hex}")
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, c_char};
    use std::path::Path;

    use zeroize::Zeroizing;

    use super::{KeyStore, MASTER_KEY_LEN, OwnerAuthenticator, account_id_for_dir};
    use crate::error::{OpenPassError, Result};

    const KEYCHAIN_SERVICE: &str = "com.openpass.vault.master-key";

    unsafe extern "C" {
        fn openpass_keychain_get(
            service: *const c_char,
            account: *const c_char,
            out_buf: *mut u8,
            out_len: usize,
        ) -> i32;
        fn openpass_keychain_set(
            service: *const c_char,
            account: *const c_char,
            key_buf: *const u8,
            key_len: usize,
        ) -> i32;
        fn openpass_keychain_delete(service: *const c_char, account: *const c_char) -> i32;
        fn openpass_authenticate_owner(reason: *const c_char) -> i32;
    }

    pub struct MacOsKeyStore {
        service: CString,
        account: CString,
    }

    impl MacOsKeyStore {
        pub fn for_dir(dir: &Path) -> Result<Self> {
            let service = CString::new(KEYCHAIN_SERVICE)
                .map_err(|_| OpenPassError::Keychain("invalid service name".into()))?;
            let account = CString::new(account_id_for_dir(dir))
                .map_err(|_| OpenPassError::Keychain("invalid account name".into()))?;
            Ok(Self { service, account })
        }

        pub fn delete_master_key(&self) -> Result<()> {
            let rc =
                unsafe { openpass_keychain_delete(self.service.as_ptr(), self.account.as_ptr()) };
            if rc == 0 {
                Ok(())
            } else {
                Err(OpenPassError::Keychain(format!(
                    "Keychain delete failed (OSStatus {rc})"
                )))
            }
        }
    }

    impl KeyStore for MacOsKeyStore {
        fn get_master_key(&self) -> Result<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>> {
            let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
            let rc = unsafe {
                openpass_keychain_get(
                    self.service.as_ptr(),
                    self.account.as_ptr(),
                    key.as_mut_ptr(),
                    MASTER_KEY_LEN,
                )
            };
            match rc {
                0 => Ok(Some(key)),
                1 => Ok(None),
                code => Err(OpenPassError::Keychain(format!(
                    "Keychain read failed (OSStatus {code})"
                ))),
            }
        }

        fn set_master_key(&self, key: &[u8; MASTER_KEY_LEN]) -> Result<()> {
            let rc = unsafe {
                openpass_keychain_set(
                    self.service.as_ptr(),
                    self.account.as_ptr(),
                    key.as_ptr(),
                    MASTER_KEY_LEN,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(OpenPassError::Keychain(format!(
                    "Keychain write failed (OSStatus {rc})"
                )))
            }
        }
    }

    pub struct MacOsAuthenticator;

    impl OwnerAuthenticator for MacOsAuthenticator {
        fn authenticate(&self, reason: &str) -> Result<()> {
            let sanitized: String = reason
                .chars()
                .filter(|c| !c.is_control())
                .take(240)
                .collect();
            let c_reason = CString::new(sanitized)
                .map_err(|_| OpenPassError::InvalidArgument("invalid auth reason".into()))?;
            let rc = unsafe { openpass_authenticate_owner(c_reason.as_ptr()) };
            match rc {
                0 => Ok(()),
                1 => Err(OpenPassError::AuthDenied),
                -2 => Err(OpenPassError::AuthUnavailable(
                    "macOS device owner authentication is unavailable".into(),
                )),
                code => Err(OpenPassError::AuthUnavailable(format!(
                    "authentication error ({code})"
                ))),
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::{MacOsAuthenticator, MacOsKeyStore};

/// Portable file-backed key store for non-macOS systems (or isolated tests).
pub struct FileKeyStore {
    path: PathBuf,
}

impl FileKeyStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl KeyStore for FileKeyStore {
    fn get_master_key(&self) -> Result<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                if bytes.len() != MASTER_KEY_LEN {
                    return Err(OpenPassError::Keychain("corrupt master key file".into()));
                }
                let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
                key.copy_from_slice(&bytes);
                Ok(Some(key))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(OpenPassError::Keychain(e.to_string())),
        }
    }

    fn set_master_key(&self, key: &[u8; MASTER_KEY_LEN]) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| OpenPassError::Keychain(e.to_string()))?;
        }
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&self.path)
                .map_err(|e| OpenPassError::Keychain(e.to_string()))?;
            file.write_all(key)
                .map_err(|e| OpenPassError::Keychain(e.to_string()))?;
            file.sync_all()
                .map_err(|e| OpenPassError::Keychain(e.to_string()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&self.path, key).map_err(|e| OpenPassError::Keychain(e.to_string()))?;
        }
        Ok(())
    }
}

/// Platform default key store.
pub fn default_key_store(home_dir: &Path) -> Result<Box<dyn KeyStore>> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(MacOsKeyStore::for_dir(home_dir)?))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(Box::new(FileKeyStore::new(home_dir.join("master.key"))))
    }
}

/// Platform default owner authenticator (macOS Touch ID / password on macOS).
pub fn default_authenticator() -> Box<dyn OwnerAuthenticator> {
    #[cfg(target_os = "macos")]
    {
        Box::new(MacOsAuthenticator)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(FallbackTtyAuthenticator)
    }
}

#[cfg(not(target_os = "macos"))]
struct FallbackTtyAuthenticator;

#[cfg(not(target_os = "macos"))]
impl OwnerAuthenticator for FallbackTtyAuthenticator {
    fn authenticate(&self, _reason: &str) -> Result<()> {
        Ok(())
    }
}

/// Test-only authenticator that always approves or always denies.
#[derive(Debug, Clone, Copy)]
pub struct StaticAuthenticator {
    pub allow: bool,
}

impl OwnerAuthenticator for StaticAuthenticator {
    fn authenticate(&self, _reason: &str) -> Result<()> {
        if self.allow {
            Ok(())
        } else {
            Err(OpenPassError::AuthDenied)
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn macos_keychain_roundtrip_and_cleanup() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = MacOsKeyStore::for_dir(tmp.path()).unwrap();
        assert!(store.get_master_key().unwrap().is_none());

        let key = [0x42u8; MASTER_KEY_LEN];
        store.set_master_key(&key).unwrap();
        let loaded = store.get_master_key().unwrap().expect("key stored");
        assert_eq!(*loaded, key);

        // Update existing key
        let key2 = [0x99u8; MASTER_KEY_LEN];
        store.set_master_key(&key2).unwrap();
        let loaded2 = store.get_master_key().unwrap().expect("updated key");
        assert_eq!(*loaded2, key2);

        // Cleanup Keychain item
        store.delete_master_key().unwrap();
        assert!(store.get_master_key().unwrap().is_none());
    }
}
