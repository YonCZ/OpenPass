use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

pub const VAULT_FILE_NAME: &str = "vault.bin";
pub const TEMP_FILE_NAME: &str = "vault.bin.tmp";
pub const BACKUP_COUNT: u8 = 10;

#[derive(Clone, Debug)]
pub struct AtomicVaultStore {
    sync_dir: PathBuf,
    backup_dir: PathBuf,
}

impl AtomicVaultStore {
    pub fn new(sync_dir: impl Into<PathBuf>, backup_dir: impl Into<PathBuf>) -> Result<Self> {
        let sync_dir = sync_dir.into();
        let backup_dir = backup_dir.into();
        if sync_dir.as_os_str().is_empty() || backup_dir.as_os_str().is_empty() {
            return Err(Error::InvalidStorageConfig);
        }
        let absolute_sync = absolute(&sync_dir)?;
        let absolute_backup = absolute(&backup_dir)?;
        if absolute_backup.starts_with(&absolute_sync) {
            return Err(Error::InvalidStorageConfig);
        }
        if sync_dir.exists() && backup_dir.exists() {
            let canonical_sync = fs::canonicalize(&sync_dir)?;
            let canonical_backup = fs::canonicalize(&backup_dir)?;
            if canonical_backup.starts_with(&canonical_sync) {
                return Err(Error::InvalidStorageConfig);
            }
        }
        Ok(Self {
            sync_dir,
            backup_dir,
        })
    }

    pub fn sync_dir(&self) -> &Path {
        &self.sync_dir
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    pub fn vault_path(&self) -> PathBuf {
        self.sync_dir.join(VAULT_FILE_NAME)
    }

    pub fn backup_path(&self, index: u8) -> PathBuf {
        self.backup_dir
            .join(format!("{VAULT_FILE_NAME}.bak.{index}"))
    }

    pub fn save(&self, data: &[u8]) -> Result<()> {
        create_private_directory(&self.sync_dir)?;
        create_private_directory(&self.backup_dir)?;
        let canonical_sync = fs::canonicalize(&self.sync_dir)?;
        let canonical_backup = fs::canonicalize(&self.backup_dir)?;
        if canonical_backup.starts_with(&canonical_sync) {
            return Err(Error::InvalidStorageConfig);
        }
        let temporary = self.sync_dir.join(TEMP_FILE_NAME);
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            }
            let mut file = options.open(&temporary)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(data)?;
            file.sync_all()?;
            drop(file);
            self.rotate_backups()?;
            fs::rename(&temporary, self.vault_path())?;
            sync_directory(&self.sync_dir)?;
            sync_directory(&self.backup_dir)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    pub fn load(&self) -> Result<Option<Vec<u8>>> {
        let vault = self.vault_path();
        match fs::symlink_metadata(&vault) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                    return Err(Error::InvalidStorageConfig);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if metadata.uid() != unsafe { libc::getuid() }
                        || metadata.permissions().mode() & 0o077 != 0
                    {
                        return Err(Error::InvalidStorageConfig);
                    }
                }
                Ok(Some(fs::read(vault)?))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::Storage(error)),
        }
    }

    pub fn load_backup(&self, index: u8) -> Result<Vec<u8>> {
        if !(1..=BACKUP_COUNT).contains(&index) {
            return Err(Error::InvalidStorageConfig);
        }
        Ok(fs::read(self.backup_path(index))?)
    }

    fn rotate_backups(&self) -> Result<()> {
        let vault = self.vault_path();
        if !vault.exists() {
            return Ok(());
        }
        let metadata = fs::symlink_metadata(&vault)?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(Error::InvalidStorageConfig);
        }
        for index in 1..=BACKUP_COUNT {
            if let Ok(metadata) = fs::symlink_metadata(self.backup_path(index)) {
                if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                    return Err(Error::InvalidStorageConfig);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if metadata.uid() != unsafe { libc::getuid() }
                        || metadata.permissions().mode() & 0o077 != 0
                    {
                        return Err(Error::InvalidStorageConfig);
                    }
                }
            }
        }
        let oldest = self.backup_path(BACKUP_COUNT);
        if oldest.exists() {
            fs::remove_file(&oldest)?;
        }
        for index in (1..BACKUP_COUNT).rev() {
            let from = self.backup_path(index);
            if from.exists() {
                fs::rename(from, self.backup_path(index + 1))?;
            }
        }
        let newest = self.backup_path(1);
        if let Ok(metadata) = fs::symlink_metadata(&newest) {
            if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                return Err(Error::InvalidStorageConfig);
            }
        }
        fs::copy(&vault, &newest)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&newest, fs::Permissions::from_mode(0o600))?;
        }
        File::open(&newest)?.sync_all()?;
        Ok(())
    }
}

fn create_private_directory(path: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut ancestor = path;
    while !ancestor.exists() {
        missing.push(ancestor.to_path_buf());
        ancestor = ancestor.parent().ok_or(Error::InvalidStorageConfig)?;
    }
    fs::create_dir_all(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(Error::InvalidStorageConfig);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::getuid() } {
            return Err(Error::InvalidStorageConfig);
        }
        for directory in missing.into_iter().chain([path.to_path_buf()]) {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDirectory {
        path: PathBuf,
    }

    impl TestDirectory {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("openpass-storage-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn store(base: &Path) -> AtomicVaultStore {
        AtomicVaultStore::new(base.join("sync"), base.join("backups")).unwrap()
    }

    #[test]
    fn saves_atomically_and_rotates_backups() {
        let base = TestDirectory::new();
        let store = store(&base.path);
        assert_eq!(store.load().unwrap(), None);
        for index in 0..12u8 {
            store.save(format!("v{index}").as_bytes()).unwrap();
        }
        assert_eq!(store.load().unwrap().unwrap(), b"v11");
        assert_eq!(store.load_backup(1).unwrap(), b"v10");
        assert_eq!(store.load_backup(10).unwrap(), b"v1");
        assert!(store.load_backup(11).is_err());
        assert!(!store.sync_dir().join(TEMP_FILE_NAME).exists());
        assert!(!store.backup_path(11).exists());
    }

    #[test]
    fn rejects_backup_directory_inside_sync_directory() {
        let base = TestDirectory::new();
        let sync = base.path.join("sync");
        assert!(AtomicVaultStore::new(&sync, sync.join("backups")).is_err());
        assert!(AtomicVaultStore::new(&sync, base.path.join("backups")).is_ok());
    }

    #[test]
    fn writes_owner_only_permissions() {
        let base = TestDirectory::new();
        let store = store(&base.path);
        store.save(b"secret").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.vault_path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
