use std::fs::File;
use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};

const MAX_SECRET_FILE_BYTES: u64 = 256 * 1024;

/// Safely reads a secret (or field value) from a temporary owner-only file
/// produced by T3 Code's `request_secret(delivery: "file")`, then guarantees
/// the file is unlinked and its parent directory synced on EVERY exit path.
pub fn read_and_delete_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    let read_result = read_validated_file(path);
    let cleanup_ok = remove_and_sync_parent(path);
    if !cleanup_ok {
        return Err(OpenPassError::CleanupFailed);
    }
    read_result
}

/// Reads a non-secret text field file (e.g. `name` or `description` from
/// `request_secret(delivery: "file", fields: [...])`) and deletes it afterward.
pub fn read_and_delete_field_file(path: &Path) -> Result<String> {
    let val = read_and_delete_secret_file(path)?;
    Ok(val.trim().to_string())
}

#[cfg(unix)]
fn read_validated_file(path: &Path) -> Result<Zeroizing<String>> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if path.as_os_str().is_empty() || path.as_os_str().as_bytes().contains(&0) {
        return Err(OpenPassError::UnsafeSecretFile("invalid path".into()));
    }

    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        OpenPassError::UnsafeSecretFile(format!("cannot stat file {}: {e}", path.display()))
    })?;
    validate_unix_meta(&lmeta)?;

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| OpenPassError::UnsafeSecretFile(format!("cannot open file: {e}")))?;

    let fmeta = file
        .metadata()
        .map_err(|e| OpenPassError::UnsafeSecretFile(format!("cannot fstat file: {e}")))?;
    if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(OpenPassError::UnsafeSecretFile(
            "file changed between stat and open".into(),
        ));
    }
    validate_unix_meta(&fmeta)?;

    let mut buf = Zeroizing::new(Vec::with_capacity(fmeta.len() as usize));
    file.by_ref()
        .take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| OpenPassError::UnsafeSecretFile(format!("read failed: {e}")))?;
    if buf.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(OpenPassError::UnsafeSecretFile(
            "secret file exceeds 256 KiB limit".into(),
        ));
    }

    let text = String::from_utf8(std::mem::take(&mut *buf))
        .map_err(|_| OpenPassError::UnsafeSecretFile("file is not valid UTF-8".into()))?;
    // Trim a single trailing newline if present (common in secret files)
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text)
        .to_string();
    Ok(Zeroizing::new(trimmed))
}

#[cfg(unix)]
fn validate_unix_meta(meta: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if !meta.file_type().is_file() {
        return Err(OpenPassError::UnsafeSecretFile(
            "secret source must be a regular file".into(),
        ));
    }
    let uid = unsafe { libc::getuid() };
    if meta.uid() != uid {
        return Err(OpenPassError::UnsafeSecretFile(
            "secret file is not owned by current user".into(),
        ));
    }
    if meta.nlink() != 1 {
        return Err(OpenPassError::UnsafeSecretFile(
            "secret file must not have hard links".into(),
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode != 0o400 && mode != 0o600 {
        return Err(OpenPassError::UnsafeSecretFile(format!(
            "secret file must have mode 0400 or 0600, got {mode:04o}"
        )));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(OpenPassError::UnsafeSecretFile(
            "secret file exceeds 256 KiB limit".into(),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_validated_file(path: &Path) -> Result<Zeroizing<String>> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| OpenPassError::UnsafeSecretFile(e.to_string()))?;
    if !meta.file_type().is_file() || meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(OpenPassError::UnsafeSecretFile(
            "invalid secret file".into(),
        ));
    }
    let bytes = Zeroizing::new(
        std::fs::read(path).map_err(|e| OpenPassError::UnsafeSecretFile(e.to_string()))?,
    );
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| OpenPassError::UnsafeSecretFile("not valid UTF-8".into()))?;
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text)
        .to_string();
    Ok(Zeroizing::new(trimmed))
}

fn remove_and_sync_parent(path: &Path) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Some(parent) = path.parent() {
                let dir_path = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                if let Ok(dir) = File::open(dir_path) {
                    let _ = dir.sync_all();
                }
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}
