use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;

use openpass_core::ffi::*;
use openpass_core::format::MAX_ENVELOPE_BYTES;
use openpass_core::storage::{BACKUP_COUNT, TEMP_FILE_NAME, VAULT_FILE_NAME};
use uuid::Uuid;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("openpass-storage-ffi-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn locations(&self) -> (PathBuf, PathBuf) {
        (self.0.join("sync"), self.0.join("backups"))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn encrypted_fixture(marker: u8) -> Vec<u8> {
    vec![0x4c, 0x56, 0x4c, 0x54, 0, 1, marker, 0xa5, 0x5a, 0x81, 0x18]
}

fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_encoded_bytes()
}

fn save(sync: &Path, backup: &Path, encoded: &[u8]) -> i32 {
    unsafe {
        op_vault_storage_save(
            path_bytes(sync).as_ptr(),
            path_bytes(sync).len(),
            path_bytes(backup).as_ptr(),
            path_bytes(backup).len(),
            encoded.as_ptr(),
            encoded.len(),
        )
    }
}

fn load(sync: &Path, backup: &Path) -> (i32, Option<Vec<u8>>) {
    let mut output = OpBuffer {
        data: ptr::null_mut(),
        length: 0,
    };
    let status = unsafe {
        op_vault_storage_load_maybe(
            path_bytes(sync).as_ptr(),
            path_bytes(sync).len(),
            path_bytes(backup).as_ptr(),
            path_bytes(backup).len(),
            &mut output,
        )
    };
    let present = !output.data.is_null();
    let bytes =
        present.then(|| unsafe { slice::from_raw_parts(output.data, output.length) }.to_vec());
    unsafe { op_buffer_free(&mut output) };
    assert!(output.data.is_null());
    assert_eq!(output.length, 0);
    (status, bytes)
}

#[test]
fn storage_round_trip_uses_exact_buffers_and_private_backup_layout() {
    let base = TestDirectory::new();
    let (sync, backup) = base.locations();
    let first = encrypted_fixture(1);
    let second = encrypted_fixture(2);
    assert_eq!(op_vault_storage_backup_count(), usize::from(BACKUP_COUNT));
    assert_eq!(load(&sync, &backup), (OpStatus::Ok as i32, None));
    assert_eq!(save(&sync, &backup, &first), OpStatus::Ok as i32);
    assert_eq!(
        load(&sync, &backup),
        (OpStatus::Ok as i32, Some(first.clone()))
    );
    assert_eq!(save(&sync, &backup, &second), OpStatus::Ok as i32);
    assert_eq!(load(&sync, &backup), (OpStatus::Ok as i32, Some(second)));
    assert_eq!(
        fs::read(backup.join(format!("{VAULT_FILE_NAME}.bak.1"))).unwrap(),
        first
    );
    assert!(!sync.join(format!("{VAULT_FILE_NAME}.bak.1")).exists());
    assert!(!sync.join(TEMP_FILE_NAME).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in [&sync, &backup] {
            assert_eq!(
                fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        for file in [
            sync.join(VAULT_FILE_NAME),
            backup.join(format!("{VAULT_FILE_NAME}.bak.1")),
        ] {
            assert_eq!(
                fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}

#[test]
fn storage_rejects_invalid_paths_and_preserves_empty_outputs() {
    let base = TestDirectory::new();
    let (sync, backup) = base.locations();
    let fixture = encrypted_fixture(3);
    assert_eq!(
        save(Path::new(""), &backup, &fixture),
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(
        save(Path::new("relative"), &backup, &fixture),
        OpStatus::InvalidStorageConfig as i32
    );
    assert_eq!(
        save(&sync, &sync.join("backup"), &fixture),
        OpStatus::InvalidStorageConfig as i32
    );
    assert_eq!(save(&sync, &backup, &[]), OpStatus::InvalidArgument as i32);
    let overlong = base.0.join("x".repeat(VAULT_STORAGE_PATH_MAX_BYTES + 1));
    assert_eq!(
        save(&overlong, &backup, &fixture),
        OpStatus::LimitExceeded as i32
    );
    assert_eq!(
        unsafe {
            op_vault_storage_save(
                path_bytes(&sync).as_ptr(),
                path_bytes(&sync).len(),
                path_bytes(&backup).as_ptr(),
                path_bytes(&backup).len(),
                ptr::null(),
                MAX_ENVELOPE_BYTES + 1,
            )
        },
        OpStatus::LimitExceeded as i32
    );

    let aliased = base.0.join("sync-alias");
    std::os::unix::fs::symlink(&sync, &aliased).unwrap();
    fs::create_dir_all(sync.join("nested")).unwrap();
    assert_eq!(
        load(&aliased, &sync.join("nested")).0,
        OpStatus::InvalidStorageConfig as i32
    );

    let mut output = OpBuffer {
        data: ptr::null_mut(),
        length: 0,
    };
    let status = unsafe {
        op_vault_storage_load_maybe(
            ptr::null(),
            1,
            path_bytes(&backup).as_ptr(),
            path_bytes(&backup).len(),
            &mut output,
        )
    };
    assert_eq!(status, OpStatus::InvalidArgument as i32);
    assert!(output.data.is_null());
    assert_eq!(output.length, 0);
    unsafe { op_buffer_free(&mut output) };
    assert_eq!(
        unsafe {
            op_vault_storage_load_maybe(
                path_bytes(&sync).as_ptr(),
                path_bytes(&sync).len(),
                path_bytes(&backup).as_ptr(),
                path_bytes(&backup).len(),
                ptr::null_mut(),
            )
        },
        OpStatus::InvalidArgument as i32
    );
}

#[test]
fn failed_atomic_save_preserves_current_envelope_and_removes_temporary_file() {
    let base = TestDirectory::new();
    let (sync, backup) = base.locations();
    let current = encrypted_fixture(4);
    assert_eq!(save(&sync, &backup, &current), OpStatus::Ok as i32);
    fs::create_dir(backup.join(format!("{VAULT_FILE_NAME}.bak.1"))).unwrap();
    assert_eq!(
        save(&sync, &backup, &encrypted_fixture(5)),
        OpStatus::InvalidStorageConfig as i32
    );
    assert_eq!(load(&sync, &backup), (OpStatus::Ok as i32, Some(current)));
    assert!(!sync.join(TEMP_FILE_NAME).exists());
}

#[cfg(unix)]
#[test]
fn existing_non_owner_only_backup_is_not_rotated() {
    use std::os::unix::fs::PermissionsExt;

    let base = TestDirectory::new();
    let (sync, backup) = base.locations();
    let first = encrypted_fixture(8);
    let current = encrypted_fixture(9);
    assert_eq!(save(&sync, &backup, &first), OpStatus::Ok as i32);
    assert_eq!(save(&sync, &backup, &current), OpStatus::Ok as i32);
    let newest = backup.join(format!("{VAULT_FILE_NAME}.bak.1"));
    fs::set_permissions(&newest, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        save(&sync, &backup, &encrypted_fixture(10)),
        OpStatus::InvalidStorageConfig as i32
    );
    assert_eq!(fs::read(&newest).unwrap(), first);
    assert_eq!(load(&sync, &backup), (OpStatus::Ok as i32, Some(current)));
}

#[cfg(unix)]
#[test]
fn load_rejects_non_owner_only_current_file() {
    use std::os::unix::fs::PermissionsExt;

    let base = TestDirectory::new();
    let (sync, backup) = base.locations();
    let current = encrypted_fixture(6);
    assert_eq!(save(&sync, &backup, &current), OpStatus::Ok as i32);
    fs::set_permissions(
        sync.join(VAULT_FILE_NAME),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_eq!(
        load(&sync, &backup).0,
        OpStatus::InvalidStorageConfig as i32
    );
}
