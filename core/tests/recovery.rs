use std::fs;
use std::path::PathBuf;

use ed25519_dalek::{SigningKey, VerifyingKey};
use openpass_core::error::Error;
use openpass_core::format::Envelope;
use openpass_core::model::{Conflict, ConflictReason, SecretKind, VaultPayload, VaultRecord};
use openpass_core::recovery::{
    DEFAULT_RECOVERY_ITERATIONS, DEFAULT_RECOVERY_LANES, DEFAULT_RECOVERY_MEMORY_KIB,
    RecoveryBackup, RecoveryLimits, RecoveryParams, RecoveryWriter,
};
use uuid::Uuid;

const PASSPHRASE: &str = "recovery-passphrase-not-a-test-secret";
const CANARY: &str = "plaintext-canary-7fc68b2a";

fn params() -> RecoveryParams {
    RecoveryParams {
        memory_kib: 32,
        iterations: 1,
        lanes: 1,
    }
}

fn writer() -> (Uuid, SigningKey, RecoveryWriter) {
    let device_id = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap();
    let signer = SigningKey::from_bytes(&[19; 32]);
    let trust = RecoveryWriter::new(device_id, signer.verifying_key());
    (device_id, signer, trust)
}

fn sealed(payload: &VaultPayload) -> Vec<u8> {
    let (writer, signer, trust) = writer();
    RecoveryBackup::seal(payload, writer, &signer, &[trust], PASSPHRASE, params()).unwrap()
}

fn payload() -> VaultPayload {
    let vault_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
    let first_device = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
    let second_device = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
    let mut payload = VaultPayload::new(vault_id);
    payload.revision = 91;
    let mut record = VaultRecord::new(
        "acme".into(),
        "DATABASE_URL".into(),
        SecretKind::Env,
        CANARY.into(),
        first_device,
        1_765_000_000,
    )
    .unwrap();
    record.id = Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap();
    record.url = Some("https://db.example.test".into());
    record.username = Some("vault-user".into());
    record.set_notes("primary connection".into());
    record.vclock.insert(second_device, 8);
    let record_id = record.id;
    payload.records.push(record);

    let mut deleted = VaultRecord::new(
        "acme".into(),
        "OLD_TOKEN".into(),
        SecretKind::ApiKey,
        "obsolete".into(),
        first_device,
        1_765_000_100,
    )
    .unwrap();
    deleted.id = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();
    deleted.deleted = true;
    deleted.set_value(String::new());
    payload.records.push(deleted);

    let mut competing = VaultRecord::new(
        "acme".into(),
        "DATABASE_URL".into(),
        SecretKind::Env,
        "postgres://replica/acme".into(),
        second_device,
        1_765_000_200,
    )
    .unwrap();
    competing.id = Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap();
    competing.url = Some("postgres://replica/acme".into());
    competing.username = Some("replica-user".into());
    competing.set_notes("concurrent replica".into());
    competing.vclock.insert(first_device, 7);
    payload.conflicts.push(Conflict {
        record_id,
        reason: ConflictReason::ConcurrentEdit,
        competing_record: competing,
    });
    payload
}

fn envelope(archive: &[u8]) -> Envelope {
    Envelope::from_bytes(&archive[64..archive.len() - 32]).unwrap()
}

fn assert_no_canary(bytes: &[u8]) {
    assert!(
        bytes
            .windows(CANARY.len())
            .all(|window| window != CANARY.as_bytes())
    );
    assert!(
        bytes
            .windows(PASSPHRASE.len())
            .all(|window| window != PASSPHRASE.as_bytes())
    );
}

#[test]
fn round_trip_restores_every_payload_field_without_device_private_material() {
    let payload = payload();
    let (writer, signer, trust) = writer();
    let archive = RecoveryBackup::seal(
        &payload,
        writer,
        &signer,
        std::slice::from_ref(&trust),
        PASSPHRASE,
        params(),
    )
    .unwrap();
    drop(signer);
    let recovered = RecoveryBackup::open(
        &archive,
        payload.vault_id,
        PASSPHRASE,
        RecoveryLimits::default(),
    )
    .unwrap();
    assert_eq!(recovered.payload, payload);
    assert_eq!(recovered.trusted_writers, vec![trust]);
    assert_eq!(recovered.payload.records.len(), 2);
    assert_eq!(recovered.payload.conflicts.len(), 1);
    assert_eq!(recovered.payload.revision, 91);
    assert_no_canary(&archive);
    let debug = format!("{recovered:?}");
    assert!(!debug.contains(CANARY));
    assert!(!debug.contains(PASSPHRASE));
}

#[test]
fn fresh_archives_use_different_salts_nonces_and_ciphertexts() {
    let payload = payload();
    let first = sealed(&payload);
    let second = sealed(&payload);
    assert!(first != second);
    let first_envelope = envelope(&first);
    let second_envelope = envelope(&second);
    assert!(first_envelope.nonce != second_envelope.nonce);
    assert!(first_envelope.ciphertext != second_envelope.ciphertext);
    let first_stanza = &first_envelope.stanzas[0].payload;
    let second_stanza = &second_envelope.stanzas[0].payload;
    assert!(first_stanza[13..29] != second_stanza[13..29]);
    assert!(first_stanza[29..41] != second_stanza[29..41]);
    assert!(first_stanza[29..41].iter().any(|byte| *byte != 0));
    assert!(second_stanza[29..41].iter().any(|byte| *byte != 0));
    assert_no_canary(&first);
    assert_no_canary(&second);
}

#[test]
fn wrong_passphrase_and_hmac_tampering_fail_closed() {
    let payload = payload();
    let archive = sealed(&payload);
    let wrong = RecoveryBackup::open(
        &archive,
        payload.vault_id,
        "not-the-recovery-passphrase",
        RecoveryLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(wrong, Error::DecryptionFailed));
    let debug = format!("{wrong:?}");
    assert!(!debug.contains(CANARY));
    assert!(!debug.contains(PASSPHRASE));

    for index in [archive.len() - 33, archive.len() - 1] {
        let mut tampered = archive.clone();
        tampered[index] ^= 1;
        let result = RecoveryBackup::open(
            &tampered,
            payload.vault_id,
            PASSPHRASE,
            RecoveryLimits::default(),
        );
        assert!(matches!(result, Err(Error::DecryptionFailed)));
        let debug = format!("{:?}", result.unwrap_err());
        assert!(!debug.contains(CANARY));
        assert!(!debug.contains(PASSPHRASE));
        assert_no_canary(&tampered);
    }
}

#[test]
fn replaced_writer_and_non_passphrase_stanza_are_rejected() {
    let payload = payload();
    let archive = sealed(&payload);
    let attacker = SigningKey::from_bytes(&[77; 32]);
    let mut replaced_key = archive.clone();
    replaced_key[24..56].copy_from_slice(attacker.verifying_key().as_bytes());
    assert!(matches!(
        RecoveryBackup::open(
            &replaced_key,
            payload.vault_id,
            PASSPHRASE,
            RecoveryLimits::default(),
        ),
        Err(Error::DecryptionFailed)
    ));

    let mut replaced_writer = archive.clone();
    let unknown = Uuid::parse_str("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap();
    replaced_writer[8..24].copy_from_slice(unknown.as_bytes());
    assert!(matches!(
        RecoveryBackup::open(
            &replaced_writer,
            payload.vault_id,
            PASSPHRASE,
            RecoveryLimits::default(),
        ),
        Err(Error::DecryptionFailed)
    ));

    let mut wrong_stanza = archive;
    wrong_stanza[104] = 1;
    assert!(matches!(
        RecoveryBackup::open(
            &wrong_stanza,
            payload.vault_id,
            PASSPHRASE,
            RecoveryLimits::default(),
        ),
        Err(Error::InvalidStanza)
    ));
}

#[test]
fn invalid_parameters_and_wrong_vault_are_rejected() {
    assert_eq!(RecoveryParams::default().memory_kib, 64 * 1024);
    assert_eq!(DEFAULT_RECOVERY_MEMORY_KIB, 64 * 1024);
    assert_eq!(DEFAULT_RECOVERY_ITERATIONS, 3);
    assert_eq!(DEFAULT_RECOVERY_LANES, 1);

    let payload = payload();
    let (writer, signer, trust) = writer();
    let invalid = [
        RecoveryParams {
            memory_kib: 0,
            iterations: 1,
            lanes: 1,
        },
        RecoveryParams {
            memory_kib: 32,
            iterations: 0,
            lanes: 1,
        },
        RecoveryParams {
            memory_kib: 32,
            iterations: 1,
            lanes: 0,
        },
        RecoveryParams {
            memory_kib: 4,
            iterations: 1,
            lanes: 1,
        },
        RecoveryParams {
            memory_kib: 64 * 1024 + 1,
            iterations: 1,
            lanes: 1,
        },
        RecoveryParams {
            memory_kib: 32,
            iterations: 4,
            lanes: 1,
        },
        RecoveryParams {
            memory_kib: 32,
            iterations: 1,
            lanes: 2,
        },
    ];
    for invalid_params in invalid {
        assert!(matches!(
            RecoveryBackup::seal(
                &payload,
                writer,
                &signer,
                std::slice::from_ref(&trust),
                PASSPHRASE,
                invalid_params,
            ),
            Err(Error::LimitExceeded)
        ));
    }
    assert!(matches!(
        RecoveryBackup::seal(
            &payload,
            Uuid::new_v4(),
            &signer,
            &[trust],
            PASSPHRASE,
            params()
        ),
        Err(Error::UntrustedWriter)
    ));
    let archive = sealed(&payload);
    assert!(matches!(
        RecoveryBackup::open(
            &archive,
            Uuid::new_v4(),
            PASSPHRASE,
            RecoveryLimits::default(),
        ),
        Err(Error::VaultIdMismatch)
    ));
}

#[test]
fn truncation_trailing_bytes_and_small_archive_limits_are_rejected() {
    let payload = payload();
    let archive = sealed(&payload);
    for length in [0, 1, 55, 63, 64, archive.len() - 33, archive.len() - 1] {
        let result = RecoveryBackup::open(
            &archive[..length],
            payload.vault_id,
            PASSPHRASE,
            RecoveryLimits::default(),
        );
        assert!(result.is_err());
        assert!(!format!("{:?}", result.unwrap_err()).contains(CANARY));
    }
    let mut trailing = archive.clone();
    trailing.push(0);
    assert!(matches!(
        RecoveryBackup::open(
            &trailing,
            payload.vault_id,
            PASSPHRASE,
            RecoveryLimits::default(),
        ),
        Err(Error::Malformed)
    ));
    let limits = RecoveryLimits {
        max_archive_bytes: archive.len() - 1,
        ..RecoveryLimits::default()
    };
    assert!(matches!(
        RecoveryBackup::open(&archive, payload.vault_id, PASSPHRASE, limits),
        Err(Error::LimitExceeded)
    ));
    assert_no_canary(&archive);
}

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("openpass-recovery-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn bounded_import_and_atomic_export_preserve_existing_files() {
    let directory = TestDirectory::new();
    let payload = payload();
    let archive = sealed(&payload);
    let path = directory.path.join("vault.recovery");
    RecoveryBackup::export(&path, &archive, RecoveryLimits::default()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let read = RecoveryBackup::read(&path, RecoveryLimits::default()).unwrap();
    assert!(read == archive);
    let imported = RecoveryBackup::import(
        &path,
        payload.vault_id,
        PASSPHRASE,
        RecoveryLimits::default(),
    )
    .unwrap();
    assert_eq!(imported.payload, payload);

    fs::write(&path, b"existing-backup").unwrap();
    let small = RecoveryLimits {
        max_archive_bytes: archive.len() - 1,
        ..RecoveryLimits::default()
    };
    assert!(matches!(
        RecoveryBackup::export(&path, &archive, small),
        Err(Error::LimitExceeded)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"existing-backup");

    let directory_target = directory.path.join("target-directory");
    fs::create_dir(&directory_target).unwrap();
    assert!(
        RecoveryBackup::export(&directory_target, &archive, RecoveryLimits::default()).is_err()
    );
    assert!(directory_target.is_dir());
    for entry in fs::read_dir(&directory.path).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(!name.to_string_lossy().ends_with(".tmp"));
    }

    let oversized = directory.path.join("oversized.recovery");
    let file = fs::File::create(&oversized).unwrap();
    file.set_len(129).unwrap();
    let tiny = RecoveryLimits {
        max_archive_bytes: 128,
        ..RecoveryLimits::default()
    };
    assert!(matches!(
        RecoveryBackup::read(&oversized, tiny),
        Err(Error::LimitExceeded)
    ));
    assert_no_canary(&archive);
}

#[test]
fn rejects_malformed_manifest_public_key() {
    let payload = payload();
    let mut malformed = sealed(&payload);
    let mut invalid_key = [0u8; 32];
    let found = (0..=u8::MAX).any(|candidate| {
        invalid_key[0] = candidate;
        VerifyingKey::from_bytes(&invalid_key).is_err()
    });
    assert!(found);
    malformed[24..56].copy_from_slice(&invalid_key);
    let result = RecoveryBackup::open(
        &malformed,
        payload.vault_id,
        PASSPHRASE,
        RecoveryLimits::default(),
    );
    assert!(matches!(result, Err(Error::Malformed)));
    assert!(!format!("{:?}", result.unwrap_err()).contains(CANARY));
}
