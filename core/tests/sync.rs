use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use ed25519_dalek::SigningKey;
use openpass_core::crypto;
use openpass_core::device::{DeviceDirectory, DevicePlan, DevicePublicKeys};
use openpass_core::error::Error;
use openpass_core::format::{self, KeyProvider, RecipientStanza, StanzaKind};
use openpass_core::model::{SecretKind, VaultPayload, VaultRecord};
use openpass_core::records::VaultRecords;
use openpass_core::sync::{MergeCryptography, merge_remote};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const VAULT: Uuid = Uuid::from_bytes([0x11; 16]);
const LOCAL_WRITER: Uuid = Uuid::from_bytes([0x22; 16]);
const REMOTE_WRITER: Uuid = Uuid::from_bytes([0x33; 16]);
const FIRST_RECIPIENT: Uuid = Uuid::from_bytes([0x44; 16]);
const SECOND_RECIPIENT: Uuid = Uuid::from_bytes([0x55; 16]);

struct TestProvider {
    recipient_id: Uuid,
    unwraps: Rc<Cell<usize>>,
    wraps: Rc<Cell<usize>>,
    fail_wrap: bool,
}

impl TestProvider {
    fn new(recipient_id: Uuid) -> Self {
        Self {
            recipient_id,
            unwraps: Rc::new(Cell::new(0)),
            wraps: Rc::new(Cell::new(0)),
            fail_wrap: false,
        }
    }

    fn key(&self, vault_id: Uuid) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"LVLT-SYNC-TEST-PROVIDER-v1");
        hash.update(vault_id.as_bytes());
        hash.update(self.recipient_id.as_bytes());
        hash.finalize().into()
    }
}

impl KeyProvider for TestProvider {
    fn stanza_kind(&self) -> StanzaKind {
        StanzaKind::MacSepPqHybrid
    }

    fn recipient_id(&self) -> Uuid {
        self.recipient_id
    }

    fn wrap_dek(
        &self,
        vault_id: Uuid,
        dek: &[u8; 32],
        stanza_aad: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.wraps.set(self.wraps.get() + 1);
        if self.fail_wrap {
            return Err(Error::CallbackFailed);
        }
        crypto::encrypt(dek, stanza_aad, &self.key(vault_id), &[0; 12])
    }

    fn unwrap_dek(
        &self,
        vault_id: Uuid,
        stanza: &RecipientStanza,
        stanza_aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.unwraps.set(self.unwraps.get() + 1);
        let plaintext =
            crypto::decrypt(&stanza.payload, stanza_aad, &self.key(vault_id), &[0; 12])?;
        Ok(Zeroizing::new(
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| Error::InvalidStanza)?,
        ))
    }
}

fn record(id: Uuid, device: Uuid, name: &str, value: &str, modified: u64) -> VaultRecord {
    let mut record = VaultRecord::new(
        "acme".into(),
        name.into(),
        SecretKind::ApiKey,
        value.into(),
        device,
        modified,
    )
    .unwrap();
    record.id = id;
    record
}

fn payload(records: Vec<VaultRecord>, revision: u64) -> VaultPayload {
    VaultPayload {
        vault_id: VAULT,
        records,
        conflicts: Vec::new(),
        revision,
    }
}

fn remote_envelope(
    remote: &VaultPayload,
    providers: &[&dyn KeyProvider],
    signing_key: &SigningKey,
) -> Vec<u8> {
    format::seal(remote, REMOTE_WRITER, signing_key, providers)
        .unwrap()
        .to_bytes()
        .unwrap()
}

fn public_keys(seed: u8) -> DevicePublicKeys {
    let p256_public_key = p256::SecretKey::from_slice(&[seed; 32])
        .unwrap()
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    DevicePublicKeys {
        stanza_kind: StanzaKind::MacSepPqHybrid,
        mlkem_public_key: vec![seed; 1184],
        p256_public_key,
    }
}

fn writer_public_key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

#[test]
fn every_retained_recipient_opens_staged_output_without_local_adoption() {
    let local_record = record(Uuid::from_bytes([1; 16]), LOCAL_WRITER, "LOCAL", "one", 1);
    let remote_record = record(Uuid::from_bytes([2; 16]), REMOTE_WRITER, "REMOTE", "two", 2);
    let local_payload = payload(vec![local_record], 4);
    let remote_payload = payload(vec![remote_record], 7);
    let local = VaultRecords::from_payload(local_payload.clone(), LOCAL_WRITER).unwrap();
    let first = TestProvider::new(FIRST_RECIPIENT);
    let second = TestProvider::new(SECOND_RECIPIENT);
    let removed = TestProvider::new(Uuid::from_bytes([0x66; 16]));
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let remote = remote_envelope(&remote_payload, &[&first, &removed], &signing_key);
    let second_wraps = second.wraps.clone();
    let merged = merge_remote(
        &local,
        &remote,
        MergeCryptography {
            opening_provider: &first,
            retained_providers: &[&first, &second, &second],
            signer: &signing_key,
        },
        VAULT,
        |_| Some(signing_key.verifying_key()),
    )
    .unwrap();
    assert_eq!(second_wraps.get(), 1);
    assert_eq!(merged.pending.remote_revision, 7);
    assert_eq!(merged.pending.merged_revision, 8);
    assert_eq!(merged.pending.remote_writer_id, REMOTE_WRITER);
    assert_eq!(local.revision(), 4);
    assert_eq!(local.payload().records.len(), 1);
    assert_eq!(merged.pending.records.revision(), 8);
    assert_eq!(merged.pending.records.payload().records.len(), 2);
    assert_ne!(merged.as_bytes(), remote);
    for provider in [&first, &second] {
        let opened = format::open(merged.as_bytes(), provider, VAULT, |_| {
            Some(signing_key.verifying_key())
        })
        .unwrap();
        assert_eq!(opened, *merged.pending.records.payload());
    }
    assert!(matches!(
        format::open(merged.as_bytes(), &removed, VAULT, |_| {
            Some(signing_key.verifying_key())
        }),
        Err(Error::MissingRecipient)
    ));
}

#[test]
fn authentication_failures_do_not_unwrap_advance_or_adopt() {
    let original = payload(Vec::new(), 4);
    let remote_payload = payload(Vec::new(), 7);
    let first = TestProvider::new(FIRST_RECIPIENT);
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let sealed = remote_envelope(&remote_payload, &[&first], &signing_key);
    let cases = [
        (
            "invalid-signature",
            {
                let mut bytes = sealed.clone();
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                bytes
            },
            true,
        ),
        ("untrusted", sealed.clone(), false),
        ("wrong-vault", sealed.clone(), true),
        (
            "tampered",
            {
                let mut bytes = sealed.clone();
                let offset = bytes.len() - 65;
                bytes[offset] ^= 1;
                bytes
            },
            true,
        ),
    ];
    for (name, remote, trusted) in cases {
        let local = VaultRecords::from_payload(original.clone(), LOCAL_WRITER).unwrap();
        let before = local.payload().clone();
        let result = merge_remote(
            &local,
            &remote,
            MergeCryptography {
                opening_provider: &first,
                retained_providers: &[&first],
                signer: &signing_key,
            },
            if name == "wrong-vault" {
                Uuid::from_bytes([9; 16])
            } else {
                VAULT
            },
            |_| trusted.then(|| signing_key.verifying_key()),
        );
        assert!(result.is_err(), "{name}");
        assert_eq!(local.payload(), &before, "{name}");
    }
    assert_eq!(first.unwraps.get(), 0);
}

#[test]
fn invalid_remote_records_do_not_seal_advance_or_adopt() {
    let duplicate = record(Uuid::from_bytes([1; 16]), REMOTE_WRITER, "TOKEN", "one", 1);
    let mut second = duplicate.clone();
    second.id = Uuid::from_bytes([2; 16]);
    second.value = Zeroizing::new("two".into());
    let remote_payload = payload(vec![duplicate, second], 3);
    let local = VaultRecords::new(VAULT, LOCAL_WRITER);
    let before = local.payload().clone();
    let first = TestProvider::new(FIRST_RECIPIENT);
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let remote = remote_envelope(&remote_payload, &[&first], &signing_key);
    let wraps_before = first.wraps.get();
    let result = merge_remote(
        &local,
        &remote,
        MergeCryptography {
            opening_provider: &first,
            retained_providers: &[&first],
            signer: &signing_key,
        },
        VAULT,
        |_| Some(signing_key.verifying_key()),
    );
    assert!(matches!(result, Err(Error::Malformed)));
    assert_eq!(local.payload(), &before);
    assert_eq!(first.wraps.get(), wraps_before);
    assert_eq!(first.unwraps.get(), 1);
}

#[test]
fn seal_failure_preserves_local_state() {
    let original = payload(Vec::new(), 2);
    let remote_payload = payload(Vec::new(), 3);
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let first = TestProvider::new(FIRST_RECIPIENT);
    let remote = remote_envelope(&remote_payload, &[&first], &signing_key);
    let local = VaultRecords::from_payload(original.clone(), LOCAL_WRITER).unwrap();
    let before = local.payload().clone();
    let mut failing = TestProvider::new(FIRST_RECIPIENT);
    failing.fail_wrap = true;
    let result = merge_remote(
        &local,
        &remote,
        MergeCryptography {
            opening_provider: &first,
            retained_providers: &[&failing],
            signer: &signing_key,
        },
        VAULT,
        |_| Some(signing_key.verifying_key()),
    );
    assert!(result.is_err());
    assert_eq!(local.payload(), &before);
}

#[test]
fn merged_revision_exceeds_both_inputs() {
    let first = TestProvider::new(FIRST_RECIPIENT);
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let remote_payload = payload(Vec::new(), 7);
    let remote = remote_envelope(&remote_payload, &[&first], &signing_key);
    for (local_revision, expected_merged) in [(4, 8), (9, 10)] {
        let local =
            VaultRecords::from_payload(payload(Vec::new(), local_revision), LOCAL_WRITER).unwrap();
        let merged = merge_remote(
            &local,
            &remote,
            MergeCryptography {
                opening_provider: &first,
                retained_providers: &[&first],
                signer: &signing_key,
            },
            VAULT,
            |_| Some(signing_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(merged.pending.remote_revision, 7);
        assert_eq!(merged.pending.merged_revision, expected_merged);
        assert!(merged.pending.merged_revision > local_revision);
        assert!(merged.pending.merged_revision > merged.pending.remote_revision);
        assert_eq!(local.revision(), local_revision);
    }
}

#[test]
fn merge_results_are_commutative_and_deterministic() {
    let id = Uuid::from_bytes([1; 16]);
    let base_record = record(id, LOCAL_WRITER, "TOKEN", "base", 1);
    let mut concurrent_left = base_record.clone();
    concurrent_left.value = Zeroizing::new("left".into());
    concurrent_left.modified = 2;
    concurrent_left.vclock = BTreeMap::from([(LOCAL_WRITER, 2)]);
    let mut concurrent_right = base_record.clone();
    concurrent_right.value = Zeroizing::new("right".into());
    concurrent_right.modified = 3;
    concurrent_right.vclock = BTreeMap::from([(REMOTE_WRITER, 1)]);
    let left = payload(vec![concurrent_left], 2);
    let right = payload(vec![concurrent_right], 2);
    let first = TestProvider::new(FIRST_RECIPIENT);
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let mut merged_payloads = Vec::new();
    for (local_payload, remote_payload) in [(left.clone(), right.clone()), (right, left)] {
        let local = VaultRecords::from_payload(local_payload, LOCAL_WRITER).unwrap();
        let remote = remote_envelope(&remote_payload, &[&first], &signing_key);
        let merged = merge_remote(
            &local,
            &remote,
            MergeCryptography {
                opening_provider: &first,
                retained_providers: &[&first],
                signer: &signing_key,
            },
            VAULT,
            |_| Some(signing_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(merged.pending.records.payload().conflicts.len(), 1);
        assert_eq!(merged.pending.records.revision(), 3);
        merged_payloads.push(
            merged
                .pending
                .records
                .payload()
                .to_deterministic_cbor()
                .unwrap(),
        );
    }
    assert_eq!(merged_payloads[0], merged_payloads[1]);
}

#[test]
fn device_directory_validates_keys_unique_ids_and_limits() {
    let mut invalid_keys = public_keys(1);
    invalid_keys.mlkem_public_key.pop();
    let mut directory = DeviceDirectory::default();
    assert!(matches!(
        directory.add(
            LOCAL_WRITER,
            FIRST_RECIPIENT,
            invalid_keys,
            writer_public_key(1)
        ),
        Err(Error::InvalidDeviceKeys)
    ));
    let mut invalid_keys = public_keys(1);
    invalid_keys.p256_public_key[0] = 2;
    assert!(matches!(
        directory.add(
            LOCAL_WRITER,
            FIRST_RECIPIENT,
            invalid_keys,
            writer_public_key(1)
        ),
        Err(Error::InvalidDeviceKeys)
    ));
    directory
        .add(
            LOCAL_WRITER,
            FIRST_RECIPIENT,
            public_keys(1),
            writer_public_key(1),
        )
        .unwrap();
    assert!(matches!(
        directory.add(
            LOCAL_WRITER,
            SECOND_RECIPIENT,
            public_keys(2),
            writer_public_key(2)
        ),
        Err(Error::DuplicateDevice)
    ));
    assert!(matches!(
        directory.add(
            REMOTE_WRITER,
            FIRST_RECIPIENT,
            public_keys(2),
            writer_public_key(2)
        ),
        Err(Error::DuplicateDevice)
    ));
    for index in 1..=15u8 {
        directory
            .add(
                Uuid::from_bytes([index; 16]),
                Uuid::from_bytes([index.wrapping_add(16); 16]),
                public_keys(index.wrapping_add(16)),
                writer_public_key(index.wrapping_add(16)),
            )
            .unwrap();
    }
    assert!(matches!(
        directory.add(
            Uuid::from_bytes([99; 16]),
            Uuid::from_bytes([100; 16]),
            public_keys(99),
            writer_public_key(99)
        ),
        Err(Error::LimitExceeded)
    ));
}

#[test]
fn pure_recipient_removal_and_last_writer_refusal_stay_explicit() {
    let mut directory = DeviceDirectory::new();
    directory
        .add(
            LOCAL_WRITER,
            FIRST_RECIPIENT,
            public_keys(1),
            writer_public_key(1),
        )
        .unwrap();
    directory
        .add(
            REMOTE_WRITER,
            SECOND_RECIPIENT,
            public_keys(2),
            writer_public_key(2),
        )
        .unwrap();
    let plan = DevicePlan::new(LOCAL_WRITER, directory).unwrap();
    assert!(matches!(
        plan.clone().remove(VAULT, LOCAL_WRITER),
        Err(Error::LastWriter)
    ));
    let revocation = plan.remove(VAULT, REMOTE_WRITER).unwrap();
    assert_eq!(revocation.retained_recipient_ids, vec![FIRST_RECIPIENT]);
    assert_eq!(revocation.revoked_device.device_id, REMOTE_WRITER);
    assert_eq!(revocation.revoked_device.recipient_id, SECOND_RECIPIENT);
    assert_eq!(
        revocation.revoked_device.writer_verifying_key,
        writer_public_key(2)
    );
    assert_eq!(revocation.revision_cleanup.vault_id, VAULT);
    assert_eq!(revocation.revision_cleanup.writer_device_id, REMOTE_WRITER);

    let first = TestProvider::new(FIRST_RECIPIENT);
    let second = TestProvider::new(SECOND_RECIPIENT);
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let remote_payload = payload(Vec::new(), 1);
    let remote = remote_envelope(&remote_payload, &[&first, &second], &signing_key);
    let local = VaultRecords::new(VAULT, LOCAL_WRITER);
    let merged = merge_remote(
        &local,
        &remote,
        MergeCryptography {
            opening_provider: &first,
            retained_providers: &[&first],
            signer: &signing_key,
        },
        VAULT,
        |_| Some(signing_key.verifying_key()),
    )
    .unwrap();
    let retained = format::open(merged.as_bytes(), &first, VAULT, |_| {
        Some(signing_key.verifying_key())
    })
    .unwrap();
    assert_eq!(retained, *merged.pending.records.payload());
    assert!(matches!(
        format::open(merged.as_bytes(), &second, VAULT, |_| {
            Some(signing_key.verifying_key())
        }),
        Err(Error::MissingRecipient)
    ));
}
