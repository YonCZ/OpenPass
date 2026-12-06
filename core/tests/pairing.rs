use ed25519_dalek::SigningKey;
use openpass_core::device::{DeviceDirectory, DeviceIdentity, DevicePublicKeys};
use openpass_core::error::Error;
use openpass_core::format::StanzaKind;
use openpass_core::pairing::{PairingRequest, PendingPairing};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use uuid::Uuid;

fn id(seed: u8) -> Uuid {
    Uuid::from_bytes([seed; 16])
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

fn identity(seed: u8) -> DeviceIdentity {
    DeviceIdentity {
        device_id: id(seed),
        recipient_id: id(seed.wrapping_add(100)),
        public_keys: public_keys(seed),
        writer_verifying_key: writer_public_key(seed),
    }
}

fn request() -> PairingRequest {
    PairingRequest {
        vault_id: id(1),
        request_id: id(2),
        existing: identity(10),
        candidate: identity(20),
        nonce: [3; 32],
        expires_at: 100,
    }
}

fn comparison_code(request: PairingRequest) -> String {
    PendingPairing::new()
        .issue(request, 0)
        .unwrap()
        .as_str()
        .to_owned()
}

#[test]
fn pending_enrollment_is_bounded_checked_and_single_use() {
    let request = request();
    let mut directory = DeviceDirectory::new();
    directory
        .add(
            request.existing.device_id,
            request.existing.recipient_id,
            request.existing.public_keys.clone(),
            request.existing.writer_verifying_key,
        )
        .unwrap();
    let mut pending = PendingPairing::new();
    let issued = pending.issue(request.clone(), 99).unwrap();
    assert_eq!(issued.as_str().len(), 6);
    assert!(issued.as_str().bytes().all(|byte| byte.is_ascii_digit()));
    assert!(matches!(
        pending.issue(request.clone(), 99),
        Err(Error::PairingAlreadyPending)
    ));
    assert!(matches!(
        pending.comparison_hint(id(9), 99),
        Err(Error::PairingRequestMismatch)
    ));
    assert_eq!(
        pending.comparison_hint(request.request_id, 99).unwrap(),
        issued
    );
    let proof = pending.consume(request.request_id, 99).unwrap();
    assert_eq!(proof.request, request);
    assert_eq!(proof.comparison_hint, issued);
    assert!(matches!(
        pending.consume(request.request_id, 99),
        Err(Error::PairingRequestNotFound)
    ));
    assert_eq!(directory.len(), 1);
}

#[test]
fn expiry_rejects_the_exact_boundary_and_allows_a_distinct_reissue() {
    let request = request();
    let mut pending = PendingPairing::new();
    assert!(matches!(
        pending.issue(request.clone(), request.expires_at),
        Err(Error::PairingExpired)
    ));
    pending.issue(request.clone(), 0).unwrap();
    assert!(matches!(
        pending.comparison_hint(request.request_id, request.expires_at),
        Err(Error::PairingExpired)
    ));
    assert!(matches!(
        pending.consume(request.request_id, request.expires_at),
        Err(Error::PairingExpired)
    ));
    assert!(pending.pending().is_none());

    let mut reissued = request.clone();
    reissued.request_id = id(4);
    reissued.nonce = [5; 32];
    reissued.expires_at = 200;
    let first_code = comparison_code(request);
    let reissued_code = pending.issue(reissued.clone(), 100).unwrap();
    assert_ne!(reissued_code.as_str(), first_code);
    assert!(pending.consume(reissued.request_id, 199).is_ok());
}

#[test]
fn every_transcript_identity_and_key_changes_the_comparison_hint() {
    let baseline_request = request();
    let baseline = comparison_code(baseline_request.clone());
    let mut changes = Vec::new();

    let mut changed = baseline_request.clone();
    changed.vault_id = id(50);
    changes.push(changed);
    changed = baseline_request.clone();
    changed.expires_at += 1;
    changes.push(changed);
    changed = baseline_request.clone();
    changed.request_id = id(51);
    changes.push(changed);
    changed = baseline_request.clone();
    changed.nonce[0] ^= 1;
    changes.push(changed);
    changed = baseline_request.clone();
    changed.existing.device_id = id(52);
    changes.push(changed);
    changed = baseline_request.clone();
    changed.candidate.recipient_id = id(53);
    changes.push(changed);
    changed = baseline_request.clone();
    changed.existing.public_keys.mlkem_public_key[0] ^= 1;
    changes.push(changed);
    changed = baseline_request.clone();
    changed.candidate.public_keys = public_keys(21);
    changes.push(changed);
    changed = baseline_request.clone();
    changed.existing.writer_verifying_key = writer_public_key(11);
    changes.push(changed);

    for changed in changes {
        assert_ne!(comparison_code(changed), baseline);
    }

    let zero_padded = (1..=u8::MAX)
        .map(|nonce| {
            let mut changed = baseline_request.clone();
            changed.nonce = [nonce; 32];
            comparison_code(changed)
        })
        .find(|code| code.starts_with('0'))
        .expect("a modulo-derived code with a leading zero");
    assert_eq!(zero_padded.len(), 6);
}

#[test]
fn invalid_pairing_keys_and_nil_transcript_fields_are_not_issued() {
    let mut pending = PendingPairing::new();
    let mut invalid = request();
    invalid.candidate.public_keys.p256_public_key = vec![0; 65];
    invalid.candidate.public_keys.p256_public_key[0] = 4;
    assert!(matches!(
        pending.issue(invalid, 0),
        Err(Error::InvalidDeviceKeys)
    ));

    invalid = request();
    invalid.vault_id = Uuid::nil();
    assert!(matches!(
        pending.issue(invalid, 0),
        Err(Error::InvalidPairingRequest)
    ));
    invalid = request();
    invalid.request_id = Uuid::nil();
    assert!(matches!(
        pending.issue(invalid, 0),
        Err(Error::InvalidPairingRequest)
    ));
    invalid = request();
    invalid.nonce = [0; 32];
    assert!(matches!(
        pending.issue(invalid, 0),
        Err(Error::InvalidPairingRequest)
    ));
    assert!(pending.pending().is_none());
}
