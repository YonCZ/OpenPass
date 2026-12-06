use ed25519_dalek::SigningKey;
use openpass_core::device::{DeviceDirectory, DeviceIdentity, DevicePlan, DevicePublicKeys};
use openpass_core::error::Error;
use openpass_core::format::StanzaKind;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use uuid::Uuid;

const VAULT: Uuid = Uuid::from_bytes([0xa0; 16]);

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

fn add_identity(directory: &mut DeviceDirectory, identity: &DeviceIdentity) -> Result<(), Error> {
    directory.add(
        identity.device_id,
        identity.recipient_id,
        identity.public_keys.clone(),
        identity.writer_verifying_key,
    )
}

#[test]
fn p256_points_are_cryptographically_validated() {
    let mut off_curve = public_keys(1);
    off_curve.p256_public_key = vec![0; 65];
    off_curve.p256_public_key[0] = 4;
    assert!(matches!(
        off_curve.validate(),
        Err(Error::InvalidDeviceKeys)
    ));

    let mut infinity = public_keys(1);
    infinity.p256_public_key = vec![0];
    assert!(matches!(infinity.validate(), Err(Error::InvalidDeviceKeys)));

    for malformed in [Vec::new(), vec![4; 64], vec![4; 66], vec![2; 65]] {
        let mut keys = public_keys(1);
        keys.p256_public_key = malformed;
        assert!(matches!(keys.validate(), Err(Error::InvalidDeviceKeys)));
    }
    assert!(public_keys(1).validate().is_ok());
}

#[test]
fn nil_and_invalid_writer_identities_are_rejected() {
    let mut directory = DeviceDirectory::new();
    let first = identity(1);
    assert!(matches!(
        directory.add(
            Uuid::nil(),
            first.recipient_id,
            first.public_keys.clone(),
            first.writer_verifying_key
        ),
        Err(Error::InvalidDeviceIdentity)
    ));
    assert!(matches!(
        directory.add(
            first.device_id,
            Uuid::nil(),
            first.public_keys.clone(),
            first.writer_verifying_key
        ),
        Err(Error::InvalidDeviceIdentity)
    ));
    let mut noncanonical_writer = [0xff; 32];
    noncanonical_writer[0] = 0xed;
    noncanonical_writer[31] = 0x7f;
    for invalid_writer in [[0; 32], noncanonical_writer] {
        assert!(matches!(
            directory.add(
                first.device_id,
                first.recipient_id,
                first.public_keys.clone(),
                invalid_writer
            ),
            Err(Error::InvalidDeviceIdentity)
        ));
    }
    let mut ed25519_identity = [0; 32];
    ed25519_identity[0] = 1;
    assert!(matches!(
        directory.add(
            first.device_id,
            first.recipient_id,
            first.public_keys.clone(),
            ed25519_identity
        ),
        Err(Error::InvalidDeviceIdentity)
    ));
}

#[test]
fn duplicate_identities_and_keys_cannot_replace_registered_writers() {
    let mut directory = DeviceDirectory::new();
    let first = identity(1);
    add_identity(&mut directory, &first).unwrap();

    let mut duplicate = identity(2);
    duplicate.device_id = first.device_id;
    assert!(matches!(
        add_identity(&mut directory, &duplicate),
        Err(Error::DuplicateDevice)
    ));
    duplicate = identity(2);
    duplicate.recipient_id = first.recipient_id;
    assert!(matches!(
        add_identity(&mut directory, &duplicate),
        Err(Error::DuplicateDevice)
    ));
    duplicate = identity(2);
    duplicate.public_keys = first.public_keys.clone();
    assert!(matches!(
        add_identity(&mut directory, &duplicate),
        Err(Error::DuplicateDevice)
    ));
    duplicate = identity(2);
    duplicate.public_keys.mlkem_public_key = first.public_keys.mlkem_public_key.clone();
    assert!(matches!(
        add_identity(&mut directory, &duplicate),
        Err(Error::DuplicateDevice)
    ));
    duplicate = identity(2);
    duplicate.public_keys.p256_public_key = first.public_keys.p256_public_key.clone();
    assert!(matches!(
        add_identity(&mut directory, &duplicate),
        Err(Error::DuplicateDevice)
    ));
    duplicate = identity(2);
    duplicate.writer_verifying_key = first.writer_verifying_key;
    assert!(matches!(
        add_identity(&mut directory, &duplicate),
        Err(Error::DuplicateDevice)
    ));

    assert_eq!(directory.len(), 1);
    assert_eq!(directory.get(first.device_id), Some(&first));
}

#[test]
fn revocation_is_only_a_staged_plan_and_preserves_original_directory() {
    let mut directory = DeviceDirectory::new();
    let current = identity(1);
    let revoked = identity(2);
    add_identity(&mut directory, &current).unwrap();
    add_identity(&mut directory, &revoked).unwrap();
    let plan = DevicePlan::new(current.device_id, directory.clone()).unwrap();

    assert!(matches!(
        plan.clone().remove(VAULT, current.device_id),
        Err(Error::LastWriter)
    ));
    assert!(matches!(
        plan.clone().remove(VAULT, id(90)),
        Err(Error::DeviceNotFound)
    ));
    let revocation = plan.remove(VAULT, revoked.device_id).unwrap();

    assert_eq!(
        revocation.retained_recipient_ids,
        vec![current.recipient_id]
    );
    assert_eq!(revocation.revoked_device, revoked);
    assert_eq!(revocation.revision_cleanup.vault_id, VAULT);
    assert_eq!(
        revocation.revision_cleanup.writer_device_id,
        revoked.device_id
    );
    assert_eq!(directory.len(), 2);
    assert!(directory.get(revoked.device_id).is_some());

    let last_writer = DeviceDirectory::new()
        .with_device(
            current.device_id,
            current.recipient_id,
            current.public_keys,
            current.writer_verifying_key,
        )
        .unwrap();
    let last_writer = DevicePlan::new(current.device_id, last_writer).unwrap();
    assert!(matches!(
        last_writer.remove(VAULT, current.device_id),
        Err(Error::LastWriter)
    ));
}
