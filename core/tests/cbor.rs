use ciborium::value::Value;
use openpass_core::model::{SecretKind, VaultPayload, VaultRecord};
use uuid::Uuid;

fn record(id: &str, name: &str) -> VaultRecord {
    let mut record = VaultRecord::new(
        "acme".into(),
        name.into(),
        SecretKind::ApiKey,
        format!("value-{name}"),
        Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
        1_765_000_000,
    )
    .unwrap();
    record.id = Uuid::parse_str(id).unwrap();
    record
}

fn payload() -> VaultPayload {
    let mut payload =
        VaultPayload::new(Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap());
    payload
        .records
        .push(record("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "SECOND"));
    payload
        .records
        .push(record("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "FIRST"));
    payload
}

#[test]
fn encoding_is_independent_of_record_order() {
    let payload = payload();
    let encoded = payload.to_deterministic_cbor().unwrap();
    let mut reversed = payload.clone();
    reversed.records.reverse();
    assert_eq!(
        encoded.as_slice(),
        reversed.to_deterministic_cbor().unwrap().as_slice()
    );
    let decoded = VaultPayload::from_deterministic_cbor(encoded.as_slice()).unwrap();
    assert_eq!(
        encoded.as_slice(),
        decoded.to_deterministic_cbor().unwrap().as_slice()
    );
    assert_eq!(decoded.vault_id, payload.vault_id);
    assert_eq!(decoded.records.len(), payload.records.len());
    assert!(decoded.records[0].id < decoded.records[1].id);
}

#[test]
fn parsing_rejects_non_canonical_maps_and_trailing_bytes() {
    let encoded = payload().to_deterministic_cbor().unwrap();
    let mut value: Value = ciborium::de::from_reader(encoded.as_slice()).unwrap();
    let Value::Map(entries) = &mut value else {
        panic!("expected map");
    };
    entries.reverse();
    let mut non_canonical = Vec::new();
    ciborium::ser::into_writer(&value, &mut non_canonical).unwrap();
    assert_ne!(non_canonical, encoded.as_slice());
    assert!(VaultPayload::from_deterministic_cbor(&non_canonical).is_err());

    let mut trailing = encoded.to_vec();
    trailing.push(0);
    assert!(VaultPayload::from_deterministic_cbor(&trailing).is_err());
}

#[test]
fn duplicate_record_ids_are_rejected() {
    let mut payload = payload();
    let duplicate = payload.records[0].clone();
    payload.records.push(duplicate);
    assert!(payload.to_deterministic_cbor().is_err());
}
