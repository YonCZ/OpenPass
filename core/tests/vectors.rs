use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use openpass_core::crypto;
use openpass_core::model::{SecretKind, VaultPayload, VaultRecord};
use serde_json::Value;
use uuid::Uuid;

fn vector(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test-vectors")
        .join(name);
    let data = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&data).unwrap()
}

fn bytes(value: &Value, field: &str) -> Vec<u8> {
    hex::decode(value[field].as_str().unwrap()).unwrap()
}

#[test]
fn hybrid_combiner_matches_vector() {
    let value = vector("hybrid.json");
    let material = crypto::HybridMaterial {
        mlkem_shared_secret: &bytes(&value, "mlkem_shared_secret"),
        p256_shared_secret: &bytes(&value, "p256_shared_secret"),
        mlkem_ciphertext: &bytes(&value, "mlkem_ciphertext"),
        p256_ciphertext: &bytes(&value, "p256_ciphertext"),
        mlkem_public_key: &bytes(&value, "mlkem_public_key"),
        p256_public_key: &bytes(&value, "p256_public_key"),
    };
    let kek = crypto::combine_hybrid_secrets(&material);
    assert_eq!(kek.as_slice(), bytes(&value, "expected_kek").as_slice());
}

#[test]
fn outer_signature_matches_vector() {
    let value = vector("signature.json");
    let signing_key_bytes: [u8; 32] = bytes(&value, "signing_key").try_into().unwrap();
    let signing_key = SigningKey::from_bytes(&signing_key_bytes);
    let header = bytes(&value, "header");
    let ciphertext = bytes(&value, "ciphertext");
    let signature = crypto::sign(&header, &ciphertext, &signing_key);
    assert_eq!(signature.as_slice(), bytes(&value, "signature").as_slice());
    assert_eq!(
        signing_key.verifying_key().as_bytes().as_slice(),
        bytes(&value, "verifying_key").as_slice()
    );
    crypto::verify(
        &header,
        &ciphertext,
        &signature,
        &signing_key.verifying_key(),
    )
    .unwrap();
}

#[test]
fn deterministic_cbor_matches_vector() {
    let value = vector("cbor_payload.json");
    let vault_id = Uuid::parse_str(value["vault_id"].as_str().unwrap()).unwrap();
    let device_id = Uuid::parse_str(value["device_id"].as_str().unwrap()).unwrap();
    let record_id = Uuid::parse_str(value["record_id"].as_str().unwrap()).unwrap();
    let modified = value["modified"].as_u64().unwrap();
    let mut payload = VaultPayload::new(vault_id);
    let mut record = VaultRecord::new(
        value["project"].as_str().unwrap().to_owned(),
        value["name"].as_str().unwrap().to_owned(),
        SecretKind::Env,
        value["value"].as_str().unwrap().to_owned(),
        device_id,
        modified,
    )
    .unwrap();
    record.id = record_id;
    payload.records.push(record);
    let encoded = payload.to_deterministic_cbor().unwrap();
    assert_eq!(encoded.as_slice(), bytes(&value, "encoded").as_slice());
    assert_eq!(
        VaultPayload::from_deterministic_cbor(encoded.as_slice()).unwrap(),
        payload
    );
}
