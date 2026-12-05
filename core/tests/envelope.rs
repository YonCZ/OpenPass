use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::{SigningKey, VerifyingKey};
use openpass_core::crypto;
use openpass_core::error::Error;
use openpass_core::format::{
    Envelope, KeyProvider, RecipientStanza, StanzaKind, open, seal, stanza_aad,
};
use openpass_core::model::{SecretKind, VaultPayload, VaultRecord};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

struct SoftwareProvider {
    recipient_id: Uuid,
    kind: StanzaKind,
    unwraps: Arc<AtomicUsize>,
}

impl SoftwareProvider {
    fn new(kind: StanzaKind) -> Self {
        Self {
            recipient_id: Uuid::new_v4(),
            kind,
            unwraps: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn key(&self, vault_id: Uuid) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"LVLT-INTEGRATION-PROVIDER-v1");
        hash.update(vault_id.as_bytes());
        hash.update(self.recipient_id.as_bytes());
        hash.finalize().into()
    }

    fn unwraps(&self) -> usize {
        self.unwraps.load(Ordering::SeqCst)
    }
}

impl KeyProvider for SoftwareProvider {
    fn stanza_kind(&self) -> StanzaKind {
        self.kind
    }

    fn recipient_id(&self) -> Uuid {
        self.recipient_id
    }

    fn wrap_dek(
        &self,
        vault_id: Uuid,
        dek: &[u8; 32],
        stanza_aad: &[u8],
    ) -> openpass_core::error::Result<Vec<u8>> {
        crypto::encrypt(dek, stanza_aad, &self.key(vault_id), &[0; 12])
    }

    fn unwrap_dek(
        &self,
        vault_id: Uuid,
        stanza: &RecipientStanza,
        stanza_aad: &[u8],
    ) -> openpass_core::error::Result<Zeroizing<[u8; 32]>> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        let plaintext =
            crypto::decrypt(&stanza.payload, stanza_aad, &self.key(vault_id), &[0; 12])?;
        let dek = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidStanza)?;
        Ok(Zeroizing::new(dek))
    }
}

fn payload() -> VaultPayload {
    let mut payload =
        VaultPayload::new(Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap());
    let mut record = VaultRecord::new(
        "acme".into(),
        "DATABASE_URL".into(),
        SecretKind::Env,
        "postgres://localhost/acme".into(),
        Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
        1_765_000_000,
    )
    .unwrap();
    record.id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
    payload.records.push(record);
    payload
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn trust(key: VerifyingKey) -> impl FnOnce(Uuid) -> Option<VerifyingKey> {
    move |_| Some(key)
}

#[test]
fn round_trip_selects_matching_recipient_stanza() {
    let payload = payload();
    let first = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let second = SoftwareProvider::new(StanzaKind::WindowsTpmHelloPq);
    let envelope = seal(&payload, Uuid::new_v4(), &signing_key(), &[&first, &second]).unwrap();
    assert_eq!(envelope.stanzas.len(), 2);
    let encoded = envelope.to_bytes().unwrap();
    assert_eq!(
        open(
            &encoded,
            &first,
            payload.vault_id,
            trust(signing_key().verifying_key())
        )
        .unwrap(),
        payload
    );
    assert_eq!(
        open(
            &encoded,
            &second,
            payload.vault_id,
            trust(signing_key().verifying_key())
        )
        .unwrap(),
        payload
    );
}

#[test]
fn fresh_nonce_and_dek_are_used_per_seal() {
    let payload = payload();
    let provider = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let first = seal(&payload, Uuid::new_v4(), &signing_key(), &[&provider]).unwrap();
    let second = seal(&payload, Uuid::new_v4(), &signing_key(), &[&provider]).unwrap();
    assert_ne!(first.nonce, second.nonce);
    assert_ne!(first.ciphertext, second.ciphertext);
}

#[test]
fn signature_is_verified_before_unwrap() {
    let payload = payload();
    let provider = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let envelope = seal(&payload, Uuid::new_v4(), &signing_key(), &[&provider]).unwrap();
    let mut encoded = envelope.to_bytes().unwrap();
    let last = encoded.len() - 1;
    encoded[last] ^= 0x01;
    let result = open(
        &encoded,
        &provider,
        payload.vault_id,
        trust(signing_key().verifying_key()),
    );
    assert!(matches!(result, Err(Error::InvalidSignature)));
    assert_eq!(provider.unwraps(), 0);
}

#[test]
fn untrusted_writer_and_wrong_key_are_rejected_before_unwrap() {
    let payload = payload();
    let provider = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let envelope = seal(&payload, Uuid::new_v4(), &signing_key(), &[&provider]).unwrap();
    let encoded = envelope.to_bytes().unwrap();
    assert!(matches!(
        open(&encoded, &provider, payload.vault_id, |_| None),
        Err(Error::UntrustedWriter)
    ));
    assert_eq!(provider.unwraps(), 0);
    assert!(matches!(
        open(&encoded, &provider, payload.vault_id, |_| Some(
            SigningKey::from_bytes(&[9; 32]).verifying_key()
        )),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(provider.unwraps(), 0);
}

#[test]
fn parsing_rejects_invalid_stanzas_lengths_and_trailing_bytes() {
    let payload = payload();
    let provider = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let envelope = seal(&payload, Uuid::new_v4(), &signing_key(), &[&provider]).unwrap();
    let original = envelope.to_bytes().unwrap();

    let mut unknown_kind = original.clone();
    unknown_kind[40] = 0x7f;
    assert!(matches!(
        Envelope::from_bytes(&unknown_kind),
        Err(Error::InvalidStanza)
    ));

    let mut oversized_stanza = original.clone();
    oversized_stanza[57..59].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(matches!(
        Envelope::from_bytes(&oversized_stanza),
        Err(Error::LimitExceeded)
    ));

    let header_len = envelope.header_len().unwrap();
    let mut oversized_ciphertext = original.clone();
    oversized_ciphertext[header_len - 8..header_len].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(matches!(
        Envelope::from_bytes(&oversized_ciphertext),
        Err(Error::LimitExceeded)
    ));

    let mut trailing = original;
    trailing.push(0);
    assert!(matches!(
        Envelope::from_bytes(&trailing),
        Err(Error::Malformed)
    ));
}

#[test]
fn tampered_ciphertext_fails_signature_before_decryption() {
    let payload = payload();
    let provider = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let envelope = seal(&payload, Uuid::new_v4(), &signing_key(), &[&provider]).unwrap();
    let mut encoded = envelope.to_bytes().unwrap();
    let ciphertext_offset = envelope.header_len().unwrap();
    encoded[ciphertext_offset] ^= 0x01;
    assert!(matches!(
        open(
            &encoded,
            &provider,
            payload.vault_id,
            trust(signing_key().verifying_key())
        ),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(provider.unwraps(), 0);
}

#[test]
fn missing_recipient_stanza_is_rejected() {
    let payload = payload();
    let provider = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let other = SoftwareProvider::new(StanzaKind::MacSepPqHybrid);
    let envelope = seal(&payload, Uuid::new_v4(), &signing_key(), &[&provider]).unwrap();
    let encoded = envelope.to_bytes().unwrap();
    assert!(matches!(
        open(
            &encoded,
            &other,
            payload.vault_id,
            trust(signing_key().verifying_key())
        ),
        Err(Error::MissingRecipient)
    ));
    assert_eq!(other.unwraps(), 0);
}

#[test]
fn stanza_aad_binds_vault_kind_and_recipient() {
    let vault = Uuid::new_v4();
    let recipient = Uuid::new_v4();
    let aad = stanza_aad(vault, StanzaKind::MacSepPqHybrid, recipient);
    assert_ne!(
        aad,
        stanza_aad(Uuid::new_v4(), StanzaKind::MacSepPqHybrid, recipient)
    );
    assert_ne!(
        aad,
        stanza_aad(vault, StanzaKind::PassphraseArgon2id, recipient)
    );
    assert_ne!(
        aad,
        stanza_aad(vault, StanzaKind::MacSepPqHybrid, Uuid::new_v4())
    );
}
