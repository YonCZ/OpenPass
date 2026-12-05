use std::collections::BTreeSet;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::{RngCore, rngs::OsRng};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::{Error, Result};
use crate::model::VaultPayload;

pub const MAGIC: [u8; 4] = *b"LVLT";
pub const VERSION: u16 = 1;
pub const MAX_STANZAS: usize = 16;
pub const MAX_STANZA_PAYLOAD: usize = 4 * 1024;
pub const MAX_CIPHERTEXT_BYTES: usize = 8 * 1024 * 1024;

const STANZA_HEADER_BYTES: usize = 1 + 16 + 2;
const TRAILER_BYTES: usize = 12 + 8;

pub const MAX_ENVELOPE_BYTES: usize = 4
    + 2
    + 16
    + 16
    + 2
    + MAX_STANZAS * (STANZA_HEADER_BYTES + MAX_STANZA_PAYLOAD)
    + TRAILER_BYTES
    + MAX_CIPHERTEXT_BYTES
    + 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum StanzaKind {
    MacSepPqHybrid = 0x01,
    WindowsTpmHelloPq = 0x02,
    PassphraseArgon2id = 0x03,
}

impl StanzaKind {
    pub fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0x01 => Ok(Self::MacSepPqHybrid),
            0x02 => Ok(Self::WindowsTpmHelloPq),
            0x03 => Ok(Self::PassphraseArgon2id),
            _ => Err(Error::InvalidStanza),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecipientStanza {
    pub kind: StanzaKind,
    pub recipient_id: Uuid,
    pub payload: Vec<u8>,
}

pub trait KeyProvider {
    fn stanza_kind(&self) -> StanzaKind;
    fn recipient_id(&self) -> Uuid;
    fn wrap_dek(&self, vault_id: Uuid, dek: &[u8; 32], stanza_aad: &[u8]) -> Result<Vec<u8>>;
    fn unwrap_dek(
        &self,
        vault_id: Uuid,
        stanza: &RecipientStanza,
        stanza_aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>>;
}

pub trait EnvelopeSigner {
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]>;
}

impl EnvelopeSigner for SigningKey {
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        Ok(ed25519_dalek::Signer::sign(self, message).to_bytes())
    }
}

pub fn stanza_aad(vault_id: Uuid, kind: StanzaKind, recipient_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(14 + 16 + 1 + 16);
    aad.extend_from_slice(b"LVLT-STANZA-v1");
    aad.extend_from_slice(vault_id.as_bytes());
    aad.push(kind.as_byte());
    aad.extend_from_slice(recipient_id.as_bytes());
    aad
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Envelope {
    pub vault_id: Uuid,
    pub writer_device_id: Uuid,
    pub stanzas: Vec<RecipientStanza>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub signature: [u8; 64],
}

impl Envelope {
    pub fn header_bytes(&self) -> Result<Vec<u8>> {
        encode_header(
            self.vault_id,
            self.writer_device_id,
            &self.stanzas,
            &self.nonce,
            self.ciphertext.len(),
        )
    }

    pub fn header_len(&self) -> Result<usize> {
        Ok(self.header_bytes()?.len())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(Error::LimitExceeded);
        }
        let header = self.header_bytes()?;
        let mut encoded = Vec::with_capacity(header.len() + self.ciphertext.len() + 64);
        encoded.extend_from_slice(&header);
        encoded.extend_from_slice(&self.ciphertext);
        encoded.extend_from_slice(&self.signature);
        if encoded.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(encoded)
    }

    pub fn from_bytes(encoded: &[u8]) -> Result<Self> {
        if encoded.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::LimitExceeded);
        }
        let mut reader = Reader::new(encoded);
        if reader.take(4)? != MAGIC {
            return Err(Error::InvalidMagic);
        }
        let version = reader.u16()?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let vault_id = reader.uuid()?;
        let writer_device_id = reader.uuid()?;
        let stanza_count = usize::from(reader.u16()?);
        if stanza_count == 0 {
            return Err(Error::InvalidStanza);
        }
        if stanza_count > MAX_STANZAS {
            return Err(Error::LimitExceeded);
        }
        let mut stanzas = Vec::with_capacity(stanza_count);
        for _ in 0..stanza_count {
            let kind = StanzaKind::from_byte(reader.u8()?)?;
            let recipient_id = reader.uuid()?;
            let payload_len = usize::from(reader.u16()?);
            if payload_len > MAX_STANZA_PAYLOAD {
                return Err(Error::LimitExceeded);
            }
            let payload = reader.take(payload_len)?.to_vec();
            stanzas.push(RecipientStanza {
                kind,
                recipient_id,
                payload,
            });
        }
        let nonce = reader.array::<12>()?;
        let ciphertext_len = usize::try_from(reader.u64()?).map_err(|_| Error::LimitExceeded)?;
        if ciphertext_len > MAX_CIPHERTEXT_BYTES {
            return Err(Error::LimitExceeded);
        }
        let remaining = reader.remaining();
        if remaining != ciphertext_len.checked_add(64).ok_or(Error::LimitExceeded)? {
            return Err(Error::Malformed);
        }
        let ciphertext = reader.take(ciphertext_len)?.to_vec();
        let signature = reader.array::<64>()?;
        Ok(Self {
            vault_id,
            writer_device_id,
            stanzas,
            nonce,
            ciphertext,
            signature,
        })
    }
}

pub fn seal(
    payload: &VaultPayload,
    writer_device_id: Uuid,
    signing_key: &SigningKey,
    providers: &[&dyn KeyProvider],
) -> Result<Envelope> {
    seal_with_signer(payload, writer_device_id, signing_key, providers)
}

pub fn seal_with_signer(
    payload: &VaultPayload,
    writer_device_id: Uuid,
    signer: &dyn EnvelopeSigner,
    providers: &[&dyn KeyProvider],
) -> Result<Envelope> {
    if providers.is_empty() {
        return Err(Error::InvalidStanza);
    }
    if providers.len() > MAX_STANZAS {
        return Err(Error::LimitExceeded);
    }
    let plaintext = payload.to_deterministic_cbor()?;
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *dek);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut stanzas = Vec::with_capacity(providers.len());
    let mut seen = BTreeSet::new();
    for provider in providers {
        let kind = provider.stanza_kind();
        let recipient_id = provider.recipient_id();
        if !seen.insert((kind, recipient_id)) {
            return Err(Error::InvalidStanza);
        }
        let aad = stanza_aad(payload.vault_id, kind, recipient_id);
        let wrapped = provider.wrap_dek(payload.vault_id, &dek, &aad)?;
        if wrapped.len() > MAX_STANZA_PAYLOAD {
            return Err(Error::LimitExceeded);
        }
        stanzas.push(RecipientStanza {
            kind,
            recipient_id,
            payload: wrapped,
        });
    }
    stanzas.sort_by(|left, right| {
        left.recipient_id
            .cmp(&right.recipient_id)
            .then(left.kind.cmp(&right.kind))
    });
    let ciphertext_len = plaintext
        .len()
        .checked_add(16)
        .ok_or(Error::LimitExceeded)?;
    let header = encode_header(
        payload.vault_id,
        writer_device_id,
        &stanzas,
        &nonce,
        ciphertext_len,
    )?;
    let ciphertext = crypto::encrypt(plaintext.as_slice(), &header, &dek, &nonce)?;
    if ciphertext.len() != ciphertext_len {
        return Err(Error::EncryptionFailed);
    }
    let signature = signer.sign(&crypto::signature_digest(&header, &ciphertext))?;
    Ok(Envelope {
        vault_id: payload.vault_id,
        writer_device_id,
        stanzas,
        nonce,
        ciphertext,
        signature,
    })
}

struct AuthenticatedEnvelope {
    envelope: Envelope,
    header: Vec<u8>,
}

impl AuthenticatedEnvelope {
    fn parse<F>(encoded: &[u8], expected_vault_id: Uuid, trusted_writer: F) -> Result<Self>
    where
        F: FnOnce(Uuid) -> Option<VerifyingKey>,
    {
        let envelope = Envelope::from_bytes(encoded)?;
        if envelope.vault_id != expected_vault_id {
            return Err(Error::VaultIdMismatch);
        }
        let verifying_key =
            trusted_writer(envelope.writer_device_id).ok_or(Error::UntrustedWriter)?;
        let header = envelope.header_bytes()?;
        crypto::verify(
            &header,
            &envelope.ciphertext,
            &envelope.signature,
            &verifying_key,
        )?;
        Ok(Self { envelope, header })
    }

    fn decrypt(&self, provider: &dyn KeyProvider) -> Result<VaultPayload> {
        let wanted_kind = provider.stanza_kind();
        let wanted_recipient = provider.recipient_id();
        let stanza = self
            .envelope
            .stanzas
            .iter()
            .find(|stanza| stanza.kind == wanted_kind && stanza.recipient_id == wanted_recipient)
            .ok_or(Error::MissingRecipient)?;
        let aad = stanza_aad(self.envelope.vault_id, stanza.kind, stanza.recipient_id);
        let dek = provider.unwrap_dek(self.envelope.vault_id, stanza, &aad)?;
        let plaintext = crypto::decrypt(
            &self.envelope.ciphertext,
            &self.header,
            &dek,
            &self.envelope.nonce,
        )?;
        let payload = VaultPayload::from_deterministic_cbor(plaintext.as_slice())?;
        if payload.vault_id != self.envelope.vault_id {
            return Err(Error::VaultIdMismatch);
        }
        Ok(payload)
    }
}

pub fn open<F>(
    encoded: &[u8],
    provider: &dyn KeyProvider,
    expected_vault_id: Uuid,
    trusted_writer: F,
) -> Result<VaultPayload>
where
    F: FnOnce(Uuid) -> Option<VerifyingKey>,
{
    AuthenticatedEnvelope::parse(encoded, expected_vault_id, trusted_writer)?.decrypt(provider)
}

pub fn open_recipients<F>(
    encoded: &[u8],
    providers: &[&dyn KeyProvider],
    expected_vault_id: Uuid,
    trusted_writer: F,
) -> Result<VaultPayload>
where
    F: FnOnce(Uuid) -> Option<VerifyingKey>,
{
    let authenticated = AuthenticatedEnvelope::parse(encoded, expected_vault_id, trusted_writer)?;
    for provider in providers {
        match authenticated.decrypt(*provider) {
            Err(Error::MissingRecipient) => {}
            result => return result,
        }
    }
    Err(Error::MissingRecipient)
}

fn encode_header(
    vault_id: Uuid,
    writer_device_id: Uuid,
    stanzas: &[RecipientStanza],
    nonce: &[u8; 12],
    ciphertext_len: usize,
) -> Result<Vec<u8>> {
    if stanzas.is_empty() {
        return Err(Error::InvalidStanza);
    }
    if stanzas.len() > MAX_STANZAS || ciphertext_len > MAX_CIPHERTEXT_BYTES {
        return Err(Error::LimitExceeded);
    }
    let stanza_count = u16::try_from(stanzas.len()).map_err(|_| Error::LimitExceeded)?;
    let ciphertext_len = u64::try_from(ciphertext_len).map_err(|_| Error::LimitExceeded)?;
    let mut header = Vec::with_capacity(
        4 + 2 + 16 + 16 + 2 + stanzas.len() * STANZA_HEADER_BYTES + TRAILER_BYTES,
    );
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&VERSION.to_be_bytes());
    header.extend_from_slice(vault_id.as_bytes());
    header.extend_from_slice(writer_device_id.as_bytes());
    header.extend_from_slice(&stanza_count.to_be_bytes());
    for stanza in stanzas {
        if stanza.payload.len() > MAX_STANZA_PAYLOAD {
            return Err(Error::LimitExceeded);
        }
        let payload_len = u16::try_from(stanza.payload.len()).map_err(|_| Error::LimitExceeded)?;
        header.push(stanza.kind.as_byte());
        header.extend_from_slice(stanza.recipient_id.as_bytes());
        header.extend_from_slice(&payload_len.to_be_bytes());
        header.extend_from_slice(&stanza.payload);
    }
    header.extend_from_slice(nonce);
    header.extend_from_slice(&ciphertext_len.to_be_bytes());
    Ok(header)
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(Error::LimitExceeded)?;
        let slice = self.data.get(self.position..end).ok_or(Error::Malformed)?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array::<2>()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    fn uuid(&mut self) -> Result<Uuid> {
        Ok(Uuid::from_bytes(self.array::<16>()?))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::model::{SecretKind, VaultRecord};

    struct TestProvider {
        recipient_id: Uuid,
        kind: StanzaKind,
        unwraps: Arc<AtomicUsize>,
    }

    impl TestProvider {
        fn new(kind: StanzaKind) -> Self {
            Self {
                recipient_id: Uuid::new_v4(),
                kind,
                unwraps: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn key(&self, vault_id: Uuid) -> [u8; 32] {
            let mut hash = Sha256::new();
            hash.update(b"LVLT-TEST-PROVIDER-v1");
            hash.update(vault_id.as_bytes());
            hash.update(self.recipient_id.as_bytes());
            hash.finalize().into()
        }
    }

    impl KeyProvider for TestProvider {
        fn stanza_kind(&self) -> StanzaKind {
            self.kind
        }

        fn recipient_id(&self) -> Uuid {
            self.recipient_id
        }

        fn wrap_dek(&self, vault_id: Uuid, dek: &[u8; 32], stanza_aad: &[u8]) -> Result<Vec<u8>> {
            crypto::encrypt(dek, stanza_aad, &self.key(vault_id), &[0; 12])
        }

        fn unwrap_dek(
            &self,
            vault_id: Uuid,
            stanza: &RecipientStanza,
            stanza_aad: &[u8],
        ) -> Result<Zeroizing<[u8; 32]>> {
            self.unwraps.fetch_add(1, Ordering::SeqCst);
            let plaintext = crypto::decrypt(
                stanza.payload.as_slice(),
                stanza_aad,
                &self.key(vault_id),
                &[0; 12],
            )?;
            let dek = plaintext
                .as_slice()
                .try_into()
                .map_err(|_| Error::InvalidStanza)?;
            Ok(Zeroizing::new(dek))
        }
    }

    fn payload() -> VaultPayload {
        let device_id = Uuid::new_v4();
        let mut payload = VaultPayload::new(Uuid::new_v4());
        payload.records.push(
            VaultRecord::new(
                "acme".into(),
                "DATABASE_URL".into(),
                SecretKind::Env,
                "postgres://localhost/acme".into(),
                device_id,
                1_765_000_000,
            )
            .unwrap(),
        );
        payload
    }

    fn sealed(payload: &VaultPayload) -> (Envelope, SigningKey, TestProvider) {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let provider = TestProvider::new(StanzaKind::MacSepPqHybrid);
        let envelope = seal(payload, Uuid::new_v4(), &signing_key, &[&provider]).unwrap();
        (envelope, signing_key, provider)
    }

    #[test]
    fn seal_open_round_trip() {
        let payload = payload();
        let (envelope, signing_key, provider) = sealed(&payload);
        let encoded = envelope.to_bytes().unwrap();
        let opened = open(&encoded, &provider, payload.vault_id, |_| {
            Some(signing_key.verifying_key())
        })
        .unwrap();
        assert_eq!(opened, payload);
    }

    #[test]
    fn recipient_candidates_share_one_authentication() {
        let payload = payload();
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let present = TestProvider::new(StanzaKind::MacSepPqHybrid);
        let missing = TestProvider::new(StanzaKind::MacSepPqHybrid);
        let encoded = seal(&payload, Uuid::new_v4(), &signing_key, &[&present])
            .unwrap()
            .to_bytes()
            .unwrap();
        let trust_checks = AtomicUsize::new(0);
        let opened = open_recipients(&encoded, &[&missing, &present], payload.vault_id, |_| {
            trust_checks.fetch_add(1, Ordering::SeqCst);
            Some(signing_key.verifying_key())
        })
        .unwrap();
        assert_eq!(opened, payload);
        assert_eq!(trust_checks.load(Ordering::SeqCst), 1);
        assert_eq!(missing.unwraps.load(Ordering::SeqCst), 0);
        assert_eq!(present.unwraps.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn signature_is_verified_before_unwrap() {
        let payload = payload();
        let (envelope, signing_key, provider) = sealed(&payload);
        let mut encoded = envelope.to_bytes().unwrap();
        let signature_offset = encoded.len() - 1;
        encoded[signature_offset] ^= 0x01;
        let result = open(&encoded, &provider, payload.vault_id, |_| {
            Some(signing_key.verifying_key())
        });
        assert!(matches!(result, Err(Error::InvalidSignature)));
        assert_eq!(provider.unwraps.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn untrusted_writer_is_rejected_before_unwrap() {
        let payload = payload();
        let (envelope, _signing_key, provider) = sealed(&payload);
        let encoded = envelope.to_bytes().unwrap();
        let result = open(&encoded, &provider, payload.vault_id, |_| None);
        assert!(matches!(result, Err(Error::UntrustedWriter)));
        assert_eq!(provider.unwraps.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rejects_unknown_stanza_kind() {
        let payload = payload();
        let (envelope, _signing_key, _provider) = sealed(&payload);
        let mut encoded = envelope.to_bytes().unwrap();
        encoded[40] = 0x7f;
        assert!(matches!(
            Envelope::from_bytes(&encoded),
            Err(Error::InvalidStanza)
        ));
    }

    #[test]
    fn rejects_trailing_bytes_and_oversized_lengths() {
        let payload = payload();
        let (envelope, _signing_key, _provider) = sealed(&payload);
        let mut encoded = envelope.to_bytes().unwrap();
        let original = encoded.clone();
        encoded.push(0);
        assert!(matches!(
            Envelope::from_bytes(&encoded),
            Err(Error::Malformed)
        ));

        let mut oversized_stanza = original.clone();
        oversized_stanza[57..59].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(
            Envelope::from_bytes(&oversized_stanza),
            Err(Error::LimitExceeded)
        ));

        let header_len = envelope.header_len().unwrap();
        let mut oversized_ciphertext = original;
        oversized_ciphertext[header_len - 8..header_len].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(
            Envelope::from_bytes(&oversized_ciphertext),
            Err(Error::LimitExceeded)
        ));
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let payload = payload();
        let (envelope, signing_key, provider) = sealed(&payload);
        let mut encoded = envelope.to_bytes().unwrap();
        let ciphertext_offset = envelope.header_len().unwrap();
        encoded[ciphertext_offset] ^= 0x01;
        let result = open(&encoded, &provider, payload.vault_id, |_| {
            Some(signing_key.verifying_key())
        });
        assert!(matches!(result, Err(Error::InvalidSignature)));
        assert_eq!(provider.unwraps.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rejects_wrong_vault_id() {
        let payload = payload();
        let (envelope, signing_key, provider) = sealed(&payload);
        let encoded = envelope.to_bytes().unwrap();
        let result = open(&encoded, &provider, Uuid::new_v4(), |_| {
            Some(signing_key.verifying_key())
        });
        assert!(matches!(result, Err(Error::VaultIdMismatch)));
    }
}
