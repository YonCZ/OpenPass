use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::device::DeviceIdentity;
use crate::error::{Error, Result};

const PAIRING_TRANSCRIPT_DOMAIN: &[u8] = b"OPENPASS-DEVICE-PAIRING-V1";
const VERIFICATION_CODE_MODULUS: u32 = 1_000_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingRequest {
    pub vault_id: Uuid,
    pub request_id: Uuid,
    pub existing: DeviceIdentity,
    pub candidate: DeviceIdentity,
    pub nonce: [u8; 32],
    pub expires_at: u64,
}

impl PairingRequest {
    fn validate(&self, now: u64) -> Result<()> {
        self.existing.validate()?;
        self.candidate.validate()?;
        if self.vault_id.is_nil()
            || self.request_id.is_nil()
            || self.nonce == [0; 32]
            || self.existing.device_id == self.candidate.device_id
            || self.existing.recipient_id == self.candidate.recipient_id
            || self.existing.public_keys == self.candidate.public_keys
            || self.existing.public_keys.mlkem_public_key
                == self.candidate.public_keys.mlkem_public_key
            || self.existing.public_keys.p256_public_key
                == self.candidate.public_keys.p256_public_key
            || self.existing.writer_verifying_key == self.candidate.writer_verifying_key
        {
            return Err(Error::InvalidPairingRequest);
        }
        if now >= self.expires_at {
            return Err(Error::PairingExpired);
        }
        Ok(())
    }

    fn proof(&self) -> PairingProof {
        let transcript = pairing_transcript(self);
        let value = u32::from_be_bytes(transcript[..4].try_into().expect("four-byte prefix"))
            % VERIFICATION_CODE_MODULUS;
        PairingProof {
            request: self.clone(),
            transcript,
            comparison_hint: VerificationCode(format!("{value:06}")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationCode(String);

impl VerificationCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VerificationCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingProof {
    pub request: PairingRequest,
    pub transcript: [u8; 32],
    pub comparison_hint: VerificationCode,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PendingPairing {
    request: Option<PairingRequest>,
}

impl PendingPairing {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue(&mut self, request: PairingRequest, now: u64) -> Result<VerificationCode> {
        request.validate(now)?;
        if let Some(pending) = &self.request {
            if now < pending.expires_at {
                return Err(Error::PairingAlreadyPending);
            }
        }
        let comparison_hint = request.proof().comparison_hint;
        self.request = Some(request);
        Ok(comparison_hint)
    }

    pub fn comparison_hint(&self, request_id: Uuid, now: u64) -> Result<VerificationCode> {
        let request = self.request.as_ref().ok_or(Error::PairingRequestNotFound)?;
        if request.request_id != request_id {
            return Err(Error::PairingRequestMismatch);
        }
        request.validate(now)?;
        Ok(request.proof().comparison_hint)
    }

    pub fn consume(&mut self, request_id: Uuid, now: u64) -> Result<PairingProof> {
        let request = self.request.as_ref().ok_or(Error::PairingRequestNotFound)?;
        if request.request_id != request_id {
            return Err(Error::PairingRequestMismatch);
        }
        if now >= request.expires_at {
            self.request = None;
            return Err(Error::PairingExpired);
        }
        let request = self.request.take().expect("pending request checked above");
        Ok(request.proof())
    }

    pub fn pending(&self) -> Option<&PairingRequest> {
        self.request.as_ref()
    }
}

fn pairing_transcript(request: &PairingRequest) -> [u8; 32] {
    let mut transcript = Vec::new();
    push_field(&mut transcript, b"domain", PAIRING_TRANSCRIPT_DOMAIN);
    push_field(&mut transcript, b"vault", request.vault_id.as_bytes());
    push_field(&mut transcript, b"request", request.request_id.as_bytes());
    push_identity(&mut transcript, b"existing", &request.existing);
    push_identity(&mut transcript, b"candidate", &request.candidate);
    push_field(&mut transcript, b"nonce", &request.nonce);
    push_field(
        &mut transcript,
        b"expires-at",
        &request.expires_at.to_be_bytes(),
    );
    Sha256::digest(transcript).into()
}

fn push_identity(transcript: &mut Vec<u8>, role: &[u8], identity: &DeviceIdentity) {
    let mut encoded = Vec::new();
    push_field(&mut encoded, b"device", identity.device_id.as_bytes());
    push_field(&mut encoded, b"recipient", identity.recipient_id.as_bytes());
    push_field(
        &mut encoded,
        b"stanza-kind",
        &[identity.public_keys.stanza_kind.as_byte()],
    );
    push_field(
        &mut encoded,
        b"mlkem-public-key",
        &identity.public_keys.mlkem_public_key,
    );
    push_field(
        &mut encoded,
        b"p256-public-key",
        &identity.public_keys.p256_public_key,
    );
    push_field(
        &mut encoded,
        b"writer-verifying-key",
        &identity.writer_verifying_key,
    );
    push_field(transcript, role, &encoded);
}

fn push_field(transcript: &mut Vec<u8>, label: &[u8], value: &[u8]) {
    transcript.extend_from_slice(&(label.len() as u64).to_be_bytes());
    transcript.extend_from_slice(label);
    transcript.extend_from_slice(&(value.len() as u64).to_be_bytes());
    transcript.extend_from_slice(value);
}
