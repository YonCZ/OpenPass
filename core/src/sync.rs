use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::format::{self, EnvelopeSigner, KeyProvider};
use crate::records::VaultRecords;

pub struct MergedEnvelope {
    encoded: Vec<u8>,
}

impl MergedEnvelope {
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.encoded
    }
}

pub struct MergeCryptography<'a> {
    pub opening_provider: &'a dyn KeyProvider,
    pub retained_providers: &'a [&'a dyn KeyProvider],
    pub signer: &'a dyn EnvelopeSigner,
}

pub fn merge_remote<F, R>(
    local: &mut VaultRecords,
    remote_envelope: &[u8],
    cryptography: MergeCryptography<'_>,
    expected_vault_id: Uuid,
    trusted_writer: F,
    validate_and_advance: R,
) -> Result<MergedEnvelope>
where
    F: FnOnce(Uuid) -> Option<VerifyingKey>,
    R: FnOnce(Uuid, u64, u64) -> Result<()>,
{
    if local.vault_id() != expected_vault_id {
        return Err(Error::VaultIdMismatch);
    }
    let remote_payload = format::open(
        remote_envelope,
        cryptography.opening_provider,
        expected_vault_id,
        trusted_writer,
    )?;
    let remote = VaultRecords::from_payload(remote_payload, local.device_id())?;
    let remote_revision = remote.revision();
    let merged = local.merge(remote.payload(), local.device_id())?;
    if cryptography.retained_providers.is_empty() {
        return Err(Error::InvalidStanza);
    }
    let mut unique_providers = BTreeMap::new();
    for provider in cryptography.retained_providers {
        unique_providers
            .entry((provider.stanza_kind(), provider.recipient_id()))
            .or_insert(*provider);
    }
    if unique_providers.len() > format::MAX_STANZAS {
        return Err(Error::LimitExceeded);
    }
    let retained_providers = unique_providers.into_values().collect::<Vec<_>>();
    let envelope = format::seal_with_signer(
        merged.payload(),
        local.device_id(),
        cryptography.signer,
        &retained_providers,
    )?;
    let encoded = envelope.to_bytes()?;
    validate_and_advance(expected_vault_id, remote_revision, merged.revision())?;
    *local = merged;
    Ok(MergedEnvelope { encoded })
}
