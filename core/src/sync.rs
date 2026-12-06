use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::format::{self, EnvelopeSigner, KeyProvider};
use crate::records::VaultRecords;

pub struct PendingMerge {
    pub records: VaultRecords,
    pub remote_writer_id: Uuid,
    pub remote_revision: u64,
    pub merged_revision: u64,
}

pub struct PreparedMerge {
    encoded: Vec<u8>,
    pub pending: PendingMerge,
}

impl PreparedMerge {
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    pub fn into_parts(self) -> (Vec<u8>, PendingMerge) {
        (self.encoded, self.pending)
    }
}

pub struct MergeCryptography<'a> {
    pub opening_provider: &'a dyn KeyProvider,
    pub retained_providers: &'a [&'a dyn KeyProvider],
    pub signer: &'a dyn EnvelopeSigner,
}

pub fn merge_remote<F>(
    local: &VaultRecords,
    remote_envelope: &[u8],
    cryptography: MergeCryptography<'_>,
    expected_vault_id: Uuid,
    trusted_writer: F,
) -> Result<PreparedMerge>
where
    F: FnOnce(Uuid) -> Option<VerifyingKey>,
{
    if local.vault_id() != expected_vault_id {
        return Err(Error::VaultIdMismatch);
    }
    let mut authenticated_writer = None;
    let remote_payload = format::open(
        remote_envelope,
        cryptography.opening_provider,
        expected_vault_id,
        |writer_device_id| {
            authenticated_writer = Some(writer_device_id);
            trusted_writer(writer_device_id)
        },
    )?;
    let remote_writer_id = authenticated_writer.ok_or(Error::UntrustedWriter)?;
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
    let merged_revision = merged.revision();
    Ok(PreparedMerge {
        encoded,
        pending: PendingMerge {
            records: merged,
            remote_writer_id,
            remote_revision,
            merged_revision,
        },
    })
}
