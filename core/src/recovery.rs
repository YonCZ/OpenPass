use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::VerifyingKey;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::{Error, Result};
use crate::format::{
    self, EnvelopeSigner, KeyProvider, MAX_ENVELOPE_BYTES, RecipientStanza, StanzaKind,
};
use crate::model::VaultPayload;

pub const RECOVERY_ARCHIVE_VERSION: u16 = 1;
pub const DEFAULT_RECOVERY_MEMORY_KIB: u32 = 64 * 1024;
pub const DEFAULT_RECOVERY_ITERATIONS: u32 = 3;
pub const DEFAULT_RECOVERY_LANES: u32 = 1;

const MAGIC: [u8; 4] = *b"LVRC";
const HMAC_LABEL: &[u8] = b"LVLT-RECOVERY-ARCHIVE-v1";
const ARCHIVE_HEADER_BYTES: usize = 4 + 2 + 2 + 8;
const ARCHIVE_HMAC_BYTES: usize = 32;
const MANIFEST_ENTRY_BYTES: usize = 16 + 32;
const MAX_MANIFEST_WRITERS: usize = 16;
const STANZA_VERSION: u8 = 1;
const STANZA_SALT_BYTES: usize = 16;
const WRAP_NONCE_BYTES: usize = 12;
const WRAPPED_DEK_BYTES: usize = 32 + 16;
const RECOVERY_STANZA_BYTES: usize =
    1 + 4 + 4 + 4 + STANZA_SALT_BYTES + WRAP_NONCE_BYTES + WRAPPED_DEK_BYTES;
const MIN_ARCHIVE_BYTES: usize = ARCHIVE_HEADER_BYTES + MANIFEST_ENTRY_BYTES + ARCHIVE_HMAC_BYTES;

pub const MAX_RECOVERY_ARCHIVE_BYTES: usize = MIN_ARCHIVE_BYTES + MAX_ENVELOPE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl Default for RecoveryParams {
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_RECOVERY_MEMORY_KIB,
            iterations: DEFAULT_RECOVERY_ITERATIONS,
            lanes: DEFAULT_RECOVERY_LANES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryLimits {
    pub max_archive_bytes: usize,
    pub max_memory_kib: u32,
    pub max_iterations: u32,
    pub max_lanes: u32,
}

impl Default for RecoveryLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: MAX_RECOVERY_ARCHIVE_BYTES,
            max_memory_kib: DEFAULT_RECOVERY_MEMORY_KIB,
            max_iterations: DEFAULT_RECOVERY_ITERATIONS,
            max_lanes: DEFAULT_RECOVERY_LANES,
        }
    }
}

impl RecoveryLimits {
    fn archive_bytes(self) -> usize {
        self.max_archive_bytes.min(MAX_RECOVERY_ARCHIVE_BYTES)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryWriter {
    pub device_id: Uuid,
    pub public_key: VerifyingKey,
}

impl RecoveryWriter {
    pub fn new(device_id: Uuid, public_key: VerifyingKey) -> Self {
        Self {
            device_id,
            public_key,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredVault {
    pub payload: VaultPayload,
    pub trusted_writers: Vec<RecoveryWriter>,
}

pub struct RecoveryBackup;

impl RecoveryBackup {
    pub fn seal(
        payload: &VaultPayload,
        writer_device_id: Uuid,
        signer: &dyn EnvelopeSigner,
        trusted_writers: &[RecoveryWriter],
        passphrase: &str,
        params: RecoveryParams,
    ) -> Result<Vec<u8>> {
        RecoveryLimits::default().validate(params)?;
        let manifest = encode_manifest(writer_device_id, trusted_writers)?;
        let mut salt = [0u8; STANZA_SALT_BYTES];
        OsRng.fill_bytes(&mut salt);
        let mut wrap_nonce = [0u8; WRAP_NONCE_BYTES];
        fill_nonzero(&mut wrap_nonce);
        let (wrap_key, hmac_key) = derive_keys(passphrase.as_bytes(), &salt, params)?;
        let provider = PassphraseProvider {
            recipient_id: Uuid::new_v4(),
            params,
            salt,
            wrap_nonce,
            wrap_key,
        };
        let envelope = format::seal_with_signer(payload, writer_device_id, signer, &[&provider])?;
        let envelope = envelope.to_bytes()?;
        encode_archive(&manifest, &envelope, |prefix| {
            archive_hmac(&hmac_key, prefix)
        })
    }

    pub fn open(
        bytes: &[u8],
        expected_vault_id: Uuid,
        passphrase: &str,
        limits: RecoveryLimits,
    ) -> Result<RecoveredVault> {
        let archive = parse_archive(bytes, limits)?;
        let envelope = format::Envelope::from_bytes(archive.envelope)?;
        if envelope.vault_id != expected_vault_id {
            return Err(Error::VaultIdMismatch);
        }
        if envelope.stanzas.len() != 1 || envelope.stanzas[0].kind != StanzaKind::PassphraseArgon2id
        {
            return Err(Error::InvalidStanza);
        }
        let stanza = &envelope.stanzas[0];
        let recovery_stanza = RecoveryStanza::from_bytes(&stanza.payload)?;
        limits.validate(recovery_stanza.params)?;
        let (wrap_key, hmac_key) = derive_keys(
            passphrase.as_bytes(),
            &recovery_stanza.salt,
            recovery_stanza.params,
        )?;
        let mut mac = hmac(&hmac_key)?;
        mac.update(HMAC_LABEL);
        mac.update(archive.authenticated);
        mac.verify_slice(archive.hmac)
            .map_err(|_| Error::DecryptionFailed)?;
        let provider = PassphraseProvider {
            recipient_id: stanza.recipient_id,
            params: recovery_stanza.params,
            salt: recovery_stanza.salt,
            wrap_nonce: recovery_stanza.wrap_nonce,
            wrap_key,
        };
        let trusted_writers = archive.writers;
        let payload = format::open(archive.envelope, &provider, expected_vault_id, |writer| {
            trusted_writers
                .iter()
                .find(|entry| entry.device_id == writer)
                .map(|entry| entry.public_key)
        })?;
        Ok(RecoveredVault {
            payload,
            trusted_writers,
        })
    }

    pub fn read(path: impl AsRef<Path>, limits: RecoveryLimits) -> Result<Vec<u8>> {
        read_bounded(path.as_ref(), limits.archive_bytes())
    }

    pub fn import(
        path: impl AsRef<Path>,
        expected_vault_id: Uuid,
        passphrase: &str,
        limits: RecoveryLimits,
    ) -> Result<RecoveredVault> {
        let archive = Self::read(path, limits)?;
        Self::open(&archive, expected_vault_id, passphrase, limits)
    }

    pub fn export(path: impl AsRef<Path>, archive: &[u8], limits: RecoveryLimits) -> Result<()> {
        if archive.len() > limits.archive_bytes() {
            return Err(Error::LimitExceeded);
        }
        write_atomic(path.as_ref(), archive)
    }
}

struct ParsedArchive<'a> {
    writers: Vec<RecoveryWriter>,
    envelope: &'a [u8],
    authenticated: &'a [u8],
    hmac: &'a [u8],
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct RecoveryStanza {
    params: RecoveryParams,
    salt: [u8; STANZA_SALT_BYTES],
    wrap_nonce: [u8; WRAP_NONCE_BYTES],
}

impl RecoveryStanza {
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != RECOVERY_STANZA_BYTES {
            return Err(Error::InvalidStanza);
        }
        let mut reader = Reader::new(bytes);
        let version = reader.u8()?;
        if version != STANZA_VERSION {
            return Err(Error::UnsupportedVersion(u16::from(version)));
        }
        let params = RecoveryParams {
            memory_kib: reader.u32()?,
            iterations: reader.u32()?,
            lanes: reader.u32()?,
        };
        let salt = reader.array::<STANZA_SALT_BYTES>()?;
        let wrap_nonce = reader.array::<WRAP_NONCE_BYTES>()?;
        if wrap_nonce.iter().all(|byte| *byte == 0) {
            return Err(Error::InvalidStanza);
        }
        if reader.remaining() != WRAPPED_DEK_BYTES {
            return Err(Error::InvalidStanza);
        }
        Ok(Self {
            params,
            salt,
            wrap_nonce,
        })
    }
}

struct PassphraseProvider {
    recipient_id: Uuid,
    params: RecoveryParams,
    salt: [u8; STANZA_SALT_BYTES],
    wrap_nonce: [u8; WRAP_NONCE_BYTES],
    wrap_key: Zeroizing<[u8; 32]>,
}

impl KeyProvider for PassphraseProvider {
    fn stanza_kind(&self) -> StanzaKind {
        StanzaKind::PassphraseArgon2id
    }

    fn recipient_id(&self) -> Uuid {
        self.recipient_id
    }

    fn wrap_dek(&self, _vault_id: Uuid, dek: &[u8; 32], stanza_aad: &[u8]) -> Result<Vec<u8>> {
        let wrapped = crypto::encrypt(dek, stanza_aad, &self.wrap_key, &self.wrap_nonce)?;
        if wrapped.len() != WRAPPED_DEK_BYTES {
            return Err(Error::EncryptionFailed);
        }
        let mut payload = Vec::with_capacity(RECOVERY_STANZA_BYTES);
        payload.push(STANZA_VERSION);
        payload.extend_from_slice(&self.params.memory_kib.to_be_bytes());
        payload.extend_from_slice(&self.params.iterations.to_be_bytes());
        payload.extend_from_slice(&self.params.lanes.to_be_bytes());
        payload.extend_from_slice(&self.salt);
        payload.extend_from_slice(&self.wrap_nonce);
        payload.extend_from_slice(&wrapped);
        Ok(payload)
    }

    fn unwrap_dek(
        &self,
        _vault_id: Uuid,
        stanza: &RecipientStanza,
        stanza_aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        #[cfg(test)]
        record_unwrap();
        let parsed = RecoveryStanza::from_bytes(&stanza.payload)?;
        if parsed.params != self.params
            || parsed.salt != self.salt
            || parsed.wrap_nonce != self.wrap_nonce
        {
            return Err(Error::InvalidStanza);
        }
        let wrapped_offset = RECOVERY_STANZA_BYTES - WRAPPED_DEK_BYTES;
        let plaintext = crypto::decrypt(
            &stanza.payload[wrapped_offset..],
            stanza_aad,
            &self.wrap_key,
            &self.wrap_nonce,
        )?;
        let dek = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidStanza)?;
        Ok(Zeroizing::new(dek))
    }
}

impl RecoveryLimits {
    fn validate(self, params: RecoveryParams) -> Result<()> {
        let minimum_memory = params.lanes.checked_mul(8).ok_or(Error::LimitExceeded)?;
        if params.memory_kib == 0
            || params.iterations == 0
            || params.lanes == 0
            || params.memory_kib < minimum_memory
            || params.memory_kib > self.max_memory_kib
            || params.iterations > self.max_iterations
            || params.lanes > self.max_lanes
        {
            return Err(Error::LimitExceeded);
        }
        params
            .memory_kib
            .checked_mul(params.iterations)
            .ok_or(Error::LimitExceeded)?;
        params
            .memory_kib
            .checked_mul(params.lanes)
            .ok_or(Error::LimitExceeded)?;
        Ok(())
    }
}

type RecoveryKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn derive_keys(
    passphrase: &[u8],
    salt: &[u8; STANZA_SALT_BYTES],
    recovery: RecoveryParams,
) -> Result<RecoveryKeys> {
    #[cfg(test)]
    record_derive();
    let params = Params::new(
        recovery.memory_kib,
        recovery.iterations,
        recovery.lanes,
        Some(64),
    )
    .map_err(|_| Error::LimitExceeded)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into(passphrase, salt, &mut *derived)
        .map_err(|_| Error::DecryptionFailed)?;
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    let mut hmac_key = Zeroizing::new([0u8; 32]);
    wrap_key.copy_from_slice(&derived[..32]);
    hmac_key.copy_from_slice(&derived[32..]);
    Ok((wrap_key, hmac_key))
}

fn hmac(key: &[u8; 32]) -> Result<Hmac<Sha256>> {
    <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| Error::InvalidStanza)
}

fn archive_hmac(key: &[u8; 32], authenticated: &[u8]) -> Result<[u8; 32]> {
    let mut mac = hmac(key)?;
    mac.update(HMAC_LABEL);
    mac.update(authenticated);
    Ok(mac.finalize().into_bytes().into())
}

fn encode_manifest(writer: Uuid, writers: &[RecoveryWriter]) -> Result<Vec<u8>> {
    if writers.len() != 1 || writers[0].device_id != writer {
        return Err(Error::UntrustedWriter);
    }
    let mut encoded = Vec::with_capacity(2 + MANIFEST_ENTRY_BYTES);
    encoded.extend_from_slice(&1u16.to_be_bytes());
    encoded.extend_from_slice(writer.as_bytes());
    encoded.extend_from_slice(writers[0].public_key.as_bytes());
    Ok(encoded)
}

fn encode_archive<F>(manifest: &[u8], envelope: &[u8], authenticate: F) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Result<[u8; 32]>,
{
    if manifest.len() != 2 + MANIFEST_ENTRY_BYTES || envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::LimitExceeded);
    }
    let archive_len = ARCHIVE_HEADER_BYTES
        .checked_add(manifest.len() - 2)
        .and_then(|length| length.checked_add(envelope.len()))
        .and_then(|length| length.checked_add(ARCHIVE_HMAC_BYTES))
        .ok_or(Error::LimitExceeded)?;
    if archive_len > MAX_RECOVERY_ARCHIVE_BYTES {
        return Err(Error::LimitExceeded);
    }
    let envelope_len = u64::try_from(envelope.len()).map_err(|_| Error::LimitExceeded)?;
    let mut archive = Vec::with_capacity(archive_len);
    archive.extend_from_slice(&MAGIC);
    archive.extend_from_slice(&RECOVERY_ARCHIVE_VERSION.to_be_bytes());
    archive.extend_from_slice(manifest);
    archive.extend_from_slice(&envelope_len.to_be_bytes());
    archive.extend_from_slice(envelope);
    let tag = authenticate(&archive)?;
    archive.extend_from_slice(&tag);
    Ok(archive)
}

fn parse_archive(bytes: &[u8], limits: RecoveryLimits) -> Result<ParsedArchive<'_>> {
    if bytes.len() < MIN_ARCHIVE_BYTES || bytes.len() > limits.archive_bytes() {
        return Err(if bytes.len() > limits.archive_bytes() {
            Error::LimitExceeded
        } else {
            Error::Malformed
        });
    }
    let authenticated_len = bytes
        .len()
        .checked_sub(ARCHIVE_HMAC_BYTES)
        .ok_or(Error::Malformed)?;
    let (authenticated, hmac) = bytes.split_at(authenticated_len);
    let mut reader = Reader::new(authenticated);
    if reader.take(4)? != MAGIC {
        return Err(Error::InvalidMagic);
    }
    let version = reader.u16()?;
    if version != RECOVERY_ARCHIVE_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    let writer_count = usize::from(reader.u16()?);
    if writer_count == 0 || writer_count > MAX_MANIFEST_WRITERS {
        return Err(Error::LimitExceeded);
    }
    let declared_writers_bytes = writer_count
        .checked_mul(MANIFEST_ENTRY_BYTES)
        .ok_or(Error::LimitExceeded)?;
    if reader.remaining() < declared_writers_bytes + 8 {
        return Err(Error::Malformed);
    }
    let envelope_len_offset = reader.position + declared_writers_bytes;
    let envelope_len_bytes: [u8; 8] = authenticated
        .get(envelope_len_offset..envelope_len_offset + 8)
        .ok_or(Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    let envelope_len = usize::try_from(u64::from_be_bytes(envelope_len_bytes))
        .map_err(|_| Error::LimitExceeded)?;
    if envelope_len > MAX_ENVELOPE_BYTES {
        return Err(Error::LimitExceeded);
    }
    let expected_len = reader
        .position
        .checked_add(declared_writers_bytes + 8)
        .and_then(|length| length.checked_add(envelope_len))
        .ok_or(Error::LimitExceeded)?;
    if expected_len != authenticated_len {
        return Err(Error::Malformed);
    }
    let mut entries: [Option<RecoveryWriter>; MAX_MANIFEST_WRITERS] = std::array::from_fn(|_| None);
    let mut previous = None;
    for entry in entries.iter_mut().take(writer_count) {
        let device_id = reader.uuid()?;
        if previous.is_some_and(|last| device_id <= last) {
            return Err(Error::Malformed);
        }
        previous = Some(device_id);
        let public_key =
            VerifyingKey::from_bytes(&reader.array::<32>()?).map_err(|_| Error::Malformed)?;
        *entry = Some(RecoveryWriter {
            device_id,
            public_key,
        });
    }
    if writer_count != 1 || reader.u64()? != envelope_len as u64 {
        return Err(Error::Malformed);
    }
    let writers = vec![entries[0].take().ok_or(Error::Malformed)?];
    let envelope = reader.take(envelope_len)?;
    if reader.remaining() != 0 {
        return Err(Error::Malformed);
    }
    Ok(ParsedArchive {
        writers,
        envelope,
        authenticated,
        hmac,
    })
}

fn fill_nonzero(bytes: &mut [u8]) {
    loop {
        OsRng.fill_bytes(bytes);
        if bytes.iter().any(|byte| *byte != 0) {
            return;
        }
    }
}

fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let maximum_u64 = u64::try_from(maximum).map_err(|_| Error::LimitExceeded)?;
    let file = File::open(path)?;
    if file.metadata()?.len() > maximum_u64 {
        return Err(Error::LimitExceeded);
    }
    let mut bytes = Vec::new();
    file.take(maximum_u64.checked_add(1).ok_or(Error::LimitExceeded)?)
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(Error::LimitExceeded);
    }
    Ok(bytes)
}

fn write_atomic(path: &Path, archive: &[u8]) -> Result<()> {
    let file_name = path.file_name().ok_or(Error::InvalidStorageConfig)?;
    if file_name.is_empty() {
        return Err(Error::InvalidStorageConfig);
    }
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    let temporary = temporary_path(parent, file_name);
    let result = write_atomic_inner(path, parent, &temporary, archive);
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_atomic_inner(path: &Path, parent: &Path, temporary: &Path, archive: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temporary)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temporary, fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(archive)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)?;
    sync_directory(parent)?;
    Ok(())
}

fn temporary_path(parent: &Path, file_name: &std::ffi::OsStr) -> PathBuf {
    let mut temporary = std::ffi::OsString::from(".");
    temporary.push(file_name);
    temporary.push(".");
    temporary.push(Uuid::new_v4().to_string());
    temporary.push(".tmp");
    parent.join(temporary)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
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

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array::<4>()?))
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
fn record_derive() {
    DERIVE_CALLS.with(|calls| calls.set(calls.get() + 1));
}

#[cfg(test)]
fn record_unwrap() {
    UNWRAP_CALLS.with(|calls| calls.set(calls.get() + 1));
}

#[cfg(test)]
thread_local! {
    static DERIVE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static UNWRAP_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::format::Envelope;
    use crate::model::{SecretKind, VaultRecord};

    const PASSPHRASE: &str = "unit-test-passphrase";
    const STANZA_PAYLOAD_OFFSET: usize = 64 + 4 + 2 + 16 + 16 + 2 + 1 + 16 + 2;

    fn params() -> RecoveryParams {
        RecoveryParams {
            memory_kib: 32,
            iterations: 1,
            lanes: 1,
        }
    }

    fn fixture() -> (VaultPayload, Uuid, SigningKey, RecoveryWriter) {
        let mut payload = VaultPayload::new(Uuid::new_v4());
        payload.records.push(
            VaultRecord::new(
                "acme".into(),
                "TOKEN".into(),
                SecretKind::ApiKey,
                "private-value".into(),
                Uuid::new_v4(),
                1,
            )
            .unwrap(),
        );
        let writer = Uuid::new_v4();
        let signer = SigningKey::from_bytes(&[31; 32]);
        let trust = RecoveryWriter::new(writer, signer.verifying_key());
        (payload, writer, signer, trust)
    }

    fn archive() -> (Vec<u8>, Uuid) {
        let (payload, writer, signer, trust) = fixture();
        let vault = payload.vault_id;
        let archive =
            RecoveryBackup::seal(&payload, writer, &signer, &[trust], PASSPHRASE, params())
                .unwrap();
        (archive, vault)
    }

    fn derive_calls() -> usize {
        DERIVE_CALLS.with(std::cell::Cell::get)
    }

    fn unwrap_calls() -> usize {
        UNWRAP_CALLS.with(std::cell::Cell::get)
    }

    fn replace_hmac(archive: &mut [u8]) {
        let parsed = parse_archive(archive, RecoveryLimits::default()).unwrap();
        let envelope = Envelope::from_bytes(parsed.envelope).unwrap();
        let stanza = RecoveryStanza::from_bytes(&envelope.stanzas[0].payload).unwrap();
        let (_, key) = derive_keys(PASSPHRASE.as_bytes(), &stanza.salt, stanza.params).unwrap();
        let tag = archive_hmac(&key, parsed.authenticated).unwrap();
        let offset = archive.len() - ARCHIVE_HMAC_BYTES;
        archive[offset..].copy_from_slice(&tag);
    }

    #[test]
    fn seal_and_open_derive_once_each() {
        let (payload, writer, signer, trust) = fixture();
        let before = derive_calls();
        let archive =
            RecoveryBackup::seal(&payload, writer, &signer, &[trust], PASSPHRASE, params())
                .unwrap();
        assert_eq!(derive_calls(), before + 1);
        let before_derives = derive_calls();
        let before_unwraps = unwrap_calls();
        RecoveryBackup::open(
            &archive,
            payload.vault_id,
            PASSPHRASE,
            RecoveryLimits::default(),
        )
        .unwrap();
        assert_eq!(derive_calls(), before_derives + 1);
        assert_eq!(unwrap_calls(), before_unwraps + 1);
    }

    #[test]
    fn bad_signature_with_valid_hmac_never_unwraps() {
        let (mut archive, vault) = archive();
        let signature = archive.len() - ARCHIVE_HMAC_BYTES - 1;
        archive[signature] ^= 1;
        replace_hmac(&mut archive);
        let before = unwrap_calls();
        assert!(matches!(
            RecoveryBackup::open(&archive, vault, PASSPHRASE, RecoveryLimits::default()),
            Err(Error::InvalidSignature)
        ));
        assert_eq!(unwrap_calls(), before);
    }

    #[test]
    fn substituted_writer_with_valid_hmac_is_not_trusted() {
        let (mut archive, vault) = archive();
        let attacker = Uuid::new_v4();
        let signer = SigningKey::from_bytes(&[93; 32]);
        archive[8..24].copy_from_slice(attacker.as_bytes());
        archive[24..56].copy_from_slice(signer.verifying_key().as_bytes());
        archive[86..102].copy_from_slice(attacker.as_bytes());
        replace_hmac(&mut archive);
        let before = unwrap_calls();
        assert!(matches!(
            RecoveryBackup::open(&archive, vault, PASSPHRASE, RecoveryLimits::default()),
            Err(Error::InvalidSignature)
        ));
        assert_eq!(unwrap_calls(), before);
    }

    #[test]
    fn unknown_writer_with_valid_hmac_never_unwraps() {
        let (mut archive, vault) = archive();
        archive[8..24].copy_from_slice(Uuid::new_v4().as_bytes());
        replace_hmac(&mut archive);
        let before = unwrap_calls();
        assert!(matches!(
            RecoveryBackup::open(&archive, vault, PASSPHRASE, RecoveryLimits::default()),
            Err(Error::UntrustedWriter)
        ));
        assert_eq!(unwrap_calls(), before);
    }

    #[test]
    fn tampered_ciphertext_with_valid_hmac_fails_before_unwrap() {
        let (mut archive, vault) = archive();
        let envelope = Envelope::from_bytes(&archive[64..archive.len() - 32]).unwrap();
        let ciphertext = 64 + envelope.header_len().unwrap();
        archive[ciphertext] ^= 1;
        replace_hmac(&mut archive);
        let before = unwrap_calls();
        assert!(matches!(
            RecoveryBackup::open(&archive, vault, PASSPHRASE, RecoveryLimits::default()),
            Err(Error::InvalidSignature)
        ));
        assert_eq!(unwrap_calls(), before);
    }

    #[test]
    fn duplicate_and_excess_manifest_writers_do_not_derive() {
        let (archive, vault) = archive();
        let mut duplicate = Vec::with_capacity(archive.len() + MANIFEST_ENTRY_BYTES);
        duplicate.extend_from_slice(&archive[..6]);
        duplicate.extend_from_slice(&2u16.to_be_bytes());
        duplicate.extend_from_slice(&archive[8..56]);
        duplicate.extend_from_slice(&archive[8..56]);
        duplicate.extend_from_slice(&archive[56..]);
        let before = derive_calls();
        assert!(matches!(
            RecoveryBackup::open(&duplicate, vault, PASSPHRASE, RecoveryLimits::default()),
            Err(Error::Malformed)
        ));
        assert_eq!(derive_calls(), before);

        let mut excess = archive;
        excess[6..8].copy_from_slice(&(MAX_MANIFEST_WRITERS as u16 + 1).to_be_bytes());
        assert!(matches!(
            RecoveryBackup::open(&excess, vault, PASSPHRASE, RecoveryLimits::default()),
            Err(Error::LimitExceeded)
        ));
        assert_eq!(derive_calls(), before);
    }

    #[test]
    fn malicious_kdf_parameters_do_not_derive_or_allocate_requested_memory() {
        let (archive, vault) = archive();
        let memory = STANZA_PAYLOAD_OFFSET + 1;
        let iterations = memory + 4;
        let lanes = iterations + 4;
        let cases = [
            (memory, u32::MAX, RecoveryLimits::default()),
            (iterations, 4, RecoveryLimits::default()),
            (lanes, 2, RecoveryLimits::default()),
            (memory, 0, RecoveryLimits::default()),
            (iterations, 0, RecoveryLimits::default()),
            (lanes, 0, RecoveryLimits::default()),
            (memory, 7, RecoveryLimits::default()),
        ];
        let before = derive_calls();
        for (offset, value, limits) in cases {
            let mut malicious = archive.clone();
            malicious[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
            assert!(matches!(
                RecoveryBackup::open(&malicious, vault, PASSPHRASE, limits),
                Err(Error::LimitExceeded)
            ));
        }
        assert_eq!(derive_calls(), before);

        let wide = RecoveryLimits {
            max_memory_kib: u32::MAX,
            max_iterations: u32::MAX,
            max_lanes: u32::MAX,
            ..RecoveryLimits::default()
        };
        let mut pass_overflow = archive.clone();
        pass_overflow[memory..memory + 4].copy_from_slice(&65_536u32.to_be_bytes());
        pass_overflow[iterations..iterations + 4].copy_from_slice(&65_536u32.to_be_bytes());
        assert!(matches!(
            RecoveryBackup::open(&pass_overflow, vault, PASSPHRASE, wide),
            Err(Error::LimitExceeded)
        ));
        let mut lane_overflow = archive;
        lane_overflow[memory..memory + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        lane_overflow[lanes..lanes + 4].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            RecoveryBackup::open(&lane_overflow, vault, PASSPHRASE, wide),
            Err(Error::LimitExceeded)
        ));
        assert_eq!(derive_calls(), before);
    }

    #[test]
    fn invalid_stanza_and_wrong_vault_do_not_derive() {
        let (archive, vault) = archive();
        let before = derive_calls();
        let mut wrong_kind = archive.clone();
        wrong_kind[104] = StanzaKind::MacSepPqHybrid.as_byte();
        assert!(
            RecoveryBackup::open(&wrong_kind, vault, PASSPHRASE, RecoveryLimits::default())
                .is_err()
        );
        let mut zero_nonce = archive.clone();
        let nonce = STANZA_PAYLOAD_OFFSET + 1 + 12 + STANZA_SALT_BYTES;
        zero_nonce[nonce..nonce + WRAP_NONCE_BYTES].fill(0);
        assert!(matches!(
            RecoveryBackup::open(&zero_nonce, vault, PASSPHRASE, RecoveryLimits::default()),
            Err(Error::InvalidStanza)
        ));
        assert!(matches!(
            RecoveryBackup::open(
                &archive,
                Uuid::new_v4(),
                PASSPHRASE,
                RecoveryLimits::default()
            ),
            Err(Error::VaultIdMismatch)
        ));
        assert_eq!(derive_calls(), before);
    }
}
