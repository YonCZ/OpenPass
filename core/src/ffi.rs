use std::ffi::{c_char, c_void};
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::rc::Rc;
use std::slice;
use std::thread::{self, ThreadId};

use ed25519_dalek::{SigningKey, VerifyingKey};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{self, HybridMaterial};
use crate::error::Error;
use crate::format::{self, KeyProvider, MAX_ENVELOPE_BYTES, RecipientStanza, StanzaKind};
use crate::model::VaultPayload;

pub const HYBRID_STANZA_VERSION: u16 = 1;
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;
pub const MLKEM768_CIPHERTEXT_BYTES: usize = 1088;
pub const P256_PUBLIC_KEY_BYTES: usize = 65;
pub const HYBRID_SHARED_SECRET_BYTES: usize = 32;
pub const WRAPPED_DEK_BYTES: usize = 48;
pub const HYBRID_STANZA_BYTES: usize = 2462;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum OpStatus {
    Ok = 0,
    InvalidArgument = 1,
    WrongThread = 2,
    Reentrant = 3,
    CallbackFailed = 4,
    UntrustedWriter = 5,
    InvalidSignature = 6,
    Malformed = 7,
    LimitExceeded = 8,
    InvalidState = 9,
    MissingRecipient = 10,
    InvalidStanza = 11,
    DecryptionFailed = 12,
    EncryptionFailed = 13,
    VaultIdMismatch = 14,
    InternalError = 15,
    Panic = 16,
    UnsupportedVersion = 17,
    InvalidRecord = 18,
}

impl OpStatus {
    fn from_error(error: Error) -> Self {
        match error {
            Error::InvalidMagic | Error::Malformed => Self::Malformed,
            Error::UnsupportedVersion(_) => Self::UnsupportedVersion,
            Error::LimitExceeded => Self::LimitExceeded,
            Error::UntrustedWriter => Self::UntrustedWriter,
            Error::InvalidSignature => Self::InvalidSignature,
            Error::MissingRecipient => Self::MissingRecipient,
            Error::InvalidStanza => Self::InvalidStanza,
            Error::DecryptionFailed => Self::DecryptionFailed,
            Error::EncryptionFailed => Self::EncryptionFailed,
            Error::CallbackFailed => Self::CallbackFailed,
            Error::VaultIdMismatch => Self::VaultIdMismatch,
            Error::InvalidRecord => Self::InvalidRecord,
            _ => Self::InternalError,
        }
    }

    fn message(self) -> &'static [u8] {
        match self {
            Self::Ok => b"ok\0",
            Self::InvalidArgument => b"invalid argument\0",
            Self::WrongThread => b"wrong thread\0",
            Self::Reentrant => b"reentrant call\0",
            Self::CallbackFailed => b"callback failed\0",
            Self::UntrustedWriter => b"untrusted writer\0",
            Self::InvalidSignature => b"invalid signature\0",
            Self::Malformed => b"malformed data\0",
            Self::LimitExceeded => b"limit exceeded\0",
            Self::InvalidState => b"invalid state\0",
            Self::MissingRecipient => b"missing recipient\0",
            Self::InvalidStanza => b"invalid stanza\0",
            Self::DecryptionFailed => b"decryption failed\0",
            Self::EncryptionFailed => b"encryption failed\0",
            Self::VaultIdMismatch => b"vault id mismatch\0",
            Self::InternalError => b"internal error\0",
            Self::Panic => b"panic contained\0",
            Self::UnsupportedVersion => b"unsupported version\0",
            Self::InvalidRecord => b"invalid record\0",
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpBuffer {
    pub data: *mut u8,
    pub length: usize,
}

impl OpBuffer {
    fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            length: 0,
        }
    }

    fn from_vec(mut bytes: Vec<u8>) -> Self {
        let data = bytes.as_mut_ptr();
        let length = bytes.len();
        std::mem::forget(bytes);
        Self { data, length }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpHybridPublicMaterial {
    pub mlkem_ciphertext: *mut u8,
    pub mlkem_ciphertext_length: usize,
    pub mlkem_public_key: *mut u8,
    pub mlkem_public_key_length: usize,
    pub p256_ciphertext: *mut u8,
    pub p256_ciphertext_length: usize,
    pub p256_public_key: *mut u8,
    pub p256_public_key_length: usize,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpHybridInput {
    pub mlkem_ciphertext: *const u8,
    pub mlkem_ciphertext_length: usize,
    pub mlkem_public_key: *const u8,
    pub mlkem_public_key_length: usize,
    pub p256_ciphertext: *const u8,
    pub p256_ciphertext_length: usize,
    pub p256_public_key: *const u8,
    pub p256_public_key_length: usize,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpHybridSecrets {
    pub mlkem_shared_secret: *mut u8,
    pub mlkem_shared_secret_length: usize,
    pub p256_shared_secret: *mut u8,
    pub p256_shared_secret_length: usize,
}

pub type OpEncapsulateCallback = unsafe extern "C" fn(
    context: *mut c_void,
    vault_id: *const u8,
    recipient_id: *const u8,
    public_material: OpHybridPublicMaterial,
    secrets: OpHybridSecrets,
) -> i32;

pub type OpDecapsulateCallback = unsafe extern "C" fn(
    context: *mut c_void,
    vault_id: *const u8,
    recipient_id: *const u8,
    input: OpHybridInput,
    secrets: OpHybridSecrets,
) -> i32;

pub type OpTrustedWriterCallback = unsafe extern "C" fn(
    context: *mut c_void,
    writer_device_id: *const u8,
    public_key: *mut u8,
    public_key_length: usize,
) -> i32;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct OpCallbacks {
    pub context: *mut c_void,
    pub encapsulate: Option<OpEncapsulateCallback>,
    pub decapsulate: Option<OpDecapsulateCallback>,
    pub trusted_writer: Option<OpTrustedWriterCallback>,
}

pub struct OpCore {
    payload: Option<VaultPayload>,
    callbacks: OpCallbacks,
    owner: ThreadId,
    active: bool,
    not_send_or_sync: PhantomData<Rc<()>>,
}

impl OpCore {
    fn new(callbacks: OpCallbacks) -> Self {
        Self {
            payload: None,
            callbacks,
            owner: thread::current().id(),
            active: false,
            not_send_or_sync: PhantomData,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridStanza {
    pub mlkem_ciphertext: Vec<u8>,
    pub mlkem_public_key: Vec<u8>,
    pub p256_ciphertext: Vec<u8>,
    pub p256_public_key: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
}

impl HybridStanza {
    pub fn encode(&self) -> crate::error::Result<Vec<u8>> {
        self.validate()?;
        let mut encoded = Vec::with_capacity(HYBRID_STANZA_BYTES);
        encoded.extend_from_slice(&HYBRID_STANZA_VERSION.to_be_bytes());
        encode_field(&mut encoded, &self.mlkem_ciphertext)?;
        encode_field(&mut encoded, &self.mlkem_public_key)?;
        encode_field(&mut encoded, &self.p256_ciphertext)?;
        encode_field(&mut encoded, &self.p256_public_key)?;
        encode_field(&mut encoded, &self.wrapped_dek)?;
        Ok(encoded)
    }

    pub fn decode(encoded: &[u8]) -> crate::error::Result<Self> {
        if encoded.len() > HYBRID_STANZA_BYTES {
            return Err(Error::LimitExceeded);
        }
        let mut reader = HybridReader::new(encoded);
        let version = reader.u16()?;
        if version != HYBRID_STANZA_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let stanza = Self {
            mlkem_ciphertext: reader.field(MLKEM768_CIPHERTEXT_BYTES)?.to_vec(),
            mlkem_public_key: reader.field(MLKEM768_PUBLIC_KEY_BYTES)?.to_vec(),
            p256_ciphertext: reader.field(P256_PUBLIC_KEY_BYTES)?.to_vec(),
            p256_public_key: reader.field(P256_PUBLIC_KEY_BYTES)?.to_vec(),
            wrapped_dek: reader.field(WRAPPED_DEK_BYTES)?.to_vec(),
        };
        if reader.remaining() != 0 {
            return Err(Error::Malformed);
        }
        Ok(stanza)
    }

    fn validate(&self) -> crate::error::Result<()> {
        let valid = self.mlkem_ciphertext.len() == MLKEM768_CIPHERTEXT_BYTES
            && self.mlkem_public_key.len() == MLKEM768_PUBLIC_KEY_BYTES
            && self.p256_ciphertext.len() == P256_PUBLIC_KEY_BYTES
            && self.p256_public_key.len() == P256_PUBLIC_KEY_BYTES
            && self.wrapped_dek.len() == WRAPPED_DEK_BYTES;
        if valid {
            Ok(())
        } else {
            Err(Error::InvalidStanza)
        }
    }
}

fn encode_field(encoded: &mut Vec<u8>, field: &[u8]) -> crate::error::Result<()> {
    let length = u16::try_from(field.len()).map_err(|_| Error::LimitExceeded)?;
    encoded.extend_from_slice(&length.to_be_bytes());
    encoded.extend_from_slice(field);
    Ok(())
}

struct HybridReader<'a> {
    encoded: &'a [u8],
    position: usize,
}

impl<'a> HybridReader<'a> {
    fn new(encoded: &'a [u8]) -> Self {
        Self {
            encoded,
            position: 0,
        }
    }

    fn remaining(&self) -> usize {
        self.encoded.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> crate::error::Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(Error::LimitExceeded)?;
        let bytes = self
            .encoded
            .get(self.position..end)
            .ok_or(Error::Malformed)?;
        self.position = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> crate::error::Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| Error::Malformed)?,
        ))
    }

    fn field(&mut self, expected: usize) -> crate::error::Result<&'a [u8]> {
        let length = usize::from(self.u16()?);
        if length != expected {
            return Err(Error::InvalidStanza);
        }
        self.take(length)
    }
}

type SharedSecret = Zeroizing<[u8; HYBRID_SHARED_SECRET_BYTES]>;
type EncapsulatedMaterial = (HybridStanza, SharedSecret, SharedSecret);
type SharedSecretPair = (SharedSecret, SharedSecret);

struct CallbackProvider {
    callbacks: OpCallbacks,
    recipient_id: Uuid,
}

impl CallbackProvider {
    fn encapsulate(&self, vault_id: Uuid) -> crate::error::Result<EncapsulatedMaterial> {
        let callback = self.callbacks.encapsulate.ok_or(Error::CallbackFailed)?;
        let mut mlkem_ciphertext = vec![0; MLKEM768_CIPHERTEXT_BYTES];
        let mut mlkem_public_key = vec![0; MLKEM768_PUBLIC_KEY_BYTES];
        let mut p256_ciphertext = vec![0; P256_PUBLIC_KEY_BYTES];
        let mut p256_public_key = vec![0; P256_PUBLIC_KEY_BYTES];
        let mut mlkem_shared_secret = Zeroizing::new([0u8; HYBRID_SHARED_SECRET_BYTES]);
        let mut p256_shared_secret = Zeroizing::new([0u8; HYBRID_SHARED_SECRET_BYTES]);
        let public_material = OpHybridPublicMaterial {
            mlkem_ciphertext: mlkem_ciphertext.as_mut_ptr(),
            mlkem_ciphertext_length: mlkem_ciphertext.len(),
            mlkem_public_key: mlkem_public_key.as_mut_ptr(),
            mlkem_public_key_length: mlkem_public_key.len(),
            p256_ciphertext: p256_ciphertext.as_mut_ptr(),
            p256_ciphertext_length: p256_ciphertext.len(),
            p256_public_key: p256_public_key.as_mut_ptr(),
            p256_public_key_length: p256_public_key.len(),
        };
        let secrets = secret_buffers(&mut mlkem_shared_secret, &mut p256_shared_secret);
        let status = unsafe {
            callback(
                self.callbacks.context,
                vault_id.as_bytes().as_ptr(),
                self.recipient_id.as_bytes().as_ptr(),
                public_material,
                secrets,
            )
        };
        if status != OpStatus::Ok as i32 {
            return Err(Error::CallbackFailed);
        }
        Ok((
            HybridStanza {
                mlkem_ciphertext,
                mlkem_public_key,
                p256_ciphertext,
                p256_public_key,
                wrapped_dek: Vec::new(),
            },
            mlkem_shared_secret,
            p256_shared_secret,
        ))
    }

    fn decapsulate(
        &self,
        vault_id: Uuid,
        stanza: &HybridStanza,
    ) -> crate::error::Result<SharedSecretPair> {
        let callback = self.callbacks.decapsulate.ok_or(Error::CallbackFailed)?;
        let mut mlkem_shared_secret = Zeroizing::new([0u8; HYBRID_SHARED_SECRET_BYTES]);
        let mut p256_shared_secret = Zeroizing::new([0u8; HYBRID_SHARED_SECRET_BYTES]);
        let input = OpHybridInput {
            mlkem_ciphertext: stanza.mlkem_ciphertext.as_ptr(),
            mlkem_ciphertext_length: stanza.mlkem_ciphertext.len(),
            mlkem_public_key: stanza.mlkem_public_key.as_ptr(),
            mlkem_public_key_length: stanza.mlkem_public_key.len(),
            p256_ciphertext: stanza.p256_ciphertext.as_ptr(),
            p256_ciphertext_length: stanza.p256_ciphertext.len(),
            p256_public_key: stanza.p256_public_key.as_ptr(),
            p256_public_key_length: stanza.p256_public_key.len(),
        };
        let secrets = secret_buffers(&mut mlkem_shared_secret, &mut p256_shared_secret);
        let status = unsafe {
            callback(
                self.callbacks.context,
                vault_id.as_bytes().as_ptr(),
                self.recipient_id.as_bytes().as_ptr(),
                input,
                secrets,
            )
        };
        if status != OpStatus::Ok as i32 {
            return Err(Error::CallbackFailed);
        }
        Ok((mlkem_shared_secret, p256_shared_secret))
    }
}

fn secret_buffers(
    mlkem: &mut Zeroizing<[u8; HYBRID_SHARED_SECRET_BYTES]>,
    p256: &mut Zeroizing<[u8; HYBRID_SHARED_SECRET_BYTES]>,
) -> OpHybridSecrets {
    OpHybridSecrets {
        mlkem_shared_secret: mlkem.as_mut_ptr(),
        mlkem_shared_secret_length: mlkem.len(),
        p256_shared_secret: p256.as_mut_ptr(),
        p256_shared_secret_length: p256.len(),
    }
}

impl KeyProvider for CallbackProvider {
    fn stanza_kind(&self) -> StanzaKind {
        StanzaKind::MacSepPqHybrid
    }

    fn recipient_id(&self) -> Uuid {
        self.recipient_id
    }

    fn wrap_dek(
        &self,
        vault_id: Uuid,
        dek: &[u8; 32],
        stanza_aad: &[u8],
    ) -> crate::error::Result<Vec<u8>> {
        let (mut stanza, mlkem_secret, p256_secret) = self.encapsulate(vault_id)?;
        let material = HybridMaterial {
            mlkem_shared_secret: &*mlkem_secret,
            p256_shared_secret: &*p256_secret,
            mlkem_ciphertext: &stanza.mlkem_ciphertext,
            p256_ciphertext: &stanza.p256_ciphertext,
            mlkem_public_key: &stanza.mlkem_public_key,
            p256_public_key: &stanza.p256_public_key,
        };
        stanza.wrapped_dek = crypto::wrap_dek_hybrid(dek, &material, stanza_aad)?;
        stanza.encode()
    }

    fn unwrap_dek(
        &self,
        vault_id: Uuid,
        stanza: &RecipientStanza,
        stanza_aad: &[u8],
    ) -> crate::error::Result<Zeroizing<[u8; 32]>> {
        let hybrid = HybridStanza::decode(&stanza.payload)?;
        let (mlkem_secret, p256_secret) = self.decapsulate(vault_id, &hybrid)?;
        let material = HybridMaterial {
            mlkem_shared_secret: &*mlkem_secret,
            p256_shared_secret: &*p256_secret,
            mlkem_ciphertext: &hybrid.mlkem_ciphertext,
            p256_ciphertext: &hybrid.p256_ciphertext,
            mlkem_public_key: &hybrid.mlkem_public_key,
            p256_public_key: &hybrid.p256_public_key,
        };
        crypto::unwrap_dek_hybrid(&hybrid.wrapped_dek, &material, stanza_aad)
    }
}

fn status_message(status: i32) -> &'static [u8] {
    match status {
        0 => OpStatus::Ok.message(),
        1 => OpStatus::InvalidArgument.message(),
        2 => OpStatus::WrongThread.message(),
        3 => OpStatus::Reentrant.message(),
        4 => OpStatus::CallbackFailed.message(),
        5 => OpStatus::UntrustedWriter.message(),
        6 => OpStatus::InvalidSignature.message(),
        7 => OpStatus::Malformed.message(),
        8 => OpStatus::LimitExceeded.message(),
        9 => OpStatus::InvalidState.message(),
        10 => OpStatus::MissingRecipient.message(),
        11 => OpStatus::InvalidStanza.message(),
        12 => OpStatus::DecryptionFailed.message(),
        13 => OpStatus::EncryptionFailed.message(),
        14 => OpStatus::VaultIdMismatch.message(),
        15 => OpStatus::InternalError.message(),
        16 => OpStatus::Panic.message(),
        17 => OpStatus::UnsupportedVersion.message(),
        18 => OpStatus::InvalidRecord.message(),
        _ => b"unknown status\0",
    }
}

fn ffi_value<T>(
    operation: impl FnOnce() -> std::result::Result<T, OpStatus>,
) -> std::result::Result<T, OpStatus> {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(result) => result,
        Err(_) => Err(OpStatus::Panic),
    }
}

fn core_value<T>(
    core: *mut OpCore,
    operation: impl FnOnce(&mut OpCore) -> std::result::Result<T, OpStatus>,
) -> std::result::Result<T, OpStatus> {
    ffi_value(|| {
        if core.is_null() {
            return Err(OpStatus::InvalidArgument);
        }
        let core = unsafe { &mut *core };
        if core.owner != thread::current().id() {
            return Err(OpStatus::WrongThread);
        }
        if core.active {
            return Err(OpStatus::Reentrant);
        }
        core.active = true;
        let result = operation(core);
        core.active = false;
        result
    })
}

fn map_result<T>(result: crate::error::Result<T>) -> std::result::Result<T, OpStatus> {
    result.map_err(OpStatus::from_error)
}

unsafe fn read_array<const N: usize>(pointer: *const u8) -> Option<[u8; N]> {
    if pointer.is_null() {
        return None;
    }
    unsafe { slice::from_raw_parts(pointer, N) }.try_into().ok()
}

unsafe fn input_slice<'a>(pointer: *const u8, length: usize) -> Option<&'a [u8]> {
    if pointer.is_null() || length > MAX_ENVELOPE_BYTES {
        return None;
    }
    Some(unsafe { slice::from_raw_parts(pointer, length) })
}

#[unsafe(no_mangle)]
pub extern "C" fn op_status_message(status: i32) -> *const c_char {
    status_message(status).as_ptr().cast()
}

/// # Safety
/// `output` must be non-null, aligned and writable. Every callback and its context must remain valid for the core's lifetime. Callbacks must not unwind and must access buffers only for the duration of the callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_create(callbacks: OpCallbacks, output: *mut *mut OpCore) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(ptr::null_mut()) };
    ffi_value(|| {
        if callbacks.encapsulate.is_none()
            || callbacks.decapsulate.is_none()
            || callbacks.trusted_writer.is_none()
        {
            return Err(OpStatus::InvalidArgument);
        }
        let core = Box::new(OpCore::new(callbacks));
        unsafe { output.write(Box::into_raw(core)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

/// # Safety
/// `core` must be null or a live handle returned by `op_core_create` that has not been destroyed. A non-null handle must be destroyed on its creating thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_destroy(core: *mut OpCore) -> i32 {
    ffi_value(|| {
        if core.is_null() {
            return Ok(OpStatus::Ok as i32);
        }
        let owner = unsafe { (*core).owner };
        if owner != thread::current().id() {
            return Err(OpStatus::WrongThread);
        }
        if unsafe { (*core).active } {
            return Err(OpStatus::Reentrant);
        }
        unsafe { drop(Box::from_raw(core)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

/// # Safety
/// `core` must be a live handle on its creating thread, and `vault_id` must point to 16 readable bytes for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_create_vault(core: *mut OpCore, vault_id: *const u8) -> i32 {
    core_value(core, |core| {
        let vault_id = unsafe { read_array::<16>(vault_id) }.ok_or(OpStatus::InvalidArgument)?;
        core.payload = Some(VaultPayload::new(Uuid::from_bytes(vault_id)));
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

/// # Safety
/// `core` must be a live handle on its creating thread. UUID pointers must each reference 16 readable bytes, `writer_signing_key` must reference 32 readable bytes, and `output` must be non-null, aligned and writable. A successful output must be released exactly once with `op_buffer_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_seal(
    core: *mut OpCore,
    writer_device_id: *const u8,
    recipient_id: *const u8,
    writer_signing_key: *const u8,
    output: *mut OpBuffer,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpBuffer::empty()) };
    core_value(core, |core| {
        let writer_device_id =
            unsafe { read_array::<16>(writer_device_id) }.ok_or(OpStatus::InvalidArgument)?;
        let recipient_id =
            unsafe { read_array::<16>(recipient_id) }.ok_or(OpStatus::InvalidArgument)?;
        let signing_key_bytes =
            unsafe { read_array::<32>(writer_signing_key) }.ok_or(OpStatus::InvalidArgument)?;
        let signing_key_bytes = Zeroizing::new(signing_key_bytes);
        let signing_key = SigningKey::from_bytes(&signing_key_bytes);
        let payload = core.payload.as_ref().ok_or(OpStatus::InvalidState)?;
        let provider = CallbackProvider {
            callbacks: core.callbacks,
            recipient_id: Uuid::from_bytes(recipient_id),
        };
        let envelope = map_result(format::seal(
            payload,
            Uuid::from_bytes(writer_device_id),
            &signing_key,
            &[&provider],
        ))?;
        let encoded = map_result(envelope.to_bytes())?;
        unsafe { output.write(OpBuffer::from_vec(encoded)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

/// # Safety
/// `core` must be a live handle on its creating thread. `encoded` must reference `encoded_length` readable bytes, and both UUID pointers must reference 16 readable bytes for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_open(
    core: *mut OpCore,
    encoded: *const u8,
    encoded_length: usize,
    expected_vault_id: *const u8,
    recipient_id: *const u8,
) -> i32 {
    core_value(core, |core| {
        let encoded = unsafe { input_slice(encoded, encoded_length) }.ok_or({
            if encoded_length > MAX_ENVELOPE_BYTES {
                OpStatus::LimitExceeded
            } else {
                OpStatus::InvalidArgument
            }
        })?;
        let expected_vault_id =
            unsafe { read_array::<16>(expected_vault_id) }.ok_or(OpStatus::InvalidArgument)?;
        let expected_vault_id = Uuid::from_bytes(expected_vault_id);
        let recipient_id =
            unsafe { read_array::<16>(recipient_id) }.ok_or(OpStatus::InvalidArgument)?;
        let provider = CallbackProvider {
            callbacks: core.callbacks,
            recipient_id: Uuid::from_bytes(recipient_id),
        };
        let callbacks = core.callbacks;
        let payload = map_result(format::open(
            encoded,
            &provider,
            expected_vault_id,
            |writer_device_id| {
                let callback = callbacks.trusted_writer?;
                let mut public_key = [0u8; 32];
                let status = unsafe {
                    callback(
                        callbacks.context,
                        writer_device_id.as_bytes().as_ptr(),
                        public_key.as_mut_ptr(),
                        public_key.len(),
                    )
                };
                if status != OpStatus::Ok as i32 {
                    return None;
                }
                VerifyingKey::from_bytes(&public_key).ok()
            },
        ))?;
        core.payload = Some(payload);
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

/// # Safety
/// `buffer` must be null or point to a writable, unfreed output initialized by `op_core_seal`. Its allocation must not be replaced or freed by the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_buffer_free(buffer: *mut OpBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if buffer.is_null() {
            return;
        }
        let owned = unsafe { buffer.replace(OpBuffer::empty()) };
        if !owned.data.is_null() {
            unsafe {
                drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                    owned.data,
                    owned.length,
                )));
            }
        }
    }));
}

#[cfg(feature = "ffi-test-fixtures")]
#[unsafe(no_mangle)]
pub extern "C" fn op_core_test_panic() -> i32 {
    ffi_value(|| -> std::result::Result<i32, OpStatus> { panic!("ffi panic fixture") })
        .unwrap_or_else(|status| status as i32)
}
