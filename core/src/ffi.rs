use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_void};
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::rc::Rc;
use std::slice;
use std::thread::{self, ThreadId};

use ed25519_dalek::VerifyingKey;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(not(feature = "ffi-test-fixtures"))]
use crate::agent::UreqTransport;
use crate::agent::{self, AgentError, AgentGateway, Method, ServiceSpec, TypedHeaders};
#[cfg(feature = "ffi-test-fixtures")]
use crate::agent::{AgentRequest, Transport, TransportError, TransportResponse};
use crate::audit::{PersistentAuditLog, SharedAudit};
use crate::crypto::{self, HybridMaterial};
use crate::error::Error;
use crate::format::{
    self, EnvelopeSigner, KeyProvider, MAX_ENVELOPE_BYTES, RecipientStanza, StanzaKind,
};
use crate::model::{ConflictReason, SecretKind, VaultRecord};
use crate::records::{Authorization, ConflictResolution, RecordMetadata, VaultRecords};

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
    GrantExpired = 19,
    ProjectDenied = 20,
    RecordDenied = 21,
    RecordNotFound = 22,
    RecordAlreadyExists = 23,
    RecordDeleted = 24,
    StaleRevision = 25,
    ConflictNotFound = 26,
    InvalidResolution = 27,
    RevisionRollback = 28,
    AgentDenied = 29,
    AgentTransportFailure = 30,
    AgentRedirectRefused = 31,
    AgentInvalidResponse = 32,
    AgentAuditFailure = 33,
    StorageFailure = 34,
    InvalidStorageConfig = 35,
    AgentRecordMissing = 36,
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
            Error::InvalidOrigin => Self::InvalidArgument,
            Error::GrantExpired => Self::GrantExpired,
            Error::ProjectDenied => Self::ProjectDenied,
            Error::RecordDenied => Self::RecordDenied,
            Error::RecordNotFound => Self::RecordNotFound,
            Error::RecordAlreadyExists => Self::RecordAlreadyExists,
            Error::RecordDeleted => Self::RecordDeleted,
            Error::StaleRevision => Self::StaleRevision,
            Error::RevisionRollback => Self::RevisionRollback,
            Error::ConflictNotFound => Self::ConflictNotFound,
            Error::InvalidResolution => Self::InvalidResolution,
            Error::InvalidStorageConfig => Self::InvalidStorageConfig,
            Error::Storage(_) => Self::StorageFailure,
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
            Self::GrantExpired => b"grant expired\0",
            Self::ProjectDenied => b"project access denied\0",
            Self::RecordDenied => b"record access denied\0",
            Self::RecordNotFound => b"record not found\0",
            Self::RecordAlreadyExists => b"record already exists\0",
            Self::RecordDeleted => b"record is deleted\0",
            Self::StaleRevision => b"stale revision\0",
            Self::ConflictNotFound => b"conflict not found\0",
            Self::InvalidResolution => b"invalid resolution\0",
            Self::RevisionRollback => b"revision rollback\0",
            Self::AgentDenied => b"agent operation denied\0",
            Self::AgentTransportFailure => b"agent transport failure\0",
            Self::AgentRedirectRefused => b"agent redirect refused\0",
            Self::AgentInvalidResponse => b"invalid agent response\0",
            Self::AgentAuditFailure => b"agent audit failure\0",
            Self::StorageFailure => b"storage failure\0",
            Self::InvalidStorageConfig => b"invalid storage configuration\0",
            Self::AgentRecordMissing => b"agent credential missing\0",
        }
    }
}

fn into_raw_slice<T>(values: Vec<T>) -> (*mut T, usize) {
    let length = values.len();
    if length == 0 {
        return (ptr::null_mut(), 0);
    }
    let pointer = Box::into_raw(values.into_boxed_slice()) as *mut T;
    (pointer, length)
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

    fn from_vec(bytes: Vec<u8>) -> Self {
        let (data, length) = into_raw_slice(bytes);
        Self { data, length }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpRecordMutation {
    pub id: [u8; 16],
    pub revision: u64,
}

impl OpRecordMutation {
    fn empty() -> Self {
        Self {
            id: [0; 16],
            revision: 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpRecordInput {
    pub url: *const u8,
    pub url_length: usize,
    pub username: *const u8,
    pub username_length: usize,
    pub notes: *const u8,
    pub notes_length: usize,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpRecordMetadata {
    pub id: [u8; 16],
    pub project: OpBuffer,
    pub name: OpBuffer,
    pub kind: u32,
    pub url: OpBuffer,
    pub username: OpBuffer,
    pub modified: u64,
    pub revision: u64,
}

impl OpRecordMetadata {
    fn empty() -> Self {
        Self {
            id: [0; 16],
            project: OpBuffer::empty(),
            name: OpBuffer::empty(),
            kind: 0,
            url: OpBuffer::empty(),
            username: OpBuffer::empty(),
            modified: 0,
            revision: 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpRecordList {
    pub items: *mut OpRecordMetadata,
    pub length: usize,
}

impl OpRecordList {
    fn empty() -> Self {
        Self {
            items: ptr::null_mut(),
            length: 0,
        }
    }

    fn from_vec(records: Vec<OpRecordMetadata>) -> Self {
        let (items, length) = into_raw_slice(records);
        Self { items, length }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpAgentHeader {
    pub name: *const u8,
    pub name_length: usize,
    pub value: *const u8,
    pub value_length: usize,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpAgentResponse {
    pub status: u16,
    pub body: OpBuffer,
    pub missing_project: OpBuffer,
    pub missing_record: OpBuffer,
    pub missing_kind: u32,
}

impl OpAgentResponse {
    fn empty() -> Self {
        Self {
            status: 0,
            body: OpBuffer::empty(),
            missing_project: OpBuffer::empty(),
            missing_record: OpBuffer::empty(),
            missing_kind: u32::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpAgentRecordBinding {
    pub project: OpBuffer,
    pub record: OpBuffer,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OpAgentRequestPlan {
    pub service: OpBuffer,
    pub operation: OpBuffer,
    pub origin: OpBuffer,
    pub target: OpBuffer,
    pub method: OpBuffer,
    pub records: *mut OpAgentRecordBinding,
    pub record_count: usize,
    pub headers_digest: [u8; 32],
    pub body_digest: [u8; 32],
    pub request_digest: [u8; 32],
}

impl OpAgentRequestPlan {
    fn empty() -> Self {
        Self {
            service: OpBuffer::empty(),
            operation: OpBuffer::empty(),
            origin: OpBuffer::empty(),
            target: OpBuffer::empty(),
            method: OpBuffer::empty(),
            records: ptr::null_mut(),
            record_count: 0,
            headers_digest: [0; 32],
            body_digest: [0; 32],
            request_digest: [0; 32],
        }
    }

    fn from_plan(plan: agent::AgentRequestPlan) -> Self {
        let records = plan
            .records()
            .iter()
            .map(|record| OpAgentRecordBinding {
                project: OpBuffer::from_vec(record.project().as_bytes().to_vec()),
                record: OpBuffer::from_vec(record.record().as_bytes().to_vec()),
            })
            .collect::<Vec<_>>();
        let (records, record_count) = into_raw_slice(records);
        Self {
            service: OpBuffer::from_vec(plan.service().as_bytes().to_vec()),
            operation: OpBuffer::from_vec(plan.operation().as_bytes().to_vec()),
            origin: OpBuffer::from_vec(plan.origin().as_bytes().to_vec()),
            target: OpBuffer::from_vec(plan.target().as_bytes().to_vec()),
            method: OpBuffer::from_vec(plan.method().as_str().as_bytes().to_vec()),
            records,
            record_count,
            headers_digest: *plan.headers_digest(),
            body_digest: *plan.body_digest(),
            request_digest: *plan.request_digest(),
        }
    }
}

#[cfg(not(feature = "ffi-test-fixtures"))]
type CoreTransport = UreqTransport;

#[cfg(feature = "ffi-test-fixtures")]
type CoreTransport = FixtureTransport;

struct RegisteredAgent {
    service: ServiceSpec,
    gateway: AgentGateway<CoreTransport, SharedAudit>,
}

#[cfg(feature = "ffi-test-fixtures")]
#[derive(Default)]
struct FixtureTransport;

#[cfg(feature = "ffi-test-fixtures")]
static FIXTURE_TRANSPORT_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "ffi-test-fixtures")]
impl Transport for FixtureTransport {
    fn execute(&mut self, request: AgentRequest) -> Result<TransportResponse, TransportError> {
        use std::fmt::Write;
        use std::sync::atomic::Ordering;

        FIXTURE_TRANSPORT_CALLS.fetch_add(1, Ordering::SeqCst);
        let mut body = format!("{} {}\n", request.method().as_str(), request.url());
        for header in request.headers() {
            let _ = writeln!(body, "{}: {}", header.name(), header.value());
        }
        body.push_str(std::str::from_utf8(request.body()).unwrap_or("invalid body"));
        Ok(TransportResponse::new(200, body.into_bytes()))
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

pub type OpAuthorizeCallback = unsafe extern "C" fn(
    context: *mut c_void,
    project: *const u8,
    project_length: usize,
    name: *const u8,
    name_length: usize,
    now: u64,
) -> i32;

pub type OpClockCallback = unsafe extern "C" fn(context: *mut c_void, now: *mut u64) -> i32;

pub type OpSignCallback = unsafe extern "C" fn(
    context: *mut c_void,
    writer_device_id: *const u8,
    message: *const u8,
    message_length: usize,
    signature: *mut u8,
    signature_length: usize,
) -> i32;

pub type OpRevisionCallback = unsafe extern "C" fn(
    context: *mut c_void,
    vault_id: *const u8,
    writer_device_id: *const u8,
    revision: u64,
) -> i32;

pub type OpMergeRevisionCallback = unsafe extern "C" fn(
    context: *mut c_void,
    vault_id: *const u8,
    remote_writer_device_id: *const u8,
    remote_revision: u64,
    merged_revision: u64,
) -> i32;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct OpCallbacks {
    pub context: *mut c_void,
    pub encapsulate: Option<OpEncapsulateCallback>,
    pub decapsulate: Option<OpDecapsulateCallback>,
    pub trusted_writer: Option<OpTrustedWriterCallback>,
    pub authorize: Option<OpAuthorizeCallback>,
    pub clock: Option<OpClockCallback>,
    pub sign: Option<OpSignCallback>,
    pub preflight_revision: Option<OpRevisionCallback>,
    pub commit_revision: Option<OpRevisionCallback>,
    pub preflight_merge: Option<OpMergeRevisionCallback>,
    pub commit_merge: Option<OpMergeRevisionCallback>,
}

struct PendingLocalCommit {
    vault_id: Uuid,
    writer_device_id: Uuid,
    revision: u64,
}

enum PendingCommit {
    Local(PendingLocalCommit),
    Merge(crate::sync::PendingMerge),
}

struct CoreState {
    records: Option<VaultRecords>,
    pending: Option<PendingCommit>,
    agents: BTreeMap<String, RegisteredAgent>,
    audit: SharedAudit,
    agent_activity: bool,
    persistent_audit: bool,
    device_id: Uuid,
    callbacks: OpCallbacks,
}

#[repr(C)]
pub struct OpCore {
    state: CoreState,
    owner: ThreadId,
    active: bool,
    not_send_or_sync: PhantomData<Rc<()>>,
}

struct ActiveGuard<'a>(&'a mut bool);

impl<'a> ActiveGuard<'a> {
    fn new(active: &'a mut bool) -> Self {
        *active = true;
        Self(active)
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        *self.0 = false;
    }
}

impl OpCore {
    fn new(device_id: Uuid, callbacks: OpCallbacks) -> Self {
        Self {
            state: CoreState {
                records: None,
                pending: None,
                agents: BTreeMap::new(),
                audit: SharedAudit::in_memory(),
                agent_activity: false,
                persistent_audit: false,
                device_id,
                callbacks,
            },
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

struct BrokerAuthorization {
    callbacks: OpCallbacks,
}

impl Authorization for BrokerAuthorization {
    fn authorize(&self, project: &str, name: &str, now: u64) -> crate::error::Result<()> {
        let callback = self.callbacks.authorize.ok_or(Error::CallbackFailed)?;
        let status = unsafe {
            callback(
                self.callbacks.context,
                project.as_ptr(),
                project.len(),
                name.as_ptr(),
                name.len(),
                now,
            )
        };
        match status {
            status if status == OpStatus::Ok as i32 => Ok(()),
            status if status == OpStatus::GrantExpired as i32 => Err(Error::GrantExpired),
            status if status == OpStatus::ProjectDenied as i32 => Err(Error::ProjectDenied),
            status if status == OpStatus::RecordDenied as i32 => Err(Error::RecordDenied),
            _ => Err(Error::CallbackFailed),
        }
    }
}

struct CallbackSigner {
    callbacks: OpCallbacks,
    device_id: Uuid,
}

impl EnvelopeSigner for CallbackSigner {
    fn sign(&self, message: &[u8]) -> crate::error::Result<[u8; 64]> {
        let callback = self.callbacks.sign.ok_or(Error::CallbackFailed)?;
        let mut signature = [0u8; 64];
        let status = unsafe {
            callback(
                self.callbacks.context,
                self.device_id.as_bytes().as_ptr(),
                message.as_ptr(),
                message.len(),
                signature.as_mut_ptr(),
                signature.len(),
            )
        };
        if status == OpStatus::Ok as i32 {
            Ok(signature)
        } else {
            Err(Error::CallbackFailed)
        }
    }
}

fn trusted_now(callbacks: OpCallbacks) -> crate::error::Result<u64> {
    let callback = callbacks.clock.ok_or(Error::CallbackFailed)?;
    let mut now = 0;
    let status = unsafe { callback(callbacks.context, &mut now) };
    if status == OpStatus::Ok as i32 {
        Ok(now)
    } else {
        Err(Error::CallbackFailed)
    }
}

fn revision_status(status: i32) -> std::result::Result<(), OpStatus> {
    match status {
        status if status == OpStatus::Ok as i32 => Ok(()),
        status if status == OpStatus::RevisionRollback as i32 => Err(OpStatus::RevisionRollback),
        status if status == OpStatus::LimitExceeded as i32 => Err(OpStatus::LimitExceeded),
        _ => Err(OpStatus::CallbackFailed),
    }
}

fn revision_callback(
    callback: Option<OpRevisionCallback>,
    callbacks: OpCallbacks,
    vault_id: Uuid,
    writer_device_id: Uuid,
    revision: u64,
) -> std::result::Result<(), OpStatus> {
    let callback = callback.ok_or(OpStatus::CallbackFailed)?;
    revision_status(unsafe {
        callback(
            callbacks.context,
            vault_id.as_bytes().as_ptr(),
            writer_device_id.as_bytes().as_ptr(),
            revision,
        )
    })
}

fn merge_revision_callback(
    callback: Option<OpMergeRevisionCallback>,
    callbacks: OpCallbacks,
    vault_id: Uuid,
    remote_writer_device_id: Uuid,
    remote_revision: u64,
    merged_revision: u64,
) -> std::result::Result<(), OpStatus> {
    let callback = callback.ok_or(OpStatus::CallbackFailed)?;
    revision_status(unsafe {
        callback(
            callbacks.context,
            vault_id.as_bytes().as_ptr(),
            remote_writer_device_id.as_bytes().as_ptr(),
            remote_revision,
            merged_revision,
        )
    })
}

fn verifying_key(callbacks: OpCallbacks, writer_device_id: Uuid) -> Option<VerifyingKey> {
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
        19 => OpStatus::GrantExpired.message(),
        20 => OpStatus::ProjectDenied.message(),
        21 => OpStatus::RecordDenied.message(),
        22 => OpStatus::RecordNotFound.message(),
        23 => OpStatus::RecordAlreadyExists.message(),
        24 => OpStatus::RecordDeleted.message(),
        25 => OpStatus::StaleRevision.message(),
        26 => OpStatus::ConflictNotFound.message(),
        27 => OpStatus::InvalidResolution.message(),
        28 => OpStatus::RevisionRollback.message(),
        29 => OpStatus::AgentDenied.message(),
        30 => OpStatus::AgentTransportFailure.message(),
        31 => OpStatus::AgentRedirectRefused.message(),
        32 => OpStatus::AgentInvalidResponse.message(),
        33 => OpStatus::AgentAuditFailure.message(),
        34 => OpStatus::StorageFailure.message(),
        35 => OpStatus::InvalidStorageConfig.message(),
        36 => OpStatus::AgentRecordMissing.message(),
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
    operation: impl FnOnce(&mut CoreState) -> std::result::Result<T, OpStatus>,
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
        let OpCore { state, active, .. } = core;
        let _active = ActiveGuard::new(active);
        operation(state)
    })
}

fn map_result<T>(result: crate::error::Result<T>) -> std::result::Result<T, OpStatus> {
    result.map_err(OpStatus::from_error)
}

fn agent_status(error: AgentError) -> OpStatus {
    match error {
        AgentError::InvalidArguments | AgentError::InvalidService => OpStatus::InvalidArgument,
        AgentError::Denied => OpStatus::AgentDenied,
        AgentError::TransportFailure => OpStatus::AgentTransportFailure,
        AgentError::RedirectRefused(_) => OpStatus::AgentRedirectRefused,
        AgentError::InvalidResponse => OpStatus::AgentInvalidResponse,
        AgentError::AuditFailure => OpStatus::AgentAuditFailure,
        AgentError::MissingRecord(_) => OpStatus::AgentRecordMissing,
    }
}

unsafe fn agent_failure(output: *mut OpAgentResponse, error: AgentError) -> OpStatus {
    if let AgentError::MissingRecord(missing) = &error {
        let kind = match missing.kind() {
            crate::model::SecretKind::Env => 0,
            crate::model::SecretKind::ApiKey => 1,
            crate::model::SecretKind::Login => 2,
            crate::model::SecretKind::Note => 3,
        };
        unsafe {
            output.write(OpAgentResponse {
                status: 0,
                body: OpBuffer::empty(),
                missing_project: OpBuffer::from_vec(missing.project().as_bytes().to_vec()),
                missing_record: OpBuffer::from_vec(missing.record().as_bytes().to_vec()),
                missing_kind: kind,
            });
        }
    }
    agent_status(error)
}

fn agent_audit_status(error: Error) -> OpStatus {
    match error {
        Error::InvalidStorageConfig => OpStatus::InvalidArgument,
        Error::LimitExceeded => OpStatus::LimitExceeded,
        Error::Malformed | Error::InvalidAuditChain => OpStatus::Malformed,
        _ => OpStatus::AgentAuditFailure,
    }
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

fn callback_provider(
    callbacks: OpCallbacks,
    recipient: *const u8,
) -> std::result::Result<CallbackProvider, OpStatus> {
    let recipient_id = unsafe { read_array::<16>(recipient) }.ok_or(OpStatus::InvalidArgument)?;
    Ok(CallbackProvider {
        callbacks,
        recipient_id: Uuid::from_bytes(recipient_id),
    })
}

fn callback_providers(
    callbacks: OpCallbacks,
    recipients: *const u8,
    recipient_count: usize,
) -> std::result::Result<Vec<CallbackProvider>, OpStatus> {
    if recipient_count == 0 {
        return Err(OpStatus::InvalidStanza);
    }
    if recipient_count > format::MAX_STANZAS {
        return Err(OpStatus::LimitExceeded);
    }
    let byte_length = recipient_count
        .checked_mul(16)
        .ok_or(OpStatus::LimitExceeded)?;
    if recipients.is_null() {
        return Err(OpStatus::InvalidArgument);
    }
    let bytes = unsafe { slice::from_raw_parts(recipients, byte_length) };
    let ids = bytes
        .chunks_exact(16)
        .map(|chunk| {
            let bytes = chunk.try_into().map_err(|_| OpStatus::InvalidArgument)?;
            Ok(Uuid::from_bytes(bytes))
        })
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    Ok(ids
        .into_iter()
        .map(|recipient_id| CallbackProvider {
            callbacks,
            recipient_id,
        })
        .collect())
}

fn provider_refs(providers: &[CallbackProvider]) -> Vec<&dyn KeyProvider> {
    providers
        .iter()
        .map(|provider| provider as &dyn KeyProvider)
        .collect()
}

pub const VAULT_STORAGE_PATH_MAX_BYTES: usize = 4096;

unsafe fn storage_path(
    pointer: *const u8,
    length: usize,
) -> std::result::Result<std::path::PathBuf, OpStatus> {
    if length > VAULT_STORAGE_PATH_MAX_BYTES {
        return Err(OpStatus::LimitExceeded);
    }
    if pointer.is_null() || length == 0 {
        return Err(OpStatus::InvalidArgument);
    }
    let bytes = unsafe { slice::from_raw_parts(pointer, length) };
    if bytes.contains(&0) {
        return Err(OpStatus::InvalidStorageConfig);
    }
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStringExt;
        std::path::PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec()))
    };
    #[cfg(not(unix))]
    let path = std::path::PathBuf::from(
        std::str::from_utf8(bytes).map_err(|_| OpStatus::InvalidArgument)?,
    );
    if !path.is_absolute() {
        return Err(OpStatus::InvalidStorageConfig);
    }
    Ok(path)
}

fn storage_store(
    sync_dir: *const u8,
    sync_dir_length: usize,
    backup_dir: *const u8,
    backup_dir_length: usize,
) -> std::result::Result<crate::storage::AtomicVaultStore, OpStatus> {
    let sync_dir = unsafe { storage_path(sync_dir, sync_dir_length)? };
    let backup_dir = unsafe { storage_path(backup_dir, backup_dir_length)? };
    map_result(crate::storage::AtomicVaultStore::new(sync_dir, backup_dir))
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_vault_storage_save(
    sync_dir: *const u8,
    sync_dir_length: usize,
    backup_dir: *const u8,
    backup_dir_length: usize,
    encoded: *const u8,
    encoded_length: usize,
) -> i32 {
    ffi_value(|| {
        if encoded_length == 0 {
            return Err(OpStatus::InvalidArgument);
        }
        let encoded = unsafe { input_slice(encoded, encoded_length) }.ok_or({
            if encoded_length > MAX_ENVELOPE_BYTES {
                OpStatus::LimitExceeded
            } else {
                OpStatus::InvalidArgument
            }
        })?;
        let store = storage_store(sync_dir, sync_dir_length, backup_dir, backup_dir_length)?;
        map_result(store.save(encoded))?;
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_vault_storage_load_maybe(
    sync_dir: *const u8,
    sync_dir_length: usize,
    backup_dir: *const u8,
    backup_dir_length: usize,
    output: *mut OpBuffer,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpBuffer::empty()) };
    ffi_value(|| {
        let store = storage_store(sync_dir, sync_dir_length, backup_dir, backup_dir_length)?;
        if let Some(encoded) = map_result(store.load())? {
            if encoded.is_empty() {
                return Err(OpStatus::Malformed);
            }
            unsafe { output.write(OpBuffer::from_vec(encoded)) };
        }
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn op_vault_storage_backup_count() -> usize {
    usize::from(crate::storage::BACKUP_COUNT)
}

#[unsafe(no_mangle)]
pub extern "C" fn op_status_message(status: i32) -> *const c_char {
    status_message(status).as_ptr().cast()
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_create(
    device_id: *const u8,
    callbacks: OpCallbacks,
    output: *mut *mut OpCore,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(ptr::null_mut()) };
    ffi_value(|| {
        let device_id = unsafe { read_array::<16>(device_id) }.ok_or(OpStatus::InvalidArgument)?;
        if callbacks.encapsulate.is_none()
            || callbacks.decapsulate.is_none()
            || callbacks.trusted_writer.is_none()
            || callbacks.authorize.is_none()
            || callbacks.clock.is_none()
            || callbacks.sign.is_none()
            || callbacks.preflight_revision.is_none()
            || callbacks.commit_revision.is_none()
        {
            return Err(OpStatus::InvalidArgument);
        }
        let core = Box::new(OpCore::new(Uuid::from_bytes(device_id), callbacks));
        unsafe { output.write(Box::into_raw(core)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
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

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_create_vault(core: *mut OpCore, vault_id: *const u8) -> i32 {
    core_value(core, |core| {
        let vault_id = unsafe { read_array::<16>(vault_id) }.ok_or(OpStatus::InvalidArgument)?;
        if core.records.is_some() || core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
        core.records = Some(VaultRecords::new(
            Uuid::from_bytes(vault_id),
            core.device_id,
        ));
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_seal(
    core: *mut OpCore,
    recipient_id: *const u8,
    output: *mut OpBuffer,
) -> i32 {
    unsafe { op_core_seal_recipients(core, recipient_id, 1, output) }
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_seal_recipients(
    core: *mut OpCore,
    recipients: *const u8,
    recipient_count: usize,
    output: *mut OpBuffer,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpBuffer::empty()) };
    core_value(core, |core| {
        if core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
        let providers = callback_providers(core.callbacks, recipients, recipient_count)?;
        let records = core.records.as_ref().ok_or(OpStatus::InvalidState)?;
        let signer = CallbackSigner {
            callbacks: core.callbacks,
            device_id: core.device_id,
        };
        let envelope = map_result(format::seal_with_signer(
            records.payload(),
            core.device_id,
            &signer,
            &provider_refs(&providers),
        ))?;
        let encoded = map_result(envelope.to_bytes())?;
        let pending = PendingLocalCommit {
            vault_id: records.vault_id(),
            writer_device_id: core.device_id,
            revision: records.revision(),
        };
        revision_callback(
            core.callbacks.preflight_revision,
            core.callbacks,
            pending.vault_id,
            pending.writer_device_id,
            pending.revision,
        )?;
        core.pending = Some(PendingCommit::Local(pending));
        unsafe { output.write(OpBuffer::from_vec(encoded)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_commit_pending(core: *mut OpCore) -> i32 {
    core_value(core, |core| {
        match core.pending.as_ref().ok_or(OpStatus::InvalidState)? {
            PendingCommit::Local(pending) => revision_callback(
                core.callbacks.commit_revision,
                core.callbacks,
                pending.vault_id,
                pending.writer_device_id,
                pending.revision,
            )?,
            PendingCommit::Merge(pending) => merge_revision_callback(
                core.callbacks.commit_merge,
                core.callbacks,
                pending.records.vault_id(),
                pending.remote_writer_id,
                pending.remote_revision,
                pending.merged_revision,
            )?,
        }
        if let Some(PendingCommit::Merge(pending)) = core.pending.take() {
            core.records = Some(pending.records);
        }
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_discard_pending(core: *mut OpCore) -> i32 {
    core_value(core, |core| {
        core.pending = None;
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_open(
    core: *mut OpCore,
    encoded: *const u8,
    encoded_length: usize,
    expected_vault_id: *const u8,
    recipient_id: *const u8,
) -> i32 {
    unsafe {
        op_core_open_recipients(
            core,
            encoded,
            encoded_length,
            expected_vault_id,
            recipient_id,
            1,
        )
    }
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_open_recipients(
    core: *mut OpCore,
    encoded: *const u8,
    encoded_length: usize,
    expected_vault_id: *const u8,
    recipients: *const u8,
    recipient_count: usize,
) -> i32 {
    core_value(core, |core| {
        if core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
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
        let providers = callback_providers(core.callbacks, recipients, recipient_count)?;
        let callbacks = core.callbacks;
        let mut authenticated_writer = None;
        let payload = map_result(format::open_recipients(
            encoded,
            &provider_refs(&providers),
            expected_vault_id,
            |writer_device_id| {
                authenticated_writer = Some(writer_device_id);
                verifying_key(callbacks, writer_device_id)
            },
        ))?;
        let writer_device_id = authenticated_writer.ok_or(OpStatus::UntrustedWriter)?;
        let records = map_result(VaultRecords::from_payload(payload, core.device_id))?;
        let pending = PendingLocalCommit {
            vault_id: records.vault_id(),
            writer_device_id,
            revision: records.revision(),
        };
        revision_callback(
            callbacks.preflight_revision,
            callbacks,
            pending.vault_id,
            pending.writer_device_id,
            pending.revision,
        )?;
        revision_callback(
            callbacks.commit_revision,
            callbacks,
            pending.vault_id,
            pending.writer_device_id,
            pending.revision,
        )?;
        core.records = Some(records);
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_merge(
    core: *mut OpCore,
    encoded: *const u8,
    encoded_length: usize,
    expected_vault_id: *const u8,
    opening_recipient_id: *const u8,
    retained_recipients: *const u8,
    retained_recipient_count: usize,
    output: *mut OpBuffer,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpBuffer::empty()) };
    core_value(core, |core| {
        if core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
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
        let opening_provider = callback_provider(core.callbacks, opening_recipient_id)?;
        let providers = callback_providers(
            core.callbacks,
            retained_recipients,
            retained_recipient_count,
        )?;
        let callbacks = core.callbacks;
        let records = core.records.as_ref().ok_or(OpStatus::InvalidState)?;
        let retained_providers = provider_refs(&providers);
        let signer = CallbackSigner {
            callbacks,
            device_id: core.device_id,
        };
        let (merged, pending) = map_result(crate::sync::merge_remote(
            records,
            encoded,
            crate::sync::MergeCryptography {
                opening_provider: &opening_provider,
                retained_providers: &retained_providers,
                signer: &signer,
            },
            expected_vault_id,
            |writer_device_id| verifying_key(callbacks, writer_device_id),
        ))?
        .into_parts();
        merge_revision_callback(
            callbacks.preflight_merge,
            callbacks,
            pending.records.vault_id(),
            pending.remote_writer_id,
            pending.remote_revision,
            pending.merged_revision,
        )?;
        core.pending = Some(PendingCommit::Merge(pending));
        unsafe { output.write(OpBuffer::from_vec(merged)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

unsafe fn input_text<'a>(
    pointer: *const u8,
    length: usize,
) -> std::result::Result<&'a str, OpStatus> {
    if length > crate::model::MAX_PAYLOAD_BYTES {
        return Err(OpStatus::LimitExceeded);
    }
    let bytes = if pointer.is_null() {
        if length != 0 {
            return Err(OpStatus::InvalidArgument);
        }
        &[]
    } else {
        unsafe { slice::from_raw_parts(pointer, length) }
    };
    std::str::from_utf8(bytes).map_err(|_| OpStatus::InvalidArgument)
}

unsafe fn optional_input_text(
    pointer: *const u8,
    length: usize,
) -> std::result::Result<Option<String>, OpStatus> {
    if pointer.is_null() {
        if length == 0 {
            return Ok(None);
        }
        return Err(OpStatus::InvalidArgument);
    }
    Ok(Some(unsafe { input_text(pointer, length)? }.to_owned()))
}

unsafe fn record_input(
    input: *const OpRecordInput,
) -> std::result::Result<Option<RecordMetadata>, OpStatus> {
    let Some(input) = (unsafe { input.as_ref() }) else {
        return Ok(None);
    };
    Ok(Some(RecordMetadata {
        url: unsafe { optional_input_text(input.url, input.url_length)? },
        username: unsafe { optional_input_text(input.username, input.username_length)? },
        notes: unsafe { optional_input_text(input.notes, input.notes_length)? }.unwrap_or_default(),
    }))
}

fn read_record_id(pointer: *const u8) -> std::result::Result<Uuid, OpStatus> {
    let bytes = unsafe { read_array::<16>(pointer) }.ok_or(OpStatus::InvalidArgument)?;
    Ok(Uuid::from_bytes(bytes))
}

fn record_kind(kind: u32) -> std::result::Result<SecretKind, OpStatus> {
    match kind {
        0 => Ok(SecretKind::Env),
        1 => Ok(SecretKind::ApiKey),
        2 => Ok(SecretKind::Login),
        3 => Ok(SecretKind::Note),
        _ => Err(OpStatus::InvalidArgument),
    }
}

fn conflict_reason(reason: u32) -> std::result::Result<ConflictReason, OpStatus> {
    match reason {
        0 => Ok(ConflictReason::ConcurrentEdit),
        1 => Ok(ConflictReason::NameCollision),
        _ => Err(OpStatus::InvalidArgument),
    }
}

fn conflict_resolution(resolution: u32) -> std::result::Result<ConflictResolution, OpStatus> {
    match resolution {
        0 => Ok(ConflictResolution::KeepCurrent),
        1 => Ok(ConflictResolution::UseCompeting),
        _ => Err(OpStatus::InvalidResolution),
    }
}

fn owned_text(value: &str) -> OpBuffer {
    OpBuffer::from_vec(value.as_bytes().to_vec())
}

fn optional_owned_text(value: Option<&str>) -> OpBuffer {
    let Some(value) = value else {
        return OpBuffer::empty();
    };
    let bytes = value.as_bytes().to_vec().into_boxed_slice();
    let length = bytes.len();
    let data = Box::into_raw(bytes) as *mut u8;
    OpBuffer { data, length }
}

fn metadata(record: &VaultRecord, revision: u64) -> OpRecordMetadata {
    OpRecordMetadata {
        id: *record.id.as_bytes(),
        project: owned_text(&record.project),
        name: owned_text(&record.name),
        kind: match record.kind {
            SecretKind::Env => 0,
            SecretKind::ApiKey => 1,
            SecretKind::Login => 2,
            SecretKind::Note => 3,
        },
        url: optional_owned_text(record.url.as_deref()),
        username: optional_owned_text(record.username.as_deref()),
        modified: record.modified,
        revision,
    }
}

fn mutation(id: Uuid, revision: u64) -> OpRecordMutation {
    OpRecordMutation {
        id: *id.as_bytes(),
        revision,
    }
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_record_create(
    core: *mut OpCore,
    project: *const u8,
    project_length: usize,
    name: *const u8,
    name_length: usize,
    kind: u32,
    value: *const u8,
    value_length: usize,
    input: *const OpRecordInput,
    output: *mut OpRecordMutation,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpRecordMutation::empty()) };
    core_value(core, |core| {
        let project = unsafe { input_text(project, project_length)? };
        let name = unsafe { input_text(name, name_length)? };
        let value = unsafe { input_text(value, value_length)? };
        let input = unsafe { record_input(input)? };
        let kind = record_kind(kind)?;
        if core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
        let records = core.records.as_mut().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        let id = map_result(match input {
            Some(input) => records.create_with_metadata(
                project,
                name,
                kind,
                value.to_owned(),
                input,
                &authorization,
                now,
            ),
            None => records.create(project, name, kind, value.to_owned(), &authorization, now),
        })?;
        unsafe { output.write(mutation(id, records.revision())) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_record_update(
    core: *mut OpCore,
    record_id: *const u8,
    base_revision: u64,
    value: *const u8,
    value_length: usize,
    input: *const OpRecordInput,
    output: *mut OpRecordMutation,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpRecordMutation::empty()) };
    core_value(core, |core| {
        let record_id = read_record_id(record_id)?;
        let value = unsafe { input_text(value, value_length)? };
        let input = unsafe { record_input(input)? };
        if core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
        let records = core.records.as_mut().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        map_result(match input {
            Some(input) => records.update_with_metadata(
                record_id,
                base_revision,
                value.to_owned(),
                input,
                &authorization,
                now,
            ),
            None => records.update(
                record_id,
                base_revision,
                value.to_owned(),
                &authorization,
                now,
            ),
        })?;
        unsafe { output.write(mutation(record_id, records.revision())) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_record_delete(
    core: *mut OpCore,
    record_id: *const u8,
    base_revision: u64,
    output: *mut OpRecordMutation,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpRecordMutation::empty()) };
    core_value(core, |core| {
        let record_id = read_record_id(record_id)?;
        if core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
        let records = core.records.as_mut().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        map_result(records.delete(record_id, base_revision, &authorization, now))?;
        unsafe { output.write(mutation(record_id, records.revision())) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_record_resolve(
    core: *mut OpCore,
    record_id: *const u8,
    reason: u32,
    competing_record_id: *const u8,
    resolution: u32,
    output: *mut OpRecordMutation,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpRecordMutation::empty()) };
    core_value(core, |core| {
        let record_id = read_record_id(record_id)?;
        let competing_record_id = read_record_id(competing_record_id)?;
        let reason = conflict_reason(reason)?;
        let resolution = conflict_resolution(resolution)?;
        if core.pending.is_some() {
            return Err(OpStatus::InvalidState);
        }
        let records = core.records.as_mut().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        map_result(records.resolve_conflict(
            record_id,
            reason,
            competing_record_id,
            resolution,
            &authorization,
            now,
        ))?;
        unsafe { output.write(mutation(record_id, records.revision())) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_record_get(
    core: *mut OpCore,
    record_id: *const u8,
    output: *mut OpRecordMetadata,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpRecordMetadata::empty()) };
    core_value(core, |core| {
        let record_id = read_record_id(record_id)?;
        let records = core.records.as_ref().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        let record = map_result(records.get_by_id(record_id, &authorization, now))?;
        unsafe { output.write(metadata(record, records.revision())) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_record_list(
    core: *mut OpCore,
    project: *const u8,
    project_length: usize,
    output: *mut OpRecordList,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpRecordList::empty()) };
    core_value(core, |core| {
        let project = unsafe { input_text(project, project_length)? };
        let records = core.records.as_ref().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        let listed = map_result(records.try_list(project, &authorization, now))?;
        let items = listed
            .into_iter()
            .map(|record| metadata(record, records.revision()))
            .collect();
        unsafe { output.write(OpRecordList::from_vec(items)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_palette_metadata(
    core: *mut OpCore,
    output: *mut OpRecordList,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpRecordList::empty()) };
    core_value(core, |core| {
        let records = core.records.as_ref().ok_or(OpStatus::InvalidState)?;
        let items = records
            .payload()
            .records
            .iter()
            .filter(|record| !record.deleted)
            .map(|record| metadata(record, records.revision()))
            .collect();
        unsafe { output.write(OpRecordList::from_vec(items)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

fn agent_text<'a>(
    pointer: *const u8,
    length: usize,
    maximum: usize,
) -> std::result::Result<&'a str, OpStatus> {
    if length > maximum {
        return Err(OpStatus::LimitExceeded);
    }
    if pointer.is_null() {
        if length != 0 {
            return Err(OpStatus::InvalidArgument);
        }
        return Ok("");
    }
    std::str::from_utf8(unsafe { slice::from_raw_parts(pointer, length) })
        .map_err(|_| OpStatus::InvalidArgument)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_configure_agent_audit(
    core: *mut OpCore,
    path: *const u8,
    path_length: usize,
) -> i32 {
    core_value(core, |core| {
        if path_length > 4_096 {
            return Err(OpStatus::LimitExceeded);
        }
        let path = agent_text(path, path_length, 4_096)?;
        if core.persistent_audit || core.agent_activity || !core.agents.is_empty() {
            return Err(OpStatus::InvalidState);
        }
        let sink = PersistentAuditLog::open_with_directories(path).map_err(agent_audit_status)?;
        core.audit = SharedAudit::new(sink);
        core.persistent_audit = true;
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

fn register_agent(core: &mut CoreState, service: ServiceSpec) -> std::result::Result<(), OpStatus> {
    if core.agents.contains_key(service.name()) {
        return Err(OpStatus::InvalidState);
    }
    let registered = RegisteredAgent {
        gateway: AgentGateway::with_audit_sink(
            CoreTransport::default(),
            core.device_id,
            core.audit.clone(),
        ),
        service,
    };
    core.agents
        .insert(registered.service.name().to_owned(), registered);
    core.agent_activity = true;
    Ok(())
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_register_github(
    core: *mut OpCore,
    project: *const u8,
    project_length: usize,
    record: *const u8,
    record_length: usize,
) -> i32 {
    core_value(core, |core| {
        let project = agent_text(project, project_length, 256)?;
        let record = agent_text(record, record_length, 256)?;
        let service = agent::github_service(project, record).map_err(agent_status)?;
        register_agent(core, service)?;
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_register_rest(
    core: *mut OpCore,
    alias: *const u8,
    alias_length: usize,
    origin: *const u8,
    origin_length: usize,
    project: *const u8,
    project_length: usize,
) -> i32 {
    core_value(core, |core| {
        let alias = agent_text(alias, alias_length, agent::MAX_SERVICE_NAME_BYTES)?;
        let origin = agent_text(origin, origin_length, agent::MAX_ORIGIN_BYTES)?;
        let project = agent_text(project, project_length, 256)?;
        let service = agent::rest_service(alias, origin, project).map_err(agent_status)?;
        register_agent(core, service)?;
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_agent_plan(
    core: *mut OpCore,
    service: *const u8,
    service_length: usize,
    method: *const u8,
    method_length: usize,
    path: *const u8,
    path_length: usize,
    headers: *const OpAgentHeader,
    header_count: usize,
    body: *const u8,
    body_length: usize,
    output: *mut OpAgentRequestPlan,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpAgentRequestPlan::empty()) };
    core_value(core, |core| {
        if service_length > agent::MAX_SERVICE_NAME_BYTES
            || method_length > 8
            || path_length > agent::MAX_REQUEST_TARGET_BYTES
            || header_count > agent::MAX_HEADERS
            || body_length > agent::MAX_REQUEST_BODY_BYTES
        {
            return Err(OpStatus::LimitExceeded);
        }
        if header_count != 0 && headers.is_null() {
            return Err(OpStatus::InvalidArgument);
        }
        let raw_headers = if header_count == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(headers, header_count) }
        };
        for header in raw_headers {
            if header.name_length > agent::MAX_HEADER_NAME_BYTES
                || header.value_length > agent::MAX_HEADER_VALUE_BYTES
            {
                return Err(OpStatus::LimitExceeded);
            }
            if (header.name.is_null() && header.name_length != 0)
                || (header.value.is_null() && header.value_length != 0)
            {
                return Err(OpStatus::InvalidArgument);
            }
        }
        if body.is_null() && body_length != 0 {
            return Err(OpStatus::InvalidArgument);
        }
        let service = agent_text(service, service_length, agent::MAX_SERVICE_NAME_BYTES)?;
        let method = agent_text(method, method_length, 8)?;
        let method = Method::parse(method).map_err(agent_status)?;
        let path = agent_text(path, path_length, agent::MAX_REQUEST_TARGET_BYTES)?;
        let mut typed_headers = TypedHeaders::new();
        for header in raw_headers {
            let name = agent_text(
                header.name,
                header.name_length,
                agent::MAX_HEADER_NAME_BYTES,
            )?;
            let value = agent_text(
                header.value,
                header.value_length,
                agent::MAX_HEADER_VALUE_BYTES,
            )?;
            if typed_headers
                .insert(name.to_owned(), value.to_owned())
                .is_some()
            {
                return Err(OpStatus::InvalidArgument);
            }
        }
        let body = if body.is_null() {
            None
        } else {
            Some(unsafe { slice::from_raw_parts(body, body_length) })
        };
        let registered = core.agents.get(service).ok_or(OpStatus::AgentDenied)?;
        let plan =
            agent::AgentRequestPlan::new(&registered.service, method, path, &typed_headers, body)
                .map_err(agent_status)?;
        unsafe { output.write(OpAgentRequestPlan::from_plan(plan)) };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_agent_execute(
    core: *mut OpCore,
    service: *const u8,
    service_length: usize,
    method: *const u8,
    method_length: usize,
    path: *const u8,
    path_length: usize,
    headers: *const OpAgentHeader,
    header_count: usize,
    body: *const u8,
    body_length: usize,
    output: *mut OpAgentResponse,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpAgentResponse::empty()) };
    core_value(core, |core| {
        if service_length > agent::MAX_SERVICE_NAME_BYTES
            || method_length > 8
            || path_length > agent::MAX_REQUEST_TARGET_BYTES
            || header_count > agent::MAX_HEADERS
            || body_length > agent::MAX_REQUEST_BODY_BYTES
        {
            return Err(OpStatus::LimitExceeded);
        }
        if header_count != 0 && headers.is_null() {
            return Err(OpStatus::InvalidArgument);
        }
        let raw_headers = if header_count == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(headers, header_count) }
        };
        for header in raw_headers {
            if header.name_length > agent::MAX_HEADER_NAME_BYTES
                || header.value_length > agent::MAX_HEADER_VALUE_BYTES
            {
                return Err(OpStatus::LimitExceeded);
            }
            if (header.name.is_null() && header.name_length != 0)
                || (header.value.is_null() && header.value_length != 0)
            {
                return Err(OpStatus::InvalidArgument);
            }
        }
        if (body.is_null() && body_length != 0) || (path.is_null() && path_length != 0) {
            return Err(OpStatus::InvalidArgument);
        }
        let service = agent_text(service, service_length, agent::MAX_SERVICE_NAME_BYTES)?;
        let method = agent_text(method, method_length, 8)?;
        let method = Method::parse(method).map_err(agent_status)?;
        let path = agent_text(path, path_length, agent::MAX_REQUEST_TARGET_BYTES)?;
        let mut typed_headers = TypedHeaders::new();
        for header in raw_headers {
            let name = agent_text(
                header.name,
                header.name_length,
                agent::MAX_HEADER_NAME_BYTES,
            )?;
            let value = agent_text(
                header.value,
                header.value_length,
                agent::MAX_HEADER_VALUE_BYTES,
            )?;
            if typed_headers
                .insert(name.to_owned(), value.to_owned())
                .is_some()
            {
                return Err(OpStatus::InvalidArgument);
            }
        }
        core.agent_activity = true;
        if !core.agents.contains_key(service) {
            let now = map_result(trusted_now(core.callbacks))?;
            let rejection =
                agent::reject_unknown_service(&mut core.audit, core.device_id, service, now);
            return Err(agent_status(rejection));
        }
        let registered = core.agents.get_mut(service).ok_or(OpStatus::AgentDenied)?;
        let records = core.records.as_ref().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        let body = if body.is_null() {
            None
        } else {
            Some(unsafe { slice::from_raw_parts(body, body_length) })
        };
        let response = match registered.gateway.execute(
            records,
            &registered.service,
            method,
            path,
            &typed_headers,
            body,
            &authorization,
            now,
        ) {
            Ok(response) => response,
            Err(error) => return Err(unsafe { agent_failure(output, error) }),
        };
        unsafe {
            output.write(OpAgentResponse {
                status: response.status(),
                body: OpBuffer::from_vec(response.body().as_bytes().to_vec()),
                ..OpAgentResponse::empty()
            })
        };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_core_agent_injected_use_once(
    core: *mut OpCore,
    service: *const u8,
    service_length: usize,
    method: *const u8,
    method_length: usize,
    path: *const u8,
    path_length: usize,
    headers: *const OpAgentHeader,
    header_count: usize,
    body: *const u8,
    body_length: usize,
    expected_request_digest: *const u8,
    project: *const u8,
    project_length: usize,
    record: *const u8,
    record_length: usize,
    secret: *const u8,
    secret_length: usize,
    output: *mut OpAgentResponse,
) -> i32 {
    if output.is_null() {
        return OpStatus::InvalidArgument as i32;
    }
    unsafe { output.write(OpAgentResponse::empty()) };
    core_value(core, |core| {
        if service_length > agent::MAX_SERVICE_NAME_BYTES
            || method_length > 8
            || path_length > agent::MAX_REQUEST_TARGET_BYTES
            || header_count > agent::MAX_HEADERS
            || body_length > agent::MAX_REQUEST_BODY_BYTES
            || project_length > 256
            || record_length > 256
            || secret_length > crate::model::MAX_PAYLOAD_BYTES
        {
            return Err(OpStatus::LimitExceeded);
        }
        if header_count != 0 && headers.is_null() {
            return Err(OpStatus::InvalidArgument);
        }
        let raw_headers = if header_count == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(headers, header_count) }
        };
        for header in raw_headers {
            if header.name_length > agent::MAX_HEADER_NAME_BYTES
                || header.value_length > agent::MAX_HEADER_VALUE_BYTES
            {
                return Err(OpStatus::LimitExceeded);
            }
            if (header.name.is_null() && header.name_length != 0)
                || (header.value.is_null() && header.value_length != 0)
            {
                return Err(OpStatus::InvalidArgument);
            }
        }
        if (body.is_null() && body_length != 0)
            || (path.is_null() && path_length != 0)
            || (secret.is_null() && secret_length != 0)
        {
            return Err(OpStatus::InvalidArgument);
        }
        let expected_request_digest = unsafe { read_array::<32>(expected_request_digest) }
            .ok_or(OpStatus::InvalidArgument)?;
        let service = agent_text(service, service_length, agent::MAX_SERVICE_NAME_BYTES)?;
        let method = Method::parse(agent_text(method, method_length, 8)?).map_err(agent_status)?;
        let path = agent_text(path, path_length, agent::MAX_REQUEST_TARGET_BYTES)?;
        let project = agent_text(project, project_length, 256)?;
        let record = agent_text(record, record_length, 256)?;
        let mut typed_headers = TypedHeaders::new();
        for header in raw_headers {
            let name = agent_text(
                header.name,
                header.name_length,
                agent::MAX_HEADER_NAME_BYTES,
            )?;
            let value = agent_text(
                header.value,
                header.value_length,
                agent::MAX_HEADER_VALUE_BYTES,
            )?;
            if typed_headers
                .insert(name.to_owned(), value.to_owned())
                .is_some()
            {
                return Err(OpStatus::InvalidArgument);
            }
        }
        let body = if body.is_null() {
            None
        } else {
            Some(unsafe { slice::from_raw_parts(body, body_length) })
        };
        core.agent_activity = true;
        if !core.agents.contains_key(service) {
            let now = map_result(trusted_now(core.callbacks))?;
            let rejection =
                agent::reject_unknown_service(&mut core.audit, core.device_id, service, now);
            return Err(agent_status(rejection));
        }
        let registered = core.agents.get_mut(service).ok_or(OpStatus::AgentDenied)?;
        let plan =
            agent::AgentRequestPlan::new(&registered.service, method, path, &typed_headers, body)
                .map_err(agent_status)?;
        if plan.request_digest() != &expected_request_digest {
            return Err(OpStatus::AgentDenied);
        }
        let bindings = registered
            .service
            .bindings()
            .iter()
            .map(|binding| (binding.project(), binding.record()))
            .collect::<BTreeSet<_>>();
        if bindings.len() != 1 || !bindings.contains(&(project, record)) {
            return Err(OpStatus::AgentDenied);
        }
        let secret = if secret_length == 0 {
            Zeroizing::new(Vec::new())
        } else {
            Zeroizing::new(unsafe { slice::from_raw_parts(secret, secret_length) }.to_vec())
        };
        let records = core.records.as_ref().ok_or(OpStatus::InvalidState)?;
        let now = map_result(trusted_now(core.callbacks))?;
        let authorization = BrokerAuthorization {
            callbacks: core.callbacks,
        };
        let response = match registered.gateway.execute_injected(
            records,
            &registered.service,
            method,
            path,
            &typed_headers,
            body,
            project,
            record,
            secret,
            &authorization,
            now,
        ) {
            Ok(response) => response,
            Err(error) => return Err(unsafe { agent_failure(output, error) }),
        };
        unsafe {
            output.write(OpAgentResponse {
                status: response.status(),
                body: OpBuffer::from_vec(response.body().as_bytes().to_vec()),
                ..OpAgentResponse::empty()
            })
        };
        Ok(OpStatus::Ok as i32)
    })
    .unwrap_or_else(|status| status as i32)
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_agent_request_plan_free(plan: *mut OpAgentRequestPlan) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if plan.is_null() {
            return;
        }
        let mut owned = unsafe { plan.replace(OpAgentRequestPlan::empty()) };
        for buffer in [
            &mut owned.service,
            &mut owned.operation,
            &mut owned.origin,
            &mut owned.target,
            &mut owned.method,
        ] {
            unsafe { op_buffer_free(buffer) };
        }
        if !owned.records.is_null() {
            for index in 0..owned.record_count {
                let record = unsafe { owned.records.add(index) };
                unsafe {
                    op_buffer_free(&mut (*record).project);
                    op_buffer_free(&mut (*record).record);
                }
            }
            unsafe {
                drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                    owned.records,
                    owned.record_count,
                )));
            }
        }
    }));
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_agent_response_free(response: *mut OpAgentResponse) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if response.is_null() {
            return;
        }
        let mut owned = unsafe { response.replace(OpAgentResponse::empty()) };
        unsafe {
            op_buffer_free(&mut owned.body);
            op_buffer_free(&mut owned.missing_project);
            op_buffer_free(&mut owned.missing_record);
        }
    }));
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_record_metadata_free(metadata: *mut OpRecordMetadata) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if metadata.is_null() {
            return;
        }
        let mut owned = unsafe { metadata.replace(OpRecordMetadata::empty()) };
        unsafe {
            op_buffer_free(&mut owned.project);
            op_buffer_free(&mut owned.name);
            op_buffer_free(&mut owned.url);
            op_buffer_free(&mut owned.username);
        }
    }));
}

#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn op_record_list_free(list: *mut OpRecordList) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if list.is_null() {
            return;
        }
        let owned = unsafe { list.replace(OpRecordList::empty()) };
        if owned.items.is_null() {
            return;
        }
        for index in 0..owned.length {
            unsafe { op_record_metadata_free(owned.items.add(index)) };
        }
        unsafe {
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                owned.items,
                owned.length,
            )));
        }
    }));
}

#[allow(clippy::missing_safety_doc)]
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
pub extern "C" fn op_core_test_agent_transport_count() -> usize {
    FIXTURE_TRANSPORT_CALLS.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(feature = "ffi-test-fixtures")]
#[unsafe(no_mangle)]
pub extern "C" fn op_core_test_panic() -> i32 {
    ffi_value(|| -> std::result::Result<i32, OpStatus> { panic!("ffi panic fixture") })
        .unwrap_or_else(|status| status as i32)
}

#[cfg(feature = "ffi-test-fixtures")]
#[unsafe(no_mangle)]
pub extern "C" fn op_core_test_active_panic(core: *mut OpCore) -> i32 {
    core_value(core, |_| -> std::result::Result<i32, OpStatus> {
        panic!("ffi active panic fixture")
    })
    .unwrap_or_else(|status| status as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_excess_capacity<T>(items: impl IntoIterator<Item = T>) -> Vec<T> {
        let items = items.into_iter();
        let mut values = Vec::with_capacity(items.size_hint().0 + 8);
        values.extend(items);
        assert!(values.capacity() > values.len());
        values
    }

    fn excess_buffer(value: &str) -> OpBuffer {
        OpBuffer::from_vec(with_excess_capacity(value.bytes()))
    }

    fn excess_metadata(id: u8) -> OpRecordMetadata {
        OpRecordMetadata {
            id: [id; 16],
            project: excess_buffer("project"),
            name: excess_buffer("name"),
            kind: 2,
            url: excess_buffer("https://example.com"),
            username: excess_buffer("user@example.com"),
            modified: 10,
            revision: 20,
        }
    }

    #[test]
    fn buffer_and_agent_response_destructors_accept_normalized_excess_capacity() {
        let mut buffer = OpBuffer::from_vec(with_excess_capacity(0u8..65));
        assert_eq!(buffer.length, 65);
        unsafe { op_buffer_free(&mut buffer) };
        assert!(buffer.data.is_null());
        assert_eq!(buffer.length, 0);

        let mut empty = OpBuffer::from_vec(Vec::with_capacity(16));
        assert!(empty.data.is_null());
        assert_eq!(empty.length, 0);
        unsafe { op_buffer_free(&mut empty) };

        let mut response = OpAgentResponse {
            status: 200,
            body: excess_buffer("response"),
            ..OpAgentResponse::empty()
        };
        unsafe { op_agent_response_free(&mut response) };
        assert_eq!(response.status, 0);
        assert!(response.body.data.is_null());
        assert_eq!(response.body.length, 0);
    }

    #[test]
    fn agent_request_plan_destructor_accepts_excess_capacity_and_nested_buffers() {
        let (records, record_count) = into_raw_slice(with_excess_capacity([
            OpAgentRecordBinding {
                project: excess_buffer("acme"),
                record: excess_buffer("SUPABASE_KEY"),
            },
            OpAgentRecordBinding {
                project: excess_buffer("acme"),
                record: excess_buffer("SUPABASE_URL"),
            },
        ]));
        let mut plan = OpAgentRequestPlan {
            service: excess_buffer("supabase.acme"),
            operation: excess_buffer("rest.read"),
            origin: excess_buffer("https://abcdefghijklmnopqrst.supabase.co"),
            target: excess_buffer("/rest/v1/people?limit=100"),
            method: excess_buffer("GET"),
            records,
            record_count,
            headers_digest: [1; 32],
            body_digest: [2; 32],
            request_digest: [3; 32],
        };
        assert_eq!(plan.record_count, 2);
        unsafe { op_agent_request_plan_free(&mut plan) };
        for buffer in [
            &plan.service,
            &plan.operation,
            &plan.origin,
            &plan.target,
            &plan.method,
        ] {
            assert!(buffer.data.is_null());
            assert_eq!(buffer.length, 0);
        }
        assert!(plan.records.is_null());
        assert_eq!(plan.record_count, 0);
        assert_eq!(plan.headers_digest, [0; 32]);
        assert_eq!(plan.body_digest, [0; 32]);
        assert_eq!(plan.request_digest, [0; 32]);

        let mut empty = OpAgentRequestPlan::empty();
        unsafe {
            op_agent_request_plan_free(&mut empty);
            op_agent_request_plan_free(&mut empty);
            op_agent_request_plan_free(ptr::null_mut());
        }
    }

    #[test]
    fn record_metadata_destructor_accepts_normalized_excess_capacity() {
        let mut metadata = excess_metadata(1);
        unsafe { op_record_metadata_free(&mut metadata) };
        assert_eq!(metadata.id, [0; 16]);
        assert_eq!(metadata.kind, 0);
        assert_eq!(metadata.modified, 0);
        assert_eq!(metadata.revision, 0);
        for buffer in [
            &metadata.project,
            &metadata.name,
            &metadata.url,
            &metadata.username,
        ] {
            assert!(buffer.data.is_null());
            assert_eq!(buffer.length, 0);
        }
    }

    #[test]
    fn record_list_destructor_accepts_normalized_excess_capacity_and_nested_buffers() {
        let mut list = OpRecordList::from_vec(with_excess_capacity([
            excess_metadata(1),
            excess_metadata(2),
        ]));
        assert_eq!(list.length, 2);
        unsafe { op_record_list_free(&mut list) };
        assert!(list.items.is_null());
        assert_eq!(list.length, 0);
    }
}
