#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid vault magic")]
    InvalidMagic,
    #[error("unsupported vault version {0}")]
    UnsupportedVersion(u16),
    #[error("malformed vault data")]
    Malformed,
    #[error("vault exceeds a format limit")]
    LimitExceeded,
    #[error("writer device is not trusted")]
    UntrustedWriter,
    #[error("invalid writer signature")]
    InvalidSignature,
    #[error("no recipient stanza for this device")]
    MissingRecipient,
    #[error("invalid stanza")]
    InvalidStanza,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("key provider callback failed")]
    CallbackFailed,
    #[error("vault id does not match its payload")]
    VaultIdMismatch,
    #[error("invalid record")]
    InvalidRecord,
    #[error("invalid HTTPS origin")]
    InvalidOrigin,
    #[error("grant expired")]
    GrantExpired,
    #[error("project access denied")]
    ProjectDenied,
    #[error("record access denied")]
    RecordDenied,
    #[error("record not found")]
    RecordNotFound,
    #[error("live record name already exists")]
    RecordAlreadyExists,
    #[error("record is deleted")]
    RecordDeleted,
    #[error("vault revision is stale")]
    StaleRevision,
    #[error("vault revision would roll back")]
    RevisionRollback,
    #[error("conflict not found")]
    ConflictNotFound,
    #[error("conflict resolution is invalid")]
    InvalidResolution,
    #[error("audit chain is invalid")]
    InvalidAuditChain,
    #[error("device or recipient identifier is already registered")]
    DuplicateDevice,
    #[error("the last writer cannot be removed")]
    LastWriter,
    #[error("invalid device public-key bundle")]
    InvalidDeviceKeys,
    #[error("device is not registered")]
    DeviceNotFound,
    #[error("invalid device or pairing identity")]
    InvalidDeviceIdentity,
    #[error("invalid pairing request")]
    InvalidPairingRequest,
    #[error("another pairing request is already pending")]
    PairingAlreadyPending,
    #[error("pairing request is not pending")]
    PairingRequestNotFound,
    #[error("pairing request identifier does not match")]
    PairingRequestMismatch,
    #[error("pairing request has expired")]
    PairingExpired,
    #[error("invalid storage configuration")]
    InvalidStorageConfig,
    #[error("storage failure: {0}")]
    Storage(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
