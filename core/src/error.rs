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
    #[error("vault id does not match its payload")]
    VaultIdMismatch,
    #[error("invalid record")]
    InvalidRecord,
    #[error("grant expired")]
    GrantExpired,
    #[error("project access denied")]
    ProjectDenied,
    #[error("record access denied")]
    RecordDenied,
    #[error("audit chain is invalid")]
    InvalidAuditChain,
    #[error("invalid storage configuration")]
    InvalidStorageConfig,
    #[error("storage failure: {0}")]
    Storage(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
