use thiserror::Error;

#[derive(Debug, Error)]
pub enum OpenPassError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("credential not found: {0}")]
    NotFound(String),

    #[error("credential already exists: {0}")]
    AlreadyExists(String),

    #[error("{source}")]
    RetryableSave {
        source: Box<OpenPassError>,
        retry_token: String,
    },

    #[error("owner authentication denied or cancelled")]
    AuthDenied,

    #[error("owner authentication unavailable: {0}")]
    AuthUnavailable(String),

    #[error("keychain error: {0}")]
    Keychain(String),

    #[error("vault encryption/decryption failed: {0}")]
    Crypto(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("unsafe secret file: {0}")]
    UnsafeSecretFile(String),

    #[error("secret file cleanup failed")]
    CleanupFailed,

    #[error("origin not allowed for credential: {0}")]
    OriginNotAllowed(String),

    #[error("CLI binary not allowed for credential: {0}")]
    CliNotAllowed(String),

    #[error("SSH execution not allowed for credential: {0}")]
    SshNotAllowed(String),

    #[error("SSH host key verification failed: {0}")]
    HostKeyMismatch(String),

    #[error("HTTP request failed: {0}")]
    Http(String),

    #[error("HTTP redirect refused (status {0})")]
    RedirectRefused(u16),

    #[error("command execution failed: {0}")]
    Runner(String),

    #[error("remote process exited with status {0}")]
    RemoteExit(u8),

    #[error("daemon error: {0}")]
    Daemon(String),
}

pub type Result<T> = std::result::Result<T, OpenPassError>;
