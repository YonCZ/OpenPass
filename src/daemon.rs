use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::broker::{
    Broker, CliProxyRequest, HttpProxyRequest, ProxyStartRequest, ProxyStopRequest,
    SaveFromFilesRequest, SshBootstrapOutput, SshBootstrapRequest, SshDownloadRequest,
    SshExecRequest, SshSyncRequest, SshUploadRequest, StatusOutput, UpdateCredentialRequest,
};
use crate::error::{OpenPassError, Result};
use crate::http::HttpResponseOutput;
use crate::presets::ServicePreset;
use crate::proxy::{ProxyStartOutput, ProxyStopOutput};
use crate::reveal::RevealOutput;
use crate::runner::RunCliOutput;
use crate::ssh::{SshSyncOutput, SshTransferOutput};
use crate::vault::{CredentialSummary, RevealField, ensure_private_dir};

const MAX_RPC_LINE_BYTES: usize = 24 * 1024 * 1024;
const AUTOSTART_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Ping,
    Status,
    Presets,
    List {
        tag: Option<String>,
        query: Option<String>,
    },
    SaveFromFiles(Box<SaveFromFilesRequest>),
    Update(Box<UpdateCredentialRequest>),
    Delete {
        name: String,
    },
    Reveal {
        name: String,
        #[serde(default)]
        sudo_password: bool,
        #[serde(default)]
        kinit_password: bool,
    },
    Http(HttpProxyRequest),
    RunCli(CliProxyRequest),
    Ssh(SshExecRequest),
    SshUpload(SshUploadRequest),
    SshDownload(SshDownloadRequest),
    SshSync(SshSyncRequest),
    SshBootstrap(Box<SshBootstrapRequest>),
    ProxyStart(ProxyStartRequest),
    ProxyStop(ProxyStopRequest),
    Invalidate {
        #[serde(default)]
        name: Option<String>,
    },
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum RpcResponse {
    Pong,
    Status(StatusOutput),
    Presets(Vec<ServicePreset>),
    List(Vec<CredentialSummary>),
    Saved(CredentialSummary),
    Updated(CredentialSummary),
    Deleted,
    Revealed(RevealOutput),
    Http(HttpResponseOutput),
    Cli(RunCliOutput),
    Ssh(RunCliOutput),
    SshTransfer(SshTransferOutput),
    SshSync(SshSyncOutput),
    SshBootstrap(SshBootstrapOutput),
    ProxyStarted(ProxyStartOutput),
    ProxyStopped(ProxyStopOutput),
    Invalidated,
    Stopping,
    SaveRetry {
        code: String,
        message: String,
        retry_token: String,
    },
    Error {
        code: String,
        message: String,
    },
}

pub fn socket_path(home_dir: &Path) -> PathBuf {
    home_dir.join("openpass.sock")
}

pub fn pid_path(home_dir: &Path) -> PathBuf {
    home_dir.join("openpass.pid")
}

pub fn lock_path(home_dir: &Path) -> PathBuf {
    home_dir.join("daemon.lock")
}

/// Starts the local Unix-socket daemon loop. Uses an exclusive non-blocking `flock`
/// so concurrent auto-start attempts from multiple T3 threads cleanly deduplicate.
pub fn run_daemon(home_dir: &Path, broker: Arc<Broker>) -> Result<()> {
    ensure_private_dir(home_dir)?;

    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path(home_dir))
        .map_err(|e| OpenPassError::Daemon(format!("cannot open lock file: {e}")))?;

    if !try_lock_exclusive(&lock_file) {
        // Another daemon instance is already running for this home directory.
        return Ok(());
    }

    let sock = socket_path(home_dir);
    if sock.exists() {
        let _ = fs::remove_file(&sock);
    }

    let listener = UnixListener::bind(&sock)
        .map_err(|e| OpenPassError::Daemon(format!("cannot bind {}: {e}", sock.display())))?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))
        .map_err(|e| OpenPassError::Daemon(format!("cannot chmod socket: {e}")))?;
    let _ = fs::write(pid_path(home_dir), format!("{}\n", std::process::id()));

    // Non-blocking accept with short sleep lets us exit promptly on Shutdown RPC
    listener
        .set_nonblocking(true)
        .map_err(|e| OpenPassError::Daemon(format!("set_nonblocking failed: {e}")))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let broker = Arc::clone(&broker);
                let shutdown = Arc::clone(&shutdown);
                std::thread::spawn(move || {
                    handle_connection(stream, &broker, &shutdown);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    broker.shutdown_cleanup();
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_file(pid_path(home_dir));
    drop(lock_file);
    Ok(())
}

fn handle_connection(mut stream: UnixStream, broker: &Broker, shutdown: &AtomicBool) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => return,
        Ok(n) if n > MAX_RPC_LINE_BYTES => {
            let _ = write_response(
                &mut stream,
                &RpcResponse::Error {
                    code: "invalid_request".into(),
                    message: "request exceeds maximum size".into(),
                },
            );
            return;
        }
        Ok(_) => {}
    }

    let response = match serde_json::from_str::<RpcRequest>(&line) {
        Ok(req) => dispatch(req, broker, shutdown),
        Err(e) => RpcResponse::Error {
            code: "invalid_request".into(),
            message: format!("malformed RPC request: {e}"),
        },
    };
    let _ = write_response(&mut stream, &response);
}

fn dispatch(req: RpcRequest, broker: &Broker, shutdown: &AtomicBool) -> RpcResponse {
    match req {
        RpcRequest::Ping => RpcResponse::Pong,
        RpcRequest::Status => wrap(broker.status(), RpcResponse::Status),
        RpcRequest::Presets => RpcResponse::Presets(broker.presets()),
        RpcRequest::List { tag, query } => wrap(
            broker.list(tag.as_deref(), query.as_deref()),
            RpcResponse::List,
        ),
        RpcRequest::SaveFromFiles(input) => {
            wrap(broker.save_from_files(*input), RpcResponse::Saved)
        }
        RpcRequest::Update(input) => wrap(broker.update(*input), RpcResponse::Updated),
        RpcRequest::Delete { name } => wrap(broker.delete(&name), |()| RpcResponse::Deleted),
        RpcRequest::Reveal {
            name,
            sudo_password,
            kinit_password,
        } => {
            let field = if kinit_password {
                RevealField::KinitPassword
            } else if sudo_password {
                RevealField::SudoPassword
            } else {
                RevealField::Secret
            };
            wrap(broker.reveal(&name, field), RpcResponse::Revealed)
        }
        RpcRequest::Http(input) => wrap(broker.http_request(input), RpcResponse::Http),
        RpcRequest::RunCli(input) => wrap(broker.run_cli(input), RpcResponse::Cli),
        RpcRequest::Ssh(input) => wrap(broker.ssh_exec(input), RpcResponse::Ssh),
        RpcRequest::SshUpload(input) => wrap(broker.ssh_upload(input), RpcResponse::SshTransfer),
        RpcRequest::SshDownload(input) => {
            wrap(broker.ssh_download(input), RpcResponse::SshTransfer)
        }
        RpcRequest::SshSync(input) => wrap(broker.ssh_sync(input), RpcResponse::SshSync),
        RpcRequest::SshBootstrap(input) => {
            wrap(broker.ssh_bootstrap(*input), RpcResponse::SshBootstrap)
        }
        RpcRequest::ProxyStart(input) => wrap(broker.proxy_start(input), RpcResponse::ProxyStarted),
        RpcRequest::ProxyStop(input) => wrap(broker.proxy_stop(input), RpcResponse::ProxyStopped),
        RpcRequest::Invalidate { name } => {
            broker.invalidate_sessions(name.as_deref());
            RpcResponse::Invalidated
        }
        RpcRequest::Shutdown => {
            broker.shutdown_cleanup();
            shutdown.store(true, Ordering::Release);
            RpcResponse::Stopping
        }
    }
}

pub(crate) fn wrap<T>(res: Result<T>, ok: impl FnOnce(T) -> RpcResponse) -> RpcResponse {
    match res {
        Ok(v) => ok(v),
        Err(OpenPassError::RetryableSave {
            source,
            retry_token,
        }) => RpcResponse::SaveRetry {
            code: if matches!(*source, OpenPassError::AlreadyExists(_)) {
                "already_exists"
            } else {
                "invalid_argument"
            }
            .into(),
            message: source.to_string(),
            retry_token,
        },
        Err(err) => {
            let code = match &err {
                OpenPassError::InvalidArgument(_) => "invalid_argument",
                OpenPassError::NotFound(_) => "not_found",
                OpenPassError::AlreadyExists(_) => "already_exists",
                OpenPassError::AuthDenied => "auth_denied",
                OpenPassError::AuthUnavailable(_) => "auth_unavailable",
                OpenPassError::OriginNotAllowed(_) => "origin_not_allowed",
                OpenPassError::CliNotAllowed(_) => "cli_not_allowed",
                OpenPassError::SshNotAllowed(_) => "ssh_not_allowed",
                OpenPassError::HostKeyMismatch(_) => "host_key_mismatch",
                OpenPassError::UnsafeSecretFile(_) => "unsafe_secret_file",
                OpenPassError::CleanupFailed => "cleanup_failed",
                OpenPassError::RedirectRefused(_) => "redirect_refused",
                OpenPassError::Http(_) => "http_error",
                OpenPassError::Runner(_) => "runner_error",
                _ => "internal_error",
            };
            RpcResponse::Error {
                code: code.into(),
                message: err.to_string(),
            }
        }
    }
}

fn write_response(stream: &mut UnixStream, resp: &RpcResponse) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(resp).unwrap_or_else(|_| {
        br#"{"kind":"error","data":{"code":"internal_error","message":"serialization failed"}}"#
            .to_vec()
    });
    encoded.push(b'\n');
    stream.write_all(&encoded)?;
    stream.flush()
}

fn try_lock_exclusive(file: &File) -> bool {
    use std::os::unix::io::AsRawFd;
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Client that talks to the local OpenPass daemon and automatically spawns it
/// in the background if it isn't running yet.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    home_dir: PathBuf,
}

impl DaemonClient {
    pub fn new(home_dir: PathBuf) -> Self {
        Self { home_dir }
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    /// Sends a request, transparently auto-starting the daemon if it is down.
    pub fn call(&self, req: &RpcRequest) -> Result<RpcResponse> {
        let absolute = |path: &str| -> Result<String> {
            if path.trim().is_empty() {
                return Err(OpenPassError::InvalidArgument(
                    "local_path cannot be empty".into(),
                ));
            }
            std::path::absolute(path)
                .map_err(|e| OpenPassError::Storage(e.to_string()))?
                .into_os_string()
                .into_string()
                .map_err(|_| OpenPassError::InvalidArgument("local_path must be UTF-8".into()))
        };
        let resolved;
        let req = match req {
            RpcRequest::SshDownload(download) => {
                resolved = RpcRequest::SshDownload(SshDownloadRequest {
                    local_path: absolute(&download.local_path)?,
                    ..download.clone()
                });
                &resolved
            }
            RpcRequest::SshUpload(upload) if upload.local_path.is_some() => {
                resolved = RpcRequest::SshUpload(SshUploadRequest {
                    local_path: upload.local_path.as_deref().map(absolute).transpose()?,
                    ..upload.clone()
                });
                &resolved
            }
            RpcRequest::SshSync(sync) => {
                resolved = RpcRequest::SshSync(SshSyncRequest {
                    local_dir: absolute(&sync.local_dir)?,
                    ..sync.clone()
                });
                &resolved
            }
            _ => req,
        };
        match UnixStream::connect(socket_path(&self.home_dir)) {
            Ok(stream) => Self::exchange(stream, req),
            Err(_) => {
                self.ensure_running()?;
                self.send_once(req)
            }
        }
    }

    /// Sends a request without auto-starting (used by `status` / `stop`).
    pub fn call_if_running(&self, req: &RpcRequest) -> Result<RpcResponse> {
        self.send_once(req)
    }

    pub fn ensure_running(&self) -> Result<()> {
        if matches!(self.send_once(&RpcRequest::Ping), Ok(RpcResponse::Pong)) {
            return Ok(());
        }
        self.spawn_detached_daemon()?;
        let deadline = Instant::now() + AUTOSTART_TIMEOUT;
        while Instant::now() < deadline {
            if matches!(self.send_once(&RpcRequest::Ping), Ok(RpcResponse::Pong)) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        Err(OpenPassError::Daemon(
            "timed out waiting for auto-started OpenPass daemon".into(),
        ))
    }

    fn spawn_detached_daemon(&self) -> Result<()> {
        let exe = std::env::current_exe()
            .map_err(|e| OpenPassError::Daemon(format!("cannot locate openpass binary: {e}")))?;
        let mut cmd = Command::new(exe);
        cmd.arg("--home")
            .arg(&self.home_dir)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        cmd.spawn()
            .map_err(|e| OpenPassError::Daemon(format!("failed to launch daemon: {e}")))?;
        Ok(())
    }

    fn send_once(&self, req: &RpcRequest) -> Result<RpcResponse> {
        let sock = socket_path(&self.home_dir);
        let stream = UnixStream::connect(&sock)
            .map_err(|e| OpenPassError::Daemon(format!("daemon unavailable: {e}")))?;
        Self::exchange(stream, req)
    }

    fn exchange(mut stream: UnixStream, req: &RpcRequest) -> Result<RpcResponse> {
        // Allow up to 5 minutes for Touch ID prompts or long CLI/HTTP calls
        let _ = stream.set_read_timeout(Some(Duration::from_secs(310)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| OpenPassError::Daemon(format!("encode failed: {e}")))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .map_err(|e| OpenPassError::Daemon(format!("write failed: {e}")))?;
        stream
            .flush()
            .map_err(|e| OpenPassError::Daemon(format!("flush failed: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| OpenPassError::Daemon(format!("read failed: {e}")))?;
        if n == 0 {
            return Err(OpenPassError::Daemon("daemon closed connection".into()));
        }
        serde_json::from_str(&line)
            .map_err(|e| OpenPassError::Daemon(format!("invalid daemon response: {e}")))
    }
}
