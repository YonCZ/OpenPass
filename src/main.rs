use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use openpass::auth::{default_authenticator, default_home_dir, default_key_store};
use openpass::broker::{
    Broker, ProxyStartRequest, SshBootstrapRequest, SshDownloadRequest, SshExecRequest,
    SshSyncRequest, SshUploadRequest,
};
use openpass::daemon::{DaemonClient, RpcRequest, RpcResponse, run_daemon};
use openpass::mcp::McpServer;
use openpass::presets::builtin_presets;
use openpass::ssh::SshSyncDirection;
use openpass::vault::{KerberosConfig, SaveCredentialInput, SshAuthMode, SshConfig, VaultManager};

#[derive(Parser)]
#[command(
    name = "openpass",
    version,
    about = "Local encrypted credential broker and MCP server for coding agents"
)]
struct Cli {
    /// Override vault home directory (default: ~/.openpass or $OPENPASS_HOME)
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Initialize the encrypted vault and Keychain master key
    Init,
    /// Run the local Unix-socket broker daemon (normally auto-started by agents)
    Daemon,
    /// Run the stdio MCP server for T3 Code / coding agents (auto-starts daemon if down)
    Mcp,
    /// Show daemon status and vault summary
    Status,
    /// Stop the running background daemon
    Stop,
    /// List saved credentials (metadata only — never secrets)
    List {
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        query: Option<String>,
    },
    /// Show built-in service presets
    Presets,
    /// Add or update a credential interactively (no-echo secret prompt + Touch ID)
    Add {
        /// Credential name (e.g. 'Acme Gmail' or 'cloudflare-personal')
        name: String,
        /// Human-readable description shown to coding agents
        #[arg(short, long)]
        description: String,
        /// Optional username or login email (non-secret metadata)
        #[arg(short, long)]
        username: Option<String>,
        /// Optional login website URL (non-secret metadata)
        #[arg(long)]
        url: Option<String>,
        /// Service preset (cloudflare, supabase-project, supabase-account, github, vercel, stripe, custom, ...)
        #[arg(short, long)]
        preset: Option<String>,
        /// Allowed HTTPS origin (repeatable, e.g. https://api.cloudflare.com)
        #[arg(long = "origin")]
        origins: Vec<String>,
        /// Auth query parameter template KEY=TEMPLATE (repeatable, e.g. key={{secret}})
        #[arg(long = "query-param")]
        query_params: Vec<String>,
        #[arg(
            long = "render-target",
            value_name = "USER@HOST:PORT",
            help = "Allow this deployment secret in SSH uploads to this target (repeatable)"
        )]
        render_targets: Vec<String>,
        /// Project/scope tag (repeatable; defaults to 'global')
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Environment variable name for CLI runner (e.g. CLOUDFLARE_API_TOKEN)
        #[arg(long)]
        env_var: Option<String>,
        /// Allowlisted CLI binary name (repeatable, e.g. wrangler, supabase, gh)
        #[arg(long = "cli")]
        clis: Vec<String>,
        /// Non-secret companion env var KEY=VALUE (repeatable, e.g. CLOUDFLARE_ACCOUNT_ID=...)
        #[arg(long = "extra-env")]
        extra_env: Vec<String>,
        /// Read the secret (or SSH private key) from a file instead of the terminal; the file is never deleted or modified
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// SSH host for `openpass_ssh` (implies the ssh preset)
        #[arg(long)]
        ssh_host: Option<String>,
        /// SSH username for `openpass_ssh` (required with --ssh-host)
        #[arg(long)]
        ssh_user: Option<String>,
        /// SSH port for `openpass_ssh` (default 22)
        #[arg(long)]
        ssh_port: Option<u16>,
        /// SSH authentication mode: 'key' (default) or 'password'
        #[arg(long, default_value = "key")]
        ssh_auth: String,
        /// Path to a known_hosts file used for SSH host key verification
        #[arg(long)]
        ssh_known_hosts: Option<String>,
        /// Pinned known_hosts line for SSH host key verification
        #[arg(long)]
        ssh_host_key: Option<String>,
        /// Allowed remote command prefix for `openpass_ssh` (repeatable; empty allows any command)
        #[arg(long = "ssh-allowed-cmd")]
        ssh_allowed_cmd: Vec<String>,
        /// Optional Kerberos principal for automatic remote `kinit` refresh (e.g. yoncz@META)
        #[arg(long)]
        ssh_kerberos_principal: Option<String>,
        /// Optional remote Kerberos ticket cache path (defaults to /tmp/krb5cc_openpass_<user>)
        #[arg(long)]
        ssh_kerberos_ccache: Option<String>,
        /// Optional Kerberos renewable lifetime passed to `kinit -r` (default 7d)
        #[arg(long)]
        ssh_kerberos_renewable: Option<String>,
        /// Optional existing OpenPass credential name supplying the Kerberos password
        #[arg(long)]
        ssh_kerberos_password_cred: Option<String>,
        /// Optional OpenSSH ControlPersist seconds (0 disables multiplexing; default 300)
        #[arg(long)]
        ssh_control_persist: Option<u64>,
        /// Prompt interactively for a remote sudo password (requires --ssh-host)
        #[arg(long)]
        sudo_password: bool,
        /// Read a remote sudo password from a file without deleting it (requires --ssh-host)
        #[arg(long)]
        sudo_password_file: Option<PathBuf>,
        /// Prompt interactively for a dedicated remote Kerberos kinit password (requires --ssh-host)
        #[arg(long)]
        kinit_password: bool,
        /// Read a remote Kerberos kinit password from a file without deleting it (requires --ssh-host)
        #[arg(long)]
        kinit_password_file: Option<PathBuf>,
        /// Replace an existing credential with the same name without prompting
        #[arg(long)]
        overwrite: bool,
    },
    /// Run a remote command over SSH using a vault-stored key or password (with optional Kerberos and sudo)
    Ssh {
        /// Credential name that has an ssh config
        credential: String,
        /// Remote shell command (e.g. 'uptime' or 'qstat -u $USER')
        command: String,
        /// Run the remote command with `sudo` using the credential's saved sudo password
        #[arg(long)]
        sudo: bool,
        /// Skip automatic Kerberos ticket refresh for this command even if configured
        #[arg(long)]
        no_kerberos: bool,
        /// Timeout in seconds (1-300, default 30)
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Upload a local file to a remote host over SSH (optionally rendering {{cred:Name}} placeholders and installing with sudo)
    SshUpload {
        /// Credential name that has an ssh config
        credential: String,
        /// Local source file path
        local_path: String,
        /// Remote destination file path
        remote_path: String,
        /// Substitute {{cred:Name}} placeholders from the vault before uploading
        #[arg(long)]
        render_secrets: bool,
        /// Octal file mode (e.g. 0600 or 0644)
        #[arg(long)]
        mode: Option<String>,
        /// Install as root using the credential's saved sudo password
        #[arg(long)]
        sudo: bool,
        /// Timeout in seconds (1-300, default 60)
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Download a remote file over SSH to a local path
    SshDownload {
        /// Credential name that has an ssh config
        credential: String,
        /// Remote source file path
        remote_path: String,
        /// Local destination file path
        local_path: String,
        #[arg(long, help = "Atomically replace an existing regular file")]
        overwrite: bool,
        /// Read as root using the credential's saved sudo password
        #[arg(long)]
        sudo: bool,
        /// Timeout in seconds (1-300, default 60)
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Synchronize a directory tree between local disk and a remote SSH host via tar streaming
    SshSync {
        /// Credential name that has an ssh config
        credential: String,
        /// Direction: 'upload' (local -> remote) or 'download' (remote -> local)
        direction: String,
        /// Local directory path
        local_dir: String,
        /// Remote directory path (supports leading `~/`)
        remote_dir: String,
        /// Exclude glob/name pattern (repeatable, e.g. --exclude .git --exclude '*.sif')
        #[arg(long = "exclude")]
        excludes: Vec<String>,
        /// Optional compressed archive limit in bytes (default 50 MiB, max 100 MiB)
        #[arg(long)]
        max_bytes: Option<usize>,
        /// Run remote tar as root using the credential's saved sudo password
        #[arg(long)]
        sudo: bool,
        /// Timeout in seconds (1-300, default 120)
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Generate a vault-managed ed25519 SSH key and install it on a host using a saved or prompted login password
    SshBootstrap {
        /// Name for the new key-based SSH credential (e.g. metacentrum-skirit)
        name: String,
        /// Human-readable description shown to agents
        #[arg(short, long)]
        description: String,
        /// SSH host (hostname, IPv4, or IPv6)
        #[arg(long)]
        host: String,
        /// SSH username
        #[arg(long)]
        user: String,
        /// SSH port (default 22)
        #[arg(long, default_value_t = 22)]
        port: u16,
        /// Existing saved login password credential in OpenPass (omit to prompt interactively)
        #[arg(long)]
        password_cred: Option<String>,
        /// Optional pinned known_hosts line (scans and displays fingerprint in Touch ID when omitted)
        #[arg(long)]
        host_key: Option<String>,
        /// Optional known_hosts file path
        #[arg(long)]
        known_hosts: Option<String>,
        /// Optional Kerberos principal for automatic remote `kinit` refresh (e.g. yoncz@META)
        #[arg(long)]
        kerberos_principal: Option<String>,
        /// Optional remote Kerberos ccache path
        #[arg(long)]
        kerberos_ccache: Option<String>,
        /// Optional Kerberos renewable lifetime (default 7d)
        #[arg(long)]
        kerberos_renewable: Option<String>,
        /// Optional saved credential name supplying the Kerberos password (defaults to --password-cred if set)
        #[arg(long)]
        kerberos_password_cred: Option<String>,
        /// Project/scope tag (repeatable)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Replace an existing credential with the same name
        #[arg(long)]
        overwrite: bool,
        /// Timeout in seconds (1-300, default 30)
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Run a local 127.0.0.1 HTTP auth proxy for an API credential so scripts/SDKs never see the real key
    Proxy {
        /// Credential name from `openpass list`
        credential: String,
        /// Allowed HTTPS origin (only required when the credential has multiple origins)
        #[arg(long)]
        origin: Option<String>,
        /// Loopback port to bind (0 = ephemeral free port)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Stop automatically after this many idle seconds (0 = run until Ctrl-C)
        #[arg(long, default_value_t = 0)]
        idle_timeout: u64,
        /// Print startup info as a single JSON object
        #[arg(long)]
        json: bool,
    },
    /// Reveal a saved password in a native macOS pop-up window (requires Touch ID)
    Reveal {
        name: String,
        /// Reveal the saved SSH sudo password instead of the primary secret
        #[arg(long)]
        sudo_password: bool,
        /// Reveal the saved SSH Kerberos kinit password instead of the primary secret
        #[arg(long)]
        kinit_password: bool,
    },
    /// Rename a credential, edit metadata/CLIs/SSH, or rotate its secret (requires Touch ID)
    Update {
        /// Current credential name
        name: String,
        /// New credential name
        #[arg(long)]
        new_name: Option<String>,
        #[arg(
            long = "render-target",
            value_name = "USER@HOST:PORT",
            help = "Replace the allowed SSH upload destinations for this secret (repeatable)"
        )]
        render_targets: Vec<String>,
        #[arg(
            long,
            conflicts_with = "render_targets",
            help = "Disable SSH rendering of this secret"
        )]
        clear_render_targets: bool,
        /// Updated description
        #[arg(short, long)]
        description: Option<String>,
        /// Updated username or login email (pass empty string to clear)
        #[arg(short, long)]
        username: Option<String>,
        /// Replacement project/scope tag (repeatable)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Replacement allowlisted CLI binary name (repeatable)
        #[arg(long = "cli")]
        clis: Vec<String>,
        /// Prompt interactively to replace ONLY the primary secret while keeping metadata
        #[arg(long)]
        secret: bool,
        /// Replace ONLY the primary secret from a file without deleting it
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// Prompt interactively to set or replace the remote sudo password on an SSH credential
        #[arg(long)]
        sudo_password: bool,
        /// Read a remote sudo password from a file without deleting it
        #[arg(long)]
        sudo_password_file: Option<PathBuf>,
        /// Remove the saved remote sudo password from an SSH credential
        #[arg(long)]
        clear_sudo_password: bool,
        /// Prompt interactively to set or replace the remote Kerberos kinit password on an SSH credential
        #[arg(long)]
        kinit_password: bool,
        /// Read a remote Kerberos kinit password from a file without deleting it
        #[arg(long)]
        kinit_password_file: Option<PathBuf>,
        /// Remove the saved remote Kerberos kinit password from an SSH credential
        #[arg(long)]
        clear_kinit_password: bool,
        /// Replace or attach an SSH host (requires --ssh-user)
        #[arg(long)]
        ssh_host: Option<String>,
        /// SSH username (required with --ssh-host)
        #[arg(long)]
        ssh_user: Option<String>,
        /// SSH port (default 22)
        #[arg(long)]
        ssh_port: Option<u16>,
        /// SSH authentication mode: 'key' (default) or 'password'
        #[arg(long, default_value = "key")]
        ssh_auth: String,
        /// Path to a known_hosts file used for SSH host key verification
        #[arg(long)]
        ssh_known_hosts: Option<String>,
        /// Pinned known_hosts line for SSH host key verification
        #[arg(long)]
        ssh_host_key: Option<String>,
        /// Allowed remote command prefix (repeatable; empty allows any command)
        #[arg(long = "ssh-allowed-cmd")]
        ssh_allowed_cmd: Vec<String>,
        /// Optional Kerberos principal for automatic remote `kinit` refresh (e.g. yoncz@META)
        #[arg(long)]
        ssh_kerberos_principal: Option<String>,
        /// Optional remote Kerberos ticket cache path
        #[arg(long)]
        ssh_kerberos_ccache: Option<String>,
        /// Optional Kerberos renewable lifetime (default 7d)
        #[arg(long)]
        ssh_kerberos_renewable: Option<String>,
        /// Optional existing OpenPass credential name supplying the Kerberos password
        #[arg(long)]
        ssh_kerberos_password_cred: Option<String>,
        /// Optional OpenSSH ControlPersist seconds (0 disables multiplexing; default 300)
        #[arg(long)]
        ssh_control_persist: Option<u64>,
        /// Remove the SSH config (and companion sudo/kinit passwords) from this credential
        #[arg(long)]
        clear_ssh: bool,
    },
    /// Internal helper process for displaying the native macOS reveal window
    #[command(hide = true)]
    RevealUi,
    /// Internal SSH_ASKPASS helper invoked by OpenSSH (reads password over private Unix socket)
    #[command(name = "__askpass", hide = true)]
    Askpass,
    /// Delete a saved credential (requires Touch ID)
    Delete { name: String },
    /// Export a passphrase-encrypted portable backup to move to another PC
    ExportBackup { path: PathBuf },
    /// Import a passphrase-encrypted portable backup
    ImportBackup { path: PathBuf },
}

fn main() -> ExitCode {
    openpass::disable_core_dumps();
    let cli = Cli::parse();

    let home_dir = match cli.home {
        Some(h) => h,
        None => match default_home_dir() {
            Ok(h) => h,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    match run(cli.command, home_dir) {
        Ok(()) => ExitCode::SUCCESS,
        Err(openpass::error::OpenPassError::RemoteExit(code)) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn ssh_status(code: i32, timed_out: bool) -> openpass::error::Result<()> {
    if timed_out {
        Err(openpass::error::OpenPassError::RemoteExit(124))
    } else if code != 0 {
        Err(openpass::error::OpenPassError::RemoteExit(
            u8::try_from(code).unwrap_or(1),
        ))
    } else {
        Ok(())
    }
}

fn make_vault(home_dir: PathBuf) -> openpass::error::Result<VaultManager> {
    let ks = default_key_store(&home_dir)?;
    let auth = default_authenticator();
    VaultManager::new(home_dir, ks, auth)
}

fn run(command: Commands, home_dir: PathBuf) -> openpass::error::Result<()> {
    match command {
        Commands::Init => {
            let vault = make_vault(home_dir)?;
            vault.ensure_initialized()?;
            println!("OpenPass initialized at {}", vault.vault_path().display());
            Ok(())
        }
        Commands::Daemon => {
            let vault = make_vault(home_dir.clone())?;
            let broker = Arc::new(Broker::new(vault));
            run_daemon(&home_dir, broker)
        }
        Commands::Mcp => {
            let client = DaemonClient::new(home_dir);
            let mut server = McpServer::new(client);
            let stdin = io::stdin();
            let stdout = io::stdout();
            server
                .serve_stdio(BufReader::new(stdin.lock()), stdout.lock())
                .map_err(|e| openpass::error::OpenPassError::Daemon(e.to_string()))
        }
        Commands::Status => {
            let client = DaemonClient::new(home_dir.clone());
            match client.call_if_running(&RpcRequest::Status) {
                Ok(RpcResponse::Status(s)) => {
                    println!(
                        "running (pid {}, vault: {}, credentials: {})",
                        s.pid, s.vault_path, s.credential_count
                    );
                }
                _ => {
                    let vault = make_vault(home_dir)?;
                    let exists = vault.vault_path().exists();
                    println!(
                        "daemon stopped (auto-starts when agents connect; vault {}: {})",
                        if exists { "ready" } else { "not initialized" },
                        vault.vault_path().display()
                    );
                }
            }
            Ok(())
        }
        Commands::Stop => {
            let client = DaemonClient::new(home_dir);
            match client.call_if_running(&RpcRequest::Shutdown) {
                Ok(RpcResponse::Stopping) => println!("OpenPass daemon stopped."),
                _ => println!("OpenPass daemon is not running."),
            }
            Ok(())
        }
        Commands::List { tag, query } => {
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::List { tag, query })? {
                RpcResponse::List(items) => {
                    if items.is_empty() {
                        println!("No credentials saved yet.");
                    } else {
                        for item in items {
                            println!("- {} [{}]", item.name, item.tags.join(", "));
                            println!("    {}", item.description);
                            if let Some(ref u) = item.username {
                                println!("    username: {u}");
                            }
                            if let Some(ref u) = item.url {
                                println!("    url: {u}");
                            }
                            if !item.render_targets.is_empty() {
                                println!("    render_targets: {}", item.render_targets.join(", "));
                            }
                            if !item.origins.is_empty() {
                                println!("    origins: {}", item.origins.join(", "));
                            }
                            if !item.query_param_names.is_empty() {
                                println!("    query_params: {}", item.query_param_names.join(", "));
                            }
                            if !item.allowed_clis.is_empty() {
                                println!(
                                    "    clis: {} (env: {})",
                                    item.allowed_clis.join(", "),
                                    item.env_var.as_deref().unwrap_or("-")
                                );
                            }
                            if let Some(ref ssh) = item.ssh {
                                let mut flags = Vec::new();
                                if ssh.auth == SshAuthMode::Password {
                                    flags.push("password auth".to_string());
                                }
                                if item.has_sudo_password {
                                    flags.push("sudo enabled".to_string());
                                }
                                if let Some(ref krb) = ssh.kerberos {
                                    flags.push(format!("kerberos: {}", krb.principal));
                                } else if item.has_kinit_password {
                                    flags.push("kinit password saved".to_string());
                                }
                                let suffix = if flags.is_empty() {
                                    String::new()
                                } else {
                                    format!(" ({})", flags.join(", "))
                                };
                                println!(
                                    "    ssh: {}@{}:{}{}",
                                    ssh.user, ssh.host, ssh.port, suffix
                                );
                                if !ssh.allowed_commands.is_empty() {
                                    println!(
                                        "    ssh commands: {}",
                                        ssh.allowed_commands.join(", ")
                                    );
                                }
                            }
                        }
                    }
                    Ok(())
                }
                RpcResponse::Error { message, .. } => {
                    Err(openpass::error::OpenPassError::Daemon(message))
                }
                _ => Err(openpass::error::OpenPassError::Daemon(
                    "unexpected response".into(),
                )),
            }
        }
        Commands::Ssh {
            credential,
            command,
            sudo,
            no_kerberos,
            timeout,
        } => {
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::Ssh(SshExecRequest {
                credential,
                command,
                sudo,
                one_time_sudo_file: None,
                kerberos: if no_kerberos { Some(false) } else { None },
                timeout_secs: timeout,
            }))? {
                RpcResponse::Ssh(out) => {
                    println!("exit_code: {}", out.exit_code);
                    if out.timed_out {
                        println!("timed out");
                    }
                    if !out.stdout.is_empty() {
                        println!("--- stdout ---\n{}", out.stdout.trim_end_matches('\n'));
                    }
                    if !out.stderr.is_empty() {
                        println!("--- stderr ---\n{}", out.stderr.trim_end_matches('\n'));
                    }
                    ssh_status(out.exit_code, out.timed_out)
                }
                RpcResponse::Error { code, message } => Err(
                    openpass::error::OpenPassError::Daemon(format!("{code}: {message}")),
                ),
                _ => Err(openpass::error::OpenPassError::Daemon(
                    "unexpected response".into(),
                )),
            }
        }
        Commands::SshUpload {
            credential,
            local_path,
            remote_path,
            render_secrets,
            mode,
            sudo,
            timeout,
        } => {
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::SshUpload(SshUploadRequest {
                credential,
                remote_path,
                local_path: Some(local_path),
                content: None,
                render_secrets,
                mode,
                sudo,
                one_time_sudo_file: None,
                timeout_secs: timeout,
            }))? {
                RpcResponse::SshTransfer(out) => {
                    println!(
                        "exit_code: {} (uploaded {} bytes to {})",
                        out.exit_code, out.bytes_transferred, out.remote_path
                    );
                    if !out.stderr.is_empty() {
                        println!("--- stderr ---\n{}", out.stderr.trim_end_matches('\n'));
                    }
                    ssh_status(out.exit_code, out.timed_out)
                }
                RpcResponse::Error { code, message } => Err(
                    openpass::error::OpenPassError::Daemon(format!("{code}: {message}")),
                ),
                _ => Err(openpass::error::OpenPassError::Daemon(
                    "unexpected response".into(),
                )),
            }
        }
        Commands::SshDownload {
            overwrite,
            credential,
            remote_path,
            local_path,
            sudo,
            timeout,
        } => {
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::SshDownload(SshDownloadRequest {
                overwrite,
                credential,
                remote_path,
                local_path,
                sudo,
                one_time_sudo_file: None,
                timeout_secs: timeout,
            }))? {
                RpcResponse::SshTransfer(out) => {
                    println!(
                        "exit_code: {} (downloaded {} bytes to {})",
                        out.exit_code,
                        out.bytes_transferred,
                        out.local_path.as_deref().unwrap_or("")
                    );
                    if !out.stderr.is_empty() {
                        println!("--- stderr ---\n{}", out.stderr.trim_end_matches('\n'));
                    }
                    ssh_status(out.exit_code, out.timed_out)
                }
                RpcResponse::Error { code, message } => Err(
                    openpass::error::OpenPassError::Daemon(format!("{code}: {message}")),
                ),
                _ => Err(openpass::error::OpenPassError::Daemon(
                    "unexpected response".into(),
                )),
            }
        }
        Commands::SshSync {
            credential,
            direction,
            local_dir,
            remote_dir,
            excludes,
            max_bytes,
            sudo,
            timeout,
        } => {
            let dir = match direction.trim().to_ascii_lowercase().as_str() {
                "upload" => SshSyncDirection::Upload,
                "download" => SshSyncDirection::Download,
                other => {
                    return Err(openpass::error::OpenPassError::InvalidArgument(format!(
                        "direction must be 'upload' or 'download', got '{other}'"
                    )));
                }
            };
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::SshSync(SshSyncRequest {
                credential,
                direction: dir,
                local_dir,
                remote_dir,
                excludes,
                max_bytes,
                sudo,
                one_time_sudo_file: None,
                timeout_secs: timeout,
            }))? {
                RpcResponse::SshSync(out) => {
                    let verb = match out.direction {
                        SshSyncDirection::Upload => "uploaded",
                        SshSyncDirection::Download => "downloaded",
                    };
                    println!(
                        "exit_code: {} ({verb} {} entries, {} bytes between {} and {})",
                        out.exit_code,
                        out.files_transferred,
                        out.bytes_transferred,
                        out.local_dir,
                        out.remote_dir
                    );
                    if !out.stderr.is_empty() {
                        println!("--- stderr ---\n{}", out.stderr.trim_end_matches('\n'));
                    }
                    ssh_status(out.exit_code, out.timed_out)
                }
                RpcResponse::Error { code, message } => Err(
                    openpass::error::OpenPassError::Daemon(format!("{code}: {message}")),
                ),
                _ => Err(openpass::error::OpenPassError::Daemon(
                    "unexpected response".into(),
                )),
            }
        }
        Commands::SshBootstrap {
            name,
            description,
            host,
            user,
            port,
            password_cred,
            host_key,
            known_hosts,
            kerberos_principal,
            kerberos_ccache,
            kerberos_renewable,
            kerberos_password_cred,
            tags,
            overwrite,
            timeout,
        } => {
            let one_time_password_file = if password_cred.is_none() {
                let pw = read_secret_from_tty(&format!(
                    "Enter one-time SSH login password for {user}@{host}: "
                ))?;
                let mut tmp = tempfile::NamedTempFile::new().map_err(|e| {
                    openpass::error::OpenPassError::Storage(format!("cannot create temp file: {e}"))
                })?;
                tmp.write_all(pw.as_bytes()).map_err(|e| {
                    openpass::error::OpenPassError::Storage(format!("cannot write temp file: {e}"))
                })?;
                tmp.as_file().sync_all().ok();
                let (_, path) = tmp.keep().map_err(|e| {
                    openpass::error::OpenPassError::Storage(format!(
                        "cannot persist temp file: {e}"
                    ))
                })?;
                Some(path.display().to_string())
            } else {
                None
            };
            let kerberos = kerberos_principal.map(|principal| KerberosConfig {
                principal,
                ccache: kerberos_ccache,
                renewable: kerberos_renewable.unwrap_or_else(|| "7d".into()),
                password_credential: kerberos_password_cred.or_else(|| password_cred.clone()),
            });
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::SshBootstrap(Box::new(SshBootstrapRequest {
                name,
                description,
                host,
                user,
                port,
                password_credential: password_cred,
                one_time_password_file,
                known_hosts,
                host_key,
                allowed_commands: vec![],
                kerberos,
                control_persist_secs: None,
                tags,
                overwrite,
                timeout_secs: timeout,
            })))? {
                RpcResponse::SshBootstrap(out) => {
                    println!(
                        "Bootstrapped and saved SSH key credential '{}'.",
                        out.credential.name
                    );
                    if let Some(ref fp) = out.host_key_fingerprint {
                        println!("host_key_fingerprint: {fp}");
                    }
                    println!("public_key: {}", out.public_key);
                    Ok(())
                }
                RpcResponse::Error { code, message } => Err(
                    openpass::error::OpenPassError::Daemon(format!("{code}: {message}")),
                ),
                _ => Err(openpass::error::OpenPassError::Daemon(
                    "unexpected response".into(),
                )),
            }
        }
        Commands::Proxy {
            credential,
            origin,
            port,
            idle_timeout,
            json: as_json,
        } => {
            use std::os::unix::fs::MetadataExt;
            let vault = make_vault(home_dir)?;
            let vault_file = vault.vault_path();
            let broker = Broker::new(vault);
            let initial_fp = broker.credential_state_fingerprint(&credential)?;
            let mut last_file_sig = std::fs::metadata(&vault_file)
                .ok()
                .map(|m| (m.ino(), m.modified().ok(), m.len()));
            let mut proxy = broker.start_foreground_proxy(ProxyStartRequest {
                credential: credential.clone(),
                origin,
                port,
                idle_timeout_secs: Some(idle_timeout),
            })?;
            let info = proxy.info();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string(&info).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "OpenPass loopback proxy listening for '{}' -> {}",
                    info.credential, info.origin
                );
                println!("  base_url: {}", info.base_url);
                println!("  token:    {}", info.token);
                println!("Example:");
                println!(
                    "  OPENAI_BASE_URL={}/v1 OPENAI_API_KEY={} <your-command>",
                    info.base_url, info.token
                );
                println!("Press Ctrl-C to stop.");
            }
            let _ = io::stdout().flush();
            while proxy.is_running() {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let cur_sig = std::fs::metadata(&vault_file)
                    .ok()
                    .map(|m| (m.ino(), m.modified().ok(), m.len()));
                if cur_sig != last_file_sig {
                    last_file_sig = cur_sig;
                    match broker.credential_state_fingerprint(&credential) {
                        Ok(fp) if fp == initial_fp => {}
                        _ => {
                            eprintln!(
                                "OpenPass credential '{}' changed or was removed; stopping proxy.",
                                credential
                            );
                            proxy.stop();
                            break;
                        }
                    }
                }
            }
            proxy.wait_until_stopped();
            Ok(())
        }
        Commands::Presets => {
            for p in builtin_presets() {
                println!("{:<18} {}", p.id, p.description);
                if !p.origins.is_empty() {
                    println!("                   origins: {}", p.origins.join(", "));
                } else if let Some(hint) = p.origin_hint {
                    println!("                   origin:  {hint}");
                }
                if !p.allowed_clis.is_empty() {
                    println!("                   clis:    {}", p.allowed_clis.join(", "));
                }
            }
            Ok(())
        }
        Commands::Add {
            render_targets,
            name,
            description,
            username,
            url,
            preset,
            origins,
            query_params,
            tags,
            env_var,
            clis,
            extra_env,
            secret_file,
            ssh_host,
            ssh_user,
            ssh_port,
            ssh_auth,
            ssh_known_hosts,
            ssh_host_key,
            ssh_allowed_cmd,
            ssh_kerberos_principal,
            ssh_kerberos_ccache,
            ssh_kerberos_renewable,
            ssh_kerberos_password_cred,
            ssh_control_persist,
            sudo_password,
            sudo_password_file,
            kinit_password,
            kinit_password_file,
            overwrite,
        } => {
            let mut parsed_extra = BTreeMap::new();
            for pair in extra_env {
                let Some((k, v)) = pair.split_once('=') else {
                    return Err(openpass::error::OpenPassError::InvalidArgument(format!(
                        "--extra-env must be KEY=VALUE, got '{pair}'"
                    )));
                };
                parsed_extra.insert(k.to_string(), v.to_string());
            }
            let parsed_query_params = if query_params.is_empty() {
                None
            } else {
                let mut map = BTreeMap::new();
                for pair in query_params {
                    let Some((k, v)) = pair.split_once('=') else {
                        return Err(openpass::error::OpenPassError::InvalidArgument(format!(
                            "--query-param must be KEY=TEMPLATE, got '{pair}'"
                        )));
                    };
                    map.insert(k.to_string(), v.to_string());
                }
                Some(map)
            };

            let parsed_ssh_auth = match ssh_auth.trim().to_ascii_lowercase().as_str() {
                "key" => SshAuthMode::Key,
                "password" => SshAuthMode::Password,
                other => {
                    return Err(openpass::error::OpenPassError::InvalidArgument(format!(
                        "--ssh-auth must be 'key' or 'password', got '{other}'"
                    )));
                }
            };
            let kerberos = ssh_kerberos_principal.map(|principal| KerberosConfig {
                principal,
                ccache: ssh_kerberos_ccache,
                renewable: ssh_kerberos_renewable.unwrap_or_else(|| "7d".into()),
                password_credential: ssh_kerberos_password_cred,
            });

            let ssh = match ssh_host {
                Some(host) => {
                    let user = ssh_user.ok_or_else(|| {
                        openpass::error::OpenPassError::InvalidArgument(
                            "--ssh-host requires --ssh-user".into(),
                        )
                    })?;
                    Some(SshConfig {
                        host,
                        port: ssh_port.unwrap_or(22),
                        user,
                        auth: parsed_ssh_auth,
                        known_hosts: ssh_known_hosts,
                        host_key: ssh_host_key,
                        allowed_commands: ssh_allowed_cmd,
                        kerberos,
                        control_persist_secs: ssh_control_persist,
                    })
                }
                None => {
                    if ssh_user.is_some()
                        || ssh_port.is_some()
                        || ssh_known_hosts.is_some()
                        || ssh_host_key.is_some()
                        || !ssh_allowed_cmd.is_empty()
                        || kerberos.is_some()
                        || ssh_control_persist.is_some()
                        || sudo_password
                        || sudo_password_file.is_some()
                        || kinit_password
                        || kinit_password_file.is_some()
                    {
                        return Err(openpass::error::OpenPassError::InvalidArgument(
                            "SSH, Kerberos, and sudo flags require --ssh-host".into(),
                        ));
                    }
                    None
                }
            };
            if sudo_password && sudo_password_file.is_some() {
                return Err(openpass::error::OpenPassError::InvalidArgument(
                    "specify either --sudo-password or --sudo-password-file, not both".into(),
                ));
            }
            if kinit_password && kinit_password_file.is_some() {
                return Err(openpass::error::OpenPassError::InvalidArgument(
                    "specify either --kinit-password or --kinit-password-file, not both".into(),
                ));
            }
            let preset =
                if preset.is_none() && ssh.as_ref().is_some_and(|s| s.auth == SshAuthMode::Key) {
                    Some("ssh".to_string())
                } else {
                    preset
                };
            let is_ssh_key_add = ssh.as_ref().is_some_and(|s| s.auth == SshAuthMode::Key)
                || (ssh.is_none() && preset.as_deref() == Some("ssh"));

            let vault = make_vault(home_dir.clone())?;
            let normalized_name = openpass::presets::validate_credential_name(&name)?;
            let existing = vault
                .list(None, None)?
                .into_iter()
                .find(|c| c.name == normalized_name);
            let confirmed_overwrite = if let Some(prev) = existing {
                if overwrite {
                    true
                } else {
                    let label = match prev.username.as_deref() {
                        Some(u) if !u.is_empty() => format!("'{}' ({u})", prev.name),
                        _ => format!("'{}'", prev.name),
                    };
                    eprint!(
                        "Credential {label} already exists. Are you sure you want to replace its password? [y/N]: "
                    );
                    io::stderr().flush().ok();
                    let mut answer = String::new();
                    io::stdin().read_line(&mut answer).map_err(|e| {
                        openpass::error::OpenPassError::InvalidArgument(format!(
                            "failed to read confirmation: {e}"
                        ))
                    })?;
                    let ans = answer.trim().to_ascii_lowercase();
                    if ans != "y" && ans != "yes" {
                        println!("Cancelled — existing credential was not changed.");
                        return Ok(());
                    }
                    true
                }
            } else {
                overwrite
            };

            let secret = match secret_file {
                Some(path) => read_secret_from_file(&path)?,
                None if is_ssh_key_add => {
                    return Err(openpass::error::OpenPassError::InvalidArgument(
                        "SSH private key adds require --secret-file <path>; openpass add cannot read a multi-line key from the terminal (use --ssh-auth password for password login)".into(),
                    ));
                }
                None => read_secret_from_tty(&format!("Enter secret for '{normalized_name}': "))?,
            };
            let sudo_pw = match sudo_password_file {
                Some(path) => Some(read_secret_from_file(&path)?),
                None if sudo_password => Some(read_secret_from_tty(&format!(
                    "Enter remote sudo password for '{normalized_name}': "
                ))?),
                None => None,
            };
            let kinit_pw = match kinit_password_file {
                Some(path) => Some(read_secret_from_file(&path)?),
                None if kinit_password => Some(read_secret_from_tty(&format!(
                    "Enter remote Kerberos kinit password for '{normalized_name}': "
                ))?),
                None => None,
            };
            let summary = vault.save_credential(SaveCredentialInput {
                name: normalized_name,
                description,
                username,
                url,
                preset,
                tags,
                origins,
                headers: None,
                query_params: parsed_query_params,
                render_targets,
                env_var,
                extra_env: parsed_extra,
                allowed_clis: if clis.is_empty() { None } else { Some(clis) },
                ssh,
                sudo_password: sudo_pw,
                kinit_password: kinit_pw,
                secret,
                overwrite: confirmed_overwrite,
            })?;
            notify_daemon_invalidate(&home_dir, Some(summary.name.clone()));
            println!("Saved '{}' to OpenPass vault.", summary.name);
            Ok(())
        }
        Commands::Update {
            render_targets,
            clear_render_targets,
            name,
            new_name,
            description,
            username,
            tags,
            clis,
            secret,
            secret_file,
            sudo_password,
            sudo_password_file,
            clear_sudo_password,
            kinit_password,
            kinit_password_file,
            clear_kinit_password,
            ssh_host,
            ssh_user,
            ssh_port,
            ssh_auth,
            ssh_known_hosts,
            ssh_host_key,
            ssh_allowed_cmd,
            ssh_kerberos_principal,
            ssh_kerberos_ccache,
            ssh_kerberos_renewable,
            ssh_kerberos_password_cred,
            ssh_control_persist,
            clear_ssh,
        } => {
            if secret && secret_file.is_some() {
                return Err(openpass::error::OpenPassError::InvalidArgument(
                    "specify either --secret or --secret-file, not both".into(),
                ));
            }
            let sudo_modes = usize::from(sudo_password)
                + usize::from(sudo_password_file.is_some())
                + usize::from(clear_sudo_password);
            if sudo_modes > 1 {
                return Err(openpass::error::OpenPassError::InvalidArgument(
                    "specify at most one of --sudo-password, --sudo-password-file, or --clear-sudo-password".into(),
                ));
            }
            let kinit_modes = usize::from(kinit_password)
                + usize::from(kinit_password_file.is_some())
                + usize::from(clear_kinit_password);
            if kinit_modes > 1 {
                return Err(openpass::error::OpenPassError::InvalidArgument(
                    "specify at most one of --kinit-password, --kinit-password-file, or --clear-kinit-password".into(),
                ));
            }
            let parsed_ssh_auth = match ssh_auth.trim().to_ascii_lowercase().as_str() {
                "key" => SshAuthMode::Key,
                "password" => SshAuthMode::Password,
                other => {
                    return Err(openpass::error::OpenPassError::InvalidArgument(format!(
                        "--ssh-auth must be 'key' or 'password', got '{other}'"
                    )));
                }
            };
            let kerberos = ssh_kerberos_principal.map(|principal| KerberosConfig {
                principal,
                ccache: ssh_kerberos_ccache,
                renewable: ssh_kerberos_renewable.unwrap_or_else(|| "7d".into()),
                password_credential: ssh_kerberos_password_cred,
            });
            let ssh = match ssh_host {
                Some(host) => {
                    let user = ssh_user.ok_or_else(|| {
                        openpass::error::OpenPassError::InvalidArgument(
                            "--ssh-host requires --ssh-user".into(),
                        )
                    })?;
                    Some(SshConfig {
                        host,
                        port: ssh_port.unwrap_or(22),
                        user,
                        auth: parsed_ssh_auth,
                        known_hosts: ssh_known_hosts,
                        host_key: ssh_host_key,
                        allowed_commands: ssh_allowed_cmd,
                        kerberos,
                        control_persist_secs: ssh_control_persist,
                    })
                }
                None => {
                    if ssh_user.is_some()
                        || ssh_port.is_some()
                        || ssh_known_hosts.is_some()
                        || ssh_host_key.is_some()
                        || !ssh_allowed_cmd.is_empty()
                        || kerberos.is_some()
                        || ssh_control_persist.is_some()
                    {
                        return Err(openpass::error::OpenPassError::InvalidArgument(
                            "SSH and Kerberos flags require --ssh-host".into(),
                        ));
                    }
                    None
                }
            };
            let secret_opt = if let Some(path) = secret_file {
                Some(read_secret_from_file(&path)?)
            } else if secret {
                Some(read_secret_from_tty(&format!(
                    "Enter new secret for '{name}': "
                ))?)
            } else {
                None
            };
            let sudo_opt = if let Some(path) = sudo_password_file {
                Some(Some(read_secret_from_file(&path)?))
            } else if sudo_password {
                Some(Some(read_secret_from_tty(&format!(
                    "Enter remote sudo password for '{name}': "
                ))?))
            } else if clear_sudo_password {
                Some(None)
            } else {
                None
            };
            let kinit_opt = if let Some(path) = kinit_password_file {
                Some(Some(read_secret_from_file(&path)?))
            } else if kinit_password {
                Some(Some(read_secret_from_tty(&format!(
                    "Enter remote Kerberos kinit password for '{name}': "
                ))?))
            } else if clear_kinit_password {
                Some(None)
            } else {
                None
            };
            let old_name = name.clone();
            let vault = make_vault(home_dir.clone())?;
            let summary = vault.update_credential(openpass::vault::UpdateCredentialInput {
                name,
                new_name,
                description,
                username,
                tags: if tags.is_empty() { None } else { Some(tags) },
                extra_env: None,
                allowed_clis: if clis.is_empty() { None } else { Some(clis) },
                ssh,
                clear_ssh,
                secret: secret_opt,
                sudo_password: sudo_opt,
                kinit_password: kinit_opt,
                render_targets: (clear_render_targets || !render_targets.is_empty())
                    .then_some(render_targets),
            })?;
            notify_daemon_invalidate(&home_dir, Some(old_name));
            println!("Updated '{}' in OpenPass vault.", summary.name);
            Ok(())
        }
        Commands::Reveal {
            name,
            sudo_password,
            kinit_password,
        } => {
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::Reveal {
                name,
                sudo_password,
                kinit_password,
            })? {
                RpcResponse::Revealed(out) => {
                    println!("Opened OpenPass window for '{}'.", out.name);
                    Ok(())
                }
                RpcResponse::Error { message, .. } => {
                    Err(openpass::error::OpenPassError::Daemon(message))
                }
                _ => Err(openpass::error::OpenPassError::Daemon(
                    "unexpected response".into(),
                )),
            }
        }
        Commands::RevealUi => openpass::reveal::run_reveal_ui_from_stdin(),
        Commands::Askpass => openpass::ssh::run_askpass_client(),
        Commands::Delete { name } => {
            let vault = make_vault(home_dir.clone())?;
            vault.delete_credential(&name)?;
            notify_daemon_invalidate(&home_dir, Some(name.clone()));
            println!("Deleted '{name}' from OpenPass vault.");
            Ok(())
        }
        Commands::ExportBackup { path } => {
            let pass = read_secret_from_tty("Backup passphrase (min 8 chars): ")?;
            let confirm = read_secret_from_tty("Confirm backup passphrase: ")?;
            if pass.as_str() != confirm.as_str() {
                return Err(openpass::error::OpenPassError::InvalidArgument(
                    "passphrases do not match".into(),
                ));
            }
            let vault = make_vault(home_dir)?;
            vault.export_backup(&path, &pass)?;
            println!("Exported encrypted backup to {}", path.display());
            Ok(())
        }
        Commands::ImportBackup { path } => {
            let pass = read_secret_from_tty("Backup passphrase: ")?;
            let vault = make_vault(home_dir.clone())?;
            let count = vault.import_backup(&path, &pass)?;
            notify_daemon_invalidate(&home_dir, None);
            println!("Imported {count} credential(s) into OpenPass vault.");
            Ok(())
        }
    }
}

/// Closes local SSH ControlMaster sockets and notifies any running OpenPass daemon
/// to revoke active loopback HTTP proxies for `name` (or all proxies when `None`).
fn notify_daemon_invalidate(home_dir: &std::path::Path, name: Option<String>) {
    openpass::ssh::close_control_masters(&home_dir.join("mux"));
    let sock = openpass::daemon::socket_path(home_dir);
    if !sock.exists() {
        return;
    }
    match DaemonClient::new(home_dir.to_path_buf())
        .call_if_running(&RpcRequest::Invalidate { name })
    {
        Ok(RpcResponse::Invalidated) => {}
        Ok(other) => {
            eprintln!(
                "warning: OpenPass daemon returned unexpected response during session invalidation: {other:?}"
            );
        }
        Err(e) => {
            eprintln!(
                "warning: failed to notify running OpenPass daemon to invalidate active sessions: {e}"
            );
        }
    }
}

/// Reads a secret (including a multi-line SSH private key) from a user-supplied
/// file without deleting or modifying the original, e.g. `~/.ssh/id_ed25519`.
fn read_secret_from_file(path: &std::path::Path) -> openpass::error::Result<Zeroizing<String>> {
    const MAX_SECRET_FILE_BYTES: u64 = 256 * 1024;
    let meta = std::fs::metadata(path).map_err(|e| {
        openpass::error::OpenPassError::InvalidArgument(format!(
            "cannot read secret file {}: {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(openpass::error::OpenPassError::InvalidArgument(format!(
            "secret file {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(openpass::error::OpenPassError::InvalidArgument(
            "secret file exceeds 256 KiB limit".into(),
        ));
    }
    let mut bytes = Zeroizing::new(std::fs::read(path).map_err(|e| {
        openpass::error::OpenPassError::InvalidArgument(format!(
            "cannot read secret file {}: {e}",
            path.display()
        ))
    })?);
    let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|_| {
        openpass::error::OpenPassError::InvalidArgument("secret file is not valid UTF-8".into())
    })?;
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text)
        .to_string();
    Ok(Zeroizing::new(trimmed))
}

/// Reads a secret interactively from `/dev/tty` with terminal echo disabled.
/// Refuses non-interactive stdin so secrets are never accidentally piped in shell history.
#[cfg(unix)]
fn read_secret_from_tty(prompt: &str) -> openpass::error::Result<Zeroizing<String>> {
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            openpass::error::OpenPassError::InvalidArgument(
                "interactive terminal (/dev/tty) required for secret input".into(),
            )
        })?;
    let fd = tty.as_raw_fd();

    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err(openpass::error::OpenPassError::InvalidArgument(
            "failed to read terminal settings".into(),
        ));
    }

    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;

    {
        let mut stderr = io::stderr();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
    }

    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
        return Err(openpass::error::OpenPassError::InvalidArgument(
            "failed to disable terminal echo".into(),
        ));
    }

    let mut line = Zeroizing::new(String::new());
    let read_res = BufReader::new(&tty).read_line(&mut line);

    // Always restore terminal echo
    unsafe {
        libc::tcsetattr(fd, libc::TCSANOW, &orig);
    }
    let _ = writeln!(io::stderr());

    read_res.map_err(|e| openpass::error::OpenPassError::InvalidArgument(e.to_string()))?;
    let trimmed = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(&line)
        .to_string();
    Ok(Zeroizing::new(trimmed))
}

#[cfg(not(unix))]
fn read_secret_from_tty(prompt: &str) -> openpass::error::Result<Zeroizing<String>> {
    let mut stderr = io::stderr();
    let _ = write!(stderr, "{prompt}");
    let _ = stderr.flush();
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| openpass::error::OpenPassError::InvalidArgument(e.to_string()))?;
    Ok(Zeroizing::new(
        line.trim_end_matches(&['\r', '\n'][..]).to_string(),
    ))
}
