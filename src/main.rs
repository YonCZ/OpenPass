use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use openpass::auth::{default_authenticator, default_home_dir, default_key_store};
use openpass::broker::{Broker, SshDownloadRequest, SshExecRequest, SshUploadRequest};
use openpass::daemon::{DaemonClient, RpcRequest, RpcResponse, run_daemon};
use openpass::mcp::McpServer;
use openpass::presets::builtin_presets;
use openpass::vault::{SaveCredentialInput, SshConfig, VaultManager};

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
        /// Path to a known_hosts file used for SSH host key verification
        #[arg(long)]
        ssh_known_hosts: Option<String>,
        /// Pinned known_hosts line for SSH host key verification
        #[arg(long)]
        ssh_host_key: Option<String>,
        /// Allowed remote command prefix for `openpass_ssh` (repeatable; empty allows any command)
        #[arg(long = "ssh-allowed-cmd")]
        ssh_allowed_cmd: Vec<String>,
        /// Prompt interactively for a remote sudo password (requires --ssh-host)
        #[arg(long)]
        sudo_password: bool,
        /// Read a remote sudo password from a file without deleting it (requires --ssh-host)
        #[arg(long)]
        sudo_password_file: Option<PathBuf>,
        /// Replace an existing credential with the same name without prompting
        #[arg(long)]
        overwrite: bool,
    },
    /// Run a remote command over SSH using a vault-stored private key
    Ssh {
        /// Credential name that has an ssh config
        credential: String,
        /// Remote shell command (e.g. 'uptime' or 'docker ps')
        command: String,
        /// Run the remote command with `sudo` using the credential's saved sudo password
        #[arg(long)]
        sudo: bool,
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
    /// Reveal a saved password in a native macOS pop-up window (requires Touch ID)
    Reveal {
        name: String,
        /// Reveal the saved SSH sudo password instead of the primary secret
        #[arg(long)]
        sudo_password: bool,
    },
    /// Rename a credential or edit its metadata without re-entering the secret (requires Touch ID)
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
        /// Prompt interactively to set or replace the remote sudo password on an SSH credential
        #[arg(long)]
        sudo_password: bool,
        /// Read a remote sudo password from a file without deleting it
        #[arg(long)]
        sudo_password_file: Option<PathBuf>,
        /// Remove the saved remote sudo password from an SSH credential
        #[arg(long)]
        clear_sudo_password: bool,
    },
    /// Internal helper process for displaying the native macOS reveal window
    #[command(hide = true)]
    RevealUi,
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
                                let sudo_tag = if item.has_sudo_password {
                                    " (sudo enabled)"
                                } else {
                                    ""
                                };
                                println!(
                                    "    ssh: {}@{}:{}{}",
                                    ssh.user, ssh.host, ssh.port, sudo_tag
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
            timeout,
        } => {
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::Ssh(SshExecRequest {
                credential,
                command,
                sudo,
                one_time_sudo_file: None,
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
            ssh_known_hosts,
            ssh_host_key,
            ssh_allowed_cmd,
            sudo_password,
            sudo_password_file,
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
                        known_hosts: ssh_known_hosts,
                        host_key: ssh_host_key,
                        allowed_commands: ssh_allowed_cmd,
                    })
                }
                None => {
                    if ssh_user.is_some()
                        || ssh_port.is_some()
                        || ssh_known_hosts.is_some()
                        || ssh_host_key.is_some()
                        || !ssh_allowed_cmd.is_empty()
                        || sudo_password
                        || sudo_password_file.is_some()
                    {
                        return Err(openpass::error::OpenPassError::InvalidArgument(
                            "--ssh-user, --ssh-port, --ssh-known-hosts, --ssh-host-key, --ssh-allowed-cmd, --sudo-password, and --sudo-password-file require --ssh-host".into(),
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
            let preset = if preset.is_none() && ssh.is_some() {
                Some("ssh".to_string())
            } else {
                preset
            };
            let is_ssh_add = ssh.is_some() || preset.as_deref() == Some("ssh");

            let vault = make_vault(home_dir)?;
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
                None if is_ssh_add => {
                    return Err(openpass::error::OpenPassError::InvalidArgument(
                        "SSH private key adds require --secret-file <path>; openpass add cannot read a multi-line key from the terminal".into(),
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
                secret,
                overwrite: confirmed_overwrite,
            })?;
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
            sudo_password,
            sudo_password_file,
            clear_sudo_password,
        } => {
            let sudo_modes = usize::from(sudo_password)
                + usize::from(sudo_password_file.is_some())
                + usize::from(clear_sudo_password);
            if sudo_modes > 1 {
                return Err(openpass::error::OpenPassError::InvalidArgument(
                    "specify at most one of --sudo-password, --sudo-password-file, or --clear-sudo-password".into(),
                ));
            }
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
            let vault = make_vault(home_dir)?;
            let summary = vault.update_credential(openpass::vault::UpdateCredentialInput {
                name,
                new_name,
                description,
                username,
                tags: if tags.is_empty() { None } else { Some(tags) },
                extra_env: None,
                ssh: None,
                sudo_password: sudo_opt,
                render_targets: (clear_render_targets || !render_targets.is_empty())
                    .then_some(render_targets),
            })?;
            println!("Updated '{}' in OpenPass vault.", summary.name);
            Ok(())
        }
        Commands::Reveal {
            name,
            sudo_password,
        } => {
            let client = DaemonClient::new(home_dir);
            match client.call(&RpcRequest::Reveal {
                name,
                sudo_password,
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
        Commands::Delete { name } => {
            let vault = make_vault(home_dir)?;
            vault.delete_credential(&name)?;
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
            let vault = make_vault(home_dir)?;
            let count = vault.import_backup(&path, &pass)?;
            println!("Imported {count} credential(s) into OpenPass vault.");
            Ok(())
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
