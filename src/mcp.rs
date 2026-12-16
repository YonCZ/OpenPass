use std::io::{BufRead, Write};

use serde_json::{Value, json};

use crate::broker::{
    Broker, CliProxyRequest, HttpProxyRequest, ProxyStartRequest, ProxyStopRequest,
    SaveFromFilesRequest, SshBootstrapRequest, SshDownloadRequest, SshExecRequest, SshSyncRequest,
    SshUploadRequest, UpdateCredentialRequest,
};
use crate::daemon::{DaemonClient, RpcRequest, RpcResponse};
use crate::vault::RevealField;

const SERVER_INSTRUCTIONS: &str = "\
OpenPass is the user's local encrypted credential vault and API/CLI/SSH proxy. \
Agents NEVER see raw secrets — OpenPass injects them internally and scrubs all outputs.\n\
Workflow:\n\
1. Always call `openpass_list` first when a task needs external credentials or when the user asks to find/show one of their own passwords.\n\
2. Use `openpass_http` for HTTPS API calls (header and query-string auth templates), `openpass_proxy_start` / `openpass_proxy_stop` for a temporary `127.0.0.1` loopback HTTP auth proxy (so local Python/Node SDKs can call an API with a dummy token without seeing the real key), `openpass_run` for allowlisted CLIs (one `credential` or multiple `credentials`), `openpass_ssh` for remote commands (supports key or password auth, automatic Kerberos `kinit` ticket refresh for HPC clusters, `sudo: true`, and ControlMaster reuse), `openpass_ssh_upload` / `openpass_ssh_download` for single files (with `render_secrets: true` for `{{cred:Name}}` templating), `openpass_ssh_sync` for whole directory upload/download, and `openpass_ssh_bootstrap` to generate a vault-managed ed25519 key and install it onto a server using an existing saved login password (one Touch ID prompt). File/directory transfers require empty `allowed_commands`. Only `openpass_ssh*` tools can use SSH; `openpass_run` always blocks ssh, scp, and rsync.\n\
3. If the user asks to find or see one of their passwords (e.g. 'find my Google password'):\n\
   - Call `openpass_list` with a `query`.\n\
   - If multiple entries match, list the options (name, description, username) and ask the user which one to show.\n\
   - Call `openpass_reveal` with the chosen `name`. OpenPass will prompt Touch ID and pop up a native macOS window on the user's screen — you never see the password.\n\
4. If a needed credential is missing or the user asks to save a token or password:\n\
   - Ask the user whether to (a) Save to OpenPass vault (reusable across all projects & threads) or (b) Use once (this task only, for API/CLI tokens).\n\
   - If saving to vault: call `request_secret` with `delivery: \"file\"` and exactly these `fields`: \
`name` (secret: false, normal names with spaces are fine, e.g. 'Acme Gmail'), `description` (secret: false), optional `username` (secret: false, label it 'Email or username'), and `secret` (secret: true, label it 'Password' for logins). \
Never ask for a sign-in page or URL field. \
Then pass the returned file paths to `openpass_save_from_file` (with a matching `preset` for APIs/CLIs, or omit `preset`/`origins` for plain login passwords). \
The user confirms with Touch ID and OpenPass deletes the temp files automatically.\n\
   - If using once: call `request_secret` with `delivery: \"file\"` for the token, then pass the returned path as `one_time_secret_file` to `openpass_http` or `openpass_run`.\n\
5. Updating, rotating passwords, & delete protection (mandatory):\n\
   - To rename an entry, edit metadata/SSH/Kerberos/CLIs, OR rotate just the password/token on an existing entry without re-entering metadata, use `openpass_update` (for password rotation: confirm Yes/No first, collect only `secret` via `request_secret(delivery: \"file\")`, and pass `secret_file` to `openpass_update`).\n\
   - `openpass_save_from_file` refuses to overwrite an existing credential unless `overwrite: true` is set.\n\
   - Before replacing an existing credential's secret or calling `openpass_delete`, ALWAYS ask the user an explicit Yes/No question naming the exact entry (and email/username if present), e.g. \"An entry named 'X' (user@example.com) already exists. Are you sure you want to replace its password with a new one? (Yes / No)\".\n\
   - Only pass `overwrite: true` / `secret_file` (or call `openpass_delete`) after the user explicitly replies Yes.\n\
   - If `openpass_save_from_file` returns a `retry_token` on a duplicate-name or validation error, retry within two minutes with only `retry_token` and corrected fields, including `overwrite: true` only after confirmation. Omitted metadata is retained. Do not resend deleted file paths.\n\
Never ask the user to paste secrets into chat or `.env`.";

pub trait McpBackend {
    fn call(&self, req: RpcRequest) -> RpcResponse;
}

impl McpBackend for DaemonClient {
    fn call(&self, req: RpcRequest) -> RpcResponse {
        match DaemonClient::call(self, &req) {
            Ok(resp) => resp,
            Err(err) => RpcResponse::Error {
                code: "daemon_error".into(),
                message: err.to_string(),
            },
        }
    }
}

impl McpBackend for Broker {
    fn call(&self, req: RpcRequest) -> RpcResponse {
        match req {
            RpcRequest::Ping => RpcResponse::Pong,
            RpcRequest::Status => match self.status() {
                Ok(s) => RpcResponse::Status(s),
                Err(e) => RpcResponse::Error {
                    code: "internal_error".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::Presets => RpcResponse::Presets(self.presets()),
            RpcRequest::List { tag, query } => match self.list(tag.as_deref(), query.as_deref()) {
                Ok(items) => RpcResponse::List(items),
                Err(e) => RpcResponse::Error {
                    code: "internal_error".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::SaveFromFiles(input) => {
                crate::daemon::wrap(self.save_from_files(*input), RpcResponse::Saved)
            }
            RpcRequest::Update(input) => match self.update(*input) {
                Ok(s) => RpcResponse::Updated(s),
                Err(crate::error::OpenPassError::AlreadyExists(msg)) => RpcResponse::Error {
                    code: "already_exists".into(),
                    message: format!("credential already exists: {msg}"),
                },
                Err(crate::error::OpenPassError::NotFound(msg)) => RpcResponse::Error {
                    code: "not_found".into(),
                    message: format!("credential not found: {msg}"),
                },
                Err(e) => RpcResponse::Error {
                    code: "update_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::Delete { name } => match self.delete(&name) {
                Ok(()) => RpcResponse::Deleted,
                Err(e) => RpcResponse::Error {
                    code: "delete_failed".into(),
                    message: e.to_string(),
                },
            },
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
                match self.reveal(&name, field) {
                    Ok(r) => RpcResponse::Revealed(r),
                    Err(e) => RpcResponse::Error {
                        code: "reveal_failed".into(),
                        message: e.to_string(),
                    },
                }
            }
            RpcRequest::Http(input) => match self.http_request(input) {
                Ok(r) => RpcResponse::Http(r),
                Err(e) => RpcResponse::Error {
                    code: "http_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::RunCli(input) => match self.run_cli(input) {
                Ok(r) => RpcResponse::Cli(r),
                Err(e) => RpcResponse::Error {
                    code: "cli_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::Ssh(input) => match self.ssh_exec(input) {
                Ok(r) => RpcResponse::Ssh(r),
                Err(crate::error::OpenPassError::SshNotAllowed(msg)) => RpcResponse::Error {
                    code: "ssh_not_allowed".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::HostKeyMismatch(msg)) => RpcResponse::Error {
                    code: "host_key_mismatch".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::NotFound(msg)) => RpcResponse::Error {
                    code: "not_found".into(),
                    message: format!("credential not found: {msg}"),
                },
                Err(e) => RpcResponse::Error {
                    code: "ssh_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::SshUpload(input) => match self.ssh_upload(input) {
                Ok(r) => RpcResponse::SshTransfer(r),
                Err(crate::error::OpenPassError::SshNotAllowed(msg)) => RpcResponse::Error {
                    code: "ssh_not_allowed".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::HostKeyMismatch(msg)) => RpcResponse::Error {
                    code: "host_key_mismatch".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::NotFound(msg)) => RpcResponse::Error {
                    code: "not_found".into(),
                    message: format!("credential not found: {msg}"),
                },
                Err(e) => RpcResponse::Error {
                    code: "ssh_upload_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::SshDownload(input) => match self.ssh_download(input) {
                Ok(r) => RpcResponse::SshTransfer(r),
                Err(crate::error::OpenPassError::SshNotAllowed(msg)) => RpcResponse::Error {
                    code: "ssh_not_allowed".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::HostKeyMismatch(msg)) => RpcResponse::Error {
                    code: "host_key_mismatch".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::NotFound(msg)) => RpcResponse::Error {
                    code: "not_found".into(),
                    message: format!("credential not found: {msg}"),
                },
                Err(e) => RpcResponse::Error {
                    code: "ssh_download_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::SshSync(input) => match self.ssh_sync(input) {
                Ok(r) => RpcResponse::SshSync(r),
                Err(crate::error::OpenPassError::SshNotAllowed(msg)) => RpcResponse::Error {
                    code: "ssh_not_allowed".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::HostKeyMismatch(msg)) => RpcResponse::Error {
                    code: "host_key_mismatch".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::NotFound(msg)) => RpcResponse::Error {
                    code: "not_found".into(),
                    message: format!("credential not found: {msg}"),
                },
                Err(e) => RpcResponse::Error {
                    code: "ssh_sync_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::SshBootstrap(input) => match self.ssh_bootstrap(*input) {
                Ok(r) => RpcResponse::SshBootstrap(r),
                Err(crate::error::OpenPassError::AlreadyExists(msg)) => RpcResponse::Error {
                    code: "already_exists".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::AuthDenied) => RpcResponse::Error {
                    code: "auth_denied".into(),
                    message: "owner authentication denied or cancelled".into(),
                },
                Err(crate::error::OpenPassError::HostKeyMismatch(msg)) => RpcResponse::Error {
                    code: "host_key_mismatch".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::NotFound(msg)) => RpcResponse::Error {
                    code: "not_found".into(),
                    message: format!("credential not found: {msg}"),
                },
                Err(e) => RpcResponse::Error {
                    code: "ssh_bootstrap_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::ProxyStart(input) => match self.proxy_start(input) {
                Ok(r) => RpcResponse::ProxyStarted(r),
                Err(crate::error::OpenPassError::OriginNotAllowed(msg)) => RpcResponse::Error {
                    code: "origin_not_allowed".into(),
                    message: msg,
                },
                Err(crate::error::OpenPassError::NotFound(msg)) => RpcResponse::Error {
                    code: "not_found".into(),
                    message: format!("credential not found: {msg}"),
                },
                Err(e) => RpcResponse::Error {
                    code: "proxy_start_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::ProxyStop(input) => match self.proxy_stop(input) {
                Ok(r) => RpcResponse::ProxyStopped(r),
                Err(e) => RpcResponse::Error {
                    code: "proxy_stop_failed".into(),
                    message: e.to_string(),
                },
            },
            RpcRequest::Invalidate { name } => {
                self.invalidate_sessions(name.as_deref());
                RpcResponse::Invalidated
            }
            RpcRequest::Shutdown => RpcResponse::Stopping,
        }
    }
}

pub struct McpServer<B: McpBackend> {
    backend: B,
    initialized: bool,
}

impl<B: McpBackend> McpServer<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            initialized: false,
        }
    }

    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_line(trimmed) {
                let mut out = serde_json::to_vec(&resp).unwrap_or_default();
                out.push(b'\n');
                writer.write_all(&out)?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                return Some(json_error(Value::Null, -32700, "Parse error"));
            }
        };

        let Some(obj) = msg.as_object() else {
            return Some(json_error(Value::Null, -32600, "Invalid Request"));
        };
        let id = obj.get("id").cloned();
        let method = match obj.get("method").and_then(|v| v.as_str()) {
            Some(m) => m,
            None => {
                return Some(json_error(
                    id.unwrap_or(Value::Null),
                    -32600,
                    "Invalid Request: missing method",
                ));
            }
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and expect no reply
        if method == "notifications/initialized" || method == "notifications/cancelled" {
            if method == "notifications/initialized" {
                self.initialized = true;
            }
            return None;
        }
        let id = id?;

        match method {
            "initialize" => {
                let version = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2025-03-26");
                self.initialized = true;
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": version,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "openpass",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": SERVER_INSTRUCTIONS
                    }
                }))
            }
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tool_definitions()
                }
            })),
            "tools/call" => Some(self.handle_tool_call(id, params)),
            _ => Some(json_error(
                id,
                -32601,
                &format!("Method not found: {method}"),
            )),
        }
    }

    fn handle_tool_call(&self, id: Value, params: Value) -> Value {
        let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
            return json_error(id, -32602, "Invalid params: missing tool name");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match name {
            "openpass_list" => {
                let tag = args.get("tag").and_then(|v| v.as_str()).map(String::from);
                let query = args.get("query").and_then(|v| v.as_str()).map(String::from);
                match self.backend.call(RpcRequest::List { tag, query }) {
                    RpcResponse::List(items) => {
                        let structured = json!({ "credentials": items, "count": items.len() });
                        let text = if items.is_empty() {
                            "No credentials saved in OpenPass yet. Ask the user if they want to save one to the vault (using request_secret with delivery: 'file' and fields: name, description, secret) or use a one-time secret.".to_string()
                        } else {
                            serde_json::to_string_pretty(&structured).unwrap_or_default()
                        };
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                }
            }
            "openpass_presets" => match self.backend.call(RpcRequest::Presets) {
                RpcResponse::Presets(presets) => {
                    let structured = json!({ "presets": presets });
                    let text = serde_json::to_string_pretty(&structured).unwrap_or_default();
                    tool_ok(id, text, structured)
                }
                RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                _ => tool_err(id, "internal_error", "unexpected daemon reply"),
            },
            "openpass_http" => match serde_json::from_value::<HttpProxyRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::Http(req)) {
                    RpcResponse::Http(resp) => {
                        let structured = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                        let text = format!("HTTP {}\n{}", resp.status, resp.body);
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_run" => match serde_json::from_value::<CliProxyRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::RunCli(req)) {
                    RpcResponse::Cli(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let mut text = format!("exit_code: {}", out.exit_code);
                        if out.timed_out {
                            text.push_str(" (TIMED OUT)");
                        }
                        if !out.stdout.is_empty() {
                            text.push_str("\n--- stdout ---\n");
                            text.push_str(&out.stdout);
                        }
                        if !out.stderr.is_empty() {
                            text.push_str("\n--- stderr ---\n");
                            text.push_str(&out.stderr);
                        }
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_ssh" => match serde_json::from_value::<SshExecRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::Ssh(req)) {
                    RpcResponse::Ssh(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let mut text = format!("exit_code: {}", out.exit_code);
                        if out.timed_out {
                            text.push_str(" (TIMED OUT)");
                        }
                        if !out.stdout.is_empty() {
                            text.push_str("\n--- stdout ---\n");
                            text.push_str(&out.stdout);
                        }
                        if !out.stderr.is_empty() {
                            text.push_str("\n--- stderr ---\n");
                            text.push_str(&out.stderr);
                        }
                        ssh_result(id, text, structured, out.exit_code, out.timed_out)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_ssh_upload" => match serde_json::from_value::<SshUploadRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::SshUpload(req)) {
                    RpcResponse::SshTransfer(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let mut text = format!(
                            "exit_code: {} (uploaded {} bytes to {}",
                            out.exit_code, out.bytes_transferred, out.remote_path
                        );
                        if out.secrets_rendered > 0 {
                            text.push_str(&format!(
                                ", {} secret(s) rendered",
                                out.secrets_rendered
                            ));
                        }
                        text.push(')');
                        if out.timed_out {
                            text.push_str(" (TIMED OUT)");
                        }
                        if !out.stdout.is_empty() {
                            text.push_str("\n--- stdout ---\n");
                            text.push_str(&out.stdout);
                        }
                        if !out.stderr.is_empty() {
                            text.push_str("\n--- stderr ---\n");
                            text.push_str(&out.stderr);
                        }
                        ssh_result(id, text, structured, out.exit_code, out.timed_out)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_ssh_download" => match serde_json::from_value::<SshDownloadRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::SshDownload(req)) {
                    RpcResponse::SshTransfer(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let mut text = format!(
                            "exit_code: {} (downloaded {} bytes from {} to {})",
                            out.exit_code,
                            out.bytes_transferred,
                            out.remote_path,
                            out.local_path.as_deref().unwrap_or("")
                        );
                        if out.timed_out {
                            text.push_str(" (TIMED OUT)");
                        }
                        if !out.stderr.is_empty() {
                            text.push_str("\n--- stderr ---\n");
                            text.push_str(&out.stderr);
                        }
                        ssh_result(id, text, structured, out.exit_code, out.timed_out)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_ssh_sync" => match serde_json::from_value::<SshSyncRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::SshSync(req)) {
                    RpcResponse::SshSync(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let verb = match out.direction {
                            crate::ssh::SshSyncDirection::Upload => "uploaded",
                            crate::ssh::SshSyncDirection::Download => "downloaded",
                        };
                        let mut text = format!(
                            "exit_code: {} ({verb} {} entries, {} archive bytes between {} and {})",
                            out.exit_code,
                            out.files_transferred,
                            out.bytes_transferred,
                            out.local_dir,
                            out.remote_dir
                        );
                        if out.timed_out {
                            text.push_str(" (TIMED OUT)");
                        }
                        if !out.stdout.is_empty() {
                            text.push_str("\n--- stdout ---\n");
                            text.push_str(&out.stdout);
                        }
                        if !out.stderr.is_empty() {
                            text.push_str("\n--- stderr ---\n");
                            text.push_str(&out.stderr);
                        }
                        ssh_result(id, text, structured, out.exit_code, out.timed_out)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_ssh_bootstrap" => match serde_json::from_value::<SshBootstrapRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::SshBootstrap(Box::new(req))) {
                    RpcResponse::SshBootstrap(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let text = serde_json::to_string_pretty(&structured).unwrap_or_default();
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_proxy_start" => match serde_json::from_value::<ProxyStartRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::ProxyStart(req)) {
                    RpcResponse::ProxyStarted(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let text = format!(
                            "Started local loopback auth proxy '{}' for '{}' -> {}\nbase_url: {}\ntoken: {}\nidle_timeout_secs: {}",
                            out.proxy_id,
                            out.credential,
                            out.origin,
                            out.base_url,
                            out.token,
                            out.idle_timeout_secs
                        );
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_proxy_stop" => match serde_json::from_value::<ProxyStopRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::ProxyStop(req)) {
                    RpcResponse::ProxyStopped(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let text = if out.stopped {
                            format!("Stopped loopback proxy '{}'.", out.proxy_id)
                        } else {
                            format!("Loopback proxy '{}' was not running.", out.proxy_id)
                        };
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_save_from_file" => {
                match serde_json::from_value::<SaveFromFilesRequest>(args) {
                    Ok(req) => match self.backend.call(RpcRequest::SaveFromFiles(Box::new(req))) {
                        RpcResponse::Saved(summary) => {
                            let structured = json!({ "saved": true, "credential": summary });
                            let text =
                                serde_json::to_string_pretty(&structured).unwrap_or_default();
                            tool_ok(id, text, structured)
                        }
                        RpcResponse::SaveRetry {
                            code,
                            message,
                            retry_token,
                        } => {
                            let mut response = tool_err(id, &code, &message);
                            response["result"]["structuredContent"]["retry_token"] =
                                json!(retry_token);
                            response["result"]["content"][0]["text"] =
                                json!(format!("{code}: {message}\nretry_token: {retry_token}"));
                            response
                        }
                        RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                        _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                    },
                    Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
                }
            }
            "openpass_update" => match serde_json::from_value::<UpdateCredentialRequest>(args) {
                Ok(req) => match self.backend.call(RpcRequest::Update(Box::new(req))) {
                    RpcResponse::Updated(summary) => {
                        let structured = json!({ "updated": true, "credential": summary });
                        let text = serde_json::to_string_pretty(&structured).unwrap_or_default();
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                },
                Err(e) => tool_err(id, "invalid_params", &format!("invalid arguments: {e}")),
            },
            "openpass_reveal" => {
                let Some(cred_name) = args.get("name").and_then(|v| v.as_str()) else {
                    return tool_err(id, "invalid_params", "missing required 'name' argument");
                };
                let (sudo_password, kinit_password) = match args
                    .get("field")
                    .and_then(|v| v.as_str())
                {
                    None | Some("secret") => (false, false),
                    Some("sudo_password") => (true, false),
                    Some("kinit_password") => (false, true),
                    Some(other) => {
                        return tool_err(
                            id,
                            "invalid_params",
                            &format!(
                                "unsupported reveal field '{other}'; use 'secret', 'sudo_password', or 'kinit_password'"
                            ),
                        );
                    }
                };
                match self.backend.call(RpcRequest::Reveal {
                    name: cred_name.to_string(),
                    sudo_password,
                    kinit_password,
                }) {
                    RpcResponse::Revealed(out) => {
                        let structured = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                        let text = format!(
                            "Opened secure OpenPass window on the user's screen for '{}' (password is never returned to the agent).",
                            out.name
                        );
                        tool_ok(id, text, structured)
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                }
            }
            "openpass_delete" => {
                let Some(cred_name) = args.get("name").and_then(|v| v.as_str()) else {
                    return tool_err(id, "invalid_params", "missing required 'name' argument");
                };
                match self.backend.call(RpcRequest::Delete {
                    name: cred_name.to_string(),
                }) {
                    RpcResponse::Deleted => {
                        let structured = json!({ "deleted": true, "name": cred_name });
                        tool_ok(
                            id,
                            format!("Deleted credential '{cred_name}' from OpenPass."),
                            structured,
                        )
                    }
                    RpcResponse::Error { code, message } => tool_err(id, &code, &message),
                    _ => tool_err(id, "internal_error", "unexpected daemon reply"),
                }
            }
            _ => json_error(id, -32602, &format!("Unknown tool: {name}")),
        }
    }
}

fn json_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn ssh_result(id: Value, text: String, structured: Value, code: i32, timed_out: bool) -> Value {
    let mut result = tool_ok(id, text, structured);
    if timed_out || code != 0 {
        result["result"]["isError"] = json!(true);
        result["result"]["structuredContent"]["error"] = json!(if timed_out {
            "ssh_timeout"
        } else {
            "ssh_failed"
        });
    }
    result
}

fn tool_ok(id: Value, text: String, structured: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false
        }
    })
}

fn tool_err(id: Value, code: &str, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": format!("{code}: {message}") }],
            "structuredContent": { "error": code, "message": message },
            "isError": true
        }
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "openpass_list",
            "description": "List saved credentials in OpenPass (names, descriptions, tags, allowed origins, env var names, allowed CLIs, SSH config, and whether a remote sudo password is saved). Never returns secret values. Call this first whenever you need access to an external service like Cloudflare, Supabase, GitHub, Vercel, Stripe, or a VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tag": { "type": "string", "description": "Optional project/tag filter (global entries are always included)." },
                    "query": { "type": "string", "description": "Optional substring search across name, description, preset, tags, and origins." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_presets",
            "description": "List built-in service presets (cloudflare, supabase-project, supabase-account, github, vercel, stripe, openai, anthropic, linear, resend, fly, figma, pixabay, unsplash, hetzner, slack, discord, postmark, sentry, ssh, custom) and their default HTTPS origins, auth headers/query_params, env vars, and allowlisted CLIs. The 'ssh' preset stores a private key for openpass_ssh* tools (not openpass_run).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_http",
            "description": "Execute an authenticated HTTPS API request (GET, POST, PUT, PATCH, DELETE, HEAD) without seeing the secret. Supports both auth headers and auth query_params (e.g. Pixabay ?key={{secret}}). Pass either a saved `credential` name from `openpass_list`, OR a `one_time_secret_file` from T3 `request_secret(delivery: \"file\")` (which is deleted immediately after use). Secrets are injected internally and scrubbed from the response.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential": { "type": "string", "description": "Saved credential name from openpass_list." },
                    "name": { "type": "string", "description": "Alias for `credential`." },
                    "one_time_secret_file": { "type": "string", "description": "Temp file path from request_secret(delivery: 'file') for one-time use without saving." },
                    "preset": { "type": "string", "description": "Optional preset for one-time mode (e.g. 'cloudflare', 'github', 'figma', 'pixabay')." },
                    "origin": { "type": "string", "description": "HTTPS origin for one-time mode (e.g. 'https://api.cloudflare.com')." },
                    "auth_headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional auth header templates for one-time mode using {{secret}}, e.g. {\"Authorization\": \"Bearer {{secret}}\"}."
                    },
                    "auth_query_params": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional auth query-parameter templates for one-time mode using {{secret}}, e.g. {\"key\": \"{{secret}}\"}."
                    },
                    "url_or_path": { "type": "string", "description": "Relative path (e.g. '/client/v4/zones') or full https:// URL matching the credential's allowed origin." },
                    "method": { "type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"], "default": "GET" },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional extra non-auth HTTP headers (e.g. Content-Type: application/json)."
                    },
                    "body": { "type": "string", "description": "Optional UTF-8 request body." }
                },
                "required": ["url_or_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_run",
            "description": "Run an allowlisted CLI tool (such as wrangler, supabase, gh, vercel, stripe, flyctl, hcloud, sentry-cli) with one or more credentials injected into its environment and secrets scrubbed from stdout/stderr. Pass `credential`, `credentials` (multiple saved names), or `one_time_secret_file`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential": { "type": "string", "description": "Saved credential name from openpass_list." },
                    "name": { "type": "string", "description": "Alias for `credential`." },
                    "credentials": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Multiple saved credential names to inject together (every credential must allow the binary and use distinct env_var names)."
                    },
                    "one_time_secret_file": { "type": "string", "description": "Temp file path from request_secret(delivery: 'file') for one-time use." },
                    "preset": { "type": "string", "description": "Optional preset for one-time mode." },
                    "env_var": { "type": "string", "description": "Env var name for one-time mode (e.g. CLOUDFLARE_API_TOKEN)." },
                    "extra_env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional non-secret companion env vars (e.g. CLOUDFLARE_ACCOUNT_ID)."
                    },
                    "binary": { "type": "string", "description": "Allowlisted CLI binary name (e.g. 'wrangler', 'supabase', 'gh')." },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Command-line arguments passed directly to the binary."
                    },
                    "cwd": { "type": "string", "description": "Optional working directory (e.g. project path)." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 }
                },
                "required": ["binary"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_ssh",
            "description": "Run a command on a remote host (VPS, HPC cluster, server) over SSH using a vault-stored private key or password (`auth: \"password\"` via SSH_ASKPASS), with optional automatic Kerberos (`kinit`) ticket refresh, `sudo` escalation, and OpenSSH ControlMaster connection reuse. Host key verification is always strict. Requires a credential with an `ssh` config. ssh, scp, and rsync remain blocked in openpass_run.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential": { "type": "string", "description": "Saved credential name from openpass_list that has an ssh config." },
                    "name": { "type": "string", "description": "Alias for `credential`." },
                    "command": { "type": "string", "description": "Remote shell command, e.g. 'uptime', 'qstat -u $USER', or (with sudo: true) 'nginx -t && systemctl reload nginx'. Must match one of allowed_commands when that allowlist is set." },
                    "sudo": { "type": "boolean", "default": false, "description": "Run the remote command as root via `sudo -S` using the credential's saved sudo password (when `has_sudo_password: true` in openpass_list) or `one_time_sudo_file`." },
                    "one_time_sudo_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') containing a one-time sudo password (implies sudo: true; deleted immediately after use)." },
                    "kerberos": { "type": "boolean", "description": "Optional override for Kerberos ticket auto-refresh (defaults to true whenever `ssh.kerberos` is configured on the credential; pass false to skip kinit for this call)." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 }
                },
                "required": ["command"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_ssh_upload",
            "description": "Upload a local file or inline text content to a remote host over SSH (up to 20 MiB) using a saved SSH credential. Supports atomic installation with `sudo: true` (e.g. for /etc/nginx/...) and `render_secrets: true` to substitute `{{cred:Credential Name}}` placeholders from the vault directly in transit (ideal for provisioning remote .env files with zero secrets in chat or local disk).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential": { "type": "string", "description": "Saved SSH credential name from openpass_list." },
                    "name": { "type": "string", "description": "Alias for `credential`." },
                    "remote_path": { "type": "string", "description": "Destination file path on the remote host (parent directories are created automatically)." },
                    "local_path": { "type": "string", "description": "Local file path to upload (mutually exclusive with `content`)." },
                    "content": { "type": "string", "description": "Inline UTF-8 text content to upload (mutually exclusive with `local_path`)." },
                    "render_secrets": { "type": "boolean", "default": false, "description": "When true, replaces `{{cred:Name}}` placeholders in UTF-8 content with secrets approved for this SSH destination in render_targets. The default mode is 0600." },
                    "mode": { "type": "string", "description": "Optional octal file permissions (e.g. '0600', '0644', '0755'). Defaults to '0600' when render_secrets is true, otherwise '0644'." },
                    "sudo": { "type": "boolean", "default": false, "description": "Install the uploaded file as root using the credential's saved sudo password or `one_time_sudo_file`." },
                    "one_time_sudo_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') containing a one-time sudo password (implies sudo: true; deleted immediately)." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 }
                },
                "required": ["remote_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_ssh_download",
            "description": "Download a file from a remote host over SSH to a local path (up to 20 MiB) using a saved SSH credential, with optional `sudo: true` for root-owned remote files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential": { "type": "string", "description": "Saved SSH credential name from openpass_list." },
                    "name": { "type": "string", "description": "Alias for `credential`." },
                    "remote_path": { "type": "string", "description": "Source file path on the remote host." },
                    "local_path": { "type": "string", "description": "Destination file path on the local machine. Downloads are private (0600)." },
                    "overwrite": { "type": "boolean", "default": false, "description": "Atomically replace an existing regular file. Symlinks are refused." },
                    "sudo": { "type": "boolean", "default": false, "description": "Read the remote file as root using the credential's saved sudo password or `one_time_sudo_file`." },
                    "one_time_sudo_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') containing a one-time sudo password (implies sudo: true; deleted immediately)." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 }
                },
                "required": ["remote_path", "local_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_ssh_sync",
            "description": "Synchronize a whole directory tree between local disk and a remote SSH host via compressed tar streaming (default 50 MiB limit, max 100 MiB). Supports `direction: \"upload\"` or `\"download\"`, `excludes` patterns (e.g. [\".git\", \"__pycache__\", \"*.sif\"]), and `sudo: true`. Requires an SSH credential with empty `allowed_commands`. Strictly blocks path traversal, device nodes, and escaping symlinks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential": { "type": "string", "description": "Saved SSH credential name from openpass_list." },
                    "name": { "type": "string", "description": "Alias for `credential`." },
                    "direction": { "type": "string", "enum": ["upload", "download"], "description": "Whether to upload `local_dir` -> `remote_dir` or download `remote_dir` -> `local_dir`." },
                    "local_dir": { "type": "string", "description": "Local directory path (must be outside the OpenPass vault directory)." },
                    "remote_dir": { "type": "string", "description": "Remote directory path (supports leading `~/`)." },
                    "excludes": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional tar exclude patterns, e.g. [\".git\", \"__pycache__\", \"*.sif\"]."
                    },
                    "max_bytes": { "type": "integer", "minimum": 1024, "maximum": 104857600, "description": "Optional compressed archive byte cap (default 50 MiB, max 100 MiB)." },
                    "sudo": { "type": "boolean", "default": false, "description": "Run remote tar extraction/archiving as root via sudo." },
                    "one_time_sudo_file": { "type": "string", "description": "Optional temp file path containing a one-time sudo password." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 }
                },
                "required": ["direction", "local_dir", "remote_dir"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_ssh_bootstrap",
            "description": "Generate a fresh ed25519 SSH keypair inside the OpenPass vault, install its public key onto a remote server via password SSH (using a saved login credential like `einfra cz` or a `one_time_password_file`), pin the server's host key, and save the resulting key-based SSH credential — all in one Touch ID-approved step with zero plaintext private keys left on disk. Optional `kerberos` config wires up automatic `kinit` ticket renewal on the new SSH credential.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Name for the new key-based SSH credential (e.g. 'metacentrum-skirit')." },
                    "description": { "type": "string", "description": "Human-readable description of the server and access." },
                    "host": { "type": "string", "description": "SSH hostname, IPv4, or IPv6 address." },
                    "user": { "type": "string", "description": "SSH username." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 22 },
                    "password_credential": { "type": "string", "description": "Name of an existing saved login password credential in OpenPass to authenticate the one-time key installation (mutually exclusive with `one_time_password_file`)." },
                    "one_time_password_file": { "type": "string", "description": "Temp file path from request_secret(delivery: 'file') for one-time bootstrap auth (deleted immediately)." },
                    "known_hosts": { "type": "string", "description": "Optional known_hosts file path." },
                    "host_key": { "type": "string", "description": "Optional pinned known_hosts line. When omitted and `known_hosts` is unset, OpenPass scans the host key and shows its SHA256 fingerprint in the Touch ID prompt." },
                    "allowed_commands": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional command-prefix allowlist on the new SSH credential."
                    },
                    "kerberos": kerberos_config_schema(),
                    "control_persist_secs": { "type": "integer", "minimum": 0, "maximum": 3600, "description": "Optional OpenSSH ControlPersist duration in seconds (0 disables multiplexing; default 300)." },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "overwrite": { "type": "boolean", "default": false, "description": "Only set true after explicit Yes/No confirmation if `name` already exists." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 }
                },
                "required": ["name", "description", "host", "user"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_proxy_start",
            "description": "Start a temporary local `127.0.0.1` HTTP auth proxy for a saved API credential (e.g. OpenAI, Anthropic, e-INFRA LLM gateway). Returns a `base_url` and throwaway `token` so local Python/Node harnesses and SDKs (`OPENAI_BASE_URL`, `OPENAI_API_KEY`) can call the upstream API at full concurrency without ever reading or seeing the real API key. Upstream responses are scrubbed and redirects are blocked. Auto-stops after `idle_timeout_secs` (default 1800s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential": { "type": "string", "description": "Saved API credential name from openpass_list (must have at least one HTTPS origin)." },
                    "name": { "type": "string", "description": "Alias for `credential`." },
                    "origin": { "type": "string", "description": "Required only if the credential has multiple allowed origins; must match one of them." },
                    "port": { "type": "integer", "minimum": 0, "maximum": 65535, "default": 0, "description": "Local loopback port (0 = pick a free ephemeral port)." },
                    "idle_timeout_secs": { "type": "integer", "minimum": 30, "maximum": 14400, "default": 1800, "description": "Seconds of inactivity before the proxy stops automatically." }
                },
                "required": [],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_proxy_stop",
            "description": "Stop a running local loopback HTTP auth proxy started with `openpass_proxy_start`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "proxy_id": { "type": "string", "description": "The `proxy_id` returned by `openpass_proxy_start`." }
                },
                "required": ["proxy_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_save_from_file",
            "description": "Save a new credential (or replace an existing one) in the encrypted OpenPass vault from temporary file(s) produced by T3 `request_secret(delivery: \"file\")`. Refuses to overwrite an existing credential unless `overwrite: true` is passed — ALWAYS ask the user an explicit Yes/No confirmation question before replacing an existing entry. If a save fails due to a duplicate name or validation error, OpenPass returns a short-lived `retry_token` you can pass instead of `secret_file` so the user does not have to re-type the password. Prompts Touch ID / macOS password, encrypts the secret, and immediately deletes all temporary files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret_file": { "type": "string", "description": "Path to the temp file containing the secret token/password/JSON/PEM key (mutually exclusive with `retry_token`)." },
                    "retry_token": { "type": "string", "description": "One-time token returned by a previous retriable save error (duplicate name / validation error) for up to two minutes. Send only this token and corrected fields. Never resend deleted file paths. Confirm overwrite separately." },
                    "name": { "type": "string", "description": "Credential name (e.g. 'Acme Gmail' or 'cloudflare-personal') if not supplied via name_file." },
                    "name_file": { "type": "string", "description": "Path to temp file containing the credential name (from request_secret fields)." },
                    "description": { "type": "string", "description": "Human-readable description so other agents know what this credential grants access to." },
                    "description_file": { "type": "string", "description": "Path to temp file containing the description (from request_secret fields)." },
                    "username": { "type": "string", "description": "Optional username or login email (non-secret metadata, useful for personal account passwords)." },
                    "username_file": { "type": "string", "description": "Path to temp file containing the username/email (from request_secret fields)." },
                    "preset": { "type": "string", "description": "Optional service preset (e.g. 'cloudflare', 'supabase-project', 'supabase-account', 'github', 'figma', 'pixabay', 'unsplash', 'hetzner', 'slack', 'discord', 'postmark', 'sentry', 'ssh', 'custom'). Omit for plain login passwords or multiline JSON secrets." },
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Project/scope tags (defaults to ['global'])."
                    },
                    "origins": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Allowed HTTPS origins (overrides preset default; required for supabase-project and custom HTTP)."
                    },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional auth header templates using {{secret}} (overrides preset default)."
                    },
                    "query_params": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional auth query-parameter templates using {{secret}} (e.g. {\"key\": \"{{secret}}\"}; overrides preset default)."
                    },
                    "env_var": { "type": "string", "description": "Optional env var name for openpass_run (overrides preset default)." },
                    "extra_env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional non-secret companion values (e.g. CLOUDFLARE_ACCOUNT_ID, SUPABASE_URL)."
                    },
                    "allowed_clis": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional allowlisted CLI binaries for openpass_run (overrides preset default)."
                    },
                    "render_targets": { "type": "array", "items": { "type": "string" }, "description": "Optional SSH destination policy for `{{cred:Name}}` upload rendering. Default (empty): API/service/CLI/env credentials render to any saved SSH server while personal login passwords stay excluded. Pass `[\"*\"]` to allow rendering to any saved SSH server, `[\"none\"]` to disable rendering, or exact `user@host:port` strings to pin specific servers. SSH keys can never be rendered." },
                    "ssh": ssh_config_schema("Optional SSH config for openpass_ssh (host and user required). Uses PEM private key when auth='key' (default) or single-line password when auth='password'."),
                    "sudo_password_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') containing the remote sudo password for an SSH credential (requires `ssh`; deleted immediately after save)." },
                    "kinit_password_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') containing a dedicated Kerberos kinit password for an SSH credential (requires `ssh`; deleted immediately after save)." },
                    "overwrite": {
                        "type": "boolean",
                        "default": false,
                        "description": "Must be false (default) for new credentials. ONLY set to true after explicitly asking the user a Yes/No confirmation question ('Are you sure you want to replace the existing password for ...?') and receiving Yes."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_update",
            "description": "Rename an existing credential, edit its metadata (description, username/email, tags, extra_env, allowed_clis, ssh/kerberos), rotate its primary secret via `secret_file` (without re-entering metadata!), or set/clear SSH sudo/Kerberos passwords. ALWAYS ask the user a clear Yes/No confirmation question before replacing a secret with `secret_file`. Requires Touch ID / macOS password confirmation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Current exact credential name from openpass_list." },
                    "new_name": { "type": "string", "description": "Optional new name to rename the credential to (spaces allowed, e.g. 'Cloudflare Full Access Token')." },
                    "description": { "type": "string", "description": "Optional updated description." },
                    "username": { "type": "string", "description": "Optional updated username/email (pass empty string to clear)." },
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional replacement list of project/scope tags."
                    },
                    "extra_env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional replacement map of non-secret companion env vars (e.g. CLOUDFLARE_ACCOUNT_ID)."
                    },
                    "allowed_clis": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional replacement list of allowlisted CLI binaries for openpass_run."
                    },
                    "render_targets": { "type": "array", "items": { "type": "string" }, "description": "Optional SSH destination policy for `{{cred:Name}}` upload rendering. Default (empty): API/service/CLI/env credentials render to any saved SSH server while personal login passwords stay excluded. Pass `[\"*\"]` to allow rendering to any saved SSH server, `[\"none\"]` to disable rendering, or exact `user@host:port` strings to pin specific servers. SSH keys can never be rendered." },
                    "ssh": ssh_config_schema("Optional replacement SSH config for openpass_ssh (host and user required). Can attach `auth: 'password'` to an existing login password credential or configure `kerberos` auto-refresh."),
                    "clear_ssh": { "type": "boolean", "default": false, "description": "Set to true to remove the SSH config (and any companion sudo/kinit passwords) from this credential." },
                    "secret_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') to rotate/replace ONLY the primary secret while keeping all existing metadata untouched (ask Yes/No confirmation first; deleted immediately after use)." },
                    "sudo_password_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') to save or replace the remote sudo password on an SSH credential (deleted immediately after use)." },
                    "clear_sudo_password": { "type": "boolean", "default": false, "description": "Set to true to remove the saved remote sudo password from an SSH credential." },
                    "kinit_password_file": { "type": "string", "description": "Optional temp file path from request_secret(delivery: 'file') to save or replace the Kerberos kinit password on an SSH credential (deleted immediately after use)." },
                    "clear_kinit_password": { "type": "boolean", "default": false, "description": "Set to true to remove the saved Kerberos kinit password from an SSH credential." }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_reveal",
            "description": "Display a saved credential's password (or saved SSH sudo/kinit password via `field`) directly to the user in a native macOS pop-up window (with Show/Hide and Copy + 30s auto-clear clipboard) after Touch ID confirmation. The password is NEVER returned to the agent. Always call `openpass_list` first; if multiple entries match what the user asked for, list the options and ask the user which one to show before calling this tool.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Exact credential name from openpass_list to reveal on the user's screen." },
                    "field": { "type": "string", "enum": ["secret", "sudo_password", "kinit_password"], "default": "secret", "description": "Which secret field to reveal: 'secret' (default), 'sudo_password', or 'kinit_password'." }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "openpass_delete",
            "description": "Delete a saved credential from the OpenPass vault. ALWAYS ask the user an explicit Yes/No confirmation question naming the exact entry (and email/username if present) before calling this tool. Requires Touch ID / macOS password confirmation from the user.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Credential name to delete." }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        }
    ])
}

fn ssh_config_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "properties": {
            "host": { "type": "string", "description": "SSH host: hostname, IPv4, or IPv6 address." },
            "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 22 },
            "user": { "type": "string", "description": "SSH username." },
            "auth": { "type": "string", "enum": ["key", "password"], "default": "key", "description": "SSH authentication mode: 'key' (PEM private key, default) or 'password' (SSH_ASKPASS using the saved login password)." },
            "known_hosts": { "type": "string", "description": "Optional path to a known_hosts file." },
            "host_key": { "type": "string", "description": "Optional pinned known_hosts line." },
            "allowed_commands": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional command-prefix allowlist for openpass_ssh."
            },
            "kerberos": kerberos_config_schema(),
            "control_persist_secs": { "type": "integer", "minimum": 0, "maximum": 3600, "description": "Optional OpenSSH ControlPersist seconds (0 disables multiplexing; default 300)." }
        },
        "required": ["host", "user"],
        "additionalProperties": false
    })
}

fn kerberos_config_schema() -> Value {
    json!({
        "type": "object",
        "description": "Optional remote Kerberos (kinit) auto-refresh config for HPC clusters (e.g. MetaCentrum). Exports KRB5CCNAME and refreshes expired tickets automatically.",
        "properties": {
            "principal": { "type": "string", "description": "Kerberos principal, e.g. 'yoncz@META'." },
            "ccache": { "type": "string", "description": "Optional remote ticket cache path (defaults to '/tmp/krb5cc_openpass_<ssh_user>')." },
            "renewable": { "type": "string", "default": "7d", "description": "Renewable ticket lifetime for `kinit -r`, e.g. '7d' or '24h'." },
            "password_credential": { "type": "string", "description": "Optional name of another saved login credential in OpenPass (e.g. 'einfra cz') that supplies the Kerberos password." }
        },
        "required": ["principal"],
        "additionalProperties": false
    })
}
