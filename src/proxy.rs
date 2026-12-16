use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::http::apply_query_params;
use crate::presets::normalize_origin;
use crate::scrub::{build_scrub_needles, scrub_bytes, scrub_streaming_prefix, scrub_with_exact};
use crate::vault::CredentialEntry;

const MAX_CONCURRENT_PROXIES: usize = 16;
const MAX_PROXY_WORKERS: usize = 32;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_PROXY_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 1800;
const MAX_IDLE_TIMEOUT_SECS: u64 = 14_400;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_GLOBAL_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStartOutput {
    pub proxy_id: String,
    pub credential: String,
    pub origin: String,
    pub base_url: String,
    pub token: String,
    pub idle_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStopOutput {
    pub proxy_id: String,
    pub stopped: bool,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub port: u16,
    pub origin: Option<String>,
    /// `Some(0)` disables idle auto-shutdown (for foreground CLI `openpass proxy`).
    pub idle_timeout_secs: Option<u64>,
}

struct ProxyState {
    credential_name: String,
    origin: String,
    token: Zeroizing<String>,
    entry_secret: Zeroizing<String>,
    entry_headers: BTreeMap<String, String>,
    entry_query_params: BTreeMap<String, String>,
    all_secrets: Vec<Zeroizing<String>>,
    https_only: bool,
    stop: Arc<AtomicBool>,
    active_workers: Arc<AtomicUsize>,
    active_clients: Arc<Mutex<BTreeMap<u64, TcpStream>>>,
    last_activity_epoch: AtomicU64,
}

struct WorkerGuard {
    counter: Arc<AtomicUsize>,
    client_id: u64,
    active_clients: Arc<Mutex<BTreeMap<u64, TcpStream>>>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.active_clients.lock() {
            map.remove(&self.client_id);
        }
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct RunningProxy {
    pub proxy_id: String,
    pub credential: String,
    pub origin: String,
    pub base_url: String,
    pub token: String,
    pub idle_timeout_secs: u64,
    stop: Arc<AtomicBool>,
    active_workers: Arc<AtomicUsize>,
    active_clients: Arc<Mutex<BTreeMap<u64, TcpStream>>>,
    handle: Option<JoinHandle<()>>,
}

impl RunningProxy {
    pub fn start(
        entry: &CredentialEntry,
        all_secrets: Vec<Zeroizing<String>>,
        cfg: &ProxyConfig,
    ) -> Result<Self> {
        let origin = resolve_proxy_origin(entry, cfg.origin.as_deref())?;
        Self::start_inner(entry, origin, all_secrets, cfg, true)
    }

    /// Test-only constructor allowing a local `http://127.0.0.1:<port>` upstream mock server.
    pub fn start_with_test_origin(
        entry: &CredentialEntry,
        upstream_origin: String,
        all_secrets: Vec<Zeroizing<String>>,
        cfg: &ProxyConfig,
    ) -> Result<Self> {
        Self::start_inner(entry, upstream_origin, all_secrets, cfg, false)
    }

    fn start_inner(
        entry: &CredentialEntry,
        origin: String,
        all_secrets: Vec<Zeroizing<String>>,
        cfg: &ProxyConfig,
        https_only: bool,
    ) -> Result<Self> {
        let idle_timeout_secs = match cfg.idle_timeout_secs {
            Some(0) => 0,
            Some(s) => s.clamp(30, MAX_IDLE_TIMEOUT_SECS),
            None => DEFAULT_IDLE_TIMEOUT_SECS,
        };

        let bind_addr = SocketAddr::from(([127, 0, 0, 1], cfg.port));
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            OpenPassError::Http(format!("failed to bind loopback proxy on {bind_addr}: {e}"))
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| OpenPassError::Http(format!("cannot read proxy address: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| OpenPassError::Http(format!("proxy set_nonblocking failed: {e}")))?;

        let proxy_id = format!("px_{}", random_hex(8));
        let token = format!("op_proxy_{}", random_hex(16));
        let base_url = format!("http://127.0.0.1:{}", local_addr.port());

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let active_workers = Arc::new(AtomicUsize::new(0));
        let active_clients: Arc<Mutex<BTreeMap<u64, TcpStream>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let state = Arc::new(ProxyState {
            credential_name: entry.name.clone(),
            origin: origin.clone(),
            token: Zeroizing::new(token.clone()),
            entry_secret: entry.secret.clone(),
            entry_headers: entry.headers.clone(),
            entry_query_params: entry.query_params.clone(),
            all_secrets,
            https_only,
            stop: Arc::clone(&stop),
            active_workers: Arc::clone(&active_workers),
            active_clients: Arc::clone(&active_clients),
            last_activity_epoch: AtomicU64::new(now_epoch()),
        });

        let handle = std::thread::spawn(move || {
            let idle_check_interval = Duration::from_millis(50);
            let mut next_client_id = 1u64;
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let _ = stream.set_nonblocking(false);
                        // Enforce bounded worker concurrency before spawning a thread.
                        let prev = state.active_workers.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_PROXY_WORKERS {
                            state.active_workers.fetch_sub(1, Ordering::AcqRel);
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let _ = write_simple_json_response(
                                &mut stream,
                                503,
                                "OpenPass loopback proxy worker limit reached; retry shortly",
                            );
                            continue;
                        }
                        let client_id = next_client_id;
                        next_client_id = next_client_id.wrapping_add(1);
                        if let Ok(handle_clone) = stream.try_clone()
                            && let Ok(mut map) = state.active_clients.lock()
                        {
                            map.insert(client_id, handle_clone);
                        }
                        let st = Arc::clone(&state);
                        let guard = WorkerGuard {
                            counter: Arc::clone(&state.active_workers),
                            client_id,
                            active_clients: Arc::clone(&state.active_clients),
                        };
                        std::thread::spawn(move || {
                            let _guard = guard;
                            handle_http_client(stream, &st);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if idle_timeout_secs > 0 {
                            let last = state.last_activity_epoch.load(Ordering::Relaxed);
                            if now_epoch().saturating_sub(last) >= idle_timeout_secs {
                                break;
                            }
                        }
                        std::thread::sleep(idle_check_interval);
                    }
                    Err(_) => {
                        std::thread::sleep(idle_check_interval);
                    }
                }
            }
            stop_bg.store(true, Ordering::Release);
            if let Ok(map) = state.active_clients.lock() {
                for client in map.values() {
                    let _ = client.shutdown(Shutdown::Both);
                }
            }
        });

        Ok(Self {
            proxy_id,
            credential: entry.name.clone(),
            origin,
            base_url,
            token,
            idle_timeout_secs,
            stop,
            active_workers,
            active_clients,
            handle: Some(handle),
        })
    }

    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Immediately shut down any tracked client sockets so in-flight reads/writes unblock.
        if let Ok(map) = self.active_clients.lock() {
            for client in map.values() {
                let _ = client.shutdown(Shutdown::Both);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        // Wait briefly for in-flight workers to observe `stop` and release credentials.
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        while self.active_workers.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    pub fn wait_until_stopped(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    pub fn info(&self) -> ProxyStartOutput {
        ProxyStartOutput {
            proxy_id: self.proxy_id.clone(),
            credential: self.credential.clone(),
            origin: self.origin.clone(),
            base_url: self.base_url.clone(),
            token: self.token.clone(),
            idle_timeout_secs: self.idle_timeout_secs,
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Daemon-managed registry of active local loopback HTTP auth proxies.
#[derive(Default)]
pub struct ProxyManager {
    proxies: Mutex<BTreeMap<String, RunningProxy>>,
}

impl ProxyManager {
    pub fn start(
        &self,
        entry: &CredentialEntry,
        all_secrets: Vec<Zeroizing<String>>,
        cfg: &ProxyConfig,
    ) -> Result<ProxyStartOutput> {
        let mut map = self
            .proxies
            .lock()
            .map_err(|_| OpenPassError::Daemon("proxy manager lock poisoned".into()))?;
        map.retain(|_, p| p.is_running());
        if map.len() >= MAX_CONCURRENT_PROXIES {
            return Err(OpenPassError::InvalidArgument(format!(
                "maximum of {MAX_CONCURRENT_PROXIES} concurrent loopback proxies reached; stop an existing proxy first"
            )));
        }
        let proxy = RunningProxy::start(entry, all_secrets, cfg)?;
        let out = proxy.info();
        map.insert(proxy.proxy_id.clone(), proxy);
        Ok(out)
    }

    pub fn stop(&self, proxy_id: &str) -> Result<ProxyStopOutput> {
        let mut map = self
            .proxies
            .lock()
            .map_err(|_| OpenPassError::Daemon("proxy manager lock poisoned".into()))?;
        let stopped = if let Some(mut p) = map.remove(proxy_id.trim()) {
            p.stop();
            true
        } else {
            false
        };
        Ok(ProxyStopOutput {
            proxy_id: proxy_id.trim().to_string(),
            stopped,
        })
    }

    pub fn stop_for_credential(&self, credential_name: &str) {
        if let Ok(mut map) = self.proxies.lock() {
            let ids: Vec<String> = map
                .iter()
                .filter(|(_, p)| p.credential == credential_name)
                .map(|(id, _)| id.clone())
                .collect();
            for id in ids {
                if let Some(mut p) = map.remove(&id) {
                    p.stop();
                }
            }
        }
    }

    pub fn stop_all(&self) {
        if let Ok(mut map) = self.proxies.lock() {
            for (_, mut p) in std::mem::take(&mut *map) {
                p.stop();
            }
        }
    }
}

fn resolve_proxy_origin(entry: &CredentialEntry, requested: Option<&str>) -> Result<String> {
    if entry.origins.is_empty() {
        return Err(OpenPassError::OriginNotAllowed(format!(
            "credential '{}' has no configured HTTPS origins",
            entry.name
        )));
    }
    match requested {
        Some(raw) if !raw.trim().is_empty() => {
            let norm = normalize_origin(raw)?;
            if !entry
                .origins
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&norm))
            {
                return Err(OpenPassError::OriginNotAllowed(format!(
                    "origin '{norm}' is not in allowed origins {:?} for credential '{}'",
                    entry.origins, entry.name
                )));
            }
            Ok(norm)
        }
        _ => {
            if entry.origins.len() == 1 {
                Ok(entry.origins[0].clone())
            } else {
                Err(OpenPassError::InvalidArgument(format!(
                    "credential '{}' has multiple origins {:?}; specify 'origin' explicitly",
                    entry.name, entry.origins
                )))
            }
        }
    }
}

fn handle_http_client(mut stream: TcpStream, state: &ProxyState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);

    let parsed = match read_http_request(&mut reader) {
        Ok(req) => req,
        Err((status, msg)) => {
            let _ = write_simple_json_response(&mut stream, status, &msg);
            return;
        }
    };

    if state.stop.load(Ordering::Acquire) {
        let _ = write_simple_json_response(&mut stream, 503, "OpenPass loopback proxy is stopping");
        return;
    }

    if !authorize_proxy_request(&parsed.headers, &parsed.target, state.token.as_str()) {
        let _ = write_simple_json_response(
            &mut stream,
            401,
            "missing or invalid OpenPass loopback proxy token",
        );
        return;
    }

    // Only authenticated requests refresh the idle timer.
    state
        .last_activity_epoch
        .store(now_epoch(), Ordering::Relaxed);

    if !parsed.target.starts_with('/') || parsed.target.starts_with("//") {
        let _ = write_simple_json_response(
            &mut stream,
            400,
            "proxy request path must start with a single '/'",
        );
        return;
    }

    let method_upper = parsed.method.to_ascii_uppercase();
    if !matches!(
        method_upper.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
    ) {
        let _ = write_simple_json_response(&mut stream, 405, "unsupported HTTP method");
        return;
    }

    let clean_target = strip_proxy_token_query(&parsed.target);
    let full_url = format!("{}{}", state.origin, clean_target);
    let Ok(url_check) = Url::parse(&full_url) else {
        let _ = write_simple_json_response(&mut stream, 400, "invalid request target URL");
        return;
    };
    if state.https_only && url_check.scheme() != "https" {
        let _ = write_simple_json_response(&mut stream, 403, "only https:// upstreams allowed");
        return;
    }

    let (final_url, injected_query_values) = match apply_query_params(
        url_check.as_str(),
        &state.entry_query_params,
        state.entry_secret.as_str(),
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = write_simple_json_response(&mut stream, 500, &e.to_string());
            return;
        }
    };

    let mut injected_names = Vec::new();
    let mut injected_values: Vec<Zeroizing<String>> = Vec::new();
    let mut builder = ureq::http::Request::builder()
        .method(method_upper.as_str())
        .uri(final_url.as_str());

    for (name, template) in &state.entry_headers {
        let rendered = Zeroizing::new(template.replace("{{secret}}", state.entry_secret.as_str()));
        if rendered.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            let _ = write_simple_json_response(&mut stream, 500, "invalid credential header");
            return;
        }
        builder = builder.header(name.as_str(), rendered.as_str());
        injected_names.push(name.to_ascii_lowercase());
        injected_values.push(rendered);
    }

    for (name, value) in &parsed.headers {
        let lower = name.to_ascii_lowercase();
        if injected_names.contains(&lower)
            || matches!(
                lower.as_str(),
                "host"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "accept-encoding"
                    | "x-openpass-proxy-token"
                    | "authorization"
                    | "x-api-key"
            )
        {
            continue;
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    // Always request uncompressed identity encoding so response bytes can be safely scrubbed
    // without corrupting compressed SDK payloads.
    builder = builder.header("Accept-Encoding", "identity");

    let mut scrub_pool: Vec<&str> = Vec::new();
    scrub_pool.push(state.entry_secret.as_str());
    for v in &injected_values {
        scrub_pool.push(v.as_str());
    }
    let exact: Vec<&str> = injected_query_values.iter().map(|v| v.as_str()).collect();
    scrub_pool.extend(exact.iter().copied());
    for s in &state.all_secrets {
        scrub_pool.push(s.as_str());
    }
    let scrub = |input: &[u8], max| scrub_with_exact(input, &scrub_pool, &exact, max);

    let agent_cfg = ureq::Agent::config_builder()
        .https_only(state.https_only)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .proxy(None)
        .timeout_connect(Some(UPSTREAM_CONNECT_TIMEOUT))
        .timeout_global(Some(UPSTREAM_GLOBAL_TIMEOUT))
        .build();
    let agent = ureq::Agent::new_with_config(agent_cfg);

    let send_res =
        if parsed.body.is_empty() && matches!(method_upper.as_str(), "GET" | "HEAD" | "DELETE") {
            match builder.body(()) {
                Ok(req) => agent.run(req),
                Err(_) => {
                    let _ = write_simple_json_response(
                        &mut stream,
                        500,
                        "failed to build upstream request",
                    );
                    return;
                }
            }
        } else {
            match builder.body(parsed.body) {
                Ok(req) => agent.run(req),
                Err(_) => {
                    let _ = write_simple_json_response(
                        &mut stream,
                        500,
                        "failed to build upstream request",
                    );
                    return;
                }
            }
        };

    let mut response = match send_res {
        Ok(r) => r,
        Err(err) => {
            let scrubbed_err = scrub(err.to_string().as_bytes(), 512);
            let _ = write_simple_json_response(
                &mut stream,
                502,
                &format!(
                    "upstream request failed for '{}': {scrubbed_err}",
                    state.credential_name
                ),
            );
            return;
        }
    };

    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        let _ = write_simple_json_response(
            &mut stream,
            502,
            &format!("upstream redirect refused (HTTP {status})"),
        );
        return;
    }

    let mut resp_headers = Vec::new();
    let mut is_sse = false;
    for (name, val) in response.headers() {
        let key = name.as_str().to_ascii_lowercase();
        if key == "content-encoding" {
            let enc = val.to_str().unwrap_or("").trim().to_ascii_lowercase();
            if !enc.is_empty() && enc != "identity" {
                let _ = write_simple_json_response(
                    &mut stream,
                    502,
                    &format!(
                        "upstream returned unsupported Content-Encoding '{enc}'; OpenPass proxy requires identity encoding for safe secret scrubbing"
                    ),
                );
                return;
            }
            continue;
        }
        if key == "content-type"
            && val
                .to_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("text/event-stream")
        {
            is_sse = true;
        }
        if matches!(
            key.as_str(),
            "set-cookie"
                | "authorization"
                | "proxy-authorization"
                | "location"
                | "transfer-encoding"
                | "content-length"
                | "connection"
                | "keep-alive"
        ) {
            continue;
        }
        let scrubbed_val = scrub(val.as_bytes(), 2048);
        resp_headers.push((key, scrubbed_val));
    }

    if state.stop.load(Ordering::Acquire) {
        let _ = write_simple_json_response(&mut stream, 503, "OpenPass loopback proxy stopped");
        return;
    }

    if is_sse {
        // Stream SSE responses live chunk-by-chunk while retaining any trailing byte suffix
        // that is a proper prefix of any scrub needle (single-line, multiline, or encoded).
        // Normal tokens flush with zero delay, and no secret can escape across read or newline boundaries.
        let reason = status_reason(status);
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
        );
        for (k, v) in &resp_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }

        let needles = build_scrub_needles(&scrub_pool, &exact);
        let mut reader = response.body_mut().as_reader();
        let mut read_buf = Zeroizing::new(vec![0u8; 16 * 1024]);
        let mut pending = Zeroizing::new(Vec::<u8>::new());
        let mut total_bytes = 0usize;
        let mut aborted = false;

        let write_sse_chunk = |stream: &mut TcpStream, bytes: &[u8]| -> bool {
            if bytes.is_empty() {
                return true;
            }
            let chunk_head = format!("{:x}\r\n", bytes.len());
            stream.write_all(chunk_head.as_bytes()).is_ok()
                && stream.write_all(bytes).is_ok()
                && stream.write_all(b"\r\n").is_ok()
                && stream.flush().is_ok()
        };

        loop {
            if state.stop.load(Ordering::Acquire) {
                aborted = true;
                break;
            }
            let n = match reader.read(&mut read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    aborted = true;
                    break;
                }
            };
            if state.stop.load(Ordering::Acquire) {
                aborted = true;
                break;
            }
            total_bytes = total_bytes.saturating_add(n);
            if total_bytes > MAX_PROXY_RESPONSE_BODY_BYTES {
                aborted = true;
                break;
            }
            pending.extend_from_slice(&read_buf[..n]);

            let limit = pending.len().saturating_mul(2).max(256 * 1024);
            let (scrubbed, consumed) = scrub_streaming_prefix(&pending, &needles, limit);
            let scrubbed = Zeroizing::new(scrubbed);
            if consumed > 0 {
                if !scrubbed.is_empty() && !write_sse_chunk(&mut stream, &scrubbed) {
                    return;
                }
                pending.drain(..consumed);
                state
                    .last_activity_epoch
                    .store(now_epoch(), Ordering::Relaxed);
            }
        }

        if !aborted && !state.stop.load(Ordering::Acquire) {
            if !pending.is_empty() {
                let limit = pending.len().saturating_mul(2).max(256 * 1024);
                let scrubbed = Zeroizing::new(scrub_bytes(&pending, &needles, limit));
                if !write_sse_chunk(&mut stream, &scrubbed) {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n");
            let _ = stream.flush();
        }
        return;
    }

    let mut raw_body = Zeroizing::new(Vec::new());
    if response
        .body_mut()
        .as_reader()
        .take(MAX_PROXY_RESPONSE_BODY_BYTES as u64 + 1)
        .read_to_end(&mut raw_body)
        .is_err()
    {
        let _ =
            write_simple_json_response(&mut stream, 502, "failed reading upstream response body");
        return;
    }
    if state.stop.load(Ordering::Acquire) {
        let _ = write_simple_json_response(&mut stream, 503, "OpenPass loopback proxy stopped");
        return;
    }
    if raw_body.len() > MAX_PROXY_RESPONSE_BODY_BYTES {
        let _ = write_simple_json_response(
            &mut stream,
            502,
            "upstream response exceeded 16 MiB proxy limit",
        );
        return;
    }

    let scrubbed_body = scrub(&raw_body, MAX_PROXY_RESPONSE_BODY_BYTES);
    let body_bytes = scrubbed_body.as_bytes();
    let _ = write_http_response(&mut stream, status, &resp_headers, body_bytes);
    state
        .last_activity_epoch
        .store(now_epoch(), Ordering::Relaxed);
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
    too_large_status: u16,
    too_large_msg: &str,
) -> std::result::Result<Option<String>, (u16, String)> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((max_len as u64).saturating_add(1))
        .read_until(b'\n', &mut buf)
        .map_err(|_| (400, "failed reading HTTP request line".into()))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_len {
        return Err((too_large_status, too_large_msg.into()));
    }
    let text =
        String::from_utf8(buf).map_err(|_| (400, "HTTP header contains invalid UTF-8".into()))?;
    Ok(Some(text))
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_http_request<R: BufRead>(
    reader: &mut R,
) -> std::result::Result<ParsedHttpRequest, (u16, String)> {
    let Some(request_line) =
        read_bounded_line(reader, MAX_HEADER_BYTES, 431, "request headers too large")?
    else {
        return Err((400, "empty request".into()));
    };
    let parts: Vec<&str> = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace()
        .collect();
    if parts.len() < 3 {
        return Err((400, "malformed HTTP request line".into()));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();

    let mut headers = Vec::new();
    let mut header_bytes = request_line.len();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(header_bytes);
        let Some(line) = read_bounded_line(reader, remaining, 431, "request headers too large")?
        else {
            break;
        };
        header_bytes = header_bytes.saturating_add(line.len());
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return Err((400, "malformed HTTP header".into()));
        };
        let name = name.trim().to_string();
        let val = val.trim().to_string();
        if name.eq_ignore_ascii_case("content-length") {
            let len = val
                .parse::<usize>()
                .map_err(|_| (400, "invalid Content-Length header".into()))?;
            if len > MAX_PROXY_REQUEST_BODY_BYTES {
                return Err((413, "request body exceeds 16 MiB proxy limit".into()));
            }
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        headers.push((name, val));
    }

    let body = if is_chunked {
        read_chunked_body(reader)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|_| (400, "truncated HTTP request body".into()))?;
        buf
    } else {
        Vec::new()
    };

    Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> std::result::Result<Vec<u8>, (u16, String)> {
    const MAX_CHUNK_LINE_BYTES: usize = 256;
    let mut out = Vec::new();
    loop {
        let Some(size_line) = read_bounded_line(
            reader,
            MAX_CHUNK_LINE_BYTES,
            400,
            "chunk size header line too large",
        )?
        else {
            return Err((400, "unexpected EOF in chunked body".into()));
        };
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(size_hex, 16).map_err(|_| (400, "invalid chunk size".into()))?;
        if chunk_len == 0 {
            let _ = read_bounded_line(reader, MAX_CHUNK_LINE_BYTES, 400, "chunk trailer too large");
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_PROXY_REQUEST_BODY_BYTES {
            return Err((
                413,
                "chunked request body exceeds 16 MiB proxy limit".into(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|_| (400, "truncated chunk data".into()))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|_| (400, "missing chunk CRLF".into()))?;
    }
    Ok(out)
}

fn authorize_proxy_request(headers: &[(String, String)], target: &str, expected: &str) -> bool {
    for (name, val) in headers {
        if name.eq_ignore_ascii_case("authorization") {
            let candidate = val
                .strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
                .unwrap_or(val.as_str())
                .trim();
            if ct_eq(candidate.as_bytes(), expected.as_bytes()) {
                return true;
            }
        } else if (name.eq_ignore_ascii_case("x-api-key")
            || name.eq_ignore_ascii_case("x-openpass-proxy-token"))
            && ct_eq(val.trim().as_bytes(), expected.as_bytes())
        {
            return true;
        }
    }
    if let Ok(parsed) = Url::parse(&format!("http://localhost{target}")) {
        for (k, v) in parsed.query_pairs() {
            if k == "openpass_proxy_token" && ct_eq(v.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    false
}

fn strip_proxy_token_query(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_string();
    };
    let kept: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| k != "openpass_proxy_token")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        return path.to_string();
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in kept {
        ser.append_pair(&k, &v);
    }
    format!("{path}?{}", ser.finish())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_simple_json_response(
    stream: &mut TcpStream,
    status: u16,
    message: &str,
) -> std::io::Result<()> {
    let body = serde_json::json!({ "error": message }).to_string();
    let headers = vec![("content-type".to_string(), "application/json".to_string())];
    write_http_response(stream, status, &headers, body.as_bytes())
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let reason = status_reason(status);
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

fn random_hex(n_bytes: usize) -> String {
    let mut raw = vec![0u8; n_bytes];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let mut out = String::with_capacity(n_bytes * 2);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(dead_code)]
fn _idle_deadline_check_helper(_start: Instant) {}
