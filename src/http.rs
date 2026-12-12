use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{OpenPassError, Result};
use crate::presets::normalize_origin;
use crate::scrub::scrub_with_exact;
use crate::vault::CredentialEntry;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const GLOBAL_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequestInput {
    /// Either a relative path (`/client/v4/zones`) when the credential has one origin,
    /// or a full HTTPS URL (`https://api.cloudflare.com/client/v4/zones`) whose origin
    /// must match one of the credential's allowed origins.
    pub url_or_path: String,
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponseOutput {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub truncated: bool,
}

/// Executes an HTTPS request on behalf of an agent using a stored credential entry.
/// Injects configured auth headers/query params, blocks redirects, and scrubs all secrets from output.
pub fn execute_credential_http(
    entry: &CredentialEntry,
    req: &HttpRequestInput,
    extra_secrets_to_scrub: &[Zeroizing<String>],
) -> Result<HttpResponseOutput> {
    if entry.origins.is_empty() {
        return Err(OpenPassError::OriginNotAllowed(format!(
            "credential '{}' has no configured HTTPS origins",
            entry.name
        )));
    }
    let resolved_url = resolve_and_check_url(&entry.origins, &req.url_or_path)?;
    execute_http_inner(
        &resolved_url,
        &req.method,
        &entry.headers,
        &entry.query_params,
        &req.headers,
        req.body.as_deref(),
        entry.secret.as_str(),
        extra_secrets_to_scrub,
    )
}

/// Executes a one-time HTTPS request using a temporary secret (never saved to vault).
pub fn execute_one_time_http(
    origin: &str,
    auth_headers: &BTreeMap<String, String>,
    auth_query_params: &BTreeMap<String, String>,
    secret: &str,
    req: &HttpRequestInput,
    extra_secrets_to_scrub: &[Zeroizing<String>],
) -> Result<HttpResponseOutput> {
    let norm_origin = normalize_origin(origin)?;
    let resolved_url = resolve_and_check_url(&[norm_origin], &req.url_or_path)?;
    execute_http_inner(
        &resolved_url,
        &req.method,
        auth_headers,
        auth_query_params,
        &req.headers,
        req.body.as_deref(),
        secret,
        extra_secrets_to_scrub,
    )
}

pub fn resolve_and_check_url(allowed_origins: &[String], url_or_path: &str) -> Result<String> {
    let trimmed = url_or_path.trim();
    if trimmed.is_empty() || trimmed.len() > 16 * 1024 {
        return Err(OpenPassError::InvalidArgument(
            "empty or oversized URL".into(),
        ));
    }

    let full_url = if trimmed.starts_with('/') {
        if trimmed.starts_with("//") {
            return Err(OpenPassError::InvalidArgument(
                "protocol-relative URLs are not allowed".into(),
            ));
        }
        if allowed_origins.len() != 1 {
            return Err(OpenPassError::InvalidArgument(
                "credential has multiple origins; pass a full https:// URL".into(),
            ));
        }
        format!("{}{}", allowed_origins[0], trimmed)
    } else {
        trimmed.to_string()
    };

    let parsed = Url::parse(&full_url)
        .map_err(|_| OpenPassError::InvalidArgument(format!("invalid URL '{trimmed}'")))?;
    if parsed.scheme() != "https" {
        return Err(OpenPassError::OriginNotAllowed(
            "only https:// requests are allowed".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OpenPassError::InvalidArgument(
            "URL must not contain userinfo".into(),
        ));
    }
    let host = match parsed.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        _ => {
            return Err(OpenPassError::OriginNotAllowed(
                "IP address URLs are not allowed".into(),
            ));
        }
    };
    let req_origin = match parsed.port() {
        Some(p) => format!("https://{host}:{p}"),
        None => format!("https://{host}"),
    };

    if !allowed_origins
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&req_origin))
    {
        return Err(OpenPassError::OriginNotAllowed(format!(
            "origin '{req_origin}' is not in allowed origins {:?}",
            allowed_origins
        )));
    }
    Ok(parsed.to_string())
}

/// Applies configured auth query-parameter templates (e.g. `key={{secret}}`) to
/// an already origin-validated URL, overriding any caller-supplied param with the
/// same name while preserving all other query parameters.
pub fn apply_query_params(
    resolved_url: &str,
    credential_query_params: &BTreeMap<String, String>,
    secret: &str,
) -> Result<(Zeroizing<String>, Vec<Zeroizing<String>>)> {
    if credential_query_params.is_empty() {
        return Ok((Zeroizing::new(resolved_url.to_string()), Vec::new()));
    }
    let mut parsed = Url::parse(resolved_url)
        .map_err(|_| OpenPassError::InvalidArgument("invalid URL".into()))?;
    let existing: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| !credential_query_params.contains_key(k.as_ref()))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let mut injected_values = Vec::with_capacity(credential_query_params.len());
    {
        let mut pairs = parsed.query_pairs_mut();
        pairs.clear();
        for (k, v) in existing {
            pairs.append_pair(&k, &v);
        }
        for (k, template) in credential_query_params {
            let rendered = Zeroizing::new(template.replace("{{secret}}", secret));
            if rendered.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(OpenPassError::InvalidArgument(format!(
                    "query_param '{k}' contains invalid control characters"
                )));
            }
            pairs.append_pair(k, rendered.as_str());
            let encoded: String =
                url::form_urlencoded::byte_serialize(rendered.as_bytes()).collect();
            if encoded != *rendered {
                injected_values.push(Zeroizing::new(encoded));
            }
            injected_values.push(rendered);
        }
    }
    Ok((Zeroizing::new(parsed.into()), injected_values))
}

#[allow(clippy::too_many_arguments)]
fn execute_http_inner(
    full_url: &str,
    method: &str,
    credential_headers: &BTreeMap<String, String>,
    credential_query_params: &BTreeMap<String, String>,
    caller_headers: &BTreeMap<String, String>,
    body: Option<&str>,
    secret: &str,
    extra_secrets_to_scrub: &[Zeroizing<String>],
) -> Result<HttpResponseOutput> {
    let method_upper = method.trim().to_ascii_uppercase();
    if !matches!(
        method_upper.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
    ) {
        return Err(OpenPassError::InvalidArgument(format!(
            "unsupported HTTP method '{method}'"
        )));
    }

    if let Some(b) = body
        && b.len() > MAX_REQUEST_BODY_BYTES
    {
        return Err(OpenPassError::InvalidArgument(
            "request body exceeds 2 MiB limit".into(),
        ));
    }

    let (final_url, injected_query_values) =
        apply_query_params(full_url, credential_query_params, secret)?;

    // Track injected header names (lowercase) so caller cannot override them
    let mut injected_names = Vec::new();
    let mut injected_values: Vec<Zeroizing<String>> = Vec::new();

    let mut builder = ureq::http::Request::builder()
        .method(method_upper.as_str())
        .uri(final_url.as_str());

    for (name, template) in credential_headers {
        let rendered = Zeroizing::new(template.replace("{{secret}}", secret));
        if rendered.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(OpenPassError::InvalidArgument(format!(
                "header '{name}' contains invalid control characters"
            )));
        }
        builder = builder.header(name.as_str(), rendered.as_str());
        injected_names.push(name.to_ascii_lowercase());
        injected_values.push(rendered);
    }

    for (name, value) in caller_headers {
        let lower = name.to_ascii_lowercase();
        if injected_names.contains(&lower) || lower == "host" || lower == "content-length" {
            continue;
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(OpenPassError::InvalidArgument(format!(
                "invalid header value for '{name}'"
            )));
        }
        builder = builder.header(name.as_str(), value.as_str());
    }

    // Build scrub list: primary secret + rendered headers/query params + all other vault secrets
    let mut scrub_pool: Vec<&str> = Vec::new();
    scrub_pool.push(secret);
    for v in &injected_values {
        scrub_pool.push(v.as_str());
    }
    let exact: Vec<_> = injected_query_values
        .iter()
        .map(|value| value.as_str())
        .collect();
    scrub_pool.extend(exact.iter().copied());
    for s in extra_secrets_to_scrub {
        scrub_pool.push(s.as_str());
    }

    let scrub = |input: &[u8], max| scrub_with_exact(input, &scrub_pool, &exact, max);
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .proxy(None)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(GLOBAL_TIMEOUT))
        .max_response_header_size(MAX_RESPONSE_HEADER_BYTES)
        .build();
    let agent = ureq::Agent::new_with_config(config);

    // Avoid sending `Content-Length: 0` on bodiless GET/HEAD/DELETE requests
    // (some strict APIs like Figma reject GET requests that carry Content-Length: 0).
    let mut response =
        if body.is_none() && matches!(method_upper.as_str(), "GET" | "HEAD" | "DELETE") {
            let wire_req = builder
                .body(())
                .map_err(|_| OpenPassError::Http("failed to construct HTTP request".into()))?;
            agent.run(wire_req)
        } else {
            let wire_req = builder
                .body(body.unwrap_or("").as_bytes().to_vec())
                .map_err(|_| OpenPassError::Http("failed to construct HTTP request".into()))?;
            agent.run(wire_req)
        }
        .map_err(|err| {
            let scrubbed_err = scrub(err.to_string().as_bytes(), 512);
            OpenPassError::Http(scrubbed_err)
        })?;

    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        return Err(OpenPassError::RedirectRefused(status));
    }

    // Collect safe, scrubbed response headers (strip cookies/auth/location)
    let mut resp_headers = BTreeMap::new();
    for (name, val) in response.headers() {
        let key = name.as_str().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "set-cookie" | "authorization" | "proxy-authorization" | "location"
        ) {
            continue;
        }
        let scrubbed_val = scrub(val.as_bytes(), 2048);
        resp_headers.insert(key, scrubbed_val);
    }

    let mut raw_body = Zeroizing::new(Vec::new());
    response
        .body_mut()
        .as_reader()
        .take(MAX_RESPONSE_BODY_BYTES as u64 + 1)
        .read_to_end(&mut raw_body)
        .map_err(|_| OpenPassError::Http("failed to read response body".into()))?;

    let truncated = raw_body.len() > MAX_RESPONSE_BODY_BYTES;
    let body = scrub(&raw_body, MAX_RESPONSE_BODY_BYTES);

    Ok(HttpResponseOutput {
        status,
        headers: resp_headers,
        body,
        truncated,
    })
}
