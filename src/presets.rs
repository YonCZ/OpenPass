use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{OpenPassError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicePreset {
    pub id: String,
    pub label: String,
    pub description: String,
    pub origins: Vec<String>,
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub query_params: BTreeMap<String, String>,
    pub env_var: Option<String>,
    pub allowed_clis: Vec<String>,
    pub origin_hint: Option<String>,
}

/// Built-in presets for common developer services. Every field can be overridden
/// when saving a credential, and `"custom"` supports any HTTPS API or CLI.
pub fn builtin_presets() -> Vec<ServicePreset> {
    vec![
        ServicePreset {
            id: "cloudflare".into(),
            label: "Cloudflare".into(),
            description: "Cloudflare API & Wrangler CLI (Workers, Pages, DNS, R2, D1, KV)".into(),
            origins: vec!["https://api.cloudflare.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("CLOUDFLARE_API_TOKEN".into()),
            allowed_clis: vec!["wrangler".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "supabase-project".into(),
            label: "Supabase Project".into(),
            description: "Supabase project REST/Auth/Storage/Functions API (pass your project URL as origin, e.g. https://<ref>.supabase.co)".into(),
            origins: vec![],
            headers: BTreeMap::from([
                ("apikey".into(), "{{secret}}".into()),
                ("Authorization".into(), "Bearer {{secret}}".into()),
            ]),
            query_params: BTreeMap::new(),
            env_var: Some("SUPABASE_SERVICE_ROLE_KEY".into()),
            allowed_clis: vec![],
            origin_hint: Some("https://<project-ref>.supabase.co".into()),
        },
        ServicePreset {
            id: "supabase-account".into(),
            label: "Supabase Account (Management API & CLI)".into(),
            description: "Supabase Management API & Supabase CLI (projects, DB, migrations, edge functions)".into(),
            origins: vec!["https://api.supabase.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("SUPABASE_ACCESS_TOKEN".into()),
            allowed_clis: vec!["supabase".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "github".into(),
            label: "GitHub".into(),
            description: "GitHub REST/GraphQL API & gh CLI".into(),
            origins: vec!["https://api.github.com".into()],
            headers: BTreeMap::from([
                ("Authorization".into(), "Bearer {{secret}}".into()),
                ("Accept".into(), "application/vnd.github+json".into()),
                ("X-GitHub-Api-Version".into(), "2022-11-28".into()),
                ("User-Agent".into(), "openpass".into()),
            ]),
            query_params: BTreeMap::new(),
            env_var: Some("GH_TOKEN".into()),
            allowed_clis: vec!["gh".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "vercel".into(),
            label: "Vercel".into(),
            description: "Vercel REST API & vercel CLI".into(),
            origins: vec!["https://api.vercel.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("VERCEL_TOKEN".into()),
            allowed_clis: vec!["vercel".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "stripe".into(),
            label: "Stripe".into(),
            description: "Stripe API".into(),
            origins: vec!["https://api.stripe.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("STRIPE_API_KEY".into()),
            allowed_clis: vec!["stripe".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "openai".into(),
            label: "OpenAI".into(),
            description: "OpenAI API".into(),
            origins: vec!["https://api.openai.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("OPENAI_API_KEY".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "anthropic".into(),
            label: "Anthropic".into(),
            description: "Anthropic API".into(),
            origins: vec!["https://api.anthropic.com".into()],
            headers: BTreeMap::from([
                ("x-api-key".into(), "{{secret}}".into()),
                ("anthropic-version".into(), "2023-06-01".into()),
            ]),
            query_params: BTreeMap::new(),
            env_var: Some("ANTHROPIC_API_KEY".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "linear".into(),
            label: "Linear".into(),
            description: "Linear GraphQL API".into(),
            origins: vec!["https://api.linear.app".into()],
            headers: BTreeMap::from([("Authorization".into(), "{{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("LINEAR_API_KEY".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "resend".into(),
            label: "Resend".into(),
            description: "Resend Email API".into(),
            origins: vec!["https://api.resend.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("RESEND_API_KEY".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "fly".into(),
            label: "Fly.io".into(),
            description: "Fly Machines API & flyctl CLI".into(),
            origins: vec!["https://api.machines.dev".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("FLY_API_TOKEN".into()),
            allowed_clis: vec!["flyctl".into(), "fly".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "figma".into(),
            label: "Figma".into(),
            description: "Figma REST API".into(),
            origins: vec!["https://api.figma.com".into()],
            headers: BTreeMap::from([("X-Figma-Token".into(), "{{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("FIGMA_TOKEN".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "pixabay".into(),
            label: "Pixabay".into(),
            description: "Pixabay Search API (injects ?key={{secret}} query parameter)".into(),
            origins: vec!["https://pixabay.com".into()],
            headers: BTreeMap::new(),
            query_params: BTreeMap::from([("key".into(), "{{secret}}".into())]),
            env_var: Some("PIXABAY_API_KEY".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "unsplash".into(),
            label: "Unsplash".into(),
            description: "Unsplash Photos API".into(),
            origins: vec!["https://api.unsplash.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Client-ID {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("UNSPLASH_ACCESS_KEY".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "hetzner".into(),
            label: "Hetzner Cloud".into(),
            description: "Hetzner Cloud API & hcloud CLI".into(),
            origins: vec!["https://api.hetzner.cloud".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("HCLOUD_TOKEN".into()),
            allowed_clis: vec!["hcloud".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "slack".into(),
            label: "Slack".into(),
            description: "Slack Web API".into(),
            origins: vec!["https://slack.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("SLACK_BOT_TOKEN".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "discord".into(),
            label: "Discord".into(),
            description: "Discord Bot REST API".into(),
            origins: vec!["https://discord.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bot {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("DISCORD_BOT_TOKEN".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "postmark".into(),
            label: "Postmark".into(),
            description: "Postmark Email API".into(),
            origins: vec!["https://api.postmarkapp.com".into()],
            headers: BTreeMap::from([("X-Postmark-Server-Token".into(), "{{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("POSTMARK_SERVER_TOKEN".into()),
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "sentry".into(),
            label: "Sentry".into(),
            description: "Sentry REST API & sentry-cli".into(),
            origins: vec!["https://sentry.io".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: Some("SENTRY_AUTH_TOKEN".into()),
            allowed_clis: vec!["sentry-cli".into()],
            origin_hint: None,
        },
        ServicePreset {
            id: "ssh".into(),
            label: "SSH Private Key".into(),
            description: "SSH private key for remote command execution and file transfer with `openpass_ssh`, `openpass_ssh_upload`, and `openpass_ssh_download` (save an ssh object with host and user; optional known_hosts, pinned host_key, allowed_commands, and sudo_password). Not usable with `openpass_run`.".into(),
            origins: vec![],
            headers: BTreeMap::new(),
            query_params: BTreeMap::new(),
            env_var: None,
            allowed_clis: vec![],
            origin_hint: None,
        },
        ServicePreset {
            id: "custom".into(),
            label: "Custom HTTPS / CLI Service".into(),
            description: "Any custom HTTPS API origin, auth header or query_params template, and optional allowlisted CLI".into(),
            origins: vec![],
            headers: BTreeMap::from([("Authorization".into(), "Bearer {{secret}}".into())]),
            query_params: BTreeMap::new(),
            env_var: None,
            allowed_clis: vec![],
            origin_hint: Some("https://api.example.com".into()),
        },
    ]
}

pub fn find_preset(id: &str) -> Option<ServicePreset> {
    let lower = id.trim().to_ascii_lowercase();
    builtin_presets().into_iter().find(|p| p.id == lower)
}

/// Validates and normalizes an HTTPS origin (`https://host[:port]`).
/// Rejects HTTP, paths, query strings, userinfo, localhost, and raw IP literals.
pub fn normalize_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(OpenPassError::InvalidArgument(format!(
            "invalid origin '{raw}'"
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| OpenPassError::InvalidArgument(format!("invalid URL origin '{raw}'")))?;
    if parsed.scheme() != "https" {
        return Err(OpenPassError::InvalidArgument(format!(
            "origin must use https://: '{raw}'"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OpenPassError::InvalidArgument(
            "origin must not include credentials".into(),
        ));
    }
    if (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(OpenPassError::InvalidArgument(format!(
            "origin must be scheme + host[:port] only (no path/query): '{raw}'"
        )));
    }
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.to_ascii_lowercase(),
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => {
            return Err(OpenPassError::InvalidArgument(format!(
                "IP address origins are not allowed: '{raw}'"
            )));
        }
        None => {
            return Err(OpenPassError::InvalidArgument(format!(
                "origin missing host: '{raw}'"
            )));
        }
    };
    if host == "localhost" || host.ends_with(".localhost") || !host.contains('.') {
        return Err(OpenPassError::InvalidArgument(format!(
            "local or non-FQDN origins are not allowed: '{raw}'"
        )));
    }
    match parsed.port() {
        Some(port) => Ok(format!("https://{host}:{port}")),
        None => Ok(format!("https://{host}")),
    }
}

/// Binaries that must never be allowlisted in `openpass_run` because they can
/// trivially print or exfiltrate arbitrary environment variables.
pub const FORBIDDEN_CLIS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "csh",
    "tcsh",
    "ksh",
    "env",
    "printenv",
    "set",
    "export",
    "xargs",
    "sudo",
    "su",
    "doas",
    "python",
    "python3",
    "ruby",
    "perl",
    "php",
    "node",
    "deno",
    "bun",
    "lua",
    "awk",
    "sed",
    "cat",
    "head",
    "tail",
    "tee",
    "echo",
    "printf",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "scp",
    "rsync",
    "osascript",
    "open",
    "pbcopy",
    "pbpaste",
];

pub fn validate_cli_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(OpenPassError::InvalidArgument(format!(
            "invalid CLI binary name '{name}'"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_CLIS.contains(&lower.as_str()) {
        return Err(OpenPassError::InvalidArgument(format!(
            "CLI '{trimmed}' is blocked from env injection because it can expose secrets"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_credential_name(name: &str) -> Result<String> {
    let normalized = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty()
        || normalized.chars().count() > 128
        || normalized.contains('\0')
        || normalized.chars().any(|c| c.is_control())
    {
        return Err(OpenPassError::InvalidArgument(format!(
            "credential name must be 1-128 characters with no control characters, got '{name}'"
        )));
    }
    Ok(normalized)
}

pub fn validate_env_var_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.as_bytes()[0].is_ascii_digit()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(OpenPassError::InvalidArgument(format!(
            "invalid env var name '{name}'"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_header_map(headers: &BTreeMap<String, String>) -> Result<()> {
    if headers.len() > 16 {
        return Err(OpenPassError::InvalidArgument(
            "too many headers (max 16)".into(),
        ));
    }
    for (k, v) in headers {
        if k.is_empty()
            || k.len() > 64
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(OpenPassError::InvalidArgument(format!(
                "invalid header name '{k}'"
            )));
        }
        if v.len() > 1024 || v.bytes().any(|b| !(b' '..=b'~').contains(&b)) {
            return Err(OpenPassError::InvalidArgument(format!(
                "invalid header template for '{k}'"
            )));
        }
    }
    Ok(())
}

pub fn validate_query_param_map(params: &BTreeMap<String, String>) -> Result<()> {
    if params.len() > 16 {
        return Err(OpenPassError::InvalidArgument(
            "too many query_params (max 16)".into(),
        ));
    }
    for (k, v) in params {
        if k.is_empty()
            || k.len() > 64
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(OpenPassError::InvalidArgument(format!(
                "invalid query_param name '{k}'"
            )));
        }
        if v.len() > 1024 || v.bytes().any(|b| !(b' '..=b'~').contains(&b)) {
            return Err(OpenPassError::InvalidArgument(format!(
                "invalid query_param template for '{k}'"
            )));
        }
    }
    Ok(())
}
