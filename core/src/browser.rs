use std::collections::BTreeSet;

use url::{Host, Url};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::model::{SecretKind, VaultRecord};
use crate::records::{Authorization, VaultRecords};

pub const MAX_BROWSER_ORIGIN_BYTES: usize = 2_048;
pub const MAX_BROWSER_CANDIDATES: usize = 64;
pub const MAX_BROWSER_METADATA_BYTES: usize = 1_024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserCandidate {
    pub id: Uuid,
    pub name: String,
    pub username: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserCandidateSet {
    pub origin: String,
    pub candidates: Vec<BrowserCandidate>,
}

pub fn normalize_https_origin(input: &str) -> Result<String> {
    if input.is_empty() || input.len() > MAX_BROWSER_ORIGIN_BYTES {
        return Err(Error::InvalidOrigin);
    }
    let parsed = Url::parse(input).map_err(|_| Error::InvalidOrigin)?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidOrigin);
    }
    let scheme_end = input.find("://").ok_or(Error::InvalidOrigin)? + 3;
    let authority = input[scheme_end..]
        .split(['/', '?', '#'])
        .next()
        .ok_or(Error::InvalidOrigin)?;
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('%')
        || !authority.is_ascii()
    {
        return Err(Error::InvalidOrigin);
    }
    let raw_host = authority_host(authority)?;
    if raw_host.is_empty() || raw_host.ends_with('.') {
        return Err(Error::InvalidOrigin);
    }
    let host = match parsed.host().ok_or(Error::InvalidOrigin)? {
        Host::Domain(domain) => {
            if domain.is_empty() || domain.ends_with('.') || !domain.is_ascii() {
                return Err(Error::InvalidOrigin);
            }
            domain.to_owned()
        }
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => format!("[{address}]"),
    };
    let mut origin = format!("https://{host}");
    if let Some(port) = parsed.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    if origin.len() > MAX_BROWSER_ORIGIN_BYTES {
        return Err(Error::LimitExceeded);
    }
    Ok(origin)
}

pub fn candidates(
    records: &VaultRecords,
    origin: &str,
    policy: &dyn Authorization,
    now: u64,
) -> Result<BrowserCandidateSet> {
    let origin = normalize_https_origin(origin)?;
    let mut candidates = Vec::new();
    for record in &records.payload().records {
        if record.deleted || record.kind != SecretKind::Login {
            continue;
        }
        let Some(url) = record.url.as_deref() else {
            continue;
        };
        let Ok(record_origin) = normalize_https_origin(url) else {
            continue;
        };
        if record_origin != origin || policy.authorize_record(record, now).is_err() {
            continue;
        }
        if record.name.len() > MAX_BROWSER_METADATA_BYTES
            || record.username.as_deref().unwrap_or_default().len() > MAX_BROWSER_METADATA_BYTES
        {
            return Err(Error::LimitExceeded);
        }
        candidates.push(BrowserCandidate {
            id: record.id,
            name: record.name.clone(),
            username: record.username.clone().unwrap_or_default(),
        });
        if candidates.len() > MAX_BROWSER_CANDIDATES {
            return Err(Error::LimitExceeded);
        }
    }
    candidates.sort_by_key(|left| left.id);
    Ok(BrowserCandidateSet { origin, candidates })
}

pub fn selected_login<'a>(
    records: &'a VaultRecords,
    candidate_ids: &BTreeSet<Uuid>,
    record_id: Uuid,
    origin: &str,
    policy: &dyn Authorization,
    now: u64,
) -> Result<&'a VaultRecord> {
    if candidate_ids.len() > MAX_BROWSER_CANDIDATES
        || candidate_ids.is_empty()
        || !candidate_ids.contains(&record_id)
    {
        return Err(Error::RecordDenied);
    }
    let origin = normalize_https_origin(origin)?;
    let record = records.get_by_id(record_id, policy, now)?;
    if record.kind != SecretKind::Login {
        return Err(Error::RecordDenied);
    }
    let record_origin = record
        .url
        .as_deref()
        .ok_or(Error::RecordDenied)
        .and_then(normalize_https_origin)?;
    if record_origin != origin {
        return Err(Error::RecordDenied);
    }
    Ok(record)
}

fn authority_host(authority: &str) -> Result<&str> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed.find(']').ok_or(Error::InvalidOrigin)?;
        let suffix = &bracketed[end + 1..];
        if !suffix.is_empty() && (!suffix.starts_with(':') || suffix[1..].contains(':')) {
            return Err(Error::InvalidOrigin);
        }
        return Ok(&authority[..end + 2]);
    }
    let mut pieces = authority.split(':');
    let host = pieces.next().unwrap_or_default();
    if pieces.next().is_some_and(|port| port.contains(':')) || authority.matches(':').count() > 1 {
        return Err(Error::InvalidOrigin);
    }
    Ok(host)
}
