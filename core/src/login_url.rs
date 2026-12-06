use url::{Host, Url};

use crate::error::{Error, Result};

pub const MAX_LOGIN_URL_BYTES: usize = 2_048;
pub const MAX_LOGIN_USERNAME_BYTES: usize = 1_024;

pub fn normalize_https_url(input: &str) -> Result<String> {
    if input.is_empty() || input.len() > MAX_LOGIN_URL_BYTES {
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
    if origin.len() > MAX_LOGIN_URL_BYTES {
        return Err(Error::LimitExceeded);
    }
    Ok(origin)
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
