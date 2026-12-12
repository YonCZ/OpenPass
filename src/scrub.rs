use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

pub const REDACTED: &str = "[REDACTED]";

/// Scrubs all provided secrets (and common encodings: raw, JSON-escaped,
/// percent-encoded, and Base64 variants) from `input`, returning a UTF-8 string
/// bounded to `max_bytes`.
pub fn scrub_text(input: &[u8], secrets: &[&str], max_bytes: usize) -> String {
    scrub_with_exact(input, secrets, &[], max_bytes)
}

pub(crate) fn scrub_with_exact(
    input: &[u8],
    secrets: &[&str],
    exact: &[&str],
    max_bytes: usize,
) -> String {
    let mut needles: Vec<Vec<u8>> = exact
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec())
        .collect();
    for &secret in secrets {
        // Skip empty or tiny (< 4 byte) values to avoid corrupting normal output
        if secret.len() < 4 {
            continue;
        }
        push_secret_variants(secret, &mut needles);

        if secret.contains('\n') {
            for line in secret.lines() {
                let line = line.trim();
                if line.len() < 16 || line == secret || is_pem_boundary(line) {
                    continue;
                }
                push_secret_variants(line, &mut needles);
            }
        }
    }

    // Longest first so full headers ("Bearer <secret>") are replaced before bare "<secret>"
    needles.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    needles.dedup();

    let scrubbed = scrub_bytes(input, &needles, max_bytes);
    String::from_utf8_lossy(&scrubbed).into_owned()
}

fn push_secret_variants(secret: &str, needles: &mut Vec<Vec<u8>>) {
    needles.push(secret.as_bytes().to_vec());

    // JSON-escaped form (e.g. if secret contains quotes/backslashes/slashes)
    if let Ok(json_quoted) = serde_json::to_string(secret) {
        let inner = &json_quoted[1..json_quoted.len() - 1];
        if inner != secret {
            needles.push(inner.as_bytes().to_vec());
        }
    }

    // Percent-encoded form
    let form: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
    if form != secret {
        needles.push(form.into_bytes());
    }
    let pct_upper = percent_encode_all_special(secret, true);
    if pct_upper != secret {
        needles.push(pct_upper.into_bytes());
    }
    let pct_lower = percent_encode_all_special(secret, false);
    if pct_lower != secret {
        needles.push(pct_lower.into_bytes());
    }

    // Base64 variants (catches Basic auth / base64 exfil / encoded echoes)
    for encoded in [
        STANDARD.encode(secret.as_bytes()),
        STANDARD_NO_PAD.encode(secret.as_bytes()),
        URL_SAFE.encode(secret.as_bytes()),
        URL_SAFE_NO_PAD.encode(secret.as_bytes()),
    ] {
        if encoded.len() >= 6 {
            needles.push(encoded.into_bytes());
        }
    }
}

fn is_pem_boundary(line: &str) -> bool {
    line.starts_with("-----BEGIN ") || line.starts_with("-----END ")
}

fn scrub_bytes(input: &[u8], needles: &[Vec<u8>], max_bytes: usize) -> Vec<u8> {
    if needles.is_empty() {
        return input[..input.len().min(max_bytes)].to_vec();
    }
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut rest = input;
    while !rest.is_empty() && out.len() < max_bytes {
        let mut best: Option<(usize, usize)> = None;
        for needle in needles {
            if let Some(pos) = find_subslice(rest, needle) {
                match best {
                    Some((bp, bl)) if bp < pos || (bp == pos && bl >= needle.len()) => {}
                    _ => best = Some((pos, needle.len())),
                }
            }
        }
        match best {
            Some((pos, len)) => {
                let take = pos.min(max_bytes - out.len());
                out.extend_from_slice(&rest[..take]);
                if out.len() >= max_bytes {
                    break;
                }
                let rtake = REDACTED.len().min(max_bytes - out.len());
                out.extend_from_slice(&REDACTED.as_bytes()[..rtake]);
                rest = &rest[pos + len..];
            }
            None => {
                let take = rest.len().min(max_bytes - out.len());
                out.extend_from_slice(&rest[..take]);
                break;
            }
        }
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn percent_encode_all_special(input: &str, upper: bool) -> String {
    let hex: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_raw_json_percent_and_base64() {
        let secret = "cf_live_token+123/abc=";
        let b64 = STANDARD.encode(secret.as_bytes());
        let pct = "cf_live_token%2B123%2Fabc%3D";
        let text = format!("raw={secret} b64={b64} pct={pct} ok=yes");
        let out = scrub_text(text.as_bytes(), &[secret], 4096);
        assert_eq!(out, "raw=[REDACTED] b64=[REDACTED] pct=[REDACTED] ok=yes");
    }

    #[test]
    fn prefers_longer_match_first() {
        let secret = "super_secret_12345";
        let header = format!("Bearer {secret}");
        let body = format!("echoed: {header}");
        let out = scrub_text(body.as_bytes(), &[secret, &header], 4096);
        assert_eq!(out, "echoed: [REDACTED]");
    }

    const SSH_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDummyKeyBodyLineThatIsLongEnough1234567890abcdef
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn scrubs_individual_multiline_key_body_lines() {
        let body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
        let out = scrub_text(format!("leak: {body}").as_bytes(), &[SSH_KEY], 4096);
        assert_eq!(out, "leak: [REDACTED]");
    }

    #[test]
    fn scrubs_base64_and_percent_encodings_of_key_lines() {
        let body = "QyNTUxOQAAACDummyKeyBodyLineThatIsLongEnough1234567890abcdef";
        let b64 = STANDARD.encode(body.as_bytes());
        let pct = percent_encode_all_special(body, true);
        let text = format!("b64={b64} pct={pct}");
        let out = scrub_text(text.as_bytes(), &[SSH_KEY], 8192);
        assert!(!out.contains(&b64));
        assert!(!out.contains(&pct));
        assert!(out.contains("b64=[REDACTED]"));
        assert!(out.contains("pct=[REDACTED]"));
    }

    #[test]
    fn keeps_pem_boundaries_readable_when_body_is_absent() {
        let text = "-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----";
        let out = scrub_text(text.as_bytes(), &[SSH_KEY], 4096);
        assert_eq!(out, text);
    }

    #[test]
    fn multiline_secret_still_scrubs_the_full_block() {
        let out = scrub_text(format!("dump:\n{SSH_KEY}").as_bytes(), &[SSH_KEY], 8192);
        assert!(!out.contains("b3BlbnNzaC1rZXktdjEAAAAA"));
        assert_eq!(out, "dump:\n[REDACTED]");
    }
}
