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
    let needles = build_scrub_needles(secrets, exact);
    let scrubbed = scrub_bytes(input, &needles, max_bytes);
    String::from_utf8_lossy(&scrubbed).into_owned()
}

/// Scrubs the safe streaming prefix of `buf` in a single left-to-right pass, returning
/// `(scrubbed_chunk, consumed_raw_bytes)`.
///
/// - Normal text with no trailing needle prefix flushes immediately (`consumed == buf.len()`).
/// - Trailing proper prefixes of any needle (including multiline secrets with a `>= 16`-byte
///   first line followed by short lines) are left untouched in `buf[consumed..]`.
/// - Repeating overlapping matches (e.g. secret `"aaaa"` on `"aaaaaaaa..."`) are redacted
///   progressively in linear time without stalling the stream or growing `buf` unboundedly.
pub(crate) fn scrub_streaming_prefix(
    buf: &[u8],
    needles: &[Vec<u8>],
    max_bytes: usize,
) -> (Vec<u8>, usize) {
    let hold_back = longest_needle_prefix_suffix(buf, needles);
    let safe_end = trim_incomplete_utf8_tail(&buf[..buf.len().saturating_sub(hold_back)]);
    if safe_end == 0 {
        return (Vec::new(), 0);
    }
    if needles.is_empty() {
        let take = safe_end.min(max_bytes);
        return (buf[..take].to_vec(), take);
    }

    let mut out = Vec::with_capacity(safe_end.min(max_bytes));
    let mut i = 0usize;
    while i < safe_end {
        let mut matched_len = None;
        for needle in needles {
            if i + needle.len() <= buf.len() && &buf[i..i + needle.len()] == needle.as_slice() {
                matched_len = Some(needle.len());
                break;
            }
        }
        if let Some(len) = matched_len {
            if i + len > safe_end {
                // Match extends into the retained suffix zone; stop here so the suffix
                // remains intact and can match a longer needle on the next read.
                break;
            }
            let remaining = max_bytes.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            let r = REDACTED.as_bytes();
            out.extend_from_slice(&r[..r.len().min(remaining)]);
            i += len;
        } else {
            if out.len() >= max_bytes {
                break;
            }
            out.push(buf[i]);
            i += 1;
        }
    }
    (out, i)
}

/// Returns the prefix length of `bytes` excluding any incomplete trailing UTF-8 sequence
/// (at most 3 bytes) so streaming flushes do not split multi-byte UTF-8 characters.
fn trim_incomplete_utf8_tail(bytes: &[u8]) -> usize {
    let len = bytes.len();
    for back in 1..=3.min(len) {
        let b = bytes[len - back];
        if b & 0x80 == 0 {
            return len;
        }
        if b & 0xC0 != 0x80 {
            let expected = if b & 0xE0 == 0xC0 {
                2
            } else if b & 0xF0 == 0xE0 {
                3
            } else if b & 0xF8 == 0xF0 {
                4
            } else {
                return len;
            };
            return if back < expected { len - back } else { len };
        }
    }
    len
}

/// Returns the longest suffix length of `buf` that is a proper prefix of any needle
/// in `needles`. Used by streaming scrubbers so normal chunks flush with zero delay while
/// partial single-line, multiline, or encoded secrets are always held back until completed.
fn longest_needle_prefix_suffix(buf: &[u8], needles: &[Vec<u8>]) -> usize {
    let mut best = 0usize;
    for needle in needles {
        if needle.len() <= best + 1 || buf.is_empty() {
            continue;
        }
        let max_k = (needle.len() - 1).min(buf.len());
        let search_start = buf.len() - max_k;
        let search_end = buf.len() - best;
        let first = needle[0];
        for pos in search_start..search_end {
            if buf[pos] == first && needle.starts_with(&buf[pos..]) {
                best = buf.len() - pos;
                break;
            }
        }
    }
    best
}

pub(crate) fn build_scrub_needles(secrets: &[&str], exact: &[&str]) -> Vec<Vec<u8>> {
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
    needles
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

pub(crate) fn scrub_bytes(input: &[u8], needles: &[Vec<u8>], max_bytes: usize) -> Vec<u8> {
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

    #[test]
    fn streaming_scrub_handles_repeating_overlapping_matches_without_stalling() {
        let needles = build_scrub_needles(&["aaaa"], &[]);
        let input = vec![b'a'; 100];
        let (out, consumed) = scrub_streaming_prefix(&input, &needles, 4096);
        // Must consume almost the entire buffer in one linear pass (leaving only a tiny < 2*4 tail)
        assert!(
            consumed >= 92,
            "streaming scrub stalled on repeating matches: consumed={consumed}"
        );
        let retained = input.len() - consumed;
        assert!(retained <= 7, "retained tail too large: {retained}");
        let out_str = String::from_utf8(out).unwrap();
        assert!(!out_str.contains("aaaa"));
        assert!(out_str.contains("[REDACTED]"));
    }
}
