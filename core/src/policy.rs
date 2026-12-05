use crate::error::{Error, Result};
use crate::model::VaultRecord;

pub const REDACTED: &str = "[REDACTED]";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    project: String,
    key: String,
    expires_at: u64,
}

impl Grant {
    pub fn new(
        project: impl Into<String>,
        key: impl Into<String>,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Self> {
        let project = project.into();
        let key = key.into();
        if project.is_empty() || key.is_empty() || ttl_secs == 0 {
            return Err(Error::InvalidRecord);
        }
        let expires_at = now.checked_add(ttl_secs).ok_or(Error::LimitExceeded)?;
        Ok(Self {
            project,
            key,
            expires_at,
        })
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Policy {
    grants: Vec<Grant>,
}

impl Policy {
    pub fn new() -> Self {
        Self { grants: Vec::new() }
    }

    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    pub fn grant(
        &mut self,
        project: impl Into<String>,
        key: impl Into<String>,
        ttl_secs: u64,
        now: u64,
    ) -> Result<()> {
        let grant = Grant::new(project, key, ttl_secs, now)?;
        self.grants.push(grant);
        Ok(())
    }

    pub fn add_grant(&mut self, grant: Grant) {
        self.grants.push(grant);
    }

    pub fn revoke(&mut self, project: &str, key: &str) -> bool {
        let before = self.grants.len();
        self.grants
            .retain(|grant| grant.project != project || grant.key != key);
        self.grants.len() != before
    }

    pub fn authorize(&self, project: &str, key: &str, now: u64) -> Result<()> {
        let mut saw_project = false;
        let mut saw_expired_key = false;
        for grant in &self.grants {
            if grant.project != project {
                continue;
            }
            saw_project = true;
            if grant.key != key {
                continue;
            }
            if grant.is_expired(now) {
                saw_expired_key = true;
            } else {
                return Ok(());
            }
        }
        if saw_expired_key {
            Err(Error::GrantExpired)
        } else if !saw_project {
            Err(Error::ProjectDenied)
        } else {
            Err(Error::RecordDenied)
        }
    }

    pub fn authorize_record(&self, record: &VaultRecord, now: u64) -> Result<()> {
        self.authorize(&record.project, &record.name, now)
    }
}

pub fn scrub_secret(input: &str, secret: &str) -> String {
    scrub_secrets(input, &[secret])
}

pub fn scrub_secrets(input: &str, secrets: &[&str]) -> String {
    let mut secrets = secrets
        .iter()
        .copied()
        .filter(|secret| !secret.is_empty())
        .collect::<Vec<_>>();
    secrets.sort_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
    secrets.dedup();
    if secrets.is_empty() {
        return input.to_owned();
    }
    let mut output = String::with_capacity(input.len());
    let mut remaining = input;
    loop {
        let mut best: Option<(usize, usize)> = None;
        for secret in &secrets {
            let Some(index) = remaining.find(secret) else {
                continue;
            };
            match best {
                Some((best_index, best_len))
                    if best_index < index || (best_index == index && best_len >= secret.len()) => {}
                _ => best = Some((index, secret.len())),
            }
        }
        let Some((index, length)) = best else {
            output.push_str(remaining);
            break;
        };
        output.push_str(&remaining[..index]);
        output.push_str(REDACTED);
        remaining = &remaining[index + length..];
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SecretKind, VaultRecord};
    use uuid::Uuid;

    fn record() -> VaultRecord {
        VaultRecord::new(
            "acme".into(),
            "DATABASE_URL".into(),
            SecretKind::Env,
            "postgres://localhost/acme".into(),
            Uuid::new_v4(),
            1,
        )
        .unwrap()
    }

    #[test]
    fn grants_match_exactly_and_expire() {
        let mut policy = Policy::new();
        let grant = Grant::new("acme", "DATABASE_URL", 60, 100).unwrap();
        assert_eq!(grant.expires_at(), 160);
        policy.add_grant(grant);
        assert!(policy.authorize("acme", "DATABASE_URL", 159).is_ok());
        assert!(matches!(
            policy.authorize("acme", "DATABASE_URL", 160),
            Err(Error::GrantExpired)
        ));
        assert!(matches!(
            policy.authorize("acme", "OTHER", 100),
            Err(Error::RecordDenied)
        ));
        assert!(matches!(
            policy.authorize("other", "DATABASE_URL", 100),
            Err(Error::ProjectDenied)
        ));
        assert!(matches!(
            policy.authorize("Acme", "DATABASE_URL", 100),
            Err(Error::ProjectDenied)
        ));
        assert!(policy.authorize_record(&record(), 100).is_ok());
    }

    #[test]
    fn rejects_empty_or_zero_ttl_grants() {
        assert!(Grant::new("", "key", 1, 0).is_err());
        assert!(Grant::new("acme", "", 1, 0).is_err());
        assert!(Grant::new("acme", "key", 0, 0).is_err());
        assert!(Grant::new("acme", "key", u64::MAX, 1).is_err());
        assert!(Grant::new("acme", "key", 1, 0).is_ok());
    }

    #[test]
    fn revoke_removes_only_exact_grants() {
        let mut policy = Policy::new();
        policy.grant("acme", "TOKEN", 60, 0).unwrap();
        policy.grant("acme", "OTHER", 60, 0).unwrap();
        assert!(!policy.revoke("acme", "TOKEN2"));
        assert!(policy.revoke("acme", "TOKEN"));
        assert!(matches!(
            policy.authorize("acme", "TOKEN", 1),
            Err(Error::RecordDenied)
        ));
        assert!(policy.authorize("acme", "OTHER", 1).is_ok());
    }

    #[test]
    fn scrubs_echoed_secrets_and_errors() {
        let body =
            r#"{"authorization":"Bearer super-secret-token","error":"bad super-secret-token"}"#;
        let scrubbed = scrub_secret(body, "super-secret-token");
        assert!(!scrubbed.contains("super-secret-token"));
        assert_eq!(scrubbed.matches(REDACTED).count(), 2);

        let error = "request failed: super-secret-token rejected";
        assert_eq!(
            scrub_secret(error, "super-secret-token"),
            "request failed: [REDACTED] rejected"
        );
    }

    #[test]
    fn empty_secret_is_ignored() {
        let input = "abc";
        assert_eq!(scrub_secret(input, ""), "abc");
        assert_eq!(scrub_secret("", "secret"), "");
        assert_eq!(scrub_secrets(input, &["", ""]), "abc");
    }

    #[test]
    fn overlapping_secrets_scrub_the_longest_match() {
        let scrubbed = scrub_secrets("xxabcdefyyabc", &["abc", "abcdef"]);
        assert_eq!(scrubbed, "xx[REDACTED]yy[REDACTED]");
        assert!(!scrubbed.contains("abcdef"));
        assert!(!scrubbed.contains("abc"));
    }
}
