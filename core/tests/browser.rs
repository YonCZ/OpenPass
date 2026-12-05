use std::collections::BTreeSet;

use openpass_core::browser::{
    BrowserCandidateSet, MAX_BROWSER_CANDIDATES, candidates, normalize_https_origin, selected_login,
};
use openpass_core::error::{Error, Result};
use openpass_core::model::{SecretKind, VaultPayload, VaultRecord};
use openpass_core::records::{Authorization, VaultRecords};
use uuid::Uuid;
use zeroize::Zeroize;

struct TestAuthorization {
    expires_at: u64,
    denied: BTreeSet<Uuid>,
}

impl Authorization for TestAuthorization {
    fn authorize(&self, _project: &str, _name: &str, _now: u64) -> Result<()> {
        Ok(())
    }

    fn authorize_record(&self, record: &VaultRecord, now: u64) -> Result<()> {
        if self.denied.contains(&record.id) {
            return Err(Error::RecordDenied);
        }
        if now >= self.expires_at {
            return Err(Error::GrantExpired);
        }
        Ok(())
    }
}

fn records(entries: Vec<VaultRecord>) -> VaultRecords {
    let mut payload = VaultPayload::new(Uuid::from_bytes([1; 16]));
    payload.records = entries;
    VaultRecords::from_payload(payload, Uuid::from_bytes([2; 16])).unwrap()
}

fn login(name: &str, url: &str, id: u8) -> VaultRecord {
    let mut record = VaultRecord::new(
        "browser".into(),
        name.into(),
        SecretKind::Login,
        "fixture-password-not-a-real-secret".into(),
        Uuid::from_bytes([2; 16]),
        1,
    )
    .unwrap();
    record.id = Uuid::from_bytes([id; 16]);
    record.url = Some(url.into());
    record.username = Some(format!("user-{id}@example.test"));
    record
}

fn authorization() -> TestAuthorization {
    TestAuthorization {
        expires_at: 200,
        denied: BTreeSet::new(),
    }
}

fn listed(records: &VaultRecords, origin: &str) -> BrowserCandidateSet {
    candidates(records, origin, &authorization(), 100).unwrap()
}

#[test]
fn origin_normalization_is_exact_and_rejects_ambiguity() {
    assert_eq!(
        normalize_https_origin("https://Example.COM:443/some/path?query=yes#fragment").unwrap(),
        "https://example.com"
    );
    assert_eq!(
        normalize_https_origin("https://example.com:444/login").unwrap(),
        "https://example.com:444"
    );
    for invalid in [
        "http://example.com",
        "https://user@example.com",
        "https://user:password@example.com",
        "https://example.com.",
        "https://exa\u{308}mple.com",
        "https://%65xample.com",
        "https:///missing-host",
        "not a URL",
        "",
    ] {
        assert!(
            normalize_https_origin(invalid).is_err(),
            "accepted {invalid}"
        );
    }
}

#[test]
fn candidates_match_only_live_exact_grants_and_redact_values() {
    let mut wanted = login("Wanted", "https://example.com:443/login", 1);
    wanted.value = openpass_core::model::VaultRecord::new(
        "browser".into(),
        "temporary".into(),
        SecretKind::Login,
        "candidate-secret-canary".into(),
        Uuid::from_bytes([2; 16]),
        1,
    )
    .unwrap()
    .value;
    let entries = vec![
        wanted.clone(),
        login("Other path", "https://example.com/another/path", 2),
        login("Prefix attack", "https://example.com.evil.test/login", 3),
        login("Suffix attack", "https://evilexample.com/login", 4),
        login("HTTP", "http://example.com/login", 5),
        login("Credentials", "https://user@example.com/login", 6),
        login("Custom port", "https://example.com:444/login", 7),
        login("Trailing dot", "https://example.com./login", 8),
        login("Unicode", "https://ex\u{308}ample.com/login", 9),
    ];
    let vault = records(entries);
    let result = listed(&vault, "https://EXAMPLE.com/different/path");
    assert_eq!(result.origin, "https://example.com");
    assert_eq!(
        result
            .candidates
            .iter()
            .map(|candidate| candidate.id)
            .collect::<Vec<_>>(),
        vec![wanted.id, Uuid::from_bytes([2; 16])]
    );
    assert_eq!(result.candidates[0].username, "user-1@example.test");
    let debug = format!("{result:?}");
    assert!(!debug.contains("candidate-secret-canary"));
}

#[test]
fn deleted_non_login_expired_and_ungranted_records_are_not_candidates() {
    let mut deleted = login("Deleted", "https://example.com", 1);
    deleted.deleted = true;
    deleted.value.zeroize();
    let mut note = login("Note", "https://example.com", 2);
    note.kind = SecretKind::Note;
    let active = login("Active", "https://example.com", 3);
    let vault = records(vec![deleted, note, active.clone()]);
    let listed = candidates(&vault, "https://example.com", &authorization(), 100).unwrap();
    assert_eq!(listed.candidates.len(), 1);
    let expired = candidates(&vault, "https://example.com", &authorization(), 200).unwrap();
    assert!(expired.candidates.is_empty());
    let denied = TestAuthorization {
        expires_at: 200,
        denied: BTreeSet::from([active.id]),
    };
    assert!(
        candidates(&vault, "https://example.com", &denied, 100)
            .unwrap()
            .candidates
            .is_empty()
    );
}

#[test]
fn selected_login_rechecks_origin_kind_grant_and_candidate_membership() {
    let record = login("Selected", "https://example.com/login", 7);
    let id = record.id;
    let vault = records(vec![record]);
    let ids = BTreeSet::from([id]);
    let selected = selected_login(
        &vault,
        &ids,
        id,
        "https://example.com/ignored/path",
        &authorization(),
        100,
    )
    .unwrap();
    assert_eq!(selected.value(), "fixture-password-not-a-real-secret");
    assert!(
        selected_login(
            &vault,
            &BTreeSet::new(),
            id,
            "https://example.com",
            &authorization(),
            100
        )
        .is_err()
    );
    assert!(
        selected_login(
            &vault,
            &BTreeSet::from([Uuid::from_bytes([99; 16])]),
            id,
            "https://example.com",
            &authorization(),
            100
        )
        .is_err()
    );
    assert!(
        selected_login(
            &vault,
            &ids,
            id,
            "https://other.example.com",
            &authorization(),
            100
        )
        .is_err()
    );
    assert!(
        selected_login(
            &vault,
            &ids,
            id,
            "https://example.com",
            &authorization(),
            200
        )
        .is_err()
    );

    let mut changed = login("Selected", "https://attacker.example", 7);
    changed.kind = SecretKind::Note;
    let changed = records(vec![changed]);
    assert!(
        selected_login(
            &changed,
            &ids,
            id,
            "https://example.com",
            &authorization(),
            100
        )
        .is_err()
    );
}

#[test]
fn candidates_enforce_count_and_metadata_limits() {
    let many = (0..=MAX_BROWSER_CANDIDATES)
        .map(|index| {
            login(
                &format!("Login {index}"),
                "https://example.com",
                index as u8 + 1,
            )
        })
        .collect();
    assert!(matches!(
        candidates(&records(many), "https://example.com", &authorization(), 100),
        Err(Error::LimitExceeded)
    ));

    let oversized = login(&"n".repeat(1_025), "https://example.com", 1);
    assert!(matches!(
        candidates(
            &records(vec![oversized]),
            "https://example.com",
            &authorization(),
            100
        ),
        Err(Error::LimitExceeded)
    ));
}
