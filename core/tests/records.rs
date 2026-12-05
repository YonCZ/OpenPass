use openpass_core::error::Error;
use openpass_core::merge::merge_payloads;
use openpass_core::model::{Conflict, ConflictReason, SecretKind, VaultPayload, VaultRecord};
use openpass_core::policy::Policy;
use openpass_core::records::{ConflictResolution, RecordMetadata, VaultRecords};
use uuid::Uuid;

const VAULT: &str = "11111111-1111-4111-8111-111111111111";
const DEVICE_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const DEVICE_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const DEVICE_C: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

fn uuid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap()
}

fn policy() -> Policy {
    let mut policy = Policy::new();
    policy.grant("acme", "TOKEN", 10, 100).unwrap();
    policy.grant("acme", "OTHER", 10, 100).unwrap();
    policy.grant("other", "TOKEN", 10, 100).unwrap();
    policy
}

fn records() -> VaultRecords {
    VaultRecords::new(uuid(VAULT), uuid(DEVICE_A))
}

fn create(records: &mut VaultRecords, name: &str, value: &str) -> Uuid {
    records
        .create(
            "acme",
            name,
            SecretKind::ApiKey,
            value.to_owned(),
            &policy(),
            101,
        )
        .unwrap()
}

fn concurrent_records() -> VaultRecords {
    let mut base = records();
    let id = create(&mut base, "TOKEN", "base");
    let mut left = VaultRecords::from_payload(base.payload().clone(), uuid(DEVICE_A)).unwrap();
    let mut right = VaultRecords::from_payload(base.payload().clone(), uuid(DEVICE_B)).unwrap();
    left.update(id, 1, "left".to_owned(), &policy(), 102)
        .unwrap();
    right
        .update(id, 1, "right".to_owned(), &policy(), 103)
        .unwrap();
    left.merge(right.payload(), uuid(DEVICE_A)).unwrap()
}

fn assert_unchanged(records: &VaultRecords, before: &VaultPayload) {
    assert_eq!(records.payload(), before);
}

#[test]
fn accessors_and_random_creation_initialize_state() {
    let mut records = records();
    assert_eq!(records.vault_id(), uuid(VAULT));
    assert_eq!(records.device_id(), uuid(DEVICE_A));
    assert_eq!(records.revision(), 0);
    let first = create(&mut records, "TOKEN", "first");
    let second = records
        .set(
            "acme",
            "OTHER",
            SecretKind::Note,
            "second".to_owned(),
            &policy(),
            102,
        )
        .unwrap();
    assert_ne!(first, second);
    assert_eq!(records.revision(), 2);
    let record = records.get("acme", "TOKEN", &policy(), 103).unwrap();
    assert_eq!(record.value(), "first");
    assert_eq!(record.vclock.get(&uuid(DEVICE_A)), Some(&1));
    assert_eq!(record.modified, 101);
    let round_trip = VaultRecords::from_payload(records.into_payload(), uuid(DEVICE_B)).unwrap();
    assert_eq!(round_trip.device_id(), uuid(DEVICE_B));
    assert_eq!(round_trip.payload().records.len(), 2);
}

#[test]
fn duplicate_live_names_and_malformed_payloads_are_rejected() {
    let mut records = records();
    create(&mut records, "TOKEN", "first");
    let before = records.payload().clone();
    assert!(matches!(
        create_result(&mut records, "acme", "TOKEN", "second", 102),
        Err(Error::RecordAlreadyExists)
    ));
    assert_unchanged(&records, &before);
    let mut duplicate = before.clone();
    duplicate.records.push(before.records[0].clone());
    duplicate.records[1].id = Uuid::new_v4();
    assert!(matches!(
        VaultRecords::from_payload(duplicate, uuid(DEVICE_A)),
        Err(Error::Malformed)
    ));
    let mut duplicate_ids = before.clone();
    duplicate_ids.records.push(before.records[0].clone());
    assert!(matches!(
        VaultRecords::from_payload(duplicate_ids, uuid(DEVICE_A)),
        Err(Error::Malformed)
    ));
    let mut invalid = before;
    invalid.records[0].vclock.clear();
    assert!(VaultRecords::from_payload(invalid, uuid(DEVICE_A)).is_err());
}

fn create_result(
    records: &mut VaultRecords,
    project: &str,
    name: &str,
    value: &str,
    now: u64,
) -> Result<Uuid, Error> {
    records.create(
        project,
        name,
        SecretKind::ApiKey,
        value.to_owned(),
        &policy(),
        now,
    )
}

#[test]
fn get_requires_a_live_exact_grant_at_the_supplied_time() {
    let mut records = records();
    create(&mut records, "TOKEN", "secret");
    assert_eq!(
        records
            .get("acme", "TOKEN", &policy(), 109)
            .unwrap()
            .value(),
        "secret"
    );
    assert!(matches!(
        records.get("acme", "TOKEN", &policy(), 110),
        Err(Error::GrantExpired)
    ));
    assert!(matches!(
        records.get("Acme", "TOKEN", &policy(), 109),
        Err(Error::ProjectDenied)
    ));
    assert!(matches!(
        records.get("acme", "TOKEN2", &policy(), 109),
        Err(Error::RecordDenied)
    ));
    assert!(matches!(
        records.get("acme", "MISSING", &policy(), 109),
        Err(Error::RecordDenied)
    ));
}

#[test]
fn list_silently_filters_unauthorized_expired_deleted_and_other_projects() {
    let mut records = records();
    let token = create(&mut records, "TOKEN", "token");
    create(&mut records, "OTHER", "other");
    records
        .create(
            "other",
            "TOKEN",
            SecretKind::ApiKey,
            "project".to_owned(),
            &policy(),
            102,
        )
        .unwrap();
    records.delete(token, 3, &policy(), 103).unwrap();
    let mut token_only = Policy::new();
    token_only.grant("acme", "TOKEN", 10, 100).unwrap();
    let listed = records.list("acme", &token_only, 109);
    assert!(listed.is_empty());
    let listed = records.list("acme", &policy(), 109);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "OTHER");
    assert!(records.list("acme", &policy(), 110).is_empty());
    assert_eq!(records.list("acme", &token_only, 110).len(), 0);
}

#[test]
fn create_update_and_delete_advance_revision_and_clock_exactly_once() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "old");
    assert_eq!(records.revision(), 1);
    records
        .update(id, 1, "new".to_owned(), &policy(), 102)
        .unwrap();
    let record = records.get("acme", "TOKEN", &policy(), 103).unwrap();
    assert_eq!(record.value(), "new");
    assert_eq!(record.vclock.get(&uuid(DEVICE_A)), Some(&2));
    assert_eq!(record.modified, 102);
    assert_eq!(records.revision(), 2);
    records.delete(id, 2, &policy(), 104).unwrap();
    let record = &records.payload().records[0];
    assert!(record.deleted);
    assert_eq!(record.value(), "");
    assert_eq!(record.vclock.get(&uuid(DEVICE_A)), Some(&3));
    assert_eq!(record.modified, 104);
    assert_eq!(records.revision(), 3);
    assert!(matches!(
        records.get("acme", "TOKEN", &policy(), 105),
        Err(Error::RecordNotFound)
    ));
}

#[test]
fn metadata_create_and_update_include_notes_without_plaintext_debug_output() {
    let mut records = records();
    let id = records
        .create_with_metadata(
            "acme",
            "TOKEN",
            SecretKind::Login,
            "first secret".to_owned(),
            RecordMetadata {
                url: Some("https://example.com/login".to_owned()),
                username: Some("first@example.com".to_owned()),
                notes: "first notes".to_owned(),
            },
            &policy(),
            101,
        )
        .unwrap();
    let record = &records.payload().records[0];
    assert_eq!(record.url.as_deref(), Some("https://example.com/login"));
    assert_eq!(record.username.as_deref(), Some("first@example.com"));
    assert_eq!(record.notes, "first notes");

    records
        .update_with_metadata(
            id,
            1,
            "second secret".to_owned(),
            RecordMetadata {
                url: Some("https://other.example/login".to_owned()),
                username: None,
                notes: "second notes".to_owned(),
            },
            &policy(),
            102,
        )
        .unwrap();
    let record = &records.payload().records[0];
    assert_eq!(record.value(), "second secret");
    assert_eq!(record.url.as_deref(), Some("https://other.example/login"));
    assert_eq!(record.username, None);
    assert_eq!(record.notes, "second notes");

    records
        .update(id, 2, "third secret".to_owned(), &policy(), 103)
        .unwrap();
    let record = &records.payload().records[0];
    assert_eq!(record.url.as_deref(), Some("https://other.example/login"));
    assert_eq!(record.notes, "second notes");
    let debug = format!("{record:?}");
    assert!(!debug.contains("third secret"));
}

#[test]
fn full_clock_cannot_add_a_new_writer_without_mutation() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "secret");
    let mut payload = records.payload().clone();
    payload.records[0].vclock = (0..1_024).map(|_| (Uuid::new_v4(), 1)).collect();
    let mut records = VaultRecords::from_payload(payload, uuid(DEVICE_B)).unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        records.update(id, 1, "new".to_owned(), &policy(), 102),
        Err(Error::LimitExceeded)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn stale_updates_and_deletes_cannot_overwrite_newer_changes() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "old");
    records
        .update(id, 1, "new".to_owned(), &policy(), 102)
        .unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        records.update(id, 1, "stale".to_owned(), &policy(), 103),
        Err(Error::StaleRevision)
    ));
    assert_unchanged(&records, &before);
    assert!(matches!(
        records.delete(id, 1, &policy(), 103),
        Err(Error::StaleRevision)
    ));
    assert_unchanged(&records, &before);
    assert_eq!(
        records
            .get("acme", "TOKEN", &policy(), 103)
            .unwrap()
            .value(),
        "new"
    );
}

#[test]
fn repeated_deletion_and_failed_mutations_leave_all_state_unchanged() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "secret");
    records.delete(id, 1, &policy(), 102).unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        records.delete(id, 2, &policy(), 103),
        Err(Error::RecordDeleted)
    ));
    assert!(matches!(
        records.update(id, 2, "resurrect".to_owned(), &policy(), 103),
        Err(Error::RecordDeleted)
    ));
    assert!(matches!(
        records.update(Uuid::new_v4(), 2, "missing".to_owned(), &policy(), 103),
        Err(Error::RecordNotFound)
    ));
    assert!(matches!(
        create_result(&mut records, "acme", "TOKEN2", "denied", 110),
        Err(Error::RecordDenied)
    ));
    assert_unchanged(&records, &before);
    let debug = format!("{records:?}");
    assert!(!debug.contains("secret"));
    assert!(debug.contains("<redacted>"));
}

#[test]
fn expired_grants_block_every_mutation_without_changes() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "secret");
    let before = records.payload().clone();
    assert!(matches!(
        records.update(id, 1, "new".to_owned(), &policy(), 110),
        Err(Error::GrantExpired)
    ));
    assert!(matches!(
        records.delete(id, 1, &policy(), 110),
        Err(Error::GrantExpired)
    ));
    assert!(matches!(
        create_result(&mut records, "acme", "OTHER2", "new", 110),
        Err(Error::RecordDenied)
    ));
    assert!(matches!(
        records.create(
            "acme",
            "TOKEN",
            SecretKind::ApiKey,
            "new".to_owned(),
            &policy(),
            110,
        ),
        Err(Error::GrantExpired)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn revision_overflow_is_rejected_for_create_update_and_delete() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "secret");
    let mut payload = records.payload().clone();
    payload.revision = u64::MAX;
    let mut records = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        create_result(&mut records, "acme", "OTHER", "new", 102),
        Err(Error::LimitExceeded)
    ));
    assert!(matches!(
        records.update(id, u64::MAX, "new".to_owned(), &policy(), 102),
        Err(Error::LimitExceeded)
    ));
    assert!(matches!(
        records.delete(id, u64::MAX, &policy(), 102),
        Err(Error::LimitExceeded)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn counter_and_clock_capacity_overflow_are_rejected_without_mutation() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "secret");
    let mut payload = records.payload().clone();
    payload.records[0].vclock.insert(uuid(DEVICE_A), u64::MAX);
    let mut records = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        records.update(id, 1, "new".to_owned(), &policy(), 102),
        Err(Error::LimitExceeded)
    ));
    assert!(matches!(
        records.delete(id, 1, &policy(), 102),
        Err(Error::LimitExceeded)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn tombstones_are_scrubbed_when_adopted_and_never_resurrected() {
    let mut seed = records();
    create(&mut seed, "TOKEN", "secret");
    let mut payload = seed.payload().clone();
    payload.records[0].deleted = true;
    let adopted = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    assert_eq!(adopted.payload().records[0].value(), "");
    let mut records = records();
    create(&mut records, "TOKEN", "live");
    let mut tombstone = records.payload().clone();
    tombstone.records[0].deleted = true;
    tombstone.records[0].value = zeroize::Zeroizing::new("gone".to_owned());
    let merged = merge_payloads(records.payload(), &tombstone).unwrap();
    let merged = VaultRecords::from_payload(merged, uuid(DEVICE_B)).unwrap();
    assert!(merged.payload().records[0].deleted);
    assert_eq!(merged.payload().records[0].value(), "");
}

#[test]
fn merge_preserves_older_tombstones_and_concurrent_delete_wins() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "base");
    let mut editor = VaultRecords::from_payload(records.payload().clone(), uuid(DEVICE_A)).unwrap();
    let mut deleter =
        VaultRecords::from_payload(records.payload().clone(), uuid(DEVICE_B)).unwrap();
    editor
        .update(id, 1, "edit".to_owned(), &policy(), 105)
        .unwrap();
    deleter.delete(id, 1, &policy(), 102).unwrap();
    let merged = editor.merge(deleter.payload(), uuid(DEVICE_C)).unwrap();
    assert!(merged.payload().records[0].deleted);
    assert_eq!(merged.payload().records[0].value(), "");
    assert_eq!(merged.revision(), 3);
    assert!(merged.list("acme", &policy(), 106).is_empty());
    let mut older_tombstone = deleter.payload().clone();
    older_tombstone.records[0].vclock.clear();
    older_tombstone.records[0].vclock.insert(uuid(DEVICE_A), 1);
    older_tombstone.records[0].modified = 1;
    let merged = merge_payloads(editor.payload(), &older_tombstone).unwrap();
    assert!(merged.records[0].deleted);
    assert_eq!(merged.revision, 3);
}

#[test]
fn merge_rejects_mismatched_vaults_without_changing_either_side() {
    let records = records();
    let remote = VaultPayload::new(Uuid::new_v4());
    let before = records.payload().clone();
    assert!(matches!(
        records.merge(&remote, uuid(DEVICE_A)),
        Err(Error::VaultIdMismatch)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn conflict_resolution_requires_authorization_for_both_sides() {
    let mut records = records();
    let id = create(&mut records, "TOKEN", "current");
    let mut competing = records.payload().records[0].clone();
    competing.project = "denied".to_owned();
    competing.name = "TOKEN".to_owned();
    competing.value = zeroize::Zeroizing::new("competing".to_owned());
    let mut payload = records.payload().clone();
    payload.conflicts.push(Conflict {
        record_id: id,
        reason: ConflictReason::ConcurrentEdit,
        competing_record: competing,
    });
    let mut records = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        records.resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 102),
        Err(Error::ProjectDenied)
    ));
    assert_unchanged(&records, &before);
    assert!(matches!(
        records.resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 110),
        Err(Error::GrantExpired)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn competing_resolution_supersedes_both_clocks_and_rejects_repetition() {
    let mut records = concurrent_records();
    assert_eq!(records.revision(), 3);
    assert_eq!(records.payload().conflicts.len(), 1);
    let id = records.payload().records[0].id;
    let competing_value = records.payload().conflicts[0]
        .competing_record
        .value()
        .to_owned();
    let before_record = records.payload().records[0].clone();
    records
        .resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 104)
        .unwrap();
    assert_eq!(records.revision(), 4);
    assert!(records.payload().conflicts.is_empty());
    assert_eq!(records.payload().records.len(), 1);
    let resolved = &records.payload().records[0];
    assert_eq!(resolved.id, before_record.id);
    assert_eq!(resolved.value(), competing_value);
    assert_eq!(resolved.modified, 104);
    assert_eq!(resolved.vclock.get(&uuid(DEVICE_A)), Some(&3));
    assert_eq!(resolved.vclock.get(&uuid(DEVICE_B)), Some(&2));
    let before = records.payload().clone();
    assert!(matches!(
        records.resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 105),
        Err(Error::ConflictNotFound)
    ));
    assert!(matches!(
        records.resolve(
            id,
            ConflictReason::ConcurrentEdit,
            Uuid::new_v4(),
            &policy(),
            105,
        ),
        Err(Error::ConflictNotFound)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn resolution_overflow_is_transactional() {
    let records = concurrent_records();
    let id = records.payload().records[0].id;
    let mut payload = records.payload().clone();
    payload.revision = u64::MAX;
    let mut records = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        records.resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 104),
        Err(Error::LimitExceeded)
    ));
    assert_unchanged(&records, &before);

    let mut payload = before;
    payload.revision = 3;
    payload.records[0].vclock.insert(uuid(DEVICE_A), u64::MAX);
    let mut records = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    let before = records.payload().clone();
    assert!(matches!(
        records.resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 104),
        Err(Error::LimitExceeded)
    ));
    assert_unchanged(&records, &before);
}

#[test]
fn keeping_current_resolves_only_the_conflict_and_leaves_record_data_intact() {
    let mut records = concurrent_records();
    let id = records.payload().records[0].id;
    let current = records.payload().records[0].clone();
    records
        .resolve_conflict(
            id,
            ConflictReason::ConcurrentEdit,
            id,
            ConflictResolution::KeepCurrent,
            &policy(),
            104,
        )
        .unwrap();
    assert_eq!(records.payload().records[0], current);
    assert!(records.payload().conflicts.is_empty());
    assert_eq!(records.revision(), 4);
}

#[test]
fn name_collision_resolution_keeps_one_normalized_live_name() {
    let mut left = records();
    let mut right = VaultRecords::new(uuid(VAULT), uuid(DEVICE_B));
    left.create(
        "acme",
        "TOKEN",
        SecretKind::ApiKey,
        "left".to_owned(),
        &policy(),
        102,
    )
    .unwrap();
    right
        .create(
            "acme",
            "TOKEN",
            SecretKind::ApiKey,
            "right".to_owned(),
            &policy(),
            103,
        )
        .unwrap();
    let mut merged = left.merge(right.payload(), uuid(DEVICE_A)).unwrap();
    assert_eq!(merged.payload().records.len(), 1);
    assert_eq!(merged.payload().conflicts.len(), 1);
    assert_eq!(
        merged.payload().conflicts[0].reason,
        ConflictReason::NameCollision
    );
    let current_id = merged.payload().records[0].id;
    let competing_id = merged.payload().conflicts[0].competing_record.id;
    let expected = merged.payload().conflicts[0]
        .competing_record
        .value()
        .to_owned();
    merged
        .resolve(
            current_id,
            ConflictReason::NameCollision,
            competing_id,
            &policy(),
            104,
        )
        .unwrap();
    assert_eq!(merged.payload().records.len(), 1);
    assert_eq!(merged.payload().records[0].id, current_id);
    assert_eq!(merged.payload().records[0].name, "TOKEN");
    assert_eq!(merged.payload().records[0].value(), expected);
    assert!(merged.payload().conflicts.is_empty());
}

#[test]
fn resolve_cannot_resurrect_a_tombstone_or_use_a_deleted_competitor() {
    let mut seed = records();
    let id = create(&mut seed, "TOKEN", "secret");
    seed.delete(id, 1, &policy(), 102).unwrap();
    let mut competing = VaultRecord::new(
        "acme".to_owned(),
        "TOKEN".to_owned(),
        SecretKind::ApiKey,
        "resurrect".to_owned(),
        uuid(DEVICE_B),
        103,
    )
    .unwrap();
    competing.id = id;
    let mut payload = seed.payload().clone();
    payload.conflicts.push(Conflict {
        record_id: id,
        reason: ConflictReason::ConcurrentEdit,
        competing_record: competing.clone(),
    });
    let mut deleted_records = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    let before = deleted_records.payload().clone();
    assert!(matches!(
        deleted_records.resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 104),
        Err(Error::InvalidResolution)
    ));
    assert_unchanged(&deleted_records, &before);

    let mut live = records();
    let id = create(&mut live, "TOKEN", "live");
    competing.id = id;
    competing.deleted = true;
    let mut payload = live.payload().clone();
    payload.conflicts.push(Conflict {
        record_id: id,
        reason: ConflictReason::ConcurrentEdit,
        competing_record: competing,
    });
    let mut live = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    assert_eq!(live.payload().conflicts[0].competing_record.value(), "");
    let before = live.payload().clone();
    assert!(matches!(
        live.resolve(id, ConflictReason::ConcurrentEdit, id, &policy(), 104),
        Err(Error::InvalidResolution)
    ));
    assert_unchanged(&live, &before);
}

#[test]
fn tombstoned_winner_can_retain_but_not_restore_a_name_collision() {
    let mut left = records();
    let mut right = VaultRecords::new(uuid(VAULT), uuid(DEVICE_B));
    create(&mut left, "TOKEN", "left");
    create(&mut right, "TOKEN", "right");
    let merged = left.merge(right.payload(), uuid(DEVICE_A)).unwrap();
    let mut payload = merged.into_payload();
    payload.records[0].deleted = true;
    let mut records = VaultRecords::from_payload(payload, uuid(DEVICE_A)).unwrap();
    assert_eq!(records.payload().records[0].value(), "");
    assert_eq!(records.payload().conflicts.len(), 1);
    let current_id = records.payload().records[0].id;
    let competing_id = records.payload().conflicts[0].competing_record.id;
    let before = records.payload().clone();
    assert!(matches!(
        records.resolve(
            current_id,
            ConflictReason::NameCollision,
            competing_id,
            &policy(),
            104,
        ),
        Err(Error::InvalidResolution)
    ));
    assert_unchanged(&records, &before);
    records
        .resolve_conflict(
            current_id,
            ConflictReason::NameCollision,
            competing_id,
            ConflictResolution::KeepCurrent,
            &policy(),
            104,
        )
        .unwrap();
    assert!(records.payload().records[0].deleted);
    assert!(records.payload().conflicts.is_empty());
}

#[test]
fn ambiguous_duplicate_or_orphan_conflicts_are_rejected() {
    let mut records = concurrent_records();
    let mut payload = records.payload().clone();
    let conflict = payload.conflicts[0].clone();
    payload.conflicts.push(conflict.clone());
    assert!(matches!(
        VaultRecords::from_payload(payload, uuid(DEVICE_A)),
        Err(Error::Malformed)
    ));
    let mut payload = records.payload().clone();
    payload.conflicts[0].record_id = Uuid::new_v4();
    assert!(matches!(
        VaultRecords::from_payload(payload, uuid(DEVICE_A)),
        Err(Error::Malformed)
    ));
    let before = records.payload().clone();
    let id = records.payload().records[0].id;
    assert!(matches!(
        records.resolve(id, ConflictReason::NameCollision, id, &policy(), 104,),
        Err(Error::ConflictNotFound)
    ));
    assert_unchanged(&records, &before);
}
