use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::error::{Error, Result};
use crate::model::{Conflict, ConflictReason, VaultPayload, VaultRecord, canonical_record_bytes};

pub fn merge_payloads(local: &VaultPayload, remote: &VaultPayload) -> Result<VaultPayload> {
    if local.vault_id != remote.vault_id {
        return Err(Error::VaultIdMismatch);
    }
    let mut local_records = index_records(local)?;
    let mut remote_records = index_records(remote)?;
    let ids = local_records
        .keys()
        .chain(remote_records.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    let mut records = BTreeMap::new();
    let mut new_conflicts = Vec::new();
    for id in ids {
        match (local_records.remove(&id), remote_records.remove(&id)) {
            (Some(left), Some(right)) => {
                let (winner, mut conflicts) = merge_record_pair(left, right)?;
                records.insert(winner.id, winner);
                new_conflicts.append(&mut conflicts);
            }
            (Some(record), None) | (None, Some(record)) => {
                records.insert(record.id, record);
            }
            (None, None) => {}
        }
    }
    resolve_name_collisions(&mut records, &mut new_conflicts)?;
    let mut conflicts = local
        .conflicts
        .iter()
        .chain(remote.conflicts.iter())
        .cloned()
        .collect::<Vec<_>>();
    conflicts.append(&mut new_conflicts);
    let conflicts = canonicalize_conflicts(conflicts)?;
    let revision = local
        .revision
        .max(remote.revision)
        .checked_add(1)
        .ok_or(Error::LimitExceeded)?;
    let mut records = records.into_values().collect::<Vec<_>>();
    records.sort_by_key(|record| record.id);
    Ok(VaultPayload {
        vault_id: local.vault_id,
        records,
        conflicts,
        revision,
    })
}

fn index_records(payload: &VaultPayload) -> Result<BTreeMap<Uuid, VaultRecord>> {
    let mut records = BTreeMap::new();
    for record in &payload.records {
        if records.insert(record.id, record.clone()).is_some() {
            return Err(Error::Malformed);
        }
    }
    Ok(records)
}

fn merge_record_pair(
    left: VaultRecord,
    right: VaultRecord,
) -> Result<(VaultRecord, Vec<Conflict>)> {
    let merged_vclock = merge_vclocks(&left.vclock, &right.vclock);
    if left.deleted || right.deleted {
        let mut winner = if left.deleted && right.deleted {
            choose_record(left, right)?.0
        } else if left.deleted {
            left
        } else {
            right
        };
        winner.vclock = merged_vclock;
        return Ok((winner, Vec::new()));
    }
    match compare_vclocks(&left.vclock, &right.vclock) {
        VclockOrder::Equal if left == right => Ok((left, Vec::new())),
        VclockOrder::Equal | VclockOrder::Concurrent => {
            let (mut winner, loser) = choose_record(left, right)?;
            let record_id = winner.id;
            winner.vclock = merged_vclock;
            Ok((
                winner,
                vec![Conflict {
                    record_id,
                    reason: ConflictReason::ConcurrentEdit,
                    competing_record: loser,
                }],
            ))
        }
        VclockOrder::Dominates => Ok((left, Vec::new())),
        VclockOrder::Dominated => Ok((right, Vec::new())),
    }
}

fn choose_record(left: VaultRecord, right: VaultRecord) -> Result<(VaultRecord, VaultRecord)> {
    let left_bytes = canonical_record_bytes(&left)?;
    let right_bytes = canonical_record_bytes(&right)?;
    let left_wins = left.modified > right.modified
        || (left.modified == right.modified && left_bytes.as_slice() <= right_bytes.as_slice());
    Ok(if left_wins {
        (left, right)
    } else {
        (right, left)
    })
}

fn resolve_name_collisions(
    records: &mut BTreeMap<Uuid, VaultRecord>,
    conflicts: &mut Vec<Conflict>,
) -> Result<()> {
    let mut groups = BTreeMap::<(String, String), Vec<Uuid>>::new();
    for record in records.values() {
        if !record.deleted {
            groups
                .entry((record.project.clone(), record.name.clone()))
                .or_default()
                .push(record.id);
        }
    }
    for ids in groups.into_values() {
        if ids.len() < 2 {
            continue;
        }
        let mut ranked = ids
            .into_iter()
            .map(|id| {
                let record = records.get(&id).cloned().ok_or(Error::Malformed)?;
                let bytes = canonical_record_bytes(&record)?;
                Ok((record.modified, record.id, bytes, record))
            })
            .collect::<Result<Vec<_>>>()?;
        ranked.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then(left.1.cmp(&right.1))
                .then(left.2.as_slice().cmp(right.2.as_slice()))
        });
        let winner_id = ranked[0].1;
        for (_, _, _, loser) in ranked.into_iter().skip(1) {
            records.remove(&loser.id);
            conflicts.push(Conflict {
                record_id: winner_id,
                reason: ConflictReason::NameCollision,
                competing_record: loser,
            });
        }
    }
    Ok(())
}

fn canonicalize_conflicts(conflicts: Vec<Conflict>) -> Result<Vec<Conflict>> {
    let mut keyed = conflicts
        .into_iter()
        .map(|conflict| {
            let bytes = canonical_record_bytes(&conflict.competing_record)?;
            Ok((conflict.record_id, conflict.reason, bytes, conflict))
        })
        .collect::<Result<Vec<_>>>()?;
    keyed.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then(left.1.cmp(&right.1))
            .then(left.2.as_slice().cmp(right.2.as_slice()))
    });
    keyed.dedup_by(|left, right| {
        left.0 == right.0 && left.1 == right.1 && left.2.as_slice() == right.2.as_slice()
    });
    Ok(keyed.into_iter().map(|entry| entry.3).collect())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VclockOrder {
    Equal,
    Dominates,
    Dominated,
    Concurrent,
}

fn compare_vclocks(left: &BTreeMap<Uuid, u64>, right: &BTreeMap<Uuid, u64>) -> VclockOrder {
    let mut left_greater = false;
    let mut right_greater = false;
    let keys = left.keys().chain(right.keys()).collect::<BTreeSet<_>>();
    for key in keys {
        let left_value = left.get(key).copied().unwrap_or(0);
        let right_value = right.get(key).copied().unwrap_or(0);
        match left_value.cmp(&right_value) {
            Ordering::Greater => left_greater = true,
            Ordering::Less => right_greater = true,
            Ordering::Equal => {}
        }
    }
    match (left_greater, right_greater) {
        (false, false) => VclockOrder::Equal,
        (true, false) => VclockOrder::Dominates,
        (false, true) => VclockOrder::Dominated,
        (true, true) => VclockOrder::Concurrent,
    }
}

fn merge_vclocks(left: &BTreeMap<Uuid, u64>, right: &BTreeMap<Uuid, u64>) -> BTreeMap<Uuid, u64> {
    let mut merged = left.clone();
    for (device, counter) in right {
        merged
            .entry(*device)
            .and_modify(|value| *value = (*value).max(*counter))
            .or_insert(*counter);
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SecretKind, VaultRecord};

    const DEVICE_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const DEVICE_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn record(
        id: &str,
        name: &str,
        value: &str,
        vclock: &[(&str, u64)],
        modified: u64,
        deleted: bool,
    ) -> VaultRecord {
        let device = Uuid::parse_str(vclock[0].0).unwrap();
        let mut record = VaultRecord::new(
            "acme".into(),
            name.into(),
            SecretKind::Env,
            value.into(),
            device,
            modified,
        )
        .unwrap();
        record.id = Uuid::parse_str(id).unwrap();
        record.vclock = vclock
            .iter()
            .map(|(device, counter)| (Uuid::parse_str(device).unwrap(), *counter))
            .collect();
        record.deleted = deleted;
        record
    }

    fn payload(records: Vec<VaultRecord>) -> VaultPayload {
        let mut payload =
            VaultPayload::new(Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap());
        payload.records = records;
        payload.revision = 1;
        payload
    }

    fn record_id() -> &'static str {
        "22222222-2222-4222-8222-222222222222"
    }

    #[test]
    fn newer_version_wins() {
        let old = payload(vec![record(
            record_id(),
            "TOKEN",
            "old",
            &[(DEVICE_A, 1)],
            1,
            false,
        )]);
        let new = payload(vec![record(
            record_id(),
            "TOKEN",
            "new",
            &[(DEVICE_A, 2)],
            2,
            false,
        )]);
        assert_eq!(
            merge_payloads(&old, &new).unwrap().records[0].value(),
            "new"
        );
        assert_eq!(
            merge_payloads(&new, &old).unwrap().records[0].value(),
            "new"
        );
    }

    #[test]
    fn concurrent_edit_preserves_loser_and_is_commutative() {
        let left = payload(vec![record(
            record_id(),
            "TOKEN",
            "left",
            &[(DEVICE_A, 1)],
            2,
            false,
        )]);
        let right = payload(vec![record(
            record_id(),
            "TOKEN",
            "right",
            &[(DEVICE_B, 1)],
            3,
            false,
        )]);
        let merged = merge_payloads(&left, &right).unwrap();
        assert_eq!(merged, merge_payloads(&right, &left).unwrap());
        assert_eq!(merged.records.len(), 1);
        assert_eq!(merged.records[0].value(), "right");
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.conflicts[0].reason, ConflictReason::ConcurrentEdit);
        assert_eq!(merged.conflicts[0].competing_record.value(), "left");
        assert_eq!(merged.conflicts[0].record_id, merged.records[0].id);
        assert_eq!(
            merged.records[0]
                .vclock
                .get(&Uuid::parse_str(DEVICE_A).unwrap()),
            Some(&1)
        );
        assert_eq!(
            merged.records[0]
                .vclock
                .get(&Uuid::parse_str(DEVICE_B).unwrap()),
            Some(&1)
        );
    }

    #[test]
    fn tombstone_never_resurrects() {
        let live = payload(vec![record(
            record_id(),
            "TOKEN",
            "live",
            &[(DEVICE_A, 2)],
            2,
            false,
        )]);
        let deleted = payload(vec![record(
            record_id(),
            "TOKEN",
            "gone",
            &[(DEVICE_A, 1)],
            1,
            true,
        )]);
        let merged = merge_payloads(&live, &deleted).unwrap();
        assert!(merged.records[0].deleted);
        assert_eq!(merged.conflicts.len(), 0);
        assert_eq!(merged, merge_payloads(&deleted, &live).unwrap());
    }

    #[test]
    fn name_collision_keeps_conflict_copy() {
        let first = payload(vec![record(
            "22222222-2222-4222-8222-222222222221",
            "TOKEN",
            "first",
            &[(DEVICE_A, 1)],
            2,
            false,
        )]);
        let second = payload(vec![record(
            "22222222-2222-4222-8222-222222222222",
            "TOKEN",
            "second",
            &[(DEVICE_A, 1)],
            1,
            false,
        )]);
        let merged = merge_payloads(&first, &second).unwrap();
        assert_eq!(merged.records.len(), 1);
        assert_eq!(merged.records[0].value(), "first");
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.conflicts[0].reason, ConflictReason::NameCollision);
        assert_eq!(merged.conflicts[0].competing_record.value(), "second");
        assert_eq!(merged, merge_payloads(&second, &first).unwrap());
    }

    #[test]
    fn deleted_record_does_not_collide_by_name() {
        let live = payload(vec![record(
            "22222222-2222-4222-8222-222222222221",
            "TOKEN",
            "live",
            &[(DEVICE_A, 1)],
            1,
            false,
        )]);
        let deleted = payload(vec![record(
            "22222222-2222-4222-8222-222222222222",
            "TOKEN",
            "gone",
            &[(DEVICE_A, 1)],
            1,
            true,
        )]);
        let merged = merge_payloads(&live, &deleted).unwrap();
        assert_eq!(merged.records.len(), 2);
        assert_eq!(merged.conflicts.len(), 0);
    }

    #[test]
    fn existing_conflicts_are_preserved_and_deduplicated() {
        let base = payload(vec![record(
            record_id(),
            "TOKEN",
            "one",
            &[(DEVICE_A, 1)],
            1,
            false,
        )]);
        let mut left = base.clone();
        let mut right = base;
        let competing = record(
            "33333333-3333-4333-8333-333333333333",
            "OTHER",
            "conflict",
            &[(DEVICE_B, 1)],
            1,
            false,
        );
        let conflict = Conflict {
            record_id: Uuid::parse_str(record_id()).unwrap(),
            reason: ConflictReason::ConcurrentEdit,
            competing_record: competing,
        };
        left.conflicts.push(conflict.clone());
        right.conflicts.push(conflict);
        let merged = merge_payloads(&left, &right).unwrap();
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.revision, 2);
    }

    #[test]
    fn rejects_mismatched_vault_ids() {
        let left = payload(Vec::new());
        let mut right = payload(Vec::new());
        right.vault_id = Uuid::new_v4();
        assert!(matches!(
            merge_payloads(&left, &right),
            Err(Error::VaultIdMismatch)
        ));
    }
}
