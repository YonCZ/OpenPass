use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::error::{Error, Result};
use crate::merge::merge_payloads;
use crate::model::{
    ConflictReason, MAX_CONFLICTS, MAX_RECORDS, MAX_VCLOCK_ENTRIES, SecretKind, VaultPayload,
    VaultRecord,
};
use crate::policy::Policy;

pub trait Authorization {
    fn authorize(&self, project: &str, name: &str, now: u64) -> Result<()>;

    fn authorize_record(&self, record: &VaultRecord, now: u64) -> Result<()> {
        self.authorize(&record.project, &record.name, now)
    }
}

impl Authorization for Policy {
    fn authorize(&self, project: &str, name: &str, now: u64) -> Result<()> {
        Policy::authorize(self, project, name, now)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultRecords {
    payload: VaultPayload,
    device_id: Uuid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictResolution {
    KeepCurrent,
    UseCompeting,
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct RecordMetadata {
    pub url: Option<String>,
    pub username: Option<String>,
    pub notes: String,
}

impl VaultRecords {
    pub fn new(vault_id: Uuid, device_id: Uuid) -> Self {
        Self {
            payload: VaultPayload::new(vault_id),
            device_id,
        }
    }

    pub fn from_payload(mut payload: VaultPayload, device_id: Uuid) -> Result<Self> {
        validate_payload(&payload)?;
        scrub_tombstones(&mut payload);
        Ok(Self { payload, device_id })
    }

    pub fn payload(&self) -> &VaultPayload {
        &self.payload
    }

    pub fn into_payload(self) -> VaultPayload {
        self.payload
    }

    pub fn vault_id(&self) -> Uuid {
        self.payload.vault_id
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    pub fn revision(&self) -> u64 {
        self.payload.revision
    }

    pub fn get(
        &self,
        project: &str,
        name: &str,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<&VaultRecord> {
        policy.authorize(project, name, now)?;
        self.payload
            .records
            .iter()
            .find(|record| !record.deleted && record.project == project && record.name == name)
            .ok_or(Error::RecordNotFound)
    }

    pub fn get_by_id(
        &self,
        record_id: Uuid,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<&VaultRecord> {
        let record = self.record(record_id)?;
        if record.deleted {
            return Err(Error::RecordNotFound);
        }
        policy.authorize_record(record, now)?;
        Ok(record)
    }

    pub fn list<'a>(
        &'a self,
        project: &str,
        policy: &dyn Authorization,
        now: u64,
    ) -> Vec<&'a VaultRecord> {
        self.payload
            .records
            .iter()
            .filter(|record| {
                !record.deleted
                    && record.project == project
                    && policy.authorize_record(record, now).is_ok()
            })
            .collect()
    }

    pub fn try_list<'a>(
        &'a self,
        project: &str,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<Vec<&'a VaultRecord>> {
        let mut listed = Vec::new();
        for record in self
            .payload
            .records
            .iter()
            .filter(|record| !record.deleted && record.project == project)
        {
            match policy.authorize_record(record, now) {
                Ok(()) => listed.push(record),
                Err(Error::GrantExpired | Error::ProjectDenied | Error::RecordDenied) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(listed)
    }

    pub fn set(
        &mut self,
        project: &str,
        name: &str,
        kind: SecretKind,
        value: String,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<Uuid> {
        self.create(project, name, kind, value, policy, now)
    }

    pub fn create(
        &mut self,
        project: &str,
        name: &str,
        kind: SecretKind,
        value: String,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<Uuid> {
        self.create_with_metadata(
            project,
            name,
            kind,
            value,
            RecordMetadata::default(),
            policy,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_with_metadata(
        &mut self,
        project: &str,
        name: &str,
        kind: SecretKind,
        value: String,
        metadata: RecordMetadata,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<Uuid> {
        policy.authorize(project, name, now)?;
        if self.payload.records.len() >= MAX_RECORDS {
            return Err(Error::LimitExceeded);
        }
        if self
            .payload
            .records
            .iter()
            .any(|record| !record.deleted && record.project == project && record.name == name)
        {
            return Err(Error::RecordAlreadyExists);
        }
        validate_metadata(kind, &metadata)?;
        let revision = next_revision(self.payload.revision)?;
        let mut record = VaultRecord::new(
            project.to_owned(),
            name.to_owned(),
            kind,
            value,
            self.device_id,
            now,
        )?;
        record.url = metadata.url;
        record.username = metadata.username;
        record.set_notes(metadata.notes);
        let id = record.id;
        let mut staged = self.payload.clone();
        staged.records.push(record);
        staged.revision = revision;
        self.payload = staged;
        Ok(id)
    }

    pub fn update(
        &mut self,
        record_id: Uuid,
        base_revision: u64,
        value: String,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<()> {
        self.update_inner(record_id, base_revision, value, None, policy, now)
    }

    pub fn update_with_metadata(
        &mut self,
        record_id: Uuid,
        base_revision: u64,
        value: String,
        metadata: RecordMetadata,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<()> {
        self.update_inner(record_id, base_revision, value, Some(metadata), policy, now)
    }

    fn update_inner(
        &mut self,
        record_id: Uuid,
        base_revision: u64,
        value: String,
        metadata: Option<RecordMetadata>,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<()> {
        let current = self.record(record_id)?;
        policy.authorize_record(current, now)?;
        self.check_base(base_revision)?;
        if current.deleted {
            return Err(Error::RecordDeleted);
        }
        if let Some(metadata) = &metadata {
            validate_metadata(current.kind, metadata)?;
        }
        let revision = next_revision(self.payload.revision)?;
        let vclock = advance_vclock(&current.vclock, None, self.device_id)?;
        let mut staged = self.payload.clone();
        let record = staged_record_mut(&mut staged, record_id)?;
        record.set_value(value);
        if let Some(metadata) = metadata {
            record.url = metadata.url;
            record.username = metadata.username;
            record.set_notes(metadata.notes);
        }
        record.vclock = vclock;
        record.modified = now;
        staged.revision = revision;
        self.payload = staged;
        Ok(())
    }

    pub fn delete(
        &mut self,
        record_id: Uuid,
        base_revision: u64,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<()> {
        let current = self.record(record_id)?;
        policy.authorize_record(current, now)?;
        self.check_base(base_revision)?;
        if current.deleted {
            return Err(Error::RecordDeleted);
        }
        let revision = next_revision(self.payload.revision)?;
        let vclock = advance_vclock(&current.vclock, None, self.device_id)?;
        let mut staged = self.payload.clone();
        let record = staged_record_mut(&mut staged, record_id)?;
        record.scrub_secrets();
        record.deleted = true;
        record.vclock = vclock;
        record.modified = now;
        staged.revision = revision;
        self.payload = staged;
        Ok(())
    }

    pub fn resolve(
        &mut self,
        record_id: Uuid,
        reason: ConflictReason,
        competing_record_id: Uuid,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<()> {
        self.resolve_conflict(
            record_id,
            reason,
            competing_record_id,
            ConflictResolution::UseCompeting,
            policy,
            now,
        )
    }

    pub fn resolve_conflict(
        &mut self,
        record_id: Uuid,
        reason: ConflictReason,
        competing_record_id: Uuid,
        resolution: ConflictResolution,
        policy: &dyn Authorization,
        now: u64,
    ) -> Result<()> {
        let conflict = self
            .payload
            .conflicts
            .iter()
            .find(|conflict| {
                conflict.record_id == record_id
                    && conflict.reason == reason
                    && conflict.competing_record.id == competing_record_id
            })
            .cloned()
            .ok_or(Error::ConflictNotFound)?;
        let current = self.record(record_id)?.clone();
        policy.authorize_record(&current, now)?;
        policy.authorize_record(&conflict.competing_record, now)?;
        let revision = next_revision(self.payload.revision)?;
        let mut staged = self.payload.clone();
        if resolution == ConflictResolution::UseCompeting {
            if current.deleted
                || conflict.competing_record.deleted
                || staged
                    .records
                    .iter()
                    .any(|record| record.id == competing_record_id && record.deleted)
            {
                return Err(Error::InvalidResolution);
            }
            if staged.records.iter().any(|record| {
                !record.deleted
                    && record.id != record_id
                    && record.project == conflict.competing_record.project
                    && record.name == conflict.competing_record.name
            }) {
                return Err(Error::RecordAlreadyExists);
            }
        }
        let vclock = advance_vclock(
            &current.vclock,
            Some(&conflict.competing_record.vclock),
            self.device_id,
        )?;
        let competing = conflict.competing_record.clone();
        let record = staged_record_mut(&mut staged, record_id)?;
        if resolution == ConflictResolution::UseCompeting {
            record.project = competing.project.clone();
            record.name = competing.name.clone();
            record.kind = competing.kind;
            record.url = competing.url.clone();
            record.username = competing.username.clone();
            record.value = competing.value.clone();
            record.notes = competing.notes.clone();
        }
        record.vclock = vclock;
        record.modified = now;
        if reason == ConflictReason::NameCollision {
            let existing = staged
                .records
                .iter()
                .find(|record| record.id == competing_record_id)
                .cloned();
            let tombstone_vclock = advance_vclock(
                &competing.vclock,
                existing.as_ref().map(|record| &record.vclock),
                self.device_id,
            )?;
            let mut tombstone = existing.unwrap_or_else(|| competing.clone());
            tombstone.scrub_secrets();
            tombstone.deleted = true;
            tombstone.vclock = tombstone_vclock;
            tombstone.modified = now;
            match staged
                .records
                .iter_mut()
                .find(|record| record.id == competing_record_id)
            {
                Some(record) => *record = tombstone,
                None => {
                    if staged.records.len() >= MAX_RECORDS {
                        return Err(Error::LimitExceeded);
                    }
                    staged.records.push(tombstone);
                    staged.records.sort_by_key(|record| record.id);
                }
            }
        }
        let index = staged
            .conflicts
            .iter()
            .position(|conflict| {
                conflict.record_id == record_id
                    && conflict.reason == reason
                    && conflict.competing_record.id == competing_record_id
            })
            .ok_or(Error::ConflictNotFound)?;
        staged.conflicts.remove(index);
        staged.revision = revision;
        self.payload = staged;
        Ok(())
    }

    pub fn merge(&self, remote: &VaultPayload, device_id: Uuid) -> Result<Self> {
        let mut merged = merge_payloads(&self.payload, remote)?;
        scrub_tombstones(&mut merged);
        Self::from_payload(merged, device_id)
    }

    fn record(&self, record_id: Uuid) -> Result<&VaultRecord> {
        self.payload
            .records
            .iter()
            .find(|record| record.id == record_id)
            .ok_or(Error::RecordNotFound)
    }

    fn check_base(&self, base_revision: u64) -> Result<()> {
        if base_revision != self.payload.revision {
            return Err(Error::StaleRevision);
        }
        Ok(())
    }
}

fn validate_metadata(kind: SecretKind, metadata: &RecordMetadata) -> Result<()> {
    if kind != SecretKind::Login {
        return Ok(());
    }
    if let Some(url) = &metadata.url {
        if url.len() > crate::browser::MAX_BROWSER_ORIGIN_BYTES {
            return Err(Error::LimitExceeded);
        }
        crate::browser::normalize_https_origin(url)?;
    }
    if metadata.username.as_deref().unwrap_or_default().len()
        > crate::browser::MAX_BROWSER_METADATA_BYTES
    {
        return Err(Error::LimitExceeded);
    }
    Ok(())
}

fn validate_payload(payload: &VaultPayload) -> Result<()> {
    if payload.records.len() > MAX_RECORDS || payload.conflicts.len() > MAX_CONFLICTS {
        return Err(Error::LimitExceeded);
    }
    payload.to_deterministic_cbor()?;
    let mut records = BTreeMap::new();
    let mut live_names = BTreeSet::new();
    for record in &payload.records {
        if record.vclock.len() > MAX_VCLOCK_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        if records.insert(record.id, record).is_some() {
            return Err(Error::Malformed);
        }
        if !record.deleted && !live_names.insert((record.project.clone(), record.name.clone())) {
            return Err(Error::Malformed);
        }
    }
    let mut conflict_keys = BTreeSet::new();
    for conflict in &payload.conflicts {
        let current = records
            .get(&conflict.record_id)
            .copied()
            .ok_or(Error::Malformed)?;
        if !conflict_keys.insert((
            conflict.record_id,
            conflict.reason,
            conflict.competing_record.id,
        )) {
            return Err(Error::Malformed);
        }
        match conflict.reason {
            ConflictReason::ConcurrentEdit
                if conflict.competing_record.id != conflict.record_id =>
            {
                return Err(Error::Malformed);
            }
            ConflictReason::NameCollision
                if conflict.competing_record.id == conflict.record_id
                    || conflict.competing_record.deleted
                    || current.project != conflict.competing_record.project
                    || current.name != conflict.competing_record.name =>
            {
                return Err(Error::Malformed);
            }
            _ => {}
        }
    }
    Ok(())
}

fn scrub_tombstones(payload: &mut VaultPayload) {
    for record in &mut payload.records {
        if record.deleted {
            record.scrub_secrets();
        }
    }
    for conflict in &mut payload.conflicts {
        if conflict.competing_record.deleted {
            conflict.competing_record.scrub_secrets();
        }
    }
}

fn next_revision(revision: u64) -> Result<u64> {
    revision.checked_add(1).ok_or(Error::LimitExceeded)
}

fn advance_vclock(
    current: &BTreeMap<Uuid, u64>,
    competing: Option<&BTreeMap<Uuid, u64>>,
    device_id: Uuid,
) -> Result<BTreeMap<Uuid, u64>> {
    let mut merged = current.clone();
    if let Some(competing) = competing {
        for (device, counter) in competing {
            merged
                .entry(*device)
                .and_modify(|current| *current = (*current).max(*counter))
                .or_insert(*counter);
        }
    }
    if merged.len() > MAX_VCLOCK_ENTRIES
        || (!merged.contains_key(&device_id) && merged.len() == MAX_VCLOCK_ENTRIES)
    {
        return Err(Error::LimitExceeded);
    }
    let counter = merged
        .get(&device_id)
        .copied()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(Error::LimitExceeded)?;
    merged.insert(device_id, counter);
    Ok(merged)
}

fn staged_record_mut(payload: &mut VaultPayload, record_id: Uuid) -> Result<&mut VaultRecord> {
    payload
        .records
        .iter_mut()
        .find(|record| record.id == record_id)
        .ok_or(Error::RecordNotFound)
}
