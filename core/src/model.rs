use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ciborium::value::{Integer, Value};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RECORDS: usize = 10_000;
pub const MAX_CONFLICTS: usize = 10_000;
pub const MAX_VCLOCK_ENTRIES: usize = 1_024;
pub const MAX_CBOR_DEPTH: usize = 32;
pub const MAX_CBOR_ITEMS: usize = 100_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretKind {
    Env,
    ApiKey,
    Login,
    Note,
}

impl SecretKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::ApiKey => "api_key",
            Self::Login => "login",
            Self::Note => "note",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "env" => Ok(Self::Env),
            "api_key" => Ok(Self::ApiKey),
            "login" => Ok(Self::Login),
            "note" => Ok(Self::Note),
            _ => Err(Error::InvalidRecord),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct VaultRecord {
    pub id: Uuid,
    pub project: String,
    pub name: String,
    pub kind: SecretKind,
    pub url: Option<String>,
    pub username: Option<String>,
    pub value: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub deleted: bool,
    pub vclock: BTreeMap<Uuid, u64>,
    pub modified: u64,
}

impl fmt::Debug for VaultRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultRecord")
            .field("id", &self.id)
            .field("project", &self.project)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("url", &self.url)
            .field("username", &self.username)
            .field("value", &"<redacted>")
            .field("notes", &"<redacted>")
            .field("deleted", &self.deleted)
            .field("vclock", &self.vclock)
            .field("modified", &self.modified)
            .finish()
    }
}

impl VaultRecord {
    pub fn new(
        project: String,
        name: String,
        kind: SecretKind,
        value: String,
        device_id: Uuid,
        modified: u64,
    ) -> Result<Self> {
        if project.is_empty() || name.is_empty() {
            return Err(Error::InvalidRecord);
        }
        let mut vclock = BTreeMap::new();
        vclock.insert(device_id, 1);
        Ok(Self {
            id: Uuid::new_v4(),
            project,
            name,
            kind,
            url: None,
            username: None,
            value: Zeroizing::new(value),
            notes: Zeroizing::new(String::new()),
            deleted: false,
            vclock,
            modified,
        })
    }

    pub fn value(&self) -> &str {
        self.value.as_str()
    }

    pub fn set_value(&mut self, value: String) {
        self.value = Zeroizing::new(value);
    }

    pub fn notes(&self) -> &str {
        self.notes.as_str()
    }

    pub fn set_notes(&mut self, notes: String) {
        self.notes = Zeroizing::new(notes);
    }

    pub(crate) fn scrub_secrets(&mut self) {
        self.value.zeroize();
        self.notes.zeroize();
        if let Some(url) = &mut self.url {
            url.zeroize();
        }
        self.url = None;
        if let Some(username) = &mut self.username {
            username.zeroize();
        }
        self.username = None;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ConflictReason {
    ConcurrentEdit,
    NameCollision,
}

impl ConflictReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::ConcurrentEdit => "concurrent_edit",
            Self::NameCollision => "name_collision",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "concurrent_edit" => Ok(Self::ConcurrentEdit),
            "name_collision" => Ok(Self::NameCollision),
            _ => Err(Error::InvalidRecord),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Conflict {
    pub record_id: Uuid,
    pub reason: ConflictReason,
    pub competing_record: VaultRecord,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VaultPayload {
    pub vault_id: Uuid,
    pub records: Vec<VaultRecord>,
    pub conflicts: Vec<Conflict>,
    pub revision: u64,
}

impl VaultPayload {
    pub fn new(vault_id: Uuid) -> Self {
        Self {
            vault_id,
            records: Vec::new(),
            conflicts: Vec::new(),
            revision: 0,
        }
    }

    pub fn to_deterministic_cbor(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.records.len() > MAX_RECORDS || self.conflicts.len() > MAX_CONFLICTS {
            return Err(Error::LimitExceeded);
        }
        let mut seen_ids = BTreeSet::new();
        for record in &self.records {
            validate_record(record)?;
            if !seen_ids.insert(record.id) {
                return Err(Error::Malformed);
            }
        }
        for conflict in &self.conflicts {
            validate_record(&conflict.competing_record)?;
        }
        let mut records = self.records.iter().collect::<Vec<_>>();
        records.sort_by_key(|record| record.id);
        let record_values = records
            .iter()
            .map(|record| record_to_value(record))
            .collect::<Vec<_>>();
        let mut conflict_values = self
            .conflicts
            .iter()
            .map(|conflict| {
                Ok((
                    conflict.record_id,
                    conflict.reason,
                    canonical_record_bytes(&conflict.competing_record)?,
                    conflict_to_value(conflict),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        conflict_values.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then(left.1.cmp(&right.1))
                .then(left.2.as_slice().cmp(right.2.as_slice()))
        });
        let conflicts = conflict_values
            .into_iter()
            .map(|entry| entry.3)
            .collect::<Vec<_>>();
        let mut value = canonical_map(vec![
            ("records", Value::Array(record_values)),
            ("vault_id", Value::Text(self.vault_id.to_string())),
            ("conflicts", Value::Array(conflicts)),
            ("revision", uint(self.revision)),
        ]);
        let mut encoded = Zeroizing::new(Vec::new());
        ciborium::ser::into_writer(&value, &mut *encoded).map_err(|_| Error::Malformed)?;
        zeroize_value(&mut value);
        if encoded.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(encoded)
    }

    pub fn from_deterministic_cbor(encoded: &[u8]) -> Result<Self> {
        if encoded.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::LimitExceeded);
        }
        crate::cbor::validate_bounded(encoded, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS)?;
        let mut scratch = Zeroizing::new([0u8; 4096]);
        let value: Value = ciborium::de::from_reader_with_buffer(encoded, &mut *scratch)
            .map_err(|_| Error::Malformed)?;
        let mut fields = into_map(value)?;
        require_field_count(&fields, &["records", "vault_id", "conflicts", "revision"])?;
        let records = take_array(&mut fields, "records")?
            .into_iter()
            .map(record_from_value)
            .collect::<Result<Vec<_>>>()?;
        let conflicts = take_array(&mut fields, "conflicts")?
            .into_iter()
            .map(conflict_from_value)
            .collect::<Result<Vec<_>>>()?;
        if records.len() > MAX_RECORDS || conflicts.len() > MAX_CONFLICTS {
            return Err(Error::LimitExceeded);
        }
        let mut ids = BTreeSet::new();
        for record in &records {
            if !ids.insert(record.id) {
                return Err(Error::Malformed);
            }
        }
        let payload = Self {
            vault_id: parse_uuid(take_text(&mut fields, "vault_id")?)?,
            records,
            conflicts,
            revision: take_u64(&mut fields, "revision")?,
        };
        let canonical = payload.to_deterministic_cbor()?;
        if canonical.as_slice() != encoded {
            return Err(Error::Malformed);
        }
        Ok(payload)
    }
}

fn validate_record(record: &VaultRecord) -> Result<()> {
    if record.project.is_empty() || record.name.is_empty() || record.vclock.is_empty() {
        return Err(Error::InvalidRecord);
    }
    if record.vclock.len() > MAX_VCLOCK_ENTRIES {
        return Err(Error::LimitExceeded);
    }
    Ok(())
}

fn record_to_value(record: &VaultRecord) -> Value {
    let vclock = record
        .vclock
        .iter()
        .map(|(device, counter)| (device.to_string(), uint(*counter)))
        .collect::<Vec<_>>();
    canonical_map(vec![
        ("id", Value::Text(record.id.to_string())),
        ("url", optional_text(&record.url)),
        ("name", Value::Text(record.name.clone())),
        ("kind", Value::Text(record.kind.as_str().to_owned())),
        ("notes", Value::Text(record.notes.as_str().to_owned())),
        ("value", Value::Text(record.value.as_str().to_owned())),
        ("deleted", Value::Bool(record.deleted)),
        ("project", Value::Text(record.project.clone())),
        ("vclock", string_map(vclock)),
        ("modified", uint(record.modified)),
        ("username", optional_text(&record.username)),
    ])
}

fn record_from_value(value: Value) -> Result<VaultRecord> {
    let mut fields = into_map(value)?;
    let names = [
        "id", "url", "name", "kind", "notes", "value", "deleted", "project", "vclock", "modified",
        "username",
    ];
    require_field_count(&fields, &names)?;
    let kind = SecretKind::parse(&take_text(&mut fields, "kind")?)?;
    let record = VaultRecord {
        id: parse_uuid(take_text(&mut fields, "id")?)?,
        project: take_text(&mut fields, "project")?,
        name: take_text(&mut fields, "name")?,
        kind,
        url: take_optional_text(&mut fields, "url")?,
        username: take_optional_text(&mut fields, "username")?,
        value: Zeroizing::new(take_text(&mut fields, "value")?),
        notes: Zeroizing::new(take_text(&mut fields, "notes")?),
        deleted: take_bool(&mut fields, "deleted")?,
        vclock: take_vclock(&mut fields)?,
        modified: take_u64(&mut fields, "modified")?,
    };
    if record.project.is_empty() || record.name.is_empty() || record.vclock.is_empty() {
        return Err(Error::InvalidRecord);
    }
    Ok(record)
}

fn conflict_to_value(conflict: &Conflict) -> Value {
    canonical_map(vec![
        ("reason", Value::Text(conflict.reason.as_str().to_owned())),
        ("record_id", Value::Text(conflict.record_id.to_string())),
        (
            "competing_record",
            record_to_value(&conflict.competing_record),
        ),
    ])
}

fn conflict_from_value(value: Value) -> Result<Conflict> {
    let mut fields = into_map(value)?;
    require_field_count(&fields, &["reason", "record_id", "competing_record"])?;
    Ok(Conflict {
        record_id: parse_uuid(take_text(&mut fields, "record_id")?)?,
        reason: ConflictReason::parse(&take_text(&mut fields, "reason")?)?,
        competing_record: record_from_value(take(&mut fields, "competing_record")?)?,
    })
}

pub(crate) fn canonical_record_bytes(record: &VaultRecord) -> Result<Zeroizing<Vec<u8>>> {
    let mut value = record_to_value(record);
    let mut encoded = Zeroizing::new(Vec::new());
    ciborium::ser::into_writer(&value, &mut *encoded).map_err(|_| Error::Malformed)?;
    zeroize_value(&mut value);
    Ok(encoded)
}

fn zeroize_value(value: &mut Value) {
    match value {
        Value::Text(text) => text.zeroize(),
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_value(item);
            }
        }
        Value::Map(entries) => {
            for (key, item) in entries {
                zeroize_value(key);
                zeroize_value(item);
            }
        }
        Value::Tag(_, item) => zeroize_value(item),
        _ => {}
    }
}

fn canonical_map(mut fields: Vec<(&str, Value)>) -> Value {
    fields.sort_by(|(left, _), (right, _)| canonical_key_cmp(left, right));
    Value::Map(
        fields
            .into_iter()
            .map(|(key, value)| (Value::Text(key.to_owned()), value))
            .collect(),
    )
}

fn string_map(mut fields: Vec<(String, Value)>) -> Value {
    fields.sort_by(|(left, _), (right, _)| canonical_key_cmp(left, right));
    Value::Map(
        fields
            .into_iter()
            .map(|(key, value)| (Value::Text(key), value))
            .collect(),
    )
}

fn canonical_key_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.len()
        .cmp(&right.len())
        .then_with(|| left.as_bytes().cmp(right.as_bytes()))
}

fn uint(value: u64) -> Value {
    Value::Integer(Integer::from(value))
}

fn optional_text(value: &Option<String>) -> Value {
    value
        .as_ref()
        .map_or(Value::Null, |value| Value::Text(value.clone()))
}

fn into_map(value: Value) -> Result<BTreeMap<String, Value>> {
    let Value::Map(fields) = value else {
        return Err(Error::Malformed);
    };
    let mut map = BTreeMap::new();
    for (key, value) in fields {
        let Value::Text(key) = key else {
            return Err(Error::Malformed);
        };
        if map.insert(key, value).is_some() {
            return Err(Error::Malformed);
        }
    }
    Ok(map)
}

fn require_field_count(fields: &BTreeMap<String, Value>, required: &[&str]) -> Result<()> {
    if fields.len() != required.len() || required.iter().any(|key| !fields.contains_key(*key)) {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn take(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<Value> {
    fields.remove(name).ok_or(Error::Malformed)
}

fn take_text(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<String> {
    let Value::Text(value) = take(fields, name)? else {
        return Err(Error::Malformed);
    };
    Ok(value)
}

fn take_optional_text(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<Option<String>> {
    match take(fields, name)? {
        Value::Null => Ok(None),
        Value::Text(value) => Ok(Some(value)),
        _ => Err(Error::Malformed),
    }
}

fn take_array(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<Vec<Value>> {
    let Value::Array(value) = take(fields, name)? else {
        return Err(Error::Malformed);
    };
    Ok(value)
}

fn take_bool(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<bool> {
    let Value::Bool(value) = take(fields, name)? else {
        return Err(Error::Malformed);
    };
    Ok(value)
}

fn take_u64(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<u64> {
    let Value::Integer(value) = take(fields, name)? else {
        return Err(Error::Malformed);
    };
    u64::try_from(value).map_err(|_| Error::Malformed)
}

fn take_vclock(fields: &mut BTreeMap<String, Value>) -> Result<BTreeMap<Uuid, u64>> {
    let values = into_map(take(fields, "vclock")?)?;
    if values.len() > MAX_VCLOCK_ENTRIES {
        return Err(Error::LimitExceeded);
    }
    values
        .into_iter()
        .map(|(device, counter)| {
            let Value::Integer(counter) = counter else {
                return Err(Error::Malformed);
            };
            Ok((
                parse_uuid(device)?,
                u64::try_from(counter).map_err(|_| Error::Malformed)?,
            ))
        })
        .collect()
}

fn parse_uuid(value: String) -> Result<Uuid> {
    Uuid::parse_str(&value).map_err(|_| Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_round_trip() {
        let vault_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let device_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let mut payload = VaultPayload::new(vault_id);
        payload.records.push(
            VaultRecord::new(
                "acme".into(),
                "DATABASE_URL".into(),
                SecretKind::Env,
                "postgres://localhost/acme".into(),
                device_id,
                1_765_000_000,
            )
            .unwrap(),
        );
        let encoded = payload.to_deterministic_cbor().unwrap();
        assert_eq!(
            encoded.as_slice(),
            payload.to_deterministic_cbor().unwrap().as_slice()
        );
        assert_eq!(
            payload,
            VaultPayload::from_deterministic_cbor(encoded.as_slice()).unwrap()
        );
    }

    #[test]
    fn rejects_trailing_and_non_canonical_bytes() {
        let device_id = Uuid::new_v4();
        let payload = VaultPayload::new(Uuid::new_v4());
        let mut encoded = payload.to_deterministic_cbor().unwrap().to_vec();
        encoded.extend_from_slice(&[0xff]);
        assert!(VaultPayload::from_deterministic_cbor(&encoded).is_err());
        let _ = VaultRecord::new(
            "a".into(),
            "b".into(),
            SecretKind::Note,
            "secret".into(),
            device_id,
            1,
        )
        .unwrap();
    }

    #[test]
    fn debug_redacts_secret_value_and_notes() {
        let device_id = Uuid::new_v4();
        let mut record = VaultRecord::new(
            "acme".into(),
            "TOKEN".into(),
            SecretKind::ApiKey,
            "super-secret-value".into(),
            device_id,
            1,
        )
        .unwrap();
        record.set_notes("private-note-canary".to_owned());
        let debug = format!("{record:?}");
        assert!(!debug.contains("super-secret-value"));
        assert!(!debug.contains("private-note-canary"));
        assert!(debug.contains("<redacted>"));
        assert_eq!(record.value(), "super-secret-value");
        assert_eq!(record.notes(), "private-note-canary");
    }

    #[test]
    fn rejects_duplicate_record_ids() {
        let device_id = Uuid::new_v4();
        let mut record = VaultRecord::new(
            "acme".into(),
            "TOKEN".into(),
            SecretKind::ApiKey,
            "value".into(),
            device_id,
            1,
        )
        .unwrap();
        record.id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let mut payload = VaultPayload::new(Uuid::new_v4());
        payload.records.push(record.clone());
        payload.records.push(record);
        assert!(payload.to_deterministic_cbor().is_err());
    }
}
