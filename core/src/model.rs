use std::collections::BTreeMap;

use ciborium::value::{Integer, Value};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{Error, Result};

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultRecord {
    pub id: Uuid,
    pub project: String,
    pub name: String,
    pub kind: SecretKind,
    pub url: Option<String>,
    pub username: Option<String>,
    pub value: String,
    pub notes: String,
    pub deleted: bool,
    pub vclock: BTreeMap<Uuid, u64>,
    pub modified: u64,
}

impl Drop for VaultRecord {
    fn drop(&mut self) {
        self.value.zeroize();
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
            value,
            notes: String::new(),
            deleted: false,
            vclock,
            modified,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

    pub fn to_deterministic_cbor(&self) -> Result<Vec<u8>> {
        let records = self.records.iter().map(record_to_value).collect::<Vec<_>>();
        let conflicts = self.conflicts.iter().map(conflict_to_value).collect::<Vec<_>>();
        let value = canonical_map(vec![
            ("records", Value::Array(records)),
            ("vault_id", Value::Text(self.vault_id.to_string())),
            ("conflicts", Value::Array(conflicts)),
            ("revision", uint(self.revision)),
        ]);
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&value, &mut encoded).map_err(|_| Error::Malformed)?;
        Ok(encoded)
    }

    pub fn from_deterministic_cbor(encoded: &[u8]) -> Result<Self> {
        let value: Value = ciborium::de::from_reader(encoded).map_err(|_| Error::Malformed)?;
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
        Ok(Self {
            vault_id: parse_uuid(take_text(&mut fields, "vault_id")?)?,
            records,
            conflicts,
            revision: take_u64(&mut fields, "revision")?,
        })
    }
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
        ("notes", Value::Text(record.notes.clone())),
        ("value", Value::Text(record.value.clone())),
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
        "id", "url", "name", "kind", "notes", "value", "deleted", "project", "vclock",
        "modified", "username",
    ];
    require_field_count(&fields, &names)?;
    let kind = SecretKind::parse(&take_text(&mut fields, "kind")?)?;
    Ok(VaultRecord {
        id: parse_uuid(take_text(&mut fields, "id")?)?,
        project: take_text(&mut fields, "project")?,
        name: take_text(&mut fields, "name")?,
        kind,
        url: take_optional_text(&mut fields, "url")?,
        username: take_optional_text(&mut fields, "username")?,
        value: take_text(&mut fields, "value")?,
        notes: take_text(&mut fields, "notes")?,
        deleted: take_bool(&mut fields, "deleted")?,
        vclock: take_vclock(&mut fields)?,
        modified: take_u64(&mut fields, "modified")?,
    })
}

fn conflict_to_value(conflict: &Conflict) -> Value {
    canonical_map(vec![
        ("reason", Value::Text(conflict.reason.as_str().to_owned())),
        ("record_id", Value::Text(conflict.record_id.to_string())),
        ("competing_record", record_to_value(&conflict.competing_record)),
    ])
}

fn conflict_from_value(value: Value) -> Result<Conflict> {
    let mut fields = into_map(value)?;
    require_field_count(&fields, &["reason", "record_id", "competing_record"])?;
    Ok(Conflict {
        record_id: parse_uuid(take_text(&mut fields, "record_id")?)?,
        reason: ConflictReason::parse(&take_text(&mut fields, "reason")?)?,
        competing_record: record_from_value(fields.remove("competing_record").ok_or(Error::Malformed)?)?,
    })
}

fn canonical_map<const N: usize>(mut fields: [(&str, Value); N]) -> Value {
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
    left.len().cmp(&right.len()).then_with(|| left.as_bytes().cmp(right.as_bytes()))
}

fn uint(value: u64) -> Value {
    Value::Integer(Integer::from(value))
}

fn optional_text(value: &Option<String>) -> Value {
    value.as_ref().map_or(Value::Null, |value| Value::Text(value.clone()))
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
    values
        .into_iter()
        .map(|(device, counter)| {
            let Value::Integer(counter) = counter else {
                return Err(Error::Malformed);
            };
            Ok((parse_uuid(device)?, u64::try_from(counter).map_err(|_| Error::Malformed)?))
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
        let vault_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let mut payload = VaultPayload::new(vault_id);
        payload.records.push(VaultRecord::new(
            "acme".into(),
            "DATABASE_URL".into(),
            SecretKind::Env,
            "postgres://localhost/acme".into(),
            device_id,
            1_765_000_000,
        ).unwrap());
        let encoded = payload.to_deterministic_cbor().unwrap();
        assert_eq!(encoded, payload.to_deterministic_cbor().unwrap());
        assert_eq!(payload, VaultPayload::from_deterministic_cbor(&encoded).unwrap());
    }

    #[test]
    fn rejects_unknown_fields() {
        let device_id = Uuid::new_v4();
        let payload = VaultPayload::new(Uuid::new_v4());
        let mut encoded = payload.to_deterministic_cbor().unwrap();
        encoded.extend_from_slice(&[0xff]);
        assert!(VaultPayload::from_deterministic_cbor(&encoded).is_err());
        let _ = VaultRecord::new("a".into(), "b".into(), SecretKind::Note, "secret".into(), device_id, 1).unwrap();
    }
}
