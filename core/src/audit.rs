use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use ciborium::value::{Integer, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{Error, Result};

pub const MAX_EVENTS: usize = 10_000;
pub const MAX_DETAIL_BYTES: usize = 4 * 1024;
pub const MAX_LABEL_BYTES: usize = 256;
pub const MAX_AUDIT_BYTES: usize = 8 * 1024 * 1024;
const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_ITEMS: usize = 100_000;
const AUDIT_LABEL: &[u8] = b"LVLT-AUDIT-v1";
const GENESIS_HASH: [u8; 32] = [0; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AuditKind {
    VaultCreated,
    Unlocked,
    Locked,
    RecordRead,
    RecordWritten,
    RecordRemoved,
    GrantIssued,
    GrantRevoked,
    AccessDenied,
    MergeApplied,
    ConflictResolved,
    ExportPerformed,
    ImportPerformed,
    SecretScrubbed,
    AgentRequest,
}

impl AuditKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::VaultCreated => "vault_created",
            Self::Unlocked => "unlocked",
            Self::Locked => "locked",
            Self::RecordRead => "record_read",
            Self::RecordWritten => "record_written",
            Self::RecordRemoved => "record_removed",
            Self::GrantIssued => "grant_issued",
            Self::GrantRevoked => "grant_revoked",
            Self::AccessDenied => "access_denied",
            Self::MergeApplied => "merge_applied",
            Self::ConflictResolved => "conflict_resolved",
            Self::ExportPerformed => "export_performed",
            Self::ImportPerformed => "import_performed",
            Self::SecretScrubbed => "secret_scrubbed",
            Self::AgentRequest => "agent_request",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "vault_created" => Ok(Self::VaultCreated),
            "unlocked" => Ok(Self::Unlocked),
            "locked" => Ok(Self::Locked),
            "record_read" => Ok(Self::RecordRead),
            "record_written" => Ok(Self::RecordWritten),
            "record_removed" => Ok(Self::RecordRemoved),
            "grant_issued" => Ok(Self::GrantIssued),
            "grant_revoked" => Ok(Self::GrantRevoked),
            "access_denied" => Ok(Self::AccessDenied),
            "merge_applied" => Ok(Self::MergeApplied),
            "conflict_resolved" => Ok(Self::ConflictResolved),
            "export_performed" => Ok(Self::ExportPerformed),
            "import_performed" => Ok(Self::ImportPerformed),
            "secret_scrubbed" => Ok(Self::SecretScrubbed),
            "agent_request" => Ok(Self::AgentRequest),
            _ => Err(Error::Malformed),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEntry {
    pub kind: AuditKind,
    pub actor: Uuid,
    pub project: Option<String>,
    pub record_id: Option<Uuid>,
    pub detail: String,
}

impl AuditEntry {
    pub fn new(kind: AuditKind, actor: Uuid) -> Self {
        Self {
            kind,
            actor,
            project: None,
            record_id: None,
            detail: String::new(),
        }
    }

    pub fn with_project(mut self, project: impl Into<String>) -> Self {
        self.project = Some(project.into());
        self
    }

    pub fn with_record_id(mut self, record_id: Uuid) -> Self {
        self.record_id = Some(record_id);
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }
}

pub trait AuditSink {
    fn check_ready(&mut self, entry: &AuditEntry, timestamp: u64) -> Result<()>;
    fn append(&mut self, entry: AuditEntry, timestamp: u64) -> Result<()>;
}

#[derive(Clone)]
pub struct SharedAudit {
    inner: Rc<RefCell<dyn AuditSink>>,
}

impl SharedAudit {
    pub fn new(sink: impl AuditSink + 'static) -> Self {
        Self {
            inner: Rc::new(RefCell::new(sink)),
        }
    }

    pub fn in_memory() -> Self {
        Self::new(AuditLog::new())
    }
}

impl Default for SharedAudit {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl AuditSink for SharedAudit {
    fn check_ready(&mut self, entry: &AuditEntry, timestamp: u64) -> Result<()> {
        self.inner.borrow_mut().check_ready(entry, timestamp)
    }

    fn append(&mut self, entry: AuditEntry, timestamp: u64) -> Result<()> {
        self.inner.borrow_mut().append(entry, timestamp)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    seq: u64,
    timestamp: u64,
    kind: AuditKind,
    actor: Uuid,
    project: Option<String>,
    record_id: Option<Uuid>,
    detail: String,
    prev_hash: [u8; 32],
    hash: [u8; 32],
}

impl AuditEvent {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn kind(&self) -> AuditKind {
        self.kind
    }

    pub fn actor(&self) -> Uuid {
        self.actor
    }

    pub fn project(&self) -> Option<&str> {
        self.project.as_deref()
    }

    pub fn record_id(&self) -> Option<Uuid> {
        self.record_id
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    pub fn prev_hash(&self) -> [u8; 32] {
        self.prev_hash
    }

    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn append(&mut self, entry: AuditEntry, timestamp: u64) -> Result<()> {
        validate_entry(&entry)?;
        if self.events.len() >= MAX_EVENTS {
            return Err(Error::LimitExceeded);
        }
        let (seq, prev_hash) = match self.events.last() {
            Some(event) => (
                event.seq.checked_add(1).ok_or(Error::LimitExceeded)?,
                event.hash,
            ),
            None => (0, GENESIS_HASH),
        };
        let mut event = AuditEvent {
            seq,
            timestamp,
            kind: entry.kind,
            actor: entry.actor,
            project: entry.project,
            record_id: entry.record_id,
            detail: entry.detail,
            prev_hash,
            hash: GENESIS_HASH,
        };
        event.hash = event_hash(&event)?;
        self.events.push(event);
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let mut prev_hash = GENESIS_HASH;
        for (index, event) in self.events.iter().enumerate() {
            let expected_seq = u64::try_from(index).map_err(|_| Error::LimitExceeded)?;
            if event.seq != expected_seq || event.prev_hash != prev_hash {
                return Err(Error::InvalidAuditChain);
            }
            if event.hash != event_hash(event)? {
                return Err(Error::InvalidAuditChain);
            }
            prev_hash = event.hash;
        }
        Ok(())
    }

    pub fn to_deterministic_cbor(&self) -> Result<Vec<u8>> {
        if self.events.len() > MAX_EVENTS {
            return Err(Error::LimitExceeded);
        }
        self.verify()?;
        let events = self.events.iter().map(event_to_value).collect::<Vec<_>>();
        let value = canonical_map(vec![("version", uint(1)), ("events", Value::Array(events))]);
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&value, &mut encoded).map_err(|_| Error::Malformed)?;
        if encoded.len() > MAX_AUDIT_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(encoded)
    }

    pub fn from_deterministic_cbor(encoded: &[u8]) -> Result<Self> {
        if encoded.len() > MAX_AUDIT_BYTES {
            return Err(Error::LimitExceeded);
        }
        crate::cbor::validate_bounded(encoded, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS)?;
        let mut scratch = vec![0u8; 4096];
        let value: Value = ciborium::de::from_reader_with_buffer(encoded, &mut scratch)
            .map_err(|_| Error::Malformed)?;
        let mut fields = into_map(value)?;
        require_field_count(&fields, &["version", "events"])?;
        if take_u64(&mut fields, "version")? != 1 {
            return Err(Error::Malformed);
        }
        let events = take_array(&mut fields, "events")?
            .into_iter()
            .map(event_from_value)
            .collect::<Result<Vec<_>>>()?;
        if events.len() > MAX_EVENTS {
            return Err(Error::LimitExceeded);
        }
        let log = Self { events };
        log.verify()?;
        if log.to_deterministic_cbor()?.as_slice() != encoded {
            return Err(Error::Malformed);
        }
        Ok(log)
    }
}

impl AuditSink for AuditLog {
    fn check_ready(&mut self, entry: &AuditEntry, _timestamp: u64) -> Result<()> {
        validate_entry(entry)?;
        if self.events.len() >= MAX_EVENTS
            || self
                .events
                .last()
                .is_some_and(|event| event.seq == u64::MAX)
        {
            return Err(Error::LimitExceeded);
        }
        Ok(())
    }

    fn append(&mut self, entry: AuditEntry, timestamp: u64) -> Result<()> {
        AuditLog::append(self, entry, timestamp)
    }
}

#[derive(Clone, Debug)]
pub struct PersistentAuditLog {
    path: PathBuf,
    log: AuditLog,
}

impl PersistentAuditLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err(Error::InvalidStorageConfig);
        }
        let log = match File::open(&path) {
            Ok(file) => {
                let mut encoded = Vec::new();
                file.take(MAX_AUDIT_BYTES as u64 + 1)
                    .read_to_end(&mut encoded)?;
                AuditLog::from_deterministic_cbor(&encoded)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => AuditLog::new(),
            Err(error) => return Err(error.into()),
        };
        Ok(Self { path, log })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn events(&self) -> &[AuditEvent] {
        self.log.events()
    }

    pub fn log(&self) -> &AuditLog {
        &self.log
    }

    pub fn open_with_directories(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        create_audit_directories(&path)?;
        let sink = Self::open(path)?;
        sink.ensure_ready()?;
        Ok(sink)
    }

    pub fn ensure_ready(&self) -> Result<()> {
        let encoded = self.log.to_deterministic_cbor()?;
        persist_atomic(&self.path, &encoded)
    }
}

impl AuditSink for PersistentAuditLog {
    fn check_ready(&mut self, entry: &AuditEntry, timestamp: u64) -> Result<()> {
        let mut candidate = self.log.clone();
        candidate.append(entry.clone(), timestamp)?;
        candidate.to_deterministic_cbor()?;
        self.ensure_ready()
    }

    fn append(&mut self, entry: AuditEntry, timestamp: u64) -> Result<()> {
        let mut candidate = self.log.clone();
        candidate.append(entry, timestamp)?;
        let encoded = candidate.to_deterministic_cbor()?;
        persist_atomic(&self.path, &encoded)?;
        self.log = candidate;
        Ok(())
    }
}

fn create_audit_directories(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.exists() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut ancestor = parent;
    while !ancestor.exists() {
        missing.push(ancestor.to_path_buf());
        ancestor = ancestor.parent().ok_or(Error::InvalidStorageConfig)?;
    }
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in missing {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn persist_atomic(path: &Path, encoded: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or(Error::InvalidStorageConfig)?;
    let mut temporary_name = file_name.to_os_string();
    temporary_name.push(".tmp");
    let temporary = path.with_file_name(temporary_name);
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(encoded)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

fn validate_entry(entry: &AuditEntry) -> Result<()> {
    if entry.detail.len() > MAX_DETAIL_BYTES {
        return Err(Error::LimitExceeded);
    }
    if entry
        .project
        .as_ref()
        .is_some_and(|project| project.len() > MAX_LABEL_BYTES)
    {
        return Err(Error::LimitExceeded);
    }
    Ok(())
}

fn event_hash(event: &AuditEvent) -> Result<[u8; 32]> {
    let value = canonical_map(vec![
        ("seq", uint(event.seq)),
        ("timestamp", uint(event.timestamp)),
        ("kind", Value::Text(event.kind.as_str().to_owned())),
        ("actor", Value::Text(event.actor.to_string())),
        ("project", optional_text(&event.project)),
        ("record_id", optional_uuid(event.record_id)),
        ("detail", Value::Text(event.detail.clone())),
        ("prev_hash", Value::Bytes(event.prev_hash.to_vec())),
    ]);
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&value, &mut encoded).map_err(|_| Error::Malformed)?;
    let mut hash = Sha256::new();
    hash.update(AUDIT_LABEL);
    hash.update(event.prev_hash);
    hash.update(&encoded);
    Ok(hash.finalize().into())
}

fn event_to_value(event: &AuditEvent) -> Value {
    canonical_map(vec![
        ("seq", uint(event.seq)),
        ("timestamp", uint(event.timestamp)),
        ("kind", Value::Text(event.kind.as_str().to_owned())),
        ("actor", Value::Text(event.actor.to_string())),
        ("project", optional_text(&event.project)),
        ("record_id", optional_uuid(event.record_id)),
        ("detail", Value::Text(event.detail.clone())),
        ("prev_hash", Value::Bytes(event.prev_hash.to_vec())),
        ("hash", Value::Bytes(event.hash.to_vec())),
    ])
}

fn event_from_value(value: Value) -> Result<AuditEvent> {
    let mut fields = into_map(value)?;
    require_field_count(
        &fields,
        &[
            "seq",
            "timestamp",
            "kind",
            "actor",
            "project",
            "record_id",
            "detail",
            "prev_hash",
            "hash",
        ],
    )?;
    let event = AuditEvent {
        seq: take_u64(&mut fields, "seq")?,
        timestamp: take_u64(&mut fields, "timestamp")?,
        kind: AuditKind::parse(&take_text(&mut fields, "kind")?)?,
        actor: parse_uuid(take_text(&mut fields, "actor")?)?,
        project: take_optional_text(&mut fields, "project")?,
        record_id: take_optional_uuid(&mut fields, "record_id")?,
        detail: take_text(&mut fields, "detail")?,
        prev_hash: take_hash(&mut fields, "prev_hash")?,
        hash: take_hash(&mut fields, "hash")?,
    };
    if event.detail.len() > MAX_DETAIL_BYTES
        || event
            .project
            .as_ref()
            .is_some_and(|project| project.len() > MAX_LABEL_BYTES)
    {
        return Err(Error::LimitExceeded);
    }
    Ok(event)
}

fn canonical_map(mut fields: Vec<(&str, Value)>) -> Value {
    fields.sort_by(|(left, _), (right, _)| {
        left.len()
            .cmp(&right.len())
            .then_with(|| left.as_bytes().cmp(right.as_bytes()))
    });
    Value::Map(
        fields
            .into_iter()
            .map(|(key, value)| (Value::Text(key.to_owned()), value))
            .collect(),
    )
}

fn uint(value: u64) -> Value {
    Value::Integer(Integer::from(value))
}

fn optional_text(value: &Option<String>) -> Value {
    value
        .as_ref()
        .map_or(Value::Null, |value| Value::Text(value.clone()))
}

fn optional_uuid(value: Option<Uuid>) -> Value {
    value.map_or(Value::Null, |value| Value::Text(value.to_string()))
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

fn take_array(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<Vec<Value>> {
    let Value::Array(value) = take(fields, name)? else {
        return Err(Error::Malformed);
    };
    Ok(value)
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

fn take_optional_uuid(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<Option<Uuid>> {
    match take(fields, name)? {
        Value::Null => Ok(None),
        Value::Text(value) => Ok(Some(parse_uuid(value)?)),
        _ => Err(Error::Malformed),
    }
}

fn take_u64(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<u64> {
    let Value::Integer(value) = take(fields, name)? else {
        return Err(Error::Malformed);
    };
    u64::try_from(value).map_err(|_| Error::Malformed)
}

fn take_hash(fields: &mut BTreeMap<String, Value>, name: &str) -> Result<[u8; 32]> {
    let Value::Bytes(value) = take(fields, name)? else {
        return Err(Error::Malformed);
    };
    value.try_into().map_err(|_| Error::Malformed)
}

fn parse_uuid(value: String) -> Result<Uuid> {
    Uuid::parse_str(&value).map_err(|_| Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor() -> Uuid {
        Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap()
    }

    fn sample_log() -> AuditLog {
        let mut log = AuditLog::new();
        log.append(
            AuditEntry::new(AuditKind::VaultCreated, actor()).with_project("acme"),
            1_765_000_000,
        )
        .unwrap();
        log.append(
            AuditEntry::new(AuditKind::RecordRead, actor())
                .with_project("acme")
                .with_record_id(Uuid::new_v4())
                .with_detail("read DATABASE_URL"),
            1_765_000_001,
        )
        .unwrap();
        log
    }

    #[test]
    fn chain_round_trips_and_verifies() {
        let log = sample_log();
        log.verify().unwrap();
        assert_eq!(log.events()[0].prev_hash(), GENESIS_HASH);
        assert_eq!(log.events()[1].prev_hash(), log.events()[0].hash());
        let encoded = log.to_deterministic_cbor().unwrap();
        let decoded = AuditLog::from_deterministic_cbor(&encoded).unwrap();
        assert_eq!(decoded, log);
    }

    #[test]
    fn tampering_is_detected() {
        let mut log = sample_log();
        log.events[1].detail.push('!');
        assert!(matches!(log.verify(), Err(Error::InvalidAuditChain)));

        let mut log = sample_log();
        log.events[1].prev_hash[0] ^= 0x01;
        assert!(matches!(log.verify(), Err(Error::InvalidAuditChain)));

        let mut log = sample_log();
        log.events[1].hash[0] ^= 0x01;
        assert!(matches!(log.verify(), Err(Error::InvalidAuditChain)));

        let mut log = sample_log();
        log.events[0].seq = 5;
        assert!(matches!(log.verify(), Err(Error::InvalidAuditChain)));
    }

    #[test]
    fn persistent_sink_survives_recreation_and_readiness_checks() {
        let directory = std::env::temp_dir().join(format!("openpass-audit-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("agent.cbor");
        let first = AuditEntry::new(AuditKind::AgentRequest, actor()).with_detail(
            "service=github operation=issues.list method=GET outcome=success status=200",
        );
        let second = AuditEntry::new(AuditKind::AgentRequest, actor()).with_detail(
            "service=github operation=issues.detail method=GET outcome=denied status=none",
        );
        let expected = {
            let mut sink = PersistentAuditLog::open(&path).unwrap();
            sink.check_ready(&first, 10).unwrap();
            sink.append(first, 10).unwrap();
            sink.log().clone()
        };
        {
            let mut sink = PersistentAuditLog::open(&path).unwrap();
            assert_eq!(sink.log(), &expected);
            sink.check_ready(&second, 11).unwrap();
            assert_eq!(sink.log(), &expected);
            sink.append(second, 11).unwrap();
            assert_eq!(sink.events()[1].seq(), 1);
            sink.log().verify().unwrap();
        }
        let reopened = PersistentAuditLog::open(&path).unwrap();
        assert_eq!(reopened.events().len(), 2);
        assert_eq!(
            reopened.log().to_deterministic_cbor().unwrap(),
            fs::read(&path).unwrap()
        );
        assert!(!directory.join("agent.cbor.tmp").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_trailing_bytes_and_oversized_details() {
        let mut encoded = sample_log().to_deterministic_cbor().unwrap();
        encoded.push(0);
        assert!(AuditLog::from_deterministic_cbor(&encoded).is_err());

        let mut log = AuditLog::new();
        assert!(
            log.append(
                AuditEntry::new(AuditKind::RecordRead, actor())
                    .with_detail("x".repeat(MAX_DETAIL_BYTES + 1)),
                1
            )
            .is_err()
        );
    }
}
