use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{AuditEntry, AuditKind, AuditLog, AuditSink};
use crate::error::Error;
use crate::model::SecretKind;
use crate::policy::REDACTED;
use crate::records::{Authorization, VaultRecords};

pub const MAX_SERVICE_NAME_BYTES: usize = 64;
pub const MAX_ORIGIN_BYTES: usize = 255;
pub const MAX_ROUTES: usize = 32;
pub const MAX_OPERATION_BYTES: usize = 128;
pub const MAX_PATH_TEMPLATE_BYTES: usize = 1_024;
pub const MAX_PATH_SEGMENTS: usize = 32;
pub const MAX_ARGUMENT_BYTES: usize = 1_024;
pub const MAX_ARGUMENTS: usize = 32;
pub const MAX_QUERY_KEYS: usize = 16;
pub const MAX_HEADERS: usize = 16;
pub const MAX_HEADER_NAME_BYTES: usize = 64;
pub const MAX_HEADER_VALUE_BYTES: usize = 1_024;
pub const MAX_HEADER_PREFIX_BYTES: usize = 128;
pub const MAX_REQUEST_TARGET_BYTES: usize = 8 * 1024;
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const GLOBAL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    pub fn parse(value: &str) -> AgentResult<Self> {
        match value {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            _ => Err(AgentError::InvalidArguments),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ArgumentKind {
    Segment,
    NumericId,
    Identifier,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PathSegment {
    Literal(String),
    Argument { name: String, kind: ArgumentKind },
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathTemplate {
    segments: Vec<PathSegment>,
}

impl PathTemplate {
    pub fn new(segments: Vec<PathSegment>) -> AgentResult<Self> {
        let template = Self { segments };
        template.validate()?;
        Ok(template)
    }

    pub fn parse(value: &str) -> AgentResult<Self> {
        if value.len() > MAX_PATH_TEMPLATE_BYTES || !value.starts_with('/') {
            return Err(AgentError::InvalidService);
        }
        let mut segments = Vec::new();
        for segment in value[1..].split('/') {
            if let Some(argument) = segment
                .strip_prefix('{')
                .and_then(|segment| segment.strip_suffix('}'))
            {
                let kind = argument
                    .strip_suffix(":id")
                    .map_or(ArgumentKind::Segment, |_| ArgumentKind::NumericId);
                let name = argument.strip_suffix(":id").unwrap_or(argument);
                segments.push(PathSegment::Argument {
                    name: name.to_owned(),
                    kind,
                });
            } else {
                segments.push(PathSegment::Literal(segment.to_owned()));
            }
        }
        Self::new(segments)
    }

    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    fn validate(&self) -> AgentResult<()> {
        if self.segments.is_empty() || self.segments.len() > MAX_PATH_SEGMENTS {
            return Err(AgentError::InvalidService);
        }
        let rendered = self
            .segments
            .iter()
            .map(|segment| match segment {
                PathSegment::Literal(value) => value.len() + 1,
                PathSegment::Argument { name, .. } => name.len() + 4,
            })
            .sum::<usize>();
        if rendered > MAX_PATH_TEMPLATE_BYTES {
            return Err(AgentError::InvalidService);
        }
        let mut names = BTreeSet::new();
        for segment in &self.segments {
            match segment {
                PathSegment::Literal(value) => validate_literal_segment(value)?,
                PathSegment::Argument { name, .. } => {
                    validate_identifier(name)?;
                    if !names.insert(name.as_str()) {
                        return Err(AgentError::InvalidService);
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixedHeader {
    name: String,
    value: String,
}

impl FixedHeader {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> AgentResult<Self> {
        let header = Self {
            name: name.into(),
            value: value.into(),
        };
        validate_header_name(&header.name)?;
        validate_header_value(&header.value, MAX_HEADER_VALUE_BYTES)?;
        Ok(header)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyPolicy {
    Forbidden,
    Optional,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueryPolicy {
    Standard,
    RestRead,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteSpec {
    operation: String,
    method: Method,
    path: PathTemplate,
    query_keys: Vec<String>,
    fixed_headers: Vec<FixedHeader>,
    body_policy: BodyPolicy,
    query_policy: QueryPolicy,
}

impl RouteSpec {
    pub fn new(
        operation: impl Into<String>,
        method: Method,
        path: PathTemplate,
        query_keys: Vec<String>,
        fixed_headers: Vec<FixedHeader>,
        body_policy: BodyPolicy,
    ) -> AgentResult<Self> {
        let route = Self {
            operation: operation.into(),
            method,
            path,
            query_keys,
            fixed_headers,
            body_policy,
            query_policy: QueryPolicy::Standard,
        };
        route.validate()?;
        Ok(route)
    }

    fn rest_read() -> AgentResult<Self> {
        let route = Self {
            operation: "rest.read".to_owned(),
            method: Method::Get,
            path: PathTemplate::new(vec![
                PathSegment::Literal("rest".to_owned()),
                PathSegment::Literal("v1".to_owned()),
                PathSegment::Argument {
                    name: "table".to_owned(),
                    kind: ArgumentKind::Identifier,
                },
            ])?,
            query_keys: Vec::new(),
            fixed_headers: Vec::new(),
            body_policy: BodyPolicy::Forbidden,
            query_policy: QueryPolicy::RestRead,
        };
        route.validate()?;
        Ok(route)
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn path(&self) -> &PathTemplate {
        &self.path
    }

    fn validate(&self) -> AgentResult<()> {
        validate_operation(&self.operation)?;
        self.path.validate()?;
        if self.query_keys.len() > MAX_QUERY_KEYS || self.fixed_headers.len() >= MAX_HEADERS {
            return Err(AgentError::InvalidService);
        }
        let path_arguments = self
            .path
            .segments
            .iter()
            .filter_map(|segment| match segment {
                PathSegment::Argument { name, .. } => Some(name.as_str()),
                PathSegment::Literal(_) => None,
            })
            .collect::<BTreeSet<_>>();
        let mut query_keys = BTreeSet::new();
        for key in &self.query_keys {
            validate_query_key(key)?;
            if path_arguments.contains(key.as_str()) || !query_keys.insert(key.as_str()) {
                return Err(AgentError::InvalidService);
            }
        }
        let mut header_names = BTreeSet::new();
        for header in &self.fixed_headers {
            validate_header_name(&header.name)?;
            validate_header_value(&header.value, MAX_HEADER_VALUE_BYTES)?;
            if !header_names.insert(header.name.as_str()) {
                return Err(AgentError::InvalidService);
            }
        }
        if self.body_policy == BodyPolicy::Forbidden
            && matches!(self.method, Method::Post | Method::Put | Method::Patch)
        {
            return Err(AgentError::InvalidService);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RecordBinding {
    project: String,
    record: String,
}

impl RecordBinding {
    pub fn new(project: impl Into<String>, record: impl Into<String>) -> AgentResult<Self> {
        let binding = Self {
            project: project.into(),
            record: record.into(),
        };
        validate_record_binding(&binding.project, &binding.record)?;
        Ok(binding)
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn record(&self) -> &str {
        &self.record
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretBinding {
    project: String,
    record: String,
    header: String,
    prefix: String,
}

impl SecretBinding {
    pub fn new(
        project: impl Into<String>,
        record: impl Into<String>,
        header: impl Into<String>,
        prefix: impl Into<String>,
    ) -> AgentResult<Self> {
        let binding = Self {
            project: project.into(),
            record: record.into(),
            header: header.into(),
            prefix: prefix.into(),
        };
        validate_record_binding(&binding.project, &binding.record)?;
        validate_placeholder_name(&binding.record)?;
        if binding.prefix.len() > MAX_HEADER_PREFIX_BYTES {
            return Err(AgentError::InvalidService);
        }
        validate_header_name(&binding.header)?;
        validate_header_value(&binding.prefix, MAX_HEADER_PREFIX_BYTES)?;
        Ok(binding)
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn record(&self) -> &str {
        &self.record
    }

    pub fn header(&self) -> &str {
        &self.header
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn expression(&self) -> String {
        format!("{}${{{}}}", self.prefix, self.record)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpec {
    name: String,
    origin: String,
    routes: Vec<RouteSpec>,
    endpoint: Option<RecordBinding>,
    bindings: Vec<SecretBinding>,
}

impl ServiceSpec {
    pub fn new(
        name: impl Into<String>,
        origin: impl Into<String>,
        routes: Vec<RouteSpec>,
        binding: SecretBinding,
    ) -> AgentResult<Self> {
        Self::with_bindings(name, origin, routes, None, vec![binding])
    }

    pub fn with_bindings(
        name: impl Into<String>,
        origin: impl Into<String>,
        routes: Vec<RouteSpec>,
        endpoint: Option<RecordBinding>,
        bindings: Vec<SecretBinding>,
    ) -> AgentResult<Self> {
        let service = Self {
            name: name.into(),
            origin: origin.into(),
            routes,
            endpoint,
            bindings,
        };
        service.validate()?;
        Ok(service)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn routes(&self) -> &[RouteSpec] {
        &self.routes
    }

    pub fn binding(&self) -> &SecretBinding {
        &self.bindings[0]
    }

    pub fn bindings(&self) -> &[SecretBinding] {
        &self.bindings
    }

    pub fn endpoint(&self) -> Option<&RecordBinding> {
        self.endpoint.as_ref()
    }

    fn validate(&self) -> AgentResult<()> {
        validate_operation_name(&self.name, MAX_SERVICE_NAME_BYTES)?;
        validate_origin(&self.origin)?;
        if self.routes.is_empty()
            || self.routes.len() > MAX_ROUTES
            || self.bindings.is_empty()
            || self.bindings.len() > MAX_HEADERS
        {
            return Err(AgentError::InvalidService);
        }
        let mut operations = BTreeSet::new();
        let mut injected_headers = BTreeSet::new();
        for binding in &self.bindings {
            if !injected_headers.insert(binding.header.as_str()) {
                return Err(AgentError::InvalidService);
            }
        }
        let mut targets = BTreeSet::new();
        for route in &self.routes {
            route.validate()?;
            if !operations.insert(route.operation.as_str())
                || !targets.insert((route.method, route.path.clone()))
                || route.fixed_headers.len() + self.bindings.len() > MAX_HEADERS
                || route
                    .fixed_headers
                    .iter()
                    .any(|header| injected_headers.contains(header.name.as_str()))
            {
                return Err(AgentError::InvalidService);
            }
        }
        Ok(())
    }
}

pub type TypedArguments = BTreeMap<String, String>;
pub type TypedHeaders = BTreeMap<String, String>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRequestPlan {
    service: String,
    operation: String,
    origin: String,
    target: String,
    method: Method,
    records: Vec<RecordBinding>,
    headers_digest: [u8; 32],
    body_digest: [u8; 32],
    request_digest: [u8; 32],
}

impl AgentRequestPlan {
    pub fn new(
        service: &ServiceSpec,
        method: Method,
        path: &str,
        headers: &TypedHeaders,
        body: Option<&[u8]>,
    ) -> AgentResult<Self> {
        service.validate()?;
        let route = matching_route(service, method, path).ok_or(AgentError::Denied)?;
        let prepared = build_request(service, route, method, path, headers, body)?;
        let target = render_request_target(route, path)?;
        let records = service
            .endpoint
            .iter()
            .cloned()
            .chain(service.bindings.iter().map(|binding| RecordBinding {
                project: binding.project.clone(),
                record: binding.record.clone(),
            }))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let headers_digest = digest_headers(headers);
        let body_digest = digest_body(body);
        let mut plan = Self {
            service: service.name.clone(),
            operation: route.operation.clone(),
            origin: service.origin.clone(),
            target,
            method,
            records,
            headers_digest,
            body_digest,
            request_digest: [0; 32],
        };
        plan.request_digest = plan.calculate_request_digest();
        debug_assert_eq!(prepared.request.body(), body.unwrap_or_default());
        Ok(plan)
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn records(&self) -> &[RecordBinding] {
        &self.records
    }

    pub fn headers_digest(&self) -> &[u8; 32] {
        &self.headers_digest
    }

    pub fn body_digest(&self) -> &[u8; 32] {
        &self.body_digest
    }

    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }

    fn calculate_request_digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        for field in [
            self.service.as_bytes(),
            self.operation.as_bytes(),
            self.origin.as_bytes(),
            self.target.as_bytes(),
            self.method.as_str().as_bytes(),
        ] {
            update_digest_field(&mut digest, field);
        }
        for record in &self.records {
            update_digest_field(&mut digest, record.project.as_bytes());
            update_digest_field(&mut digest, record.record.as_bytes());
        }
        digest.update(self.headers_digest);
        digest.update(self.body_digest);
        digest.finalize().into()
    }
}

fn update_digest_field(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u64).to_be_bytes());
    digest.update(value);
}

fn digest_headers(headers: &TypedHeaders) -> [u8; 32] {
    let mut digest = Sha256::new();
    for (name, value) in headers {
        update_digest_field(&mut digest, name.as_bytes());
        update_digest_field(&mut digest, value.as_bytes());
    }
    digest.finalize().into()
}

fn digest_body(body: Option<&[u8]>) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update([u8::from(body.is_some())]);
    if let Some(body) = body {
        digest.update(body);
    }
    digest.finalize().into()
}

struct PreparedRequest {
    request: AgentRequest,
    injections: Vec<(usize, usize)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MissingSecret {
    project: String,
    record: String,
    kind: SecretKind,
}

impl MissingSecret {
    fn new(project: &str, record: &str, kind: SecretKind) -> Self {
        Self {
            project: project.to_owned(),
            record: record.to_owned(),
            kind,
        }
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn record(&self) -> &str {
        &self.record
    }

    pub fn kind(&self) -> SecretKind {
        self.kind
    }
}

#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum AgentError {
    #[error("invalid agent service specification")]
    InvalidService,
    #[error("agent operation denied")]
    Denied,
    #[error("invalid typed arguments or request body")]
    InvalidArguments,
    #[error("agent transport failure")]
    TransportFailure,
    #[error("agent redirect refused")]
    RedirectRefused(u16),
    #[error("invalid or oversized agent response")]
    InvalidResponse,
    #[error("agent audit failure")]
    AuditFailure,
    #[error("agent credential missing")]
    MissingRecord(MissingSecret),
}

pub type AgentResult<T> = Result<T, AgentError>;

pub struct RequestHeader {
    name: String,
    value: Zeroizing<String>,
}

impl RequestHeader {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for RequestHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestHeader")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

pub struct AgentRequest {
    origin: String,
    url: Zeroizing<String>,
    method: Method,
    headers: Vec<RequestHeader>,
    body: Zeroizing<Vec<u8>>,
}

impl AgentRequest {
    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn headers(&self) -> &[RequestHeader] {
        &self.headers
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

impl fmt::Debug for AgentRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentRequest")
            .field("origin", &self.origin)
            .field("method", &self.method)
            .field("headers", &self.headers)
            .field("body_length", &self.body.len())
            .finish()
    }
}

pub struct TransportResponse {
    status: u16,
    body: Zeroizing<Vec<u8>>,
}

impl TransportResponse {
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            body: Zeroizing::new(body),
        }
    }

    pub fn status(&self) -> u16 {
        self.status
    }
}

impl fmt::Debug for TransportResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportResponse")
            .field("status", &self.status)
            .field("body_length", &self.body.len())
            .finish()
    }
}

pub struct TransportError {
    message: Zeroizing<String>,
    sources: Zeroizing<String>,
}

impl TransportError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: Zeroizing::new(message.into()),
            sources: Zeroizing::new(String::new()),
        }
    }

    fn with_sources(message: String, sources: String) -> Self {
        Self {
            message: Zeroizing::new(message),
            sources: Zeroizing::new(sources),
        }
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TransportError(<redacted>)")
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("agent transport failure")
    }
}

impl Drop for TransportError {
    fn drop(&mut self) {
        self.message.zeroize();
        self.sources.zeroize();
    }
}

pub trait Transport {
    fn execute(&mut self, request: AgentRequest) -> Result<TransportResponse, TransportError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentResponse {
    status: u16,
    body: String,
}

impl AgentResponse {
    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn body(&self) -> &str {
        &self.body
    }
}

struct InjectedRecord {
    project: String,
    record: String,
    secret: Zeroizing<Vec<u8>>,
}

pub struct AgentGateway<T, A = AuditLog> {
    transport: T,
    actor: Uuid,
    audit: A,
}

impl<T: Transport> AgentGateway<T, AuditLog> {
    pub fn new(transport: T, actor: Uuid, audit: AuditLog) -> Self {
        Self {
            transport,
            actor,
            audit,
        }
    }
}

impl<T: Transport, A: AuditSink> AgentGateway<T, A> {
    pub fn with_audit_sink(transport: T, actor: Uuid, audit: A) -> Self {
        Self {
            transport,
            actor,
            audit,
        }
    }

    pub fn audit(&self) -> &A {
        &self.audit
    }

    pub fn audit_mut(&mut self) -> &mut A {
        &mut self.audit
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &mut self,
        records: &VaultRecords,
        service: &ServiceSpec,
        method: Method,
        path: &str,
        headers: &TypedHeaders,
        body: Option<&[u8]>,
        policy: &dyn Authorization,
        now: u64,
    ) -> AgentResult<AgentResponse> {
        self.execute_with_injection(
            records, service, method, path, headers, body, None, policy, now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_injected(
        &mut self,
        records: &VaultRecords,
        service: &ServiceSpec,
        method: Method,
        path: &str,
        headers: &TypedHeaders,
        body: Option<&[u8]>,
        project: &str,
        record: &str,
        secret: Zeroizing<Vec<u8>>,
        policy: &dyn Authorization,
        now: u64,
    ) -> AgentResult<AgentResponse> {
        let injected = InjectedRecord {
            project: project.to_owned(),
            record: record.to_owned(),
            secret,
        };
        self.execute_with_injection(
            records,
            service,
            method,
            path,
            headers,
            body,
            Some(injected),
            policy,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_with_injection(
        &mut self,
        records: &VaultRecords,
        service: &ServiceSpec,
        method: Method,
        path: &str,
        headers: &TypedHeaders,
        body: Option<&[u8]>,
        injected: Option<InjectedRecord>,
        policy: &dyn Authorization,
        now: u64,
    ) -> AgentResult<AgentResponse> {
        let route = matching_route(service, method, path);
        let audit_service = audit_label(&service.name, MAX_SERVICE_NAME_BYTES);
        let audit_method = route.map_or("UNKNOWN", |route| route.method.as_str());
        let audit_operation = route.map_or("UNKNOWN", |route| {
            audit_label(&route.operation, MAX_OPERATION_BYTES)
        });
        self.audit_preflight(audit_service, audit_operation, audit_method, now)?;
        if injected.is_some() {
            let entry = agent_audit_entry(
                self.actor,
                audit_service,
                audit_operation,
                audit_method,
                "consumed",
                "none",
            );
            self.audit
                .append(entry, now)
                .map_err(|_| AgentError::AuditFailure)?;
            return self.execute_inner(
                records, service, route, method, path, headers, body, injected, policy, now,
            );
        }
        let result = self.execute_inner(
            records, service, route, method, path, headers, body, injected, policy, now,
        );
        self.finish(audit_service, audit_operation, audit_method, result, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_inner(
        &mut self,
        records: &VaultRecords,
        service: &ServiceSpec,
        route: Option<&RouteSpec>,
        method: Method,
        path: &str,
        headers: &TypedHeaders,
        body: Option<&[u8]>,
        injected: Option<InjectedRecord>,
        policy: &dyn Authorization,
        now: u64,
    ) -> AgentResult<AgentResponse> {
        service.validate()?;
        let route = route.ok_or(AgentError::Denied)?;
        let PreparedRequest {
            mut request,
            injections,
        } = build_request(service, route, method, path, headers, body)?;
        if let Some(injected) = &injected {
            std::str::from_utf8(&injected.secret).map_err(|_| AgentError::Denied)?;
        }
        if let Some(injected) = &injected {
            let keys = service
                .bindings
                .iter()
                .map(|binding| (binding.project.as_str(), binding.record.as_str()))
                .collect::<BTreeSet<_>>();
            if keys.len() != 1
                || !keys.contains(&(injected.project.as_str(), injected.record.as_str()))
                || service.endpoint.as_ref().is_some_and(|endpoint| {
                    endpoint.project == injected.project && endpoint.record == injected.record
                })
            {
                return Err(AgentError::Denied);
            }
        }
        let mut resolved = BTreeMap::new();
        if let Some(endpoint) = &service.endpoint {
            let record = records
                .get(&endpoint.project, &endpoint.record, policy, now)
                .map_err(|error| match error {
                    Error::RecordNotFound => AgentError::MissingRecord(MissingSecret::new(
                        &endpoint.project,
                        &endpoint.record,
                        SecretKind::Env,
                    )),
                    _ => AgentError::Denied,
                })?;
            if record.value() != service.origin {
                return Err(AgentError::Denied);
            }
            resolved.insert(
                (endpoint.project.as_str(), endpoint.record.as_str()),
                record.value(),
            );
        }
        for binding in &service.bindings {
            let key = (binding.project.as_str(), binding.record.as_str());
            if let std::collections::btree_map::Entry::Vacant(entry) = resolved.entry(key) {
                let value = if let Some(injected) = &injected {
                    if injected.project != binding.project || injected.record != binding.record {
                        return Err(AgentError::Denied);
                    }
                    policy
                        .authorize(&binding.project, &binding.record, now)
                        .map_err(|_| AgentError::Denied)?;
                    std::str::from_utf8(&injected.secret).map_err(|_| AgentError::Denied)?
                } else {
                    let record = records
                        .get(&binding.project, &binding.record, policy, now)
                        .map_err(|error| match error {
                            Error::RecordNotFound => AgentError::MissingRecord(MissingSecret::new(
                                &binding.project,
                                &binding.record,
                                SecretKind::ApiKey,
                            )),
                            _ => AgentError::Denied,
                        })?;
                    entry.insert(record.value());
                    continue;
                };
                entry.insert(value);
            }
        }
        for binding in &service.bindings {
            let secret = resolved
                .get(&(binding.project.as_str(), binding.record.as_str()))
                .expect("every binding is resolved");
            let length = binding
                .prefix
                .len()
                .checked_add(secret.len())
                .ok_or(AgentError::Denied)?;
            if length > MAX_HEADER_VALUE_BYTES {
                return Err(AgentError::Denied);
            }
            validate_header_value(secret, length).map_err(|_| AgentError::Denied)?;
        }
        let mut injected_values = Vec::with_capacity(injections.len());
        for (header_index, binding_index) in injections {
            let binding = &service.bindings[binding_index];
            let secret = resolved
                .get(&(binding.project.as_str(), binding.record.as_str()))
                .expect("every binding is resolved");
            let mut injected =
                Zeroizing::new(String::with_capacity(binding.prefix.len() + secret.len()));
            injected.push_str(&binding.prefix);
            injected.push_str(secret);
            request.headers[header_index].value = injected.clone();
            if !secret.is_empty() {
                injected_values.push(injected);
            }
        }
        let mut scrub_values = service
            .bindings
            .iter()
            .map(|binding| {
                resolved
                    .get(&(binding.project.as_str(), binding.record.as_str()))
                    .expect("every binding is resolved")
                    .as_bytes()
            })
            .collect::<Vec<_>>();
        scrub_values.extend(injected_values.iter().map(|value| value.as_bytes()));
        let response = self
            .transport
            .execute(request)
            .map_err(|_| AgentError::TransportFailure)?;
        if !(100..=599).contains(&response.status) || response.body.len() > MAX_RESPONSE_BODY_BYTES
        {
            return Err(AgentError::InvalidResponse);
        }
        if (300..400).contains(&response.status) {
            return Err(AgentError::RedirectRefused(response.status));
        }
        let sanitized = scrub_bytes(&response.body, &scrub_values, MAX_RESPONSE_BODY_BYTES);
        Ok(AgentResponse {
            status: response.status,
            body: String::from_utf8_lossy(&sanitized).into_owned(),
        })
    }

    fn audit_preflight(
        &mut self,
        service: &str,
        operation: &str,
        method: &str,
        now: u64,
    ) -> AgentResult<()> {
        let entry = agent_audit_entry(
            self.actor,
            service,
            operation,
            method,
            "transport_failure",
            "invalid",
        );
        self.audit
            .check_ready(&entry, now)
            .map_err(|_| AgentError::AuditFailure)
    }

    fn finish(
        &mut self,
        service: &str,
        operation: &str,
        method: &str,
        result: AgentResult<AgentResponse>,
        now: u64,
    ) -> AgentResult<AgentResponse> {
        let outcome = match &result {
            Ok(_) => "success",
            Err(AgentError::RedirectRefused(_)) => "redirect_refused",
            Err(AgentError::TransportFailure) => "transport_failure",
            Err(AgentError::InvalidResponse) => "invalid_response",
            Err(_) => "denied",
        };
        let status = match &result {
            Ok(response) => response.status.to_string(),
            Err(AgentError::RedirectRefused(status)) => status.to_string(),
            Err(AgentError::InvalidResponse) => "invalid".to_owned(),
            Err(_) => "none".to_owned(),
        };
        let entry = agent_audit_entry(self.actor, service, operation, method, outcome, &status);
        self.audit
            .append(entry, now)
            .map_err(|_| AgentError::AuditFailure)?;
        result
    }
}

pub fn reject_unknown_service<A: AuditSink + ?Sized>(
    audit: &mut A,
    actor: Uuid,
    service: &str,
    now: u64,
) -> AgentError {
    let service = audit_label(service, MAX_SERVICE_NAME_BYTES);
    let entry = agent_audit_entry(actor, service, "UNKNOWN", "UNKNOWN", "denied", "none");
    match audit
        .check_ready(&entry, now)
        .and_then(|()| audit.append(entry, now))
    {
        Ok(()) => AgentError::Denied,
        Err(_) => AgentError::AuditFailure,
    }
}

fn audit_label(value: &str, maximum: usize) -> &str {
    if validate_operation_name(value, maximum).is_ok() {
        value
    } else {
        "INVALID"
    }
}

fn agent_audit_entry(
    actor: Uuid,
    service: &str,
    operation: &str,
    method: &str,
    outcome: &str,
    status: &str,
) -> AuditEntry {
    AuditEntry::new(AuditKind::AgentRequest, actor).with_detail(format!(
        "service={service} operation={operation} method={method} outcome={outcome} status={status}"
    ))
}

fn matching_route<'a>(
    service: &'a ServiceSpec,
    method: Method,
    path: &str,
) -> Option<&'a RouteSpec> {
    let (path_only, _) = split_request_path(path).ok()?;
    let segments = request_segments(path_only).ok()?;
    service.routes.iter().find(|route| {
        route.method == method
            && route.path.segments.len() == segments.len()
            && route
                .path
                .segments
                .iter()
                .zip(&segments)
                .all(|(expected, actual)| match expected {
                    PathSegment::Literal(value) => value == actual,
                    PathSegment::Argument { kind, .. } => {
                        validate_path_argument(actual, *kind).is_ok()
                    }
                })
    })
}

fn split_request_path(path: &str) -> AgentResult<(&str, Option<&str>)> {
    if path.is_empty()
        || path.len() > MAX_REQUEST_TARGET_BYTES
        || !path.starts_with('/')
        || path.starts_with("//")
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b'\\' | b'#' | b'@'))
    {
        return Err(AgentError::InvalidArguments);
    }
    let (path_only, query) = path
        .split_once('?')
        .map_or((path, None), |(path, query)| (path, Some(query)));
    if query.is_some_and(|query| query.is_empty() || query.contains('?')) {
        return Err(AgentError::InvalidArguments);
    }
    Ok((path_only, query))
}

fn request_segments(path: &str) -> AgentResult<Vec<&str>> {
    let segments = path[1..].split('/').collect::<Vec<_>>();
    if segments.is_empty()
        || segments.len() > MAX_PATH_SEGMENTS
        || segments.iter().any(|segment| segment.contains('%'))
    {
        return Err(AgentError::InvalidArguments);
    }
    Ok(segments)
}

fn build_request(
    service: &ServiceSpec,
    route: &RouteSpec,
    method: Method,
    path: &str,
    headers: &TypedHeaders,
    body: Option<&[u8]>,
) -> AgentResult<PreparedRequest> {
    if route.method != method || headers.len() > MAX_HEADERS || headers.is_empty() {
        return Err(AgentError::InvalidArguments);
    }
    match route.body_policy {
        BodyPolicy::Forbidden if body.is_some_and(|body| !body.is_empty()) => {
            return Err(AgentError::InvalidArguments);
        }
        _ => {}
    }
    let body = body.unwrap_or_default();
    if body.len() > MAX_REQUEST_BODY_BYTES {
        return Err(AgentError::InvalidArguments);
    }
    let target = render_request_target(route, path)?;
    let expected_headers = route.fixed_headers.len() + service.bindings.len();
    if headers.len() != expected_headers {
        return Err(AgentError::InvalidArguments);
    }
    let mut prepared_headers = Vec::with_capacity(expected_headers);
    let mut injections = Vec::new();
    for fixed in &route.fixed_headers {
        let value = headers
            .get(&fixed.name)
            .ok_or(AgentError::InvalidArguments)?;
        if value != &fixed.value {
            return Err(AgentError::InvalidArguments);
        }
        prepared_headers.push(RequestHeader {
            name: fixed.name.clone(),
            value: Zeroizing::new(value.clone()),
        });
    }
    for (binding_index, binding) in service.bindings.iter().enumerate() {
        let value = headers
            .get(&binding.header)
            .ok_or(AgentError::InvalidArguments)?;
        validate_header_name(&binding.header).map_err(|_| AgentError::InvalidArguments)?;
        validate_header_value(value, MAX_HEADER_VALUE_BYTES)
            .map_err(|_| AgentError::InvalidArguments)?;
        if value != &binding.expression() {
            return Err(AgentError::InvalidArguments);
        }
        let header_index = prepared_headers.len();
        prepared_headers.push(RequestHeader {
            name: binding.header.clone(),
            value: Zeroizing::new(value.clone()),
        });
        injections.push((header_index, binding_index));
    }
    let url = format!("{}{}", service.origin, target);
    Ok(PreparedRequest {
        request: AgentRequest {
            origin: service.origin.clone(),
            url: Zeroizing::new(url),
            method: route.method,
            headers: prepared_headers,
            body: Zeroizing::new(body.to_vec()),
        },
        injections,
    })
}

fn render_request_target(route: &RouteSpec, path: &str) -> AgentResult<String> {
    let (path_only, query) = split_request_path(path)?;
    let segments = request_segments(path_only)?;
    if segments.len() != route.path.segments.len() {
        return Err(AgentError::InvalidArguments);
    }
    let mut target = String::new();
    for (expected, actual) in route.path.segments.iter().zip(segments) {
        target.push('/');
        match expected {
            PathSegment::Literal(value) if value == actual => target.push_str(value),
            PathSegment::Literal(_) => return Err(AgentError::Denied),
            PathSegment::Argument { kind, .. } => {
                validate_path_argument(actual, *kind)?;
                target.push_str(actual);
            }
        }
    }
    let arguments = parse_query(query)?;
    match route.query_policy {
        QueryPolicy::Standard => append_standard_query(&mut target, route, &arguments)?,
        QueryPolicy::RestRead => append_rest_query(&mut target, &arguments)?,
    }
    if target.len() > MAX_REQUEST_TARGET_BYTES {
        return Err(AgentError::InvalidArguments);
    }
    Ok(target)
}

fn parse_query(query: Option<&str>) -> AgentResult<TypedArguments> {
    let mut arguments = TypedArguments::new();
    let Some(query) = query else {
        return Ok(arguments);
    };
    for pair in query.split('&') {
        if arguments.len() >= MAX_QUERY_KEYS {
            return Err(AgentError::InvalidArguments);
        }
        let (key, value) = pair.split_once('=').ok_or(AgentError::InvalidArguments)?;
        if key.is_empty() || key.contains('%') {
            return Err(AgentError::InvalidArguments);
        }
        let value = percent_decode(value)?;
        validate_query_value(&value)?;
        if arguments.insert(key.to_owned(), value).is_some() {
            return Err(AgentError::InvalidArguments);
        }
    }
    Ok(arguments)
}

fn percent_decode(value: &str) -> AgentResult<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(AgentError::InvalidArguments);
            }
            let byte = decoded_hex(bytes[index + 1], bytes[index + 2])
                .ok_or(AgentError::InvalidArguments)?;
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| AgentError::InvalidArguments)
}

fn append_standard_query(
    target: &mut String,
    route: &RouteSpec,
    arguments: &TypedArguments,
) -> AgentResult<()> {
    if arguments.keys().any(|key| !route.query_keys.contains(key)) {
        return Err(AgentError::InvalidArguments);
    }
    let mut has_query = false;
    for key in &route.query_keys {
        if let Some(value) = arguments.get(key) {
            append_query_value(target, &mut has_query, key, value)?;
        }
    }
    Ok(())
}

fn append_rest_query(target: &mut String, arguments: &TypedArguments) -> AgentResult<()> {
    const MAX_OFFSET: u64 = 1_000_000;

    let mut equality = arguments
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "select" | "limit" | "offset" | "order"));
    let equality = match (equality.next(), equality.next()) {
        (Some((column, value)), None) => {
            validate_sql_identifier(column).map_err(|_| AgentError::InvalidArguments)?;
            let value = value
                .strip_prefix("eq.")
                .ok_or(AgentError::InvalidArguments)?;
            Some((column, value))
        }
        (None, None) => None,
        _ => return Err(AgentError::InvalidArguments),
    };
    if let Some(select) = arguments.get("select") {
        validate_rest_select(select)?;
    }
    let limit = arguments.get("limit").map_or("100", String::as_str);
    if !valid_decimal(limit)
        || limit
            .parse::<u16>()
            .ok()
            .is_none_or(|limit| !(1..=100).contains(&limit))
    {
        return Err(AgentError::InvalidArguments);
    }
    if let Some(offset) = arguments.get("offset") {
        if !valid_decimal(offset)
            || offset
                .parse::<u64>()
                .ok()
                .is_none_or(|offset| offset > MAX_OFFSET)
        {
            return Err(AgentError::InvalidArguments);
        }
    }
    if let Some(order) = arguments.get("order") {
        let valid = order.rsplit_once('.').is_some_and(|(column, direction)| {
            validate_sql_identifier(column).is_ok() && matches!(direction, "asc" | "desc")
        });
        if !valid {
            return Err(AgentError::InvalidArguments);
        }
    }
    let mut has_query = false;
    if let Some((column, value)) = equality {
        target.push('?');
        has_query = true;
        target.push_str(column);
        target.push_str("=eq.");
        percent_encode(value, target)?;
    }
    for key in ["select", "limit", "offset", "order"] {
        let value = if key == "limit" {
            limit
        } else if let Some(value) = arguments.get(key) {
            value
        } else {
            continue;
        };
        append_query_value(target, &mut has_query, key, value)?;
    }
    Ok(())
}

fn append_query_value(
    target: &mut String,
    has_query: &mut bool,
    key: &str,
    value: &str,
) -> AgentResult<()> {
    validate_query_value(value)?;
    target.push(if *has_query { '&' } else { '?' });
    *has_query = true;
    target.push_str(key);
    target.push('=');
    percent_encode(value, target)
}

fn valid_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_rest_select(value: &str) -> AgentResult<()> {
    validate_query_value(value)?;
    if value == "*" {
        return Ok(());
    }
    if value
        .split(',')
        .all(|column| !column.is_empty() && validate_sql_identifier(column).is_ok())
    {
        Ok(())
    } else {
        Err(AgentError::InvalidArguments)
    }
}

fn validate_origin(origin: &str) -> AgentResult<()> {
    let authority = origin
        .strip_prefix("https://")
        .ok_or(AgentError::InvalidService)?;
    if origin.len() > MAX_ORIGIN_BYTES
        || authority.is_empty()
        || authority
            .bytes()
            .any(|byte| b"/\\@?#%".contains(&byte) || !byte.is_ascii())
    {
        return Err(AgentError::InvalidService);
    }
    let mut pieces = authority.split(':');
    let host = pieces.next().unwrap_or_default();
    let port = pieces.next();
    if pieces.next().is_some()
        || host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || url::Url::parse(origin)
            .ok()
            .is_some_and(|url| matches!(url.host(), Some(url::Host::Ipv4(_))))
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    {
        return Err(AgentError::InvalidService);
    }
    if let Some(port) = port {
        if port.is_empty()
            || port.len() > 5
            || (port.len() > 1 && port.starts_with('0'))
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().ok().is_none_or(|port| port == 0)
        {
            return Err(AgentError::InvalidService);
        }
    }
    Ok(())
}

fn validate_operation(operation: &str) -> AgentResult<()> {
    validate_operation_name(operation, MAX_OPERATION_BYTES)
}

fn validate_operation_name(value: &str, maximum: usize) -> AgentResult<()> {
    if value.is_empty()
        || value.len() > maximum
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        return Err(AgentError::InvalidService);
    }
    Ok(())
}

fn validate_identifier(value: &str) -> AgentResult<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(AgentError::InvalidService);
    }
    Ok(())
}

fn validate_sql_identifier(value: &str) -> AgentResult<()> {
    validate_identifier(value)?;
    if value
        .as_bytes()
        .first()
        .is_none_or(|byte| !(byte.is_ascii_alphabetic() || *byte == b'_'))
    {
        return Err(AgentError::InvalidService);
    }
    Ok(())
}

fn validate_record_binding(project: &str, record: &str) -> AgentResult<()> {
    if project.is_empty() || record.is_empty() || project.len() > 256 || record.len() > 256 {
        Err(AgentError::InvalidService)
    } else {
        Ok(())
    }
}

fn validate_placeholder_name(value: &str) -> AgentResult<()> {
    validate_sql_identifier(value)
}

fn validate_literal_segment(value: &str) -> AgentResult<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.len() > MAX_ARGUMENT_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(AgentError::InvalidService);
    }
    Ok(())
}

fn validate_path_argument(value: &str, kind: ArgumentKind) -> AgentResult<()> {
    if value.is_empty()
        || value.len() > MAX_ARGUMENT_BYTES
        || value == "."
        || value == ".."
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(AgentError::InvalidArguments);
    }
    let valid = match kind {
        ArgumentKind::Segment => value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')),
        ArgumentKind::NumericId => value.bytes().all(|byte| byte.is_ascii_digit()),
        ArgumentKind::Identifier => validate_sql_identifier(value).is_ok(),
    };
    if !valid
        || value
            .bytes()
            .any(|byte| matches!(byte, b'%' | b'/' | b'\\'))
    {
        return Err(AgentError::InvalidArguments);
    }
    Ok(())
}

fn validate_query_key(key: &str) -> AgentResult<()> {
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(AgentError::InvalidService);
    }
    Ok(())
}

fn validate_query_value(value: &str) -> AgentResult<()> {
    if value.len() > MAX_ARGUMENT_BYTES || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(AgentError::InvalidArguments);
    }
    Ok(())
}

fn validate_header_name(name: &str) -> AgentResult<()> {
    if name.is_empty()
        || name.len() > MAX_HEADER_NAME_BYTES
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(AgentError::InvalidService);
    }
    Ok(())
}

fn validate_header_value(value: &str, maximum: usize) -> AgentResult<()> {
    if value.len() > maximum || value.bytes().any(|byte| !(b' '..=b'~').contains(&byte)) {
        return Err(AgentError::InvalidService);
    }
    Ok(())
}

fn percent_encode(value: &str, output: &mut String) -> AgentResult<()> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if output.len() + 3 > MAX_REQUEST_TARGET_BYTES {
            return Err(AgentError::InvalidArguments);
        }
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    Ok(())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[derive(Clone, Copy)]
enum SecretEncoding {
    Json,
    Percent,
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decoded_hex(left: u8, right: u8) -> Option<u8> {
    Some(hex_value(left)? << 4 | hex_value(right)?)
}

fn encoded_widths(input: &[u8], expected: u8, encoding: SecretEncoding) -> ([usize; 3], usize) {
    let mut widths = [0; 3];
    let mut count = 0;
    if input.first() == Some(&expected) {
        widths[count] = 1;
        count += 1;
    }
    match encoding {
        SecretEncoding::Percent => {
            if input.len() >= 3
                && input[0] == b'%'
                && decoded_hex(input[1], input[2]) == Some(expected)
            {
                widths[count] = 3;
                count += 1;
            }
        }
        SecretEncoding::Json => {
            let short_escape = matches!(
                (expected, input.get(1)),
                (b'"', Some(b'"'))
                    | (b'\\', Some(b'\\'))
                    | (b'/', Some(b'/'))
                    | (0x08, Some(b'b'))
                    | (b'\t', Some(b't'))
                    | (b'\n', Some(b'n'))
                    | (0x0c, Some(b'f'))
                    | (b'\r', Some(b'r'))
            );
            if input.first() == Some(&b'\\') && short_escape {
                widths[count] = 2;
                count += 1;
            }
            if expected <= 0x7f
                && input.len() >= 6
                && input[..4] == *b"\\u00"
                && decoded_hex(input[4], input[5]) == Some(expected)
            {
                widths[count] = 6;
                count += 1;
            }
        }
    }
    widths[..count].sort_unstable_by(|left, right| right.cmp(left));
    (widths, count)
}

fn match_encoded_from(
    input: &[u8],
    secret: &[u8],
    encoding: SecretEncoding,
    input_index: usize,
    secret_index: usize,
    failed: &mut BTreeSet<(usize, usize)>,
) -> Option<usize> {
    if secret_index == secret.len() {
        return Some(input_index);
    }
    if !failed.insert((input_index, secret_index)) {
        return None;
    }
    let (widths, count) = encoded_widths(&input[input_index..], secret[secret_index], encoding);
    for width in &widths[..count] {
        if let Some(end) = match_encoded_from(
            input,
            secret,
            encoding,
            input_index + width,
            secret_index + 1,
            failed,
        ) {
            return Some(end);
        }
    }
    None
}

fn find_encoded(
    haystack: &[u8],
    needle: &[u8],
    encoding: SecretEncoding,
) -> Option<(usize, usize)> {
    for start in 0..haystack.len() {
        let mut failed = BTreeSet::new();
        if let Some(end) = match_encoded_from(haystack, needle, encoding, start, 0, &mut failed) {
            return Some((start, end - start));
        }
    }
    None
}

fn scrub_bytes(input: &[u8], secrets: &[&[u8]], maximum: usize) -> Vec<u8> {
    let mut secrets = secrets
        .iter()
        .copied()
        .filter(|secret| !secret.is_empty())
        .collect::<Vec<_>>();
    secrets.sort_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
    secrets.dedup();
    let mut output = Vec::with_capacity(input.len().min(maximum));
    let mut remaining = input;
    while !remaining.is_empty() && output.len() < maximum {
        let mut best: Option<(usize, usize)> = None;
        for secret in &secrets {
            let raw = find_bytes(remaining, secret).map(|index| (index, secret.len()));
            let json = remaining
                .contains(&b'\\')
                .then(|| find_encoded(remaining, secret, SecretEncoding::Json))
                .flatten();
            let percent = remaining
                .contains(&b'%')
                .then(|| find_encoded(remaining, secret, SecretEncoding::Percent))
                .flatten();
            for found in [raw, json, percent].into_iter().flatten() {
                let (index, length) = found;
                match best {
                    Some((best_index, best_length))
                        if best_index < index || (best_index == index && best_length >= length) => {
                    }
                    _ => best = Some(found),
                }
            }
        }
        let (index, length) = best.unwrap_or((remaining.len(), 0));
        let prefix_length = index.min(maximum - output.len());
        output.extend_from_slice(&remaining[..prefix_length]);
        if output.len() == maximum {
            break;
        }
        if length == 0 {
            break;
        }
        output
            .extend_from_slice(&REDACTED.as_bytes()[..REDACTED.len().min(maximum - output.len())]);
        remaining = &remaining[index + length..];
    }
    output
}

pub fn github_service(project: &str, record: &str) -> AgentResult<ServiceSpec> {
    let owner = PathSegment::Argument {
        name: "owner".to_owned(),
        kind: ArgumentKind::Segment,
    };
    let repo = PathSegment::Argument {
        name: "repo".to_owned(),
        kind: ArgumentKind::Segment,
    };
    let number = PathSegment::Argument {
        name: "number".to_owned(),
        kind: ArgumentKind::NumericId,
    };
    let base = vec![PathSegment::Literal("repos".to_owned()), owner, repo];
    let headers = vec![
        FixedHeader::new("accept", "application/vnd.github+json")?,
        FixedHeader::new("x-github-api-version", "2022-11-28")?,
        FixedHeader::new("user-agent", "openpass-agent")?,
    ];
    let list_query = ["page", "per_page"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let issues_query = [
        "assignee",
        "creator",
        "direction",
        "labels",
        "mentioned",
        "milestone",
        "page",
        "per_page",
        "since",
        "sort",
        "state",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let pulls_query = [
        "base",
        "direction",
        "head",
        "page",
        "per_page",
        "sort",
        "state",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let mut routes = Vec::new();
    for (operation, resource, query) in [
        ("issues.list", "issues", issues_query),
        ("pulls.list", "pulls", pulls_query),
    ] {
        let mut segments = base.clone();
        segments.push(PathSegment::Literal(resource.to_owned()));
        routes.push(RouteSpec::new(
            operation,
            Method::Get,
            PathTemplate::new(segments)?,
            query,
            headers.clone(),
            BodyPolicy::Forbidden,
        )?);
    }
    for (operation, resource) in [
        ("issues.detail", "issues"),
        ("issues.comments", "issues"),
        ("pulls.detail", "pulls"),
        ("pulls.comments", "pulls"),
    ] {
        let mut segments = base.clone();
        segments.push(PathSegment::Literal(resource.to_owned()));
        segments.push(number.clone());
        if operation.ends_with(".comments") {
            segments.push(PathSegment::Literal("comments".to_owned()));
        }
        routes.push(RouteSpec::new(
            operation,
            Method::Get,
            PathTemplate::new(segments)?,
            list_query.clone(),
            headers.clone(),
            BodyPolicy::Forbidden,
        )?);
    }
    ServiceSpec::new(
        "github",
        "https://api.github.com",
        routes,
        SecretBinding::new(project, record, "authorization", "Bearer ")?,
    )
}

pub fn rest_service(alias: &str, origin: &str, project: &str) -> AgentResult<ServiceSpec> {
    ServiceSpec::with_bindings(
        alias,
        origin,
        vec![RouteSpec::rest_read()?],
        Some(RecordBinding::new(project, "SUPABASE_URL")?),
        vec![
            SecretBinding::new(project, "SUPABASE_KEY", "apikey", "")?,
            SecretBinding::new(project, "SUPABASE_KEY", "authorization", "Bearer ")?,
        ],
    )
}

pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(GLOBAL_TIMEOUT))
            .max_response_header_size(MAX_RESPONSE_HEADER_BYTES)
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for UreqTransport {
    fn execute(&mut self, request: AgentRequest) -> Result<TransportResponse, TransportError> {
        use std::io::Read;

        let mut builder = ureq::http::Request::builder()
            .method(request.method.as_str())
            .uri(request.url());
        for header in request.headers() {
            builder = builder.header(header.name(), header.value());
        }
        let wire_request = builder
            .body(request.body().to_vec())
            .map_err(|_| TransportError::new("request construction failed"))?;
        let mut response = self.agent.run(wire_request).map_err(|error| {
            let mut sources = String::new();
            let mut source = std::error::Error::source(&error);
            while let Some(error) = source {
                if !sources.is_empty() {
                    sources.push_str(": ");
                }
                if sources.len() < MAX_HEADER_VALUE_BYTES {
                    let remaining = MAX_HEADER_VALUE_BYTES - sources.len();
                    sources.extend(error.to_string().chars().take(remaining));
                }
                source = error.source();
            }
            TransportError::with_sources(error.to_string(), sources)
        })?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Ok(TransportResponse::new(status, Vec::new()));
        }
        let mut body = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(MAX_RESPONSE_BODY_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| TransportError::new("response read failed"))?;
        Ok(TransportResponse::new(status, body))
    }
}

#[cfg(test)]
mod tests {
    use super::scrub_bytes;
    use crate::policy::REDACTED;

    #[test]
    fn scrubber_covers_json_control_escapes_and_raw_invalid_utf8() {
        let secret = b"left\tmiddle\nright";
        for encoded in [
            &b"left\\tmiddle\\nright"[..],
            &b"left\\u0009middle\\u000Aright"[..],
        ] {
            let mut input = vec![0xff];
            input.extend_from_slice(encoded);
            input.push(0xfe);
            let mut expected = vec![0xff];
            expected.extend_from_slice(REDACTED.as_bytes());
            expected.push(0xfe);
            assert_eq!(scrub_bytes(&input, &[secret], 1024), expected);
        }
    }
}
