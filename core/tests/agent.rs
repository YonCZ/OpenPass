use std::cell::Cell;
use std::collections::BTreeSet;

use openpass_core::agent::{
    AgentError, AgentGateway, AgentRequest, AgentRequestPlan, BodyPolicy, FixedHeader, Method,
    PathTemplate, RouteSpec, SecretBinding, ServiceSpec, Transport, TransportError,
    TransportResponse, TypedHeaders, UreqTransport, github_service, reject_unknown_service,
    rest_service,
};
use openpass_core::audit::{
    AuditEntry, AuditKind, AuditLog, AuditSink, MAX_EVENTS, PersistentAuditLog, SharedAudit,
};
use openpass_core::error::{Error, Result};
use openpass_core::model::SecretKind;
use openpass_core::policy::Policy;
use openpass_core::records::{Authorization, VaultRecords};
use uuid::Uuid;
use zeroize::Zeroizing;

const SECRET: &str = "secret-canary-7f3a";

#[derive(Debug)]
struct RequestObservation {
    url: String,
    method: Method,
    headers: Vec<(String, String)>,
    debug: String,
    body: Vec<u8>,
}

enum Behavior {
    Respond(u16, Vec<u8>),
    Fail(String),
}

#[derive(Default)]
struct FakeTransport {
    calls: usize,
    observations: Vec<RequestObservation>,
    behavior: Option<Behavior>,
}

impl FakeTransport {
    fn responding(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            behavior: Some(Behavior::Respond(status, body.into())),
            ..Self::default()
        }
    }

    fn failing(message: &str) -> Self {
        Self {
            behavior: Some(Behavior::Fail(message.to_owned())),
            ..Self::default()
        }
    }
}

impl Transport for FakeTransport {
    fn execute(
        &mut self,
        request: AgentRequest,
    ) -> std::result::Result<TransportResponse, TransportError> {
        self.calls += 1;
        self.observations.push(RequestObservation {
            url: request.url().to_owned(),
            method: request.method(),
            headers: request
                .headers()
                .iter()
                .map(|header| (header.name().to_owned(), header.value().to_owned()))
                .collect(),
            debug: format!("{request:?}"),
            body: request.body().to_vec(),
        });
        match self.behavior.take().expect("one response per execution") {
            Behavior::Respond(status, body) => Ok(TransportResponse::new(status, body)),
            Behavior::Fail(message) => Err(TransportError::new(message)),
        }
    }
}

struct CountingAuthorization<'a> {
    policy: &'a Policy,
    calls: Cell<usize>,
}

impl Authorization for CountingAuthorization<'_> {
    fn authorize(&self, project: &str, name: &str, now: u64) -> Result<()> {
        self.calls.set(self.calls.get() + 1);
        self.policy.authorize(project, name, now)
    }
}

struct UnavailableAudit;

impl AuditSink for UnavailableAudit {
    fn check_ready(&mut self, _entry: &AuditEntry, _timestamp: u64) -> Result<()> {
        Err(Error::CallbackFailed)
    }

    fn append(&mut self, _entry: AuditEntry, _timestamp: u64) -> Result<()> {
        panic!("an unavailable sink cannot append")
    }
}

struct LateFailureAudit;

impl AuditSink for LateFailureAudit {
    fn check_ready(&mut self, _entry: &AuditEntry, _timestamp: u64) -> Result<()> {
        Ok(())
    }

    fn append(&mut self, _entry: AuditEntry, _timestamp: u64) -> Result<()> {
        Err(Error::CallbackFailed)
    }
}

fn actor() -> Uuid {
    Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap()
}

fn device() -> Uuid {
    Uuid::parse_str("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap()
}

fn records_with_secret(secret: &str) -> (VaultRecords, Policy) {
    let mut records = VaultRecords::new(Uuid::new_v4(), device());
    let mut policy = Policy::new();
    policy.grant("acme", "GITHUB_TOKEN", 60, 0).unwrap();
    records
        .create(
            "acme",
            "GITHUB_TOKEN",
            SecretKind::ApiKey,
            secret.to_owned(),
            &policy,
            0,
        )
        .unwrap();
    (records, policy)
}

fn headers(entries: &[(&str, &str)]) -> TypedHeaders {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn github_headers(record: &str) -> TypedHeaders {
    headers(&[
        ("accept", "application/vnd.github+json"),
        ("authorization", &format!("Bearer ${{{record}}}")),
        ("user-agent", "openpass-agent"),
        ("x-github-api-version", "2022-11-28"),
    ])
}

fn custom_headers(prefix: &str) -> TypedHeaders {
    headers(&[
        ("accept", "text/plain"),
        ("authorization", &format!("{prefix}${{GITHUB_TOKEN}}")),
    ])
}

fn make_gateway(transport: FakeTransport) -> AgentGateway<FakeTransport> {
    AgentGateway::new(transport, actor(), AuditLog::new())
}

fn custom_service(method: Method, prefix: &str) -> ServiceSpec {
    let route = RouteSpec::new(
        "test.read",
        method,
        PathTemplate::parse("/v1/items/{id}").unwrap(),
        vec!["state".to_owned()],
        vec![FixedHeader::new("accept", "text/plain").unwrap()],
        BodyPolicy::Optional,
    )
    .unwrap();
    ServiceSpec::new(
        "test",
        "https://api.example.com",
        vec![route],
        SecretBinding::new("acme", "GITHUB_TOKEN", "authorization", prefix).unwrap(),
    )
    .unwrap()
}

#[test]
fn request_plan_binds_canonical_request_without_secret_resolution_or_body_disclosure() {
    let service = custom_service(Method::Post, "Bearer ");
    let body = br#"{"title":"private-body-canary"}"#;
    let plan = AgentRequestPlan::new(
        &service,
        Method::Post,
        "/v1/items/42?state=open",
        &custom_headers("Bearer "),
        Some(body),
    )
    .unwrap();
    assert_eq!(plan.service(), "test");
    assert_eq!(plan.operation(), "test.read");
    assert_eq!(plan.origin(), "https://api.example.com");
    assert_eq!(plan.target(), "/v1/items/42?state=open");
    assert_eq!(plan.method(), Method::Post);
    assert_eq!(plan.records().len(), 1);
    assert_eq!(plan.records()[0].project(), "acme");
    assert_eq!(plan.records()[0].record(), "GITHUB_TOKEN");
    assert_ne!(plan.request_digest(), &[0; 32]);
    let debug = format!("{plan:?}");
    assert!(!debug.contains("private-body-canary"));
    assert!(!debug.contains(SECRET));
    assert!(!debug.contains("text/plain"));

    let changed_body = AgentRequestPlan::new(
        &service,
        Method::Post,
        "/v1/items/42?state=open",
        &custom_headers("Bearer "),
        Some(br#"{"title":"changed"}"#),
    )
    .unwrap();
    assert_ne!(plan.body_digest(), changed_body.body_digest());
    assert_ne!(plan.request_digest(), changed_body.request_digest());

    let changed_headers = AgentRequestPlan::new(
        &service,
        Method::Post,
        "/v1/items/42?state=open",
        &custom_headers("Token "),
        Some(body),
    );
    assert_eq!(changed_headers, Err(AgentError::InvalidArguments));

    let absent_body = AgentRequestPlan::new(
        &service,
        Method::Post,
        "/v1/items/42?state=open",
        &custom_headers("Bearer "),
        None,
    )
    .unwrap();
    assert_ne!(plan.body_digest(), absent_body.body_digest());
    assert_eq!(
        AgentRequestPlan::new(
            &service,
            Method::Get,
            "/v1/items/42?state=open",
            &custom_headers("Bearer "),
            Some(body),
        ),
        Err(AgentError::Denied)
    );
}

#[test]
fn executes_only_the_exact_route_and_approved_headers() {
    let (records, policy) = records_with_secret(SECRET);
    let mut gateway = make_gateway(FakeTransport::responding(200, "ok"));
    let response = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            Method::Get,
            "/repos/openai/openpass/issues?state=all%20open&per_page=20",
            &github_headers("GITHUB_TOKEN"),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), "ok");
    assert_eq!(gateway.transport().calls, 1);
    let observed = &gateway.transport().observations[0];
    assert_eq!(observed.method, Method::Get);
    assert_eq!(
        observed.url,
        "https://api.github.com/repos/openai/openpass/issues?per_page=20&state=all%20open"
    );
    assert_eq!(
        observed.headers,
        vec![
            (
                "accept".to_owned(),
                "application/vnd.github+json".to_owned()
            ),
            ("x-github-api-version".to_owned(), "2022-11-28".to_owned()),
            ("user-agent".to_owned(), "openpass-agent".to_owned()),
            ("authorization".to_owned(), format!("Bearer {SECRET}")),
        ]
    );
    assert!(observed.body.is_empty());
    assert!(!observed.debug.contains(SECRET));
    assert!(!observed.debug.contains("/repos/"));
    assert!(!observed.debug.contains("Bearer "));
}

#[test]
fn github_template_is_read_only_and_covers_bounded_routes() {
    let service = github_service("acme", "GITHUB_TOKEN").unwrap();
    let operations = service
        .routes()
        .iter()
        .map(|route| (route.operation(), route.method()))
        .collect::<BTreeSet<_>>();
    assert_eq!(operations.len(), 6);
    assert!(operations.iter().all(|(_, method)| *method == Method::Get));
    let (records, policy) = records_with_secret(SECRET);
    for (path, suffix) in [
        ("/repos/openai/openpass/issues", "/issues"),
        ("/repos/openai/openpass/issues/42", "/issues/42"),
        (
            "/repos/openai/openpass/issues/42/comments",
            "/issues/42/comments",
        ),
        ("/repos/openai/openpass/pulls", "/pulls"),
        ("/repos/openai/openpass/pulls/42", "/pulls/42"),
        (
            "/repos/openai/openpass/pulls/42/comments",
            "/pulls/42/comments",
        ),
    ] {
        let mut gateway = make_gateway(FakeTransport::responding(200, "ok"));
        gateway
            .execute(
                &records,
                &service,
                Method::Get,
                path,
                &github_headers("GITHUB_TOKEN"),
                None,
                &policy,
                1,
            )
            .unwrap();
        assert_eq!(
            gateway.transport().observations[0].url,
            format!("https://api.github.com/repos/openai/openpass{suffix}")
        );
    }
}

#[test]
fn wrong_routes_headers_methods_arguments_and_bodies_precede_authorization() {
    let (records, policy) = records_with_secret(SECRET);
    let authorization = CountingAuthorization {
        policy: &policy,
        calls: Cell::new(0),
    };
    let service = github_service("acme", "GITHUB_TOKEN").unwrap();
    let valid_path = "/repos/openai/openpass/issues";
    let mut cases = vec![
        (
            Method::Get,
            "/repos/openai/openpass/issues/abc/extra",
            github_headers("GITHUB_TOKEN"),
            None,
        ),
        (
            Method::Post,
            valid_path,
            github_headers("GITHUB_TOKEN"),
            None,
        ),
        (
            Method::Get,
            "/repos/openai/issues",
            github_headers("GITHUB_TOKEN"),
            None,
        ),
        (
            Method::Get,
            "/repos/open%2fevil/openpass/issues",
            github_headers("GITHUB_TOKEN"),
            None,
        ),
        (
            Method::Get,
            "/repos/openai/openpass/issues?unexpected=x",
            github_headers("GITHUB_TOKEN"),
            None,
        ),
        (
            Method::Get,
            valid_path,
            github_headers("GITHUB_TOKEN"),
            Some(&b"forbidden"[..]),
        ),
        (Method::Get, valid_path, TypedHeaders::new(), None),
        (
            Method::Get,
            valid_path,
            headers(&[("authorization", "Bearer ${GITHUB_TOKEN}")]),
            None,
        ),
    ];
    for (name, value) in [
        ("authorization", SECRET),
        ("authorization", "Bearer actual-secret"),
        ("authorization", "${UNKNOWN}"),
        ("authorization", "Bearer ${UNKNOWN}"),
        ("authorization", "Bearer ${GITHUB_TOKEN}${GITHUB_TOKEN}"),
        ("authorization", "Token ${GITHUB_TOKEN}"),
        ("authorization", "Bearer ${GITHUB_TOKEN} suffix"),
        ("accept", "text/plain"),
        ("Accept", "application/vnd.github+json"),
    ] {
        let mut modified = github_headers("GITHUB_TOKEN");
        modified.remove(name);
        modified.insert(name.to_owned(), value.to_owned());
        cases.push((Method::Get, valid_path, modified, None));
    }
    for (method, path, headers, body) in cases {
        let mut gateway = make_gateway(FakeTransport::default());
        assert!(
            gateway
                .execute(
                    &records,
                    &service,
                    method,
                    path,
                    &headers,
                    body,
                    &authorization,
                    1,
                )
                .is_err(),
            "{method:?} {path} {headers:?}"
        );
        assert_eq!(gateway.transport().calls, 0);
    }
    assert_eq!(authorization.calls.get(), 0);
}

#[test]
fn expired_wrong_and_revoked_grants_never_reach_transport() {
    let (records, mut policy) = records_with_secret(SECRET);
    let service = github_service("acme", "GITHUB_TOKEN").unwrap();
    for now in [60, 100] {
        let mut gateway = make_gateway(FakeTransport::default());
        assert_eq!(
            gateway.execute(
                &records,
                &service,
                Method::Get,
                "/repos/openai/openpass/issues",
                &github_headers("GITHUB_TOKEN"),
                None,
                &policy,
                now,
            ),
            Err(AgentError::Denied)
        );
        assert_eq!(gateway.transport().calls, 0);
    }
    assert!(policy.revoke("acme", "GITHUB_TOKEN"));
    let wrong_project = github_service("other", "GITHUB_TOKEN").unwrap();
    for service in [&service, &wrong_project] {
        let mut gateway = make_gateway(FakeTransport::default());
        assert_eq!(
            gateway.execute(
                &records,
                service,
                Method::Get,
                "/repos/openai/openpass/issues",
                &github_headers("GITHUB_TOKEN"),
                None,
                &policy,
                1,
            ),
            Err(AgentError::Denied)
        );
        assert_eq!(gateway.transport().calls, 0);
    }
}

#[test]
fn invalid_stored_header_content_fails_before_transport_without_leaks() {
    for secret in [
        "secret-with-cr\rsuffix".to_owned(),
        "secret-with-lf\nsuffix".to_owned(),
        "secret-with-nul\0suffix".to_owned(),
        "secret-with-tab\tsuffix".to_owned(),
        "secret-with-del\u{7f}suffix".to_owned(),
        "sécret".to_owned(),
        "x".repeat(1_024),
        "x".repeat(1_025),
    ] {
        let (records, policy) = records_with_secret(&secret);
        let service = custom_service(Method::Get, "Bearer ");
        let mut gateway = make_gateway(FakeTransport::default());
        let error = gateway
            .execute(
                &records,
                &service,
                Method::Get,
                "/v1/items/abc",
                &custom_headers("Bearer "),
                None,
                &policy,
                1,
            )
            .unwrap_err();
        assert_eq!(error, AgentError::Denied);
        assert_eq!(gateway.transport().calls, 0);
        let event = gateway.audit().events().last().unwrap();
        for rendered in [
            error.to_string(),
            format!("{error:?}"),
            event.detail().to_owned(),
            format!("{event:?}"),
        ] {
            assert!(!rendered.contains(&secret));
        }
    }
}

#[test]
fn scrubs_raw_json_and_percent_encoded_secrets_around_invalid_utf8() {
    let secret = "quo\"te\\path";
    let (records, policy) = records_with_secret(secret);
    let service = custom_service(Method::Get, "Bearer ");
    let mut body = vec![0xff];
    body.extend_from_slice(
        br#"{"raw":"quo\"te\\path","json":"Bearer quo\"te\\path","unicode":"Bearer quo\u0022te\u005Cpath","percent":"Bear%65r%20quo%22te%5c%70ath"}"#,
    );
    body.push(0xfe);
    let mut gateway = make_gateway(FakeTransport::responding(200, body));
    let response = gateway
        .execute(
            &records,
            &service,
            Method::Get,
            "/v1/items/abc",
            &custom_headers("Bearer "),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert!(!response.body().contains(secret));
    assert!(!response.body().contains("Bearer "));
    assert!(response.body().contains("[REDACTED]"));
    assert_eq!(gateway.transport().calls, 1);
}

#[test]
fn redirects_errors_and_response_bounds_never_echo_secrets() {
    let (records, policy) = records_with_secret(SECRET);
    for status in [300, 301, 302, 303, 307, 308, 399] {
        let mut gateway = make_gateway(FakeTransport::responding(
            status,
            format!("Location: https://evil.example/{SECRET}"),
        ));
        assert_eq!(
            gateway.execute(
                &records,
                &custom_service(Method::Get, "Bearer "),
                Method::Get,
                "/v1/items/abc",
                &custom_headers("Bearer "),
                None,
                &policy,
                1,
            ),
            Err(AgentError::RedirectRefused(status))
        );
    }
    let mut gateway = make_gateway(FakeTransport::failing(&format!(
        "request https://api.example.com/{SECRET} Authorization: Bearer {SECRET}"
    )));
    let error = gateway
        .execute(
            &records,
            &custom_service(Method::Get, "Bearer "),
            Method::Get,
            "/v1/items/abc",
            &custom_headers("Bearer "),
            None,
            &policy,
            1,
        )
        .unwrap_err();
    assert_eq!(error, AgentError::TransportFailure);
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains(SECRET));
    }
    let mut gateway = make_gateway(FakeTransport::responding(200, vec![b'x'; 64 * 1024 + 1]));
    assert_eq!(
        gateway.execute(
            &records,
            &custom_service(Method::Get, "Bearer "),
            Method::Get,
            "/v1/items/abc",
            &custom_headers("Bearer "),
            None,
            &policy,
            1,
        ),
        Err(AgentError::InvalidResponse)
    );
}

#[test]
fn request_bodies_are_bounded_by_route_policy() {
    let (records, policy) = records_with_secret(SECRET);
    let service = custom_service(Method::Post, "Bearer ");
    let mut gateway = make_gateway(FakeTransport::responding(200, "ok"));
    let response = gateway
        .execute(
            &records,
            &service,
            Method::Post,
            "/v1/items/abc",
            &custom_headers("Bearer "),
            Some(b"bounded"),
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), "ok");
    assert_eq!(gateway.transport().observations[0].body, b"bounded");
    let mut gateway = make_gateway(FakeTransport::default());
    assert_eq!(
        gateway.execute(
            &records,
            &service,
            Method::Post,
            "/v1/items/abc",
            &custom_headers("Bearer "),
            Some(vec![b'x'; 64 * 1024 + 1].as_slice()),
            &policy,
            1,
        ),
        Err(AgentError::InvalidArguments)
    );
    assert_eq!(gateway.transport().calls, 0);
}

#[test]
fn audit_is_structured_bounded_and_free_of_request_data() {
    let (records, policy) = records_with_secret(SECRET);
    let mut gateway = make_gateway(FakeTransport::responding(200, SECRET));
    let response = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            Method::Get,
            &format!("/repos/openai/openpass/issues?state={SECRET}"),
            &github_headers("GITHUB_TOKEN"),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), "[REDACTED]");
    let event = gateway.audit().events().last().unwrap();
    assert_eq!(event.kind(), AuditKind::AgentRequest);
    assert_eq!(
        event.detail(),
        "service=github operation=issues.list method=GET outcome=success status=200"
    );
    for forbidden in [
        SECRET,
        "/repos",
        "openai",
        "openpass",
        "authorization",
        "Bearer",
    ] {
        assert!(!event.detail().contains(forbidden));
    }
    gateway.audit().verify().unwrap();
    let encoded = gateway.audit().to_deterministic_cbor().unwrap();
    let decoded = AuditLog::from_deterministic_cbor(&encoded).unwrap();
    assert_eq!(decoded, *gateway.audit());
}

#[test]
fn audit_preflight_and_append_rules_hold() {
    let (records, policy) = records_with_secret(SECRET);
    let authorization = CountingAuthorization {
        policy: &policy,
        calls: Cell::new(0),
    };
    let service = github_service("acme", "GITHUB_TOKEN").unwrap();
    let mut unavailable =
        AgentGateway::with_audit_sink(FakeTransport::default(), actor(), UnavailableAudit);
    assert_eq!(
        unavailable.execute(
            &records,
            &service,
            Method::Get,
            "/repos/openai/openpass/issues",
            &github_headers("GITHUB_TOKEN"),
            None,
            &authorization,
            1,
        ),
        Err(AgentError::AuditFailure)
    );
    assert_eq!(unavailable.transport().calls, 0);
    assert_eq!(authorization.calls.get(), 0);

    let mut full = AuditLog::new();
    for timestamp in 0..MAX_EVENTS {
        full.append(
            AuditEntry::new(AuditKind::AgentRequest, actor()),
            timestamp as u64,
        )
        .unwrap();
    }
    let mut gateway = AgentGateway::new(FakeTransport::default(), actor(), full);
    assert_eq!(
        gateway.execute(
            &records,
            &service,
            Method::Get,
            "/repos/openai/openpass/issues",
            &github_headers("GITHUB_TOKEN"),
            None,
            &authorization,
            1,
        ),
        Err(AgentError::AuditFailure)
    );
    assert_eq!(gateway.transport().calls, 0);
    assert_eq!(authorization.calls.get(), 0);

    let mut gateway = AgentGateway::with_audit_sink(
        FakeTransport::responding(200, SECRET),
        actor(),
        LateFailureAudit,
    );
    assert_eq!(
        gateway.execute(
            &records,
            &service,
            Method::Get,
            "/repos/openai/openpass/issues",
            &github_headers("GITHUB_TOKEN"),
            None,
            &policy,
            1,
        ),
        Err(AgentError::AuditFailure)
    );
    assert_eq!(gateway.transport().calls, 1);
}

#[test]
fn persistent_and_shared_audits_survive_recreation() {
    let directory = std::env::temp_dir().join(format!("openpass-agent-audit-{}", Uuid::new_v4()));
    let path = directory.join("nested").join("audit.cbor");
    let (records, policy) = records_with_secret(SECRET);
    {
        let sink = PersistentAuditLog::open_with_directories(&path).unwrap();
        let shared = SharedAudit::new(sink);
        let mut first = AgentGateway::with_audit_sink(
            FakeTransport::responding(200, "ok"),
            actor(),
            shared.clone(),
        );
        first
            .execute(
                &records,
                &github_service("acme", "GITHUB_TOKEN").unwrap(),
                Method::Get,
                "/repos/openai/openpass/issues",
                &github_headers("GITHUB_TOKEN"),
                None,
                &policy,
                1,
            )
            .unwrap();
        assert_eq!(
            reject_unknown_service(&mut shared.clone(), actor(), "../../invalid", 2),
            AgentError::Denied
        );
    }
    let reopened = PersistentAuditLog::open_with_directories(&path).unwrap();
    assert_eq!(reopened.events().len(), 2);
    assert!(
        reopened.events()[1]
            .detail()
            .starts_with("service=INVALID ")
    );
    reopened.log().verify().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn rejects_unsafe_service_configuration() {
    for origin in [
        "http://api.example.com",
        "https://api.example.com/",
        "https://api.example.com/path",
        "https://user@api.example.com",
        "https://api.example.com#fragment",
        "https://api.example.com?query=x",
        "https://api.example.com/%2f",
        "https://API.EXAMPLE.COM",
        "https://127.0.0.1",
        "https://localhost",
        "https://service.localhost:8443",
        "https://api.example.com:0",
        "https://api.example.com:0443",
        "https://api.example.com:65536",
    ] {
        assert!(
            ServiceSpec::new(
                "test",
                origin,
                vec![
                    RouteSpec::new(
                        "test.read",
                        Method::Get,
                        PathTemplate::parse("/items").unwrap(),
                        Vec::new(),
                        Vec::new(),
                        BodyPolicy::Forbidden,
                    )
                    .unwrap()
                ],
                SecretBinding::new("acme", "GITHUB_TOKEN", "authorization", "Bearer ").unwrap(),
            )
            .is_err(),
            "{origin}"
        );
    }
    for template in [
        "",
        "/",
        "items",
        "/items/",
        "/items//id",
        "/items/.",
        "/items/..",
        "/items/%2f",
        "/items?x=y",
        "/items#fragment",
        "/items/{id}/{id}",
        "/items/{}",
    ] {
        assert!(PathTemplate::parse(template).is_err(), "{template}");
    }
    for name in ["Authorization", "bad header", "bad\rheader", "", "é"] {
        assert!(FixedHeader::new(name, "safe").is_err());
    }
    for value in [
        "bad\rvalue",
        "bad\nvalue",
        "bad\0value",
        "bad\tvalue",
        "bad\u{7f}value",
        "sécret",
    ] {
        assert!(FixedHeader::new("accept", value).is_err());
        assert!(SecretBinding::new("acme", "GITHUB_TOKEN", "authorization", value).is_err());
    }
    for record in ["", "9TOKEN", "TOKEN-NAME", "TOKEN NAME", "TOKEN${X}"] {
        assert!(SecretBinding::new("acme", record, "authorization", "Bearer ").is_err());
    }
}

#[test]
fn rejects_duplicate_operations_targets_and_injection_collisions() {
    let template = PathTemplate::parse("/items").unwrap();
    let route = RouteSpec::new(
        "test.read",
        Method::Get,
        template,
        Vec::new(),
        vec![FixedHeader::new("accept", "text/plain").unwrap()],
        BodyPolicy::Forbidden,
    )
    .unwrap();
    let binding = SecretBinding::new("acme", "GITHUB_TOKEN", "authorization", "Bearer ").unwrap();
    assert!(
        ServiceSpec::new(
            "test",
            "https://api.example.com",
            vec![route.clone(), route],
            binding.clone(),
        )
        .is_err()
    );
    let colliding = RouteSpec::new(
        "test.read",
        Method::Get,
        PathTemplate::parse("/items").unwrap(),
        Vec::new(),
        vec![FixedHeader::new("authorization", "fixed").unwrap()],
        BodyPolicy::Forbidden,
    )
    .unwrap();
    assert!(ServiceSpec::new("test", "https://api.example.com", vec![colliding], binding).is_err());
}

#[test]
fn missing_records_expose_only_binding_metadata_without_transport() {
    let records = VaultRecords::new(Uuid::new_v4(), device());
    let mut policy = Policy::new();
    policy.grant("acme", "GITHUB_TOKEN", 60, 0).unwrap();
    let mut gateway = make_gateway(FakeTransport::default());
    let error = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            Method::Get,
            "/repos/openai/openpass/issues",
            &github_headers("GITHUB_TOKEN"),
            None,
            &policy,
            1,
        )
        .unwrap_err();
    let AgentError::MissingRecord(missing) = error else {
        panic!("expected missing credential metadata");
    };
    assert_eq!(missing.project(), "acme");
    assert_eq!(missing.record(), "GITHUB_TOKEN");
    assert_eq!(missing.kind(), SecretKind::ApiKey);
    assert_eq!(gateway.transport().calls, 0);
    assert!(!format!("{missing:?}").contains(SECRET));
}

#[test]
fn injected_secret_executes_once_without_vault_record_resolution() {
    let records = VaultRecords::new(Uuid::new_v4(), device());
    let mut policy = Policy::new();
    policy.grant("acme", "GITHUB_TOKEN", 60, 0).unwrap();
    let authorization = CountingAuthorization {
        policy: &policy,
        calls: Cell::new(0),
    };
    let injected = "OPENPASS-EPHEMERAL-CANARY-8a31".to_owned();
    let mut gateway = make_gateway(FakeTransport::responding(200, injected.clone()));
    let response = gateway
        .execute_injected(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            Method::Get,
            "/repos/openai/openpass/issues",
            &github_headers("GITHUB_TOKEN"),
            None,
            "acme",
            "GITHUB_TOKEN",
            Zeroizing::new(injected.as_bytes().to_vec()),
            &authorization,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), "[REDACTED]");
    assert_eq!(gateway.transport().calls, 1);
    assert_eq!(authorization.calls.get(), 1);
    assert_eq!(
        gateway.audit().events().last().unwrap().detail(),
        "service=github operation=issues.list method=GET outcome=consumed status=none"
    );
    assert_eq!(
        gateway.transport().observations[0]
            .headers
            .last()
            .unwrap()
            .1,
        format!("Bearer {injected}")
    );
}

#[test]
fn injected_secret_shared_headers_have_one_authorization_and_transport() {
    let origin = "https://abcdefghijklmnopqrst.supabase.co";
    let mut records = VaultRecords::new(Uuid::new_v4(), device());
    let mut policy = Policy::new();
    for name in ["SUPABASE_URL", "SUPABASE_KEY"] {
        policy.grant("acme", name, 60, 0).unwrap();
    }
    let endpoint = records
        .create(
            "acme",
            "SUPABASE_URL",
            SecretKind::Env,
            origin.to_owned(),
            &policy,
            0,
        )
        .unwrap();
    let authorization = CountingAuthorization {
        policy: &policy,
        calls: Cell::new(0),
    };
    let injected = "OPENPASS-SHARED-EPHEMERAL-CANARY-a95c".to_owned();
    let mut gateway = make_gateway(FakeTransport::responding(200, "ok"));
    let response = gateway
        .execute_injected(
            &records,
            &rest_service("supabase.acme", origin, "acme").unwrap(),
            Method::Get,
            "/rest/v1/people?limit=1",
            &headers(&[
                ("apikey", "${SUPABASE_KEY}"),
                ("authorization", "Bearer ${SUPABASE_KEY}"),
            ]),
            None,
            "acme",
            "SUPABASE_KEY",
            Zeroizing::new(injected.as_bytes().to_vec()),
            &authorization,
            1,
        )
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(gateway.transport().calls, 1);
    assert_eq!(authorization.calls.get(), 2);
    assert_eq!(gateway.transport().observations[0].headers[0].1, injected);

    records
        .update(
            endpoint,
            1,
            "https://tsrqponmlkjihgfedcba.supabase.co".to_owned(),
            &policy,
            1,
        )
        .unwrap();
    authorization.calls.set(0);
    let mut denied = make_gateway(FakeTransport::default());
    assert_eq!(
        denied.execute_injected(
            &records,
            &rest_service("supabase.acme", origin, "acme").unwrap(),
            Method::Get,
            "/rest/v1/people?limit=1",
            &headers(&[
                ("apikey", "${SUPABASE_KEY}"),
                ("authorization", "Bearer ${SUPABASE_KEY}"),
            ]),
            None,
            "acme",
            "SUPABASE_KEY",
            Zeroizing::new(injected.as_bytes().to_vec()),
            &authorization,
            2,
        ),
        Err(AgentError::Denied)
    );
    assert_eq!(denied.transport().calls, 0);
    assert_eq!(authorization.calls.get(), 1);
}

#[test]
fn injected_rejects_invalid_secret_binding_and_origin_without_retries() {
    let records = VaultRecords::new(Uuid::new_v4(), device());
    let mut policy = Policy::new();
    policy.grant("acme", "GITHUB_TOKEN", 60, 0).unwrap();
    let service = github_service("acme", "GITHUB_TOKEN").unwrap();
    for (project, record, secret, expected_authorizations) in [
        ("other", "GITHUB_TOKEN", SECRET.as_bytes(), 0),
        ("acme", "OTHER", SECRET.as_bytes(), 0),
        ("acme", "GITHUB_TOKEN", &[0xc3, 0x28], 0),
        ("acme", "GITHUB_TOKEN", b"bad\nheader", 1),
    ] {
        let authorization = CountingAuthorization {
            policy: &policy,
            calls: Cell::new(0),
        };
        let mut gateway = make_gateway(FakeTransport::default());
        assert_eq!(
            gateway.execute_injected(
                &records,
                &service,
                Method::Get,
                "/repos/openai/openpass/issues",
                &github_headers("GITHUB_TOKEN"),
                None,
                project,
                record,
                Zeroizing::new(secret.to_vec()),
                &authorization,
                1,
            ),
            Err(AgentError::Denied)
        );
        assert_eq!(gateway.transport().calls, 0);
        assert_eq!(authorization.calls.get(), expected_authorizations);
    }
}

#[test]
fn injected_audit_failures_happen_before_authorization_and_transport() {
    let records = VaultRecords::new(Uuid::new_v4(), device());
    let mut policy = Policy::new();
    policy.grant("acme", "GITHUB_TOKEN", 60, 0).unwrap();
    let authorization = CountingAuthorization {
        policy: &policy,
        calls: Cell::new(0),
    };
    for sink in [0, 1] {
        let secret = Zeroizing::new(SECRET.as_bytes().to_vec());
        let result = if sink == 0 {
            AgentGateway::with_audit_sink(FakeTransport::default(), actor(), UnavailableAudit)
                .execute_injected(
                    &records,
                    &github_service("acme", "GITHUB_TOKEN").unwrap(),
                    Method::Get,
                    "/repos/openai/openpass/issues",
                    &github_headers("GITHUB_TOKEN"),
                    None,
                    "acme",
                    "GITHUB_TOKEN",
                    secret,
                    &authorization,
                    1,
                )
        } else {
            AgentGateway::with_audit_sink(FakeTransport::default(), actor(), LateFailureAudit)
                .execute_injected(
                    &records,
                    &github_service("acme", "GITHUB_TOKEN").unwrap(),
                    Method::Get,
                    "/repos/openai/openpass/issues",
                    &github_headers("GITHUB_TOKEN"),
                    None,
                    "acme",
                    "GITHUB_TOKEN",
                    secret,
                    &authorization,
                    1,
                )
        };
        assert_eq!(result, Err(AgentError::AuditFailure));
    }
    assert_eq!(authorization.calls.get(), 0);
}

#[test]
fn ureq_transport_constructs_without_network_access() {
    drop(UreqTransport::new());
}
