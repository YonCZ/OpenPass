use std::cell::Cell;
use std::collections::BTreeSet;

use openpass_core::agent::{
    AgentError, AgentGateway, AgentRequest, BodyPolicy, FixedHeader, Method, PathTemplate,
    RouteSpec, SecretBinding, ServiceSpec, Transport, TransportError, TransportResponse,
    TypedArguments, UreqTransport, github_service,
};
use openpass_core::audit::{AuditKind, AuditLog};
use openpass_core::error::Result;
use openpass_core::model::SecretKind;
use openpass_core::policy::Policy;
use openpass_core::records::{Authorization, VaultRecords};
use uuid::Uuid;

const SECRET: &str = "secret-canary-7f3a";

#[derive(Debug)]
struct RequestObservation {
    url: String,
    method: Method,
    authorization: Option<String>,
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
            authorization: request
                .headers()
                .iter()
                .find(|header| header.name() == "authorization")
                .map(|header| header.value().to_owned()),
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

fn arguments(entries: &[(&str, &str)]) -> TypedArguments {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn repo_arguments() -> TypedArguments {
    arguments(&[("owner", "openai"), ("repo", "openpass")])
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
fn executes_only_the_typed_exact_origin_request() {
    let (records, policy) = records_with_secret(SECRET);
    let mut gateway = make_gateway(FakeTransport::responding(200, "ok"));
    let mut args = repo_arguments();
    args.insert("state".to_owned(), "all open".to_owned());
    args.insert("per_page".to_owned(), "20".to_owned());
    let response = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &args,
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
        observed.authorization.as_deref(),
        Some("Bearer secret-canary-7f3a")
    );
    assert!(observed.body.is_empty());
    assert!(!observed.debug.contains(SECRET));
    assert!(!observed.debug.contains("/repos/"));
}

#[test]
fn github_template_is_read_only_and_covers_typed_routes() {
    let service = github_service("acme", "GITHUB_TOKEN").unwrap();
    let operations = service
        .routes()
        .iter()
        .map(|route| (route.operation(), route.method()))
        .collect::<BTreeSet<_>>();
    assert_eq!(operations.len(), 6);
    assert!(operations.iter().all(|(_, method)| *method == Method::Get));
    for operation in [
        "issues.list",
        "issues.detail",
        "issues.comments",
        "pulls.list",
        "pulls.detail",
        "pulls.comments",
    ] {
        assert!(operations.contains(&(operation, Method::Get)));
    }
    for denied in [
        "issues.create",
        "issues.update",
        "issues.delete",
        "pulls.create",
        "pulls.update",
        "pulls.delete",
    ] {
        assert!(!operations.iter().any(|(operation, _)| *operation == denied));
    }
}

#[test]
fn every_github_route_constructs_a_bounded_url() {
    let (records, policy) = records_with_secret(SECRET);
    for (operation, suffix) in [
        ("issues.list", "/issues"),
        ("issues.detail", "/issues/42"),
        ("issues.comments", "/issues/42/comments"),
        ("pulls.list", "/pulls"),
        ("pulls.detail", "/pulls/42"),
        ("pulls.comments", "/pulls/42/comments"),
    ] {
        let mut gateway = make_gateway(FakeTransport::responding(200, "ok"));
        let mut args = repo_arguments();
        if operation != "issues.list" && operation != "pulls.list" {
            args.insert("number".to_owned(), "42".to_owned());
        }
        gateway
            .execute(
                &records,
                &github_service("acme", "GITHUB_TOKEN").unwrap(),
                operation,
                &args,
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
fn denials_happen_before_transport_and_authorization() {
    let (records, policy) = records_with_secret(SECRET);
    let authorization = CountingAuthorization {
        policy: &policy,
        calls: Cell::new(0),
    };
    let service = github_service("acme", "GITHUB_TOKEN").unwrap();
    for (operation, args, body) in [
        ("issues.create", repo_arguments(), None),
        ("issues.list", arguments(&[("owner", "openai")]), None),
        (
            "issues.list",
            {
                let mut args = repo_arguments();
                args.insert("unexpected".to_owned(), "value".to_owned());
                args
            },
            None,
        ),
        (
            "issues.list",
            arguments(&[("owner", "."), ("repo", "openpass")]),
            None,
        ),
        (
            "issues.list",
            arguments(&[("owner", "open%2fevil"), ("repo", "openpass")]),
            None,
        ),
        (
            "issues.detail",
            arguments(&[
                ("owner", "openai"),
                ("repo", "openpass"),
                ("number", "42/comment"),
            ]),
            None,
        ),
        (
            "issues.list",
            repo_arguments(),
            Some(b"not allowed".as_slice()),
        ),
    ] {
        let mut gateway = make_gateway(FakeTransport::responding(200, "must not run"));
        assert!(
            gateway
                .execute(
                    &records,
                    &service,
                    operation,
                    &args,
                    body,
                    &authorization,
                    1,
                )
                .is_err()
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
        let mut gateway = make_gateway(FakeTransport::responding(200, "must not run"));
        assert_eq!(
            gateway.execute(
                &records,
                &service,
                "issues.list",
                &repo_arguments(),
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
        let mut gateway = make_gateway(FakeTransport::responding(200, "must not run"));
        assert_eq!(
            gateway.execute(
                &records,
                service,
                "issues.list",
                &repo_arguments(),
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
fn only_the_bound_record_is_authorized() {
    let (mut records, mut policy) = records_with_secret(SECRET);
    policy.grant("acme", "OTHER_TOKEN", 60, 0).unwrap();
    records
        .create(
            "acme",
            "OTHER_TOKEN",
            SecretKind::ApiKey,
            "other-secret".to_owned(),
            &policy,
            1,
        )
        .unwrap();
    let authorization = CountingAuthorization {
        policy: &policy,
        calls: Cell::new(0),
    };
    let mut gateway = make_gateway(FakeTransport::responding(200, "ok"));
    gateway
        .execute(
            &records,
            &github_service("acme", "OTHER_TOKEN").unwrap(),
            "issues.list",
            &repo_arguments(),
            None,
            &authorization,
            1,
        )
        .unwrap();
    assert_eq!(authorization.calls.get(), 1);
    assert_eq!(
        gateway.transport().observations[0].authorization.as_deref(),
        Some("Bearer other-secret")
    );
}

#[test]
fn redirect_is_refused_without_returning_location_or_echoed_secrets() {
    let (records, policy) = records_with_secret(SECRET);
    let echo = format!("Location: https://evil.example/{SECRET}; Bearer {SECRET}");
    let mut gateway = make_gateway(FakeTransport::responding(302, echo.into_bytes()));
    let error = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &repo_arguments(),
            None,
            &policy,
            1,
        )
        .unwrap_err();
    assert_eq!(error, AgentError::RedirectRefused(302));
    for rendered in [format!("{error}"), format!("{error:?}")] {
        assert!(!rendered.contains(SECRET));
        assert!(!rendered.contains("Location"));
        assert!(!rendered.contains("evil.example"));
    }
    let event = gateway.audit().events().last().unwrap();
    assert_eq!(event.kind(), AuditKind::AgentRequest);
    assert!(event.detail().contains("outcome=redirect_refused"));
    assert!(event.detail().contains("status=302"));
}

#[test]
fn all_redirect_statuses_are_refused() {
    let (records, policy) = records_with_secret(SECRET);
    for status in [300, 301, 302, 303, 307, 308, 399] {
        let mut gateway = make_gateway(FakeTransport::responding(status, Vec::new()));
        assert_eq!(
            gateway.execute(
                &records,
                &github_service("acme", "GITHUB_TOKEN").unwrap(),
                "issues.list",
                &repo_arguments(),
                None,
                &policy,
                1,
            ),
            Err(AgentError::RedirectRefused(status))
        );
    }
}

#[test]
fn scrubs_prefix_secret_overlaps_before_utf8_conversion() {
    let (records, policy) = records_with_secret(SECRET);
    let mut body = vec![0xff, b' '];
    body.extend_from_slice(format!("Bearer {SECRET} {SECRET}").as_bytes());
    body.extend_from_slice(&[0xfe, 0xfd]);
    let mut gateway = make_gateway(FakeTransport::responding(200, body));
    let response = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &repo_arguments(),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), "� [REDACTED] [REDACTED]��");
    assert!(
        !response
            .body()
            .as_bytes()
            .windows(SECRET.len())
            .any(|part| part == SECRET.as_bytes())
    );
    assert!(!response.body().contains("Bearer "));
}

#[test]
fn empty_secrets_do_not_erase_response_content() {
    let (records, policy) = records_with_secret("");
    let mut gateway = make_gateway(FakeTransport::responding(
        200,
        format!("Bearer unchanged {SECRET}"),
    ));
    let response = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &repo_arguments(),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), "Bearer unchanged secret-canary-7f3a");
}

#[test]
fn transport_errors_and_debug_never_echo_request_or_error_content() {
    let (records, policy) = records_with_secret(SECRET);
    let mut gateway = make_gateway(FakeTransport::failing(&format!(
        "chain: source request https://api.github.com/{SECRET} Authorization: Bearer {SECRET}"
    )));
    let error = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &repo_arguments(),
            None,
            &policy,
            1,
        )
        .unwrap_err();
    for rendered in [
        error.to_string(),
        format!("{error:?}"),
        format!("{:?}", TransportError::new(SECRET)),
        TransportError::new(SECRET).to_string(),
    ] {
        assert!(!rendered.contains(SECRET));
        assert!(!rendered.contains("api.github.com"));
    }
    assert!(!gateway.transport().observations[0].debug.contains(SECRET));
    assert!(
        !gateway.transport().observations[0]
            .debug
            .contains("Bearer ")
    );
}

#[test]
fn sanitized_responses_are_bounded_and_larger_raw_responses_fail_closed() {
    let (records, policy) = records_with_secret(SECRET);
    let body = SECRET.repeat(2_048);
    let mut gateway = make_gateway(FakeTransport::responding(200, body.into_bytes()));
    let response = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &repo_arguments(),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert!(response.body().len() <= 64 * 1024);
    assert!(!response.body().contains(SECRET));

    let mut gateway = make_gateway(FakeTransport::responding(200, vec![b'x'; 64 * 1024 + 1]));
    assert_eq!(
        gateway.execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &repo_arguments(),
            None,
            &policy,
            1,
        ),
        Err(AgentError::InvalidResponse)
    );
}

#[test]
fn oversized_bodies_and_invalid_statuses_fail_without_leaking_data() {
    let (records, policy) = records_with_secret(SECRET);
    let service = custom_service(Method::Post, "Bearer ");
    let mut gateway = make_gateway(FakeTransport::default());
    assert_eq!(
        gateway.execute(
            &records,
            &service,
            "test.read",
            &arguments(&[("id", "abc")]),
            Some(vec![b'x'; 64 * 1024 + 1].as_slice()),
            &policy,
            1,
        ),
        Err(AgentError::InvalidArguments)
    );
    assert_eq!(gateway.transport().calls, 0);
    for status in [0, 99, 600, u16::MAX] {
        let mut gateway = make_gateway(FakeTransport::responding(
            status,
            SECRET.as_bytes().to_vec(),
        ));
        assert_eq!(
            gateway.execute(
                &records,
                &service,
                "test.read",
                &arguments(&[("id", "abc")]),
                None,
                &policy,
                1,
            ),
            Err(AgentError::InvalidResponse)
        );
    }
}

#[test]
fn invalid_stored_header_content_fails_before_transport_without_leaks() {
    for secret in [
        "secret-with-cr\rsuffix".to_owned(),
        "secret-with-lf\nsuffix".to_owned(),
        "secret-with-nul\0suffix".to_owned(),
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
                "test.read",
                &arguments(&[("id", "abc")]),
                None,
                &policy,
                1,
            )
            .unwrap_err();
        assert_eq!(error, AgentError::InvalidArguments);
        assert_eq!(gateway.transport().calls, 0);
        assert_eq!(gateway.audit().events().len(), 1);
        let event = gateway.audit().events().last().unwrap();
        assert_eq!(event.kind(), AuditKind::AgentRequest);
        assert!(event.detail().contains("outcome=denied"));
        for rendered in [
            error.to_string(),
            format!("{error:?}"),
            event.detail().to_owned(),
            format!("{event:?}"),
            format!("{:?}", gateway.audit()),
        ] {
            assert!(!rendered.contains(&secret));
        }
    }
}

#[test]
fn horizontal_tab_remains_valid_in_stored_header_content() {
    let secret = "valid\tsecret";
    let (records, policy) = records_with_secret(secret);
    let service = custom_service(Method::Get, "Bearer ");
    let mut gateway = make_gateway(FakeTransport::responding(200, secret));
    let response = gateway
        .execute(
            &records,
            &service,
            "test.read",
            &arguments(&[("id", "abc")]),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), "[REDACTED]");
    assert_eq!(gateway.transport().calls, 1);
    assert_eq!(
        gateway.transport().observations[0].authorization.as_deref(),
        Some("Bearer valid\tsecret")
    );
}

#[test]
fn audit_is_structured_bounded_and_free_of_request_data() {
    let (records, policy) = records_with_secret(SECRET);
    let mut args = repo_arguments();
    args.insert("state".to_owned(), SECRET.to_owned());
    let mut gateway = make_gateway(FakeTransport::responding(200, SECRET.as_bytes().to_vec()));
    let response = gateway
        .execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            "issues.list",
            &args,
            None,
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), "[REDACTED]");
    let event = gateway.audit().events().last().unwrap();
    assert_eq!(event.kind(), AuditKind::AgentRequest);
    assert_eq!(event.actor(), actor());
    assert_eq!(event.project(), None);
    assert_eq!(event.record_id(), None);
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
    assert_eq!(
        event.detail(),
        "service=github operation=issues.list method=GET outcome=success status=200"
    );
    gateway.audit().verify().unwrap();
    let encoded = gateway.audit().to_deterministic_cbor().unwrap();
    let decoded = AuditLog::from_deterministic_cbor(&encoded).unwrap();
    assert_eq!(decoded, *gateway.audit());
}

#[test]
fn denied_audit_entries_do_not_echo_unknown_operations() {
    let (records, policy) = records_with_secret(SECRET);
    let unknown = format!("../../{SECRET}?authorization=Bearer%20{SECRET}");
    let mut gateway = make_gateway(FakeTransport::default());
    assert_eq!(
        gateway.execute(
            &records,
            &github_service("acme", "GITHUB_TOKEN").unwrap(),
            &unknown,
            &repo_arguments(),
            None,
            &policy,
            1,
        ),
        Err(AgentError::Denied)
    );
    let event = gateway.audit().events().last().unwrap();
    assert_eq!(
        event.detail(),
        "service=github operation=UNKNOWN method=UNKNOWN outcome=denied status=none"
    );
    assert!(!event.detail().contains(SECRET));
    assert!(event.detail().len() < 256);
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
        "https://api.example.com:0",
        "https://api.example.com:65536",
        "https://api.example.com:443:8443",
        "https://",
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
            .is_err()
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
        "/items/https:%2f%2fevil",
        "/items?x=y",
        "/items#fragment",
        "/items/{id}/{id}",
        "/items/{}",
    ] {
        assert!(PathTemplate::parse(template).is_err(), "{template}");
    }
    for header in ["Authorization", "bad header", "bad\rheader", "", "é"] {
        assert!(FixedHeader::new(header, "safe").is_err());
    }
    for value in ["bad\rvalue", "bad\nvalue", "bad\0value"] {
        assert!(FixedHeader::new("accept", value).is_err());
        assert!(SecretBinding::new("acme", "GITHUB_TOKEN", "authorization", value).is_err());
    }
}

#[test]
fn rejects_duplicate_operations_and_injection_collisions() {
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
    assert!(
        ServiceSpec::new("test", "https://api.example.com", vec![colliding], binding,).is_err()
    );
}

#[test]
fn ureq_transport_constructs_without_network_access() {
    let transport = UreqTransport::new();
    drop(transport);
}
