use std::cell::RefCell;

use openpass_core::agent::{
    AgentError, AgentGateway, AgentRequest, AgentRequestPlan, Method, ServiceSpec, Transport,
    TransportError, TransportResponse, TypedHeaders, rest_service,
};
use openpass_core::audit::{AuditEntry, AuditLog, AuditSink};
use openpass_core::error::{Error, Result};
use openpass_core::model::SecretKind;
use openpass_core::policy::{Policy, REDACTED};
use openpass_core::records::{Authorization, VaultRecords};
use uuid::Uuid;

const ORIGIN: &str = "https://abcdefghijklmnopqrst.supabase.co";
const KEY: &str = "supabase-key-canary-7f3a";

fn actor() -> Uuid {
    Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap()
}

fn device() -> Uuid {
    Uuid::parse_str("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap()
}

fn headers(entries: &[(&str, &str)]) -> TypedHeaders {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn rest_headers() -> TypedHeaders {
    headers(&[
        ("apikey", "${SUPABASE_KEY}"),
        ("authorization", "Bearer ${SUPABASE_KEY}"),
    ])
}

fn records_with_endpoint(endpoint: &str, key: &str) -> (VaultRecords, Policy) {
    let mut records = VaultRecords::new(Uuid::new_v4(), device());
    let mut policy = Policy::new();
    for (name, value, kind) in [
        ("SUPABASE_URL", endpoint, SecretKind::Env),
        ("SUPABASE_KEY", key, SecretKind::ApiKey),
    ] {
        policy.grant("acme", name, 60, 0).unwrap();
        records
            .create("acme", name, kind, value.to_owned(), &policy, 0)
            .unwrap();
    }
    (records, policy)
}

struct ExactAuthorization<'a> {
    policy: &'a Policy,
    calls: RefCell<Vec<(String, String)>>,
}

impl Authorization for ExactAuthorization<'_> {
    fn authorize(&self, project: &str, name: &str, now: u64) -> Result<()> {
        self.calls
            .borrow_mut()
            .push((project.to_owned(), name.to_owned()));
        self.policy.authorize(project, name, now)
    }
}

struct Observation {
    url: String,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    debug: String,
}

#[derive(Default)]
struct FakeTransport {
    calls: usize,
    response: Option<Vec<u8>>,
    observations: Vec<Observation>,
}

impl Transport for FakeTransport {
    fn execute(
        &mut self,
        request: AgentRequest,
    ) -> std::result::Result<TransportResponse, TransportError> {
        self.calls += 1;
        self.observations.push(Observation {
            url: request.url().to_owned(),
            method: request.method(),
            headers: request
                .headers()
                .iter()
                .map(|header| (header.name().to_owned(), header.value().to_owned()))
                .collect(),
            body: request.body().to_vec(),
            debug: format!("{request:?}"),
        });
        Ok(TransportResponse::new(
            200,
            self.response.take().unwrap_or_else(|| b"ok".to_vec()),
        ))
    }
}

fn gateway(response: Option<Vec<u8>>) -> AgentGateway<FakeTransport> {
    AgentGateway::new(
        FakeTransport {
            response,
            ..FakeTransport::default()
        },
        actor(),
        AuditLog::new(),
    )
}

fn service() -> ServiceSpec {
    rest_service("supabase.analytics", ORIGIN, "acme").unwrap()
}

#[test]
fn plan_normalizes_target_and_deduplicates_shared_endpoint_and_header_records() {
    let plan = AgentRequestPlan::new(
        &service(),
        Method::Get,
        "/rest/v1/people",
        &rest_headers(),
        None,
    )
    .unwrap();
    assert_eq!(plan.origin(), ORIGIN);
    assert_eq!(plan.target(), "/rest/v1/people?limit=100");
    assert_eq!(plan.method(), Method::Get);
    assert_eq!(
        plan.records()
            .iter()
            .map(|record| (record.project(), record.record()))
            .collect::<Vec<_>>(),
        vec![("acme", "SUPABASE_KEY"), ("acme", "SUPABASE_URL")]
    );
}

#[test]
fn valid_placeholder_request_uses_exact_origin_both_headers_and_one_key_authorization() {
    let (records, policy) = records_with_endpoint(ORIGIN, KEY);
    let authorization = ExactAuthorization {
        policy: &policy,
        calls: RefCell::new(Vec::new()),
    };
    let service = service();
    assert_eq!(service.name(), "supabase.analytics");
    assert_eq!(service.origin(), ORIGIN);
    assert_eq!(service.endpoint().unwrap().project(), "acme");
    assert_eq!(service.endpoint().unwrap().record(), "SUPABASE_URL");
    assert_eq!(service.bindings().len(), 2);
    assert_eq!(service.binding().header(), "apikey");
    assert_eq!(service.binding().expression(), "${SUPABASE_KEY}");
    assert_eq!(service.bindings()[1].expression(), "Bearer ${SUPABASE_KEY}");
    assert!(
        service
            .routes()
            .iter()
            .all(|route| route.method() == Method::Get)
    );

    let mut gateway = gateway(Some(ORIGIN.into()));
    let response = gateway
        .execute(
            &records,
            &service,
            Method::Get,
            "/rest/v1/people?select=id%2Cname&limit=25&offset=10&order=created_at.desc",
            &rest_headers(),
            None,
            &authorization,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), ORIGIN);
    assert_eq!(gateway.transport().calls, 1);
    let observed = &gateway.transport().observations[0];
    assert_eq!(observed.method, Method::Get);
    assert_eq!(
        observed.url,
        format!(
            "{ORIGIN}/rest/v1/people?select=id%2Cname&limit=25&offset=10&order=created_at.desc"
        )
    );
    assert_eq!(
        observed.headers,
        vec![
            ("apikey".to_owned(), KEY.to_owned()),
            ("authorization".to_owned(), format!("Bearer {KEY}")),
        ]
    );
    assert!(observed.body.is_empty());
    assert!(!observed.debug.contains(KEY));
    assert!(!observed.debug.contains("Bearer "));
    assert_eq!(
        *authorization.calls.borrow(),
        vec![
            ("acme".to_owned(), "SUPABASE_URL".to_owned()),
            ("acme".to_owned(), "SUPABASE_KEY".to_owned()),
        ]
    );
    let detail = gateway.audit().events()[0].detail();
    assert_eq!(
        detail,
        "service=supabase.analytics operation=rest.read method=GET outcome=success status=200"
    );
    assert!(!detail.contains(ORIGIN));
    assert!(!detail.contains(KEY));
}

#[test]
fn default_limit_and_equality_use_bounded_canonical_percent_encoding() {
    let (records, policy) = records_with_endpoint(ORIGIN, KEY);
    let service = service();
    for (path, suffix) in [
        (
            "/rest/v1/people",
            "/rest/v1/people?limit=100".to_owned(),
        ),
        (
            "/rest/v1/people?name=eq.a%2Cb%26role%3Deq.admin&select=id%2Cname&limit=20",
            "/rest/v1/people?name=eq.a%2Cb%26role%3Deq.admin&select=id%2Cname&limit=20".to_owned(),
        ),
        (
            "/rest/v1/_people?id=eq.a%2Cb%3Dneq.%22x%22%25%2F%5C%26%3F%23%E2%98%83&select=%2A&limit=1&offset=1000000&order=id.asc",
            "/rest/v1/_people?id=eq.a%2Cb%3Dneq.%22x%22%25%2F%5C%26%3F%23%E2%98%83&select=%2A&limit=1&offset=1000000&order=id.asc".to_owned(),
        ),
    ] {
        let mut gateway = gateway(None);
        gateway
            .execute(
                &records,
                &service,
                Method::Get,
                path,
                &rest_headers(),
                None,
                &policy,
                1,
            )
            .unwrap();
        assert_eq!(
            gateway.transport().observations[0].url,
            format!("{ORIGIN}{suffix}")
        );
    }
}

#[test]
fn bad_registration_origins_and_aliases_fail_closed() {
    for origin in [
        "",
        "http://abcdefghijklmnopqrst.supabase.co",
        "https://abcdefghijklmnopqrst.supabase.co/",
        "https://user@abcdefghijklmnopqrst.supabase.co",
        "https://abcdefghijklmnopqrst.supabase.co/rest/v1",
        "https://ABCDEFGHIJKLMNOPQRST.supabase.co",
        "https://127.0.0.1",
    ] {
        assert!(
            rest_service("supabase.analytics", origin, "acme").is_err(),
            "{origin}"
        );
    }
    assert!(rest_service("", ORIGIN, "acme").is_err());
    assert!(rest_service("bad alias", ORIGIN, "acme").is_err());
    assert!(rest_service("supabase.analytics", ORIGIN, "").is_err());
}

#[test]
fn endpoint_mismatches_stop_before_key_authorization_and_transport() {
    for endpoint in [
        format!("{ORIGIN}/"),
        format!("{ORIGIN}/rest/v1"),
        ORIGIN.replacen("https://", "https://user@", 1),
        ORIGIN.replacen("https://", "http://", 1),
        format!("{ORIGIN}:443"),
        ORIGIN.replace(".supabase.co", ".supabase.co.evil.example"),
        "https://otherprojectref000.supabase.co".to_owned(),
    ] {
        let (records, policy) = records_with_endpoint(&endpoint, KEY);
        let authorization = ExactAuthorization {
            policy: &policy,
            calls: RefCell::new(Vec::new()),
        };
        let mut gateway = gateway(None);
        assert_eq!(
            gateway.execute(
                &records,
                &service(),
                Method::Get,
                "/rest/v1/people",
                &rest_headers(),
                None,
                &authorization,
                1,
            ),
            Err(AgentError::Denied),
            "{endpoint}"
        );
        assert_eq!(gateway.transport().calls, 0);
        assert_eq!(
            *authorization.calls.borrow(),
            vec![("acme".to_owned(), "SUPABASE_URL".to_owned())]
        );
    }
}

#[test]
fn invalid_methods_routes_queries_headers_and_bodies_precede_secret_access() {
    let (records, policy) = records_with_endpoint(ORIGIN, KEY);
    let authorization = ExactAuthorization {
        policy: &policy,
        calls: RefCell::new(Vec::new()),
    };
    let mut cases: Vec<(Method, String, TypedHeaders, Option<&[u8]>)> = vec![
        (
            Method::Post,
            "/rest/v1/people".to_owned(),
            rest_headers(),
            None,
        ),
        (Method::Get, "/rest/v1".to_owned(), rest_headers(), None),
        (
            Method::Get,
            "/rest/v1/people/extra".to_owned(),
            rest_headers(),
            None,
        ),
        (
            Method::Get,
            "/rest/v2/people".to_owned(),
            rest_headers(),
            None,
        ),
        (
            Method::Get,
            "https://evil.example/rest/v1/people".to_owned(),
            rest_headers(),
            None,
        ),
        (
            Method::Get,
            "//evil.example/rest/v1/people".to_owned(),
            rest_headers(),
            None,
        ),
        (
            Method::Get,
            "/user@evil.example/rest/v1/people".to_owned(),
            rest_headers(),
            None,
        ),
        (
            Method::Get,
            "/rest/v1/people".to_owned(),
            rest_headers(),
            Some(&b"forbidden"[..]),
        ),
        (
            Method::Get,
            "/rest/v1/people".to_owned(),
            TypedHeaders::new(),
            None,
        ),
    ];
    for table in [
        "",
        "9people",
        "public.people",
        "people/items",
        "people%2Fitems",
        "people?name=x",
        "people,name",
        "../people",
        "_people.ok",
        "people%5citems",
    ] {
        cases.push((
            Method::Get,
            format!("/rest/v1/{table}"),
            rest_headers(),
            None,
        ));
    }
    for query in [
        "select=",
        "select=id,",
        "select=,id",
        "select=id,,name",
        "select=id%20name",
        "select=id,name:alias",
        "select=id,profile(*)",
        "select=id,*,name",
        "select=id;drop",
        "limit=",
        "limit=0",
        "limit=101",
        "limit=-1",
        "limit=+1",
        "limit=1.0",
        "limit=1,100",
        "offset=",
        "offset=-1",
        "offset=1000001",
        "order=",
        "order=id",
        "order=id.ASC",
        "order=id.ascending",
        "order=9id.asc",
        "order=id.asc.nullsfirst",
        "order=id.asc,name.desc",
        "order=id..asc",
        "id=neq.1",
        "or=(id.eq.1)",
        "url=https://evil.example",
        "id=eq.1&role=eq.admin",
        "select=id&select=name",
        "id=eq.bad%ZZ",
        "id=eq.bad%FF",
    ] {
        cases.push((
            Method::Get,
            format!("/rest/v1/people?{query}"),
            rest_headers(),
            None,
        ));
    }
    for (name, value) in [
        ("apikey", KEY),
        ("apikey", "x${SUPABASE_KEY}"),
        ("apikey", "${UNKNOWN}"),
        ("apikey", "${SUPABASE_KEY}${SUPABASE_KEY}"),
        ("authorization", KEY),
        ("authorization", "Bearer actual-secret"),
        ("authorization", "Bearer ${UNKNOWN}"),
        ("authorization", "Token ${SUPABASE_KEY}"),
        ("authorization", "Bearer ${SUPABASE_KEY} suffix"),
        ("authorization", "${SUPABASE_KEY}"),
    ] {
        let mut modified = rest_headers();
        modified.insert(name.to_owned(), value.to_owned());
        cases.push((Method::Get, "/rest/v1/people".to_owned(), modified, None));
    }
    let mut extra = rest_headers();
    extra.insert(
        "x-request-origin".to_owned(),
        "https://evil.example".to_owned(),
    );
    cases.push((Method::Get, "/rest/v1/people".to_owned(), extra, None));

    let mut gateway = gateway(None);
    for (method, path, headers, body) in cases {
        assert!(
            gateway
                .execute(
                    &records,
                    &service(),
                    method,
                    &path,
                    &headers,
                    body,
                    &authorization,
                    1,
                )
                .is_err(),
            "{method:?} {path} {headers:?}"
        );
    }
    assert_eq!(gateway.transport().calls, 0);
    assert!(authorization.calls.borrow().is_empty());
}

#[test]
fn exact_grants_are_required_for_endpoint_and_key() {
    for denied in ["SUPABASE_URL", "SUPABASE_KEY"] {
        let (records, mut policy) = records_with_endpoint(ORIGIN, KEY);
        assert!(policy.revoke("acme", denied));
        let mut gateway = gateway(None);
        assert_eq!(
            gateway.execute(
                &records,
                &service(),
                Method::Get,
                "/rest/v1/people",
                &rest_headers(),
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
fn scrubs_raw_json_percent_forms_and_complete_headers_before_lossy_utf8() {
    let key = "quo\"te\\path";
    let (records, policy) = records_with_endpoint(ORIGIN, key);
    let response = format!(
        "raw={key}; apikey={key}; auth=Bearer {key}; json=quo\\\"te\\\\path; unicode=quo\\u0022te\\u005Cpath; percent=quo%22te%5c%70ath; full=Bearer%20quo%22te%5Cpath; public={ORIGIN}"
    );
    let mut response = response.into_bytes();
    response.insert(0, 0xff);
    response.push(0xfe);
    let mut gateway = gateway(Some(response));
    let response = gateway
        .execute(
            &records,
            &service(),
            Method::Get,
            "/rest/v1/people",
            &rest_headers(),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert!(!response.body().contains(key));
    assert!(!response.body().contains("quo"));
    assert!(!response.body().contains("Bearer "));
    assert!(response.body().contains(REDACTED));
    assert!(response.body().contains(ORIGIN));
    assert!(response.body().starts_with('�'));
    assert!(response.body().ends_with('�'));
    assert!(!gateway.transport().observations[0].debug.contains(key));
    assert!(!gateway.audit().events()[0].detail().contains(key));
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

#[test]
fn audit_preflight_failure_precedes_rest_secret_access_and_transport() {
    let (records, policy) = records_with_endpoint(ORIGIN, KEY);
    let authorization = ExactAuthorization {
        policy: &policy,
        calls: RefCell::new(Vec::new()),
    };
    let mut gateway =
        AgentGateway::with_audit_sink(FakeTransport::default(), actor(), UnavailableAudit);
    assert_eq!(
        gateway.execute(
            &records,
            &service(),
            Method::Get,
            "/rest/v1/people",
            &rest_headers(),
            None,
            &authorization,
            1,
        ),
        Err(AgentError::AuditFailure)
    );
    assert_eq!(gateway.transport().calls, 0);
    assert!(authorization.calls.borrow().is_empty());
}

#[test]
fn only_one_generic_read_route_exists() {
    let service = service();
    assert_eq!(service.routes().len(), 1);
    assert_eq!(service.routes()[0].operation(), "rest.read");
    assert_eq!(service.routes()[0].method(), Method::Get);
}
