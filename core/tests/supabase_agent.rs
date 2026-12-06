use std::cell::RefCell;
use std::collections::BTreeSet;

use openpass_core::agent::{
    AgentError, AgentGateway, AgentRequest, BodyPolicy, FixedHeader, Method, PathTemplate,
    RecordBinding, RouteSpec, SecretBinding, ServiceSpec, Transport, TransportError,
    TransportResponse, TypedArguments, supabase_service,
};
use openpass_core::audit::{AuditEntry, AuditLog, AuditSink};
use openpass_core::error::{Error, Result};
use openpass_core::model::SecretKind;
use openpass_core::policy::{Policy, REDACTED};
use openpass_core::records::{Authorization, VaultRecords};
use uuid::Uuid;

const PROJECT_REF: &str = "abcdefghijklmnopqrst";
const KEY: &str = "supabase-key-canary-7f3a";

fn origin() -> String {
    format!("https://{PROJECT_REF}.supabase.co")
}

fn actor() -> Uuid {
    Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap()
}

fn device() -> Uuid {
    Uuid::parse_str("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap()
}

fn arguments(entries: &[(&str, &str)]) -> TypedArguments {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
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
    supabase_service("analytics", PROJECT_REF, "acme").unwrap()
}

#[test]
fn valid_request_uses_exact_origin_both_headers_and_one_key_authorization() {
    let (records, policy) = records_with_endpoint(&origin(), KEY);
    let authorization = ExactAuthorization {
        policy: &policy,
        calls: RefCell::new(Vec::new()),
    };
    let service = service();
    assert_eq!(service.name(), "analytics");
    assert_eq!(service.origin(), origin());
    assert_eq!(service.endpoint().unwrap().project(), "acme");
    assert_eq!(service.endpoint().unwrap().record(), "SUPABASE_URL");
    assert_eq!(service.bindings().len(), 2);
    assert_eq!(service.binding().header(), "apikey");
    assert!(
        service
            .routes()
            .iter()
            .all(|route| route.method() == Method::Get)
    );

    let mut gateway = gateway(Some(origin().into_bytes()));
    let response = gateway
        .execute(
            &records,
            &service,
            "rows.list",
            &arguments(&[
                ("table", "people"),
                ("select", "id,name"),
                ("limit", "25"),
                ("offset", "10"),
                ("order", "created_at.desc"),
            ]),
            None,
            &authorization,
            1,
        )
        .unwrap();
    assert_eq!(response.body(), origin());
    assert_eq!(gateway.transport().calls, 1);
    let observed = &gateway.transport().observations[0];
    assert_eq!(observed.method, Method::Get);
    assert_eq!(
        observed.url,
        format!(
            "{}/rest/v1/people?select=id%2Cname&limit=25&offset=10&order=created_at.desc",
            origin()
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
        "service=analytics operation=rows.list method=GET outcome=success status=200"
    );
    assert!(!detail.contains(PROJECT_REF));
    assert!(!detail.contains(KEY));
}

#[test]
fn list_defaults_limit_and_equality_uses_bounded_percent_encoding() {
    let (records, policy) = records_with_endpoint(&origin(), KEY);
    let service = service();
    for (operation, args, suffix) in [
        (
            "rows.list",
            arguments(&[("table", "people")]),
            "/rest/v1/people?limit=100".to_owned(),
        ),
        (
            "rows.eq",
            arguments(&[
                ("table", "people"),
                ("column", "status"),
                ("value", "a,b=neq.\"x\"%/\\&?#☃"),
            ]),
            "/rest/v1/people?status=eq.a%2Cb%3Dneq.%22x%22%25%2F%5C%26%3F%23%E2%98%83&limit=100"
                .to_owned(),
        ),
    ] {
        let mut gateway = gateway(None);
        gateway
            .execute(&records, &service, operation, &args, None, &policy, 1)
            .unwrap();
        assert_eq!(
            gateway.transport().observations[0].url,
            format!("{}{suffix}", origin())
        );
    }
}

#[test]
fn rejects_bad_project_references_and_trusted_configuration() {
    for project_ref in [
        "",
        "abcdefghijklmnopqrs",
        "abcdefghijklmnopqrstu",
        "Abcdefghijklmnopqrst",
        "abcdefghijklmnopqrst-",
        "https://projectref.test",
        "abcdefghijklmnopqrs/",
        "abcdefghijklmnopqrs.",
        "abcdefghijklmnopqrs_",
        "abcdefghijklmnopqrs:",
    ] {
        assert!(
            supabase_service("analytics", project_ref, "acme").is_err(),
            "{project_ref}"
        );
    }
    assert!(supabase_service("", PROJECT_REF, "acme").is_err());
    assert!(supabase_service("bad alias", PROJECT_REF, "acme").is_err());
    assert!(supabase_service("analytics", PROJECT_REF, "").is_err());

    let route = RouteSpec::new(
        "rows.list",
        Method::Get,
        PathTemplate::parse("/items").unwrap(),
        Vec::new(),
        Vec::new(),
        BodyPolicy::Forbidden,
    )
    .unwrap();
    let first = SecretBinding::new("acme", "SUPABASE_KEY", "apikey", "").unwrap();
    let duplicate = SecretBinding::new("acme", "SUPABASE_KEY", "apikey", "Bearer ").unwrap();
    assert!(
        ServiceSpec::with_bindings(
            "analytics",
            origin(),
            vec![route.clone()],
            Some(RecordBinding::new("acme", "SUPABASE_URL").unwrap()),
            vec![first.clone(), duplicate],
        )
        .is_err()
    );
    let colliding = RouteSpec::new(
        "rows.list",
        Method::Get,
        PathTemplate::parse("/items").unwrap(),
        Vec::new(),
        vec![FixedHeader::new("apikey", "fixed").unwrap()],
        BodyPolicy::Forbidden,
    )
    .unwrap();
    assert!(
        ServiceSpec::with_bindings("analytics", origin(), vec![colliding], None, vec![first],)
            .is_err()
    );
}

#[test]
fn endpoint_mismatches_stop_before_key_authorization_and_transport() {
    for endpoint in [
        format!("{}/", origin()),
        format!("{}/rest/v1", origin()),
        origin().replacen("https://", "https://user@", 1),
        origin().replacen("https://", "http://", 1),
        format!("{}:443", origin()),
        origin().replace(".supabase.co", ".supabase.co.evil.example"),
        origin().replace(PROJECT_REF, &PROJECT_REF.to_uppercase()),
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
                "rows.list",
                &arguments(&[("table", "people")]),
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
fn invalid_routes_identifiers_queries_extra_arguments_and_bodies_precede_secrets() {
    let (records, policy) = records_with_endpoint(&origin(), KEY);
    let authorization = ExactAuthorization {
        policy: &policy,
        calls: RefCell::new(Vec::new()),
    };
    let mut cases = vec![
        ("rows.delete", arguments(&[("table", "people")]), None),
        ("rows.list", TypedArguments::new(), None),
        (
            "rows.eq",
            arguments(&[("table", "people"), ("column", "id")]),
            None,
        ),
        (
            "rows.list",
            arguments(&[("table", "people")]),
            Some(&b"forbidden"[..]),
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
    ] {
        cases.push(("rows.list", arguments(&[("table", table)]), None));
    }
    for column in ["9id", "public.id", "id,name", "id=neq.x", "id(select)"] {
        cases.push((
            "rows.eq",
            arguments(&[("table", "people"), ("column", column), ("value", "safe")]),
            None,
        ));
    }
    for select in [
        "",
        "id,",
        ",id",
        "id,,name",
        "id name",
        "id,name:alias",
        "id,profile(*)",
        "id,*,name",
        "id;drop",
    ] {
        cases.push((
            "rows.list",
            arguments(&[("table", "people"), ("select", select)]),
            None,
        ));
    }
    for limit in [
        "",
        "0",
        "101",
        "-1",
        "+1",
        "1.0",
        "1,100",
        "999999999999999999999",
    ] {
        cases.push((
            "rows.list",
            arguments(&[("table", "people"), ("limit", limit)]),
            None,
        ));
    }
    for offset in ["", "-1", "+1", "1.0", "1000001", "999999999999999999999"] {
        cases.push((
            "rows.list",
            arguments(&[("table", "people"), ("offset", offset)]),
            None,
        ));
    }
    for order in [
        "",
        "id",
        "id.ASC",
        "id.ascending",
        "9id.asc",
        "id.asc.nullsfirst",
        "id.asc,name.desc",
        "id..asc",
    ] {
        cases.push((
            "rows.list",
            arguments(&[("table", "people"), ("order", order)]),
            None,
        ));
    }
    for (key, value) in [
        ("id", "eq.1"),
        ("or", "(id.eq.1)"),
        ("url", "https://evil.example"),
        ("project_ref", "other"),
        ("method", "POST"),
    ] {
        cases.push((
            "rows.list",
            arguments(&[("table", "people"), (key, value)]),
            None,
        ));
    }
    let mut gateway = gateway(None);
    for (operation, args, body) in cases {
        assert!(
            gateway
                .execute(
                    &records,
                    &service(),
                    operation,
                    &args,
                    body,
                    &authorization,
                    1,
                )
                .is_err(),
            "{operation} {args:?}"
        );
    }
    assert_eq!(gateway.transport().calls, 0);
    assert!(authorization.calls.borrow().is_empty());
}

#[test]
fn accepted_query_boundaries_remain_typed() {
    let (records, policy) = records_with_endpoint(&origin(), KEY);
    let mut gateway = gateway(None);
    gateway
        .execute(
            &records,
            &service(),
            "rows.eq",
            &arguments(&[
                ("table", "_people"),
                ("column", "id"),
                ("value", ""),
                ("select", "*"),
                ("limit", "1"),
                ("offset", "1000000"),
                ("order", "id.asc"),
            ]),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert_eq!(
        gateway.transport().observations[0].url,
        format!(
            "{}/rest/v1/_people?id=eq.&select=%2A&limit=1&offset=1000000&order=id.asc",
            origin()
        )
    );
}

#[test]
fn exact_grants_are_required_for_endpoint_and_key() {
    for denied in ["SUPABASE_URL", "SUPABASE_KEY"] {
        let (records, mut policy) = records_with_endpoint(&origin(), KEY);
        assert!(policy.revoke("acme", denied));
        let mut gateway = gateway(None);
        assert_eq!(
            gateway.execute(
                &records,
                &service(),
                "rows.list",
                &arguments(&[("table", "people")]),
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
fn scrubs_raw_json_and_percent_forms_of_the_key_and_complete_headers() {
    let key = "quo\"te\\path";
    let (records, policy) = records_with_endpoint(&origin(), key);
    let response = format!(
        "raw={key}; apikey={key}; auth=Bearer {key}; json=quo\\\"te\\\\path; unicode=quo\\u0022te\\u005Cpath; percent=quo%22te%5c%70ath; full=Bearer%20quo%22te%5Cpath; public={}",
        origin()
    );
    let mut gateway = gateway(Some(response.into_bytes()));
    let response = gateway
        .execute(
            &records,
            &service(),
            "rows.list",
            &arguments(&[("table", "people")]),
            None,
            &policy,
            1,
        )
        .unwrap();
    assert!(!response.body().contains(key));
    assert!(!response.body().contains("quo"));
    assert!(!response.body().contains("Bearer "));
    assert!(response.body().contains(REDACTED));
    assert!(response.body().contains(&origin()));
    let rendered = format!("{:?}", gateway.transport().observations[0].debug);
    assert!(!rendered.contains(key));
    assert!(!rendered.contains("Bearer "));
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
fn audit_preflight_failure_precedes_supabase_secret_access_and_transport() {
    let (records, policy) = records_with_endpoint(&origin(), KEY);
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
            "rows.list",
            &arguments(&[("table", "people")]),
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
fn only_the_two_configured_row_operations_exist() {
    let service = service();
    let operations = service
        .routes()
        .iter()
        .map(|route| route.operation())
        .collect::<BTreeSet<_>>();
    assert_eq!(operations, BTreeSet::from(["rows.eq", "rows.list"]));
}
