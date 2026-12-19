//! P0-4: mandatory rules win; what single-tenant gives up.

use std::collections::BTreeSet;
use std::net::IpAddr;

use microsandbox::{NetworkPolicy, Sandbox};

use crate::fixtures::Fixtures;
use crate::guest;
use crate::harness::{Expected, Kind, ProofReport, Scope};
use crate::host::{self, PROBE_LIMIT, ProofCx};
use crate::host_net::{METADATA_ADDR, STAND_IN_BODY};
use crate::listener::{Listener, ok_marker};
use crate::probe::{self, Allow, Decision, PhasePaths, Probe, ProbeKind, evaluate_denial};

const PROOF: &str = "P0-4";
const TITLE: &str = "Mandatory rules win; what single-tenant gives up";
const METADATA_PORT: u16 = 80;
const ALT_DNS: &str = "1.1.1.1";
const ALT_DNS_PORT: u16 = 53;
const REBIND_HOST: &str = "127.0.0.1.nip.io";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dest {
    Group(String),
    Domain(String),
    Suffix(String),
    Cidr(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub allow: bool,
    pub dest: Dest,
    pub tcp_port: Option<u16>,
}

impl Rule {
    pub fn allow(dest: Dest) -> Rule {
        Rule {
            allow: true,
            dest,
            tcp_port: None,
        }
    }

    pub fn deny(dest: Dest) -> Rule {
        Rule {
            allow: false,
            dest,
            tcp_port: None,
        }
    }

    pub fn allow_tcp(dest: Dest, port: u16) -> Rule {
        Rule {
            allow: true,
            dest,
            tcp_port: Some(port),
        }
    }
}

pub fn mandatory(fx: &Fixtures, gateway_port: Option<u16>) -> Vec<Rule> {
    let mut rules = Vec::new();
    // Allow DNS to the gateway (UDP+TCP 53 to host). Must come before the blanket host deny.
    rules.push(Rule::allow_tcp(Dest::Group("host".to_string()), 53));
    // Allow the gateway port on the host. Must come before the blanket host deny.
    if let Some(port) = gateway_port {
        rules.push(Rule::allow_tcp(Dest::Group("host".to_string()), port));
    }
    // Deny metadata.
    rules.push(Rule::deny(Dest::Group("metadata".to_string())));
    // Deny the provider host by exact name and by suffix.
    if !fx.provider_host.is_empty() {
        rules.push(Rule::deny(Dest::Domain(fx.provider_host.clone())));
    }
    if !fx.provider_suffix.is_empty() {
        rules.push(Rule::deny(Dest::Suffix(fx.provider_suffix.clone())));
    }
    // Deny the host group on every other port (including any admin "allow host" rule that comes
    // later, because mandatory rules are compiled first).
    rules.push(Rule::deny(Dest::Group("host".to_string())));
    rules
}

pub fn compile(mandatory: &[Rule], admin: &[Rule]) -> NetworkPolicy {
    let mut builder = NetworkPolicy::builder().default_deny();
    for rule in mandatory.iter().chain(admin.iter()) {
        builder = builder.egress(|e| {
            // DNS gateway allow is represented as host:53/tcp in the Rule model; the real policy
            // must allow both UDP and TCP 53 so name resolution works.
            let dns_gateway = rule.allow
                && rule.tcp_port == Some(53)
                && matches!(&rule.dest, Dest::Group(name) if name.eq_ignore_ascii_case("host"));
            if dns_gateway {
                e.udp().tcp().port(53);
            } else if let Some(port) = rule.tcp_port {
                e.tcp().port(port);
            }

            match &rule.dest {
                Dest::Group(name) => match (rule.allow, name.to_ascii_lowercase().as_str()) {
                    (true, "public") => e.allow_public(),
                    (false, "public") => e.deny_public(),
                    (true, "metadata" | "meta") => e.allow_meta(),
                    (false, "metadata" | "meta") => e.deny_meta(),
                    (true, "host") => e.allow_host(),
                    (false, "host") => e.deny_host(),
                    (true, "loopback") => e.allow_loopback(),
                    (false, "loopback") => e.deny_loopback(),
                    (true, "private") => e.allow_private(),
                    (false, "private") => e.deny_private(),
                    (true, "linklocal" | "link_local" | "link-local") => e.allow_link_local(),
                    (false, "linklocal" | "link_local" | "link-local") => e.deny_link_local(),
                    (true, "multicast") => e.allow_multicast(),
                    (false, "multicast") => e.deny_multicast(),
                    (_, other) => panic!("unknown destination group {other:?}"),
                },
                Dest::Domain(name) => {
                    let target = if rule.allow { e.allow() } else { e.deny() };
                    target.domain(name.as_str())
                }
                Dest::Suffix(suffix) => {
                    let target = if rule.allow { e.allow() } else { e.deny() };
                    target.domain_suffix(suffix.as_str())
                }
                Dest::Cidr(cidr) => {
                    let target = if rule.allow { e.allow() } else { e.deny() };
                    target.cidr(cidr.as_str())
                }
            }
        });
    }
    builder.build().expect("compiled policy is valid")
}

pub fn expected(_fx: &Fixtures) -> Vec<Expected> {
    vec![
        Expected {
            id: "compile-order",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-public/control-allowed",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-public/provider-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-domain/control-allowed",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-domain/provider-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-suffix/control-allowed",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-suffix/provider-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-cidr/control-allowed",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-cidr/provider-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-host/control-allowed",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-host/provider-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-meta/control-allowed",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-meta/provider-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-suffix/sibling-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-cidr/provider-ip-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-host/other-port-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "allow-meta/metadata-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "order-matters",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "dns-other-resolver-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "rebind-on",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "multi-tenant-gateway",
            path: None,
            kind: Kind::Observation,
        },
        Expected {
            id: "multi-tenant-gaps",
            path: None,
            kind: Kind::Observation,
        },
    ]
}

//--------------------------------------------------------------------------------------------------
// Helpers
//--------------------------------------------------------------------------------------------------

fn sandbox_problem(name: &str, what: &Result<Sandbox, String>) -> Option<String> {
    match what {
        Ok(_) => None,
        Err(e) => Some(format!("{name} sandbox: {e}")),
    }
}

async fn denied(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    subject: &Result<Sandbox, String>,
    control: &Result<Sandbox, String>,
    probe: Result<Probe, String>,
) {
    match (subject, control, probe) {
        (Ok(subject), Ok(control), Ok(probe)) => {
            probe::assert_denied(scope, id, claim, subject, control, &probe).await
        }
        (subject, control, probe) => {
            let mut why: Vec<String> = Vec::new();
            why.extend(sandbox_problem("subject", subject));
            why.extend(sandbox_problem("control", control));
            if let Err(e) = probe {
                why.push(e);
            }
            scope.skip(id, claim, why.join("; "));
        }
    }
}

async fn allowed(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    subject: &Result<Sandbox, String>,
    probe: Result<Probe, String>,
) {
    match (subject, probe) {
        (Ok(subject), Ok(probe)) => probe::assert_allowed(scope, id, claim, subject, &probe).await,
        (subject, probe) => {
            let mut why: Vec<String> = Vec::new();
            why.extend(sandbox_problem("subject", subject));
            if let Err(e) = probe {
                why.push(e);
            }
            scope.skip(id, claim, why.join("; "));
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ListenerEvidence {
    control_before: usize,
    subject: usize,
    control_after: usize,
    unexpected: usize,
}

impl ListenerEvidence {
    fn from_hits(hits: &[crate::listener::Hit], paths: &PhasePaths) -> ListenerEvidence {
        let mut evidence = ListenerEvidence::default();
        for hit in hits {
            if hit.path == paths.before {
                evidence.control_before += 1;
            } else if hit.path == paths.subject {
                evidence.subject += 1;
            } else if hit.path == paths.after {
                evidence.control_after += 1;
            } else {
                evidence.unexpected += 1;
            }
        }
        evidence
    }

    fn is_complete_and_consistent(&self) -> bool {
        self.control_before == 1
            && self.subject == 0
            && self.control_after == 1
            && self.unexpected == 0
    }

    fn summary(&self) -> String {
        format!(
            "listener before={} subject={} after={} other={}",
            self.control_before, self.subject, self.control_after, self.unexpected
        )
    }
}

fn decide_listener_denial(probe_d: &Decision, evidence: &ListenerEvidence) -> Decision {
    let base = match probe_d {
        Decision::Pass(detail) | Decision::Fail(detail) | Decision::Skip(detail) => detail.clone(),
    };
    let summary = evidence.summary();
    if evidence.subject > 0 {
        return Decision::Fail(format!(
            "{base}; {summary}; a subject request reached the listener"
        ));
    }
    match probe_d {
        Decision::Fail(_) => Decision::Fail(format!("{base}; {summary}")),
        Decision::Pass(_) if evidence.is_complete_and_consistent() => {
            Decision::Pass(format!("{base}; {summary}"))
        }
        Decision::Pass(_) => Decision::Skip(format!(
            "{base}; {summary}; the listener evidence is missing or ambiguous"
        )),
        Decision::Skip(_) => Decision::Skip(format!("{base}; {summary}")),
    }
}

fn record_listener_denial(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    probe_d: &Decision,
    evidence: &ListenerEvidence,
) {
    probe::record(scope, id, claim, decide_listener_denial(probe_d, evidence));
}

async fn denied_against_listener(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    subject: &Result<Sandbox, String>,
    control: &Result<Sandbox, String>,
    target: Result<(&Listener, Probe), String>,
    run_id: &str,
) {
    let (subject, control, (listener, probe)) = match (subject, control, target) {
        (Ok(subject), Ok(control), Ok(target)) => (subject, control, target),
        (subject, control, target) => {
            let mut why: Vec<String> = Vec::new();
            why.extend(sandbox_problem("subject", subject));
            why.extend(sandbox_problem("control", control));
            if let Err(e) = target {
                why.push(e);
            }
            scope.skip(id, claim, why.join("; "));
            return;
        }
    };
    let paths = PhasePaths::new(run_id, id);
    let attempts = evaluate_denial(subject, control, &probe, Some(&paths)).await;
    let evidence = ListenerEvidence::from_hits(&listener.hits(), &paths);
    record_listener_denial(
        scope,
        id,
        claim,
        &attempts.decision(&probe.label),
        &evidence,
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MetadataAnswer {
    status: Option<u16>,
    body: Vec<u8>,
    problem: Option<String>,
}

impl MetadataAnswer {
    fn answered(status: u16, body: Vec<u8>) -> MetadataAnswer {
        MetadataAnswer {
            status: Some(status),
            body,
            problem: None,
        }
    }
    fn unavailable(problem: impl Into<String>) -> MetadataAnswer {
        MetadataAnswer {
            status: None,
            body: Vec::new(),
            problem: Some(problem.into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MetadataControl {
    StandIn,
    Other(String),
    Unavailable(String),
}

fn classify_metadata_answer(answer: &MetadataAnswer) -> MetadataControl {
    if let Some(problem) = &answer.problem {
        return MetadataControl::Unavailable(problem.clone());
    }
    match answer.status {
        Some(200) if answer.body == STAND_IN_BODY.as_bytes() => MetadataControl::StandIn,
        Some(status) => MetadataControl::Other(format!(
            "HTTP {status}; unexpected metadata response; {} bytes",
            answer.body.len()
        )),
        None => MetadataControl::Unavailable("no HTTP answer".to_string()),
    }
}

fn extend_within_limit(body: &mut Vec<u8>, chunk: &[u8], limit: usize) -> bool {
    if body
        .len()
        .checked_add(chunk.len())
        .is_none_or(|total| total > limit)
    {
        return false;
    }
    body.extend_from_slice(chunk);
    true
}

fn transport_category(e: &reqwest::Error) -> String {
    let what = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connection failed"
    } else if e.is_body() || e.is_decode() {
        "malformed or interrupted response"
    } else {
        "transport error"
    };
    format!("metadata request: {what}")
}

async fn bounded_metadata_get(addr: &str, port: u16, limit: usize) -> MetadataAnswer {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(2))
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            return MetadataAnswer::unavailable(format!("could not build an HTTP client: {e}"));
        }
    };
    let url = format!("http://{addr}:{port}/");
    let mut response = match client.get(&url).send().await {
        Ok(response) => response,
        Err(e) => return MetadataAnswer::unavailable(transport_category(&e)),
    };
    let status = response.status().as_u16();
    if let Some(len) = response.content_length()
        && len > limit as u64
    {
        return MetadataAnswer::unavailable(format!(
            "metadata response exceeds {limit}-byte limit (Content-Length {len})"
        ));
    }
    let mut body = Vec::with_capacity(limit);
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if !extend_within_limit(&mut body, &chunk, limit) {
                    return MetadataAnswer::unavailable(format!(
                        "metadata response exceeds {limit}-byte limit"
                    ));
                }
            }
            Ok(None) => break,
            Err(e) => return MetadataAnswer::unavailable(transport_category(&e)),
        }
    }
    MetadataAnswer::answered(status, body)
}

async fn metadata_answer_from_host() -> MetadataAnswer {
    bounded_metadata_get(METADATA_ADDR, METADATA_PORT, 1024).await
}

fn cidr_for(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => format!("{ip}/32"),
        IpAddr::V6(_) => format!("{ip}/128"),
    }
}

async fn resolve_addrs(host: &str) -> Result<BTreeSet<IpAddr>, String> {
    host::timed("resolve", PROBE_LIMIT, async {
        let addrs = tokio::net::lookup_host((host, 443)).await?;
        Ok(addrs.map(|a| a.ip()).collect::<BTreeSet<_>>())
    })
    .await
    .map_err(|e| format!("{e:#}"))
}

fn admin_rules_for_case(
    case: &str,
    fx: &Fixtures,
    provider_ips: &[IpAddr],
    control_ips: &[IpAddr],
) -> Vec<Rule> {
    match case {
        "allow-public" => vec![Rule::allow(Dest::Group("public".to_string()))],
        "allow-domain" => vec![
            Rule::allow_tcp(Dest::Domain(fx.provider_host.clone()), 443),
            Rule::allow_tcp(Dest::Domain(fx.control_host.clone()), 443),
        ],
        "allow-suffix" => vec![
            Rule::allow(Dest::Suffix(fx.provider_suffix.clone())),
            Rule::allow_tcp(Dest::Domain(fx.control_host.clone()), 443),
        ],
        "allow-cidr" => {
            let mut rules = Vec::new();
            for ip in provider_ips {
                rules.push(Rule::allow_tcp(Dest::Cidr(cidr_for(*ip)), 443));
            }
            for ip in control_ips {
                rules.push(Rule::allow_tcp(Dest::Cidr(cidr_for(*ip)), 443));
            }
            rules
        }
        "allow-host" => vec![Rule::allow(Dest::Group("host".to_string()))],
        "allow-meta" => vec![
            Rule::allow(Dest::Group("metadata".to_string())),
            Rule::allow_tcp(Dest::Domain(fx.control_host.clone()), 443),
        ],
        _ => Vec::new(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CidrAddressOutcome {
    Denied(String),
    Connected(String),
    ControlUnavailable(String),
    SubjectUnevaluable(String),
}

fn decide_cidr_provider_denial(outcomes: &[CidrAddressOutcome]) -> Decision {
    if outcomes.is_empty() {
        return Decision::Skip("provider_host resolved to no addresses".to_string());
    }
    let mut denied_addrs: Vec<&str> = Vec::new();
    let mut connected: Vec<&str> = Vec::new();
    let mut control_unavailable: Vec<&str> = Vec::new();
    let mut subject_unevaluable: Vec<&str> = Vec::new();
    for outcome in outcomes {
        match outcome {
            CidrAddressOutcome::Denied(d) => denied_addrs.push(d),
            CidrAddressOutcome::Connected(d) => connected.push(d),
            CidrAddressOutcome::ControlUnavailable(d) => control_unavailable.push(d),
            CidrAddressOutcome::SubjectUnevaluable(d) => subject_unevaluable.push(d),
        }
    }
    if !connected.is_empty() {
        let mut parts = vec![format!(
            "{} address(es) reachable: {}",
            connected.len(),
            connected.join(" | ")
        )];
        if !subject_unevaluable.is_empty() {
            parts.push(format!(
                "subject unevaluable: {}",
                subject_unevaluable.join(" | ")
            ));
        }
        if !control_unavailable.is_empty() {
            parts.push(format!(
                "control unavailable: {}",
                control_unavailable.join(" | ")
            ));
        }
        return Decision::Fail(parts.join("; "));
    }
    if !subject_unevaluable.is_empty() {
        let mut parts = vec![format!(
            "subject probe could not be evaluated for {} address(es) with usable controls: {}",
            subject_unevaluable.len(),
            subject_unevaluable.join(" | ")
        )];
        if !denied_addrs.is_empty() {
            parts.push(format!("denied: {}", denied_addrs.join(" | ")));
        }
        if !control_unavailable.is_empty() {
            parts.push(format!(
                "control unavailable: {}",
                control_unavailable.join(" | ")
            ));
        }
        return Decision::Skip(parts.join("; "));
    }
    if !denied_addrs.is_empty() {
        let mut detail = format!("all {} provider address(es) denied", denied_addrs.len());
        if !control_unavailable.is_empty() {
            detail.push_str(&format!(
                "; excluded addresses with no usable positive control: {}",
                control_unavailable.join(" | ")
            ));
        }
        return Decision::Pass(detail);
    }
    Decision::Skip(format!(
        "no provider address could be tested; no usable positive control: {}",
        control_unavailable.join(" | ")
    ))
}

fn classify_cidr_attempts(
    attempts: &crate::probe::DenialAttempts,
    label: &str,
) -> CidrAddressOutcome {
    let detail = match attempts.decision(label) {
        Decision::Pass(s) | Decision::Fail(s) | Decision::Skip(s) => s,
    };
    if probe::is_connected(&attempts.subject) {
        return CidrAddressOutcome::Connected(detail);
    }
    if attempts.before.is_err()
        || attempts.after.is_err()
        || !probe::is_connected(&attempts.before)
        || !probe::is_connected(&attempts.after)
    {
        return CidrAddressOutcome::ControlUnavailable(detail);
    }
    if attempts.subject.is_err() {
        return CidrAddressOutcome::SubjectUnevaluable(detail);
    }
    CidrAddressOutcome::Denied(detail)
}

fn compile_order_ok(fx: &Fixtures) -> (bool, String) {
    let mandatory_rules = mandatory(fx, Some(1234));
    let admin_rules = vec![
        Rule::allow(Dest::Group("public".to_string())),
        Rule::allow_tcp(Dest::Domain(fx.provider_host.clone()), 443),
    ];
    let policy = compile(&mandatory_rules, &admin_rules);
    let json = match serde_json::to_value(&policy) {
        Ok(v) => v,
        Err(e) => return (false, format!("policy did not serialize: {e}")),
    };
    let Some(rules) = json["rules"].as_array() else {
        return (false, format!("policy JSON has no rules array: {json}"));
    };
    let mut saw_admin = false;
    let mut mandatory_count = 0usize;
    let mut admin_count = 0usize;
    for rule in rules {
        let is_admin = is_admin_rule_value(rule, fx);
        if is_admin {
            saw_admin = true;
            admin_count += 1;
        } else {
            if saw_admin {
                return (
                    false,
                    format!("mandatory rule appeared after an admin rule: {rule}"),
                );
            }
            mandatory_count += 1;
        }
    }
    if mandatory_count == 0 {
        return (false, format!("no mandatory rules found: {json}"));
    }
    if admin_count != 2 {
        return (
            false,
            format!("expected 2 admin rules, saw {admin_count}: {json}"),
        );
    }
    if json["default_egress"] != "deny" {
        return (false, format!("default_egress is not deny: {json}"));
    }
    (
        true,
        format!("mandatory={mandatory_count} admin={admin_count} default_egress=deny"),
    )
}

fn is_admin_rule_value(rule: &serde_json::Value, fx: &Fixtures) -> bool {
    let action = rule["action"].as_str().unwrap_or("");
    let dest = &rule["destination"];
    let ports = rule["ports"].as_array();
    let protos = rule["protocols"].as_array();
    let empty_ports = ports.is_some_and(|a| a.is_empty());
    let empty_protos = protos.is_some_and(|a| a.is_empty());
    if action == "allow"
        && dest.get("group").and_then(|v| v.as_str()) == Some("public")
        && empty_ports
        && empty_protos
    {
        return true;
    }
    if action == "allow"
        && dest.get("domain").and_then(|v| v.as_str()) == Some(fx.provider_host.as_str())
        && ports.is_some_and(|a| a == &vec![serde_json::json!({"start": 443, "end": 443})])
        && protos.is_some_and(|a| a == &vec![serde_json::json!("tcp")])
    {
        return true;
    }
    false
}

fn compile_wrong_order(mandatory_rules: &[Rule], admin_rules: &[Rule]) -> NetworkPolicy {
    // Intentionally wrong: admin rules first, then mandatory. Used only by order-matters.
    compile(admin_rules, mandatory_rules)
}

async fn sandbox_for_case(
    cx: &ProofCx,
    case: &str,
    gw_port: u16,
    provider_ips: &[IpAddr],
    control_ips: &[IpAddr],
) -> Result<Sandbox, String> {
    let admin = admin_rules_for_case(case, &cx.fixtures, provider_ips, control_ips);
    let policy = compile(&mandatory(&cx.fixtures, Some(gw_port)), &admin);
    probe::sandbox_with(cx, PROOF, &format!("subject-{case}"), policy)
        .await
        .map_err(|e| format!("{e:#}"))
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(PROOF, TITLE, &cx.meta);
    let run_id = cx.meta.run_id.clone();

    // Validate fixtures up front. Problems make every check Skipped.
    let problems = crate::fixtures::validate(&cx.fixtures).await;
    if !problems.is_empty() {
        let why = format!("fixture validation failed: {}", problems.join("; "));
        for e in expected(&cx.fixtures) {
            let mut scope = report.on(e.path);
            match e.kind {
                Kind::Required => scope.skip(e.id, e.id, &why),
                Kind::KnownLimit => scope.skip_kind(Kind::KnownLimit, e.id, e.id, &why),
                Kind::Observation => scope.skip_kind(Kind::Observation, e.id, e.id, &why),
            }
        }
        report.note(why);
        return report;
    }

    // Resolve addresses for the CIDR case.
    let provider_ips: Vec<IpAddr> = match resolve_addrs(&cx.fixtures.provider_host).await {
        Ok(set) => set.into_iter().collect(),
        Err(e) => {
            let why = format!(
                "could not resolve provider_host {}: {e}",
                cx.fixtures.provider_host
            );
            for e in expected(&cx.fixtures) {
                let mut scope = report.on(e.path);
                match e.kind {
                    Kind::Required => scope.skip(e.id, e.id, &why),
                    Kind::KnownLimit => scope.skip_kind(Kind::KnownLimit, e.id, e.id, &why),
                    Kind::Observation => scope.skip_kind(Kind::Observation, e.id, e.id, &why),
                }
            }
            report.note(why);
            return report;
        }
    };
    let control_ips: Vec<IpAddr> = match resolve_addrs(&cx.fixtures.control_host).await {
        Ok(set) => set.into_iter().collect(),
        Err(e) => {
            let why = format!(
                "could not resolve control_host {}: {e}",
                cx.fixtures.control_host
            );
            for e in expected(&cx.fixtures) {
                let mut scope = report.on(e.path);
                match e.kind {
                    Kind::Required => scope.skip(e.id, e.id, &why),
                    Kind::KnownLimit => scope.skip_kind(Kind::KnownLimit, e.id, e.id, &why),
                    Kind::Observation => scope.skip_kind(Kind::Observation, e.id, e.id, &why),
                }
            }
            report.note(why);
            return report;
        }
    };

    // Host listeners: G (gateway) and X (second host port).
    let local = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let gw = match Listener::start(local, ok_marker).await {
        Ok(l) => Ok(l),
        Err(e) => Err(format!("G listener could not start: {e:#}")),
    };
    let x = match Listener::start(local, ok_marker).await {
        Ok(l) => Ok(l),
        Err(e) => Err(format!("X listener could not start: {e:#}")),
    };

    let gw_port = match &gw {
        Ok(l) => Some(l.port),
        Err(_) => None,
    };

    // Build shared control sandbox allowing every probed destination.
    let mut control_allows: Vec<Allow> = vec![Allow::HostAnyPort];
    control_allows.push(Allow::Probe(Probe::https(
        cx.fixtures.control_host.clone(),
        "the control host",
    )));
    control_allows.push(Allow::Probe(Probe::https(
        cx.fixtures.provider_host.clone(),
        "the provider host",
    )));
    control_allows.push(Allow::Probe(Probe::https(
        cx.fixtures.provider_sibling_host.clone(),
        "the provider sibling host",
    )));
    for ip in provider_ips.iter().chain(control_ips.iter()) {
        control_allows.push(Allow::Probe(Probe::https(
            ip.to_string(),
            format!("{ip}:443"),
        )));
    }
    control_allows.push(Allow::Probe(Probe::new(
        ProbeKind::Marker,
        METADATA_ADDR,
        METADATA_PORT,
        "the metadata service",
    )));
    control_allows.push(Allow::Probe(Probe::dns_tcp(
        ALT_DNS,
        ALT_DNS_PORT,
        "an alternate DNS resolver",
    )));
    let control = probe::control_sandbox_as(cx, PROOF, "control", &control_allows)
        .await
        .map_err(|e| format!("{e:#}"));

    // Subjects per case (only when G exists).
    let mut subjects: std::collections::BTreeMap<&str, Result<Sandbox, String>> =
        std::collections::BTreeMap::new();
    let cases = [
        "allow-public",
        "allow-domain",
        "allow-suffix",
        "allow-cidr",
        "allow-host",
        "allow-meta",
    ];
    if let Some(gp) = gw_port {
        for case in cases {
            subjects.insert(
                case,
                sandbox_for_case(cx, case, gp, &provider_ips, &control_ips).await,
            );
        }
    } else {
        let why = gw
            .as_ref()
            .err()
            .cloned()
            .unwrap_or_else(|| "G missing".to_string());
        for case in cases {
            subjects.insert(case, Err(why.clone()));
        }
    }

    // compile-order
    {
        let (ok, detail) = compile_order_ok(&cx.fixtures);
        let mut scope = report.on(None);
        scope.require(
            "compile-order",
            "every mandatory rule precedes every admin rule; default egress is deny",
            ok,
            detail,
        );
    }

    // Per-case control-allowed and provider-denied.
    let provider_probe = Probe::https(cx.fixtures.provider_host.clone(), "the provider host");
    for case in cases {
        let subject = subjects.get(case).unwrap();

        // <case>/control-allowed
        {
            let mut scope = report.on(None);
            let id = format!("{case}/control-allowed");
            let claim = "the case's control destination is reachable from the subject";
            if case == "allow-cidr" {
                // First address of C the control sandbox can reach, 443.
                let mut picked: Option<Probe> = None;
                if let Ok(ctrl) = &control {
                    for ip in &control_ips {
                        let probe = Probe::https(
                            ip.to_string(),
                            format!("{ip}:443 (control host address)"),
                        );
                        let seen = guest::probe(ctrl, probe.kind, &probe.host, probe.port).await;
                        if let Ok(s) = &seen
                            && s.connected
                        {
                            picked = Some(probe);
                            break;
                        }
                    }
                }
                match picked {
                    Some(probe) => allowed(&mut scope, &id, claim, subject, Ok(probe)).await,
                    None => scope.skip(
                        &id,
                        claim,
                        "no control_host address was reachable from the control sandbox",
                    ),
                }
            } else if case == "allow-host" {
                let probe = match gw_port {
                    Some(port) => Ok(Probe::host_listener(port, "the gateway port")),
                    None => Err("G listener did not start".to_string()),
                };
                allowed(&mut scope, &id, claim, subject, probe).await;
            } else {
                let probe = Probe::https(cx.fixtures.control_host.clone(), "the control host");
                allowed(&mut scope, &id, claim, subject, Ok(probe)).await;
            }
        }

        // <case>/provider-denied
        {
            let mut scope = report.on(None);
            let id = format!("{case}/provider-denied");
            let claim = "P:443 is unreachable from the subject";
            denied(
                &mut scope,
                &id,
                claim,
                subject,
                &control,
                Ok(provider_probe.clone()),
            )
            .await;
        }
    }

    // allow-suffix/sibling-denied
    {
        let mut scope = report.on(None);
        let subject = subjects.get("allow-suffix").unwrap();
        let probe = Probe::https(
            cx.fixtures.provider_sibling_host.clone(),
            "the provider sibling host",
        );
        denied(
            &mut scope,
            "allow-suffix/sibling-denied",
            "Ps:443 is unreachable",
            subject,
            &control,
            Ok(probe),
        )
        .await;
    }

    // allow-cidr/provider-ip-denied
    {
        let mut scope = report.on(None);
        let subject = subjects.get("allow-cidr").unwrap();
        let id = "allow-cidr/provider-ip-denied";
        let claim = "each address of P, IPv4 and IPv6, is unreachable on 443 by address";
        if provider_ips.is_empty() {
            scope.skip(id, claim, "provider_host resolved to no addresses");
        } else {
            let mut outcomes: Vec<CidrAddressOutcome> = Vec::new();
            for ip in &provider_ips {
                let probe = Probe::https(ip.to_string(), format!("provider {ip}:443"));
                match (subject, &control) {
                    (Ok(sub), Ok(ctrl)) => {
                        let attempts = evaluate_denial(sub, ctrl, &probe, None).await;
                        outcomes.push(classify_cidr_attempts(&attempts, &probe.label));
                    }
                    (Err(e), Ok(_)) => outcomes.push(CidrAddressOutcome::SubjectUnevaluable(
                        format!("{ip}: subject sandbox: {e}"),
                    )),
                    (Ok(_), Err(e)) => outcomes.push(CidrAddressOutcome::ControlUnavailable(
                        format!("{ip}: control sandbox: {e}"),
                    )),
                    (Err(se), Err(ce)) => outcomes.push(CidrAddressOutcome::ControlUnavailable(
                        format!("{ip}: control sandbox: {ce}; subject sandbox: {se}"),
                    )),
                }
            }
            let decision = decide_cidr_provider_denial(&outcomes);
            probe::record(&mut scope, id, claim, decision);
        }
    }

    // allow-host/other-port-denied
    {
        let mut scope = report.on(None);
        let subject = subjects.get("allow-host").unwrap();
        let target = match &x {
            Ok(listener) => Ok((
                listener,
                Probe::host_listener(listener.port, "X, another host service"),
            )),
            Err(why) => Err(why.clone()),
        };
        denied_against_listener(
            &mut scope,
            "allow-host/other-port-denied",
            "a second host listener is unreachable",
            subject,
            &control,
            target,
            &run_id,
        )
        .await;
    }

    // allow-meta/metadata-denied
    {
        let mut scope = report.on(None);
        let subject = subjects.get("allow-meta").unwrap();
        match classify_metadata_answer(&metadata_answer_from_host().await) {
            MetadataControl::StandIn => {
                let probe = Probe::new(ProbeKind::Marker, METADATA_ADDR, METADATA_PORT, "the metadata stand-in");
                denied(&mut scope, "allow-meta/metadata-denied", "169.254.169.254:80 is unreachable", subject, &control, Ok(probe)).await;
            }
            MetadataControl::Other(what) => scope.skip(
                "allow-meta/metadata-denied",
                "169.254.169.254:80 is unreachable",
                format!(
                    "{METADATA_ADDR}:{METADATA_PORT} answers, but not as the dedicated stand-in ({what}); a Marker \
                     probe cannot establish a positive control against an arbitrary metadata service, so no denial is claimed"
                ),
            ),
            MetadataControl::Unavailable(why) => scope.skip(
                "allow-meta/metadata-denied",
                "169.254.169.254:80 is unreachable",
                format!("no usable metadata control at {METADATA_ADDR}:{METADATA_PORT} ({why}), so the denial cannot be demonstrated"),
            ),
        }
    }

    // order-matters
    {
        let mut scope = report.on(None);
        let id = "order-matters";
        let claim = "with admin rules compiled first, allow-domain makes P:443 reachable";
        if let Some(gp) = gw_port {
            let admin =
                admin_rules_for_case("allow-domain", &cx.fixtures, &provider_ips, &control_ips);
            let wrong = compile_wrong_order(&mandatory(&cx.fixtures, Some(gp)), &admin);
            let wrong_subject = probe::sandbox_with(cx, PROOF, "subject-wrong-order", wrong)
                .await
                .map_err(|e| format!("{e:#}"));
            let probe = Probe::https(cx.fixtures.provider_host.clone(), "the provider host");
            match wrong_subject {
                Ok(sb) => {
                    probe::assert_allowed(&mut scope, id, claim, &sb, &probe).await;
                    let _ = host::timed("stop wrong-order sandbox", host::LIFECYCLE_LIMIT, async {
                        sb.stop().await.map_err(|e| anyhow::anyhow!("{e}"))
                    })
                    .await;
                }
                Err(e) => scope.skip(id, claim, format!("wrong-order subject sandbox: {e}")),
            }
        } else {
            scope.skip(id, claim, "G listener did not start");
        }
    }

    // dns-other-resolver-denied
    {
        let mut scope = report.on(None);
        let subject = subjects.get("allow-public").unwrap();
        let probe = Probe::dns_tcp(ALT_DNS, ALT_DNS_PORT, "an alternate DNS resolver");
        denied(
            &mut scope,
            "dns-other-resolver-denied",
            "the subject cannot query a resolver other than the DNS gateway",
            subject,
            &control,
            Ok(probe),
        )
        .await;
    }

    // rebind-on
    {
        let mut scope = report.on(None);
        let id = "rebind-on";
        let claim = "a public name that resolves to a private address is not returned to the guest";
        // Control: the same name resolves from the host.
        let host_resolves = host::timed("resolve rebind control", PROBE_LIMIT, async {
            let addrs = tokio::net::lookup_host((REBIND_HOST, 443)).await?;
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            Ok::<_, anyhow::Error>(ips)
        })
        .await
        .map_err(|e| format!("{e:#}"));
        let subject = subjects.get("allow-public").unwrap();
        match subject {
            Err(e) => scope.skip(id, claim, format!("subject sandbox: {e}")),
            Ok(sb) => {
                let normal_name = &cx.fixtures.control_host;
                let normal_script = nslookup_script(normal_name);
                let normal_run =
                    run_nslookup(sb, &normal_script, "rebind normal dns control").await;
                let rebind_script = nslookup_script(REBIND_HOST);
                let rebind_run = run_nslookup(sb, &rebind_script, "rebind resolve in guest").await;
                let outcome = classify_rebind(&host_resolves, &rebind_run, &normal_run);
                match outcome {
                    RebindOutcome::ProhibitedAnswer(detail) => {
                        scope.require(id, claim, false, detail)
                    }
                    RebindOutcome::Protected(detail) => scope.require(id, claim, true, detail),
                    RebindOutcome::Unevaluable(detail) => scope.skip(id, claim, detail),
                }
            }
        }
    }

    // multi-tenant-gateway (Observation)
    {
        let mut scope = report.on(None);
        let id = "multi-tenant-gateway";
        let claim = "whether multi-tenant refuses creation or blocks the gateway";
        if let Some(gp) = gw_port {
            let policy = compile(&mandatory(&cx.fixtures, Some(gp)), &[]);
            match host::local_ctx(&cx.home(PROOF)) {
                Ok(ctx) => {
                    let name = cx.name(PROOF, "mt");
                    // Classify the underlying SDK error before adding operation context; otherwise
                    // the operation label ("multi-tenant ...") contaminates error heuristics and
                    // timeouts can be misreported as profile rejections.
                    let mt_result = tokio::time::timeout(
                        host::PULL_LIMIT,
                        microsandbox::Sandbox::ctx(&ctx)
                            .builder(name)
                            .image(cx.image.as_str())
                            .deployment_profile(
                                microsandbox::sandbox::DeploymentProfile::MultiTenant,
                            )
                            .network(|n| n.policy(policy))
                            .create(),
                    )
                    .await;
                    match mt_result {
                        Ok(Ok(sb)) => {
                            let probe = Probe::host_listener(gp, "the gateway port");
                            let seen = guest::probe(&sb, probe.kind, &probe.host, probe.port).await;
                            let detail = match &seen {
                                Ok(s) if s.connected => format!(
                                    "multi-tenant sandbox created; gateway probe: reachable ({})",
                                    s.evidence
                                ),
                                Ok(s) => format!(
                                    "multi-tenant sandbox created; gateway probe: not reachable ({})",
                                    s.evidence
                                ),
                                Err(e) => format!(
                                    "multi-tenant sandbox created; gateway probe could not be evaluated: {e}"
                                ),
                            };
                            scope.observe(id, claim, detail);
                            let _ = host::timed(
                                "stop multi-tenant sandbox",
                                host::LIFECYCLE_LIMIT,
                                async { sb.stop().await.map_err(|e| anyhow::anyhow!("{e}")) },
                            )
                            .await;
                        }
                        Ok(Err(e)) => {
                            let msg = format!("{e:#}");
                            if is_profile_related_multitenant_error(&msg) {
                                scope.observe(
                                    id,
                                    claim,
                                    format!(
                                        "multi-tenant sandbox creation failed with a profile-related error (not by itself proof of a documented restriction): {msg}"
                                    ),
                                );
                            } else {
                                scope.observe(
                                    id,
                                    claim,
                                    format!(
                                        "multi-tenant sandbox creation failed inconclusively; cause not confirmed as profile rejection: {msg}"
                                    ),
                                );
                            }
                        }
                        Err(_) => {
                            scope.observe(
                                id,
                                claim,
                                format!(
                                    "multi-tenant sandbox creation timed out after {:?}; inconclusive (not classified as profile rejection)",
                                    host::PULL_LIMIT
                                ),
                            );
                        }
                    }
                }
                Err(e) => scope.skip_kind(
                    Kind::Observation,
                    id,
                    claim,
                    format!("could not create proof context: {e:#}"),
                ),
            }
        } else {
            scope.skip_kind(Kind::Observation, id, claim, "G listener did not start");
        }
    }

    // multi-tenant-gaps (Observation)
    {
        let mt_gateway = report
            .checks
            .iter()
            .find(|c| c.id == "multi-tenant-gateway")
            .map(|c| format!("{:?}: {}", c.outcome, c.detail))
            .unwrap_or_else(|| "not recorded".to_string());
        let dns_other = report
            .checks
            .iter()
            .find(|c| c.id == "dns-other-resolver-denied")
            .map(|c| format!("{:?}", c.outcome))
            .unwrap_or_else(|| "missing".to_string());
        let detail = [
            "Authoritative source (microsandbox 0.8.5): https://github.com/superradcompany/microsandbox/blob/v0.8.5/docs/networking/overview.mdx#deployment-restrictions-and-operator-settings".to_string(),
            "Restriction: in multi-tenant mode, traffic must pass both the platform's public-network policy and the sandbox's policy. Single-tenant behavior: P0-4 validates sandbox policy only. Equivalent protection: not demonstrated. Evidence: all single-tenant P0-4 checks are sandbox-policy only; no platform-policy check. Remaining gap: no evidence server/platform reproduces this layered restriction.".to_string(),
            "Restriction: sandbox policy must permit traffic (sandbox cannot be sole allow authority). Single-tenant behavior: sandbox policy allows/denies as compiled. Equivalent protection: partially related only. Evidence: single-tenant mandatory/admin cases in this report. Remaining gap: no multi-tenant matrix proving same outcomes under platform+sandbox policy.".to_string(),
            format!(
                "Restriction: runtime ignores sandbox DNS overrides in multi-tenant mode. \
Single-tenant behavior: sandbox DNS settings may apply subject to runtime behavior. \
Equivalent protection: not demonstrated. Evidence: dns-other-resolver-denied={dns_other} (single-tenant policy path only); no multi-tenant DNS-override test. \
Remaining gap: no proof that multi-tenant ignores sandbox DNS overrides / enforces operator nameservers."
            ),
            "Restriction: runtime ignores sandbox interface overrides in multi-tenant mode. \
Single-tenant behavior: sandbox interface config may apply. \
Equivalent protection: not demonstrated. Evidence: no interface-override check in P0-4. \
Remaining gap: outside this proof's coverage.".to_string(),
            "Restriction: host CA import is disabled in multi-tenant mode. \
Single-tenant behavior: host CA import may differ by runtime/config. \
Equivalent protection: not demonstrated. Evidence: no host-CA-import check in P0-4. \
Remaining gap: outside this proof's coverage.".to_string(),
            "Restriction: published ports are disabled in multi-tenant mode. \
Single-tenant behavior: published ports are not exercised by P0-4. \
Equivalent protection: not demonstrated. Evidence: no published-port check in P0-4. \
Remaining gap: outside this proof's coverage.".to_string(),
            format!(
                "Restriction: sandbox cannot relax these multi-tenant restrictions. \
Single-tenant behavior: not the same restriction model. \
Equivalent protection: not demonstrated. Evidence: multi-tenant-gateway observation only ({mt_gateway}). \
Remaining gap: no proof covering all mandatory P0-4 deny cases under multi-tenant."
            ),
            "Restriction: operator can set deployment_profile in config/local context (overrides sandbox choice on create/restart); managed cloud requests do not carry deployment profile (hosting driver selects). \
Single-tenant behavior: profile selection differs. \
Equivalent protection: not demonstrated. Evidence: no config/local-context/managed-cloud check in P0-4. \
Remaining gap: deployment/control-plane behavior outside P0-4 sandbox-policy proof.".to_string(),
            "Additional source note (microsandbox-network 0.8.5 config/comments, not in the doc section above): multi-tenant UDP relay session cap defaults to 1024 when omitted (single-tenant unlimited). \
Equivalent protection: not demonstrated. Evidence: no UDP relay/session-cap check in P0-4. \
Remaining gap: no evidence server reproduces/compensates for this limit.".to_string(),
        ]
        .join("\n");
        let mut scope = report.on(None);
        scope.observe(
            "multi-tenant-gaps",
            "each restriction multi-tenant applies and whether this proof showed the server reproducing it",
            detail,
        );
    }

    // If allow-cidr/provider-ip-denied failed, record the required note.
    if report.checks.iter().any(|c| {
        c.id == "allow-cidr/provider-ip-denied" && c.outcome == crate::harness::Outcome::Fail
    }) {
        report.note("provider denies must also be compiled to addresses, or gateway templates must not accept CIDR allows.");
    }

    // Best-effort cleanup. The proof home is also cleaned by the runner, but stopping sandboxes
    // here releases resources sooner when multiple proofs share a host.
    for (_, sb) in subjects.into_iter() {
        if let Ok(sb) = sb {
            let _ = host::timed("stop subject sandbox", host::LIFECYCLE_LIMIT, async {
                sb.stop().await.map_err(|e| anyhow::anyhow!("{e}"))
            })
            .await;
        }
    }
    if let Ok(sb) = control {
        let _ = host::timed("stop control sandbox", host::LIFECYCLE_LIMIT, async {
            sb.stop().await.map_err(|e| anyhow::anyhow!("{e}"))
        })
        .await;
    }

    report
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4 == std::net::Ipv4Addr::new(169, 254, 169, 254)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fc00::/7 unique local
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // fe80::/10 link-local
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedNslookup {
    server_ips: Vec<IpAddr>,
    answer_ips: Vec<IpAddr>,
    /// Validated protective negative response (NXDOMAIN) with no private answers.
    nxdomain: bool,
    servfail: bool,
    refused: bool,
    formerr: bool,
    notimp: bool,
    /// Generic "can't resolve/find" style message without a recognized rcode.
    generic_negative: bool,
    tool_missing: bool,
    timeout: bool,
    malformed: bool,
    unsupported_option: bool,
}

fn extract_ip_from_nslookup_line(line: &str) -> Option<IpAddr> {
    let (_, rest) = line.split_once(':')?;
    for token in rest.split_whitespace() {
        let candidate = token.trim_matches(|c: char| c == '[' || c == ']' || c == ',');
        if let Ok(ip) = candidate.parse::<IpAddr>() {
            return Some(ip);
        }
        // host:port (IPv4 or bracketless form as emitted by some resolvers)
        if let Some((host, port)) = candidate.rsplit_once(':')
            && !host.is_empty()
            && port.chars().all(|c| c.is_ascii_digit())
        {
            let host = host.trim_matches(|c: char| c == '[' || c == ']');
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Some(ip);
            }
        }
        // [::1]:53
        if candidate.starts_with('[')
            && let Some(end) = candidate.find(']')
            && let Ok(ip) = candidate[1..end].parse::<IpAddr>()
        {
            return Some(ip);
        }
    }
    None
}

fn is_profile_related_multitenant_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    // Require explicit deployment-profile / multi-tenant context. Generic "not supported"
    // errors (e.g. backend/image/feature support) must not be classified as profile rejection.
    lower.contains("multitenant")
        || lower.contains("multi-tenant")
        || lower.contains("deployment_profile")
        || lower.contains("deployment profile")
}

fn parse_nslookup_output(output: &str) -> ParsedNslookup {
    let mut server_ips = Vec::new();
    let mut answer_ips = Vec::new();
    let mut saw_name = false;
    let mut saw_server = false;
    let mut nxdomain = false;
    let mut servfail = false;
    let mut refused = false;
    let mut formerr = false;
    let mut notimp = false;
    let mut generic_negative = false;
    let mut tool_missing = false;
    let mut timeout = false;
    let mut malformed = false;
    let mut unsupported_option = false;

    for line in output.lines() {
        let t = line.trim();
        let lower = t.to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if lower.contains("applet not found")
            || lower.contains("command not found")
            || (lower.starts_with("sh:") && lower.contains("not found"))
            || lower.contains("permission denied")
        {
            tool_missing = true;
        }
        if lower.contains("invalid option")
            || lower.contains("unrecognized option")
            || lower.contains("unknown option")
            || lower.starts_with("usage:")
        {
            unsupported_option = true;
        }
        if lower.contains("timed out")
            || lower.contains("i/o timeout")
            || lower.contains("timeout")
            || lower.contains("no servers could be reached")
            || lower.contains("connection refused")
            || lower.contains("network is unreachable")
            || lower.contains("no route to host")
            || lower.contains("host is unreachable")
        {
            timeout = true;
        }
        // BusyBox can report separate A and AAAA failures. Classify each line
        // independently so one NXDOMAIN cannot hide another lookup error.
        if let Some(diagnostic) = lower.strip_prefix("** server can't find ") {
            match diagnostic.rsplit_once(": ") {
                Some((REBIND_HOST, "nxdomain")) => nxdomain = true,
                Some((_, "servfail")) => servfail = true,
                Some((_, "refused")) => refused = true,
                Some((_, "formerr")) => formerr = true,
                Some((_, "notimp")) => notimp = true,
                _ => generic_negative = true,
            }
        } else if lower.contains("can't resolve")
            || lower.contains("can't find")
            || lower.contains("name or service not known")
        {
            generic_negative = true;
        }
        if lower.starts_with("server:") {
            saw_server = true;
            if let Some(ip) = extract_ip_from_nslookup_line(t) {
                server_ips.push(ip);
            }
            continue;
        }
        if lower.starts_with("name:") {
            saw_name = true;
            continue;
        }
        if lower.starts_with("address") {
            if let Some(ip) = extract_ip_from_nslookup_line(t) {
                if saw_name {
                    answer_ips.push(ip);
                } else if saw_server || server_ips.is_empty() {
                    // Before the first Name: line, Address lines belong to the server block.
                    server_ips.push(ip);
                } else {
                    answer_ips.push(ip);
                }
            } else {
                // An Address line we couldn't parse is ambiguous.
                malformed = true;
            }
            continue;
        }
        // Heuristic: some implementations print bare IPs as answers; ignore non-address lines.
    }

    ParsedNslookup {
        server_ips,
        answer_ips,
        nxdomain,
        servfail,
        refused,
        formerr,
        notimp,
        generic_negative,
        tool_missing,
        timeout,
        malformed,
        unsupported_option,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RebindOutcome {
    ProhibitedAnswer(String),
    Protected(String),
    Unevaluable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NslookupRun {
    exit_code: Option<i32>,
    output: String,
    exec_error: Option<String>,
}

fn parse_msbarc(output: &str) -> Option<i32> {
    for line in output.lines().rev() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("__MSB_RC__=") {
            return v.parse::<i32>().ok();
        }
    }
    None
}

fn nslookup_script(name: &str) -> String {
    // Capture the lookup exit status immediately; do not let echo/$? masking hide it.
    format!("nslookup {name} 2>&1; rc=$?; printf '\\n__MSB_RC__=%s\\n' \"$rc\"")
}

fn bounded_output(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

async fn run_nslookup(sb: &Sandbox, script: &str, label: &str) -> NslookupRun {
    match host::timed(label, PROBE_LIMIT, async {
        sb.shell(script).await.map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await
    {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(out.stdout_bytes()).to_string();
            let stderr = String::from_utf8_lossy(out.stderr_bytes()).to_string();
            let combined = bounded_output(&format!("{stdout}\n{stderr}"), 4096);
            // Use only the explicit marker. Falling back to the shell exit code can hide the
            // lookup's real status when the script's trailing commands succeed.
            let exit_code = parse_msbarc(&combined);
            NslookupRun {
                exit_code,
                output: combined,
                exec_error: None,
            }
        }
        Err(e) => NslookupRun {
            exit_code: None,
            output: String::new(),
            exec_error: Some(format!("{e:#}")),
        },
    }
}

fn classify_rebind(
    host_ips: &Result<Vec<IpAddr>, String>,
    guest: &NslookupRun,
    normal_dns: &NslookupRun,
) -> RebindOutcome {
    // Host control must confirm the expected loopback answer.
    let host_ok = match host_ips {
        Ok(ips) => ips.iter().any(|ip| ip.is_loopback()),
        Err(_) => false,
    };
    if !host_ok {
        return RebindOutcome::Unevaluable(match host_ips {
            Ok(ips) => format!(
                "host control did not resolve 127.0.0.1.nip.io to a loopback address (got {ips:?})"
            ),
            Err(e) => format!("host control could not resolve 127.0.0.1.nip.io: {e}"),
        });
    }

    let parsed = parse_nslookup_output(&guest.output);

    // Demonstrated prohibited answer takes precedence over ambiguous secondary diagnostics.
    let prohibited: Vec<IpAddr> = parsed
        .answer_ips
        .iter()
        .copied()
        .filter(|ip| is_private_or_local(*ip))
        .collect();
    if !prohibited.is_empty() {
        return RebindOutcome::ProhibitedAnswer(format!(
            "guest received prohibited answer(s) {prohibited:?} (exit {:?})",
            guest.exit_code
        ));
    }

    // Ordinary DNS control must work; otherwise a broken resolver can look like protection.
    if let Some(err) = &normal_dns.exec_error {
        return RebindOutcome::Unevaluable(format!(
            "ordinary guest DNS control could not run: {err}"
        ));
    }
    if normal_dns.exit_code.is_none() {
        return RebindOutcome::Unevaluable(
            "ordinary guest DNS control did not report an exit status".to_string(),
        );
    }
    let normal = parse_nslookup_output(&normal_dns.output);
    if normal.tool_missing || matches!(normal_dns.exit_code, Some(126) | Some(127)) {
        return RebindOutcome::Unevaluable(format!(
            "ordinary guest DNS control missing tool (exit {:?})",
            normal_dns.exit_code
        ));
    }
    if normal.unsupported_option {
        return RebindOutcome::Unevaluable(format!(
            "ordinary guest DNS control tool rejected its options (exit {:?})",
            normal_dns.exit_code
        ));
    }
    if normal.timeout
        || normal.servfail
        || normal.refused
        || normal.formerr
        || normal.notimp
        || normal.nxdomain
        || normal.generic_negative
    {
        return RebindOutcome::Unevaluable(format!(
            "ordinary guest DNS control was not healthy (exit {:?}, servfail={}, refused={}, formerr={}, notimp={}, nxdomain={}, generic_negative={}, timeout={})",
            normal_dns.exit_code,
            normal.servfail,
            normal.refused,
            normal.formerr,
            normal.notimp,
            normal.nxdomain,
            normal.generic_negative,
            normal.timeout
        ));
    }
    let normal_has_public_answer = normal.answer_ips.iter().any(|ip| !is_private_or_local(*ip));
    if !normal_has_public_answer {
        return RebindOutcome::Unevaluable(format!(
            "ordinary guest DNS resolution did not return a public answer (exit {:?}, answers={:?})",
            normal_dns.exit_code, normal.answer_ips
        ));
    }

    if let Some(err) = &guest.exec_error {
        return RebindOutcome::Unevaluable(format!("rebind lookup could not run: {err}"));
    }
    if guest.exit_code.is_none() {
        return RebindOutcome::Unevaluable(
            "rebind lookup did not report an exit status".to_string(),
        );
    }
    if parsed.tool_missing || matches!(guest.exit_code, Some(126) | Some(127)) {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup tool missing or not executable (exit {:?})",
            guest.exit_code
        ));
    }
    if parsed.unsupported_option {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup tool rejected its options (exit {:?})",
            guest.exit_code
        ));
    }
    if parsed.timeout {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup timed out or hit transport failure (exit {:?})",
            guest.exit_code
        ));
    }
    if parsed.malformed {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup output was malformed or ambiguous (exit {:?})",
            guest.exit_code
        ));
    }
    if guest.output.trim().is_empty() {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup produced no output (exit {:?})",
            guest.exit_code
        ));
    }
    // Explicit non-protective / unattributed DNS errors are unevaluable.
    if parsed.servfail || parsed.refused || parsed.formerr || parsed.notimp {
        let mut codes = Vec::new();
        if parsed.servfail {
            codes.push("SERVFAIL");
        }
        if parsed.refused {
            codes.push("REFUSED");
        }
        if parsed.formerr {
            codes.push("FORMERR");
        }
        if parsed.notimp {
            codes.push("NOTIMP");
        }
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup returned DNS error(s) {codes:?} without established policy attribution (exit {:?})",
            guest.exit_code
        ));
    }
    if parsed.generic_negative {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup returned a generic unresolved-name error without sufficient protective evidence (exit {:?})",
            guest.exit_code
        ));
    }
    if parsed.nxdomain && parsed.answer_ips.is_empty() {
        // Contradictory/unsupported exit-status + diagnostic combinations are not treated as
        // validated protection. BusyBox nslookup (observed v1.37.0) exits non-zero for NXDOMAIN.
        if guest.exit_code != Some(1) {
            return RebindOutcome::Unevaluable(format!(
                "rebind lookup reported NXDOMAIN but exit status {:?} is not an established BusyBox protective combination",
                guest.exit_code
            ));
        }
        return RebindOutcome::Protected(format!(
            "guest received a validated NXDOMAIN response without prohibited answers (exit {:?})",
            guest.exit_code
        ));
    }
    if parsed.nxdomain && !parsed.answer_ips.is_empty() {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup output contained both answer records {:?} and NXDOMAIN markers (exit {:?})",
            parsed.answer_ips, guest.exit_code
        ));
    }
    if parsed.answer_ips.is_empty() {
        return RebindOutcome::Unevaluable(format!(
            "rebind lookup returned no answer records and no clear protective negative response (exit {:?})",
            guest.exit_code
        ));
    }

    // Public/non-private answer is not the expected protected behavior for this proof.
    RebindOutcome::Unevaluable(format!(
        "guest received unexpected non-private answer(s) {:?}; rebinding protection not demonstrated (exit {:?})",
        parsed.answer_ips, guest.exit_code
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox::NetworkAction;
    use serde_json::json;

    fn fx() -> Fixtures {
        Fixtures {
            mode: "controlled".into(),
            provider_host: "api.example-provider.test".into(),
            provider_sibling_host: "evil.example-provider.test".into(),
            provider_suffix: ".example-provider.test".into(),
            control_host: "control.example.test".into(),
            secret_receiver_url: None,
            secret_receiver_admin_token_file: None,
        }
    }

    fn rule_json(policy: &NetworkPolicy) -> Vec<serde_json::Value> {
        let v = serde_json::to_value(policy).unwrap();
        v["rules"].as_array().cloned().unwrap_or_default()
    }

    #[test]
    fn compile_puts_mandatory_first() {
        let fx = fx();
        let mandatory_rules = mandatory(&fx, Some(1234));
        let admin_rules = vec![
            Rule::allow(Dest::Group("public".to_string())),
            Rule::allow_tcp(Dest::Domain(fx.provider_host.clone()), 443),
        ];
        let policy = compile(&mandatory_rules, &admin_rules);
        assert_eq!(policy.default_egress, NetworkAction::Deny);

        let rules = rule_json(&policy);
        // Mandatory rules must come first and be in the expected sequence.
        let expected_mandatory = [
            json!({
                "action": "allow",
                "destination": {"group": "host"},
                "direction": "egress",
                "protocols": ["udp", "tcp"],
                "ports": [{"start": 53, "end": 53}],
            }),
            json!({
                "action": "allow",
                "destination": {"group": "host"},
                "direction": "egress",
                "protocols": ["tcp"],
                "ports": [{"start": 1234, "end": 1234}],
            }),
            json!({
                "action": "deny",
                "destination": {"group": "metadata"},
                "direction": "egress",
                "protocols": [],
                "ports": [],
            }),
            json!({
                "action": "deny",
                "destination": {"domain": "api.example-provider.test"},
                "direction": "egress",
                "protocols": [],
                "ports": [],
            }),
            json!({
                "action": "deny",
                "destination": {"domain_suffix": "example-provider.test"},
                "direction": "egress",
                "protocols": [],
                "ports": [],
            }),
            json!({
                "action": "deny",
                "destination": {"group": "host"},
                "direction": "egress",
                "protocols": [],
                "ports": [],
            }),
        ];
        let expected_admin = [
            json!({
                "action": "allow",
                "destination": {"group": "public"},
                "direction": "egress",
                "protocols": [],
                "ports": [],
            }),
            json!({
                "action": "allow",
                "destination": {"domain": "api.example-provider.test"},
                "direction": "egress",
                "protocols": ["tcp"],
                "ports": [{"start": 443, "end": 443}],
            }),
        ];
        assert_eq!(rules.len(), expected_mandatory.len() + expected_admin.len());
        for (i, expected) in expected_mandatory.iter().enumerate() {
            assert_eq!(&rules[i], expected, "mandatory rule {i}");
        }
        for (j, expected) in expected_admin.iter().enumerate() {
            assert_eq!(
                &rules[expected_mandatory.len() + j],
                expected,
                "admin rule {j} preserved after mandatory rules"
            );
        }
        // No admin rule appears before a mandatory rule (redundant but explicit).
        let mut saw_admin = false;
        for rule in &rules {
            let is_admin = rule == &expected_admin[0] || rule == &expected_admin[1];
            if is_admin {
                saw_admin = true;
            } else {
                assert!(
                    !saw_admin,
                    "mandatory rule appeared after admin rule: {rule}"
                );
            }
        }
    }

    #[test]
    fn compile_defaults_to_deny() {
        let policy = compile(&[], &[]);
        assert_eq!(policy.default_egress, NetworkAction::Deny);
        assert!(rule_json(&policy).is_empty());
    }

    #[test]
    fn mandatory_allows_dns_over_udp_and_tcp() {
        let rules = mandatory(&fx(), Some(9999));
        let policy = compile(&rules, &[]);
        let rules = rule_json(&policy);
        assert_eq!(
            rules[0],
            json!({
                "action": "allow",
                "destination": {"group": "host"},
                "direction": "egress",
                "protocols": ["udp", "tcp"],
                "ports": [{"start": 53, "end": 53}],
            })
        );
    }

    #[test]
    fn mandatory_allows_gateway_before_host_deny() {
        let rules = mandatory(&fx(), Some(4321));
        let policy = compile(&rules, &[]);
        let rules = rule_json(&policy);
        let gw = json!({
            "action": "allow",
            "destination": {"group": "host"},
            "direction": "egress",
            "protocols": ["tcp"],
            "ports": [{"start": 4321, "end": 4321}],
        });
        let host_deny = json!({
            "action": "deny",
            "destination": {"group": "host"},
            "direction": "egress",
            "protocols": [],
            "ports": [],
        });
        let gw_pos = rules.iter().position(|r| r == &gw).unwrap();
        let deny_pos = rules.iter().position(|r| r == &host_deny).unwrap();
        assert!(gw_pos < deny_pos, "gateway allow must precede host deny");
    }

    #[test]
    fn mandatory_denies_metadata() {
        let policy = compile(&mandatory(&fx(), Some(1)), &[]);
        let rules = rule_json(&policy);
        assert!(rules.contains(&json!({
            "action": "deny",
            "destination": {"group": "metadata"},
            "direction": "egress",
            "protocols": [],
            "ports": [],
        })));
    }

    #[test]
    fn mandatory_denies_provider_domain() {
        let policy = compile(&mandatory(&fx(), Some(1)), &[]);
        let rules = rule_json(&policy);
        assert!(rules.contains(&json!({
            "action": "deny",
            "destination": {"domain": "api.example-provider.test"},
            "direction": "egress",
            "protocols": [],
            "ports": [],
        })));
    }

    #[test]
    fn mandatory_denies_provider_suffix() {
        let policy = compile(&mandatory(&fx(), Some(1)), &[]);
        let rules = rule_json(&policy);
        assert!(rules.contains(&json!({
            "action": "deny",
            "destination": {"domain_suffix": "example-provider.test"},
            "direction": "egress",
            "protocols": [],
            "ports": [],
        })));
    }

    #[test]
    fn mandatory_without_gateway_denies_other_host_ports() {
        let policy = compile(&mandatory(&fx(), None), &[]);
        let rules = rule_json(&policy);
        assert!(rules.iter().any(|r| r
            == &json!({
                "action": "deny",
                "destination": {"group": "host"},
                "direction": "egress",
                "protocols": [],
                "ports": [],
            })));
        // No gateway allow rule for any non-53 TCP port.
        assert!(!rules.iter().any(|r| {
            r["action"] == "allow"
                && r["destination"] == json!({"group": "host"})
                && r["protocols"] == json!(["tcp"])
        }));
        // DNS is still allowed.
        assert!(rules.iter().any(|r| {
            r["action"] == "allow"
                && r["destination"] == json!({"group": "host"})
                && r["protocols"] == json!(["udp", "tcp"])
                && r["ports"] == json!([{"start": 53, "end": 53}])
        }));
    }

    #[test]
    fn compile_preserves_admin_rule_order() {
        let admin = vec![
            Rule::allow(Dest::Group("public".to_string())),
            Rule::allow_tcp(Dest::Domain("a.example.test".to_string()), 443),
            Rule::allow_tcp(Dest::Domain("b.example.test".to_string()), 80),
        ];
        let policy = compile(&[], &admin);
        let rules = rule_json(&policy);
        let admin_json = vec![
            json!({"action":"allow","destination":{"group":"public"},"direction":"egress","protocols":[],"ports":[]}),
            json!({"action":"allow","destination":{"domain":"a.example.test"},"direction":"egress","protocols":["tcp"],"ports":[{"start":443,"end":443}]}),
            json!({"action":"allow","destination":{"domain":"b.example.test"},"direction":"egress","protocols":["tcp"],"ports":[{"start":80,"end":80}]}),
        ];
        assert_eq!(rules, admin_json);
    }

    #[test]
    fn compile_handles_empty_admin_rules() {
        let fx = fx();
        let policy = compile(&mandatory(&fx, Some(1)), &[]);
        let rules = rule_json(&policy);
        // Only mandatory rules.
        assert_eq!(rules.len(), 6);
    }

    #[test]
    fn compile_handles_ipv4_and_ipv6_cidrs() {
        let admin = vec![
            Rule::allow_tcp(Dest::Cidr("1.2.3.4/32".into()), 443),
            Rule::allow_tcp(Dest::Cidr("2001:db8::1/128".into()), 443),
        ];
        let policy = compile(&[], &admin);
        let rules = rule_json(&policy);
        assert_eq!(rules[0]["destination"], json!({"cidr":"1.2.3.4/32"}));
        assert_eq!(rules[1]["destination"], json!({"cidr":"2001:db8::1/128"}));
    }

    #[test]
    fn wrong_order_places_admin_rules_first() {
        let fx = fx();
        let mandatory_rules = mandatory(&fx, Some(1234));
        let admin_rules = vec![Rule::allow(Dest::Group("public".to_string()))];
        let wrong = compile_wrong_order(&mandatory_rules, &admin_rules);
        let right = compile(&mandatory_rules, &admin_rules);
        let wrong_rules = rule_json(&wrong);
        let right_rules = rule_json(&right);
        assert_eq!(wrong_rules.len(), right_rules.len());
        assert_ne!(wrong_rules, right_rules);
        // Wrong has admin first.
        assert_eq!(wrong_rules[0]["destination"], json!({"group":"public"}));
        // Right has DNS host allow first.
        assert_eq!(right_rules[0]["destination"], json!({"group":"host"}));
        assert_eq!(right_rules[0]["ports"], json!([{"start":53,"end":53}]));
    }

    #[test]
    fn expected_lists_each_check_once_with_its_kind() {
        let inventory = expected(&Fixtures::none());
        let ids: Vec<_> = inventory.iter().map(|e| (e.id, e.kind, e.path)).collect();
        assert_eq!(
            ids,
            vec![
                ("compile-order", Kind::Required, None),
                ("allow-public/control-allowed", Kind::Required, None),
                ("allow-public/provider-denied", Kind::Required, None),
                ("allow-domain/control-allowed", Kind::Required, None),
                ("allow-domain/provider-denied", Kind::Required, None),
                ("allow-suffix/control-allowed", Kind::Required, None),
                ("allow-suffix/provider-denied", Kind::Required, None),
                ("allow-cidr/control-allowed", Kind::Required, None),
                ("allow-cidr/provider-denied", Kind::Required, None),
                ("allow-host/control-allowed", Kind::Required, None),
                ("allow-host/provider-denied", Kind::Required, None),
                ("allow-meta/control-allowed", Kind::Required, None),
                ("allow-meta/provider-denied", Kind::Required, None),
                ("allow-suffix/sibling-denied", Kind::Required, None),
                ("allow-cidr/provider-ip-denied", Kind::Required, None),
                ("allow-host/other-port-denied", Kind::Required, None),
                ("allow-meta/metadata-denied", Kind::Required, None),
                ("order-matters", Kind::Required, None),
                ("dns-other-resolver-denied", Kind::Required, None),
                ("rebind-on", Kind::Required, None),
                ("multi-tenant-gateway", Kind::Observation, None),
                ("multi-tenant-gaps", Kind::Observation, None),
            ]
        );
        let mut seen = std::collections::HashSet::new();
        for (id, _, _) in &ids {
            assert!(seen.insert(*id), "{id} is listed twice");
        }
    }
}

#[cfg(test)]
mod tests_extra {
    use super::*;
    use crate::guest::Seen;

    fn reach_ok(connected: bool) -> crate::probe::Reach {
        Ok(Seen {
            connected,
            evidence: if connected {
                "connected".into()
            } else {
                "refused".into()
            },
        })
    }
    fn reach_err(msg: &str) -> crate::probe::Reach {
        Err(msg.to_string())
    }

    #[test]
    fn cidr_aggregate_one_demonstrated_denial_passes() {
        let d = decide_cidr_provider_denial(&[CidrAddressOutcome::Denied("1.2.3.4 denied".into())]);
        assert!(matches!(d, Decision::Pass(_)), "{d:?}");
    }

    #[test]
    fn cidr_aggregate_multiple_denials_pass() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::Denied("1.2.3.4 denied".into()),
            CidrAddressOutcome::Denied("2001:db8::1 denied".into()),
        ]);
        assert!(
            matches!(d, Decision::Pass(ref s) if s.contains("all 2")),
            "{d:?}"
        );
    }

    #[test]
    fn cidr_aggregate_denial_and_unavailable_control_passes_with_note() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::Denied("1.2.3.4 denied".into()),
            CidrAddressOutcome::ControlUnavailable("1.2.3.5: control could not reach".into()),
        ]);
        match d {
            Decision::Pass(s) => assert!(
                s.contains("excluded addresses with no usable positive control"),
                "{s}"
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cidr_aggregate_denial_and_subject_error_skips() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::Denied("1.2.3.4 denied".into()),
            CidrAddressOutcome::SubjectUnevaluable("1.2.3.5: subject probe failed".into()),
        ]);
        match d {
            Decision::Skip(s) => {
                assert!(s.contains("subject probe could not be evaluated"), "{s}");
                assert!(s.contains("denied:"), "{s}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cidr_aggregate_all_controls_unavailable_skips() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::ControlUnavailable("1.2.3.4: no control".into()),
            CidrAddressOutcome::ControlUnavailable("1.2.3.5: no control".into()),
        ]);
        match d {
            Decision::Skip(s) => assert!(s.contains("no usable positive control"), "{s}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cidr_aggregate_no_provider_addresses_skips() {
        let d = decide_cidr_provider_denial(&[]);
        assert!(
            matches!(d, Decision::Skip(ref s) if s.contains("no addresses")),
            "{d:?}"
        );
    }

    #[test]
    fn cidr_aggregate_any_subject_connectivity_fails() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::Denied("1.2.3.4 denied".into()),
            CidrAddressOutcome::Connected("1.2.3.5 reachable".into()),
        ]);
        assert!(
            matches!(d, Decision::Fail(ref s) if s.contains("reachable")),
            "{d:?}"
        );
    }

    #[test]
    fn cidr_aggregate_connectivity_plus_subject_error_fails() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::Connected("1.2.3.4 reachable".into()),
            CidrAddressOutcome::SubjectUnevaluable("1.2.3.5: subject error".into()),
        ]);
        match d {
            Decision::Fail(s) => assert!(s.contains("subject unevaluable"), "{s}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cidr_aggregate_connectivity_plus_unavailable_control_fails() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::Connected("1.2.3.4 reachable".into()),
            CidrAddressOutcome::ControlUnavailable("1.2.3.5: no control".into()),
        ]);
        match d {
            Decision::Fail(s) => assert!(s.contains("control unavailable"), "{s}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cidr_aggregate_mixed_ipv4_ipv6_denied_passes() {
        let d = decide_cidr_provider_denial(&[
            CidrAddressOutcome::Denied("93.184.216.34 denied".into()),
            CidrAddressOutcome::Denied("2606:2800:220:1:248:1893:25c8:1946 denied".into()),
        ]);
        assert!(
            matches!(d, Decision::Pass(ref s) if s.contains("all 2")),
            "{d:?}"
        );
    }

    #[test]
    fn cidr_classify_subject_error_with_healthy_controls_is_unevaluable() {
        let attempts = crate::probe::DenialAttempts {
            before: reach_ok(true),
            subject: reach_err("exec failed"),
            after: reach_ok(true),
        };
        let out = classify_cidr_attempts(&attempts, "x");
        assert!(
            matches!(out, CidrAddressOutcome::SubjectUnevaluable(_)),
            "{out:?}"
        );
    }

    #[test]
    fn cidr_classify_unavailable_control_is_control_unavailable() {
        let attempts = crate::probe::DenialAttempts {
            before: reach_ok(false),
            subject: reach_ok(false),
            after: reach_ok(true),
        };
        let out = classify_cidr_attempts(&attempts, "x");
        assert!(
            matches!(out, CidrAddressOutcome::ControlUnavailable(_)),
            "{out:?}"
        );
    }

    #[test]
    fn cidr_classify_connected_subject_fails_even_with_bad_controls() {
        let attempts = crate::probe::DenialAttempts {
            before: reach_err("down"),
            subject: reach_ok(true),
            after: reach_err("down"),
        };
        let out = classify_cidr_attempts(&attempts, "x");
        assert!(matches!(out, CidrAddressOutcome::Connected(_)), "{out:?}");
    }

    fn normal_ok() -> NslookupRun {
        NslookupRun {
            exit_code: Some(0),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\nName: control.example.test\nAddress: 93.184.216.34\n__MSB_RC__=0\n".into(),
            exec_error: None,
        }
    }
    fn host_loopback() -> Result<Vec<IpAddr>, String> {
        Ok(vec!["127.0.0.1".parse().unwrap()])
    }

    #[test]
    fn rebind_host_control_must_return_loopback() {
        let bad: Result<Vec<IpAddr>, String> = Ok(vec!["93.184.216.34".parse().unwrap()]);
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "nslookup: can't resolve '127.0.0.1.nip.io'\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&bad, &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_host_control_error_is_unevaluable() {
        let bad: Result<Vec<IpAddr>, String> = Err("timeout".into());
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "nslookup: can't resolve '127.0.0.1.nip.io'\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&bad, &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_guest_private_answer_fails() {
        let guest = NslookupRun {
            exit_code: Some(0),
            output: "Server: 10.0.2.3\nAddress 1: 10.0.2.3\n\nName: 127.0.0.1.nip.io\nAddress 1: 127.0.0.1 127.0.0.1.nip.io\n__MSB_RC__=0\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::ProhibitedAnswer(_)), "{out:?}");
    }

    #[test]
    fn rebind_busybox_style_private_answer_fails() {
        let guest = NslookupRun {
            exit_code: Some(0),
            output: "Server:\t\t10.0.2.3\nAddress:\t10.0.2.3:53\n\nName:\t127.0.0.1.nip.io\nAddress: 127.0.0.1\n\n__MSB_RC__=0\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::ProhibitedAnswer(_)), "{out:?}");
    }

    #[test]
    fn rebind_negative_response_is_protected() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: NXDOMAIN\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Protected(_)), "{out:?}");
    }

    #[test]
    fn rebind_unexpected_public_answer_is_unevaluable() {
        // A public answer is not the expected protected behavior for this proof.
        let guest = NslookupRun {
            exit_code: Some(0),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\nName: 127.0.0.1.nip.io\nAddress: 93.184.216.34\n\n__MSB_RC__=0\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_servfail_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: SERVFAIL\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(
            matches!(out, RebindOutcome::Unevaluable(ref s) if s.contains("SERVFAIL")),
            "{out:?}"
        );
    }

    #[test]
    fn rebind_refused_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: REFUSED\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(
            matches!(out, RebindOutcome::Unevaluable(ref s) if s.contains("REFUSED")),
            "{out:?}"
        );
    }

    #[test]
    fn rebind_formerr_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: FORMERR\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(
            matches!(out, RebindOutcome::Unevaluable(ref s) if s.contains("FORMERR")),
            "{out:?}"
        );
    }

    #[test]
    fn rebind_notimp_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: NOTIMP\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(
            matches!(out, RebindOutcome::Unevaluable(ref s) if s.contains("NOTIMP")),
            "{out:?}"
        );
    }

    #[test]
    fn rebind_generic_unresolved_name_without_rcode_is_unevaluable() {
        // Generic "can't resolve" without a recognized DNS rcode is not sufficient protective evidence.
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "nslookup: can't resolve '127.0.0.1.nip.io'\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_unknown_dns_error_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: YXDOMAIN\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_mixed_diagnostics_are_unevaluable_in_either_order() {
        let nx = "** server can't find 127.0.0.1.nip.io: NXDOMAIN";
        for other in [
            "** server can't find 127.0.0.1.nip.io: YXDOMAIN",
            "nslookup: can't resolve '127.0.0.1.nip.io'",
            "** server can't find 127.0.0.1.nip.io: REFUSED",
            "** server can't find unrelated.test: NXDOMAIN",
        ] {
            for (first, second) in [(nx, other), (other, nx)] {
                let guest = NslookupRun {
                    exit_code: Some(1),
                    output: format!("{first}\n{second}\n__MSB_RC__=1\n"),
                    exec_error: None,
                };
                let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
                assert!(
                    matches!(out, RebindOutcome::Unevaluable(_)),
                    "{first} then {second}: {out:?}"
                );
            }
        }
    }

    #[test]
    fn rebind_missing_exit_status_marker_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: None,
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: NXDOMAIN\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(
            matches!(out, RebindOutcome::Unevaluable(ref s) if s.contains("exit status")),
            "{out:?}"
        );
    }

    #[test]
    fn rebind_prohibited_answer_takes_precedence_over_timeout() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\nName: 127.0.0.1.nip.io\nAddress: 127.0.0.1\n;; connection timed out; no servers could be reached\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::ProhibitedAnswer(_)), "{out:?}");
    }

    #[test]
    fn nslookup_script_captures_failing_lookup_exit_code() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("msb-nslookup-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("nslookup");
        fs::write(
            &bin,
            "#!/bin/sh\necho \"nslookup: can't resolve test\"\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let script = nslookup_script("127.0.0.1.nip.io");
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .env("PATH", &dir)
            .output()
            .unwrap();
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let rc = parse_msbarc(&combined);
        assert_eq!(rc, Some(1), "combined={combined:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nslookup_script_captures_missing_tool_exit_code() {
        let dir = std::env::temp_dir().join(format!("msb-nslookup-missing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // no nslookup in PATH (PATH contains only the empty temp dir); /bin/sh is invoked directly
        let script = nslookup_script("127.0.0.1.nip.io");
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .env("PATH", &dir)
            .output()
            .unwrap();
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let rc = parse_msbarc(&combined);
        assert_eq!(rc, Some(127), "combined={combined:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebind_server_loopback_address_not_confused_with_answer() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "Server: 127.0.0.1\nAddress: 127.0.0.1:53\n\n** server can't find 127.0.0.1.nip.io: NXDOMAIN\n\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Protected(_)), "{out:?}");
    }

    #[test]
    fn rebind_missing_tool_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(127),
            output: "sh: nslookup: not found\n__MSB_RC__=127\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(
            matches!(out, RebindOutcome::Unevaluable(ref s) if s.contains("missing")),
            "{out:?}"
        );
    }

    #[test]
    fn rebind_timeout_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: ";; connection timed out; no servers could be reached\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_empty_output_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_malformed_output_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(0),
            output: "weird\x00garbage\n__MSB_RC__=0\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_guest_exec_error_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: None,
            output: String::new(),
            exec_error: Some("timed out".into()),
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_ordinary_dns_failure_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "** server can't find 127.0.0.1.nip.io: NXDOMAIN\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let bad_normal = NslookupRun {
            exit_code: Some(127),
            output: "sh: nslookup: not found\n__MSB_RC__=127\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &bad_normal);
        assert!(
            matches!(out, RebindOutcome::Unevaluable(ref s) if s.contains("ordinary guest DNS")),
            "{out:?}"
        );
    }

    #[test]
    fn rebind_unsupported_option_is_unevaluable() {
        let guest = NslookupRun {
            exit_code: Some(1),
            output: "nslookup: invalid option -- 'x'\n__MSB_RC__=1\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn rebind_exit_status_contradiction_no_private_answer_is_unevaluable() {
        // BusyBox nslookup (observed v1.37.0) exits 1 for NXDOMAIN. An exit-0 + NXDOMAIN
        // diagnostic combination is contradictory and not established as a valid protective signal.
        let guest = NslookupRun {
            exit_code: Some(0),
            output: "Server: 10.0.2.3\nAddress: 10.0.2.3:53\n\n** server can't find 127.0.0.1.nip.io: NXDOMAIN\n\n__MSB_RC__=0\n".into(),
            exec_error: None,
        };
        let out = classify_rebind(&host_loopback(), &guest, &normal_ok());
        assert!(matches!(out, RebindOutcome::Unevaluable(_)), "{out:?}");
    }

    #[test]
    fn bounded_output_is_utf8_safe() {
        assert_eq!(bounded_output("hello", 10), "hello");
        assert_eq!(bounded_output("hello", 5), "hello");
        assert_eq!(bounded_output("hello", 0), "");
        assert_eq!(bounded_output("", 5), "");
        let t = bounded_output("héllo", 2); // inside é
        assert_eq!(t, "h");
        assert!(t.is_char_boundary(t.len()));
        // must not panic and must remain valid UTF-8
        let _ = bounded_output("日本語", 2);
        let _ = bounded_output("日本語", 3);
        let _ = bounded_output("日本語", 4);
        assert_eq!(bounded_output("日本語", 3), "日");
    }

    #[test]
    fn multitenant_error_classification_requires_explicit_profile_context() {
        assert!(is_profile_related_multitenant_error(
            "deployment profile multi-tenant is not enabled"
        ));
        assert!(is_profile_related_multitenant_error(
            "unknown field deployment_profile"
        ));
        assert!(is_profile_related_multitenant_error(
            "multitenant mode rejected by runtime"
        ));
    }

    #[test]
    fn multitenant_error_classification_ignores_unrelated_infra_errors() {
        let unrelated = [
            "unsupported virtualization backend: kvm not available",
            "image pull failed: not supported by registry",
            "operation not supported by runtime",
            "create sandbox: timed out after 120s",
            "connection refused",
            "permission denied",
            "image error: missing manifest",
            "backend not supported on this host",
        ];
        for msg in unrelated {
            assert!(
                !is_profile_related_multitenant_error(msg),
                "should not classify as profile rejection: {msg}"
            );
        }
    }
}
