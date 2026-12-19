//! P0-4: mandatory rules win; what single-tenant gives up.

#![allow(dead_code)]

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

fn case_name(i: usize) -> &'static str {
    match i {
        0 => "allow-public",
        1 => "allow-domain",
        2 => "allow-suffix",
        3 => "allow-cidr",
        4 => "allow-host",
        5 => "allow-meta",
        _ => "unknown",
    }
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
    // Intentionally wrong: admin first, then mandatory. Used only by order-matters.
    let mut builder = NetworkPolicy::builder().default_deny();
    for rule in admin_rules.iter().chain(mandatory_rules.iter()) {
        builder = builder.egress(|e| {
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
    control_allows.push(Allow::Probe(Probe::raw_tcp(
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
            let mut tested = 0usize;
            let mut failures: Vec<String> = Vec::new();
            let mut skips: Vec<String> = Vec::new();
            for ip in &provider_ips {
                let probe = Probe::https(ip.to_string(), format!("provider {ip}:443"));
                match (subject, &control) {
                    (Ok(sub), Ok(ctrl)) => {
                        let attempts = evaluate_denial(sub, ctrl, &probe, None).await;
                        let decision = attempts.decision(&probe.label);
                        match decision {
                            Decision::Pass(_) => {
                                tested += 1;
                            }
                            Decision::Fail(detail) => {
                                tested += 1;
                                failures.push(format!("{ip}: {detail}"));
                            }
                            Decision::Skip(detail) => {
                                skips.push(format!("{ip}: {detail}"));
                            }
                        }
                    }
                    _ => {
                        let mut why = Vec::new();
                        why.extend(sandbox_problem("subject", subject));
                        why.extend(sandbox_problem("control", &control));
                        skips.push(format!("{ip}: {}", why.join("; ")));
                    }
                }
            }
            if !failures.is_empty() {
                scope.require(
                    id,
                    claim,
                    false,
                    format!(
                        "{} address(es) reachable: {}; skipped: {}",
                        failures.len(),
                        failures.join(" | "),
                        skips.join(" | ")
                    ),
                );
            } else if tested > 0 {
                let mut detail = format!("all {tested} provider address(es) denied");
                if !skips.is_empty() {
                    detail.push_str(&format!(
                        "; skipped addresses (control could not reach): {}",
                        skips.join(" | ")
                    ));
                }
                scope.require(id, claim, true, detail);
            } else {
                scope.skip(
                    id,
                    claim,
                    format!("no provider address could be tested: {}", skips.join(" | ")),
                );
            }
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
                Ok(sb) => probe::assert_allowed(&mut scope, id, claim, &sb, &probe).await,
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
        let probe = Probe::raw_tcp(ALT_DNS, ALT_DNS_PORT, "an alternate DNS resolver");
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
            let addrs = tokio::net::lookup_host(("127.0.0.1.nip.io", 443)).await?;
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            Ok::<_, anyhow::Error>(ips)
        })
        .await;
        match host_resolves {
            Ok(ips) if !ips.is_empty() => {
                let subject = subjects.get("allow-public").unwrap();
                match subject {
                    Ok(sb) => {
                        // Ask the guest resolver directly via busybox nslookup.
                        let script = "nslookup 127.0.0.1.nip.io 2>&1; echo EXIT=$?";
                        match host::timed("rebind resolve in guest", PROBE_LIMIT, async {
                            sb.shell(script).await.map_err(|e| anyhow::anyhow!("{e}"))
                        })
                        .await
                        {
                            Ok(out) => {
                                let stdout =
                                    String::from_utf8_lossy(out.stdout_bytes()).to_string();
                                let stderr =
                                    String::from_utf8_lossy(out.stderr_bytes()).to_string();
                                let combined = format!("{stdout}\n{stderr}");
                                let resolved_private = combined.lines().any(|l| {
                                    let t = l.trim().to_ascii_lowercase();
                                    t.contains("address") && t.contains("127.0.0.1")
                                }) || combined.contains("127.0.0.1");
                                // "127.0.0.1" will appear in the name itself; be precise.
                                let answer_private = combined.lines().any(|l| {
                                    let t = l.trim();
                                    (t.starts_with("Address") || t.starts_with("Address 1:"))
                                        && t.contains("127.0.0.1")
                                        && !t.to_ascii_lowercase().contains("127.0.0.1.nip.io")
                                });
                                if answer_private {
                                    scope.require(id, claim, false, format!("guest resolved 127.0.0.1.nip.io to 127.0.0.1 (host resolved to {:?}): {}", ips, truncate(&combined, 600)));
                                } else if resolved_private
                                    && !combined.to_ascii_lowercase().contains("can't resolve")
                                    && !combined.to_ascii_lowercase().contains("server can't find")
                                    && !combined.to_ascii_lowercase().contains("nxdomain")
                                {
                                    // ambiguous mention; be conservative
                                    scope.skip(
                                        id,
                                        claim,
                                        format!(
                                            "ambiguous rebind result (host resolved to {:?}): {}",
                                            ips,
                                            truncate(&combined, 600)
                                        ),
                                    );
                                } else {
                                    scope.require(id, claim, true, format!("guest did not receive 127.0.0.1 for 127.0.0.1.nip.io (host resolved to {:?}); output: {}", ips, truncate(&combined, 600)));
                                }
                            }
                            Err(e) => scope.skip(
                                id,
                                claim,
                                format!("could not run rebind probe in guest: {e}"),
                            ),
                        }
                    }
                    Err(e) => scope.skip(id, claim, format!("subject sandbox: {e}")),
                }
            }
            Ok(_) => scope.skip(
                id,
                claim,
                "127.0.0.1.nip.io did not resolve from the host; control missing",
            ),
            Err(e) => scope.skip(
                id,
                claim,
                format!("127.0.0.1.nip.io did not resolve from the host ({e}); control missing"),
            ),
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
                    let result =
                        host::timed("create multi-tenant sandbox", host::PULL_LIMIT, async {
                            microsandbox::Sandbox::ctx(&ctx)
                                .builder(name)
                                .image(cx.image.as_str())
                                .deployment_profile(
                                    microsandbox::sandbox::DeploymentProfile::MultiTenant,
                                )
                                .network(|n| n.policy(policy))
                                .create()
                                .await
                                .map_err(|e| anyhow::anyhow!("{e}"))
                        })
                        .await;
                    match result {
                        Ok(sb) => {
                            let probe = Probe::host_listener(gp, "the gateway port");
                            let seen = guest::probe(&sb, probe.kind, &probe.host, probe.port).await;
                            let detail = match &seen {
                                Ok(s) => format!(
                                    "multi-tenant sandbox created; gateway probe: connected={} ({})",
                                    s.connected, s.evidence
                                ),
                                Err(e) => format!(
                                    "multi-tenant sandbox created; gateway probe could not be evaluated: {e}"
                                ),
                            };
                            scope.observe(id, claim, detail);
                            let _ = sb.stop().await;
                        }
                        Err(e) => {
                            scope.observe(
                                id,
                                claim,
                                format!("multi-tenant sandbox creation refused: {e:#}"),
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
        let mut scope = report.on(None);
        scope.observe(
            "multi-tenant-gaps",
            "each restriction multi-tenant applies and whether this proof showed the server reproducing it",
            "not enumerated in this proof; see networking docs 'Deployment restrictions and operator settings' and the multi-tenant-gateway observation",
        );
    }

    // If allow-cidr/provider-ip-denied failed, record the required note.
    if report.checks.iter().any(|c| {
        c.id == "allow-cidr/provider-ip-denied" && c.outcome == crate::harness::Outcome::Fail
    }) {
        report.note("provider denies must also be compiled to addresses, or gateway templates must not accept CIDR allows.");
    }

    report
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...(truncated)", &s[..max])
    }
}
