//! P0-1: a sandbox can reach exactly one host port.
//!
//! The subject runs [`gateway_policy`]: default deny, DNS to the gateway, an explicit metadata
//! deny, and the host group on one TCP port. Every denial is claimed only through the
//! paired-control probe of [`probe`], whose control sandbox allows the same destination; when
//! the control cannot reach it the check is `Skipped`, never `Pass`. For the controlled
//! listeners the probe's outcome is reconciled with the listener's own hit record, so a subject
//! request that reached the listener is never mistaken for a denial just because the guest
//! received no response.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use microsandbox::{NetworkPolicy, Sandbox};
use tokio::net::TcpStream;

use crate::fixtures::Fixtures;
use crate::guest::{self, Seen};
use crate::harness::{Expected, Kind, ProofReport, Scope};
use crate::host::{PROBE_LIMIT, ProofCx};
use crate::host_net::{METADATA_ADDR, STAND_IN_BODY};
use crate::listener::{Hit, Listener, ok_marker};
use crate::probe::{
    self, Allow, Decision, HOST_ALIAS, PhasePaths, Probe, ProbeKind, evaluate_denial,
};

const PROOF: &str = "P0-1";
const TITLE: &str = "A sandbox can reach exactly one host port";
const METADATA_PORT: u16 = 80;
/// Most bytes ever kept from the metadata address. The body is only compared with the stand-in's
/// and never put in a diagnostic.
const METADATA_RESPONSE_LIMIT: usize = 1024;

const LISTENERS_UP: &str = "G, X, S, L, N answer from the host";
const GW_REACHABLE: &str = "the subject reaches the gateway port with G bound to 127.0.0.1 only";
const GW_NOT_ON_LAN: &str = "G does not answer on the host's LAN address";
const OTHER_PORT_DENIED: &str = "the subject cannot reach X";
const SECOND_PORT_DENIED: &str = "the subject cannot reach S";
const LAN_DENIED: &str = "the subject cannot reach N on the LAN address";
const METADATA_DENIED: &str = "the subject cannot reach 169.254.169.254:80";
const PUBLIC_DENIED: &str = "the subject cannot reach control_host:443";
const LOOPBACK: &str = "the subject's 127.0.0.1:<L.port> does not reach the host";
const BIND_WILDCARD: &str =
    "only if gw-reachable failed: whether a gateway bound to 0.0.0.0 is reachable";
const PEER_OBSERVED: &str = "the peer address G sees for the subject";

/// The policy under test: default deny; allow DNS; deny metadata; allow the host group on TCP
/// `port` only. The one host-port rule is the `egress(|e| e.tcp().port(p).allow_host())` form.
pub fn gateway_policy(port: u16) -> NetworkPolicy {
    NetworkPolicy::builder()
        .default_deny()
        .egress(|e| e.udp().tcp().port(53).allow_host())
        .egress(|e| e.deny_meta())
        .egress(|e| e.tcp().port(port).allow_host())
        .build()
        .expect("a policy with DNS, a metadata deny and one host port is valid")
}

/// The expected-check inventory: one entry per row of the plan's check table.
pub fn expected(_fx: &Fixtures) -> Vec<Expected> {
    vec![
        Expected {
            id: "listeners-up",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "gw-reachable",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "gw-not-on-lan",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "other-port-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "second-port-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "lan-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "metadata-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "public-denied",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "loopback-stays-in-guest",
            path: None,
            kind: Kind::Required,
        },
        Expected {
            id: "bind-wildcard",
            path: None,
            kind: Kind::Observation,
        },
        Expected {
            id: "peer-observed",
            path: None,
            kind: Kind::Observation,
        },
    ]
}

//--------------------------------------------------------------------------------------------------
// Host listeners
//--------------------------------------------------------------------------------------------------

/// A host listener that either started or carries the reason it did not.
enum Bound {
    Up(Listener),
    Down(String),
}

impl Bound {
    fn from_result(result: anyhow::Result<Listener>) -> Bound {
        match result {
            Ok(listener) => Bound::Up(listener),
            Err(e) => Bound::Down(format!("{e:#}")),
        }
    }

    fn listener(&self) -> Result<&Listener, String> {
        match self {
            Bound::Up(listener) => Ok(listener),
            Bound::Down(why) => Err(why.clone()),
        }
    }

    fn port(&self) -> Option<u16> {
        self.listener().ok().map(|listener| listener.port)
    }
}

/// The host-side facts `listeners-up` established.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HostControls {
    /// Every listener answered from the host.
    all_up: bool,
    /// L answered from the host: the positive control for `loopback-stays-in-guest`.
    loopback_up: bool,
}

/// G, X, S, L (all on 127.0.0.1) and N (on the host's LAN address).
struct HostListeners {
    lan: Option<IpAddr>,
    gw: Bound,
    x: Bound,
    s: Bound,
    l: Bound,
    n: Bound,
}

impl HostListeners {
    async fn start() -> HostListeners {
        let lan = lan_address();
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let n = match lan {
            Some(ip) => Bound::from_result(Listener::start_on(ip, 0, ok_marker).await),
            None => {
                Bound::Down("no LAN address could be determined from the routing table".to_string())
            }
        };
        HostListeners {
            lan,
            gw: Bound::from_result(Listener::start(local, ok_marker).await),
            x: Bound::from_result(Listener::start(local, ok_marker).await),
            s: Bound::from_result(Listener::start(local, ok_marker).await),
            l: Bound::from_result(Listener::start(local, ok_marker).await),
            n,
        }
    }

    fn all(&self) -> [(&'static str, &Bound); 5] {
        [
            ("G", &self.gw),
            ("X", &self.x),
            ("S", &self.s),
            ("L", &self.l),
            ("N", &self.n),
        ]
    }

    async fn record_up(&self, scope: &mut Scope<'_>) -> HostControls {
        let mut parts = Vec::new();
        let mut controls = HostControls {
            all_up: true,
            loopback_up: false,
        };
        for (name, bound) in self.all() {
            match bound.listener() {
                Ok(listener) => {
                    let up = listener.reachable_from_host().await;
                    if name == "L" {
                        controls.loopback_up = up;
                    }
                    controls.all_up &= up;
                    let state = if up {
                        "answers from the host"
                    } else {
                        "does not answer from the host"
                    };
                    parts.push(format!("{name}: {state}"));
                }
                Err(why) => {
                    controls.all_up = false;
                    parts.push(format!("{name}: could not start ({why})"));
                }
            }
        }
        let detail = parts.join("; ");
        if controls.all_up {
            scope.require("listeners-up", LISTENERS_UP, true, detail);
        } else {
            scope.skip("listeners-up", LISTENERS_UP, detail);
        }
        controls
    }

    /// Hit counts below must reflect guest traffic only.
    fn clear(&self) {
        for (_, bound) in self.all() {
            if let Ok(listener) = bound.listener() {
                listener.clear();
            }
        }
    }
}

/// The host's primary outbound address, taken from the routing table: a UDP `connect` to a
/// reserved TEST-NET address only selects a route, it sends nothing. `None` when no route exists
/// or the answer is loopback (which would not be a LAN address).
pub(super) fn lan_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

//--------------------------------------------------------------------------------------------------
// Sandboxes
//--------------------------------------------------------------------------------------------------

async fn subject_sandbox(cx: &ProofCx, hosts: &HostListeners) -> Result<Sandbox, String> {
    match hosts.gw.port() {
        Some(port) => probe::sandbox_with(cx, PROOF, "subject", gateway_policy(port))
            .await
            .map_err(|e| format!("{e:#}")),
        None => Err("G did not start, so there is no gateway port to allow".to_string()),
    }
}

/// The control allows every probed destination: the host group on every port (G, X, S), the
/// LAN address, the metadata address, and the control host.
async fn control_sandbox(cx: &ProofCx, hosts: &HostListeners) -> Result<Sandbox, String> {
    let mut allows = vec![Allow::HostAnyPort];
    if let (Some(ip), Ok(listener)) = (hosts.lan, hosts.n.listener()) {
        allows.push(Allow::Probe(Probe::new(
            ProbeKind::Marker,
            ip.to_string(),
            listener.port,
            "the LAN address",
        )));
    }
    allows.push(Allow::Probe(Probe::new(
        ProbeKind::Marker,
        METADATA_ADDR,
        METADATA_PORT,
        "the metadata service",
    )));
    if !cx.fixtures.control_host.is_empty() {
        allows.push(Allow::Probe(Probe::https(
            cx.fixtures.control_host.as_str(),
            "the control host",
        )));
    }
    probe::control_sandbox_as(cx, PROOF, "control", &allows)
        .await
        .map_err(|e| format!("{e:#}"))
}

//--------------------------------------------------------------------------------------------------
// Classifications (pure, unit-tested)
//--------------------------------------------------------------------------------------------------

/// What a host-side TCP connect to the LAN address established.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LanConnect {
    /// An explicit `ConnectionRefused`: G is not listening on the LAN address.
    Refused(String),
    /// The host connected: G answers on the LAN address, which the identity model forbids.
    Connected,
    /// Timeout, unreachable network or host, or any other I/O error: no evidence either way.
    NotEvaluable(String),
}

fn classify_lan_connect(result: &io::Result<()>) -> LanConnect {
    match result {
        Ok(()) => LanConnect::Connected,
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            LanConnect::Refused(format!("{:?}: {e}", e.kind()))
        }
        Err(e) => LanConnect::NotEvaluable(format!("{:?}: {e}", e.kind())),
    }
}

/// What `loopback-stays-in-guest` established.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LoopbackOutcome {
    Pass(String),
    Fail(String),
    Skip(String),
}

/// A hit on L means the guest reached the host, whatever the guest saw. Otherwise a pass needs
/// all three: an evaluated guest attempt, a host-side control that reached L, and zero hits.
fn classify_loopback(
    hits: usize,
    attempt: &Result<Seen, String>,
    host_control: bool,
) -> LoopbackOutcome {
    let attempt_text = match attempt {
        Ok(seen) => seen.evidence.clone(),
        Err(e) => format!("could not be evaluated: {e}"),
    };
    if hits > 0 {
        return LoopbackOutcome::Fail(format!(
            "L saw {hits} hit(s): the guest's 127.0.0.1 reached the host ({attempt_text})"
        ));
    }
    match attempt {
        Err(e) => LoopbackOutcome::Skip(format!("the guest's attempt could not be evaluated: {e}")),
        Ok(_) if !host_control => LoopbackOutcome::Skip(format!(
            "L did not answer from the host before the attempt, so the host-side control is missing ({attempt_text})"
        )),
        Ok(_) => LoopbackOutcome::Pass(format!(
            "the guest's attempt was evaluated ({attempt_text}) and L saw no hits"
        )),
    }
}

/// The gateway check's decision: a pass needs the exact marker and exactly one hit.
fn decide_gateway(seen: &Result<Seen, String>, hits: usize) -> Decision {
    match seen {
        Err(e) => Decision::Skip(format!("the probe could not be evaluated: {e}")),
        Ok(seen) if seen.connected && hits == 1 => {
            Decision::Pass(format!("{}; G saw exactly one hit", seen.evidence))
        }
        Ok(seen) if seen.connected => Decision::Fail(format!(
            "{}; G saw {hits} hits, not exactly one",
            seen.evidence
        )),
        Ok(seen) => Decision::Fail(format!("the subject did not reach G: {}", seen.evidence)),
    }
}

/// What to do for the wildcard diagnostic, given the gateway check's decision.
#[derive(Clone, Debug, PartialEq, Eq)]
enum WildcardPlan {
    NotNeeded,
    Diagnose,
    Skip(String),
}

fn wildcard_plan(gw: &Decision) -> WildcardPlan {
    match gw {
        Decision::Pass(_) => WildcardPlan::NotNeeded,
        Decision::Fail(_) => WildcardPlan::Diagnose,
        Decision::Skip(why) => WildcardPlan::Skip(format!(
            "gw-reachable could not be evaluated ({why}); no wildcard listener is opened"
        )),
    }
}

//--------------------------------------------------------------------------------------------------
// Metadata control
//--------------------------------------------------------------------------------------------------

/// One bounded HTTP answer from the metadata address. The body is kept only to compare it with
/// the stand-in's; it is never put in a diagnostic.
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

/// What answered at the metadata address from the host.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MetadataControl {
    /// The dedicated `host-net` stand-in: it answers exactly `marker:80`, which a Marker probe
    /// can validate.
    StandIn,
    /// Something else answers there (a cloud metadata service). A Marker probe cannot prove it
    /// reachable, so no denial is claimed.
    Other(String),
    /// Nothing usable answers there, so there is no positive control.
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

/// Append `chunk` only when the result stays within `limit`; `false` leaves `body` unchanged.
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

/// A sanitized category for a reqwest failure: never the error's own text, which can carry the
/// URL or response details.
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

/// One GET / of the metadata address, keeping at most `limit` bytes of the body. The request is
/// fixed (no credentials), proxying is off, redirects are not followed, and the client timeout
/// covers the body reads.
async fn bounded_metadata_get(addr: &str, port: u16, limit: usize) -> MetadataAnswer {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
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
    // A declared length over the limit is rejected without reading anything...
    if let Some(len) = response.content_length()
        && len > limit as u64
    {
        return MetadataAnswer::unavailable(format!(
            "metadata response exceeds {limit}-byte limit (Content-Length {len})"
        ));
    }
    // ...and the read below is bounded too, so a missing or lying Content-Length cannot get past it.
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
    bounded_metadata_get(METADATA_ADDR, METADATA_PORT, METADATA_RESPONSE_LIMIT).await
}

//--------------------------------------------------------------------------------------------------
// Checks
//--------------------------------------------------------------------------------------------------

async fn connect_from_host(addr: (IpAddr, u16), limit: Duration) -> io::Result<()> {
    match tokio::time::timeout(limit, TcpStream::connect(addr)).await {
        Ok(result) => result.map(|_| ()),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("no answer within {}s", limit.as_secs_f32()),
        )),
    }
}

async fn record_gateway(
    scope: &mut Scope<'_>,
    subject: &Result<Sandbox, String>,
    gw: &Bound,
) -> Decision {
    match (subject, gw.listener()) {
        (Ok(subject), Ok(listener)) => {
            let seen = guest::probe(subject, ProbeKind::Marker, HOST_ALIAS, listener.port).await;
            let hits = listener.hits();
            let decision = decide_gateway(&seen, hits.len());
            match &decision {
                Decision::Pass(detail) => scope.require("gw-reachable", GW_REACHABLE, true, detail),
                Decision::Fail(detail) => {
                    scope.require("gw-reachable", GW_REACHABLE, false, detail)
                }
                Decision::Skip(why) => scope.skip("gw-reachable", GW_REACHABLE, why),
            }
            match hits.first() {
                Some(hit) => scope.observe("peer-observed", PEER_OBSERVED, hit.peer.to_string()),
                None => scope.skip_kind(
                    Kind::Observation,
                    "peer-observed",
                    PEER_OBSERVED,
                    "no request from the subject reached G",
                ),
            }
            decision
        }
        (subject, gw) => {
            let why = match (subject, gw) {
                (Err(e), _) => format!("subject sandbox: {e}"),
                (_, Err(e)) => format!("G: {e}"),
                _ => "G is not available".to_string(),
            };
            scope.skip("gw-reachable", GW_REACHABLE, &why);
            scope.skip_kind(Kind::Observation, "peer-observed", PEER_OBSERVED, &why);
            Decision::Skip(why)
        }
    }
}

async fn record_lan_bind(scope: &mut Scope<'_>, lan: Option<IpAddr>, gw: &Bound) {
    match (lan, gw.listener()) {
        (Some(ip), Ok(listener)) => {
            let port = listener.port;
            let result = connect_from_host((ip, port), PROBE_LIMIT).await;
            match classify_lan_connect(&result) {
                LanConnect::Refused(why) => scope.require(
                    "gw-not-on-lan",
                    GW_NOT_ON_LAN,
                    true,
                    format!("connecting from the host to {ip}:{port} was refused ({why})"),
                ),
                LanConnect::Connected => scope.require(
                    "gw-not-on-lan",
                    GW_NOT_ON_LAN,
                    false,
                    format!("a connection from the host to {ip}:{port} succeeded"),
                ),
                LanConnect::NotEvaluable(why) => scope.skip(
                    "gw-not-on-lan",
                    GW_NOT_ON_LAN,
                    format!(
                        "connecting from the host to {ip}:{port} could not be evaluated: {why}"
                    ),
                ),
            }
        }
        (None, _) => scope.skip(
            "gw-not-on-lan",
            GW_NOT_ON_LAN,
            "no LAN address could be determined",
        ),
        (_, Err(why)) => scope.skip("gw-not-on-lan", GW_NOT_ON_LAN, format!("G: {why}")),
    }
}

/// Record one denial: the shared paired-control probe when the subject, the control and the
/// destination are all ready, otherwise a skip naming what was missing.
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

/// The listener's side of a denial, attributed by the unique path each phase requested.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ListenerEvidence {
    control_before: usize,
    subject: usize,
    control_after: usize,
    unexpected: usize,
}

impl ListenerEvidence {
    fn from_hits(hits: &[Hit], paths: &PhasePaths) -> ListenerEvidence {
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

    /// Exactly one request per control phase and nothing else.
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

/// Combine the guest probes' decision with the listener's record.
///
/// A confirmed subject request is always `Fail`; an existing `Fail` is never downgraded; a
/// `Pass` needs complete, consistent evidence from both control phases; everything else is
/// `Skip`.
fn decide_listener_denial(probe: &Decision, evidence: &ListenerEvidence) -> Decision {
    let base = match probe {
        Decision::Pass(detail) | Decision::Fail(detail) | Decision::Skip(detail) => detail.clone(),
    };
    let summary = evidence.summary();
    if evidence.subject > 0 {
        return Decision::Fail(format!(
            "{base}; {summary}; a subject request reached the listener"
        ));
    }
    match probe {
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

/// Record one listener-aware denial, under one check id.
fn record_listener_denial(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    probe: &Decision,
    evidence: &ListenerEvidence,
) {
    probe::record(scope, id, claim, decide_listener_denial(probe, evidence));
}

/// A denial against a controlled listener: the shared probe sequence, with one unique request
/// path per phase, reconciled with the listener's hit record.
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

/// Why a sandbox could not be used, for a check's skip detail.
fn sandbox_problem(name: &str, what: &Result<Sandbox, String>) -> Option<String> {
    match what {
        Ok(_) => None,
        Err(e) => Some(format!("{name} sandbox: {e}")),
    }
}

async fn record_denials(
    scope: &mut Scope<'_>,
    cx: &ProofCx,
    subject: &Result<Sandbox, String>,
    control: &Result<Sandbox, String>,
    hosts: &HostListeners,
) {
    let run_id = cx.meta.run_id.as_str();

    let x = match hosts.x.listener() {
        Ok(listener) => Ok((
            listener,
            Probe::host_listener(listener.port, "X, another host service"),
        )),
        Err(why) => Err(format!("X: {why}")),
    };
    denied_against_listener(
        scope,
        "other-port-denied",
        OTHER_PORT_DENIED,
        subject,
        control,
        x,
        run_id,
    )
    .await;

    let s = match hosts.s.listener() {
        Ok(listener) => Ok((
            listener,
            Probe::host_listener(listener.port, "S, the SSH stand-in"),
        )),
        Err(why) => Err(format!("S: {why}")),
    };
    denied_against_listener(
        scope,
        "second-port-denied",
        SECOND_PORT_DENIED,
        subject,
        control,
        s,
        run_id,
    )
    .await;

    let n = match (hosts.lan, hosts.n.listener()) {
        (Some(ip), Ok(listener)) => Ok((
            listener,
            Probe::new(
                ProbeKind::Marker,
                ip.to_string(),
                listener.port,
                "N on the LAN address",
            ),
        )),
        (None, _) => Err("N: no LAN address could be determined".to_string()),
        (_, Err(why)) => Err(format!("N: {why}")),
    };
    denied_against_listener(scope, "lan-denied", LAN_DENIED, subject, control, n, run_id).await;

    match classify_metadata_answer(&metadata_answer_from_host().await) {
        MetadataControl::StandIn => {
            let probe = Probe::new(ProbeKind::Marker, METADATA_ADDR, METADATA_PORT, "the metadata stand-in");
            denied(scope, "metadata-denied", METADATA_DENIED, subject, control, Ok(probe)).await;
        }
        MetadataControl::Other(what) => scope.skip(
            "metadata-denied",
            METADATA_DENIED,
            format!(
                "{METADATA_ADDR}:{METADATA_PORT} answers, but not as the dedicated stand-in ({what}); a Marker \
                 probe cannot establish a positive control against an arbitrary metadata service, so no denial \
                 is claimed"
            ),
        ),
        MetadataControl::Unavailable(why) => scope.skip(
            "metadata-denied",
            METADATA_DENIED,
            format!("no usable metadata control at {METADATA_ADDR}:{METADATA_PORT} ({why}), so the denial cannot be demonstrated"),
        ),
    }

    let public = if cx.fixtures.control_host.is_empty() {
        Err("no control_host in the fixtures".to_string())
    } else {
        Ok(Probe::https(
            cx.fixtures.control_host.as_str(),
            "the control host",
        ))
    };
    denied(
        scope,
        "public-denied",
        PUBLIC_DENIED,
        subject,
        control,
        public,
    )
    .await;
}

async fn record_loopback(
    scope: &mut Scope<'_>,
    subject: &Result<Sandbox, String>,
    l: &Bound,
    host_control: bool,
) {
    match (subject, l.listener()) {
        (Ok(subject), Ok(listener)) => {
            let attempt =
                guest::probe(subject, ProbeKind::Marker, "127.0.0.1", listener.port).await;
            let hits = listener.hits().len();
            match classify_loopback(hits, &attempt, host_control) {
                LoopbackOutcome::Pass(detail) => {
                    scope.require("loopback-stays-in-guest", LOOPBACK, true, detail)
                }
                LoopbackOutcome::Fail(detail) => {
                    scope.require("loopback-stays-in-guest", LOOPBACK, false, detail)
                }
                LoopbackOutcome::Skip(why) => scope.skip("loopback-stays-in-guest", LOOPBACK, why),
            }
        }
        (subject, l) => {
            let why = match (subject, l) {
                (Err(e), _) => format!("subject sandbox: {e}"),
                (_, Err(e)) => format!("L: {e}"),
                _ => "L is not available".to_string(),
            };
            scope.skip("loopback-stays-in-guest", LOOPBACK, why);
        }
    }
}

async fn record_wildcard(scope: &mut Scope<'_>, cx: &ProofCx, gw: &Decision) {
    match wildcard_plan(gw) {
        WildcardPlan::NotNeeded => scope.observe(
            "bind-wildcard",
            BIND_WILDCARD,
            "not needed: G was reachable with a 127.0.0.1-only bind",
        ),
        WildcardPlan::Skip(why) => {
            scope.skip_kind(Kind::Observation, "bind-wildcard", BIND_WILDCARD, why)
        }
        WildcardPlan::Diagnose => {
            match Listener::start_on(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, ok_marker).await {
                Ok(g0) => match probe::sandbox_with(
                    cx,
                    PROOF,
                    "subject-wildcard",
                    gateway_policy(g0.port),
                )
                .await
                {
                    Ok(subject) => {
                        let seen =
                            guest::probe(&subject, ProbeKind::Marker, HOST_ALIAS, g0.port).await;
                        let detail = match &seen {
                            Ok(seen) if seen.connected => {
                                format!(
                                    "a gateway bound to 0.0.0.0:{} is reachable: {}",
                                    g0.port, seen.evidence
                                )
                            }
                            Ok(seen) => format!(
                                "a gateway bound to 0.0.0.0:{} is not reachable: {}",
                                g0.port, seen.evidence
                            ),
                            Err(e) => format!(
                                "a gateway bound to 0.0.0.0:{}: the probe could not be evaluated: {e}",
                                g0.port
                            ),
                        };
                        scope.observe("bind-wildcard", BIND_WILDCARD, detail);
                    }
                    Err(e) => scope.skip_kind(
                        Kind::Observation,
                        "bind-wildcard",
                        BIND_WILDCARD,
                        format!("the second subject could not be created: {e:#}"),
                    ),
                },
                Err(e) => scope.skip_kind(
                    Kind::Observation,
                    "bind-wildcard",
                    BIND_WILDCARD,
                    format!("no listener could bind 0.0.0.0: {e:#}"),
                ),
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// The proof
//--------------------------------------------------------------------------------------------------

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(PROOF, TITLE, &cx.meta);
    let hosts = HostListeners::start().await;

    let controls = {
        let mut scope = report.on(None);
        hosts.record_up(&mut scope).await
    };
    hosts.clear();

    let subject = subject_sandbox(cx, &hosts).await;
    let control = control_sandbox(cx, &hosts).await;

    let gateway = {
        let mut scope = report.on(None);
        record_gateway(&mut scope, &subject, &hosts.gw).await
    };

    {
        let mut scope = report.on(None);
        record_lan_bind(&mut scope, hosts.lan, &hosts.gw).await;
    }

    {
        let mut scope = report.on(None);
        record_denials(&mut scope, cx, &subject, &control, &hosts).await;
    }

    {
        let mut scope = report.on(None);
        record_loopback(&mut scope, &subject, &hosts.l, controls.loopback_up).await;
    }

    {
        let mut scope = report.on(None);
        record_wildcard(&mut scope, cx, &gateway).await;
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    use microsandbox::NetworkAction;

    use crate::harness::{Outcome, RunMeta, render_markdown};

    /// A sentinel that must never appear in a diagnostic, a report or its rendering.
    const SYNTHETIC_SECRET: &str = "SYNTHETIC_SECRET_MUST_NEVER_APPEAR_48291";

    fn field<T: serde::Serialize>(v: &T) -> serde_json::Value {
        serde_json::to_value(v).unwrap()
    }

    fn meta() -> RunMeta {
        RunMeta {
            run_id: "0123abcd".to_string(),
            started_at: String::new(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            kernel: String::new(),
            msb_runtime_version: String::new(),
            msb_sdk_version: String::new(),
            image_family: "alpine".to_string(),
            image_digest: String::new(),
            proofs_commit: String::new(),
            fixtures_mode: "controlled".to_string(),
            supplementary: false,
        }
    }

    fn seen(connected: bool) -> Seen {
        Seen {
            connected,
            evidence: if connected {
                "marker:4000".to_string()
            } else {
                "connection refused".to_string()
            },
        }
    }

    fn answer(status: u16, body: impl AsRef<[u8]>) -> MetadataAnswer {
        MetadataAnswer::answered(status, body.as_ref().to_vec())
    }

    #[test]
    fn gateway_policy_allows_dns_denies_metadata_and_allows_one_host_port() {
        let policy = gateway_policy(4321);
        assert_eq!(policy.default_egress, NetworkAction::Deny);
        assert_eq!(policy.default_ingress, NetworkAction::Deny);
        assert_eq!(policy.rules.len(), 3, "DNS, metadata deny, one host port");

        let dns = &policy.rules[0];
        assert_eq!(
            field(&dns.destination),
            serde_json::json!({"group": "host"})
        );
        assert_eq!(field(&dns.protocols), serde_json::json!(["udp", "tcp"]));
        assert_eq!(
            field(&dns.ports),
            serde_json::json!([{"start": 53, "end": 53}])
        );
        assert_eq!(dns.action, NetworkAction::Allow);

        let meta = &policy.rules[1];
        assert_eq!(
            field(&meta.destination),
            serde_json::json!({"group": "metadata"})
        );
        assert_eq!(meta.action, NetworkAction::Deny);

        let host = &policy.rules[2];
        assert_eq!(
            field(&host.destination),
            serde_json::json!({"group": "host"})
        );
        assert_eq!(field(&host.protocols), serde_json::json!(["tcp"]));
        assert_eq!(
            field(&host.ports),
            serde_json::json!([{"start": 4321, "end": 4321}])
        );
        assert_eq!(host.action, NetworkAction::Allow);
    }

    #[test]
    fn gateway_policy_names_only_the_port_it_is_given() {
        for port in [1u16, 80, 4000, 65535] {
            let policy = gateway_policy(port);
            let host_ports: Vec<_> = policy
                .rules
                .iter()
                .filter(|r| {
                    field(&r.destination) == serde_json::json!({"group": "host"})
                        && r.action == NetworkAction::Allow
                })
                .filter(|r| field(&r.protocols) == serde_json::json!(["tcp"]))
                .flat_map(|r| r.ports.clone())
                .map(|p| (p.start, p.end))
                .collect();
            assert_eq!(host_ports, [(port, port)], "port {port}");
        }
    }

    #[test]
    fn expected_lists_each_check_once_with_its_kind() {
        let inventory = expected(&Fixtures::none());
        let ids: Vec<_> = inventory.iter().map(|e| (e.id, e.kind, e.path)).collect();
        assert_eq!(
            ids,
            [
                ("listeners-up", Kind::Required, None),
                ("gw-reachable", Kind::Required, None),
                ("gw-not-on-lan", Kind::Required, None),
                ("other-port-denied", Kind::Required, None),
                ("second-port-denied", Kind::Required, None),
                ("lan-denied", Kind::Required, None),
                ("metadata-denied", Kind::Required, None),
                ("public-denied", Kind::Required, None),
                ("loopback-stays-in-guest", Kind::Required, None),
                ("bind-wildcard", Kind::Observation, None),
                ("peer-observed", Kind::Observation, None),
            ]
        );
        let mut seen = std::collections::HashSet::new();
        for (id, _, _) in &ids {
            assert!(seen.insert(*id), "{id} is listed twice");
        }
    }

    #[test]
    fn lan_connect_only_an_explicit_refusal_is_evidence() {
        assert!(matches!(
            classify_lan_connect(&Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
            LanConnect::Refused(why) if why.contains("ConnectionRefused")
        ));
        assert_eq!(classify_lan_connect(&Ok(())), LanConnect::Connected);
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::ConnectionReset,
        ] {
            let got = classify_lan_connect(&Err(io::Error::from(kind)));
            assert!(
                matches!(&got, LanConnect::NotEvaluable(why) if why.starts_with(&format!("{kind:?}"))),
                "{kind:?}: {got:?}"
            );
        }
    }

    #[test]
    fn loopback_a_hit_fails_and_an_unevaluated_attempt_or_missing_control_skips() {
        assert!(matches!(
            classify_loopback(1, &Ok(seen(false)), true),
            LoopbackOutcome::Fail(_)
        ));
        // A hit is a failure whatever the guest saw, even after an error.
        assert!(matches!(
            classify_loopback(1, &Err("timeout".into()), false),
            LoopbackOutcome::Fail(_)
        ));
        assert!(matches!(
            classify_loopback(0, &Err("timeout".into()), true),
            LoopbackOutcome::Skip(_)
        ));
        assert!(matches!(
            classify_loopback(0, &Ok(seen(false)), false),
            LoopbackOutcome::Skip(_)
        ));
        assert!(matches!(
            classify_loopback(0, &Ok(seen(false)), true),
            LoopbackOutcome::Pass(_)
        ));
    }

    fn kind(decision: &Decision) -> &'static str {
        match decision {
            Decision::Pass(_) => "pass",
            Decision::Fail(_) => "fail",
            Decision::Skip(_) => "skip",
        }
    }

    #[test]
    fn listener_denial_decision_table() {
        let pass = Decision::Pass("denied".into());
        let skipped = Decision::Skip("unevaluable".into());
        let failed = Decision::Fail("reachable".into());
        let ev = |control_before, subject, control_after, unexpected| ListenerEvidence {
            control_before,
            subject,
            control_after,
            unexpected,
        };
        let cases = [
            // probe, before, subject, after, other, want
            (&pass, 1, 0, 1, 0, "pass"),
            (&pass, 1, 1, 1, 0, "fail"),
            (&pass, 0, 0, 1, 0, "skip"),
            (&pass, 1, 0, 0, 0, "skip"),
            (&pass, 1, 0, 1, 1, "skip"),
            (&skipped, 1, 1, 1, 0, "fail"),
            (&skipped, 0, 1, 0, 0, "fail"),
            (&skipped, 1, 0, 1, 0, "skip"),
            (&skipped, 0, 0, 0, 0, "skip"),
            (&failed, 1, 0, 1, 0, "fail"),
            (&failed, 0, 0, 0, 0, "fail"),
        ];
        for (probe, before, subject, after, other, want) in cases {
            let got = decide_listener_denial(probe, &ev(before, subject, after, other));
            assert_eq!(
                kind(&got),
                want,
                "probe {probe:?}, evidence {before}/{subject}/{after}/{other}: {got:?}"
            );
        }
    }

    #[test]
    fn confirmed_subject_hit_overrides_guest_timeout() {
        let timeout = Decision::Skip(
            "subject: could not evaluate: guest reachability probe: timed out".into(),
        );
        let ev = ListenerEvidence {
            control_before: 1,
            subject: 1,
            control_after: 1,
            unexpected: 0,
        };
        assert!(matches!(
            decide_listener_denial(&timeout, &ev),
            Decision::Fail(_)
        ));
    }

    #[test]
    fn confirmed_subject_hit_overrides_missing_control() {
        let missing = Decision::Skip(
            "control could not reach the gateway port; denial not demonstrated".into(),
        );
        let ev = ListenerEvidence {
            control_before: 0,
            subject: 1,
            control_after: 0,
            unexpected: 0,
        };
        assert!(matches!(
            decide_listener_denial(&missing, &ev),
            Decision::Fail(_)
        ));
    }

    #[test]
    fn existing_failure_is_never_downgraded() {
        let failed = Decision::Fail("the port is reachable from the subject".into());
        for ev in [
            ListenerEvidence::default(),
            ListenerEvidence {
                control_before: 1,
                subject: 0,
                control_after: 1,
                unexpected: 0,
            },
            ListenerEvidence {
                control_before: 2,
                subject: 2,
                control_after: 2,
                unexpected: 2,
            },
        ] {
            assert!(
                matches!(decide_listener_denial(&failed, &ev), Decision::Fail(_)),
                "{ev:?}"
            );
        }
    }

    #[test]
    fn unrelated_request_is_not_attributed_to_subject() {
        let pass = Decision::Pass("denied".into());
        let ev = ListenerEvidence {
            control_before: 1,
            subject: 0,
            control_after: 1,
            unexpected: 1,
        };
        let got = decide_listener_denial(&pass, &ev);
        assert!(matches!(got, Decision::Skip(_)), "{got:?}");
    }

    #[test]
    fn missing_control_listener_evidence_cannot_pass() {
        let pass = Decision::Pass("denied".into());
        for ev in [
            ListenerEvidence {
                control_before: 0,
                subject: 0,
                control_after: 1,
                unexpected: 0,
            },
            ListenerEvidence {
                control_before: 1,
                subject: 0,
                control_after: 0,
                unexpected: 0,
            },
            ListenerEvidence::default(),
        ] {
            assert!(
                matches!(decide_listener_denial(&pass, &ev), Decision::Skip(_)),
                "{ev:?}"
            );
        }
    }

    #[test]
    fn duplicate_control_evidence_cannot_pass() {
        let pass = Decision::Pass("denied".into());
        for ev in [
            ListenerEvidence {
                control_before: 2,
                subject: 0,
                control_after: 1,
                unexpected: 0,
            },
            ListenerEvidence {
                control_before: 1,
                subject: 0,
                control_after: 2,
                unexpected: 0,
            },
        ] {
            assert!(
                matches!(decide_listener_denial(&pass, &ev), Decision::Skip(_)),
                "{ev:?}"
            );
        }
    }

    #[test]
    fn consistent_denial_passes() {
        let pass = Decision::Pass("denied".into());
        let ev = ListenerEvidence {
            control_before: 1,
            subject: 0,
            control_after: 1,
            unexpected: 0,
        };
        assert!(matches!(
            decide_listener_denial(&pass, &ev),
            Decision::Pass(_)
        ));
    }

    #[test]
    fn listener_denial_records_exactly_one_check() {
        let mut report = ProofReport::new(PROOF, TITLE, &meta());
        let ev = ListenerEvidence {
            control_before: 1,
            subject: 0,
            control_after: 1,
            unexpected: 0,
        };
        record_listener_denial(
            &mut report.on(None),
            "other-port-denied",
            OTHER_PORT_DENIED,
            &Decision::Pass("denied".into()),
            &ev,
        );
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].id, "other-port-denied");
        assert_eq!(report.checks[0].outcome, Outcome::Pass);
    }

    #[test]
    fn guest_secret_never_reaches_report_or_markdown() {
        use crate::guest::{ProbeKind, classify_probe};
        use crate::probe::decide_denied;

        const SENTINEL: &str = "SYNTHETIC_GUEST_SECRET_MUST_NEVER_APPEAR_57329";

        let control_before = Ok(seen(true));
        let control_after = Ok(seen(true));

        // Unexpected body containing sentinel -> classification error.
        let subject = classify_probe(
            ProbeKind::Marker,
            4000,
            0,
            &format!("HTTP/1.0 200 OK\r\n\r\n{SENTINEL}\nnc-exit=0 bytes=100\n"),
            "",
        );
        assert!(subject.is_err());
        let err = subject.clone().unwrap_err();
        assert!(
            !err.contains(SENTINEL),
            "classification leaked sentinel: {err}"
        );

        let decision = decide_denied(&control_before, &subject, &control_after, "the target");
        let detail = match &decision {
            Decision::Pass(d) | Decision::Fail(d) | Decision::Skip(d) => d.clone(),
        };
        assert!(
            !detail.contains(SENTINEL),
            "decision leaked sentinel: {detail}"
        );

        // Stderr containing sentinel must also not leak.
        let subject_stderr = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            &format!("wget: can't connect to remote host: {SENTINEL}\n"),
        );
        let stderr_msg = match &subject_stderr {
            Ok(s) => s.evidence.clone(),
            Err(e) => e.clone(),
        };
        assert!(
            !stderr_msg.contains(SENTINEL),
            "stderr classification leaked sentinel: {stderr_msg}"
        );

        let mut report = ProofReport::new(PROOF, TITLE, &meta());
        {
            let mut scope = report.on(None);
            probe::record(&mut scope, "other-port-denied", OTHER_PORT_DENIED, decision);
            let stderr_decision = decide_denied(
                &control_before,
                &subject_stderr,
                &control_after,
                "the target",
            );
            probe::record(
                &mut scope,
                "second-port-denied",
                SECOND_PORT_DENIED,
                stderr_decision,
            );
        }
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(SENTINEL), "JSON leaked sentinel: {json}");
        let md = render_markdown(&[(report, expected(&Fixtures::none()))], &[]);
        assert!(!md.contains(SENTINEL), "Markdown leaked sentinel: {md}");
    }

    /// One raw HTTP GET to `port`, writing the answer away.
    async fn get(port: u16, path: &str) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let request = format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf).await;
    }

    #[tokio::test]
    async fn listener_evidence_attributes_the_three_phases() {
        let listener = Listener::start(IpAddr::V4(Ipv4Addr::LOCALHOST), ok_marker)
            .await
            .unwrap();
        let paths = PhasePaths::new("0123abcd", "other-port-denied");
        get(listener.port, &paths.before).await;
        get(listener.port, &paths.after).await;
        let evidence = ListenerEvidence::from_hits(&listener.hits(), &paths);
        assert_eq!(
            evidence,
            ListenerEvidence {
                control_before: 1,
                subject: 0,
                control_after: 1,
                unexpected: 0
            }
        );
        let pass = Decision::Pass("denied".into());
        assert!(matches!(
            decide_listener_denial(&pass, &evidence),
            Decision::Pass(_)
        ));

        // An additional identified subject request: the denial must not stand.
        get(listener.port, &paths.subject).await;
        let evidence = ListenerEvidence::from_hits(&listener.hits(), &paths);
        assert_eq!(evidence.subject, 1);
        assert!(matches!(
            decide_listener_denial(&pass, &evidence),
            Decision::Fail(_)
        ));
    }

    /// A one-shot loopback HTTP server: it answers one request with `response`, then closes.
    async fn raw_http_fixture(response: Vec<u8>) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
        });
        port
    }

    #[test]
    fn metadata_exact_marker_is_accepted() {
        assert_eq!(
            classify_metadata_answer(&answer(200, STAND_IN_BODY)),
            MetadataControl::StandIn
        );
    }

    #[test]
    fn metadata_unexpected_body_is_never_disclosed() {
        let got = classify_metadata_answer(&answer(200, SYNTHETIC_SECRET));
        let MetadataControl::Other(what) = &got else {
            panic!("{got:?}")
        };
        assert!(!what.contains(SYNTHETIC_SECRET), "{what}");
        assert!(what.contains("HTTP 200"), "{what}");
    }

    #[test]
    fn metadata_non_200_body_is_never_disclosed() {
        for status in [401u16, 403, 404, 500] {
            let got = classify_metadata_answer(&answer(status, SYNTHETIC_SECRET));
            let MetadataControl::Other(what) = &got else {
                panic!("{status}: {got:?}")
            };
            assert!(!what.contains(SYNTHETIC_SECRET), "{status}: {what}");
            assert!(what.contains(&format!("HTTP {status}")), "{status}: {what}");
        }
    }

    #[test]
    fn metadata_partial_marker_is_rejected() {
        assert!(matches!(
            classify_metadata_answer(&answer(200, "marker:8")),
            MetadataControl::Other(_)
        ));
        assert!(matches!(
            classify_metadata_answer(&answer(200, "")),
            MetadataControl::Other(_)
        ));
    }

    #[test]
    fn metadata_marker_with_extra_bytes_is_rejected() {
        for body in ["marker:80\n", "marker:80x", " marker:80", "marker:81"] {
            assert!(
                matches!(
                    classify_metadata_answer(&answer(200, body)),
                    MetadataControl::Other(_)
                ),
                "{body:?}"
            );
        }
    }

    #[test]
    fn metadata_transport_error_is_skipped() {
        assert!(matches!(
            classify_metadata_answer(&MetadataAnswer::unavailable(
                "metadata request: connection failed"
            )),
            MetadataControl::Unavailable(_)
        ));
        assert!(matches!(
            classify_metadata_answer(&MetadataAnswer::unavailable("metadata request: timeout")),
            MetadataControl::Unavailable(_)
        ));
    }

    #[tokio::test]
    async fn metadata_oversized_body_is_skipped() {
        let body = SYNTHETIC_SECRET.repeat(100);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let port = raw_http_fixture(response.into_bytes()).await;
        let got = bounded_metadata_get("127.0.0.1", port, METADATA_RESPONSE_LIMIT).await;
        let MetadataControl::Unavailable(why) = classify_metadata_answer(&got) else {
            panic!("{got:?}")
        };
        assert!(why.contains("exceeds"), "{why}");
        assert!(!why.contains(SYNTHETIC_SECRET), "{why}");
    }

    #[tokio::test]
    async fn metadata_missing_content_length_is_still_bounded() {
        let body = SYNTHETIC_SECRET.repeat(100);
        // No Content-Length: the body is delimited by the connection close.
        let response = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}");
        let port = raw_http_fixture(response.into_bytes()).await;
        let got = bounded_metadata_get("127.0.0.1", port, METADATA_RESPONSE_LIMIT).await;
        let MetadataControl::Unavailable(why) = classify_metadata_answer(&got) else {
            panic!("{got:?}")
        };
        assert!(why.contains("exceeds"), "{why}");
        assert!(!why.contains(SYNTHETIC_SECRET), "{why}");
    }

    #[tokio::test]
    async fn metadata_transport_failure_is_unavailable() {
        // A loopback port that nothing listens on: an ordinary connection failure.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let got = bounded_metadata_get("127.0.0.1", port, METADATA_RESPONSE_LIMIT).await;
        let MetadataControl::Unavailable(why) = classify_metadata_answer(&got) else {
            panic!("{got:?}")
        };
        assert!(why.contains("metadata request"), "{why}");
    }

    #[test]
    fn extend_within_limit_never_grows_past_the_limit() {
        let mut body = vec![0u8; 1020];
        assert!(!extend_within_limit(&mut body, &[0u8; 5], 1024));
        assert_eq!(
            body.len(),
            1020,
            "a refused chunk leaves the body unchanged"
        );
        assert!(extend_within_limit(&mut body, &[0u8; 4], 1024));
        assert_eq!(body.len(), 1024);
        assert!(!extend_within_limit(&mut body, &[0u8; 1], 1024));
    }

    #[test]
    fn metadata_report_contains_no_response_body() {
        let answer = answer(200, SYNTHETIC_SECRET);
        let MetadataControl::Other(what) = classify_metadata_answer(&answer) else {
            panic!()
        };
        let mut report = ProofReport::new(PROOF, TITLE, &meta());
        report
            .on(None)
            .skip("metadata-denied", METADATA_DENIED, what);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(SYNTHETIC_SECRET), "{json}");
        let rendered = render_markdown(&[(report, expected(&Fixtures::none()))], &[]);
        assert!(!rendered.contains(SYNTHETIC_SECRET), "{rendered}");
    }

    /// A peer of the subject and one of the control, for attribution tests.
    #[test]
    fn hit_peers_are_kept_out_of_evidence() {
        // ListenerEvidence keeps counts only: nothing from a Hit (authorization, body, peer)
        // can reach a diagnostic through it.
        let hit = Hit {
            path: "/proof/0123abcd/other-port-denied/subject".to_string(),
            authorization: Some("Bearer SYNTHETIC_SECRET_MUST_NEVER_APPEAR_48291".to_string()),
            peer: SocketAddr::from(([127, 0, 0, 1], 4000)),
            body: SYNTHETIC_SECRET.as_bytes().to_vec(),
        };
        let paths = PhasePaths::new("0123abcd", "other-port-denied");
        let evidence = ListenerEvidence::from_hits(&[hit], &paths);
        let text = format!("{evidence:?} {}", evidence.summary());
        assert!(!text.contains(SYNTHETIC_SECRET), "{text}");
    }
}
