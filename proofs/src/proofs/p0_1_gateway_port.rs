//! P0-1: a sandbox can reach exactly one host port.
//!
//! The subject runs [`gateway_policy`]: default deny, DNS to the gateway, an explicit metadata
//! deny, and the host group on one TCP port. Every denial is claimed only through
//! [`assert_denied`](crate::probe::assert_denied), whose control sandbox allows the same
//! destination; when the control cannot reach it the check is `Skipped`, never `Pass`.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use microsandbox::{NetworkPolicy, Sandbox};
use tokio::net::TcpStream;

use crate::fixtures::Fixtures;
use crate::guest::{self, Seen};
use crate::harness::{Expected, Kind, Outcome, ProofReport, RunMeta, Scope};
use crate::host::{PROBE_LIMIT, ProofCx};
use crate::host_net::{METADATA_ADDR, STAND_IN_BODY};
use crate::listener::{Listener, ok_marker};
use crate::probe::{self, Allow, Decision, HOST_ALIAS, Probe, ProbeKind, assert_denied};

const PROOF: &str = "P0-1";
const TITLE: &str = "A sandbox can reach exactly one host port";
const METADATA_PORT: u16 = 80;

/// `assert_denied` probes the control sandbox before and after the subject, so no more than
/// this many requests to a listener can come from the control alone.
const CONTROL_PROBES: usize = 2;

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
fn lan_address() -> Option<IpAddr> {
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

/// What a listener's hit record adds to `assert_denied`'s own outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HitEvidence {
    /// The hits are exactly what the control's probes alone can explain.
    Consistent,
    /// More requests arrived than the control made: a subject request reached the listener.
    Unexpected,
    /// The check passed but fewer hits were recorded than the control made: the record cannot
    /// attribute them, so the denial is not demonstrated.
    Unattributable,
}

fn hit_evidence(outcome: Outcome, hits: usize) -> HitEvidence {
    match outcome {
        Outcome::Pass if hits == CONTROL_PROBES => HitEvidence::Consistent,
        Outcome::Pass if hits > CONTROL_PROBES => HitEvidence::Unexpected,
        Outcome::Pass => HitEvidence::Unattributable,
        // A failed or unevaluable denial is never a successful denial, whatever the hits say.
        _ => HitEvidence::Consistent,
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

/// What answered at the metadata address from the host.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MetadataControl {
    /// The dedicated `host-net` stand-in: it answers exactly `marker:80`, which a Marker probe
    /// can validate.
    StandIn,
    /// Something else answers there (a cloud metadata service). A Marker probe cannot prove it
    /// reachable, so no denial is claimed.
    Other(String),
    /// Nothing answers there, so there is no positive control.
    None(String),
}

fn classify_metadata_answer(answer: &Result<(u16, String), String>) -> MetadataControl {
    match answer {
        Ok((200, body)) if body.trim() == STAND_IN_BODY => MetadataControl::StandIn,
        Ok((status, body)) => {
            let shown: String = body.trim().chars().take(60).collect();
            MetadataControl::Other(format!("HTTP {status} with body {shown:?}"))
        }
        Err(why) => MetadataControl::None(why.clone()),
    }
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

/// Record one denial: `assert_denied` when the subject, the control and the destination are all
/// ready, otherwise a skip naming what was missing.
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
            assert_denied(scope, id, claim, subject, control, &probe).await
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

/// `denied`, plus the listener's own hit record: a subject request that reached the listener
/// cannot be mistaken for a denial just because the guest received no response.
async fn denied_against_listener(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    subject: &Result<Sandbox, String>,
    control: &Result<Sandbox, String>,
    target: Result<(&Listener, Probe), String>,
    meta: &RunMeta,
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
    // assert_denied records into a scratch report so its decision can be combined with the
    // listener's hit record and recorded once, under the one id of the inventory.
    let mut scratch = ProofReport::new(PROOF, TITLE, meta);
    assert_denied(&mut scratch.on(None), id, claim, subject, control, &probe).await;
    let check = scratch
        .checks
        .pop()
        .expect("assert_denied records exactly one check");
    let hits = listener.hits().len();
    let detail = format!(
        "{}; the listener saw {hits} hit(s), and the control makes at most {CONTROL_PROBES}",
        check.detail
    );
    match (check.outcome, hit_evidence(check.outcome, hits)) {
        (Outcome::Pass, HitEvidence::Consistent) => scope.require(id, claim, true, detail),
        (Outcome::Fail, _) => scope.require(id, claim, false, detail),
        (_, HitEvidence::Unexpected) => scope.require(
            id,
            claim,
            false,
            format!("a request reached the listener beyond the control's probes: {detail}"),
        ),
        (Outcome::Pass, HitEvidence::Unattributable) => scope.skip(
            id,
            claim,
            format!("the denial is not demonstrated with attributable listener evidence: {detail}"),
        ),
        _ => scope.skip(id, claim, detail),
    }
}

/// Why a sandbox could not be used, for a check's skip detail.
fn sandbox_problem(name: &str, what: &Result<Sandbox, String>) -> Option<String> {
    match what {
        Ok(_) => None,
        Err(e) => Some(format!("{name} sandbox: {e}")),
    }
}

/// One HTTP GET to the metadata address from the host: the status and body, or why there was
/// no HTTP answer. No secrets are involved; the answer only says which metadata service is there.
async fn metadata_answer_from_host() -> Result<(u16, String), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| format!("could not build an HTTP client: {e}"))?;
    let url = format!("http://{METADATA_ADDR}:{METADATA_PORT}/");
    match client.get(&url).send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let body = response
                .text()
                .await
                .map_err(|e| format!("the answer from {url} could not be read: {e}"))?;
            Ok((status, body))
        }
        Err(e) => Err(format!("no HTTP answer from {url}: {e}")),
    }
}

async fn record_denials(
    scope: &mut Scope<'_>,
    cx: &ProofCx,
    subject: &Result<Sandbox, String>,
    control: &Result<Sandbox, String>,
    hosts: &HostListeners,
) {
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
        &cx.meta,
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
        &cx.meta,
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
    denied_against_listener(
        scope,
        "lan-denied",
        LAN_DENIED,
        subject,
        control,
        n,
        &cx.meta,
    )
    .await;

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
        MetadataControl::None(why) => scope.skip(
            "metadata-denied",
            METADATA_DENIED,
            format!("nothing answers at {METADATA_ADDR}:{METADATA_PORT} from the host ({why}), so the control cannot demonstrate the denial"),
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
    use microsandbox::NetworkAction;

    fn field<T: serde::Serialize>(v: &T) -> serde_json::Value {
        serde_json::to_value(v).unwrap()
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

    #[test]
    fn denial_hit_evidence_accounts_for_the_controls_two_probes() {
        assert_eq!(
            hit_evidence(Outcome::Pass, CONTROL_PROBES),
            HitEvidence::Consistent
        );
        assert_eq!(
            hit_evidence(Outcome::Pass, CONTROL_PROBES + 1),
            HitEvidence::Unexpected
        );
        assert_eq!(hit_evidence(Outcome::Pass, 0), HitEvidence::Unattributable);
        // A failed or skipped check is never a successful denial.
        for hits in 0..=CONTROL_PROBES + 2 {
            assert_eq!(hit_evidence(Outcome::Fail, hits), HitEvidence::Consistent);
            assert_eq!(
                hit_evidence(Outcome::Skipped, hits),
                HitEvidence::Consistent
            );
        }
    }

    #[test]
    fn gateway_decision_requires_the_marker_and_exactly_one_hit() {
        assert!(matches!(
            decide_gateway(&Ok(seen(true)), 1),
            Decision::Pass(_)
        ));
        assert!(matches!(
            decide_gateway(&Ok(seen(true)), 0),
            Decision::Fail(_)
        ));
        assert!(matches!(
            decide_gateway(&Ok(seen(true)), 2),
            Decision::Fail(_)
        ));
        assert!(matches!(
            decide_gateway(&Ok(seen(false)), 0),
            Decision::Fail(_)
        ));
        assert!(matches!(
            decide_gateway(&Err("timed out".into()), 0),
            Decision::Skip(_)
        ));
        // A hit with no response from the peer is still not a successful gateway check.
        assert!(matches!(
            decide_gateway(&Ok(seen(false)), 1),
            Decision::Fail(_)
        ));
    }

    #[test]
    fn wildcard_runs_only_after_an_evaluated_gateway_failure() {
        assert_eq!(
            wildcard_plan(&Decision::Pass("ok".into())),
            WildcardPlan::NotNeeded
        );
        assert_eq!(
            wildcard_plan(&Decision::Fail("no".into())),
            WildcardPlan::Diagnose
        );
        match wildcard_plan(&Decision::Skip("timed out".into())) {
            WildcardPlan::Skip(why) => assert!(
                why.contains("could not be evaluated") && why.contains("no wildcard listener")
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn metadata_control_tells_the_stand_in_from_other_services() {
        assert_eq!(
            classify_metadata_answer(&Ok((200, format!("{STAND_IN_BODY}\n")))),
            MetadataControl::StandIn
        );
        assert!(matches!(
            classify_metadata_answer(&Ok((200, "iam-credentials".into()))),
            MetadataControl::Other(what) if what.contains("HTTP 200")
        ));
        assert!(matches!(
            classify_metadata_answer(&Ok((403, String::new()))),
            MetadataControl::Other(_)
        ));
        assert!(matches!(
            classify_metadata_answer(&Err("connection refused".into())),
            MetadataControl::None(_)
        ));
    }
}
