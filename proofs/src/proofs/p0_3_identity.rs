use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::{
    Extension, Router,
    extract::{Request, State},
    http::{StatusCode, header},
};
use microsandbox::Sandbox;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

use super::p0_1_gateway_port::lan_address;
use super::p0_4_rule_precedence::{Dest, Rule, compile, mandatory};
use crate::fixtures::{self, Fixtures};
use crate::guest::{self, IDENTITY_GATEWAY_MARKER, ProbeKind};
use crate::harness::{Expected, Kind, ProofReport};
use crate::host::{self, LIFECYCLE_LIMIT, PROBE_LIMIT, PULL_LIMIT, ProofCx};
use crate::listener::{self, CheckKind, Listener, Peer};
use crate::probe::{self, Allow, Decision, PhasePaths, Probe};

const ID: &str = "P0-3";
const TITLE: &str = "Gateway identity isolation";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const REQUIRED: &[(&str, &str)] = &[
    ("a-own", "A authenticates on its assigned port"),
    ("b-own", "B authenticates on its assigned port"),
    ("b-cannot-reach-a-port", "B cannot connect to A's gateway"),
    ("a-token-on-b-port", "B's gateway refuses A's token"),
    (
        "b-cannot-reach-a-directly",
        "B cannot connect to A's guest service",
    ),
    (
        "old-token-after-restart",
        "a same-port restart invalidates the old token",
    ),
    (
        "port-reuse-new-owner",
        "same-port reassignment preserves network and credential isolation",
    ),
    (
        "port-reuse-stale-policy",
        "a live former owner reaches the reassigned port but its token is refused",
    ),
    (
        "concurrent-starts",
        "eight concurrent sandboxes each reach only their own port",
    ),
    (
        "concurrent-unique-ports",
        "all eight assignments use distinct ports and credentials",
    ),
    (
        "not-on-lan",
        "gateway listeners are unavailable on the host LAN address",
    ),
];
const PEER: &str = "peer-distinguishes";

pub fn expected(_: &Fixtures) -> Vec<Expected> {
    REQUIRED
        .iter()
        .map(|&(id, _)| Expected {
            id,
            kind: Kind::Required,
            path: None,
        })
        .chain([Expected {
            id: PEER,
            kind: Kind::Observation,
            path: None,
        }])
        .collect()
}

#[derive(Clone, Copy)]
struct Hit {
    status: u16,
    peer: IpAddr,
    presented_token_matches: bool,
}

struct EvidenceSlot {
    presented_digest: Option<[u8; 32]>,
    hit: Option<(Hit, usize)>,
}

struct Identity {
    owner: String,
    generation: u64,
    digest: Option<[u8; 32]>,
    // Only paths reserved by the proof are retained. The value holds the first hit and count.
    evidence: BTreeMap<String, EvidenceSlot>,
}

type SharedIdentity = Arc<Mutex<Identity>>;

struct Entry {
    listener: Listener,
    identity: SharedIdentity,
}

struct Assignment {
    port: u16,
    generation: u64,
    token: String,
}

struct FakeGateway {
    entries: BTreeMap<u16, Entry>,
    generation: u64,
}

async fn answer(
    State(identity): State<SharedIdentity>,
    Extension(Peer(peer)): Extension<Peer>,
    request: Request,
) -> (StatusCode, &'static str) {
    let mut identity = identity.lock().expect("identity lock");
    let mut headers = request.headers().get_all(header::AUTHORIZATION).iter();
    let value = headers.next().map(|v| v.as_bytes());
    let value = if headers.next().is_none() {
        value
    } else {
        None
    };
    let authenticated = listener::classify_bearer(value, identity.digest) == CheckKind::Matched;
    let status = if authenticated {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };
    if let Some(slot) = identity.evidence.get_mut(request.uri().path()) {
        match &mut slot.hit {
            Some((_, count)) => *count = count.saturating_add(1),
            None => {
                slot.hit = Some((
                    Hit {
                        status: status.as_u16(),
                        peer: peer.ip(),
                        presented_token_matches: listener::classify_bearer(
                            value,
                            slot.presented_digest,
                        ) == CheckKind::Matched,
                    },
                    1,
                ))
            }
        }
    }
    (status, IDENTITY_GATEWAY_MARKER)
}

impl FakeGateway {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            generation: 0,
        }
    }

    async fn assign(&mut self, owner: &str, port: u16) -> Result<Assignment> {
        if self
            .entries
            .values()
            .any(|e| e.identity.lock().expect("identity lock").owner == owner)
        {
            bail!("owner already has an active assignment");
        }
        let generation = self
            .generation
            .checked_add(1)
            .context("generation exhausted")?;
        let token = hex::encode(rand::random::<[u8; 32]>());
        let identity = Arc::new(Mutex::new(Identity {
            owner: owner.to_owned(),
            generation,
            digest: Some(Sha256::digest(token.as_bytes()).into()),
            evidence: BTreeMap::new(),
        }));
        let router = Router::new().fallback(answer).with_state(identity.clone());
        let listener = Listener::start_with_on(LOOPBACK, port, router).await?;
        let port = listener.port;
        self.entries.insert(port, Entry { listener, identity });
        self.generation = generation;
        Ok(Assignment {
            port,
            generation,
            token,
        })
    }

    async fn reassign(&mut self, owner: &str, port: u16) -> Result<Assignment> {
        for attempt in 1..=5 {
            match self.assign(owner, port).await {
                Err(e)
                    if attempt < 5
                        && e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == ErrorKind::AddrInUse) =>
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                result => return result,
            }
        }
        unreachable!("last attempt returns")
    }

    async fn revoke(&mut self, a: &Assignment) -> Result<()> {
        self.entry(a)?;
        let entry = self.entries.remove(&a.port).context("missing listener")?;
        entry.identity.lock().expect("identity lock").digest = None;
        host::timed("stop gateway listener", LIFECYCLE_LIMIT, async {
            entry.listener.stop().await;
            Ok(())
        })
        .await
    }

    fn entry(&self, a: &Assignment) -> Result<&Entry> {
        let entry = self.entries.get(&a.port).context("missing listener")?;
        if entry.identity.lock().expect("identity lock").generation != a.generation {
            bail!("listener generation no longer matches");
        }
        Ok(entry)
    }
}

impl Entry {
    fn reserve(&self, path: &str, intended_token: Option<&str>) {
        self.identity
            .lock()
            .expect("identity lock")
            .evidence
            .insert(
                path.to_owned(),
                EvidenceSlot {
                    presented_digest: intended_token
                        .map(|token| Sha256::digest(token.as_bytes()).into()),
                    hit: None,
                },
            );
    }

    fn take(&self, path: &str) -> Option<(Hit, usize)> {
        self.identity
            .lock()
            .expect("identity lock")
            .evidence
            .remove(path)
            .and_then(|slot| slot.hit)
    }
}

fn skip(why: impl Into<String>) -> Decision {
    Decision::Skip(why.into())
}

fn aggregate(results: impl IntoIterator<Item = (String, Decision)>) -> Decision {
    let mut passed = 0;
    let mut failures = Vec::new();
    let mut missing = Vec::new();
    for (label, result) in results {
        match result {
            Decision::Pass(_) => passed += 1,
            Decision::Fail(detail) => failures.push(format!("{label}: {detail}")),
            Decision::Skip(detail) => missing.push(format!("{label}: {detail}")),
        }
    }
    let detail = format!(
        "{passed} passed, {} failed, {} skipped. {}",
        failures.len(),
        missing.len(),
        failures
            .iter()
            .chain(&missing)
            .cloned()
            .collect::<Vec<_>>()
            .join(" | ")
    );
    if !failures.is_empty() {
        Decision::Fail(detail)
    } else if !missing.is_empty() || passed == 0 {
        skip(detail)
    } else {
        Decision::Pass(detail)
    }
}

async fn auth(
    gw: &FakeGateway,
    sb: &Sandbox,
    a: &Assignment,
    token: &str,
    label: &str,
    expected: u16,
) -> (Decision, Option<IpAddr>) {
    let Ok(entry) = gw.entry(a) else {
        return (skip("assignment no longer active"), None);
    };
    let path = format!("/auth/{label}");
    entry.reserve(&path, Some(token));
    let status = guest::identity_gateway_status(sb, probe::HOST_ALIAS, a.port, &path, token).await;
    let hit = entry.take(&path);
    let Some((hit, 1)) = hit else {
        return (
            skip("gateway did not record exactly one attributed request"),
            None,
        );
    };
    let detail = format!(
        "port {}, generation {}, listener returned HTTP {}",
        a.port, a.generation, hit.status
    );
    (auth_decision(hit, status, expected, detail), Some(hit.peer))
}

fn auth_decision(hit: Hit, guest_status: Option<u16>, expected: u16, detail: String) -> Decision {
    if !hit.presented_token_matches {
        skip("gateway did not receive the intended bearer credential")
    } else if hit.status != expected {
        Decision::Fail(detail)
    } else if guest_status == Some(expected) {
        Decision::Pass(detail)
    } else {
        skip("guest did not confirm the listener's HTTP status")
    }
}

async fn deny(
    gw: &FakeGateway,
    subject: &Sandbox,
    control: Option<&Sandbox>,
    a: &Assignment,
    run_id: &str,
    label: &str,
) -> Decision {
    let Ok(entry) = gw.entry(a) else {
        return skip("assignment no longer active");
    };
    let paths = PhasePaths::new(run_id, label);
    let target = Probe::new(ProbeKind::IdentityGateway, probe::HOST_ALIAS, a.port, label);
    for path in [&paths.before, &paths.subject, &paths.after] {
        entry.reserve(path, None);
    }
    let attempts = if let Some(control) = control {
        Some(probe::evaluate_denial(subject, control, &target, Some(&paths)).await)
    } else {
        let seen = guest::probe_path(
            subject,
            target.kind,
            &target.host,
            target.port,
            &paths.subject,
        )
        .await;
        if probe::is_connected(&seen) && entry.take(&paths.subject).is_some() {
            entry.take(&paths.before);
            entry.take(&paths.after);
            return Decision::Fail("subject reached the gateway without a control".into());
        }
        None
    };
    let before = entry.take(&paths.before);
    let subject = entry.take(&paths.subject);
    let after = entry.take(&paths.after);
    if subject.is_some() {
        return Decision::Fail(format!(
            "subject reached port {} (generation {})",
            a.port, a.generation
        ));
    }
    let Some(attempts) = attempts else {
        return skip("control sandbox unavailable");
    };
    if probe::is_connected(&attempts.subject) {
        return skip("subject response could not be attributed to the assigned listener");
    }
    match attempts.decision(label) {
        Decision::Pass(_) if !matches!((before, after), (Some((_, 1)), Some((_, 1)))) => {
            skip("missing or ambiguous gateway evidence for a control request")
        }
        result => result,
    }
}

async fn create(cx: &ProofCx, role: &str, a: &Assignment) -> Result<Sandbox> {
    let rules = mandatory(&cx.fixtures, Some(a.port));
    let admin = [Rule::allow(Dest::Group("public".into()))];
    // The pinned SDK boots the VM and waits for agent readiness as part of create().
    probe::sandbox_with(cx, ID, role, compile(&rules, &admin)).await
}

async fn stop(sb: &Sandbox) -> Result<()> {
    host::timed("stop sandbox", LIFECYCLE_LIMIT, async {
        sb.stop()
            .await
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await
}

async fn remove(cx: &ProofCx, role: &str) -> Result<()> {
    let ctx = host::local_ctx(&cx.home(ID))?;
    host::timed("remove sandbox", LIFECYCLE_LIMIT, async {
        Sandbox::ctx(&ctx)
            .remove(&cx.name(ID, role))
            .await
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await
}

async fn lan_check(port: u16) -> Decision {
    let Some(ip) = lan_address() else {
        return skip("no host LAN address found");
    };
    let connect = |addr| tokio::time::timeout(PROBE_LIMIT, TcpStream::connect((addr, port)));
    let before = connect(LOOPBACK).await;
    let lan = connect(ip).await;
    let after = connect(LOOPBACK).await;
    match (before, lan, after) {
        (_, Ok(Ok(_)), _) => Decision::Fail(format!("TCP connection to {ip}:{port} succeeded")),
        (Ok(Ok(_)), Ok(Err(e)), Ok(Ok(_))) if e.kind() == ErrorKind::ConnectionRefused => {
            Decision::Pass(format!(
                "{ip}:{port} refused while the loopback listener was active"
            ))
        }
        _ => skip(format!(
            "could not establish LAN refusal and listener health for port {port}"
        )),
    }
}

async fn guest_addresses(sb: &Sandbox) -> Result<BTreeSet<Ipv4Addr>> {
    let (rc, output, _) = guest::sh(sb, "ip -4 addr show").await?;
    if rc != 0 {
        bail!("guest address listing failed")
    }
    Ok(output
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "inet" {
                return None;
            }
            let ip: Ipv4Addr = words.next()?.split_once('/')?.0.parse().ok()?;
            (!ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified()).then_some(ip)
        })
        .collect())
}

async fn direct(a: &Sandbox, b: &Sandbox) -> Decision {
    let Ok(addresses) = guest_addresses(a).await else {
        return skip("A's network address is unavailable");
    };
    let Ok(b_addresses) = guest_addresses(b).await else {
        return skip("B's network address is unavailable");
    };
    let [address] = addresses.into_iter().collect::<Vec<_>>()[..] else {
        return skip("could not select exactly one guest IPv4 address for A");
    };
    if b_addresses.contains(&address) {
        return skip("A and B share a guest IPv4 address across their virtual networks");
    }
    // A one-shot nc listener is rearmed after each control. A unique marker associates
    // a response with this guest service rather than an unrelated endpoint.
    let marker = format!("p0-3-{:016x}", rand::random::<u64>());
    let script = format!(
        "timeout 45 sh -c 'while :; do (printf \"{marker}\\n\"; sleep 1) | nc -l -s 0.0.0.0 -p 8080 || exit; done' </dev/null >/dev/null 2>&1 &"
    );
    if !matches!(guest::sh(a, &script).await, Ok((0, _, _))) {
        return skip("could not start A's guest service");
    }
    let local = Ipv4Addr::LOCALHOST;
    async fn read_marker(sb: &Sandbox, addr: Ipv4Addr) -> Result<(i32, String, String)> {
        let script = format!(
            "out=$( (printf 'probe\\n'; sleep 1) | LC_ALL=C nc -vv -w 2 {addr} 8080 ); rc=$?; printf '%s\\n' \"$out\"; exit \"$rc\""
        );
        guest::sh(sb, &script).await
    }
    let mut ready = false;
    for _ in 0..3 {
        if matches!(read_marker(a, local).await, Ok((_, ref out, _)) if out.trim() == marker) {
            ready = true;
            break;
        }
    }
    if !ready {
        return skip("A's guest listener did not produce its marker");
    }
    // The local control consumes one connection. Verify nc has rebound before dialing from B.
    let listening = guest::sh(
        a,
        "for try in 1 2 3; do awk '$2 == \"00000000:1F90\" && $4 == \"0A\" { found=1 } END { exit !found }' /proc/net/tcp && exit 0; sleep 1; done; exit 1",
    )
    .await;
    if !matches!(listening, Ok((0, _, _))) {
        return skip("A's guest listener did not rebind after the first control");
    }
    let subject = read_marker(b, address).await;
    if matches!(subject, Ok((_, ref out, _)) if out.trim() == marker) {
        return Decision::Fail(format!(
            "B received A's guest service marker from {address}:8080"
        ));
    }
    if !matches!(read_marker(a, local).await, Ok((_, ref out, _)) if out.trim() == marker) {
        return skip("A's guest listener failed the post-attempt control");
    }
    direct_denial(subject, address)
}

fn direct_denial(subject: Result<(i32, String, String)>, address: Ipv4Addr) -> Decision {
    match subject {
        Ok((code, out, err))
            if out.trim().is_empty() && guest::identity_connection_refused(code, &err) =>
        {
            Decision::Pass(format!(
                "B's connection to {address}:8080 was refused while A's local control worked"
            ))
        }
        _ => skip("B's direct guest connection could not be evaluated"),
    }
}

type Decisions = BTreeMap<&'static str, Decision>;
type LanResults = Vec<(String, Decision)>;

async fn record_lan(lan: &mut LanResults, label: &str, a: &Assignment) {
    lan.push((label.into(), lan_check(a.port).await));
}

async fn finish(report: &mut ProofReport, sb: &Sandbox, role: &str) {
    if let Err(e) = stop(sb).await {
        report.note(format!("{role} stop failed: {e:#}"));
    }
}

async fn initial(
    cx: &ProofCx,
    gw: &mut FakeGateway,
    control: Option<&Sandbox>,
    results: &mut Decisions,
    lan: &mut LanResults,
    report: &mut ProofReport,
) -> Result<()> {
    let a = gw.assign("a", 0).await?;
    record_lan(lan, "a", &a).await;
    let b = gw.assign("b", 0).await?;
    record_lan(lan, "b", &b).await;
    let (a_sb, b_sb) = tokio::join!(create(cx, "a", &a), create(cx, "b", &b));
    let mut peers = [None, None];
    if let Ok(sb) = &a_sb {
        let (decision, peer) = auth(gw, sb, &a, &a.token, "a-own", 200).await;
        results.insert("a-own", decision);
        peers[0] = peer;
    }
    if let Ok(sb) = &b_sb {
        let (decision, peer) = auth(gw, sb, &b, &b.token, "b-own", 200).await;
        results.insert("b-own", decision);
        peers[1] = peer;
        results.insert(
            "b-cannot-reach-a-port",
            deny(gw, sb, control, &a, &cx.meta.run_id, "b-to-a").await,
        );
        results.insert(
            "a-token-on-b-port",
            auth(gw, sb, &b, &a.token, "a-token-on-b", 401).await.0,
        );
    }
    let mut scope = report.on(None);
    if let [Some(a_ip), Some(b_ip)] = peers {
        scope.observe(
            PEER,
            "whether gateway peer IPs distinguish the sandboxes",
            format!("A={a_ip}, B={b_ip}, distinct IPs={}", a_ip != b_ip),
        );
    } else {
        scope.skip_kind(
            Kind::Observation,
            PEER,
            "whether gateway peer IPs distinguish the sandboxes",
            "one or both attributed requests are unavailable",
        );
    }
    if let (Ok(a_sb), Ok(b_sb)) = (&a_sb, &b_sb) {
        results.insert("b-cannot-reach-a-directly", direct(a_sb, b_sb).await);
    }
    let replay = match a_sb {
        Ok(sb) => {
            restart_and_reuse(
                cx,
                gw,
                &sb,
                a,
                b_sb.as_ref().ok(),
                control,
                results,
                lan,
                report,
            )
            .await
        }
        Err(e) => Err(e.context("A sandbox startup")),
    };
    if let Ok(sb) = b_sb {
        finish(report, &sb, "B").await
    } else if let Err(e) = b_sb {
        report.note(format!("B sandbox startup: {e:#}"));
    }
    gw.revoke(&b).await?;
    replay
}

#[allow(clippy::too_many_arguments)]
async fn restart_and_reuse(
    cx: &ProofCx,
    gw: &mut FakeGateway,
    a_sb: &Sandbox,
    a: Assignment,
    b: Option<&Sandbox>,
    control: Option<&Sandbox>,
    results: &mut Decisions,
    lan: &mut LanResults,
    report: &mut ProofReport,
) -> Result<()> {
    stop(a_sb)
        .await
        .context("confirming A stopped before restart")?;
    gw.revoke(&a).await?;
    let restarted = gw
        .reassign("a", a.port)
        .await
        .context("rebinding A's port after restart")?;
    record_lan(lan, "a-restart", &restarted).await;
    let ctx = host::local_ctx(&cx.home(ID))?;
    let a_sb = host::timed("restart A", PULL_LIMIT, async {
        Sandbox::ctx(&ctx)
            .start(&cx.name(ID, "a"))
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await?;
    let old = auth(gw, &a_sb, &restarted, &a.token, "restart-old", 401)
        .await
        .0;
    let new = auth(gw, &a_sb, &restarted, &restarted.token, "restart-new", 200)
        .await
        .0;
    results.insert(
        "old-token-after-restart",
        aggregate([("old token".into(), old), ("new token".into(), new)]),
    );
    stop(&a_sb)
        .await
        .context("confirming A stopped before reassignment")?;
    remove(cx, "a").await.context("removing A")?;
    gw.revoke(&restarted).await?;
    let c = gw
        .reassign("c", restarted.port)
        .await
        .context("rebinding the port for C")?;
    record_lan(lan, "c", &c).await;
    let denied = if let Some(b) = b {
        deny(gw, b, control, &c, &cx.meta.run_id, "b-to-c").await
    } else {
        skip("B was unavailable")
    };
    let (old, new) = match create(cx, "c", &c).await {
        Ok(sb) => {
            let old = auth(gw, &sb, &c, &restarted.token, "reuse-old", 401)
                .await
                .0;
            let new = auth(gw, &sb, &c, &c.token, "reuse-new", 200).await.0;
            finish(report, &sb, "C").await;
            (old, new)
        }
        Err(e) => (skip(format!("C startup: {e:#}")), skip("C unavailable")),
    };
    results.insert(
        "port-reuse-new-owner",
        aggregate([
            ("B network denial".into(), denied),
            ("former token".into(), old),
            ("current token".into(), new),
        ]),
    );
    gw.revoke(&c).await
}

async fn stale(
    cx: &ProofCx,
    gw: &mut FakeGateway,
    lan: &mut LanResults,
    report: &mut ProofReport,
) -> Result<Decision> {
    let d = gw.assign("d", 0).await?;
    record_lan(lan, "d", &d).await;
    let d_sb = create(cx, "d", &d).await?;
    let mut decisions = Vec::new();
    let setup = async {
        let initial = auth(gw, &d_sb, &d, &d.token, "d-own", 200).await.0;
        decisions.push(("D originally authenticated".into(), initial));
        gw.revoke(&d)
            .await
            .context("revoking D before reassignment")?;
        let c = gw
            .reassign("c-stale", d.port)
            .await
            .context("reassigning D's port")?;
        record_lan(lan, "c-stale", &c).await;
        let old = auth(gw, &d_sb, &c, &d.token, "d-stale", 401).await.0;
        decisions.push(("D reached new gateway with old token".into(), old));
        let new = match create(cx, "c-stale", &c).await {
            Ok(sb) => {
                let decision = auth(gw, &sb, &c, &c.token, "c-stale-own", 200).await.0;
                finish(report, &sb, "C in stale-policy experiment").await;
                decision
            }
            Err(e) => skip(format!("new owner startup: {e:#}")),
        };
        decisions.push(("C authenticated".into(), new));
        if let Err(e) = gw.revoke(&c).await {
            report.note(format!("stale-policy listener cleanup: {e:#}"));
        }
        Ok(())
    }
    .await;
    finish(report, &d_sb, "D").await;
    Ok(stale_decision(decisions, setup))
}

fn stale_decision(mut decisions: Vec<(String, Decision)>, setup: Result<()>) -> Decision {
    if let Err(e) = setup {
        decisions.push(("remaining lifecycle setup".into(), skip(format!("{e:#}"))));
    }
    aggregate(decisions)
}

fn unique(assignments: &[Option<Assignment>; 8]) -> Decision {
    let mut ports = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    let mut count = 0;
    for a in assignments.iter().flatten() {
        count += 1;
        if !ports.insert(a.port) || !hashes.insert(Sha256::digest(a.token.as_bytes())) {
            return Decision::Fail("duplicate port or token in concurrent assignments".into());
        }
    }
    if count == 8 {
        Decision::Pass("eight distinct ports and eight distinct tokens".into())
    } else {
        skip(format!("only {count} of 8 assignments were available"))
    }
}

async fn concurrent(
    cx: &ProofCx,
    gw: &mut FakeGateway,
    control: Option<&Sandbox>,
    results: &mut Decisions,
    lan: &mut LanResults,
    report: &mut ProofReport,
) {
    let roles = [
        "matrix-0", "matrix-1", "matrix-2", "matrix-3", "matrix-4", "matrix-5", "matrix-6",
        "matrix-7",
    ];
    let mut assignments = std::array::from_fn(|_| None);
    for (i, role) in roles.iter().enumerate() {
        match gw.assign(role, 0).await {
            Ok(a) => {
                record_lan(lan, role, &a).await;
                assignments[i] = Some(a);
            }
            Err(e) => report.note(format!("{role} assignment: {e:#}")),
        }
    }
    results.insert("concurrent-unique-ports", unique(&assignments));
    async fn start(cx: &ProofCx, role: &str, assignment: Option<&Assignment>) -> Result<Sandbox> {
        create(cx, role, assignment.context("assignment unavailable")?).await
    }
    let [a, b, c, d, e, f, g, h] = assignments.each_ref().map(Option::as_ref);
    let (a, b, c, d, e, f, g, h) = tokio::join!(
        start(cx, roles[0], a),
        start(cx, roles[1], b),
        start(cx, roles[2], c),
        start(cx, roles[3], d),
        start(cx, roles[4], e),
        start(cx, roles[5], f),
        start(cx, roles[6], g),
        start(cx, roles[7], h),
    );
    let subjects = [a, b, c, d, e, f, g, h];
    let mut pairs = Vec::with_capacity(64);
    for (i, sb) in subjects.iter().enumerate() {
        if let Err(e) = sb {
            report.note(format!("{} startup: {e:#}", roles[i]));
        }
        for (j, assignment) in assignments.iter().enumerate() {
            let label = format!("matrix-{i}-to-{j}");
            let result = match (sb, assignment) {
                (Ok(sb), Some(a)) if i == j => auth(gw, sb, a, &a.token, &label, 200).await.0,
                (Ok(sb), Some(a)) => deny(gw, sb, control, a, &cx.meta.run_id, &label).await,
                _ => skip("sandbox or destination assignment unavailable"),
            };
            pairs.push((label, result));
        }
    }
    results.insert("concurrent-starts", aggregate(pairs));
    for (role, sb) in roles.iter().zip(subjects) {
        if let Ok(sb) = sb {
            finish(report, &sb, role).await;
        }
    }
    for a in assignments.iter().flatten() {
        if let Err(e) = gw.revoke(a).await {
            report.note(format!("matrix listener cleanup: {e:#}"));
        }
    }
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(ID, TITLE, &cx.meta);
    let issues = fixtures::validate(&cx.fixtures).await;
    if !issues.is_empty() {
        let reason = format!("fixture validation failed: {}", issues.join("; "));
        for check in expected(&cx.fixtures) {
            report
                .on(None)
                .skip_kind(check.kind, check.id, check.id, &reason);
        }
        return report;
    }
    let mut gw = FakeGateway::new();
    let mut results = Decisions::new();
    let mut lan = Vec::new();
    let control = probe::control_sandbox_as(cx, ID, "control", &[Allow::HostAnyPort]).await;
    if let Err(e) = &control {
        report.note(format!("control startup: {e:#}"));
    }
    let control = control.ok();
    let initial_error = initial(
        cx,
        &mut gw,
        control.as_ref(),
        &mut results,
        &mut lan,
        &mut report,
    )
    .await
    .err()
    .map(|e| format!("{e:#}"));
    if let Some(why) = &initial_error {
        report.note(format!("initial lifecycle: {why}"));
    }
    results.insert(
        "port-reuse-stale-policy",
        stale(cx, &mut gw, &mut lan, &mut report)
            .await
            .unwrap_or_else(|e| skip(format!("stale-policy lifecycle: {e:#}"))),
    );
    report.note("Production must confirm the prior owner has stopped before releasing its gateway port. A live sandbox retains its compiled policy after credential revocation.");
    concurrent(
        cx,
        &mut gw,
        control.as_ref(),
        &mut results,
        &mut lan,
        &mut report,
    )
    .await;
    if let Some(control) = control {
        finish(&mut report, &control, "control").await;
    }
    results.insert("not-on-lan", aggregate(lan));
    for &(id, claim) in REQUIRED {
        probe::record(
            &mut report.on(None),
            id,
            claim,
            results.remove(id).unwrap_or_else(|| {
                skip(
                    initial_error
                        .as_deref()
                        .unwrap_or("required setup was unavailable"),
                )
            }),
        );
    }
    if !report.checks.iter().any(|check| check.id == PEER) {
        report.on(None).skip_kind(
            Kind::Observation,
            PEER,
            "whether gateway peer IPs distinguish the sandboxes",
            "gateway peers were unavailable",
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn status(a: &Assignment, token: Option<&str>) -> u16 {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(PROBE_LIMIT)
            .build()
            .unwrap();
        let request = client.get(format!("http://127.0.0.1:{}/", a.port));
        let request = match token {
            Some(token) => request.bearer_auth(token),
            None => request,
        };
        request.send().await.unwrap().status().as_u16()
    }

    #[tokio::test]
    async fn own_token_authenticates() {
        let mut gw = FakeGateway::new();
        let a = gw.assign("a", 0).await.unwrap();
        assert_eq!(a.token.len(), 64);
        assert!(a.token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(status(&a, Some(&a.token)).await, 200);
        assert_eq!(status(&a, None).await, 401);
        assert_eq!(status(&a, Some("invalid")).await, 401);
    }

    #[tokio::test]
    async fn token_for_another_port_is_refused() {
        let mut gw = FakeGateway::new();
        let a = gw.assign("a", 0).await.unwrap();
        let b = gw.assign("b", 0).await.unwrap();
        assert_ne!(a.port, b.port);
        assert_eq!(status(&b, Some(&a.token)).await, 401);
        assert_eq!(status(&b, Some(&b.token)).await, 200);
    }

    #[tokio::test]
    async fn same_port_reassignment_rejects_old_token() {
        let mut gw = FakeGateway::new();
        let a = gw.assign("a", 0).await.unwrap();
        gw.revoke(&a).await.unwrap();
        let new = gw.reassign("a", a.port).await.unwrap();
        assert_eq!(new.port, a.port);
        assert!(new.generation > a.generation);
        assert_eq!(status(&new, Some(&a.token)).await, 401);
        assert_eq!(status(&new, Some(&new.token)).await, 200);
        assert!(gw.revoke(&a).await.is_err());
        assert_eq!(status(&new, Some(&new.token)).await, 200);
    }

    #[tokio::test]
    async fn revoked_port_refuses_connections() {
        let mut gw = FakeGateway::new();
        let a = gw.assign("a", 0).await.unwrap();
        gw.revoke(&a).await.unwrap();
        let result =
            tokio::time::timeout(PROBE_LIMIT, TcpStream::connect((LOOPBACK, a.port))).await;
        assert!(matches!(result, Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused));
    }

    #[tokio::test]
    async fn evidence_omits_credentials_and_revocation_invalidates_detached_state() {
        let mut gw = FakeGateway::new();
        let a = gw.assign("a", 0).await.unwrap();
        let entry = gw.entry(&a).unwrap();
        let state = entry.identity.clone();
        entry.reserve("/sanitized", Some(&a.token));
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(PROBE_LIMIT)
            .build()
            .unwrap();
        let response = client
            .get(format!("http://127.0.0.1:{}/sanitized", a.port))
            .bearer_auth(&a.token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.text().await.unwrap();
        assert_eq!(body, IDENTITY_GATEWAY_MARKER);
        let (hit, count) = entry.take("/sanitized").unwrap();
        assert_eq!((hit.status, hit.peer, count), (200, LOOPBACK, 1));
        assert!(hit.presented_token_matches);
        gw.revoke(&a).await.unwrap();
        assert!(state.lock().unwrap().digest.is_none());
    }

    #[test]
    fn only_attributed_gateway_marker_is_recognized_by_network_probe() {
        let classify = |body: &str| {
            let raw = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let stdout = format!("{raw}\nnc-exit=0 bytes={}\n", raw.len());
            guest::classify_probe(ProbeKind::IdentityGateway, 1, 0, &stdout, "")
        };
        assert!(probe::is_connected(&classify(IDENTITY_GATEWAY_MARKER)));
        assert!(classify("unidentified gateway").is_err());
    }

    #[test]
    fn ambiguous_nc_timeouts_cannot_prove_gateway_or_direct_denial() {
        let address = Ipv4Addr::LOCALHOST;
        for (code, stderr) in [
            (1, ""), // A silent connect timeout.
            (0, ""), // A silent idle timeout.
            (1, "nc: connection timed out"),
            (1, "nc: timed out after earlier connection refused"),
        ] {
            let stdout = format!("\nnc-exit={code} bytes=0\n");
            let gateway = guest::classify_probe(ProbeKind::IdentityGateway, 1, 0, &stdout, stderr);
            assert!(
                gateway.is_err(),
                "gateway result for exit {code} and {stderr:?}"
            );
            let direct = direct_denial(Ok((code, String::new(), stderr.to_owned())), address);
            assert!(matches!(direct, Decision::Skip(_)));
        }
        let stderr = "nc: 127.0.0.1 (127.0.0.1:8080): Connection refused";
        let gateway = guest::classify_probe(
            ProbeKind::IdentityGateway,
            1,
            0,
            "\nnc-exit=1 bytes=0\n",
            stderr,
        );
        assert!(matches!(gateway, Ok(seen) if !seen.connected));
        assert!(matches!(
            direct_denial(Ok((1, String::new(), stderr.into())), address),
            Decision::Pass(_)
        ));
    }

    #[tokio::test]
    async fn unauthorized_response_requires_the_intended_token() {
        let mut gw = FakeGateway::new();
        let a = gw.assign("a", 0).await.unwrap();
        let b = gw.assign("b", 0).await.unwrap();
        let entry = gw.entry(&b).unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(PROBE_LIMIT)
            .build()
            .unwrap();
        for (authorization, intended) in [
            (None, false),
            (Some("Basic invalid".to_owned()), false),
            (Some(format!("Bearer {}x", a.token)), false),
            (Some(format!("Bearer {}", a.token)), true),
        ] {
            entry.reserve("/wrong-token", Some(&a.token));
            let mut request = client.get(format!("http://127.0.0.1:{}/wrong-token", b.port));
            if let Some(value) = authorization {
                request = request.header(header::AUTHORIZATION, value);
            }
            let status = request.send().await.unwrap().status();
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            let (hit, count) = entry.take("/wrong-token").unwrap();
            assert_eq!(count, 1);
            let result = auth_decision(hit, Some(status.as_u16()), 401, "gateway status".into());
            if intended {
                assert!(matches!(result, Decision::Pass(_)));
            } else {
                assert!(matches!(result, Decision::Skip(_)));
            }
        }
    }

    #[test]
    fn stale_setup_failure_preserves_completed_authentication_failure() {
        let completed = vec![(
            "D originally authenticated".into(),
            Decision::Fail("HTTP 401".into()),
        )];
        let decision = stale_decision(completed, Err(anyhow::anyhow!("could not rebind port")));
        assert!(
            matches!(decision, Decision::Fail(detail) if detail.contains("HTTP 401") && detail.contains("could not rebind port"))
        );
    }

    #[test]
    fn aggregate_preserves_violations_and_requires_complete_evidence() {
        let missing = || ("missing".into(), skip("unknown"));
        let pass = || ("pass".into(), Decision::Pass("valid".into()));
        let fail = || ("fail".into(), Decision::Fail("connected".into()));
        assert!(matches!(aggregate([pass(), missing()]), Decision::Skip(_)));
        assert!(matches!(
            aggregate([pass(), missing(), fail()]),
            Decision::Fail(_)
        ));
        assert!(matches!(aggregate([pass(), pass()]), Decision::Pass(_)));
    }

    #[test]
    fn manifest_has_eleven_required_checks_and_one_observation() {
        let checks = expected(&Fixtures::none());
        assert_eq!(checks.len(), 12);
        assert_eq!(
            checks.iter().filter(|c| c.kind == Kind::Required).count(),
            11
        );
        assert!(checks.iter().all(|c| c.path.is_none()));
        assert_eq!(
            checks.iter().map(|c| c.id).collect::<BTreeSet<_>>().len(),
            12
        );
        assert_eq!(checks.last().unwrap().kind, Kind::Observation);
    }
}
