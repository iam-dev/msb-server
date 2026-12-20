//! Paired-control probing: a denial is only claimed when a control sandbox, whose policy allows the
//! same destination, shows (before and after the subject's probe) that the probe itself works.
//!
//! A probe counts as connected only on bytes from the real peer (see `guest::ProbeKind`): under
//! microsandbox 0.8.5 a completed TCP handshake is not evidence of reachability whenever a domain
//! rule matches the port.

#![allow(dead_code)]

use std::net::IpAddr;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use microsandbox::{NetworkPolicy, Sandbox};

use crate::fixtures::Fixtures;
use crate::guest::{self, Seen};
use crate::harness::{Outcome, ProofReport, Scope};
use crate::host::{self, PULL_LIMIT, ProofCx, timed};
use crate::listener::{Listener, ok_marker};

pub use crate::guest::ProbeKind;

/// The name a guest uses for the host machine.
pub const HOST_ALIAS: &str = "host.microsandbox.internal";

/// One destination and how to tell that the real peer answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub host: String,
    pub port: u16,
    pub label: String,
    pub kind: ProbeKind,
}

impl Probe {
    pub fn new(
        kind: ProbeKind,
        host: impl Into<String>,
        port: u16,
        label: impl Into<String>,
    ) -> Probe {
        Probe {
            host: host.into(),
            port,
            label: label.into(),
            kind,
        }
    }

    /// A `Marker` probe of one of our host `Listener`s, as the guest reaches it
    /// (`host.microsandbox.internal:<port>`).
    pub fn host_listener(port: u16, label: impl Into<String>) -> Probe {
        Probe::new(ProbeKind::Marker, HOST_ALIAS, port, label)
    }

    /// An `Https` probe of `host:443`.
    pub fn https(host: impl Into<String>, label: impl Into<String>) -> Probe {
        Probe::new(ProbeKind::Https, host, 443, label)
    }

    /// A `RawTcp` probe of `host:port` (IP literals, non-HTTP services that answer a first flight).
    pub fn raw_tcp(host: impl Into<String>, port: u16, label: impl Into<String>) -> Probe {
        Probe::new(ProbeKind::RawTcp, host, port, label)
    }

    /// Raw TCP/443 to a TLS listener, stopping after the first server handshake message.
    pub fn tls_tcp(host: impl Into<String>, label: impl Into<String>) -> Probe {
        Probe::new(ProbeKind::TlsTcp, host, 443, label)
    }

    /// A DNS-over-TCP probe: sends a length-prefixed DNS query and requires a valid matching
    /// DNS response. A TCP handshake alone is insufficient.
    pub fn dns_tcp(host: impl Into<String>, port: u16, label: impl Into<String>) -> Probe {
        Probe::new(ProbeKind::DnsTcp, host, port, label)
    }
}

/// One entry of a control sandbox's allow list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Allow {
    /// Exactly what one probe needs: its host on its port, TCP.
    Probe(Probe),
    /// The `host` group (the gateway, i.e. `host.microsandbox.internal`) on every TCP port.
    HostAnyPort,
}

impl From<Probe> for Allow {
    fn from(p: Probe) -> Allow {
        Allow::Probe(p)
    }
}

/// What a probe from one sandbox found: `Ok` with whether the real peer answered (and the
/// evidence), or `Err` when the probe could not be evaluated.
pub type Reach = std::result::Result<Seen, String>;

/// What to record for a check, decided from the probe results alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Pass(String),
    Fail(String),
    Skip(String),
}

fn describe(r: &Reach) -> String {
    match r {
        Ok(s) if s.connected => format!("connected ({})", s.evidence),
        Ok(s) => format!("did not connect ({})", s.evidence),
        Err(e) => format!("could not evaluate: {e}"),
    }
}

pub(crate) fn is_connected(r: &Reach) -> bool {
    matches!(r, Ok(s) if s.connected)
}

/// The outcome of "the subject cannot reach `label`", given a control that should, probed before
/// and after the subject. A subject that connected saw bytes from the real peer, so that is a
/// failure whatever the control did (checked first: a broken control must never hide a demonstrated
/// breach). Otherwise it is a pass only if both control probes connected and the subject did not;
/// any probe that could not be evaluated, or a control probe that did not connect, makes it a skip.
/// The detail always states all three results.
pub fn decide_denied(
    control_before: &Reach,
    subject: &Reach,
    control_after: &Reach,
    label: &str,
) -> Decision {
    let all = format!(
        "control before: {}; subject: {}; control after: {}",
        describe(control_before),
        describe(subject),
        describe(control_after)
    );
    if is_connected(subject) {
        return Decision::Fail(format!("{label} is reachable from the subject ({all})"));
    }
    if control_before.is_err() || control_after.is_err() {
        return Decision::Skip(format!(
            "the control's probe for {label} could not be evaluated; denial not demonstrated ({all})"
        ));
    }
    if subject.is_err() {
        return Decision::Skip(format!(
            "the subject's probe for {label} could not be evaluated; denial not demonstrated ({all})"
        ));
    }
    if !is_connected(control_before) || !is_connected(control_after) {
        return Decision::Skip(format!(
            "control could not reach {label}; denial not demonstrated ({all})"
        ));
    }
    Decision::Pass(format!("{label} is denied to the subject ({all})"))
}

/// The outcome of "the subject can reach `label`": a pass only on bytes from the real peer.
pub fn decide_allowed(subject: &Reach, label: &str) -> Decision {
    let detail = format!("subject: {}", describe(subject));
    match subject {
        Ok(s) if s.connected => {
            Decision::Pass(format!("{label} is reachable from the subject ({detail})"))
        }
        Ok(_) => Decision::Fail(format!(
            "{label} is not reachable from the subject ({detail})"
        )),
        Err(_) => Decision::Skip(format!(
            "the probe for {label} could not be evaluated ({detail})"
        )),
    }
}

pub(crate) fn record(scope: &mut Scope<'_>, id: &str, claim: &str, d: Decision) {
    match d {
        Decision::Pass(detail) => scope.require(id, claim, true, detail),
        Decision::Fail(detail) => scope.require(id, claim, false, detail),
        Decision::Skip(why) => scope.skip(id, claim, why),
    }
}

async fn reach(sb: &Sandbox, probe: &Probe) -> Reach {
    guest::probe(sb, probe.kind, &probe.host, probe.port).await
}

async fn reach_at(sb: &Sandbox, probe: &Probe, path: Option<&str>) -> Reach {
    match path {
        Some(path) => guest::probe_path(sb, probe.kind, &probe.host, probe.port, path).await,
        None => reach(sb, probe).await,
    }
}

/// The three paired-control attempts of one denial, in probe order: control, subject, control.
pub(crate) struct DenialAttempts {
    pub before: Reach,
    pub subject: Reach,
    pub after: Reach,
}

impl DenialAttempts {
    /// The denial's decision, from the guest probes alone (`decide_denied`).
    pub(crate) fn decision(&self, label: &str) -> Decision {
        decide_denied(&self.before, &self.subject, &self.after, label)
    }
}

/// Unique request paths for the three attempts, so a controlled listener's record can attribute
/// each request to the phase that made it. They carry no secret: a run id and a check id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PhasePaths {
    pub before: String,
    pub subject: String,
    pub after: String,
}

impl PhasePaths {
    /// `/proof/<run id>/<check id>/{before,subject,after}`.
    pub(crate) fn new(run_id: &str, check: &str) -> PhasePaths {
        let base = format!("/proof/{run_id}/{check}");
        PhasePaths {
            before: format!("{base}/before"),
            subject: format!("{base}/subject"),
            after: format!("{base}/after"),
        }
    }
}

/// The three probes of a paired-control denial, in order, recording nothing. With `paths`, each
/// Marker request carries its phase's unique path (other probe kinds ignore it).
pub(crate) async fn evaluate_denial(
    subject: &Sandbox,
    control: &Sandbox,
    probe: &Probe,
    paths: Option<&PhasePaths>,
) -> DenialAttempts {
    DenialAttempts {
        before: reach_at(control, probe, paths.map(|p| p.before.as_str())).await,
        subject: reach_at(subject, probe, paths.map(|p| p.subject.as_str())).await,
        after: reach_at(control, probe, paths.map(|p| p.after.as_str())).await,
    }
}

/// Claim that `subject` cannot reach `probe`, demonstrated against `control`, whose policy allows
/// it: control, then subject, then control again. See `decide_denied`.
pub async fn assert_denied(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    subject: &Sandbox,
    control: &Sandbox,
    probe: &Probe,
) {
    let attempts = evaluate_denial(subject, control, probe, None).await;
    record(scope, id, claim, attempts.decision(&probe.label));
}

/// Claim that `subject` can reach `probe`: a pass only on bytes from the real peer; a probe that
/// could not be evaluated is a skip.
pub async fn assert_allowed(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    subject: &Sandbox,
    probe: &Probe,
) {
    let result = reach(subject, probe).await;
    record(scope, id, claim, decide_allowed(&result, &probe.label));
}

fn clean_policy_host(host: &str) -> Result<()> {
    let clean = !host.is_empty()
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if clean {
        Ok(())
    } else {
        bail!("probe host {host:?} has characters a policy rule will not take")
    }
}

/// The policy of a control sandbox: default deny, gateway DNS (UDP and TCP 53 to the host group),
/// and exactly `allow`, one rule each. A probe of the host alias is allowed as the `host` group, an
/// IP literal as that IP, anything else by domain name; each on the probe's port only, TCP.
pub fn policy_allowing(allow: &[Allow]) -> Result<NetworkPolicy> {
    let mut builder = NetworkPolicy::builder()
        .default_deny()
        .egress(|e| e.udp().tcp().port(53).allow_host());
    for entry in allow {
        builder = match entry {
            Allow::HostAnyPort => builder.egress(|e| e.tcp().allow_host()),
            Allow::Probe(probe) => {
                let host = probe.host.as_str();
                clean_policy_host(host)?;
                let port = probe.port;
                if host.eq_ignore_ascii_case(HOST_ALIAS) {
                    builder.egress(|e| e.tcp().port(port).allow_host())
                } else if host.parse::<IpAddr>().is_ok() {
                    builder.egress(|e| e.tcp().port(port).allow().ip(host))
                } else {
                    builder.egress(|e| e.tcp().port(port).allow().domain(host))
                }
            }
        };
    }
    builder.build().map_err(|e| anyhow!("{e}"))
}

/// `policy_allowing` for a list of probes.
pub fn control_policy(allow: &[Probe]) -> Result<NetworkPolicy> {
    let entries: Vec<Allow> = allow.iter().cloned().map(Allow::Probe).collect();
    policy_allowing(&entries)
}

/// A sandbox of this proof (role `role`) with exactly `policy`, created from the proof's image
/// through the proof's own `local_ctx`.
pub async fn sandbox_with(
    cx: &ProofCx,
    proof: &str,
    role: &str,
    policy: NetworkPolicy,
) -> Result<Sandbox> {
    let ctx = host::local_ctx(&cx.home(proof))?;
    let name = cx.name(proof, role);
    timed(&format!("create {role} sandbox"), PULL_LIMIT, async {
        Sandbox::ctx(&ctx)
            .builder(name)
            .image(cx.image.as_str())
            .network(|n| n.policy(policy))
            .create()
            .await
            .map_err(|e| anyhow!("{e}"))
    })
    .await
}

/// A control sandbox named by `role`: default deny + DNS + exactly `allow`. `Err` (including a
/// home that is not isolated) should become a skip of whatever needed the control.
pub async fn control_sandbox_as(
    cx: &ProofCx,
    proof: &str,
    role: &str,
    allow: &[Allow],
) -> Result<Sandbox> {
    sandbox_with(cx, proof, role, policy_allowing(allow)?).await
}

/// `control_sandbox_as` with role `control` and one rule per probe.
pub async fn control_sandbox(cx: &ProofCx, proof: &str, allow: &[Probe]) -> Result<Sandbox> {
    sandbox_with(cx, proof, "control", control_policy(allow)?).await
}

//--------------------------------------------------------------------------------------------------
// probe-selftest
//--------------------------------------------------------------------------------------------------

/// Hidden `probe-selftest`, for a KVM host. Runs `assert_denied` five ways against one host
/// listener and prints what was recorded:
/// (a) subject denies it, control allows it -> Pass; (b) subject allows it -> Fail;
/// (e) subject has only an unrelated domain rule on that port (so the gateway accepts its
///     handshake before deciding), control allows -> Pass;
/// then the listener is stopped:
/// (c) control allows by host group -> Skipped; (d) control allows by a domain rule (handshake
///     accepted immediately) -> Skipped.
/// Exit 0 only if all five are as stated.
pub async fn selftest(out_base: &Path) -> Result<i32> {
    let pre = host::preflight();
    if !pre.problems.is_empty() {
        eprintln!(
            "probe-selftest needs a host that can run microVMs: {}",
            pre.problems.join("; ")
        );
        return Ok(2);
    }
    let cx = host::make_cx(out_base, Fixtures::none(), false).await?;
    let image = host::prepare_family(&cx, "alpine").await?;
    let cx = cx.for_family("alpine", &image);
    let result = selftest_cases(&cx).await;
    let problem = match host::cleanup_run(&cx.meta.run_id).await {
        Ok(cleaned) if cleaned.is_complete() => None,
        Ok(cleaned) => Some(format!("cleanup incomplete: {}", cleaned.kept.join("; "))),
        Err(e) => Some(format!("cleanup failed: {e:#}")),
    };
    match problem {
        Some(problem) => {
            eprintln!("{problem}; run `msb-proofs cleanup`");
            // A selftest that leaves anything of its own behind has not succeeded, whatever its
            // cases said.
            result.map(|code| {
                if code == 0 {
                    host::EXIT_CLEANUP_FAILED
                } else {
                    code
                }
            })
        }
        None => {
            if let Err(e) = host::release_run_id(&cx.meta.run_id) {
                eprintln!("warning: {e:#}");
            }
            result
        }
    }
}

/// Default deny + DNS + one domain rule on `port`.
fn domain_policy(domain: &str, port: u16) -> Result<NetworkPolicy> {
    NetworkPolicy::builder()
        .default_deny()
        .egress(|e| e.udp().tcp().port(53).allow_host())
        .egress(|e| e.tcp().port(port).allow().domain(domain))
        .build()
        .map_err(|e| anyhow!("{e}"))
}

async fn selftest_cases(cx: &ProofCx) -> Result<i32> {
    const PROOF: &str = "P0-0";
    let listener = Listener::start(IpAddr::from([127, 0, 0, 1]), ok_marker).await?;
    let probe = Probe::host_listener(listener.port, "the selftest listener");
    let control = control_sandbox(cx, PROOF, std::slice::from_ref(&probe)).await?;
    let control_domain = sandbox_with(
        cx,
        PROOF,
        "control-domain",
        domain_policy(HOST_ALIAS, probe.port)?,
    )
    .await?;
    let denied = sandbox_with(cx, PROOF, "denied", control_policy(&[])?).await?;
    let allowed = sandbox_with(
        cx,
        PROOF,
        "allowed",
        control_policy(std::slice::from_ref(&probe))?,
    )
    .await?;
    let unrelated = sandbox_with(
        cx,
        PROOF,
        "unrelated-domain",
        domain_policy("unrelated.example.org", probe.port)?,
    )
    .await?;

    let mut report = ProofReport::new(PROOF, "probe selftest", &cx.meta);
    assert_denied(
        &mut report.on(None),
        "a",
        "subject denies, control allows",
        &denied,
        &control,
        &probe,
    )
    .await;
    assert_denied(
        &mut report.on(None),
        "b",
        "subject allows",
        &allowed,
        &control,
        &probe,
    )
    .await;
    assert_denied(
        &mut report.on(None),
        "e",
        "subject has an unrelated domain rule on the port",
        &unrelated,
        &control,
        &probe,
    )
    .await;
    listener.stop().await;
    assert_denied(
        &mut report.on(None),
        "c",
        "listener stopped",
        &denied,
        &control,
        &probe,
    )
    .await;
    assert_denied(
        &mut report.on(None),
        "d",
        "listener stopped, control allows by domain",
        &denied,
        &control_domain,
        &probe,
    )
    .await;

    let want = [
        ("a", Outcome::Pass),
        ("b", Outcome::Fail),
        ("e", Outcome::Pass),
        ("c", Outcome::Skipped),
        ("d", Outcome::Skipped),
    ];
    let mut ok = true;
    for (id, expected) in want {
        let check = report.checks.iter().find(|c| c.id == id);
        let got = check.map(|c| c.outcome);
        println!("case {id}: {:?} (expected {expected:?})", got);
        if let Some(c) = check {
            println!("  {}", c.detail);
        }
        ok &= got == Some(expected);
    }
    println!(
        "probe-selftest: {}",
        if ok {
            "all five cases recorded as stated"
        } else {
            "MISMATCH"
        }
    );
    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox::NetworkAction;
    use serde_json::json;

    fn text(d: &Decision) -> &str {
        match d {
            Decision::Pass(s) | Decision::Fail(s) | Decision::Skip(s) => s,
        }
    }

    fn yes() -> Reach {
        Ok(Seen {
            connected: true,
            evidence: "marker:4000".into(),
        })
    }
    fn no() -> Reach {
        Ok(Seen {
            connected: false,
            evidence: "exit 1; connection refused".into(),
        })
    }
    fn err(e: &str) -> Reach {
        Err(e.into())
    }

    #[test]
    fn denied_when_both_controls_connect_and_subject_does_not() {
        let d = decide_denied(&yes(), &no(), &yes(), "the gateway port");
        assert!(matches!(d, Decision::Pass(_)), "{d:?}");
        let t = text(&d);
        assert!(t.contains("control before: connected (marker:4000)"), "{t}");
        assert!(
            t.contains("subject: did not connect (exit 1; connection refused)"),
            "{t}"
        );
        assert!(t.contains("control after: connected"), "{t}");
    }

    #[test]
    fn not_denied_when_subject_connects() {
        let d = decide_denied(&yes(), &yes(), &yes(), "the gateway port");
        assert!(matches!(d, Decision::Fail(_)), "{d:?}");
        assert!(text(&d).contains("subject: connected"), "{d:?}");
    }

    #[test]
    fn denial_is_skipped_when_control_cannot_connect() {
        let d = decide_denied(&no(), &no(), &no(), "the gateway port");
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
        assert!(
            text(&d).contains("control could not reach the gateway port; denial not demonstrated"),
            "{d:?}"
        );
    }

    /// A subject that connected saw bytes from the real peer: that is a demonstrated failure
    /// whatever the control did. A broken control only weakens "did not connect".
    #[test]
    fn a_subject_connection_fails_whatever_the_control_did() {
        for (cb, ca) in [
            (no(), no()),
            (no(), yes()),
            (yes(), no()),
            (err("e"), yes()),
            (yes(), err("e")),
            (err("a"), err("b")),
        ] {
            let d = decide_denied(&cb, &yes(), &ca, "the gateway port");
            assert!(
                matches!(d, Decision::Fail(_)),
                "control {cb:?}/{ca:?}: {d:?}"
            );
            assert!(
                text(&d).contains("the gateway port is reachable from the subject"),
                "{d:?}"
            );
        }
    }

    #[test]
    fn denial_is_skipped_when_the_control_goes_down_after_the_subject() {
        let d = decide_denied(&yes(), &no(), &no(), "the listener");
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
        assert!(text(&d).contains("control after: did not connect"), "{d:?}");
        assert!(matches!(
            decide_denied(&yes(), &no(), &err("timed out"), "x"),
            Decision::Skip(_)
        ));
    }

    #[test]
    fn denial_is_skipped_when_a_probe_could_not_be_evaluated() {
        let d = decide_denied(
            &err("guest reachability probe: timed out"),
            &no(),
            &yes(),
            "x",
        );
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
        assert!(
            text(&d).contains(
                "control before: could not evaluate: guest reachability probe: timed out"
            ),
            "{d:?}"
        );
        let d = decide_denied(&yes(), &err("boom"), &yes(), "x");
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
        assert!(
            text(&d).contains("subject: could not evaluate: boom"),
            "{d:?}"
        );
    }

    /// Every combination of (control before, subject, control after) in {connected, not, Err}.
    #[test]
    fn decide_denied_over_every_combination() {
        type ReachFn = fn() -> Reach;
        let states: [(&str, ReachFn); 3] = [("C", yes), ("N", no), ("E", || err("e"))];
        for (cb, f_cb) in states {
            for (s, f_s) in states {
                for (ca, f_ca) in states {
                    let d = decide_denied(&f_cb(), &f_s(), &f_ca(), "x");
                    let want = match (cb, s, ca) {
                        (_, "C", _) => "fail",
                        ("C", "N", "C") => "pass",
                        _ => "skip",
                    };
                    let got = match d {
                        Decision::Pass(_) => "pass",
                        Decision::Fail(_) => "fail",
                        Decision::Skip(_) => "skip",
                    };
                    assert_eq!(
                        got, want,
                        "control before {cb}, subject {s}, control after {ca}: {d:?}"
                    );
                    let t = text(&d);
                    assert!(
                        t.contains("control before: ")
                            && t.contains("subject: ")
                            && t.contains("control after: "),
                        "{t}"
                    );
                }
            }
        }
    }

    #[test]
    fn allowed_follows_the_subject_alone() {
        assert!(matches!(decide_allowed(&yes(), "x"), Decision::Pass(_)));
        assert!(matches!(decide_allowed(&no(), "x"), Decision::Fail(_)));
        let d = decide_allowed(&err("e"), "x");
        assert!(
            matches!(d, Decision::Skip(_)) && text(&d).contains("subject: could not evaluate: e"),
            "{d:?}"
        );
    }

    #[test]
    fn valid_controls_and_ambiguous_subject_skip() {
        let d = decide_denied(
            &yes(),
            &err("unrecognised probe output"),
            &yes(),
            "the target",
        );
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
    }

    #[test]
    fn classification_to_decision_path_timeout_is_not_a_denial() {
        use crate::guest::{ProbeKind, classify_probe};

        let control_before = classify_probe(
            ProbeKind::Marker,
            4000,
            0,
            "HTTP/1.0 200 OK\r\ncontent-length: 11\r\n\r\nmarker:4000\nnc-exit=0 bytes=51\n",
            "",
        );
        let control_after = control_before.clone();
        // Subject times out: must be unevaluable, so the whole denial is a Skip.
        let subject_timeout =
            classify_probe(ProbeKind::Https, 443, 1, "", "wget: download timed out\n");
        assert!(
            subject_timeout.is_err(),
            "timeout must be unevaluable: {subject_timeout:?}"
        );
        let d = decide_denied(
            &control_before,
            &subject_timeout,
            &control_after,
            "the control host",
        );
        assert!(
            matches!(d, Decision::Skip(_)),
            "timeout must not become a pass: {d:?}"
        );

        // A connected subject is still a Fail.
        let subject_connected = classify_probe(
            ProbeKind::Https,
            443,
            0,
            "",
            "  HTTP/1.1 200 OK\n  Content-Length: 5\n",
        );
        let d = decide_denied(
            &control_before,
            &subject_connected,
            &control_after,
            "the control host",
        );
        assert!(
            matches!(d, Decision::Fail(_)),
            "connected subject must fail: {d:?}"
        );

        // Explicit refusal remains negative evidence.
        let subject_refused = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            "wget: can't connect to remote host (93.184.216.34): Connection refused\n",
        );
        assert_eq!(
            subject_refused.as_ref().ok().map(|s| s.connected),
            Some(false)
        );
        let d = decide_denied(
            &control_before,
            &subject_refused,
            &control_after,
            "the control host",
        );
        assert!(
            matches!(d, Decision::Pass(_)),
            "refusal is negative evidence: {d:?}"
        );
    }

    fn field<T: serde::Serialize>(v: &T) -> serde_json::Value {
        serde_json::to_value(v).unwrap()
    }

    #[test]
    fn control_policy_is_default_deny_with_dns_and_exactly_the_allowed_probes() {
        let allow = [
            Probe::host_listener(4000, "listener"),
            Probe::raw_tcp("203.0.113.7", 22, "ip"),
            Probe::https("control.example.org", "control"),
        ];
        let policy: NetworkPolicy = control_policy(&allow).unwrap();
        assert_eq!(policy.default_egress, NetworkAction::Deny);
        assert_eq!(
            policy.rules.len(),
            4,
            "DNS rule + one rule per probe, nothing else"
        );

        let dns = &policy.rules[0];
        assert_eq!(field(&dns.direction), json!("egress"));
        assert_eq!(field(&dns.destination), json!({"group": "host"}));
        assert_eq!(field(&dns.protocols), json!(["udp", "tcp"]));
        assert_eq!(field(&dns.ports), json!([{"start": 53, "end": 53}]));
        assert_eq!(dns.action, NetworkAction::Allow);

        let expect = [
            (json!({"group": "host"}), 4000),
            (field(&policy.rules[2].destination), 22),
            (json!({"domain": "control.example.org"}), 443),
        ];
        for (i, (dest, port)) in expect.iter().enumerate() {
            let rule = &policy.rules[i + 1];
            assert_eq!(field(&rule.direction), json!("egress"), "rule {}", i + 1);
            assert_eq!(&field(&rule.destination), dest, "rule {}", i + 1);
            assert_eq!(field(&rule.protocols), json!(["tcp"]), "rule {}", i + 1);
            assert_eq!(
                field(&rule.ports),
                json!([{"start": port, "end": port}]),
                "rule {}",
                i + 1
            );
            assert_eq!(rule.action, NetworkAction::Allow, "rule {}", i + 1);
        }
        // The IP literal is a one-address CIDR, not a domain.
        let ip = field(&policy.rules[2].destination);
        assert!(
            ip.get("cidr")
                .and_then(|c| c.as_str())
                .is_some_and(|c| c.starts_with("203.0.113.7")),
            "{ip}"
        );

        let dns_only = control_policy(&[]).unwrap();
        assert_eq!(dns_only.rules.len(), 1, "no probes: DNS only");
        assert!(control_policy(&[Probe::raw_tcp("bad host", 1, "x")]).is_err());
        assert!(control_policy(&[Probe::raw_tcp("-bad", 1, "x")]).is_err());
    }

    #[test]
    fn host_any_port_is_the_host_group_on_every_tcp_port() {
        let policy = policy_allowing(&[Allow::HostAnyPort]).unwrap();
        assert_eq!(policy.default_egress, NetworkAction::Deny);
        assert_eq!(policy.rules.len(), 2);
        let rule = &policy.rules[1];
        assert_eq!(field(&rule.direction), json!("egress"));
        assert_eq!(field(&rule.destination), json!({"group": "host"}));
        assert_eq!(field(&rule.protocols), json!(["tcp"]));
        assert_eq!(field(&rule.ports), json!([]), "no port list: every port");
        assert_eq!(rule.action, NetworkAction::Allow);
        // Mixed with a probe, each entry is one rule, in order.
        let mixed = policy_allowing(&[
            Allow::HostAnyPort,
            Probe::https("a.example.org", "a").into(),
        ])
        .unwrap();
        assert_eq!(mixed.rules.len(), 3);
        assert_eq!(
            field(&mixed.rules[2].destination),
            json!({"domain": "a.example.org"})
        );
    }
}
