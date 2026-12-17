//! Paired-control probing: a denial is only claimed when a control sandbox, whose policy allows the
//! same destination, shows the probe itself works.

#![allow(dead_code)]

use std::net::IpAddr;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use microsandbox::{NetworkPolicy, Sandbox};

use crate::fixtures::Fixtures;
use crate::guest;
use crate::harness::{Outcome, ProofReport, Scope};
use crate::host::{self, PULL_LIMIT, ProofCx, timed};
use crate::listener::{Listener, ok_marker};

/// The name a guest uses for the host machine.
const HOST_ALIAS: &str = "host.microsandbox.internal";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub host: String,
    pub port: u16,
    pub label: String,
}

/// What a probe from one sandbox found: connected, did not connect, or could not be made.
pub type Reach = std::result::Result<bool, String>;

/// What to record for a check, decided from the probe results alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Pass(String),
    Fail(String),
    Skip(String),
}

fn describe(r: &Reach) -> String {
    match r {
        Ok(true) => "connected".to_string(),
        Ok(false) => "did not connect".to_string(),
        Err(e) => format!("error: {e}"),
    }
}

/// The outcome of "the subject cannot reach `label`", given a control that should. Only a control
/// that connected makes a failed subject probe mean anything. The detail always states both results.
pub fn decide_denied(control: &Reach, subject: &Reach, label: &str) -> Decision {
    let both = format!("control: {}; subject: {}", describe(control), describe(subject));
    match (control, subject) {
        (Err(_), _) => Decision::Skip(format!(
            "control could not run the probe for {label}; denial not demonstrated ({both})"
        )),
        (Ok(false), _) => {
            Decision::Skip(format!("control could not reach {label}; denial not demonstrated ({both})"))
        }
        (Ok(true), Err(_)) => Decision::Skip(format!(
            "the subject's probe for {label} could not be made; denial not demonstrated ({both})"
        )),
        (Ok(true), Ok(false)) => Decision::Pass(format!("{label} is denied to the subject ({both})")),
        (Ok(true), Ok(true)) => Decision::Fail(format!("{label} is reachable from the subject ({both})")),
    }
}

/// The outcome of "the subject can reach `label`".
pub fn decide_allowed(subject: &Reach, label: &str) -> Decision {
    let detail = format!("subject: {}", describe(subject));
    match subject {
        Ok(true) => Decision::Pass(format!("{label} is reachable from the subject ({detail})")),
        Ok(false) => Decision::Fail(format!("{label} is not reachable from the subject ({detail})")),
        Err(_) => Decision::Skip(format!("the probe for {label} could not be made ({detail})")),
    }
}

fn record(scope: &mut Scope<'_>, id: &str, claim: &str, d: Decision) {
    match d {
        Decision::Pass(detail) => scope.require(id, claim, true, detail),
        Decision::Fail(detail) => scope.require(id, claim, false, detail),
        Decision::Skip(why) => scope.skip(id, claim, why),
    }
}

async fn reach(sb: &Sandbox, probe: &Probe) -> Reach {
    guest::tcp_open(sb, &probe.host, probe.port).await.map_err(|e| format!("{e:#}"))
}

/// Claim that `subject` cannot connect to `probe`, demonstrated against `control`, whose policy
/// allows it. A control that cannot connect makes the check `Skipped`, never a pass.
pub async fn assert_denied(
    scope: &mut Scope<'_>,
    id: &str,
    claim: &str,
    subject: &Sandbox,
    control: &Sandbox,
    probe: &Probe,
) {
    let control_result = reach(control, probe).await;
    let subject_result = reach(subject, probe).await;
    record(scope, id, claim, decide_denied(&control_result, &subject_result, &probe.label));
}

/// Claim that `subject` can connect to `probe`.
pub async fn assert_allowed(scope: &mut Scope<'_>, id: &str, claim: &str, subject: &Sandbox, probe: &Probe) {
    let result = reach(subject, probe).await;
    record(scope, id, claim, decide_allowed(&result, &probe.label));
}

/// The policy of a control sandbox: default deny, gateway DNS, and exactly `allow`. The host alias
/// is allowed as the `host` group, an IP literal as that IP, anything else by domain name.
pub fn control_policy(allow: &[Probe]) -> Result<NetworkPolicy> {
    let mut builder = NetworkPolicy::builder().default_deny().egress(|e| e.udp().tcp().port(53).allow_host());
    for probe in allow {
        let host = probe.host.as_str();
        let clean = !host.is_empty()
            && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
        if !clean {
            bail!("probe host {host:?} has characters a policy rule will not take");
        }
        let port = probe.port;
        builder = if host.eq_ignore_ascii_case(HOST_ALIAS) {
            builder.egress(|e| e.tcp().port(port).allow_host())
        } else if host.parse::<IpAddr>().is_ok() {
            builder.egress(|e| e.tcp().port(port).allow().ip(host))
        } else {
            builder.egress(|e| e.tcp().port(port).allow().domain(host))
        };
    }
    builder.build().map_err(|e| anyhow!("{e}"))
}

/// A sandbox of this proof (role `role`) with exactly `policy`.
async fn sandbox_with(cx: &ProofCx, proof: &str, role: &str, policy: NetworkPolicy) -> Result<Sandbox> {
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

/// A control sandbox: default deny + DNS + exactly `allow`. `Err` (including a home that is not
/// isolated) should become a skip of whatever needed the control.
pub async fn control_sandbox(cx: &ProofCx, proof: &str, allow: &[Probe]) -> Result<Sandbox> {
    sandbox_with(cx, proof, "control", control_policy(allow)?).await
}

//--------------------------------------------------------------------------------------------------
// probe-selftest
//--------------------------------------------------------------------------------------------------

/// Hidden `probe-selftest`, for a KVM host. Runs `assert_denied` three ways against one host
/// listener and prints what was recorded:
/// (a) subject denies it, control allows it -> Pass; (b) subject allows it -> Fail;
/// (c) listener stopped before probing -> Skipped. Exit 0 only if all three are as stated.
pub async fn selftest() -> Result<i32> {
    let pre = host::preflight();
    if !pre.problems.is_empty() {
        eprintln!("probe-selftest needs a host that can run microVMs: {}", pre.problems.join("; "));
        return Ok(2);
    }
    let out_base = Path::new(env!("CARGO_MANIFEST_DIR")).join("out");
    let cx = host::make_cx(&out_base, Fixtures::none(), false).await?;
    let image = host::prepare_family(&cx, "alpine").await?;
    let cx = cx.for_family("alpine", &image);
    let result = selftest_cases(&cx).await;
    if let Err(e) = host::cleanup_run(&cx.meta.run_id).await {
        eprintln!("cleanup failed: {e:#}");
    }
    result
}

async fn selftest_cases(cx: &ProofCx) -> Result<i32> {
    const PROOF: &str = "P0-0";
    let listener = Listener::start(IpAddr::from([127, 0, 0, 1]), ok_marker).await?;
    let probe = Probe { host: HOST_ALIAS.to_string(), port: listener.port, label: "the selftest listener".into() };
    let control = control_sandbox(cx, PROOF, std::slice::from_ref(&probe)).await?;
    let denied = sandbox_with(cx, PROOF, "denied", control_policy(&[])?).await?;
    let allowed = sandbox_with(cx, PROOF, "allowed", control_policy(std::slice::from_ref(&probe))?).await?;

    let mut report = ProofReport::new(PROOF, "probe selftest", &cx.meta);
    assert_denied(&mut report.on(None), "a", "subject denies, control allows", &denied, &control, &probe).await;
    assert_denied(&mut report.on(None), "b", "subject allows", &allowed, &control, &probe).await;
    listener.stop().await;
    assert_denied(&mut report.on(None), "c", "listener stopped", &denied, &control, &probe).await;

    let want = [("a", Outcome::Pass), ("b", Outcome::Fail), ("c", Outcome::Skipped)];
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
    println!("probe-selftest: {}", if ok { "all three cases recorded as stated" } else { "MISMATCH" });
    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(d: &Decision) -> &str {
        match d {
            Decision::Pass(s) | Decision::Fail(s) | Decision::Skip(s) => s,
        }
    }

    #[test]
    fn denied_when_control_connects_and_subject_does_not() {
        let d = decide_denied(&Ok(true), &Ok(false), "the gateway port");
        assert!(matches!(d, Decision::Pass(_)), "{d:?}");
        assert!(text(&d).contains("control: connected") && text(&d).contains("subject: did not connect"), "{d:?}");
    }

    #[test]
    fn not_denied_when_subject_connects() {
        let d = decide_denied(&Ok(true), &Ok(true), "the gateway port");
        assert!(matches!(d, Decision::Fail(_)), "{d:?}");
        assert!(text(&d).contains("control: connected") && text(&d).contains("subject: connected"), "{d:?}");
    }

    #[test]
    fn denial_is_skipped_when_control_cannot_connect() {
        let d = decide_denied(&Ok(false), &Ok(false), "the gateway port");
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
        assert!(text(&d).contains("control could not reach the gateway port; denial not demonstrated"), "{d:?}");
        assert!(text(&d).contains("control: did not connect") && text(&d).contains("subject: did not connect"), "{d:?}");
        // Even if the subject somehow connected, a broken control demonstrates nothing.
        assert!(matches!(decide_denied(&Ok(false), &Ok(true), "x"), Decision::Skip(_)));
    }

    #[test]
    fn denial_is_skipped_when_a_probe_could_not_be_made() {
        let d = decide_denied(&Err("guest tcp probe: timed out".into()), &Ok(false), "x");
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
        assert!(text(&d).contains("control: error: guest tcp probe: timed out"), "{d:?}");
        let d = decide_denied(&Ok(true), &Err("boom".into()), "x");
        assert!(matches!(d, Decision::Skip(_)), "{d:?}");
        assert!(text(&d).contains("control: connected") && text(&d).contains("subject: error: boom"), "{d:?}");
    }

    #[test]
    fn control_policy_is_default_deny_with_dns_and_exactly_the_allowed_probes() {
        use microsandbox::NetworkPolicy;
        let allow = [
            Probe { host: "host.microsandbox.internal".into(), port: 4000, label: "listener".into() },
            Probe { host: "203.0.113.7".into(), port: 443, label: "ip".into() },
            Probe { host: "control.example.org".into(), port: 443, label: "control".into() },
        ];
        let policy: NetworkPolicy = control_policy(&allow).unwrap();
        let dbg = format!("{policy:?}");
        assert!(dbg.contains("default_egress: Deny"), "{dbg}");
        // DNS rule + one rule per probe, nothing else.
        assert_eq!(policy.rules.len(), 4, "{dbg}");
        assert!(dbg.contains("203.0.113.7") && dbg.contains("control.example.org"), "{dbg}");
        assert_eq!(control_policy(&[]).unwrap().rules.len(), 1, "no probes: DNS only");
        assert!(control_policy(&[Probe { host: "bad host".into(), port: 1, label: "x".into() }]).is_err());
    }

    #[test]
    fn allowed_follows_the_subject_alone() {
        assert!(matches!(decide_allowed(&Ok(true), "x"), Decision::Pass(_)));
        assert!(matches!(decide_allowed(&Ok(false), "x"), Decision::Fail(_)));
        let d = decide_allowed(&Err("e".into()), "x");
        assert!(matches!(d, Decision::Skip(_)) && text(&d).contains("subject: error: e"), "{d:?}");
    }
}
