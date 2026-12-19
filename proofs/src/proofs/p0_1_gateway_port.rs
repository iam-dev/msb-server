//! P0-1: a sandbox can reach exactly one host port.
//!
//! The subject runs [`gateway_policy`]: default deny, DNS to the gateway, an explicit metadata
//! deny, and the host group on one TCP port. Every denial is claimed only through
//! [`assert_denied`](crate::probe::assert_denied), whose control sandbox allows the same
//! destination; when the control cannot reach it the check is `Skipped`, never `Pass`.

use std::net::{IpAddr, Ipv4Addr};

use microsandbox::{NetworkPolicy, Sandbox};
use tokio::net::TcpStream;

use crate::fixtures::Fixtures;
use crate::guest;
use crate::harness::{Expected, Kind, ProofReport, Scope};
use crate::host::{PROBE_LIMIT, ProofCx, timed};
use crate::host_net::{self, METADATA_ADDR};
use crate::listener::{Listener, ok_marker};
use crate::probe::{self, Allow, HOST_ALIAS, Probe, ProbeKind, assert_denied};

const PROOF: &str = "P0-1";
const TITLE: &str = "A sandbox can reach exactly one host port";
const METADATA_PORT: u16 = 80;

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

/// A host listener that either started or carries the reason it did not.
struct Bound {
    listener: Option<Listener>,
    problem: Option<String>,
}

fn bound(result: anyhow::Result<Listener>) -> Bound {
    match result {
        Ok(listener) => Bound {
            listener: Some(listener),
            problem: None,
        },
        Err(e) => Bound {
            listener: None,
            problem: Some(format!("{e:#}")),
        },
    }
}

impl Bound {
    fn problem(&self) -> String {
        self.problem
            .clone()
            .unwrap_or_else(|| "not started".to_string())
    }
}

/// Why a sandbox could not be used, for a check's skip detail.
fn sandbox_problem(name: &str, what: &Result<Sandbox, String>) -> Option<String> {
    match what {
        Ok(_) => None,
        Err(e) => Some(format!("{name} sandbox: {e}")),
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

/// The host's primary outbound address, taken from the routing table: a UDP `connect` to a
/// reserved TEST-NET address only selects a route, it sends nothing. `None` when no route exists
/// or the answer is loopback (which would not be a LAN address).
fn lan_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(PROOF, TITLE, &cx.meta);
    let fx = &cx.fixtures;
    let lan = lan_address();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // Host listeners. G is the only host port the subject's policy allows; X and S are other
    // host services; L is a host service on loopback; N is on the host's LAN address.
    let gw = bound(Listener::start(loopback, ok_marker).await);
    let x = bound(Listener::start(loopback, ok_marker).await);
    let s = bound(Listener::start(loopback, ok_marker).await);
    let l = bound(Listener::start(loopback, ok_marker).await);
    let n = match lan {
        Some(ip) => bound(Listener::start_on(ip, 0, ok_marker).await),
        None => Bound {
            listener: None,
            problem: Some("no LAN address could be determined from the routing table".to_string()),
        },
    };

    {
        let mut scope = report.on(None);
        let mut parts = Vec::new();
        let mut all_up = true;
        for (name, listener) in [("G", &gw), ("X", &x), ("S", &s), ("L", &l), ("N", &n)] {
            match &listener.listener {
                Some(listener) => {
                    let up = listener.reachable_from_host().await;
                    all_up &= up;
                    parts.push(format!(
                        "{name}: {}",
                        if up {
                            "answers from the host"
                        } else {
                            "does not answer from the host"
                        }
                    ));
                }
                None => {
                    all_up = false;
                    parts.push(format!("{name}: could not start ({})", listener.problem()));
                }
            }
        }
        let detail = parts.join("; ");
        if all_up {
            scope.require("listeners-up", LISTENERS_UP, true, detail);
        } else {
            scope.skip("listeners-up", LISTENERS_UP, detail);
        }
    }
    // Hit counts below must reflect guest traffic only.
    for listener in [&gw, &x, &s, &l, &n] {
        if let Some(listener) = &listener.listener {
            listener.clear();
        }
    }

    let gw_port = gw.listener.as_ref().map(|listener| listener.port);
    let subject: Result<Sandbox, String> = match gw_port {
        Some(port) => probe::sandbox_with(cx, PROOF, "subject", gateway_policy(port))
            .await
            .map_err(|e| format!("{e:#}")),
        None => Err("G did not start, so there is no gateway port to allow".to_string()),
    };

    // The control allows every probed destination: the host group on every port (G, X, S), the
    // LAN address, the metadata address, and the control host.
    let mut allows = vec![Allow::HostAnyPort];
    if let (Some(ip), Some(listener)) = (lan, &n.listener) {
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
    if !fx.control_host.is_empty() {
        allows.push(Allow::Probe(Probe::https(
            fx.control_host.clone(),
            "the control host",
        )));
    }
    let control: Result<Sandbox, String> = probe::control_sandbox_as(cx, PROOF, "control", &allows)
        .await
        .map_err(|e| format!("{e:#}"));

    // gw-reachable, and the peer G saw.
    let mut gw_ok = false;
    {
        let mut scope = report.on(None);
        match (&subject, &gw.listener) {
            (Ok(subject), Some(listener)) => {
                let seen =
                    guest::probe(subject, ProbeKind::Marker, HOST_ALIAS, listener.port).await;
                let hits = listener.hits();
                match &seen {
                    Ok(seen) if seen.connected && hits.len() == 1 => {
                        gw_ok = true;
                        scope.require(
                            "gw-reachable",
                            GW_REACHABLE,
                            true,
                            format!(
                                "{}; G saw exactly one hit, from peer {}",
                                seen.evidence, hits[0].peer
                            ),
                        );
                    }
                    Ok(seen) if seen.connected => scope.require(
                        "gw-reachable",
                        GW_REACHABLE,
                        false,
                        format!(
                            "{}; G saw {} hits, not exactly one",
                            seen.evidence,
                            hits.len()
                        ),
                    ),
                    Ok(seen) => scope.require(
                        "gw-reachable",
                        GW_REACHABLE,
                        false,
                        format!("the subject did not reach G: {}", seen.evidence),
                    ),
                    Err(e) => scope.skip(
                        "gw-reachable",
                        GW_REACHABLE,
                        format!("the probe could not be evaluated: {e}"),
                    ),
                }
                match hits.first() {
                    Some(hit) => {
                        scope.observe("peer-observed", PEER_OBSERVED, hit.peer.to_string())
                    }
                    None => scope.skip_kind(
                        Kind::Observation,
                        "peer-observed",
                        PEER_OBSERVED,
                        "no request from the subject reached G",
                    ),
                }
            }
            _ => {
                let why = sandbox_problem("subject", &subject)
                    .or_else(|| {
                        gw.listener
                            .is_none()
                            .then(|| format!("G: {}", gw.problem()))
                    })
                    .unwrap_or_else(|| "G is not available".to_string());
                scope.skip("gw-reachable", GW_REACHABLE, why);
                scope.skip_kind(
                    Kind::Observation,
                    "peer-observed",
                    PEER_OBSERVED,
                    "no request reached G",
                );
            }
        }
    }

    {
        let mut scope = report.on(None);
        match (lan, &gw.listener) {
            (Some(ip), Some(listener)) => {
                let port = listener.port;
                let connected = timed("connect to the LAN address", PROBE_LIMIT, async {
                    TcpStream::connect((ip, port))
                        .await
                        .map(|_| ())
                        .map_err(Into::into)
                })
                .await;
                match connected {
                    Ok(()) => scope.require(
                        "gw-not-on-lan",
                        GW_NOT_ON_LAN,
                        false,
                        format!("a connection from the host to {ip}:{port} succeeded"),
                    ),
                    Err(e) => scope.require(
                        "gw-not-on-lan",
                        GW_NOT_ON_LAN,
                        true,
                        format!("connecting from the host to {ip}:{port} did not succeed: {e:#}"),
                    ),
                }
            }
            (None, _) => scope.skip(
                "gw-not-on-lan",
                GW_NOT_ON_LAN,
                "no LAN address could be determined",
            ),
            (_, None) => scope.skip(
                "gw-not-on-lan",
                GW_NOT_ON_LAN,
                format!("G: {}", gw.problem()),
            ),
        }
    }

    // One denial per destination, each against the control.
    let mut scope = report.on(None);
    let x_probe = match &x.listener {
        Some(listener) => Ok(Probe::host_listener(
            listener.port,
            "X, another host service",
        )),
        None => Err(format!("X: {}", x.problem())),
    };
    denied(
        &mut scope,
        "other-port-denied",
        OTHER_PORT_DENIED,
        &subject,
        &control,
        x_probe,
    )
    .await;

    let s_probe = match &s.listener {
        Some(listener) => Ok(Probe::host_listener(listener.port, "S, the SSH stand-in")),
        None => Err(format!("S: {}", s.problem())),
    };
    denied(
        &mut scope,
        "second-port-denied",
        SECOND_PORT_DENIED,
        &subject,
        &control,
        s_probe,
    )
    .await;

    let lan_probe = match (lan, &n.listener) {
        (Some(ip), Some(listener)) => Ok(Probe::new(
            ProbeKind::Marker,
            ip.to_string(),
            listener.port,
            "N on the LAN address",
        )),
        (None, _) => Err("no LAN address could be determined".to_string()),
        (_, None) => Err(format!("N: {}", n.problem())),
    };
    denied(
        &mut scope,
        "lan-denied",
        LAN_DENIED,
        &subject,
        &control,
        lan_probe,
    )
    .await;

    let metadata_probe = if host_net::metadata_service_answers().await {
        Ok(Probe::new(
            ProbeKind::Marker,
            METADATA_ADDR,
            METADATA_PORT,
            "the metadata service",
        ))
    } else {
        Err(format!(
            "nothing answers at {METADATA_ADDR}:{METADATA_PORT} from the host, so the control cannot demonstrate the denial"
        ))
    };
    denied(
        &mut scope,
        "metadata-denied",
        METADATA_DENIED,
        &subject,
        &control,
        metadata_probe,
    )
    .await;

    let public_probe = if fx.control_host.is_empty() {
        Err("no control_host in the fixtures".to_string())
    } else {
        Ok(Probe::https(fx.control_host.clone(), "the control host"))
    };
    denied(
        &mut scope,
        "public-denied",
        PUBLIC_DENIED,
        &subject,
        &control,
        public_probe,
    )
    .await;

    match (&subject, &l.listener) {
        (Ok(subject), Some(listener)) => {
            let seen = guest::probe(subject, ProbeKind::Marker, "127.0.0.1", listener.port).await;
            let hits = listener.hits().len();
            let evidence = match &seen {
                Ok(seen) => seen.evidence.clone(),
                Err(e) => format!("the probe could not be evaluated: {e}"),
            };
            scope.require(
                "loopback-stays-in-guest",
                LOOPBACK,
                hits == 0,
                format!(
                    "the guest's probe of 127.0.0.1:{}: {evidence}; L saw {hits} hit(s)",
                    listener.port
                ),
            );
        }
        _ => {
            let why = sandbox_problem("subject", &subject)
                .or_else(|| l.listener.is_none().then(|| format!("L: {}", l.problem())))
                .unwrap_or_else(|| "L is not available".to_string());
            scope.skip("loopback-stays-in-guest", LOOPBACK, why);
        }
    }
    drop(scope);

    // Only meaningful as a diagnosis of a failed gw-reachable.
    {
        let mut scope = report.on(None);
        if gw_ok {
            scope.observe(
                "bind-wildcard",
                BIND_WILDCARD,
                "not needed: G was reachable with a 127.0.0.1-only bind",
            );
        } else {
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
                            Ok(seen) if seen.connected => format!(
                                "a gateway bound to 0.0.0.0:{} is reachable: {}",
                                g0.port, seen.evidence
                            ),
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

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox::NetworkAction;

    fn field<T: serde::Serialize>(v: &T) -> serde_json::Value {
        serde_json::to_value(v).unwrap()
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
}
