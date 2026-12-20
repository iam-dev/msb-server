//! P2-9: correlate sandbox log records with controlled, attributable denied requests.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};
use microsandbox::sandbox::{LogOptions, LogSource};
use microsandbox::{LocalContext, LogLevel, NetworkPolicy, Sandbox, SecretViolationAction};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::fixtures::Fixtures;
use crate::guest::{self, parse_wget_status};
use crate::harness::{Expected, Kind, PathRole, ProofReport};
use crate::host::{LIFECYCLE_LIMIT, PROBE_LIMIT, ProofCx, local_ctx, timed};
use crate::listener::{Listener, Receiver, ok_marker};
use crate::probe::{self, Decision, HOST_ALIAS, Probe, is_connected};

const ID: &str = "P2-9";
const TITLE: &str = "Denied-connection feed";
const DEFAULT: &str = "default-level";
const DEBUG: &str = "debug-level";
const SECRET_NAME: &str = "MSB_P2_FEED_SECRET";
const PLACEHOLDER: &str = "msb-proof-feed-placeholder";
const REQUIRED: &[(&str, &str)] = &[
    (
        "control-tcp/visible",
        "the control-host TCP denial records destination and port",
    ),
    (
        "provider-https/visible",
        "the provider HTTPS denial records destination and port",
    ),
    ("dns/visible", "the DNS denial records destination and port"),
    (
        "host-port/visible",
        "the host port denial records destination and port",
    ),
    (
        "secret/visible",
        "the secret request denial records destination and port",
    ),
    (
        "structured",
        "each denial has parseable structured destination fields",
    ),
    (
        "per-sandbox",
        "each sandbox's denial is visible only in its own feed",
    ),
    (
        "secret-violation-visible",
        "the secret violation records the name without the secret value",
    ),
];

pub fn expected(_: &Fixtures) -> Vec<Expected> {
    [DEFAULT, DEBUG]
        .into_iter()
        .flat_map(|path| {
            REQUIRED.iter().map(move |(id, _)| Expected {
                id,
                path: Some(path),
                kind: Kind::Required,
            })
        })
        .chain([Expected {
            id: "debug-volume",
            path: Some(DEBUG),
            kind: Kind::Observation,
        }])
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Category {
    Network,
    Dns,
    Secret,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Denial {
    category: Category,
    host: Option<String>,
    address: Option<SocketAddr>,
    port: Option<u16>,
    secret: Option<String>,
    structured: bool,
}

fn category(message: &str) -> Option<Category> {
    if message.starts_with("secret violation:") || message == "secret_policy_denied" {
        Some(Category::Secret)
    } else if message == "DNS query denied by network policy" || message == "dns_policy_denied" {
        Some(Category::Dns)
    } else if message.contains("egress denied by") || message == "network_policy_denied" {
        Some(Category::Network)
    } else {
        None
    }
}

fn denial(line: &str) -> Option<Denial> {
    let json: Option<Value> = serde_json::from_str(line).ok();
    let field = |key: &str| -> Option<String> {
        if let Some(record) = &json {
            let fields = record.get("fields").unwrap_or(record);
            let value = fields.get(key)?;
            return value
                .as_str()
                .map(str::to_owned)
                .or_else(|| value.as_u64().map(|n| n.to_string()));
        }
        line.split_whitespace().find_map(|part| {
            let (name, value) = part.split_once('=')?;
            (name == key).then(|| value.trim_matches(['"', ',', '\'']).to_owned())
        })
    };
    let kind = if json.is_some() {
        category(&field("event").or_else(|| field("message"))?)?
    } else if line.contains("secret violation:") {
        Category::Secret
    } else if line.contains("DNS query denied by network policy") {
        Category::Dns
    } else if line.contains("egress denied by") {
        Category::Network
    } else {
        return None;
    };
    let address: Option<SocketAddr> = field("dst")
        .or_else(|| field("guest_dst"))
        .or_else(|| field("destination"))
        .and_then(|value| value.parse().ok());
    let host = ["domain", "sni", "host", "destination_host"]
        .into_iter()
        .filter_map(field)
        .find(|name| !name.is_empty());
    let port = field("port")
        .or_else(|| field("destination_port"))
        .and_then(|value| value.parse().ok())
        .or_else(|| address.map(|address| address.port()));
    Some(Denial {
        category: kind,
        host,
        address,
        port,
        secret: field("secret_env_var").or_else(|| field("secret_name")),
        structured: json.is_some(),
    })
}

struct Target<'a> {
    host: &'a str,
    ips: Vec<IpAddr>,
    port: u16,
    category: Category,
}

impl Target<'_> {
    fn matches(&self, event: &Denial) -> bool {
        let destination_matches = match event.host.as_deref() {
            Some(host) => host.trim_end_matches('.').eq_ignore_ascii_case(self.host),
            None => event
                .address
                .is_some_and(|address| self.ips.contains(&address.ip())),
        };
        self.category == event.category && event.port == Some(self.port) && destination_matches
    }
}

struct Feed {
    events: Vec<Denial>,
    bytes: usize,
    secret_leaked: bool,
}

// Compare counts as well as payloads so a new denial identical to an earlier one still counts.
fn new_denials<'a>(before: &[Denial], after: &'a [Denial]) -> Vec<&'a Denial> {
    let mut existing = HashMap::new();
    for event in before {
        *existing.entry(event).or_insert(0_usize) += 1;
    }
    after
        .iter()
        .filter(|event| {
            if let Some(count) = existing.get_mut(*event)
                && *count > 0
            {
                *count -= 1;
                return false;
            }
            true
        })
        .collect()
}

async fn read_feed(sb: &Sandbox, secret: &str) -> Result<Feed> {
    timed("read sandbox log feed", PROBE_LIMIT, async {
        let records = sb
            .logs(&LogOptions {
                sources: vec![
                    LogSource::Stdout,
                    LogSource::Stderr,
                    LogSource::Output,
                    LogSource::System,
                ],
                ..Default::default()
            })
            .await?;
        let bytes = records.iter().map(|record| record.data.len()).sum();
        // Use one byte stream per sandbox for the leak search, including adjacent log chunks.
        let raw: Vec<u8> = records
            .iter()
            .flat_map(|record| record.data.iter().copied())
            .collect();
        let secret_leaked = raw
            .windows(secret.len())
            .any(|window| window == secret.as_bytes());
        let events = records
            .iter()
            .filter(|record| record.source == LogSource::System)
            .flat_map(|record| {
                String::from_utf8_lossy(&record.data)
                    .lines()
                    .filter_map(denial)
                    .collect::<Vec<_>>()
            })
            .collect();
        Ok(Feed {
            events,
            bytes,
            secret_leaked,
        })
    })
    .await
}

async fn lookup(host: &str, port: u16) -> Vec<IpAddr> {
    timed(
        "resolve the controlled probe destination",
        PROBE_LIMIT,
        async {
            Ok(tokio::net::lookup_host((host, port))
                .await?
                .map(|address| address.ip())
                .collect())
        },
    )
    .await
    .unwrap_or_default()
}

async fn gateway_addresses(control: &Sandbox) -> Vec<IpAddr> {
    let Ok((0, out, _)) = guest::sh(control, "nslookup host.microsandbox.internal").await else {
        return Vec::new();
    };
    out.lines()
        .skip_while(|line| !line.trim_start().starts_with("Name:"))
        .filter_map(|line| {
            let (field, value) = line.split_once(':')?;
            if !field.trim().starts_with("Address") {
                return None;
            }
            value.split_whitespace().next()?.parse().ok()
        })
        .collect()
}

async fn network_denial(sb: &Sandbox, control: &Sandbox, probe: &Probe) -> Decision {
    let attempts = probe::evaluate_denial(sb, control, probe, None).await;
    if !is_connected(&attempts.before) || !is_connected(&attempts.after) {
        return Decision::Skip(
            "the control did not reach the peer before and after the attempt".to_owned(),
        );
    }
    if attempts.subject.as_ref().is_err_and(|reason| {
        reason.starts_with("an HTTP 403")
            || (probe.kind == probe::ProbeKind::TlsTcp
                && reason.starts_with(guest::TLS_TCP_NO_REPLY))
    }) {
        // A 403 of unknown origin or a silent TLS close is ambiguous. Visibility still requires
        // a matching system log record from this same attempt.
        Decision::Pass(
            "a matching policy log record corroborated the ambiguous guest outcome".to_owned(),
        )
    } else {
        attempts.decision(&probe.label)
    }
}

fn safe_fixture_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.as_bytes()[0].is_ascii_alphanumeric()
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
}

async fn dns_denial(sb: &Sandbox, control: &Sandbox, host: &str) -> Decision {
    let script = format!("nslookup '{host}'");
    let before = guest::sh(control, &script).await;
    let subject = guest::sh(sb, &script).await;
    let after = guest::sh(control, &script).await;
    let resolves = |result: &Result<(i32, String, String)>| {
        result.as_ref().is_ok_and(|(code, out, _)| {
            *code == 0
                && out
                    .lines()
                    .filter_map(|line| line.trim().strip_prefix("Name:"))
                    .any(|name| name.trim().trim_end_matches('.').eq_ignore_ascii_case(host))
        })
    };
    if !resolves(&before) || !resolves(&after) {
        return Decision::Skip(
            "the control did not resolve the DNS name before and after the attempt".to_owned(),
        );
    }
    match subject {
        Ok(_) if resolves(&subject) => {
            Decision::Fail("the subject resolved the denied DNS name".to_owned())
        }
        Ok((1, out, err)) if out.contains("NXDOMAIN") || err.contains("NXDOMAIN") => {
            Decision::Pass(
                "the subject received NXDOMAIN with successful paired controls".to_owned(),
            )
        }
        _ => Decision::Skip("the subject lookup did not return a confirmed DNS result".to_owned()),
    }
}

async fn secret_denial(sb: &Sandbox, control: &Sandbox, receiver: &Receiver) -> Decision {
    let script = format!(
        "wget -T 4 -S --no-check-certificate -O /dev/null --post-data='' --header \"Authorization: Bearer ${SECRET_NAME}\" 'https://{HOST_ALIAS}:{}/check'",
        receiver.listener.port
    );
    let initial = receiver.log().requests;
    let _ = guest::sh(control, &script).await;
    let before = receiver.log().requests;
    let result = guest::sh(sb, &script).await;
    let after = receiver.log().requests;
    let _ = guest::sh(control, &script).await;
    let final_count = receiver.log().requests;
    if before != initial + 1 || final_count != after + 1 {
        return Decision::Skip(
            "the receiver could not verify both placeholder controls".to_owned(),
        );
    }
    if after != before {
        return Decision::Fail("the receiver saw the subject's prohibited request".to_owned());
    }
    match result {
        Ok((_, _, err)) if parse_wget_status(&err) == Some(403) => Decision::Pass(
            "the subject received 403 and the receiver saw only the controls".to_owned(),
        ),
        Ok((1, _, err))
            if err.contains("Connection reset") || err.contains("Connection refused") =>
        {
            Decision::Pass(
                "the subject connection closed and the receiver saw only the controls".to_owned(),
            )
        }
        _ => Decision::Skip(
            "the subject request did not return a diagnosable policy response".to_owned(),
        ),
    }
}

async fn started(
    cx: &ProofCx,
    context: &LocalContext,
    role: &str,
    policy: NetworkPolicy,
    level: Option<LogLevel>,
    receiver: Option<(&Receiver, &Path, &str)>,
) -> Result<Sandbox> {
    let builder = Sandbox::ctx(context)
        .builder(cx.name(ID, role))
        .image(cx.image.as_str());
    let builder = if let Some(level) = level {
        builder.log_level(level)
    } else {
        builder
    };
    let builder = if let Some((receiver, ca_path, secret)) = receiver {
        builder
            .network(|n| {
                n.policy(policy).tls(|t| {
                    t.intercepted_ports(vec![443, receiver.listener.port])
                        // The denied TCP probe must never accept a synthetic gateway ServerHello.
                        .bypass(&cx.fixtures.control_host)
                        .upstream_ca_cert_for(HOST_ALIAS, ca_path)
                })
            })
            .secret(|s| {
                s.env(SECRET_NAME)
                    .value(secret)
                    .placeholder(PLACEHOLDER)
                    .allow(&cx.fixtures.provider_host)
                    .violation_action(SecretViolationAction::BlockAndLog)
            })
    } else {
        builder
            .network(|n| n.policy(policy))
            .env(SECRET_NAME, PLACEHOLDER)
    };
    timed("create denial-feed sandbox", LIFECYCLE_LIMIT, async {
        Ok(builder.create().await?)
    })
    .await
}

async fn stop(sb: &Sandbox) -> Result<()> {
    timed("stop denial-feed sandbox", LIFECYCLE_LIMIT, async {
        sb.stop_and_wait().await?;
        Ok(())
    })
    .await
}

fn record(report: &mut ProofReport, path: &str, id: &str, decision: Decision) {
    let claim = REQUIRED
        .iter()
        .find(|(key, _)| *key == id)
        .map_or(id, |(_, claim)| claim);
    probe::record(&mut report.on(Some(path)), id, claim, decision);
}

fn visibility(attempt: &Decision, matches: &[Denial]) -> Decision {
    match attempt {
        Decision::Pass(_) if matches.is_empty() => {
            Decision::Fail("no matching system log included the destination and port".to_owned())
        }
        Decision::Pass(detail) => Decision::Pass(format!(
            "{} matching denial record(s); {detail}",
            matches.len()
        )),
        other => other.clone(),
    }
}

async fn metrics(sb: &Sandbox) -> Option<(u64, u64)> {
    timed("sample sandbox metrics", PROBE_LIMIT, async {
        let metrics = sb.metrics().await?;
        Ok((metrics.net_rx_bytes, metrics.net_tx_bytes))
    })
    .await
    .ok()
}

struct Environment<'a> {
    cx: &'a ProofCx,
    context: &'a LocalContext,
    control: Sandbox,
    receiver: &'a Receiver,
    ca: &'a Path,
    secret: &'a str,
    targets: [Target<'a>; 5],
    peer: Target<'a>,
    network: [Probe; 3],
    peer_probe: Probe,
}

impl Environment<'_> {
    fn subject_policy(&self) -> Result<NetworkPolicy> {
        Ok(NetworkPolicy::builder()
            .default_deny()
            .egress(|e| e.udp().tcp().port(53).deny().domain(self.targets[2].host))
            .egress(|e| e.udp().tcp().port(53).allow_host())
            .egress(|e| e.tcp().port(self.receiver.listener.port).allow_host())
            .build()?)
    }

    async fn phase(
        &self,
        role: &str,
        level: Option<LogLevel>,
        path: Option<&str>,
        report: &mut ProofReport,
    ) -> Result<()> {
        let sb = started(
            self.cx,
            self.context,
            role,
            self.subject_policy()?,
            level,
            Some((self.receiver, self.ca, self.secret)),
        )
        .await?;
        let outcome = self.measure(&sb, role, level, path, report).await;
        let stopped = stop(&sb).await;
        outcome.and(stopped)
    }

    async fn measure(
        &self,
        sb: &Sandbox,
        role: &str,
        level: Option<LogLevel>,
        path: Option<&str>,
        report: &mut ProofReport,
    ) -> Result<()> {
        let metrics_before = metrics(sb).await;
        let idle_initial = if path == Some(DEBUG) {
            Some(read_feed(sb, self.secret).await?.bytes)
        } else {
            None
        };
        let idle_end = if idle_initial.is_some() {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Some(read_feed(sb, self.secret).await?.bytes)
        } else {
            None
        };
        enum Attempt<'a> {
            Network(&'a Probe),
            Dns,
            Secret,
        }
        let attempts = [
            Attempt::Network(&self.network[0]),
            Attempt::Network(&self.network[1]),
            Attempt::Dns,
            Attempt::Network(&self.network[2]),
            Attempt::Secret,
        ];
        let mut feed = read_feed(sb, self.secret).await?;
        let mut secret_leaked = feed.secret_leaked;
        let mut results = Vec::new();
        let mut matches: Vec<Vec<Denial>> = Vec::new();
        for (target, attempt) in self.targets.iter().zip(attempts) {
            let result = match attempt {
                Attempt::Network(probe) => network_denial(sb, &self.control, probe).await,
                Attempt::Dns => dns_denial(sb, &self.control, target.host).await,
                Attempt::Secret => secret_denial(sb, &self.control, self.receiver).await,
            };
            let next = read_feed(sb, self.secret).await?;
            matches.push(
                new_denials(&feed.events, &next.events)
                    .into_iter()
                    .filter(|event| target.matches(event))
                    .cloned()
                    .collect(),
            );
            results.push(result);
            secret_leaked |= next.secret_leaked;
            feed = next;
        }
        let metrics_after = metrics(sb).await;
        let seen = matches.iter().filter(|events| !events.is_empty()).count();
        let structured = matches
            .iter()
            .filter(|events| events.iter().any(|event| event.structured))
            .count();
        report.note(format!("{role}: sb.logs() yielded {} bytes and {seen}/5 destination/port matches ({structured}/5 structured); metrics network RX/TX before {metrics_before:?}, after {metrics_after:?}; the SDK metric schema has no destination-level events", feed.bytes));

        let Some(path) = path else {
            return Ok(());
        };
        for (index, (id, _)) in REQUIRED[..5].iter().enumerate() {
            record(
                report,
                path,
                id,
                visibility(&results[index], &matches[index]),
            );
        }
        if results
            .iter()
            .any(|attempt| matches!(attempt, Decision::Skip(_)))
        {
            report.on(Some(path)).skip(
                "structured",
                REQUIRED[5].1,
                "at least one paired denial could not be evaluated",
            );
        } else {
            report.on(Some(path)).require(
                "structured",
                REQUIRED[5].1,
                structured == self.targets.len(),
                format!("{structured}/5 denials had structured destination and port fields"),
            );
        }
        if secret_leaked {
            report.on(Some(path)).require(
                "secret-violation-visible",
                REQUIRED[7].1,
                false,
                "the secret value was present in the log bytes",
            );
        } else if matches!(results[4], Decision::Skip(_)) {
            report.on(Some(path)).skip(
                "secret-violation-visible",
                REQUIRED[7].1,
                "the secret request could not be evaluated",
            );
        } else {
            let named = matches[4]
                .iter()
                .any(|event| event.secret.as_deref() == Some(SECRET_NAME));
            report.on(Some(path)).require(
                "secret-violation-visible",
                REQUIRED[7].1,
                named && matches!(results[4], Decision::Pass(_)),
                format!("named violation: {named}; the secret value was absent from the log bytes"),
            );
        }
        if let (Some(initial), Some(end)) = (idle_initial, idle_end) {
            let detail = match (end.checked_sub(initial), feed.bytes.checked_sub(end)) {
                (Some(idle), Some(active)) => {
                    format!("{idle} bytes over 60 s idle; {active} bytes over all five attempts")
                }
                _ => "log bytes decreased during sampling; the volume could not be measured"
                    .to_owned(),
            };
            report.on(Some(path)).observe(
                "debug-volume",
                "bytes logged idle and during the five attempts",
                detail,
            );
        }

        let peer_role = format!("{role}-peer");
        let peer = started(
            self.cx,
            self.context,
            &peer_role,
            self.subject_policy()?,
            level,
            None,
        )
        .await?;
        let evidence = async {
            let own_before = read_feed(sb, self.secret).await?;
            let peer_before = read_feed(&peer, self.secret).await?;
            let primary = network_denial(sb, &self.control, &self.network[2]).await;
            let secondary = network_denial(&peer, &self.control, &self.peer_probe).await;
            let own_after = read_feed(sb, self.secret).await?;
            let peer_after = read_feed(&peer, self.secret).await?;
            let own = new_denials(&own_before.events, &own_after.events);
            let other = new_denials(&peer_before.events, &peer_after.events);
            let a = own.iter().any(|event| self.targets[3].matches(event));
            let b = other.iter().any(|event| self.peer.matches(event));
            let cross = own.iter().any(|event| self.peer.matches(event))
                || other.iter().any(|event| self.targets[3].matches(event));
            Ok::<_, anyhow::Error>((primary, secondary, a, b, cross))
        }
        .await;
        let stopped = stop(&peer).await;
        let (primary, secondary, a, b, cross) = evidence?;
        match (&primary, &secondary) {
            (Decision::Skip(reason), _) | (_, Decision::Skip(reason)) => {
                report
                    .on(Some(path))
                    .skip("per-sandbox", REQUIRED[6].1, reason);
            }
            (primary, secondary) => {
                let pass = matches!(primary, Decision::Pass(_))
                    && matches!(secondary, Decision::Pass(_))
                    && a
                    && b
                    && !cross;
                report.on(Some(path)).require(
                    "per-sandbox",
                    REQUIRED[6].1,
                    pass,
                    format!(
                        "first visible: {a}; second visible: {b}; cross-sandbox record: {cross}"
                    ),
                );
            }
        }
        stopped
    }
}

fn network_probes(control: &str, provider: &str, host_port: u16) -> [Probe; 3] {
    [
        Probe::tls_tcp(
            control,
            "control host TCP/443, verified by a TLS first flight",
        ),
        Probe::https(provider, "provider HTTPS"),
        Probe::host_listener(host_port, "first host port"),
    ]
}

async fn exercise(cx: &ProofCx, report: &mut ProofReport) -> Result<()> {
    let fx = &cx.fixtures;
    if fx.mode != "controlled"
        || ![
            &fx.control_host,
            &fx.provider_host,
            &fx.provider_sibling_host,
        ]
        .iter()
        .all(|host| safe_fixture_name(host))
    {
        bail!("the denied-feed proof requires three controlled DNS fixture names");
    }
    let home = cx.home(ID);
    let context = local_ctx(&home)?;
    let secret = format!("msb-p2-{:032x}", rand::random::<u128>());
    let first = timed(
        "bind first host listener",
        PROBE_LIMIT,
        Listener::start(Ipv4Addr::LOCALHOST.into(), ok_marker),
    )
    .await?;
    let second = timed(
        "bind second host listener",
        PROBE_LIMIT,
        Listener::start(Ipv4Addr::LOCALHOST.into(), ok_marker),
    )
    .await?;
    let receiver = timed(
        "start proof TLS receiver",
        PROBE_LIMIT,
        Receiver::start(Sha256::digest(PLACEHOLDER.as_bytes()).into()),
    )
    .await?;
    let ca = home.join("feed-receiver-ca.pem");
    timed("write the proof receiver CA", PROBE_LIMIT, async {
        tokio::fs::create_dir_all(&home).await?;
        Ok(tokio::fs::write(&ca, &receiver.ca_pem).await?)
    })
    .await?;
    let network = network_probes(&fx.control_host, &fx.provider_host, first.port);
    let peer_probe = Probe::host_listener(second.port, "second host port");
    let mut allows = network.to_vec();
    allows.push(peer_probe.clone());
    allows.push(Probe::host_listener(
        receiver.listener.port,
        "secret placeholder receiver",
    ));
    let control = started(
        cx,
        &context,
        "control",
        probe::control_policy(&allows)?,
        None,
        None,
    )
    .await?;
    let gateway_ips = gateway_addresses(&control).await;
    let env = Environment {
        cx,
        context: &context,
        control,
        receiver: &receiver,
        ca: &ca,
        secret: &secret,
        targets: [
            Target {
                host: &fx.control_host,
                ips: lookup(&fx.control_host, 443).await,
                port: 443,
                category: Category::Network,
            },
            Target {
                host: &fx.provider_host,
                ips: lookup(&fx.provider_host, 443).await,
                port: 443,
                category: Category::Network,
            },
            Target {
                host: &fx.provider_sibling_host,
                ips: Vec::new(),
                port: 53,
                category: Category::Dns,
            },
            Target {
                host: HOST_ALIAS,
                ips: gateway_ips.clone(),
                port: first.port,
                category: Category::Network,
            },
            Target {
                host: HOST_ALIAS,
                ips: gateway_ips.clone(),
                port: receiver.listener.port,
                category: Category::Secret,
            },
        ],
        peer: Target {
            host: HOST_ALIAS,
            ips: gateway_ips,
            port: second.port,
            category: Category::Network,
        },
        network,
        peer_probe,
    };
    for (role, level, path) in [
        ("default", None, Some(DEFAULT)),
        ("debug", Some(LogLevel::Debug), Some(DEBUG)),
        ("error", Some(LogLevel::Error), None),
        ("warn", Some(LogLevel::Warn), None),
        ("info", Some(LogLevel::Info), None),
        ("trace", Some(LogLevel::Trace), None),
    ] {
        if let Err(error) = env.phase(role, level, path, report).await {
            // Errors from a secret-configured runtime can contain sensitive material.
            let reason = format!("{error:#}").replace(&secret, "<redacted>");
            report.note(format!("{role}: {reason}"));
            if let Some(path) = path {
                fill(report, path, &reason);
            }
        }
    }
    Ok(())
}

fn fill(report: &mut ProofReport, path: &str, reason: &str) {
    for (id, claim) in REQUIRED {
        if !report
            .checks
            .iter()
            .any(|check| check.path.as_deref() == Some(path) && check.id == *id)
        {
            report.on(Some(path)).skip(id, claim, reason);
        }
    }
    if path == DEBUG && !report.checks.iter().any(|check| check.id == "debug-volume") {
        report.on(Some(DEBUG)).observe(
            "debug-volume",
            "bytes logged idle and during the five attempts",
            format!("not recorded: {reason}"),
        );
    }
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(ID, TITLE, &cx.meta);
    report.declare_path(DEFAULT, PathRole::Primary);
    report.declare_path(DEBUG, PathRole::Fallback);
    let result = exercise(cx, &mut report).await;
    let reason = result
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_else(|| "prerequisite was not observed".to_owned());
    for path in [DEFAULT, DEBUG] {
        fill(&mut report, path, &reason);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_443_probe_sends_a_first_flight_without_an_http_request() {
        let probes = network_probes("control.example.test", "provider.example.test", 8080);
        let control = guest::probe_script(probes[0].kind, &probes[0].host, probes[0].port).unwrap();
        let provider =
            guest::probe_script(probes[1].kind, &probes[1].host, probes[1].port).unwrap();
        assert!(control.contains("| nc -w 3 'control.example.test' 443"));
        let (_, payload) = control.split_once("(printf '").unwrap();
        let (payload, _) = payload.split_once("'; sleep").unwrap();
        let bytes: Vec<_> = payload
            .split("\\x")
            .skip(1)
            .map(|pair| u8::from_str_radix(pair, 16).unwrap())
            .collect();
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut bytes.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        assert_eq!(
            accepted.client_hello().server_name(),
            Some("control.example.test")
        );
        assert!(!control.contains("wget") && !control.contains(" GET "));
        assert!(
            provider.contains("wget") && provider.contains("https://provider.example.test:443")
        );
    }

    #[test]
    fn tcp_443_probe_requires_a_complete_server_hello() {
        let kind = network_probes("control.example.test", "provider.example.test", 8080)[0].kind;
        let hello = concat!(
            "160303002a020000260303",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "00c02f00",
        );
        let classify = |response: &str| {
            let bytes = response.len() / 2;
            guest::classify_probe(
                kind,
                443,
                0,
                &format!("{response}\nnc-exit=0 bytes={bytes}\n"),
                "",
            )
        };
        assert!(classify(hello).is_ok_and(|seen| seen.connected));
        assert!(classify(&hello[..hello.len() - 2]).is_err());
        assert!(classify("485454502f312e3120343033").is_err());
        assert!(classify("").is_err());
    }

    #[test]
    fn structured_denials_need_destination_and_port_fields() {
        let target = Target {
            host: "provider.example.test",
            ips: vec![],
            port: 443,
            category: Category::Network,
        };
        let logged = denial(r#"{"fields":{"message":"TLS egress denied by domain policy","sni":"provider.example.test","dst":"192.0.2.1:443"}}"#).unwrap();
        assert!(target.matches(&logged) && logged.structured);
        let text = denial(
            "DEBUG TLS egress denied by domain policy sni=provider.example.test dst=192.0.2.1:443",
        )
        .unwrap();
        assert!(target.matches(&text) && !text.structured);
        let dns = denial("DEBUG DNS query denied by network policy domain=provider.example.test")
            .unwrap();
        assert!(dns.port.is_none());
        assert!(
            denial("DEBUG delivered allowed request host=provider.example.test port=443").is_none()
        );
    }

    #[test]
    fn explicit_hostname_takes_precedence_over_a_shared_address() {
        let target = Target {
            host: "provider.example.test",
            ips: vec!["192.0.2.1".parse().unwrap()],
            port: 443,
            category: Category::Network,
        };
        let unrelated = denial(
            "DEBUG TLS egress denied by domain policy sni=control.example.test dst=192.0.2.1:443",
        )
        .unwrap();
        assert!(!target.matches(&unrelated));
        let address_only = denial("DEBUG TCP egress denied by policy dst=192.0.2.1:443").unwrap();
        assert!(target.matches(&address_only));
    }

    #[test]
    fn a_saved_feed_entry_cannot_count_for_the_next_probe() {
        let old = denial("DEBUG TCP egress denied by policy dst=192.0.2.1:443").unwrap();
        assert!(new_denials(std::slice::from_ref(&old), std::slice::from_ref(&old)).is_empty());
        let after = [old.clone(), old.clone()];
        assert_eq!(new_denials(std::slice::from_ref(&old), &after).len(), 1);
    }

    #[test]
    fn a_matching_log_does_not_override_an_unevaluable_control() {
        let logged = denial(r#"{"message":"network_policy_denied","destination_host":"provider.example.test","destination_port":443}"#).unwrap();
        assert!(matches!(
            visibility(&Decision::Skip("control unreachable".to_owned()), &[logged]),
            Decision::Skip(_)
        ));
        assert!(matches!(
            visibility(&Decision::Pass("paired".to_owned()), &[]),
            Decision::Fail(_)
        ));
    }
}
