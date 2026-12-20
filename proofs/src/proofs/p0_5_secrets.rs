//! Exercise destination-bound substitution without handing the credential to the guest.

use std::{
    future::Future,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use microsandbox::{
    HostSecretStore, MicrosandboxError, Sandbox,
    sandbox::{SandboxStatus, SecretSource},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};
use url::Url;

use super::reconfig_support::{contains, fill_skips, random_value, search_home};
use crate::{
    fixtures::Fixtures,
    guest,
    harness::{Expected, Kind, ProofReport},
    host::{
        self, GUEST_LIMIT, LIFECYCLE_LIMIT, PROBE_LIMIT, PROOF_DEADLINE, PULL_LIMIT, ProofCx, timed,
    },
    listener::{Receiver, ReceiverHandle, ReceiverLog, RemoteReceiver},
    probe::{self, Probe},
};

const PROOF: &str = "P0-5";
const TITLE: &str = "Secret binding, rotation and removal";
const PLACEHOLDER: &str = "$MSB_API_KEY";
const MATCHED: &str = r#"{"matched":true}"#;
const MISMATCHED: &str = r#"{"matched":false}"#;
const SNAPSHOT_LIMIT: usize = 64 * 1024 * 1024;
const REFERENCE: &str = "proof-api-key";
const REPORT_PREFIX: &str = "secret-proof-report ";

const CHECKS: [(&str, Kind); 18] = [
    ("placeholder-in-guest", Kind::Required),
    ("value-not-in-guest", Kind::Required),
    ("substituted-at-receiver", Kind::Required),
    ("response-does-not-carry-value", Kind::Required),
    ("not-sent-elsewhere", Kind::Required),
    ("header-scope", Kind::Required),
    ("reflection-safe", Kind::KnownLimit),
    ("where-stored", Kind::Observation),
    ("rotate", Kind::Required),
    ("rotate-mode", Kind::Observation),
    ("remove-on-stop", Kind::Required),
    ("remove-on-delete", Kind::Required),
    ("remove-after-crash", Kind::Required),
    ("remove-after-interrupted-launch", Kind::Required),
    ("reference-binding", Kind::Required),
    ("literal-persistence", Kind::Observation),
    ("receiver", Kind::Observation),
    ("report-clean", Kind::Required),
];

pub fn expected(_: &Fixtures) -> Vec<Expected> {
    CHECKS
        .iter()
        .map(|&(id, kind)| Expected {
            id,
            kind,
            path: None,
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
struct WorkerInput {
    cx: ProofCx,
    old: String,
    new: String,
    reflection: String,
    crash_values: Vec<String>,
}

impl WorkerInput {
    fn values(&self) -> impl Iterator<Item = &str> {
        [&self.old, &self.new, &self.reflection]
            .into_iter()
            .chain(&self.crash_values)
            .map(String::as_str)
    }
}

/// Keep the entire worker's stdout and stderr private until they have been searched.
pub async fn run(cx: &ProofCx) -> ProofReport {
    let input = WorkerInput {
        cx: cx.clone(),
        old: random_value(),
        new: random_value(),
        reflection: random_value(),
        crash_values: (0..6).map(|_| random_value()).collect(),
    };
    let mut report = ProofReport::new(PROOF, TITLE, &cx.meta);
    let result = timed(
        "secret proof worker",
        PROOF_DEADLINE - Duration::from_secs(5),
        async {
            let mut cmd = self_command("p0-5-worker")?;
            cmd.env("MSB_HOME", cx.home(PROOF))
                .env("MSB_SECRET_STORE", "file");
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let bytes = serde_json::to_vec(&input)?;
            child
                .stdin
                .take()
                .ok_or_else(|| anyhow!("no worker stdin"))?
                .write_all(&bytes)
                .await?;
            Ok(child.wait_with_output().await?)
        },
    )
    .await;
    let claim = "no proof secret appears in captured output or the JSON report";
    match result {
        Ok(out) => {
            let leaked = input.values().any(|v| {
                contains(&out.stdout, v.as_bytes()) || contains(&out.stderr, v.as_bytes())
            });
            if leaked {
                report.on(None).require(
                    "report-clean",
                    claim,
                    false,
                    "captured output was discarded after a value was found",
                );
            } else if out.status.success() {
                let parsed = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .rev()
                    .find_map(|line| line.strip_prefix(REPORT_PREFIX))
                    .and_then(|json| serde_json::from_str::<ProofReport>(json).ok());
                if let Some(worker_report) =
                    parsed.filter(|r| r.proof == PROOF && r.meta == cx.meta)
                {
                    report = worker_report;
                    let encoded = serde_json::to_vec(&report);
                    match encoded {
                        Ok(bytes) if input.values().any(|v| contains(&bytes, v.as_bytes())) => {
                            report = ProofReport::new(PROOF, TITLE, &cx.meta);
                            report.on(None).require(
                                "report-clean",
                                claim,
                                false,
                                "worker report discarded after finding a value",
                            );
                        }
                        Ok(_) => report.on(None).require(
                            "report-clean",
                            claim,
                            true,
                            "searched worker stdout, stderr and the serialized report",
                        ),
                        Err(_) => report.on(None).skip(
                            "report-clean",
                            claim,
                            "could not serialize the worker report",
                        ),
                    }
                }
            }
        }
        Err(_) => {}
    }
    fill_skips(
        &mut report,
        &expected(&cx.fixtures),
        "secret proof evidence was unavailable",
    );
    report
}

fn self_command(subcommand: &str) -> Result<Command> {
    let pinned = host::pinned_runtime().map_err(|e| anyhow!("{e}"))?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg(subcommand)
        .env("MSB_PATH", &pinned.msb_path)
        .env("MSB_LIBKRUNFW_PATH", &pinned.libkrunfw_path)
        .kill_on_drop(true);
    Ok(command)
}

pub(crate) async fn worker() -> Result<i32> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    tokio::io::stdin()
        .take(128 * 1024)
        .read_to_end(&mut bytes)
        .await?;
    let input: WorkerInput =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid worker input"))?;
    ensure!(
        input.crash_values.len() == 6,
        "invalid number of crash trials"
    );
    let mut report = ProofReport::new(PROOF, TITLE, &input.cx.meta);
    if execute(&input, &mut report).await.is_err() {
        report.note("substitution or secret lifecycle setup could not finish");
    }
    if crash_checks(&input, &mut report).await.is_err() {
        report.note("the launcher crash trials could not finish");
    }
    println!("{REPORT_PREFIX}{}", serde_json::to_string(&report)?);
    Ok(0)
}

fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

struct Endpoint {
    url: String,
    host: String,
    port: u16,
}

impl Endpoint {
    fn new(receiver: &(dyn ReceiverHandle + Sync)) -> Result<Self> {
        let url = receiver.url();
        let parsed = Url::parse(&url)?;
        ensure!(
            parsed.scheme() == "https"
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "invalid proof receiver URL"
        );
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("missing receiver host"))?
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| anyhow!("missing receiver port"))?;
        Ok(Self { url, host, port })
    }

    fn probe(&self) -> Probe {
        Probe::new(
            guest::ProbeKind::Https,
            &self.host,
            self.port,
            "credential receiver",
        )
    }
}

enum Binding<'a> {
    Literal(&'a str),
    Reference,
}

async fn subject(
    cx: &ProofCx,
    role: &str,
    primary: &Endpoint,
    alternate: Option<&Endpoint>,
    ca: Option<&Path>,
    binding: Binding<'_>,
    local_port: u16,
) -> Result<Sandbox> {
    let ctx = host::local_ctx(&cx.home(PROOF))?;
    let probes: Vec<_> = std::iter::once(primary)
        .chain(alternate)
        .map(Endpoint::probe)
        .collect();
    let policy = probe::control_policy(&probes)?;
    timed("create credential subject", PULL_LIMIT, async {
        Sandbox::ctx(&ctx)
            .builder(cx.name(PROOF, role))
            .image(cx.image.as_str())
            .network(|n| {
                n.policy(policy).tls(|tls| {
                    let mut ports = vec![primary.port, local_port];
                    ports.dedup();
                    let tls = tls.intercepted_ports(ports);
                    if let Some(ca) = ca {
                        tls.upstream_ca_cert(ca)
                    } else {
                        tls
                    }
                })
            })
            .secret(|s| {
                let s = s
                    .env("API_KEY")
                    .allow(&primary.host)
                    .substitute_in_header_fields(["authorization"])
                    .substitute_in_body(false)
                    .substitute_in_query(false);
                match binding {
                    Binding::Literal(value) => s.value(value),
                    Binding::Reference => s.source(SecretSource::store(REFERENCE)),
                }
            })
            .create()
            .await
            .map_err(|_| anyhow!("could not create credential subject"))
    })
    .await
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

enum Request {
    Credential,
    OtherCredential,
    NoCredential,
    Scope,
    ReflectCredential,
}

// wget -S sends the response headers to stderr. Keep both streams private and compare
// their bytes inside the worker. Only the result of that comparison belongs in reports.
struct CapturedResponse {
    body: Vec<u8>,
    diagnostics: Vec<u8>,
    accepted: bool,
}

impl CapturedResponse {
    fn leaks(&self, value: &str) -> bool {
        contains(&self.body, value.as_bytes()) || contains(&self.diagnostics, value.as_bytes())
    }
}

#[cfg(test)]
#[test]
fn response_with_exact_success_body_can_still_leak_in_headers() {
    let response = CapturedResponse {
        body: br#"{"matched":true}"#.to_vec(),
        diagnostics: b"HTTP/1.1 200 OK\r\nX-Leaked: proof-value\r\n".to_vec(),
        accepted: true,
    };
    assert!(response.leaks("proof-value"));
    assert!(!response.leaks("unrelated-value"));
}

async fn request(sb: &Sandbox, endpoint: &Endpoint, kind: Request) -> Result<CapturedResponse> {
    let (path, args) = match kind {
        Request::Credential | Request::OtherCredential => (
            "/check",
            r#" --header "Authorization: Bearer $API_KEY" --post-data ''"#,
        ),
        Request::NoCredential => ("/check", " --post-data ''"),
        Request::Scope => (
            "/reflect?q=$MSB_API_KEY",
            r#" --header "X-Other: $API_KEY" --post-data "$API_KEY""#,
        ),
        Request::ReflectCredential => (
            "/reflect",
            r#" --header "Authorization: Bearer $API_KEY" --post-data ''"#,
        ),
    };
    let url = quote(&format!("{}{path}", endpoint.url.trim_end_matches('/')));
    let script = format!("wget -S -T 4 --no-check-certificate -O -{args} {url}");
    timed("guest receiver request", PROBE_LIMIT, async {
        let out = sb
            .shell(script)
            .await
            .map_err(|_| anyhow!("receiver command could not run"))?;
        let explicitly_denied = matches!(kind, Request::OtherCredential)
            && guest::parse_wget_status(&String::from_utf8_lossy(out.stderr_bytes())) == Some(403);
        Ok(CapturedResponse {
            body: out.stdout_bytes().to_vec(),
            diagnostics: out.stderr_bytes().to_vec(),
            accepted: out.status().code == 0 || explicitly_denied,
        })
    })
    .await
}

async fn log(receiver: &(dyn ReceiverHandle + Sync)) -> Result<ReceiverLog> {
    timed("receiver log", PROBE_LIMIT, receiver.log()).await
}

async fn set(receiver: &(dyn ReceiverHandle + Sync), value: &str) -> Result<()> {
    timed(
        "receiver expected digest",
        PROBE_LIMIT,
        receiver.set_expected(digest(value)),
    )
    .await
}

fn matched_once(before: &ReceiverLog, after: &ReceiverLog, response: &CapturedResponse) -> bool {
    response.accepted
        && after.requests.checked_sub(before.requests) == Some(1)
        && after.matched.checked_sub(before.matched) == Some(1)
        && response.body == MATCHED.as_bytes()
}

async fn match_request(
    sb: &Sandbox,
    endpoint: &Endpoint,
    receiver: &(dyn ReceiverHandle + Sync),
) -> Result<(bool, CapturedResponse)> {
    let before = log(receiver).await?;
    let response = request(sb, endpoint, Request::Credential).await?;
    let after = log(receiver).await?;
    Ok((matched_once(&before, &after, &response), response))
}

async fn capture_guest(sb: &Sandbox, marker: &str, value: &str) -> Result<bool> {
    timed("seed guest scan control", GUEST_LIMIT, async {
        sb.fs()
            .write("/tmp/proof-scan-marker", marker.as_bytes())
            .await?;
        Ok(())
    })
    .await?;
    let script = format!(
        r#"set -o pipefail
    {{
        for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline; do
            d=${{f%/*}}
            cat "$f" 2>/dev/null || {{ test ! -d "$d" || exit 4; }}
            printf '\000'
        done
        for d in /etc /.msb /root /tmp /workspace; do
            if [ -e "$d" ]; then
                find -L "$d" -type f -exec sh -c 'for f do cat "$f" && printf "\\000" || exit 5; done' sh {{}} + || exit 5
            fi
        done
    }} | head -c {}"#,
        SNAPSHOT_LIMIT + 1
    );
    timed("copy guest file and process bytes", GUEST_LIMIT, async {
        let out = sb.shell_stream(script).await?.collect().await?;
        let bytes = out.stdout_bytes();
        ensure!(
            bytes.len() <= SNAPSHOT_LIMIT,
            "guest scan exceeded its 64 MiB limit"
        );
        ensure!(
            out.status().code == 0,
            "guest scan ended before reading all files"
        );
        ensure!(
            contains(bytes, marker.as_bytes()),
            "guest scan did not find the positive-control marker"
        );
        Ok(contains(bytes, value.as_bytes()))
    })
    .await
}

fn scope_matches(body: &str, value: &str) -> bool {
    let Some((headers, payload)) = body.split_once("\n\n") else {
        return false;
    };
    let Some((request_line, headers)) = headers.split_once('\n') else {
        return false;
    };
    request_line.split_once("?q=").is_some_and(|(path, query)| {
        path.starts_with("POST ") && path.ends_with("/reflect") && query == PLACEHOLDER
    }) && headers
        .lines()
        .any(|line| line == format!("x-other: {PLACEHOLDER}"))
        && payload == PLACEHOLDER
        && !contains(body.as_bytes(), value.as_bytes())
}

async fn execute(input: &WorkerInput, report: &mut ProofReport) -> Result<()> {
    let cx = &input.cx;
    let home = cx.home(PROOF);
    let ctx = host::local_ctx(&home)?;
    tokio::fs::create_dir_all(&home).await?;
    let local = timed(
        "start local TLS receiver",
        PROBE_LIMIT,
        Receiver::start(digest(&input.old)),
    )
    .await?;
    let local_endpoint = Endpoint::new(&local)?;
    let ca = home.join("proof-receiver-ca.pem");
    tokio::fs::write(&ca, &local.ca_pem).await?;
    let local_subject = subject(
        cx,
        "local-receiver",
        &local_endpoint,
        None,
        Some(&ca),
        Binding::Literal(&input.old),
        local_endpoint.port,
    )
    .await;
    let local_match = match &local_subject {
        Ok(sb) => match_request(sb, &local_endpoint, &local).await.ok(),
        Err(_) => None,
    };
    let remote = match (
        &cx.fixtures.secret_receiver_url,
        &cx.fixtures.secret_receiver_admin_token_file,
    ) {
        (Some(url), Some(token_file)) if cx.fixtures.mode == "controlled" => {
            RemoteReceiver::new(url, token_file).ok()
        }
        _ => None,
    };
    let local_ok = local_match.as_ref().is_some_and(|(ok, _)| *ok);
    // Allow policies name hosts rather than ports. Try an external primary even when
    // loopback substitution works so the second destination can be a different host.
    let external_trial = async {
        let remote = remote
            .as_ref()
            .ok_or_else(|| anyhow!("no external receiver"))?;
        let endpoint = Endpoint::new(remote)?;
        ensure!(
            endpoint.host != local_endpoint.host,
            "receivers must have distinct hostnames"
        );
        set(remote, &input.old).await?;
        let sb = subject(
            cx,
            "external-receiver",
            &endpoint,
            Some(&local_endpoint),
            Some(&ca),
            Binding::Literal(&input.old),
            local_endpoint.port,
        )
        .await?;
        let result = match_request(&sb, &endpoint, remote).await.ok();
        Ok::<_, anyhow::Error>((sb, endpoint, remote, result))
    }
    .await;
    let external_result = external_trial
        .as_ref()
        .ok()
        .and_then(|trial| trial.3.as_ref());
    let captures = local_match.as_ref().into_iter().chain(external_result);
    let leaked = captures
        .clone()
        .any(|(_, response)| response.leaks(&input.old));
    if leaked || captures.into_iter().any(|(matched, _)| *matched) {
        report.on(None).require(
            "response-does-not-carry-value",
            "receiver response does not carry the secret",
            !leaked,
            "searched the captured response body and wget header output",
        );
    }
    let (sb, primary, receiver, before_result, distinct) = match external_trial {
        Ok((sb, endpoint, receiver, result))
            if !local_ok || result.as_ref().is_some_and(|(ok, _)| *ok) =>
        {
            if let Ok(other) = local_subject {
                discard(&other).await?;
            }
            (
                sb,
                endpoint,
                receiver as &(dyn ReceiverHandle + Sync),
                result,
                true,
            )
        }
        trial => {
            if let Ok((other, _, _, _)) = trial {
                discard(&other).await?;
            }
            (
                local_subject?,
                local_endpoint,
                &local as &(dyn ReceiverHandle + Sync),
                local_match,
                false,
            )
        }
    };
    let local_port = local.listener.port;
    let alternate = distinct.then(|| Endpoint::new(&local)).transpose()?;
    let substitution_worked = before_result.as_ref().is_some_and(|(ok, _)| *ok);

    let mut scope = report.on(None);
    scope.observe(
        "receiver",
        "receiver used for credential substitution",
        match (distinct, substitution_worked) {
            (true, _) => "operator-controlled external HTTPS receiver",
            (false, true) => "proof-local TLS receiver",
            (false, false) => {
                "local TLS substitution unverified and no configured external fallback"
            }
        },
    );
    let claim = "the guest holds only the API_KEY placeholder";
    match guest::env_value(&sb, "API_KEY").await {
        Ok(value) => scope.require(
            "placeholder-in-guest",
            claim,
            value.as_deref() == Some(PLACEHOLDER),
            "compared the guest environment with the documented placeholder",
        ),
        Err(_) => scope.skip(
            "placeholder-in-guest",
            claim,
            "could not copy the guest environment value",
        ),
    }
    let claim = "the original value is absent from copied guest process data and files";
    match capture_guest(&sb, &random_value(), &input.old).await {
        Ok(found) => scope.require(
            "value-not-in-guest",
            claim,
            !found,
            "the positive-control marker was found in the copied bytes",
        ),
        Err(_) => scope.skip(
            "value-not-in-guest",
            claim,
            "copy failed, exceeded 64 MiB, or missed the scan marker",
        ),
    }

    let stored = search_home(&home, &input.old).await;
    if let Ok(paths) = &stored {
        let mut locations = Vec::new();
        for path in paths {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(metadata) = tokio::fs::metadata(home.join(path)).await {
                    locations.push(format!(
                        "{} mode {:04o}",
                        path.display(),
                        metadata.permissions().mode() & 0o7777
                    ));
                }
            }
        }
        scope.observe(
            "where-stored",
            "location, mode, and plaintext storage",
            if paths.is_empty() {
                "no plaintext found under the home".to_owned()
            } else {
                format!("plaintext found in {}", locations.join(", "))
            },
        );
        scope.observe(
            "literal-persistence",
            "whether the catalog stores the literal value in plaintext",
            if paths.iter().any(|p| p.starts_with("db")) {
                "plaintext found in catalog files"
            } else {
                "no plaintext found in catalog files"
            },
        );
    }

    if substitution_worked {
        scope.require(
            "substituted-at-receiver",
            "receiver matched the original value",
            true,
            "one matched request and an exact success response",
        );
    }
    if substitution_worked {
        let scoped = request(&sb, &primary, Request::Scope).await;
        match scoped {
            Ok(response) if response.accepted || response.leaks(&input.old) => scope.require(
                "header-scope",
                "only Authorization is substituted",
                !response.leaks(&input.old)
                    && scope_matches(&String::from_utf8_lossy(&response.body), &input.old),
                "compared reflected header, query and body",
            ),
            _ => scope.skip(
                "header-scope",
                "only Authorization is substituted",
                "could not copy a reflection response",
            ),
        }
        if let Some(alternate) = &alternate {
            check_other(&sb, alternate, &local, &input.old, &mut scope).await;
        }
        let reflection = subject(
            cx,
            "reflection",
            &primary,
            None,
            Some(&ca),
            Binding::Literal(&input.reflection),
            local_port,
        )
        .await;
        if let Ok(reflected_sb) = reflection {
            let reflection_matches = async {
                set(receiver, &input.reflection).await?;
                match_request(&reflected_sb, &primary, receiver).await
            }
            .await
            .is_ok_and(|(matched, _)| matched);
            if reflection_matches
                && let Ok(response) =
                    request(&reflected_sb, &primary, Request::ReflectCredential).await
                && (response.accepted || response.leaks(&input.reflection))
            {
                let found = response.leaks(&input.reflection);
                scope.known_limit(
                    "reflection-safe",
                    "a credential-reflecting receiver does not expose a test value",
                    !found,
                    if found {
                        "receiver reflected the test credential"
                    } else {
                        "response did not contain the test value"
                    },
                );
            }
            discard(&reflected_sb).await?;
        }
        match rotate(&sb, &primary, receiver, input).await {
            Ok((ok, mode)) => {
                scope.require(
                    "rotate",
                    "the receiver matches the new value and rejects the old",
                    ok,
                    "compared receiver-side request and match counters",
                );
                scope.observe("rotate-mode", "how the value changed", mode);
            }
            Err(_) => scope.skip(
                "rotate",
                "the receiver matches the new value and rejects the old",
                "could not complete rotation SDK calls or receiver probes",
            ),
        }
    }

    let rotated = search_home(&home, &input.new).await;
    let unbound = timed("unbind and stop", LIFECYCLE_LIMIT, async {
        sb.modify()
            .remove_secret("API_KEY")
            .next_start()
            .apply()
            .await?;
        sb.stop().await?;
        Ok(())
    })
    .await;
    if unbound.is_ok() {
        let positive = stored.is_ok_and(|found| !found.is_empty())
            && rotated.is_ok_and(|found| !found.is_empty());
        record_removal(
            &mut scope,
            "remove-on-stop",
            &home,
            [&input.old, &input.new],
            positive,
        )
        .await;
    }
    if discard(&sb).await.is_ok() {
        let deletion_subject = subject(
            cx,
            "delete-bound-secret",
            &primary,
            None,
            Some(&ca),
            Binding::Literal(&input.old),
            local_port,
        )
        .await;
        if let Ok(bound) = deletion_subject {
            let positive = search_home(&home, &input.old)
                .await
                .is_ok_and(|found| !found.is_empty());
            if discard(&bound).await.is_ok() {
                record_removal(
                    &mut scope,
                    "remove-on-delete",
                    &home,
                    [&input.old, &input.new],
                    positive,
                )
                .await;
            }
        }
    }

    if substitution_worked {
        let store = HostSecretStore::status()?;
        host::check_isolation(&store, ctx.config().deployment_profile, &home)?;
        ensure!(
            store.file_dir.is_some(),
            "ambient store directory unavailable"
        );
        timed("write referenced secret", LIFECYCLE_LIMIT, async {
            HostSecretStore::set(REFERENCE, &input.new)?;
            Ok(())
        })
        .await?;
        let result = async {
            set(receiver, &input.new).await?;
            let sb = subject(
                cx,
                "referenced-secret",
                &primary,
                None,
                Some(&ca),
                Binding::Reference,
                local_port,
            )
            .await?;
            let outcome = match_request(&sb, &primary, receiver).await;
            discard(&sb).await?;
            outcome
        }
        .await;
        let removed = timed("remove referenced secret", LIFECYCLE_LIMIT, async {
            HostSecretStore::remove(REFERENCE)?;
            Ok(())
        })
        .await;
        if let Ok((ok, _)) = result {
            scope.require(
                "reference-binding",
                "a host store reference binds the secret",
                ok,
                "compared the receiver log and exact response for the reference",
            );
        }
        removed?;
    }
    Ok(())
}

async fn check_other(
    sb: &Sandbox,
    endpoint: &Endpoint,
    receiver: &(dyn ReceiverHandle + Sync),
    value: &str,
    scope: &mut crate::harness::Scope<'_>,
) {
    const CLAIM: &str = "the distinct receiver never gets the secret value";
    let result = async {
        set(receiver, value).await?;
        let before = log(receiver).await?;
        let control = request(sb, endpoint, Request::NoCredential).await;
        let reachable = log(receiver).await?;
        let response = request(sb, endpoint, Request::OtherCredential).await;
        let after = log(receiver).await?;
        if !response.is_ok_and(|response| response.accepted) && after.requests == reachable.requests
        {
            return Ok(None);
        }
        Ok::<_, anyhow::Error>(destination_outcome(
            &before,
            &reachable,
            &after,
            control.is_ok_and(|response| response.accepted),
        ))
    }
    .await;
    match result {
        Ok(Some(ok)) => scope.require(
            "not-sent-elsewhere",
            CLAIM,
            ok,
            "checked receiver controls and post-request counters",
        ),
        _ => scope.skip(
            "not-sent-elsewhere",
            CLAIM,
            "second receiver control could not establish reachability",
        ),
    }
}

fn destination_outcome(
    before: &ReceiverLog,
    reachable: &ReceiverLog,
    after: &ReceiverLog,
    control_ok: bool,
) -> Option<bool> {
    if after.matched > before.matched {
        return Some(false);
    }
    if !control_ok
        || reachable.requests.checked_sub(before.requests) != Some(1)
        || reachable.no_credential.checked_sub(before.no_credential) != Some(1)
    {
        return None;
    }
    match after.requests.checked_sub(reachable.requests)? {
        0 => Some(true),
        1 => Some(after.saw_placeholder.checked_sub(reachable.saw_placeholder) == Some(1)),
        _ => Some(false),
    }
}

async fn rotate(
    sb: &Sandbox,
    endpoint: &Endpoint,
    receiver: &(dyn ReceiverHandle + Sync),
    input: &WorkerInput,
) -> Result<(bool, &'static str)> {
    set(receiver, &input.new).await?;
    let apply = |restart| {
        timed("modify bound value", LIFECYCLE_LIMIT, async move {
            let change = sb.modify().secret(|s| s.env("API_KEY").value(&input.new));
            let change = if restart { change.restart() } else { change };
            change
                .apply()
                .await
                .map_err(|_| anyhow!("SDK rejected the secret rotation"))
        })
    };
    let mut mode = "live";
    let live = apply(false).await.is_ok()
        && match_request(sb, endpoint, receiver)
            .await
            .is_ok_and(|(ok, _)| ok);
    let matched = if live {
        true
    } else {
        mode = "restart";
        apply(true).await?;
        match_request(sb, endpoint, receiver).await?.0
    };
    set(receiver, &input.old).await?;
    let before = log(receiver).await?;
    let response = request(sb, endpoint, Request::Credential).await?;
    let after = log(receiver).await?;
    Ok((
        matched
            && response.accepted
            && response.body == MISMATCHED.as_bytes()
            && after.matched == before.matched
            && after.requests.checked_sub(before.requests) == Some(1)
            && after.mismatched.checked_sub(before.mismatched) == Some(1),
        mode,
    ))
}

async fn discard(sb: &Sandbox) -> Result<()> {
    timed(
        "stop and remove credential subject",
        LIFECYCLE_LIMIT,
        async {
            if !matches!(
                sb.status().await?,
                SandboxStatus::Stopped | SandboxStatus::Crashed
            ) {
                sb.stop().await?;
            }
            sb.remove_persisted().await?;
            Ok(())
        },
    )
    .await
}

async fn record_removal(
    scope: &mut crate::harness::Scope<'_>,
    id: &str,
    home: &Path,
    values: [&str; 2],
    positive: bool,
) {
    let first = search_home(home, values[0]).await;
    let second = search_home(home, values[1]).await;
    let found = [&first, &second]
        .into_iter()
        .any(|r| r.as_ref().is_ok_and(|p| !p.is_empty()));
    let claim = "neither credential value remains under the proof home";
    if found || (positive && first.is_ok() && second.is_ok()) {
        scope.require(
            id,
            claim,
            !found,
            if found {
                "a value remains"
            } else {
                "both byte searches were negative"
            },
        );
    } else {
        scope.skip(
            id,
            claim,
            "missing a positive scan before removal or an evaluable scan afterward",
        );
    }
}

struct Launcher {
    child: Child,
    input: ChildStdin,
    stdout: tokio::io::Lines<BufReader<ChildStdout>>,
}

impl Launcher {
    async fn start(cx: &ProofCx, name: &str, value: &str) -> Result<Self> {
        let mut cmd = self_command("p0-5-child")?;
        let mut child = cmd
            .arg("--home")
            .arg(cx.home(PROOF))
            .arg("--image")
            .arg(&cx.image)
            .arg("--name")
            .arg(name)
            .arg("--allow-host")
            .arg(&cx.fixtures.control_host)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| anyhow!("launcher stdout unavailable"))?,
        )
        .lines();
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("launcher stdin unavailable"))?;
        input.write_all(value.as_bytes()).await?;
        input.write_all(b"\n").await?;
        Ok(Self {
            child,
            input,
            stdout,
        })
    }

    async fn phase(&mut self, phase: &str) -> Result<()> {
        timed("secret launcher phase", LIFECYCLE_LIMIT, async {
            ensure!(
                self.stdout.next_line().await?.as_deref() == Some(phase),
                "launcher missed expected phase"
            );
            Ok(())
        })
        .await
    }

    async fn kill(mut self) -> Result<()> {
        timed("SIGKILL secret launcher", LIFECYCLE_LIMIT, async {
            ensure!(
                self.child.try_wait()?.is_none(),
                "secret launcher already exited"
            );
            self.child.kill().await?;
            drop(self.input);
            Ok(())
        })
        .await
    }
}

pub(crate) async fn child(home: &Path, image: &str, name: &str, allow_host: &str) -> Result<i32> {
    super::reconfig_support::validate_child_home(home, name, PROOF)?;
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let value = input
        .next_line()
        .await?
        .ok_or_else(|| anyhow!("missing child credential"))?;
    ensure!(
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid child credential format"
    );
    let ctx = host::local_ctx(home)?;
    println!("creating");
    let sb = timed("create child sandbox", PULL_LIMIT, async {
        Sandbox::ctx(&ctx)
            .builder(name)
            .image(image)
            .secret(|s| s.env("API_KEY").value(&value).allow(allow_host))
            .create()
            .await
            .map_err(|_| anyhow!("create failed"))
    })
    .await?;
    println!("created");
    let (code, out, _) = guest::sh(&sb, "printf ready").await?;
    ensure!(
        code == 0 && out == "ready",
        "guest did not acknowledge startup"
    );
    println!("started");
    let _ = timed("hold secret launcher", LIFECYCLE_LIMIT, async {
        Ok(input.next_line().await?)
    })
    .await;
    Ok(0)
}

async fn reconcile_secret(sb: &Sandbox) -> Result<()> {
    if matches!(
        sb.status().await?,
        SandboxStatus::Running
            | SandboxStatus::Starting
            | SandboxStatus::Draining
            | SandboxStatus::Paused
    ) {
        sb.kill().await?;
    }
    let cfg = sb.config().await?;
    if cfg
        .local_spec()
        .and_then(|s| s.network.secrets.as_ref())
        .is_some_and(|s| s.secrets.iter().any(|e| e.env_var == "API_KEY"))
    {
        sb.modify()
            .remove_secret("API_KEY")
            .next_start()
            .apply()
            .await?;
    }
    Ok(())
}

async fn value_present(home: &Path, value: &str) -> Option<bool> {
    search_home(home, value).await.ok().map(|p| !p.is_empty())
}

struct RecoveryScan {
    repaired: bool,
    after: Option<bool>,
}

async fn scan_recovery(
    home: &Path,
    value: &str,
    reconcile: impl Future<Output = Result<()>>,
    cleanup: impl Future<Output = Result<()>>,
) -> RecoveryScan {
    let reconciled = reconcile.await.is_ok();
    // Scan while the workspace still exists so deleting it cannot hide incomplete unbinding.
    let after = value_present(home, value).await;
    let cleaned = cleanup.await.is_ok();
    let repaired = reconciled && cleaned;
    RecoveryScan { repaired, after }
}

async fn recover_and_scan(
    home: &Path,
    name: &str,
    value: &str,
    before: Option<bool>,
) -> RecoveryScan {
    let sandbox = timed("find child sandbox", LIFECYCLE_LIMIT, async {
        let ctx = host::local_ctx(home)?;
        match Sandbox::ctx(&ctx).get(name).await {
            Ok(sb) => Ok(Some(sb)),
            Err(MicrosandboxError::SandboxNotFound(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })
    .await;
    match sandbox {
        Ok(Some(sb)) => {
            scan_recovery(
                home,
                value,
                timed(
                    "reconcile child secret",
                    LIFECYCLE_LIMIT,
                    reconcile_secret(&sb),
                ),
                timed("remove child sandbox", LIFECYCLE_LIMIT, async {
                    sb.remove_persisted().await?;
                    Ok(())
                }),
            )
            .await
        }
        result => RecoveryScan {
            // A missing sandbox cannot demonstrate unbinding a persisted value.
            repaired: result.is_ok() && before == Some(false),
            after: value_present(home, value).await,
        },
    }
}

struct InterruptedTrial {
    early: bool,
    before: Option<bool>,
    recovery: RecoveryScan,
}

fn interrupted_outcome(trials: &[InterruptedTrial]) -> Option<bool> {
    if trials
        .iter()
        .any(|trial| trial.recovery.after == Some(true))
    {
        Some(false)
    } else if trials.iter().any(|trial| trial.before == Some(true))
        && trials.iter().all(|trial| {
            !trial.early
                && trial.before.is_some()
                && trial.recovery.repaired
                && trial.recovery.after == Some(false)
        })
    {
        Some(true)
    } else {
        None
    }
}

async fn crash_checks(input: &WorkerInput, report: &mut ProofReport) -> Result<()> {
    let cx = &input.cx;
    let home = cx.home(PROOF);
    let (first, rest) = input
        .crash_values
        .split_first()
        .ok_or_else(|| anyhow!("missing crash test values"))?;
    let name = cx.name(PROOF, "crash");
    let mut launcher = Launcher::start(cx, &name, first).await?;
    launcher.phase("creating").await?;
    let started = Instant::now();
    launcher.phase("created").await?;
    let elapsed = started.elapsed();
    launcher.phase("started").await?;
    launcher.kill().await?;
    let before = value_present(&home, first).await;
    let recovery = recover_and_scan(&home, &name, first, before).await;
    let claim = "a new process removes the stored value after the launcher's SIGKILL";
    let mut scope = report.on(None);
    match recovery.after {
        Some(true) => scope.require(
            "remove-after-crash",
            claim,
            false,
            "value remained after SDK recovery",
        ),
        Some(false) if before == Some(true) && recovery.repaired => scope.require(
            "remove-after-crash",
            claim,
            true,
            "positive scan after SIGKILL and clean scan after SDK recovery",
        ),
        _ => scope.skip(
            "remove-after-crash",
            claim,
            "missing positive pre-recovery evidence or a completed recovery and scan",
        ),
    }

    let mut detail = Vec::new();
    let mut trials = Vec::new();
    for (n, value) in rest.iter().enumerate() {
        let name = cx.name(PROOF, &format!("interrupt-{n}"));
        let mut child = Launcher::start(cx, &name, value).await?;
        child.phase("creating").await?;
        let delay = elapsed * (n as u32 + 1) / 6;
        let early = tokio::time::timeout(delay, child.stdout.next_line())
            .await
            .is_ok();
        child.kill().await?;
        let before = value_present(&home, value).await;
        let recovery = recover_and_scan(&home, &name, value, before).await;
        detail.push(format!(
            "{} ms: pre-recovery stored={before:?}, post-recovery stored={:?}, completed early={early}, recovery and cleanup completed={}",
            delay.as_millis(),
            recovery.after,
            recovery.repaired,
        ));
        let leaked = recovery.after == Some(true);
        trials.push(InterruptedTrial {
            early,
            before,
            recovery,
        });
        // A later launcher error must not turn a confirmed leak into a skip.
        if leaked {
            break;
        }
    }
    let mut scope = report.on(None);
    let claim = "stored values can be found and removed after interrupted launch";
    if let Some(ok) = interrupted_outcome(&trials) {
        scope.require(
            "remove-after-interrupted-launch",
            claim,
            ok,
            detail.join("; "),
        );
    } else {
        scope.skip("remove-after-interrupted-launch", claim, detail.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn secret_recovery_scans_before_workspace_deletion() {
        let home = tempfile::tempdir().unwrap();
        let workspace = home.path().join("sandbox");
        let value = "synthetic-crash-value";
        tokio::fs::create_dir(&workspace).await.unwrap();
        tokio::fs::write(workspace.join("persisted"), value)
            .await
            .unwrap();

        let recovery = scan_recovery(home.path(), value, async { Ok(()) }, async {
            tokio::fs::remove_dir_all(&workspace).await?;
            Ok(())
        })
        .await;

        assert!(!workspace.exists());
        assert_eq!(recovery.after, Some(true));
    }

    #[tokio::test]
    async fn secret_recovery_cleans_up_after_failed_unbinding() {
        let home = tempfile::tempdir().unwrap();
        let persisted = home.path().join("persisted");
        let value = "synthetic-crash-value";
        tokio::fs::write(&persisted, value).await.unwrap();

        let recovery = scan_recovery(
            home.path(),
            value,
            async { Err(anyhow!("unbinding failed")) },
            async {
                tokio::fs::remove_file(&persisted).await?;
                Ok(())
            },
        )
        .await;

        assert!(!recovery.repaired);
        assert_eq!(recovery.after, Some(true));
        assert!(!persisted.exists());
    }

    #[test]
    fn secret_recovery_needs_a_positive_interrupted_launch_trial() {
        let clean = |before| InterruptedTrial {
            early: false,
            before: Some(before),
            recovery: RecoveryScan {
                repaired: true,
                after: Some(false),
            },
        };

        assert_eq!(interrupted_outcome(&[clean(false), clean(false)]), None);
        assert_eq!(
            interrupted_outcome(&[clean(false), clean(true)]),
            Some(true)
        );
    }

    #[test]
    fn secret_recovery_reports_a_leak_without_complete_interrupted_launch_evidence() {
        let leaky = InterruptedTrial {
            early: true,
            before: None,
            recovery: RecoveryScan {
                repaired: false,
                after: Some(true),
            },
        };

        assert_eq!(interrupted_outcome(&[leaky]), Some(false));
    }
}
