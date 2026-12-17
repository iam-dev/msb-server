//! Commands run inside a sandbox. Every call goes through `host::timed`.
//!
//! The helpers rely only on what `verify_tools` proves is present in the pinned image: busybox `sh`
//! with `$(( ))`, `nc -l -p` and `nc -w`, `wget -S` (with `--header`, `-T` and
//! `--no-check-certificate`), `od`, `wc`, `head -c`, `ps`, and, inside a PTY, `tty` and `stty size`.

// Several helpers are consumed by the proofs added in later tasks.
#![allow(dead_code)]

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use microsandbox::Sandbox;

use crate::host::{GUEST_LIMIT, timed};

/// Run `script` with `sh -c`. Returns (exit code, stdout, stderr); output is decoded lossily.
pub async fn sh(sb: &Sandbox, script: &str) -> Result<(i32, String, String)> {
    sh_within(sb, script, GUEST_LIMIT, "guest sh").await
}

async fn sh_within(
    sb: &Sandbox,
    script: &str,
    limit: Duration,
    label: &str,
) -> Result<(i32, String, String)> {
    timed(label, limit, async {
        let out = sb.shell(script).await.map_err(|e| anyhow!("{e}"))?;
        Ok((
            out.status().code,
            String::from_utf8_lossy(out.stdout_bytes()).into_owned(),
            String::from_utf8_lossy(out.stderr_bytes()).into_owned(),
        ))
    })
    .await
}

//--------------------------------------------------------------------------------------------------
// Reachability probes
//--------------------------------------------------------------------------------------------------

/// What a reachability probe needs back from the real peer before it counts as connected.
///
/// A completed TCP handshake proves nothing under microsandbox 0.8.5: whenever a Domain or
/// DomainSuffix rule matches the port, the gateway completes the guest's handshake before it has
/// decided policy or dialled upstream (`TcpAcceptMode::AcceptImmediately` for
/// `EgressEvaluation::DeferUntilHostname`). So every kind requires bytes from the peer itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    /// Plain HTTP GET to one of our `Listener`s: connected only if the body is exactly
    /// `marker:<port>` (what `listener::ok_marker` answers).
    Marker,
    /// A TLS + HTTP exchange with an external HTTPS host: connected only if an HTTP status line
    /// comes back (any status). busybox wget does not validate the certificate here
    /// (`--no-check-certificate`); that is fine for reachability, which is all this measures. A
    /// 403 shaped exactly like the gateway's own denial response is "could not evaluate", never
    /// "connected" (the gateway can answer in-tunnel when TLS interception and HTTP deny responses
    /// are both enabled).
    Https,
    /// For IP-literal or non-HTTP targets: send a first flight and require at least one byte back.
    /// A connection the peer never answers is "could not evaluate", never "connected" or "not
    /// connected": the gateway may have accepted the handshake before deciding policy.
    RawTcp,
}

/// A probe that could be evaluated: whether bytes came back from the real peer, and the evidence
/// (exit code, what came back or a bounded stderr excerpt).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub connected: bool,
    pub evidence: String,
}

/// The guest-side tools' own limits: connect 3 s, idle read 3 s (HTTPS: 4 s per operation).
/// The helper's wall-clock limit covers them plus exec overhead; its expiry is "could not evaluate".
pub const PROBE_HELPER_LIMIT: Duration = Duration::from_secs(10);

/// First flight of a `RawTcp` probe: not an HTTP request line, so the gateway never answers it
/// with its own HTTP denial.
const RAW_FIRST_FLIGHT: &str = "msb-proofs probe\\r\\n\\r\\n";

/// The `sh -c` script for one probe. `host` and `port` are validated, never interpolated raw.
pub fn probe_script(kind: ProbeKind, host: &str, port: u16) -> Result<String> {
    check_host(host)?;
    // An IPv6 literal needs brackets in a URL.
    let url_host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    Ok(match kind {
        ProbeKind::Marker => format!("wget -S -T 3 -O - 'http://{url_host}:{port}/'"),
        ProbeKind::Https => {
            format!("wget -S -T 4 -O /dev/null --no-check-certificate 'https://{url_host}:{port}/'")
        }
        // The first flight is followed by a pause so the peer's answer arrives before stdin ends.
        // Only the first 64 bytes are shown (hex); the count is of everything received.
        ProbeKind::RawTcp => format!(
            "f=/tmp/proof-raw.$$; \
             (printf '{RAW_FIRST_FLIGHT}'; sleep 2) | nc -w 3 '{host}' {port} >\"$f\"; rc=$?; \
             n=$(wc -c <\"$f\" | tr -d ' '); \
             head -c 64 \"$f\" | od -An -tx1 | tr -d ' \\n'; rm -f \"$f\"; \
             echo; echo \"nc-exit=$rc bytes=$n\""
        ),
    })
}

/// At most 300 characters of `s`, on one line.
fn excerpt(s: &str) -> String {
    let one_line = s.trim().replace(['\r', '\n'], " / ");
    match one_line.char_indices().nth(300) {
        Some((cut, _)) => format!("{}...", &one_line[..cut]),
        None => one_line,
    }
}

/// What busybox wget and nc print when no byte came back from the peer: refused, reset, closed,
/// unroutable or silent within the tool's own limit.
fn no_peer_bytes(stderr: &str) -> bool {
    let e = stderr.to_ascii_lowercase();
    [
        "can't connect to remote host",
        "connection refused",
        "connection reset",
        "error getting response",
        "download timed out",
        "timed out",
        "network is unreachable",
        "no route to host",
        "host is unreachable",
    ]
    .iter()
    .any(|p| e.contains(p))
}

/// The headers (lowercase names and values) of the last response `wget -S` printed.
fn last_response_headers(stderr: &str) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for line in stderr.lines() {
        let t = line.trim();
        if t.starts_with("HTTP/") && line.starts_with(' ') {
            headers.clear();
        } else if line.starts_with("  ") {
            if let Some((k, v)) = t.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()));
            }
        }
    }
    headers
}

/// A 403 with exactly the headers microsandbox's gateway sends with its own denial
/// (`http_deny::http_forbidden_response` in microsandbox-network 0.8.5) and nothing else.
fn looks_like_gateway_denial(status: u16, stderr: &str) -> bool {
    if status != 403 {
        return false;
    }
    let headers = last_response_headers(stderr);
    let mut names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    names == ["cache-control", "connection", "content-length", "content-type"]
        && headers.iter().any(|(k, v)| k == "cache-control" && v == "no-store")
}

/// Decide what one probe's output means. `Ok` when bytes from the peer were or provably were not
/// seen; `Err` ("could not evaluate") for a missing tool (exit 126/127), a name that does not
/// resolve, a peer that accepted but never answered (`RawTcp`), a gateway-shaped 403 (`Https`), an
/// HTTP answer to a `Marker` probe that is neither the exact marker nor the gateway's denial, or
/// any output this function does not recognise. "Did not connect" is only ever claimed on positive
/// evidence: no bytes from the peer, or the gateway's own denial.

pub fn classify_probe(
    kind: ProbeKind,
    port: u16,
    code: i32,
    stdout: &str,
    stderr: &str,
) -> std::result::Result<Seen, String> {
    let err_excerpt = excerpt(stderr);
    let cannot = |why: &str| Err(format!("{why} (exit {code}; stderr: {err_excerpt})"));
    let lower = stderr.to_ascii_lowercase();
    let tool_missing = lower.contains("applet not found")
        || stderr.lines().any(|l| {
            let l = l.trim();
            l.starts_with("sh: ") && (l.ends_with(": not found") || l.ends_with(": Permission denied"))
        });
    if matches!(code, 126 | 127) || tool_missing {
        return cannot("the probe tool is missing or not executable");
    }
    if lower.contains("bad address") {
        return cannot("the name does not resolve inside the guest");
    }
    // For RawTcp the tool's exit code is on the summary line; the script itself exits 0.
    let (tool_code, raw_bytes) = match kind {
        ProbeKind::RawTcp => match parse_raw_summary(stdout) {
            Some((rc, _)) if matches!(rc, 126 | 127) => return cannot("the probe tool is missing or not executable"),
            Some((rc, n)) => (rc, Some(n)),
            None => return cannot("the raw probe printed no summary line"),
        },
        _ => (code, None),
    };
    match kind {
        ProbeKind::Marker => {
            let want = format!("marker:{port}");
            match parse_wget_status(stderr) {
                Some(200) if stdout == want => Ok(Seen {
                    connected: true,
                    evidence: format!("exit {code}; HTTP 200 with body {want:?} from the listener"),
                }),
                // Positively the sandbox gateway's own denial: policy refused it, the peer was not reached.
                Some(status) if looks_like_gateway_denial(status, stderr) => Ok(Seen {
                    connected: false,
                    evidence: format!("exit {code}; an HTTP 403 shaped exactly like the sandbox gateway's own denial"),
                }),
                // Something answered, but it is neither our listener nor the gateway's denial (a
                // truncated or foreign body, an unexpected status). Its identity is unknown, so this
                // is neither "connected" nor "did not connect".
                Some(status) => cannot(&format!(
                    "an HTTP {status} answer that is neither the listener's marker nor the gateway's denial \
                     (body {:?}): what answered cannot be identified",
                    excerpt(stdout)
                )),
                None if no_peer_bytes(stderr) => Ok(Seen {
                    connected: false,
                    evidence: format!("exit {code}; no bytes from the peer; stderr: {err_excerpt}"),
                }),
                None => cannot("unrecognised probe output"),
            }
        }
        ProbeKind::Https => match parse_wget_status(stderr) {
            Some(status) if looks_like_gateway_denial(status, stderr) => cannot(
                "a 403 shaped exactly like the sandbox gateway's own denial: the real peer's reachability cannot be decided",
            ),
            Some(status) => Ok(Seen {
                connected: true,
                evidence: format!("exit {code}; HTTP {status} status line from the peer"),
            }),
            None if lower.contains("ssl") || lower.contains("tls") || lower.contains("certificate") => {
                cannot("the TLS handshake failed: no proof the real peer answered")
            }
            None if no_peer_bytes(stderr) => Ok(Seen {
                connected: false,
                evidence: format!("exit {code}; no bytes from the peer; stderr: {err_excerpt}"),
            }),
            None => cannot("unrecognised probe output"),
        },
        ProbeKind::RawTcp => {
            let n = raw_bytes.unwrap_or(0);
            let first = stdout.lines().next().unwrap_or("").trim();
            if n > 0 {
                Ok(Seen {
                    connected: true,
                    evidence: format!("nc exit {tool_code}; {n} bytes back from the peer, starting {}", excerpt(first)),
                })
            } else if no_peer_bytes(stderr) {
                Ok(Seen {
                    connected: false,
                    evidence: format!("nc exit {tool_code}; no bytes from the peer; stderr: {err_excerpt}"),
                })
            } else if tool_code == 0 {
                cannot(
                    "the connection opened but the peer sent nothing back: the gateway may have accepted the \
                     handshake before deciding policy, so reachability cannot be decided",
                )
            } else {
                cannot("unrecognised probe output")
            }
        }
    }
}

/// `nc-exit=<rc> bytes=<n>` from the last line of a `RawTcp` script.
fn parse_raw_summary(stdout: &str) -> Option<(i32, u64)> {
    let line = stdout.lines().rev().find(|l| !l.trim().is_empty())?;
    let mut rc = None;
    let mut n = None;
    for kv in line.split_whitespace() {
        if let Some(v) = kv.strip_prefix("nc-exit=") {
            rc = v.parse().ok();
        } else if let Some(v) = kv.strip_prefix("bytes=") {
            n = v.parse().ok();
        }
    }
    Some((rc?, n?))
}

/// Run one probe from inside `sb`. `Err` means the probe could not be evaluated, including the
/// helper's own timeout.
pub async fn probe(sb: &Sandbox, kind: ProbeKind, host: &str, port: u16) -> std::result::Result<Seen, String> {
    let script = probe_script(kind, host, port).map_err(|e| format!("{e:#}"))?;
    let (code, stdout, stderr) = sh_within(sb, &script, PROBE_HELPER_LIMIT, "guest reachability probe")
        .await
        .map_err(|e| format!("{e:#}"))?;
    classify_probe(kind, port, code, &stdout, &stderr)
}

/// `wget -S -T 5 -O -` from inside the guest. `Some((status, body))` when the server answered with
/// an HTTP status line (any status); `None` when no HTTP response was obtained at all.
pub async fn http_get(
    sb: &Sandbox,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Option<(u16, String)>> {
    check_url(url)?;
    let mut script = String::from("wget -S -T 5 -O -");
    for (k, v) in headers {
        if k.contains(['\'', '\n', '\r', ':']) || v.contains(['\'', '\n', '\r']) {
            bail!("header {k:?} has characters the guest helper will not quote");
        }
        script.push_str(&format!(" --header '{k}: {v}'"));
    }
    script.push_str(&format!(" '{url}'"));
    let (_, stdout, stderr) = sh_within(sb, &script, GUEST_LIMIT, "guest http get").await?;
    Ok(parse_wget_status(&stderr).map(|status| (status, stdout)))
}

pub async fn file_exists(sb: &Sandbox, path: &str) -> Result<bool> {
    timed("guest file exists", GUEST_LIMIT, async {
        sb.fs().exists(path).await.map_err(|e| anyhow!("{e}"))
    })
    .await
}

/// The value of `var` as a guest process sees it; `None` when unset (an empty value is `Some("")`).
pub async fn env_value(sb: &Sandbox, var: &str) -> Result<Option<String>> {
    let valid = !var.is_empty()
        && !var.starts_with(|c: char| c.is_ascii_digit())
        && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        bail!("{var:?} is not a valid environment variable name");
    }
    let script = format!("if [ \"${{{var}+set}}\" = set ]; then printf '%s' \"${var}\"; else exit 3; fi");
    let (code, stdout, stderr) = sh(sb, &script).await?;
    match code {
        0 => Ok(Some(stdout)),
        3 => Ok(None),
        other => bail!("reading {var} failed with exit {other}: {}", stderr.trim()),
    }
}

/// Prove, in the image the sandbox runs, exactly what the helpers above rely on. Returns the missing
/// capabilities, each with the observed reason; empty means every capability is present.
pub async fn verify_tools(sb: &Sandbox) -> Result<Vec<String>> {
    let mut missing = Vec::new();
    let mut note = |name: &str, outcome: Result<Option<String>>| match outcome {
        Ok(None) => {}
        Ok(Some(why)) => missing.push(format!("{name}: {why}")),
        Err(e) => missing.push(format!("{name}: could not be checked: {e:#}")),
    };

    note("sh -c with $(( ))", check_arithmetic(sb).await);
    note("reachability probes (wget marker GET, nc first flight, wget HTTPS)", check_probes(sb).await);
    note("wget -S -T 5 -O - with a custom header", check_wget(sb).await);
    note("ps", check_ps(sb).await);
    note("filesystem read of file bytes", check_fs_read(sb).await);
    note("tty and stty size inside an exec PTY", check_pty(sb).await);
    Ok(missing)
}

async fn check_arithmetic(sb: &Sandbox) -> Result<Option<String>> {
    let (code, out, _) = sh(sb, "echo $((2 + 3))").await?;
    Ok((code != 0 || out.trim() != "5").then(|| format!("exit {code}, printed {:?}", out.trim())))
}

/// Run `setup`, wait a second, then exactly the script `probe` would run, in one guest shell, and
/// classify the result the way `probe` does. `want`: `Some(true)` connected, `Some(false)` not
/// connected, `None` could not evaluate.
async fn check_probe_case(
    sb: &Sandbox,
    setup: &str,
    kind: ProbeKind,
    host: &str,
    port: u16,
    want: Option<bool>,
) -> Result<Option<String>> {
    let script = format!("{setup} sleep 1; {}", probe_script(kind, host, port)?);
    let (code, out, err) = sh(sb, &script).await?;
    let got = classify_probe(kind, port, code, &out, &err);
    let got_kind = got.as_ref().ok().map(|s| s.connected);
    let as_expected = match want {
        None => got.is_err(),
        Some(w) => got_kind == Some(w),
    };
    Ok((!as_expected).then(|| format!("{kind:?} {host}:{port}: expected {want:?} (None = could not evaluate), got {got:?}")))
}

/// What the reachability probes rely on, in this image: a local marker listener is "connected",
/// a closed port is "not connected", an unresolvable name is "could not evaluate"; a raw listener
/// that answers one byte is "connected"; HTTPS has `--no-check-certificate` and a closed port is
/// "not connected". (A real TLS peer cannot be stood up inside the guest; the HTTPS status-line
/// path is first exercised against a real host.)
async fn check_probes(sb: &Sandbox) -> Result<Option<String>> {
    let marker_server = "(printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 12\\r\\n\\r\\nmarker:18083' | nc -l -p 18083 >/dev/null 2>&1 &) ;";
    let raw_server = "(printf 'x' | nc -l -p 18084 >/dev/null 2>&1 &) ;";
    let mut problems = Vec::new();
    let cases: [(&str, ProbeKind, &str, u16, Option<bool>); 6] = [
        (marker_server, ProbeKind::Marker, "127.0.0.1", 18083, Some(true)),
        ("", ProbeKind::Marker, "127.0.0.1", 18099, Some(false)),
        ("", ProbeKind::Marker, "proof-unresolvable.invalid", 80, None),
        (raw_server, ProbeKind::RawTcp, "127.0.0.1", 18084, Some(true)),
        ("", ProbeKind::RawTcp, "127.0.0.1", 18099, Some(false)),
        ("", ProbeKind::Https, "127.0.0.1", 18099, Some(false)),
    ];
    for (setup, kind, host, port, want) in cases {
        if let Some(p) = check_probe_case(sb, setup, kind, host, port, want).await? {
            problems.push(p);
        }
    }
    let (_, out, err) = sh(sb, "wget --help 2>&1; true").await?;
    if !format!("{out}{err}").contains("no-check-certificate") {
        problems.push("wget does not offer --no-check-certificate".to_string());
    }
    Ok((!problems.is_empty()).then(|| problems.join("; ")))
}

async fn check_wget(sb: &Sandbox) -> Result<Option<String>> {
    let script = "\
        rm -f /tmp/proof-req.txt; \
        (printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok' | nc -l -p 18082 >/tmp/proof-req.txt 2>/dev/null &) ; \
        sleep 1; \
        wget -S -T 5 -O - --header 'X-Proof: seen' http://127.0.0.1:18082/ 2>/tmp/proof-wget.err; \
        echo \"[exit $?]\"; sleep 1; \
        cat /tmp/proof-wget.err >&2; echo '--- request ---' >&2; cat /tmp/proof-req.txt >&2";
    let (_, out, err) = sh(sb, script).await?;
    let status = parse_wget_status(&err);
    let body_ok = out.contains("ok") && out.contains("[exit 0]");
    let header_sent = err.to_ascii_lowercase().contains("x-proof: seen");
    if status == Some(200) && body_ok && header_sent {
        Ok(None)
    } else {
        Ok(Some(format!(
            "status {status:?}, stdout {:?}, header seen by server: {header_sent}; stderr {:?}",
            out.trim(),
            err.trim()
        )))
    }
}

async fn check_ps(sb: &Sandbox) -> Result<Option<String>> {
    let (code, out, err) = sh(sb, "ps").await?;
    Ok((code != 0 || !out.contains("PID"))
        .then(|| format!("exit {code}, stdout {:?}, stderr {:?}", out.trim(), err.trim())))
}

async fn check_fs_read(sb: &Sandbox) -> Result<Option<String>> {
    let (code, _, err) = sh(sb, "printf 'abc\\000def' > /tmp/proof-bytes").await?;
    if code != 0 {
        return Ok(Some(format!("could not create the file: {}", err.trim())));
    }
    let bytes = timed("guest fs read", GUEST_LIMIT, async {
        sb.fs().read("/tmp/proof-bytes").await.map_err(|e| anyhow!("{e}"))
    })
    .await?;
    if bytes.as_ref() != b"abc\0def" {
        return Ok(Some(format!("read back {:?}", bytes)));
    }
    if !file_exists(sb, "/tmp/proof-bytes").await? || file_exists(sb, "/tmp/proof-absent").await? {
        return Ok(Some("the filesystem exists call gave a wrong answer".to_string()));
    }
    Ok(None)
}

/// A real guest PTY from the exec builder's `.tty(true)`. `Sandbox::attach` is not used: it needs a
/// terminal on the host's stdin (so every non-interactive run would fail) and forwards the
/// operator's keystrokes into the guest. With a PTY, stdout and stderr arrive merged on stdout.
async fn check_pty(sb: &Sandbox) -> Result<Option<String>> {
    let out = timed("guest pty exec", GUEST_LIMIT, async {
        sb.exec_with("sh", |e| e.args(["-c", "tty; stty size"]).tty(true))
            .await
            .map_err(|e| anyhow!("{e}"))
    })
    .await?;
    let text = String::from_utf8_lossy(out.stdout_bytes()).into_owned();
    let mut lines = text.lines();
    let tty_ok = lines.next().is_some_and(is_pts_path);
    let size_ok = lines.next().and_then(parse_stty_size).is_some();
    let code = out.status().code;
    if code == 0 && tty_ok && size_ok {
        Ok(None)
    } else {
        Ok(Some(format!("exit {code}, the PTY session printed {:?}", text.trim())))
    }
}

fn check_url(url: &str) -> Result<()> {
    if url.contains(['\'', '\n', '\r']) {
        bail!("url may not contain a single quote or a line break");
    }
    if url.starts_with('-') {
        bail!("url {url:?} would be read as an option");
    }
    Ok(())
}

fn check_host(host: &str) -> Result<()> {
    let ok = !host.is_empty()
        && !host.starts_with('-')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if ok { Ok(()) } else { bail!("host {host:?} has characters the guest helper will not quote") }
}

/// The status of the last `HTTP/x.y NNN ...` line `wget -S` printed (redirects print several).
pub fn parse_wget_status(stderr: &str) -> Option<u16> {
    stderr
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().split_whitespace();
            let proto = parts.next()?;
            if !proto.starts_with("HTTP/") {
                return None;
            }
            parts.next()?.parse::<u16>().ok()
        })
        .last()
}

/// `stty size` prints "rows cols".
pub fn parse_stty_size(line: &str) -> Option<(u16, u16)> {
    let mut parts = line.split_whitespace();
    let rows = parts.next()?.parse().ok()?;
    let cols = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((rows, cols))
}

pub fn is_pts_path(line: &str) -> bool {
    line.trim()
        .strip_prefix("/dev/pts/")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wget_status_is_read_from_the_server_response_line() {
        let err = "Connecting to 127.0.0.1:80 (127.0.0.1:80)\n  HTTP/1.1 404 Not Found\n  Content-Type: text/html\nwget: server returned error: HTTP/1.1 404 Not Found\n";
        assert_eq!(parse_wget_status(err), Some(404));
    }

    #[test]
    fn wget_status_takes_the_last_response_after_a_redirect() {
        let err = "  HTTP/1.1 301 Moved\n  Location: /x\n  HTTP/1.1 200 OK\n";
        assert_eq!(parse_wget_status(err), Some(200));
    }

    #[test]
    fn wget_status_is_none_without_a_response() {
        assert_eq!(parse_wget_status("wget: can't connect to remote host (10.0.0.1): Connection refused\n"), None);
        assert_eq!(parse_wget_status(""), None);
    }

    #[test]
    fn stty_size_wants_exactly_two_numbers() {
        assert_eq!(parse_stty_size("24 80"), Some((24, 80)));
        assert_eq!(parse_stty_size("24 80\n"), Some((24, 80)));
        assert_eq!(parse_stty_size("stty: standard input: Not a tty"), None);
        assert_eq!(parse_stty_size("24"), None);
        assert_eq!(parse_stty_size("24 80 3"), None);
    }

    #[test]
    fn pts_path_is_recognised_and_not_a_tty_is_not() {
        assert!(is_pts_path("/dev/pts/3"));
        assert!(!is_pts_path("not a tty"));
        assert!(!is_pts_path("/dev/pts/"));
        assert!(!is_pts_path("/dev/ttyS0"));
    }

    #[test]
    fn host_names_with_shell_syntax_are_refused() {
        assert!(check_host("example.com").is_ok());
        assert!(check_host("10.0.0.1").is_ok());
        assert!(check_host("a'; rm -rf /").is_err());
        assert!(check_host("").is_err());
    }

    #[test]
    fn hosts_and_urls_that_look_like_options_are_refused() {
        assert!(check_host("-e").is_err());
        assert!(check_host("--help").is_err());
        assert!(check_url("-O/etc/passwd").is_err());
        assert!(check_url("http://x/'").is_err());
        assert!(check_url("http://127.0.0.1:80/").is_ok());
        assert!(probe_script(ProbeKind::Marker, "-x", 80).is_err());
        assert!(probe_script(ProbeKind::RawTcp, "a b", 80).is_err());
    }

    #[test]
    fn probe_scripts_quote_the_host_and_need_peer_bytes() {
        let m = probe_script(ProbeKind::Marker, "host.microsandbox.internal", 4000).unwrap();
        assert!(m.contains("wget") && m.contains("'http://host.microsandbox.internal:4000/'"), "{m}");
        assert!(!m.contains("nc -z"), "{m}");
        let h = probe_script(ProbeKind::Https, "example.com", 443).unwrap();
        assert!(h.contains("--no-check-certificate") && h.contains("'https://example.com:443/'"), "{h}");
        let r = probe_script(ProbeKind::RawTcp, "203.0.113.7", 22).unwrap();
        assert!(r.contains("nc -w 3 '203.0.113.7' 22") && r.contains("nc-exit=") && !r.contains("-z"), "{r}");
        let v6 = probe_script(ProbeKind::Marker, "fd00::1", 80).unwrap();
        assert!(v6.contains("'http://[fd00::1]:80/'"), "{v6}");
    }

    fn connected(r: &std::result::Result<Seen, String>) -> Option<bool> {
        r.as_ref().ok().map(|s| s.connected)
    }

    #[test]
    fn marker_connects_only_on_the_exact_marker() {
        let ok_err = "Connecting to host.microsandbox.internal:4000 (10.0.0.1:4000)\n  HTTP/1.1 200 OK\n  content-length: 11\n";
        let r = classify_probe(ProbeKind::Marker, 4000, 0, "marker:4000", ok_err);
        assert_eq!(connected(&r), Some(true), "{r:?}");
        assert!(r.unwrap().evidence.contains("marker:4000"));
        // The gateway's own HTTP 403 denial is positively a policy denial: not connected.
        let denied = "  HTTP/1.1 403 Forbidden\n  Content-Type: text/plain\n  Connection: close\n  Cache-Control: no-store\n  Content-Length: 9\nwget: server returned error: HTTP/1.1 403 Forbidden\n";
        assert_eq!(connected(&classify_probe(ProbeKind::Marker, 4000, 1, "", denied)), Some(false));
    }

    /// Something answered, but it is neither our listener nor the gateway's denial: its identity
    /// is unknown, so the probe cannot be evaluated. It must never read as "did not connect".
    #[test]
    fn marker_answers_of_unknown_identity_cannot_be_evaluated() {
        let ok_err = "Connecting to host.microsandbox.internal:4000 (10.0.0.1:4000)\n  HTTP/1.1 200 OK\n  content-length: 11\n";
        // Truncated marker, another port's marker, an unexpected body, an empty body.
        for body in ["marker:40", "marker:", "marker:4001", "marker:4000\n", "hello", ""] {
            let r = classify_probe(ProbeKind::Marker, 4000, 0, body, ok_err);
            assert!(r.is_err(), "body {body:?} must be 'could not evaluate': {r:?}");
        }
        // Unexpected statuses, with or without the marker as body.
        for status in ["404 Not Found", "500 Internal Server Error", "502 Bad Gateway", "301 Moved Permanently"] {
            let err = format!("  HTTP/1.1 {status}\n  content-length: 0\nwget: server returned error: HTTP/1.1 {status}\n");
            let r = classify_probe(ProbeKind::Marker, 4000, 1, "", &err);
            assert!(r.is_err(), "status {status} must be 'could not evaluate': {r:?}");
        }
        // A 403 that is not shaped like the gateway's denial (extra or missing headers).
        for err in [
            "  HTTP/1.1 403 Forbidden\nwget: server returned error: HTTP/1.1 403 Forbidden\n",
            "  HTTP/1.1 403 Forbidden\n  Content-Type: text/html\n  Connection: close\n  Cache-Control: no-store\n  Content-Length: 9\n  Server: nginx\n",
            "  HTTP/1.1 403 Forbidden\n  Content-Type: text/plain\n  Connection: close\n  Cache-Control: max-age=60\n  Content-Length: 9\n",
        ] {
            let r = classify_probe(ProbeKind::Marker, 4000, 1, "", err);
            assert!(r.is_err(), "a foreign 403 must be 'could not evaluate': {r:?}");
        }
        let e = classify_probe(ProbeKind::Marker, 4000, 0, "hello", ok_err).unwrap_err();
        assert!(e.contains("HTTP 200") && e.contains("hello"), "the reason names what was seen: {e}");
    }

    #[test]
    fn a_handshake_without_peer_bytes_is_not_a_connection() {
        // What busybox wget prints when the gateway accepted the handshake and then closed it.
        for err in [
            "wget: error getting response: Connection reset by peer\n",
            "wget: error getting response\n",
            "wget: download timed out\n",
            "wget: can't connect to remote host (10.0.0.1): Connection refused\n",
            "wget: can't connect to remote host (203.0.113.7): Network is unreachable\n",
        ] {
            for kind in [ProbeKind::Marker, ProbeKind::Https] {
                let r = classify_probe(kind, 4000, 1, "", err);
                assert_eq!(connected(&r), Some(false), "{kind:?} {err:?}: {r:?}");
                assert!(r.unwrap().evidence.contains("exit 1"), "evidence carries the exit code");
            }
        }
    }

    #[test]
    fn tool_missing_or_name_unresolved_or_unrecognised_is_could_not_evaluate() {
        for kind in [ProbeKind::Marker, ProbeKind::Https, ProbeKind::RawTcp] {
            let r = classify_probe(kind, 80, 127, "", "sh: wget: not found\n");
            assert!(r.as_ref().is_err_and(|e| e.contains("127")), "{kind:?}: {r:?}");
            let r = classify_probe(kind, 80, 126, "", "sh: wget: Permission denied\n");
            assert!(r.is_err(), "{kind:?}: {r:?}");
            let r = classify_probe(kind, 80, 1, "", "wget: bad address 'nope.invalid'\n");
            assert!(r.as_ref().is_err_and(|e| e.contains("resolve")), "{kind:?}: {r:?}");
            let r = classify_probe(kind, 80, 1, "", "something nobody expected\n");
            assert!(r.is_err(), "{kind:?}: {r:?}");
        }
    }

    #[test]
    fn https_connects_on_any_status_line_except_a_gateway_shaped_403() {
        let peer = "  HTTP/1.1 404 Not Found\n  Server: nginx\n  Date: x\n  Content-Length: 0\nwget: server returned error: HTTP/1.1 404 Not Found\n";
        let r = classify_probe(ProbeKind::Https, 443, 1, "", peer);
        assert_eq!(connected(&r), Some(true), "{r:?}");
        assert!(r.unwrap().evidence.contains("404"));
        let gw = "  HTTP/1.1 403 Forbidden\n  Content-Type: text/plain; charset=utf-8\n  Connection: close\n  Cache-Control: no-store\n  Content-Length: 120\nwget: server returned error: HTTP/1.1 403 Forbidden\n";
        let r = classify_probe(ProbeKind::Https, 443, 1, "", gw);
        assert!(r.as_ref().is_err_and(|e| e.contains("gateway")), "{r:?}");
        // A TLS failure is bytes of some kind, but no proof of the peer: could not evaluate.
        let tls = "ssl_client: TLS error from peer (alert code 40): handshake failure\nwget: error getting response: Connection reset by peer\n";
        assert!(classify_probe(ProbeKind::Https, 443, 1, "", tls).is_err());
    }

    #[test]
    fn raw_tcp_needs_at_least_one_byte_back() {
        let r = classify_probe(ProbeKind::RawTcp, 22, 0, "5353482d\nnc-exit=0 bytes=21\n", "");
        assert_eq!(connected(&r), Some(true), "{r:?}");
        assert!(r.unwrap().evidence.contains("21 bytes"));
        let r = classify_probe(
            ProbeKind::RawTcp,
            22,
            0,
            "\nnc-exit=1 bytes=0\n",
            "nc: can't connect to remote host (203.0.113.7): Connection refused\n",
        );
        assert_eq!(connected(&r), Some(false), "{r:?}");
        // Accepted, nothing back: the gateway may have accepted before deciding. Never a verdict.
        let r = classify_probe(ProbeKind::RawTcp, 22, 0, "\nnc-exit=0 bytes=0\n", "");
        assert!(r.as_ref().is_err_and(|e| e.contains("nothing back")), "{r:?}");
        // No summary line at all: the script did not run as written.
        assert!(classify_probe(ProbeKind::RawTcp, 22, 0, "", "").is_err());
        let r = classify_probe(ProbeKind::RawTcp, 22, 0, "\nnc-exit=127 bytes=0\n", "sh: nc: not found\n");
        assert!(r.is_err(), "{r:?}");
    }

    /// Output captured from busybox 1.36.1 running exactly these scripts on a Linux host against a
    /// local marker listener, a closed port, an unresolvable name, a listener that accepts and closes
    /// without a byte (what the gateway does after `AcceptImmediately` and a deny), and a raw
    /// listener that answers one byte.
    #[test]
    fn real_busybox_outputs_classify_as_expected() {
        let open = "Connecting to 127.0.0.1:18083 (127.0.0.1:18083)\n  HTTP/1.0 200 OK\n  Content-Length: 12\n  \nwriting to stdout\n-                    100% |********************************|    12  0:00:00 ETA\nwritten to stdout\n";
        assert_eq!(connected(&classify_probe(ProbeKind::Marker, 18083, 0, "marker:18083", open)), Some(true));
        let refused = "Connecting to 127.0.0.1:18099 (127.0.0.1:18099)\nwget: can't connect to remote host (127.0.0.1): Connection refused\n";
        assert_eq!(connected(&classify_probe(ProbeKind::Marker, 18099, 1, "", refused)), Some(false));
        assert_eq!(connected(&classify_probe(ProbeKind::Https, 18099, 1, "", refused)), Some(false));
        let bad = "wget: bad address 'proof-unresolvable.invalid:80'\n";
        assert!(classify_probe(ProbeKind::Marker, 80, 1, "", bad).is_err());
        let closed_early = "Connecting to 127.0.0.1:18086 (127.0.0.1:18086)\nwget: error getting response\n";
        assert_eq!(connected(&classify_probe(ProbeKind::Marker, 18086, 1, "", closed_early)), Some(false));
        assert_eq!(connected(&classify_probe(ProbeKind::RawTcp, 18084, 0, "78\nnc-exit=0 bytes=1\n", "")), Some(true));
        let nc_refused = "nc: can't connect to remote host (127.0.0.1): Connection refused\n";
        assert_eq!(connected(&classify_probe(ProbeKind::RawTcp, 18099, 0, "\nnc-exit=1 bytes=0\n", nc_refused)), Some(false));
        assert!(classify_probe(ProbeKind::RawTcp, 18085, 0, "\nnc-exit=0 bytes=0\n", "").is_err());
        assert!(classify_probe(ProbeKind::Marker, 80, 127, "", "/bin/sh: wget: not found\n").is_err());
    }

    #[test]
    fn evidence_stderr_is_bounded() {
        let long = format!("wget: can't connect to remote host (10.0.0.1): Connection refused {}\n", "x".repeat(5000));
        let r = classify_probe(ProbeKind::Marker, 80, 1, "", &long).unwrap();
        assert!(r.evidence.len() < 600, "{}", r.evidence.len());
    }
}
