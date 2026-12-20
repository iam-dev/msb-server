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
    /// A 401 carrying the test gateway marker establishes network reachability.
    IdentityGateway,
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
    /// A raw TCP connection to a TLS listener. Send a ClientHello over nc and require a complete
    /// ServerHello as first-flight evidence. This probe sends no HTTP request. The caller must
    /// disable gateway TLS interception for this hostname so only the peer can reply.
    TlsTcp,
    /// DNS over TCP (RFC 7766): send a length-prefixed DNS query and require a valid DNS response
    /// with a matching transaction ID. A TCP handshake alone is not evidence; malformed, truncated,
    /// or unrelated responses are not evidence of reachability.
    DnsTcp,
}

/// A probe that could be evaluated: whether bytes came back from the real peer, and the evidence
/// (exit code, byte counts or a sanitized stderr category).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub connected: bool,
    pub evidence: String,
}

pub(crate) const IDENTITY_GATEWAY_MARKER: &str = "msb-proofs identity gateway";
pub(crate) const TLS_TCP_NO_REPLY: &str = "nc exited without a TLS reply";

/// The guest-side tools' own limits: connect 3 s, idle read 3 s (HTTPS: 4 s per operation).
/// The helper's wall-clock limit covers them plus exec overhead; its expiry is "could not evaluate".
pub const PROBE_HELPER_LIMIT: Duration = Duration::from_secs(10);

/// First flight of a `RawTcp` probe: not an HTTP request line, so the gateway never answers it
/// with its own HTTP denial.
const RAW_FIRST_FLIGHT: &str = "msb-proofs probe\\r\\n\\r\\n";

/// DNS-over-TCP query for `example.com.` A/IN (RFC 7766 length prefix + DNS message).
/// Fixed ID 0xA1B2 so the response can be matched without parsing the question section.
const DNS_TCP_QUERY: &[u8] = &[
    0x00, 0x1d, // TCP length = 29
    0xa1, 0xb2, // ID
    0x01, 0x00, // flags: RD
    0x00, 0x01, // QDCOUNT
    0x00, 0x00, // ANCOUNT
    0x00, 0x00, // NSCOUNT
    0x00, 0x00, // ARCOUNT
    0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, // QNAME
    0x00, 0x01, // QTYPE = A
    0x00, 0x01, // QCLASS = IN
];
const DNS_TCP_QUERY_ID: [u8; 2] = [0xa1, 0xb2];

// Expected question section (QNAME + QTYPE + QCLASS) for example.com A IN.
const DNS_EXPECTED_QUESTION: &[u8] = &[
    0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
    0x01, // QTYPE A
    0x00, 0x01, // QCLASS IN
];

fn printf_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "\\x{b:02x}");
    }
    out
}

fn tls_client_hello(host: &str) -> Result<Vec<u8>> {
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let server = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let mut client = rustls::ClientConnection::new(std::sync::Arc::new(config), server)?;
    let mut hello = Vec::new();
    client.write_tls(&mut hello)?;
    Ok(hello)
}

fn is_tls_server_hello(bytes: &[u8]) -> bool {
    // TLS Handshake record (22), followed by a ServerHello message (2). The
    // minimum 38-byte body contains version, random, empty session ID, cipher and compression.
    let [
        22,
        3,
        1..=3,
        record_hi,
        record_lo,
        2,
        hello_hi,
        hello_mid,
        hello_lo,
        ..,
    ] = bytes
    else {
        return false;
    };
    let record_len = usize::from(u16::from_be_bytes([*record_hi, *record_lo]));
    let hello_len = u32::from_be_bytes([0, *hello_hi, *hello_mid, *hello_lo]) as usize;
    hello_len >= 38 && hello_len + 4 <= record_len && record_len + 5 <= bytes.len()
}

/// The `sh -c` script for one probe. `host` and `port` are validated, never interpolated raw.
pub fn probe_script(kind: ProbeKind, host: &str, port: u16) -> Result<String> {
    probe_script_path(kind, host, port, "/")
}

/// A request path the Marker script may carry: absolute, short, and only characters that are
/// safe inside the script's single quotes.
pub fn check_path(path: &str) -> Result<()> {
    let ok = path.starts_with('/')
        && path.len() <= 128
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        bail!("path {path:?} has characters the guest helper will not send")
    }
}

/// `probe_script`, with `path` as the Marker request's path (other kinds ignore it). A caller
/// uses this to give each request a unique path, so a controlled listener's record can attribute
/// it.
pub fn probe_script_path(kind: ProbeKind, host: &str, port: u16, path: &str) -> Result<String> {
    check_host(host)?;
    check_path(path)?;
    // An IPv6 literal needs brackets in a URL.
    let url_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok(match kind {
        // Raw HTTP over nc, not wget: busybox wget hides the headers and body of an error
        // response, and those are what tell the gateway's own 403 from anything else. At most
        // 2048 bytes of the answer are shown; the count is of everything received.
        ProbeKind::Marker | ProbeKind::IdentityGateway => {
            // BusyBox nc needs two -v flags to report ECONNREFUSED.
            let nc = if kind == ProbeKind::IdentityGateway {
                "LC_ALL=C nc -vv"
            } else {
                "nc"
            };
            format!(
                "f=/tmp/proof-http.$$; \
             (printf 'GET {path} HTTP/1.0\\r\\nHost: {url_host}:{port}\\r\\nConnection: close\\r\\n\\r\\n'; sleep 2) \
             | {nc} -w 3 '{host}' {port} >\"$f\"; rc=$?; \
             n=$(wc -c <\"$f\" | tr -d ' '); \
             head -c 2048 \"$f\"; rm -f \"$f\"; \
             echo; echo \"nc-exit=$rc bytes=$n\""
            )
        }
        ProbeKind::Https => {
            format!("wget -S -T 4 -O /dev/null --no-check-certificate 'https://{url_host}:{port}/'")
        }
        // The first flight is followed by a pause so the peer's answer arrives before stdin ends.
        // Capture the first response record for TLS and only a bounded prefix for ordinary TCP.
        ProbeKind::RawTcp | ProbeKind::TlsTcp => {
            let (payload, capture) = if kind == ProbeKind::TlsTcp {
                (printf_bytes(&tls_client_hello(host)?), 4096)
            } else {
                (RAW_FIRST_FLIGHT.to_owned(), 64)
            };
            format!(
                "f=/tmp/proof-raw.$$; \
             (printf '{payload}'; sleep 2) | nc -w 3 '{host}' {port} >\"$f\"; rc=$?; \
             n=$(wc -c <\"$f\" | tr -d ' '); \
             head -c {capture} \"$f\" | od -An -tx1 | tr -d ' \\n'; rm -f \"$f\"; \
             echo; echo \"nc-exit=$rc bytes=$n\""
            )
        }
        // DNS over TCP: send a length-prefixed query and capture the response bytes. The response is
        // validated in Rust (matching transaction ID and DNS header), not by the guest.
        ProbeKind::DnsTcp => {
            let payload = printf_bytes(DNS_TCP_QUERY);
            format!(
                "f=/tmp/proof-dns.$$; \
                 (printf '{payload}'; sleep 2) | nc -w 3 '{host}' {port} >\"$f\"; rc=$?; \
                 n=$(wc -c <\"$f\" | tr -d ' '); \
                 head -c 4096 \"$f\" | od -An -tx1 | tr -d ' \\n'; rm -f \"$f\"; \
                 echo; echo \"nc-exit=$rc bytes=$n\""
            )
        }
    })
}

/// A sanitized, non-sensitive category for tool stderr. The original stderr may contain
/// server-controlled data, so it is only used internally for classification.
fn sanitize_tool_error(stderr: &str) -> String {
    let e = stderr.to_ascii_lowercase();
    let kind = if is_tool_timeout(&e) {
        "timed out"
    } else if e.contains("connection refused") {
        "connection refused"
    } else if e.contains("connection reset") {
        "connection reset"
    } else if e.contains("no route to host") {
        "no route to host"
    } else if e.contains("host is unreachable") {
        "host is unreachable"
    } else if e.contains("network is unreachable") {
        "network is unreachable"
    } else if e.contains("can't connect to remote host") {
        "can't connect to remote host"
    } else if e.contains("bad address") {
        "bad address"
    } else if e.contains("ssl") || e.contains("tls") || e.contains("certificate") {
        "tls/ssl error"
    } else if e.contains("applet not found")
        || e.contains("not found")
        || e.contains("permission denied")
    {
        "tool missing or not executable"
    } else if e.contains("invalid option")
        || e.contains("unrecognized option")
        || e.contains("usage:")
    {
        "tool rejected its options"
    } else if e.trim().is_empty() {
        "no stderr"
    } else {
        "unrecognized tool error"
    };
    kind.to_string()
}

/// Explicit tool-level timeout messages. A timeout means the probe could not be evaluated: it does
/// not prove the peer was unreachable (the gateway may have accepted and stalled the connection).
fn is_tool_timeout(text: &str) -> bool {
    let e = text.to_ascii_lowercase();
    ["download timed out", "timed out", "timeout"]
        .iter()
        .any(|p| e.contains(p))
}

/// What busybox wget and nc print when no byte came back from the peer: explicit, documented
/// negative outcomes only. Generic connection/tool failures (e.g. "can't connect to remote host"
/// without a recognized reason, bare "error getting response", permission/resource errors) are not
/// treated as negative evidence. Tool-level timeouts are handled separately as unevaluable.
fn no_peer_bytes(stderr: &str) -> bool {
    let e = stderr.to_ascii_lowercase();
    [
        "connection refused",
        "connection reset",
        "network is unreachable",
        "no route to host",
        "host is unreachable",
    ]
    .iter()
    .any(|p| e.contains(p))
}

/// Signal-related exit codes (128+signal) mean the command was interrupted; they are not
/// reachability evidence.
fn is_signal_exit(code: i32) -> bool {
    (129..=255).contains(&code)
}

/// The identity proof only accepts a diagnosed refusal. BusyBox can return exit 1
/// on connect timeout and exit 0 on idle timeout, with no reliable exit-code distinction.
pub(crate) fn identity_connection_refused(code: i32, stderr: &str) -> bool {
    code == 1
        && !is_tool_timeout(stderr)
        && stderr.lines().any(|line| {
            let line = line.trim().to_ascii_lowercase();
            line == "connection refused" || line.ends_with(": connection refused")
        })
}

/// Whether a no-bytes `nc` result is confirmed negative evidence rather than an interrupted or
/// unknown failure. Only documented outcomes count: a refusal/reset/unreachable message, busybox's
/// silent exit 1 on a refused connection, and (for `Marker`) the gateway's silent close, which the
/// always-answering listener distinguishes from a reached peer. Signal-interrupted commands are
/// never treated as negative evidence.
fn nc_without_bytes_is_negative(kind: ProbeKind, tool_code: i32, stderr: &str) -> bool {
    if kind == ProbeKind::IdentityGateway {
        return identity_connection_refused(tool_code, stderr);
    }
    if is_signal_exit(tool_code) {
        return false;
    }
    no_peer_bytes(stderr)
        || (tool_code == 1 && stderr.trim().is_empty())
        || (tool_code == 0 && kind == ProbeKind::Marker)
}

/// One raw HTTP response as a `Marker` probe printed it: status, headers (lowercase names and
/// values) and body. `None` unless it starts with an HTTP status line and the header block is
/// complete.
type RawHttp<'a> = (u16, Vec<(String, String)>, &'a str);

fn parse_raw_http(response: &str) -> Option<RawHttp<'_>> {
    let (head, body) = response
        .split_once("\r\n\r\n")
        .or_else(|| response.split_once("\n\n"))?;
    let mut lines = head.lines();
    let mut status_line = lines.next()?.split_whitespace();
    if !status_line.next()?.starts_with("HTTP/") {
        return None;
    }
    let status = status_line.next()?.parse::<u16>().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()));
    }
    Some((status, headers, body))
}

/// A 403 with exactly the headers microsandbox's gateway sends with its own denial
/// (`http_deny::http_forbidden_response` in microsandbox-network 0.8.5) and nothing else.
fn looks_like_gateway_denial(status: u16, headers: &[(String, String)]) -> bool {
    if status != 403 {
        return false;
    }
    let mut names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    names
        == [
            "cache-control",
            "connection",
            "content-length",
            "content-type",
        ]
        && headers
            .iter()
            .any(|(k, v)| k == "cache-control" && v == "no-store")
}

/// The part of a `Marker` script's output before its summary line: the raw response.
fn raw_response(stdout: &str) -> &str {
    let end = stdout.rfind("\nnc-exit=").unwrap_or(stdout.len());
    &stdout[..end]
}

fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

fn dns_read_name(msg: &[u8], mut off: usize) -> std::result::Result<usize, String> {
    // Returns offset after the name. Handles compression pointers with a hop limit.
    let mut hops = 0usize;
    let mut jumped: Option<usize> = None;
    loop {
        if off >= msg.len() {
            return Err("DNS name extends past message".to_string());
        }
        let len = msg[off];
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= msg.len() {
                return Err("DNS compressed name pointer is truncated".to_string());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (msg[off + 1] as usize);
            if ptr >= msg.len() {
                return Err("DNS compressed name pointer out of range".to_string());
            }
            if jumped.is_none() {
                jumped = Some(off + 2);
            }
            off = ptr;
            hops += 1;
            if hops > 20 {
                return Err("DNS compressed name pointer loop".to_string());
            }
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err("DNS name label has invalid prefix bits".to_string());
        }
        off += 1;
        let l = len as usize;
        if off + l > msg.len() {
            return Err("DNS name label extends past message".to_string());
        }
        if l == 0 {
            break;
        }
        off += l;
        hops += 1;
        if hops > 50 {
            return Err("DNS name too long".to_string());
        }
    }
    Ok(jumped.unwrap_or(off))
}

fn dns_skip_question(msg: &[u8], off: usize) -> std::result::Result<usize, String> {
    let off = dns_read_name(msg, off)?;
    if off + 4 > msg.len() {
        return Err("DNS question is truncated".to_string());
    }
    Ok(off + 4)
}

fn dns_skip_rr(msg: &[u8], off: usize) -> std::result::Result<usize, String> {
    let off = dns_read_name(msg, off)?;
    if off + 10 > msg.len() {
        return Err("DNS resource record header is truncated".to_string());
    }
    let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
    let end = off + 10 + rdlen;
    if end > msg.len() {
        return Err("DNS resource record data is truncated".to_string());
    }
    Ok(end)
}

pub(crate) fn classify_dns_tcp_response(
    bytes: &[u8],
    expected_id: [u8; 2],
) -> std::result::Result<String, String> {
    if bytes.len() < 2 + 12 {
        return Err(format!(
            "truncated DNS/TCP response ({} bytes)",
            bytes.len()
        ));
    }
    let declared = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if declared < 12 {
        return Err(format!("invalid DNS length prefix {declared}"));
    }
    if bytes.len() < 2 + declared {
        return Err(format!(
            "truncated DNS/TCP response: declared {declared} bytes, got {}",
            bytes.len().saturating_sub(2)
        ));
    }
    // Require the captured bytes to contain exactly the declared DNS message (no trailing garbage).
    if bytes.len() != 2 + declared {
        return Err(format!(
            "DNS/TCP response length mismatch: declared {declared} bytes, got {}",
            bytes.len().saturating_sub(2)
        ));
    }
    let msg = &bytes[2..2 + declared];
    if msg[0..2] != expected_id {
        return Err(format!(
            "DNS response ID {:02x}{:02x} does not match request {:02x}{:02x}",
            msg[0], msg[1], expected_id[0], expected_id[1]
        ));
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS message is not a response (QR=0)".to_string());
    }
    let opcode = ((flags >> 11) & 0x0f) as u8;
    if opcode != 0 {
        return Err(format!(
            "unexpected DNS opcode {opcode} (expected standard query)"
        ));
    }
    if (flags & 0x0200) != 0 {
        return Err("DNS response is truncated (TC=1)".to_string());
    }
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    let nscount = u16::from_be_bytes([msg[8], msg[9]]);
    let arcount = u16::from_be_bytes([msg[10], msg[11]]);
    if qdcount != 1 {
        return Err(format!("unexpected DNS QDCOUNT {qdcount} (expected 1)"));
    }
    // Validate question section matches the query we sent.
    let q_end = dns_skip_question(msg, 12)?;
    let question = &msg[12..q_end];
    if question != DNS_EXPECTED_QUESTION {
        return Err("DNS response question does not match the sent query".to_string());
    }
    // Ensure declared resource records actually exist and are structurally complete.
    let mut off = q_end;
    let total_rrs = (ancount as usize)
        .checked_add(nscount as usize)
        .and_then(|n| n.checked_add(arcount as usize))
        .ok_or_else(|| "DNS record counts overflow".to_string())?;
    for _ in 0..total_rrs {
        off = dns_skip_rr(msg, off)?;
    }
    if off != declared {
        return Err(format!(
            "DNS response has trailing bytes after declared records (parsed {off} of {declared})"
        ));
    }
    Ok(format!(
        "DNS response id={:02x}{:02x} opcode={opcode} rcode={rcode} qd={qdcount} an={ancount}",
        msg[0], msg[1]
    ))
}

pub(crate) fn dns_tcp_query_bytes() -> &'static [u8] {
    DNS_TCP_QUERY
}

pub(crate) fn dns_tcp_query_id() -> [u8; 2] {
    DNS_TCP_QUERY_ID
}

/// Decide what one probe's output means. `Ok` when bytes from the peer were or provably were not
/// seen; `Err` ("could not evaluate") for a missing tool (exit 126/127), a name that does not
/// resolve, a tool that rejected its options, a peer that accepted but never answered (`RawTcp`),
/// any 403 to an `Https` probe (busybox wget hides an error response's headers, so it cannot be
/// told from the gateway's own denial), an answer to a `Marker` probe that is neither the exact
/// marker nor the gateway's denial, or any output this function does not recognise. "Did not
/// connect" is only ever claimed on positive evidence: no bytes from the peer, or (for `Marker`,
/// where the whole response is visible) the gateway's own denial.
pub fn classify_probe(
    kind: ProbeKind,
    port: u16,
    code: i32,
    stdout: &str,
    stderr: &str,
) -> std::result::Result<Seen, String> {
    let err_kind = sanitize_tool_error(stderr);
    let cannot = |why: &str| Err(format!("{why} (exit {code}; stderr: {err_kind})"));
    let lower = stderr.to_ascii_lowercase();
    let tool_missing = lower.contains("applet not found")
        || stderr.lines().any(|l| {
            let l = l.trim();
            l.starts_with("sh: ")
                && (l.ends_with(": not found") || l.ends_with(": Permission denied"))
        });
    if matches!(code, 126 | 127) || tool_missing {
        return cannot("the probe tool is missing or not executable");
    }
    if lower.contains("bad address") {
        return cannot("the name does not resolve inside the guest");
    }
    if lower.contains("invalid option")
        || lower.contains("unrecognized option")
        || lower.contains("usage:")
    {
        return cannot("the probe tool rejected its options");
    }
    // For the nc scripts the tool's exit code is on the summary line; the script itself exits 0.
    let (tool_code, raw_bytes) = match kind {
        ProbeKind::Marker
        | ProbeKind::IdentityGateway
        | ProbeKind::RawTcp
        | ProbeKind::TlsTcp
        | ProbeKind::DnsTcp => match parse_raw_summary(stdout) {
            Some((126 | 127, _)) => {
                return cannot("the probe tool is missing or not executable");
            }
            Some((rc, n)) => (rc, Some(n)),
            None => return cannot("the raw probe printed no summary line"),
        },
        _ => (code, None),
    };
    match kind {
        ProbeKind::Marker | ProbeKind::IdentityGateway => {
            let (expected, want) = match kind {
                ProbeKind::IdentityGateway => (401, IDENTITY_GATEWAY_MARKER.to_string()),
                _ => (200, format!("marker:{port}")),
            };
            let n = raw_bytes.unwrap_or(0);
            // `raw_response` already drops the one newline the script adds after the response.
            let response = raw_response(stdout);
            if n == 0 {
                if is_tool_timeout(stderr) {
                    return cannot("the probe tool timed out; reachability cannot be decided");
                }
                // The listener always answers a request, so nothing back means the peer was not
                // reached: refused, or accepted by the gateway and closed without a byte. A signal
                // death or an unknown failure is not that evidence.
                if nc_without_bytes_is_negative(kind, tool_code, stderr) {
                    return Ok(Seen {
                        connected: false,
                        evidence: format!(
                            "nc exit {tool_code}; no bytes from the peer; stderr: {err_kind}"
                        ),
                    });
                }
                return cannot(
                    "the probe tool ended without peer bytes in an unrecognised way; reachability \
                     cannot be decided",
                );
            }
            match parse_raw_http(response) {
                Some((status, _, body)) if status == expected && body == want => Ok(Seen {
                    connected: true,
                    evidence: format!(
                        "nc exit {tool_code}; HTTP {status} with body {want:?} from the listener"
                    ),
                }),
                // Positively the sandbox gateway's own denial: policy refused it, the peer was not reached.
                Some((status, headers, _)) if looks_like_gateway_denial(status, &headers) => {
                    Ok(Seen {
                        connected: false,
                        evidence: format!(
                            "nc exit {tool_code}; an HTTP 403 with exactly the sandbox gateway's denial headers"
                        ),
                    })
                }
                // Something answered, but it is neither our listener nor the gateway's denial (a
                // truncated or foreign body, an unexpected status). Its identity is unknown, so this
                // is neither "connected" nor "did not connect". Never include the response body.
                Some((status, _, _body)) => cannot(&format!(
                    "unexpected HTTP {status} response; {n} bytes; not the listener marker and not the gateway denial"
                )),
                None => cannot(&format!(
                    "incomplete HTTP response; {n} bytes; what answered cannot be identified"
                )),
            }
        }
        ProbeKind::Https => match parse_wget_status(stderr) {
            // busybox wget prints only the status line of an error response, never its headers, so
            // a 403 from the real peer cannot be told from the gateway's own denial.
            Some(403) => cannot(
                "an HTTP 403 whose origin cannot be established: it may be the sandbox gateway's own denial, \
                 so the real peer's reachability cannot be decided",
            ),
            Some(status) => Ok(Seen {
                connected: true,
                evidence: format!("exit {code}; HTTP {status} status line from the peer"),
            }),
            None if is_signal_exit(code) => {
                cannot("the probe tool was interrupted; reachability cannot be decided")
            }
            None if is_tool_timeout(stderr) => {
                cannot("the probe tool timed out; reachability cannot be decided")
            }
            None if lower.contains("ssl")
                || lower.contains("tls")
                || lower.contains("certificate") =>
            {
                cannot("the TLS handshake failed: no proof the real peer answered")
            }
            None if no_peer_bytes(stderr) => Ok(Seen {
                connected: false,
                evidence: format!("exit {code}; no bytes from the peer; stderr: {err_kind}"),
            }),
            None => cannot("unrecognised probe output"),
        },
        ProbeKind::RawTcp | ProbeKind::TlsTcp => {
            let n = raw_bytes.unwrap_or(0);
            if n > 0 {
                if kind == ProbeKind::TlsTcp {
                    let valid = parse_hex_bytes(raw_response(stdout)).is_some_and(|bytes| {
                        bytes.len() as u64 <= n && is_tls_server_hello(&bytes)
                    });
                    if !valid {
                        return cannot("peer bytes did not contain a complete TLS ServerHello");
                    }
                }
                let evidence = if kind == ProbeKind::TlsTcp {
                    format!("nc exit {tool_code}; TLS ServerHello from the peer ({n} bytes)")
                } else {
                    format!("nc exit {tool_code}; {n} bytes back from the peer")
                };
                Ok(Seen {
                    connected: true,
                    evidence,
                })
            } else if is_tool_timeout(stderr) {
                cannot("the probe tool timed out; reachability cannot be decided")
            } else if nc_without_bytes_is_negative(kind, tool_code, stderr) {
                // Some nc builds (Alpine's busybox 1.37) exit 1 on a refused connection and print
                // nothing; a missing tool, an unresolved name and rejected options were ruled out above.
                Ok(Seen {
                    connected: false,
                    evidence: format!(
                        "nc exit {tool_code}; no bytes from the peer; stderr: {err_kind}"
                    ),
                })
            } else if tool_code == 0 && kind == ProbeKind::TlsTcp {
                cannot(TLS_TCP_NO_REPLY)
            } else if tool_code == 0 {
                cannot(
                    "the connection opened but the peer sent nothing back: the gateway may have accepted the \
                     handshake before deciding policy, so reachability cannot be decided",
                )
            } else {
                cannot("unrecognised probe output")
            }
        }
        ProbeKind::DnsTcp => {
            let n = raw_bytes.unwrap_or(0);
            if n == 0 {
                if is_tool_timeout(stderr) {
                    return cannot("the probe tool timed out; reachability cannot be decided");
                }
                if nc_without_bytes_is_negative(kind, tool_code, stderr) {
                    return Ok(Seen {
                        connected: false,
                        evidence: format!(
                            "nc exit {tool_code}; no bytes from the peer; stderr: {err_kind}"
                        ),
                    });
                }
                if tool_code == 0 {
                    return cannot(
                        "the connection opened but the peer sent no DNS response: reachability cannot be decided",
                    );
                }
                return cannot("unrecognised probe output");
            }
            let hex = raw_response(stdout);
            let Some(bytes) = parse_hex_bytes(hex) else {
                return cannot(&format!(
                    "DNS/TCP response was not valid hex (nc exit {tool_code}; {n} bytes)"
                ));
            };
            match classify_dns_tcp_response(&bytes, DNS_TCP_QUERY_ID) {
                Ok(detail) => Ok(Seen {
                    connected: true,
                    evidence: format!("nc exit {tool_code}; {detail}"),
                }),
                Err(why) => cannot(&format!(
                    "DNS/TCP response is not a valid matching DNS response: {why}"
                )),
            }
        }
    }
}

/// `nc-exit=<rc> bytes=<n>` from the last line of a `Marker` or `RawTcp` script.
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
pub async fn probe(
    sb: &Sandbox,
    kind: ProbeKind,
    host: &str,
    port: u16,
) -> std::result::Result<Seen, String> {
    probe_path(sb, kind, host, port, "/").await
}

/// `probe`, with `path` as the Marker request's path (other kinds ignore it).
pub async fn probe_path(
    sb: &Sandbox,
    kind: ProbeKind,
    host: &str,
    port: u16,
    path: &str,
) -> std::result::Result<Seen, String> {
    let script = probe_script_path(kind, host, port, path).map_err(|e| format!("{e:#}"))?;
    let (code, stdout, stderr) =
        sh_within(sb, &script, PROBE_HELPER_LIMIT, "guest reachability probe")
            .await
            .map_err(|e| format!("{e:#}"))?;
    classify_probe(kind, port, code, &stdout, &stderr)
}

/// Send a throwaway proof credential on stdin so it stays out of command arguments and evidence.
pub(crate) async fn identity_gateway_status(
    sb: &Sandbox,
    host: &str,
    port: u16,
    path: &str,
    token: &str,
) -> Option<u16> {
    check_host(host).ok()?;
    check_path(path).ok()?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let script = format!("(cat; sleep 2) | nc -w 3 '{host}' {port} | head -c 2048");
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let response = timed(
        "guest identity gateway request",
        PROBE_HELPER_LIMIT,
        async {
            sb.shell_with(script, |exec| exec.stdin_bytes(request.into_bytes()))
                .await
                .map_err(|_| anyhow!("guest request could not run"))
        },
    )
    .await
    .ok()?;
    let text = std::str::from_utf8(response.stdout_bytes()).ok()?;
    let (status, _, body) = parse_raw_http(text)?;
    (body == IDENTITY_GATEWAY_MARKER).then_some(status)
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
    let script =
        format!("if [ \"${{{var}+set}}\" = set ]; then printf '%s' \"${var}\"; else exit 3; fi");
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
    note(
        "reachability probes (wget marker GET, nc first flight, wget HTTPS)",
        check_probes(sb).await,
    );
    note(
        "wget -S -T 5 -O - with a custom header",
        check_wget(sb).await,
    );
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
    Ok((!as_expected).then(|| {
        format!(
            "{kind:?} {host}:{port}: expected {want:?} (None = could not evaluate), got {got:?}"
        )
    }))
}

/// What the reachability probes rely on, in this image: a local marker listener is "connected",
/// a closed port is "not connected", an unresolvable name is "could not evaluate"; a raw listener
/// that answers one byte is "connected"; an HTTPS probe of a closed port is "not connected", which
/// also shows wget accepts `--no-check-certificate` (a rejected option is "could not evaluate";
/// `wget --help` is no evidence either way, because busybox does not list the option). (A real TLS
/// peer cannot be stood up inside the guest; the HTTPS status-line path is first exercised against
/// a real host.)
async fn check_probes(sb: &Sandbox) -> Result<Option<String>> {
    let marker_server = "(printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 12\\r\\n\\r\\nmarker:18083' | nc -l -p 18083 >/dev/null 2>&1 &) ;";
    let raw_server = "(printf 'x' | nc -l -p 18084 >/dev/null 2>&1 &) ;";
    let mut problems = Vec::new();
    let cases: [(&str, ProbeKind, &str, u16, Option<bool>); 6] = [
        (
            marker_server,
            ProbeKind::Marker,
            "127.0.0.1",
            18083,
            Some(true),
        ),
        ("", ProbeKind::Marker, "127.0.0.1", 18099, Some(false)),
        (
            "",
            ProbeKind::Marker,
            "proof-unresolvable.invalid",
            80,
            None,
        ),
        (
            raw_server,
            ProbeKind::RawTcp,
            "127.0.0.1",
            18084,
            Some(true),
        ),
        ("", ProbeKind::RawTcp, "127.0.0.1", 18099, Some(false)),
        ("", ProbeKind::Https, "127.0.0.1", 18099, Some(false)),
    ];
    for (setup, kind, host, port, want) in cases {
        if let Some(p) = check_probe_case(sb, setup, kind, host, port, want).await? {
            problems.push(p);
        }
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
    Ok((code != 0 || !out.contains("PID")).then(|| {
        format!(
            "exit {code}, stdout {:?}, stderr {:?}",
            out.trim(),
            err.trim()
        )
    }))
}

async fn check_fs_read(sb: &Sandbox) -> Result<Option<String>> {
    let (code, _, err) = sh(sb, "printf 'abc\\000def' > /tmp/proof-bytes").await?;
    if code != 0 {
        return Ok(Some(format!("could not create the file: {}", err.trim())));
    }
    let bytes = timed("guest fs read", GUEST_LIMIT, async {
        sb.fs()
            .read("/tmp/proof-bytes")
            .await
            .map_err(|e| anyhow!("{e}"))
    })
    .await?;
    if bytes.as_ref() != b"abc\0def" {
        return Ok(Some(format!("read back {:?}", bytes)));
    }
    if !file_exists(sb, "/tmp/proof-bytes").await? || file_exists(sb, "/tmp/proof-absent").await? {
        return Ok(Some(
            "the filesystem exists call gave a wrong answer".to_string(),
        ));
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
        Ok(Some(format!(
            "exit {code}, the PTY session printed {:?}",
            text.trim()
        )))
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
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if ok {
        Ok(())
    } else {
        bail!("host {host:?} has characters the guest helper will not quote")
    }
}

/// The status of the last `HTTP/x.y NNN ...` line `wget -S` printed (redirects print several).
pub fn parse_wget_status(stderr: &str) -> Option<u16> {
    stderr
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let proto = parts.next()?;
            if !proto.starts_with("HTTP/") {
                return None;
            }
            parts.next()?.parse::<u16>().ok()
        })
        .next_back()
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
        assert_eq!(
            parse_wget_status(
                "wget: can't connect to remote host (10.0.0.1): Connection refused\n"
            ),
            None
        );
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
        assert!(
            m.contains("nc -w 3 'host.microsandbox.internal' 4000") && m.contains("nc-exit="),
            "{m}"
        );
        assert!(
            m.contains("Host: host.microsandbox.internal:4000")
                && !m.contains("nc -z")
                && !m.contains("wget"),
            "{m}"
        );
        let h = probe_script(ProbeKind::Https, "example.com", 443).unwrap();
        assert!(
            h.contains("--no-check-certificate") && h.contains("'https://example.com:443/'"),
            "{h}"
        );
        let r = probe_script(ProbeKind::RawTcp, "203.0.113.7", 22).unwrap();
        assert!(
            r.contains("nc -w 3 '203.0.113.7' 22") && r.contains("nc-exit=") && !r.contains("-z"),
            "{r}"
        );
        let v6 = probe_script(ProbeKind::Marker, "fd00::1", 80).unwrap();
        assert!(
            v6.contains("Host: [fd00::1]:80") && v6.contains("nc -w 3 'fd00::1' 80"),
            "{v6}"
        );
    }

    fn connected(r: &std::result::Result<Seen, String>) -> Option<bool> {
        r.as_ref().ok().map(|s| s.connected)
    }

    /// What a `Marker` script prints: the raw response, a newline, then the summary line.
    fn marker_out(response: &str, rc: i32) -> String {
        format!("{response}\nnc-exit={rc} bytes={}\n", response.len())
    }

    const GATEWAY_403: &str = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 9\r\n\r\nForbidden";

    #[test]
    fn marker_connects_only_on_the_exact_marker() {
        let ok = marker_out(
            "HTTP/1.0 200 OK\r\ncontent-length: 11\r\ndate: x\r\n\r\nmarker:4000",
            0,
        );
        let r = classify_probe(ProbeKind::Marker, 4000, 0, &ok, "");
        assert_eq!(connected(&r), Some(true), "{r:?}");
        assert!(r.unwrap().evidence.contains("marker:4000"));
        // The gateway's own HTTP 403 denial is positively a policy denial: not connected.
        let r = classify_probe(ProbeKind::Marker, 4000, 0, &marker_out(GATEWAY_403, 0), "");
        assert_eq!(connected(&r), Some(false), "{r:?}");
        assert!(r.unwrap().evidence.contains("gateway"));
    }

    /// Something answered, but it is neither our listener nor the gateway's denial: its identity
    /// is unknown, so the probe cannot be evaluated. It must never read as "did not connect".
    #[test]
    fn marker_answers_of_unknown_identity_cannot_be_evaluated() {
        // Truncated marker, another port's marker, an unexpected body, an empty body.
        for body in [
            "marker:40",
            "marker:",
            "marker:4001",
            "marker:4000\n",
            "hello",
            "",
        ] {
            let out = marker_out(
                &format!("HTTP/1.0 200 OK\r\ncontent-length: 11\r\n\r\n{body}"),
                0,
            );
            let r = classify_probe(ProbeKind::Marker, 4000, 0, &out, "");
            assert!(
                r.is_err(),
                "body {body:?} must be 'could not evaluate': {r:?}"
            );
        }
        // Unexpected statuses, even with the marker as body.
        for status in [
            "404 Not Found",
            "500 Internal Server Error",
            "502 Bad Gateway",
            "301 Moved Permanently",
        ] {
            let out = marker_out(
                &format!("HTTP/1.1 {status}\r\ncontent-length: 11\r\n\r\nmarker:4000"),
                0,
            );
            let r = classify_probe(ProbeKind::Marker, 4000, 0, &out, "");
            assert!(
                r.is_err(),
                "status {status} must be 'could not evaluate': {r:?}"
            );
        }
        // A 403 that is not shaped like the gateway's denial (no, extra or different headers).
        for response in [
            "HTTP/1.1 403 Forbidden\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 9\r\nServer: nginx\r\n\r\nForbidden",
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\nCache-Control: max-age=60\r\nContent-Length: 9\r\n\r\nForbidden",
        ] {
            let r = classify_probe(ProbeKind::Marker, 4000, 0, &marker_out(response, 0), "");
            assert!(
                r.is_err(),
                "a foreign 403 must be 'could not evaluate': {r:?}"
            );
        }
        // Bytes that are not a complete HTTP response: a cut-off header block, or not HTTP at all.
        for response in [
            "HTTP/1.0 200 OK\r\ncontent-len",
            "SSH-2.0-OpenSSH_9.6\r\n",
            "marker:4000",
        ] {
            let r = classify_probe(ProbeKind::Marker, 4000, 0, &marker_out(response, 0), "");
            assert!(
                r.is_err(),
                "{response:?} must be 'could not evaluate': {r:?}"
            );
        }
        let out = marker_out("HTTP/1.0 200 OK\r\n\r\nhello", 0);
        let e = classify_probe(ProbeKind::Marker, 4000, 0, &out, "").unwrap_err();
        assert!(e.contains("HTTP 200"), "the reason names the status: {e}");
        assert!(
            e.contains("bytes"),
            "the reason gives sanitized size evidence: {e}"
        );
        assert!(
            !e.contains("hello"),
            "unexpected body must not leak into diagnostics: {e}"
        );
    }

    #[test]
    fn a_handshake_without_peer_bytes_is_not_a_connection() {
        // What busybox wget prints when the gateway accepted the handshake and then closed it,
        // or when the peer actively refused it. These are confirmed negative reachability evidence.
        for err in [
            "wget: error getting response: Connection reset by peer\n",
            "wget: can't connect to remote host (10.0.0.1): Connection refused\n",
            "wget: can't connect to remote host (203.0.113.7): Network is unreachable\n",
        ] {
            let r = classify_probe(ProbeKind::Https, 4000, 1, "", err);
            assert_eq!(connected(&r), Some(false), "{err:?}: {r:?}");
            assert!(
                r.unwrap().evidence.contains("exit 1"),
                "evidence carries the exit code"
            );
        }
        // A marker probe with no byte back: refused (nc exit 1, with or without a message), or
        // accepted and closed without a byte (nc exit 0).
        for (rc, err) in [
            (
                1,
                "nc: can't connect to remote host (10.0.0.1): Connection refused\n",
            ),
            (1, ""),
            (0, ""),
        ] {
            let r = classify_probe(ProbeKind::Marker, 4000, 0, &marker_out("", rc), err);
            assert_eq!(connected(&r), Some(false), "nc exit {rc} {err:?}: {r:?}");
            assert!(r.unwrap().evidence.contains(&format!("nc exit {rc}")));
        }
        // A tool-level timeout is not confirmed negative evidence: the peer may have been reached
        // but the tool gave up waiting. It must not be classified as a denial.
        for err in ["wget: download timed out\n", "wget: connection timed out\n"] {
            let r = classify_probe(ProbeKind::Https, 4000, 1, "", err);
            assert!(r.is_err(), "timeout must be unevaluable: {err:?} -> {r:?}");
            let e = r.unwrap_err();
            assert!(
                e.to_ascii_lowercase().contains("timed out")
                    || e.to_ascii_lowercase().contains("timeout"),
                "{e}"
            );
        }
    }

    /// Alpine 3.22's busybox 1.37 nc exits 1 on a refused connection and prints nothing.
    #[test]
    fn a_silent_nc_failure_is_not_a_connection_but_a_rejected_option_cannot_be_evaluated() {
        let r = classify_probe(ProbeKind::RawTcp, 18099, 0, "\nnc-exit=1 bytes=0\n", "");
        assert_eq!(connected(&r), Some(false), "{r:?}");
        // A tool that rejected its options also exits 1 with no bytes: never read that as a denial.
        let usage = "nc: invalid option -- 'v'\nBusyBox v1.36.1 multi-call binary.\n\nUsage: nc [-iN] [-wN] [-l] [-p PORT]\n";
        for kind in [ProbeKind::RawTcp, ProbeKind::Marker] {
            let r = classify_probe(kind, 18099, 0, "\nnc-exit=1 bytes=0\n", usage);
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("rejected its options")),
                "{kind:?}: {r:?}"
            );
        }
        let wget = "wget: unrecognized option: no-check-certificate\nBusyBox v1.37.0 multi-call binary.\n\nUsage: wget [-cqS]\n";
        assert!(classify_probe(ProbeKind::Https, 443, 1, "", wget).is_err());
    }

    #[test]
    fn tool_missing_or_name_unresolved_or_unrecognised_is_could_not_evaluate() {
        for kind in [ProbeKind::Marker, ProbeKind::Https, ProbeKind::RawTcp] {
            let r = classify_probe(kind, 80, 127, "", "sh: wget: not found\n");
            assert!(
                r.as_ref().is_err_and(|e| e.contains("127")),
                "{kind:?}: {r:?}"
            );
            let r = classify_probe(kind, 80, 126, "", "sh: wget: Permission denied\n");
            assert!(r.is_err(), "{kind:?}: {r:?}");
            let r = classify_probe(kind, 80, 1, "", "wget: bad address 'nope.invalid'\n");
            assert!(
                r.as_ref().is_err_and(|e| e.contains("resolve")),
                "{kind:?}: {r:?}"
            );
            let r = classify_probe(kind, 80, 1, "", "something nobody expected\n");
            assert!(r.is_err(), "{kind:?}: {r:?}");
        }
    }

    #[test]
    fn https_connects_on_any_status_line_except_a_403() {
        let peer = "  HTTP/1.1 404 Not Found\n  Server: nginx\n  Date: x\n  Content-Length: 0\nwget: server returned error: HTTP/1.1 404 Not Found\n";
        let r = classify_probe(ProbeKind::Https, 443, 1, "", peer);
        assert_eq!(connected(&r), Some(true), "{r:?}");
        assert!(r.unwrap().evidence.contains("404"));
        let ok =
            "Connecting to example.com (203.0.113.7:443)\n  HTTP/1.1 200 OK\n  Content-Length: 5\n";
        assert_eq!(
            connected(&classify_probe(ProbeKind::Https, 443, 0, "", ok)),
            Some(true)
        );
        // A TLS failure is bytes of some kind, but no proof of the peer: could not evaluate.
        let tls = "ssl_client: TLS error from peer (alert code 40): handshake failure\nwget: error getting response: Connection reset by peer\n";
        assert!(classify_probe(ProbeKind::Https, 443, 1, "", tls).is_err());
    }

    /// Captured from busybox 1.36.1 `wget -S -T 4 -O /dev/null --no-check-certificate` against a
    /// local TLS server answering exactly the gateway's denial (403 with Content-Type, Connection,
    /// Cache-Control: no-store, Content-Length). busybox prints the status line and none of the
    /// headers, so this is indistinguishable from a 403 sent by the real peer. It must never count
    /// as reaching the peer, and never as a denial either.
    #[test]
    fn an_https_403_is_never_evidence_of_reachability() {
        let real = "Connecting to 127.0.0.1:18443 (127.0.0.1:18443)\n  HTTP/1.1 403 Forbidden\nwget: server returned error: HTTP/1.1 403 Forbidden\n";
        let r = classify_probe(ProbeKind::Https, 18443, 1, "", real);
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("403") && e.contains("gateway")),
            "{r:?}"
        );
        // Even if a wget build did print headers, a 403 stays undecided.
        let with_headers = "  HTTP/1.1 403 Forbidden\n  Server: nginx\n  Content-Length: 0\nwget: server returned error: HTTP/1.1 403 Forbidden\n";
        assert!(classify_probe(ProbeKind::Https, 443, 1, "", with_headers).is_err());
        // And the decision built on it is a skip, not a pass.
        let r = classify_probe(ProbeKind::Https, 18443, 1, "", real);
        assert!(!matches!(
            r,
            Ok(Seen {
                connected: true,
                ..
            })
        ));
    }

    #[test]
    fn raw_tcp_needs_at_least_one_byte_back() {
        let r = classify_probe(
            ProbeKind::RawTcp,
            22,
            0,
            "5353482d\nnc-exit=0 bytes=21\n",
            "",
        );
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
        assert!(
            r.as_ref().is_err_and(|e| e.contains("nothing back")),
            "{r:?}"
        );
        // No summary line at all: the script did not run as written.
        assert!(classify_probe(ProbeKind::RawTcp, 22, 0, "", "").is_err());
        let r = classify_probe(
            ProbeKind::RawTcp,
            22,
            0,
            "\nnc-exit=127 bytes=0\n",
            "sh: nc: not found\n",
        );
        assert!(r.is_err(), "{r:?}");
    }

    #[test]
    fn explicit_tool_timeouts_are_unevaluable_not_denials() {
        // HTTPS download timeout: unevaluable (could be a gateway-side stall, not a policy denial).
        let r = classify_probe(ProbeKind::Https, 443, 1, "", "wget: download timed out\n");
        assert!(r.is_err(), "HTTPS timeout must be unevaluable: {r:?}");
        assert!(r.unwrap_err().to_ascii_lowercase().contains("timed out"));

        // HTTPS explicit connection refusal remains negative evidence.
        let r = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            "wget: can't connect to remote host (93.184.216.34): Connection refused\n",
        );
        assert_eq!(
            connected(&r),
            Some(false),
            "refusal must be negative evidence: {r:?}"
        );

        // Marker explicit tool timeout: unevaluable.
        let r = classify_probe(
            ProbeKind::Marker,
            4000,
            0,
            &marker_out("", 1),
            "nc: timed out\n",
        );
        assert!(r.is_err(), "Marker timeout must be unevaluable: {r:?}");

        // RawTcp explicit tool timeout: unevaluable.
        let r = classify_probe(
            ProbeKind::RawTcp,
            4000,
            0,
            "\nnc-exit=1 bytes=0\n",
            "nc: timed out\n",
        );
        assert!(r.is_err(), "RawTcp timeout must be unevaluable: {r:?}");

        // A generic 'timeout' message is also treated as unevaluable.
        let r = classify_probe(ProbeKind::Https, 443, 1, "", "wget: timeout\n");
        assert!(r.is_err(), "generic timeout must be unevaluable: {r:?}");
    }

    /// A signal death (128+n) or an unrecognised `nc` failure with no bytes back says nothing about
    /// the peer: the command was cut short or failed in an unknown way, it was not refused.
    #[test]
    fn interrupted_or_unknown_nc_failures_are_not_denials() {
        for kind in [ProbeKind::Marker, ProbeKind::RawTcp] {
            for (rc, err) in [(130, ""), (137, ""), (2, "nc: something nobody expected\n")] {
                let out = format!("\nnc-exit={rc} bytes=0\n");
                let r = classify_probe(kind, 4000, 0, &out, err);
                assert!(
                    r.is_err(),
                    "{kind:?} nc exit {rc} {err:?} must be unevaluable, not a denial: {r:?}"
                );
            }
        }
        // Confirmed refusals stay negative evidence: the documented stderr, the documented silent
        // busybox exit 1, and (for Marker) the gateway's silent close with exit 0.
        for kind in [ProbeKind::Marker, ProbeKind::RawTcp] {
            let r = classify_probe(
                kind,
                4000,
                0,
                "\nnc-exit=1 bytes=0\n",
                "nc: can't connect to remote host (10.0.0.1): Connection refused\n",
            );
            assert_eq!(connected(&r), Some(false), "{kind:?}: {r:?}");
            let r = classify_probe(kind, 4000, 0, "\nnc-exit=1 bytes=0\n", "");
            assert_eq!(connected(&r), Some(false), "{kind:?}: {r:?}");
        }
        let r = classify_probe(ProbeKind::Marker, 4000, 0, "\nnc-exit=0 bytes=0\n", "");
        assert_eq!(connected(&r), Some(false), "{r:?}");
    }

    #[test]
    fn signal_interrupted_probes_are_not_denials() {
        // Marker: signal kill + refusal text must not become negative evidence.
        let r = classify_probe(
            ProbeKind::Marker,
            4000,
            0,
            "\nnc-exit=137 bytes=0\n",
            "nc: can't connect to remote host (10.0.0.1): Connection refused\n",
        );
        assert!(
            r.is_err(),
            "Marker exit 137 with refusal must be unevaluable: {r:?}"
        );

        // RawTcp: interrupted + reset text must not become negative evidence.
        let r = classify_probe(
            ProbeKind::RawTcp,
            4000,
            0,
            "\nnc-exit=130 bytes=0\n",
            "nc: connection reset by peer\n",
        );
        assert!(
            r.is_err(),
            "RawTcp exit 130 with reset must be unevaluable: {r:?}"
        );

        // HTTPS: interrupted without a definitive peer response is unevaluable.
        let r = classify_probe(ProbeKind::Https, 443, 137, "", "");
        assert!(
            r.is_err(),
            "HTTPS exit 137 without response must be unevaluable: {r:?}"
        );
        let r = classify_probe(
            ProbeKind::Https,
            443,
            130,
            "",
            "wget: can't connect to remote host (10.0.0.1): Connection refused\n",
        );
        assert!(
            r.is_err(),
            "HTTPS exit 130 with refusal text must be unevaluable: {r:?}"
        );
    }

    #[test]
    fn generic_connection_errors_are_unevaluable() {
        // Permission denied is a local/ambient failure, not negative reachability evidence.
        for kind in [ProbeKind::Marker, ProbeKind::RawTcp] {
            let r = classify_probe(
                kind,
                4000,
                0,
                "\nnc-exit=1 bytes=0\n",
                "nc: can't connect to remote host (10.0.0.1): Permission denied\n",
            );
            assert!(
                r.is_err(),
                "{kind:?} permission denied must be unevaluable: {r:?}"
            );
        }
        let r = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            "wget: can't connect to remote host (10.0.0.1): Permission denied\n",
        );
        assert!(
            r.is_err(),
            "HTTPS permission denied must be unevaluable: {r:?}"
        );

        // Resource exhaustion is also not negative reachability evidence.
        for kind in [ProbeKind::Marker, ProbeKind::RawTcp] {
            let r = classify_probe(
                kind,
                4000,
                0,
                "\nnc-exit=1 bytes=0\n",
                "nc: can't connect to remote host (10.0.0.1): Resource temporarily unavailable\n",
            );
            assert!(
                r.is_err(),
                "{kind:?} resource exhaustion must be unevaluable: {r:?}"
            );
        }
        let r = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            "wget: can't connect to remote host (10.0.0.1): Resource temporarily unavailable\n",
        );
        assert!(
            r.is_err(),
            "HTTPS resource exhaustion must be unevaluable: {r:?}"
        );

        // A bare "error getting response" is not a recognized negative outcome.
        let r = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            "wget: error getting response\n",
        );
        assert!(
            r.is_err(),
            "bare error getting response must be unevaluable: {r:?}"
        );
    }

    #[test]
    fn explicit_refusal_and_timeout_remain_classified() {
        // Explicit normal connection refusal -> negative evidence.
        let r = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            "wget: can't connect to remote host (93.184.216.34): Connection refused\n",
        );
        assert_eq!(connected(&r), Some(false), "explicit refusal: {r:?}");
        let r = classify_probe(
            ProbeKind::Marker,
            4000,
            0,
            "\nnc-exit=1 bytes=0\n",
            "nc: can't connect to remote host (10.0.0.1): Connection refused\n",
        );
        assert_eq!(connected(&r), Some(false), "marker refusal: {r:?}");

        // Explicit timeout -> unevaluable.
        let r = classify_probe(ProbeKind::Https, 443, 1, "", "wget: download timed out\n");
        assert!(r.is_err(), "timeout must be unevaluable: {r:?}");
    }

    /// Output captured from busybox 1.36.1 running exactly these scripts on a Linux host against a
    /// local marker listener, a server answering the gateway's denial, a closed port, a listener
    /// that accepts and closes without a byte (what the gateway does after `AcceptImmediately` and a
    /// deny), and a raw listener that answers one byte.
    #[test]
    fn real_busybox_outputs_classify_as_expected() {
        let open =
            "HTTP/1.0 200 OK\r\ncontent-length: 12\r\n\r\nmarker:18481\nnc-exit=0 bytes=51\n";
        assert_eq!(
            connected(&classify_probe(ProbeKind::Marker, 18481, 0, open, "")),
            Some(true)
        );
        let gw = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 9\r\n\r\nForbidden\nnc-exit=0 bytes=124\n";
        assert_eq!(
            connected(&classify_probe(ProbeKind::Marker, 18480, 0, gw, "")),
            Some(false)
        );
        let nc_refused = "nc: can't connect to remote host (127.0.0.1): Connection refused\n";
        assert_eq!(
            connected(&classify_probe(
                ProbeKind::Marker,
                18099,
                0,
                "\nnc-exit=1 bytes=0\n",
                nc_refused
            )),
            Some(false)
        );
        assert_eq!(
            connected(&classify_probe(
                ProbeKind::Marker,
                18482,
                0,
                "\nnc-exit=0 bytes=0\n",
                ""
            )),
            Some(false)
        );
        let refused = "Connecting to 127.0.0.1:18099 (127.0.0.1:18099)\nwget: can't connect to remote host (127.0.0.1): Connection refused\n";
        assert_eq!(
            connected(&classify_probe(ProbeKind::Https, 18099, 1, "", refused)),
            Some(false)
        );
        let bad = "nc: bad address 'proof-unresolvable.invalid'\n";
        assert!(classify_probe(ProbeKind::Marker, 80, 0, "\nnc-exit=1 bytes=0\n", bad).is_err());
        assert_eq!(
            connected(&classify_probe(
                ProbeKind::RawTcp,
                18084,
                0,
                "78\nnc-exit=0 bytes=1\n",
                ""
            )),
            Some(true)
        );
        assert_eq!(
            connected(&classify_probe(
                ProbeKind::RawTcp,
                18099,
                0,
                "\nnc-exit=1 bytes=0\n",
                nc_refused
            )),
            Some(false)
        );
        assert!(classify_probe(ProbeKind::RawTcp, 18085, 0, "\nnc-exit=0 bytes=0\n", "").is_err());
        assert!(
            classify_probe(ProbeKind::Marker, 80, 127, "", "/bin/sh: nc: not found\n").is_err()
        );
    }

    #[test]
    fn evidence_stderr_is_bounded() {
        let long = format!(
            "wget: can't connect to remote host (10.0.0.1): Connection refused {}\n",
            "x".repeat(5000)
        );
        let r = classify_probe(ProbeKind::Https, 80, 1, "", &long).unwrap();
        assert!(r.evidence.len() < 600, "{}", r.evidence.len());
    }

    #[test]
    fn guest_diagnostics_never_leak_response_content() {
        const SENTINEL: &str = "SYNTHETIC_GUEST_SECRET_MUST_NEVER_APPEAR_57329";

        // Unexpected HTTP 200 body containing sentinel.
        let out = marker_out(
            &format!(
                "HTTP/1.0 200 OK\r\ncontent-length: {}\r\n\r\n{SENTINEL}",
                SENTINEL.len()
            ),
            0,
        );
        let e = classify_probe(ProbeKind::Marker, 4000, 0, &out, "").unwrap_err();
        assert!(!e.contains(SENTINEL), "200 body leaked: {e}");
        assert!(e.contains("HTTP 200"));
        assert!(e.contains("bytes"));

        // Unexpected HTTP error response containing sentinel.
        let out = marker_out(
            &format!(
                "HTTP/1.1 500 Internal Server Error\r\nx-secret: {SENTINEL}\r\n\r\n{SENTINEL}"
            ),
            0,
        );
        let e = classify_probe(ProbeKind::Marker, 4000, 0, &out, "").unwrap_err();
        assert!(!e.contains(SENTINEL), "error response leaked: {e}");
        assert!(e.contains("HTTP 500"));

        // Malformed HTTP response containing sentinel.
        let out = marker_out(&format!("NOTHTTP garble {SENTINEL}"), 0);
        let e = classify_probe(ProbeKind::Marker, 4000, 0, &out, "").unwrap_err();
        assert!(!e.contains(SENTINEL), "malformed response leaked: {e}");
        assert!(e.contains("incomplete HTTP response"));

        // Unexpected stderr containing sentinel must not leak through diagnostics.
        let r = classify_probe(
            ProbeKind::Https,
            443,
            1,
            "",
            &format!("wget: can't connect to remote host: {SENTINEL}\n"),
        );
        let msg = match &r {
            Ok(s) => s.evidence.clone(),
            Err(e) => e.clone(),
        };
        assert!(!msg.contains(SENTINEL), "stderr leaked: {msg}");

        // RawTcp connected evidence must not leak peer bytes.
        let r = classify_probe(
            ProbeKind::RawTcp,
            22,
            0,
            &format!("{SENTINEL}\nnc-exit=0 bytes=40\n"),
            "",
        )
        .unwrap();
        assert!(r.connected);
        assert!(
            !r.evidence.contains(SENTINEL),
            "raw tcp bytes leaked: {}",
            r.evidence
        );
        assert!(r.evidence.contains("40 bytes"));
    }

    fn dns_stdout(bytes: &[u8], rc: i32) -> String {
        let mut hex = String::new();
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!("{hex}\nnc-exit={rc} bytes={}\n", bytes.len())
    }

    fn dns_response(id: [u8; 2], flags: u16, qdcount: u16, ancount: u16) -> Vec<u8> {
        // Minimal DNS message with a question section echo for example.com A IN.
        let mut msg = Vec::new();
        msg.extend_from_slice(&id);
        msg.extend_from_slice(&flags.to_be_bytes());
        msg.extend_from_slice(&qdcount.to_be_bytes());
        msg.extend_from_slice(&ancount.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes()); // nscount
        msg.extend_from_slice(&0u16.to_be_bytes()); // arcount
        // question: example.com A IN
        msg.push(7);
        msg.extend_from_slice(b"example");
        msg.push(3);
        msg.extend_from_slice(b"com");
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        // minimal answer records (A 1.2.3.4) so declared counts are structurally complete
        for _ in 0..ancount {
            msg.extend_from_slice(&[0xC0, 0x0C]); // pointer to question name
            msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            msg.extend_from_slice(&60u32.to_be_bytes()); // TTL
            msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            msg.extend_from_slice(&[1, 2, 3, 4]); // RDATA
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        out.extend_from_slice(&msg);
        out
    }

    #[test]
    fn dns_tcp_probe_script_sends_length_prefixed_query() {
        let script = probe_script(ProbeKind::DnsTcp, "1.1.1.1", 53).unwrap();
        assert!(script.contains("nc -w 3 '1.1.1.1' 53"), "{script}");
        // length prefix 0x001d + ID a1b2
        assert!(script.contains("\\x00\\x1d\\xa1\\xb2"), "{script}");
        // example.com labels encoded as bytes
        assert!(
            script.contains("\\x07\\x65\\x78\\x61\\x6d\\x70\\x6c\\x65\\x03\\x63\\x6f\\x6d\\x00"),
            "{script}"
        );
        assert!(script.contains("nc-exit="), "{script}");
        assert!(!script.contains("msb-proofs probe"), "{script}");
    }

    #[test]
    fn dns_tcp_valid_response_establishes_connectivity() {
        let resp = dns_response([0xa1, 0xb2], 0x8180, 1, 1);
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&resp, 0), "").unwrap();
        assert!(r.connected, "{r:?}");
        assert!(r.evidence.contains("DNS response"), "{}", r.evidence);
        assert!(r.evidence.contains("id=a1b2"), "{}", r.evidence);
        assert!(r.evidence.contains("rcode=0"), "{}", r.evidence);
    }

    #[test]
    fn dns_tcp_matching_error_response_demonstrates_reachability() {
        // NXDOMAIN (rcode 3) is still a valid DNS response from the resolver.
        let resp = dns_response([0xa1, 0xb2], 0x8183, 1, 0);
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&resp, 0), "").unwrap();
        assert!(r.connected, "{r:?}");
        assert!(r.evidence.contains("rcode=3"), "{}", r.evidence);
    }

    #[test]
    fn dns_tcp_invalid_payload_cannot_establish_connectivity() {
        let bytes = b"hello this is not dns";
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(bytes, 0), "");
        assert!(r.is_err(), "invalid DNS must be unevaluable: {r:?}");
        let e = r.unwrap_err();
        assert!(e.contains("not a valid matching DNS response"), "{e}");
    }

    #[test]
    fn dns_tcp_truncated_response_is_not_accepted() {
        let mut resp = dns_response([0xa1, 0xb2], 0x8180, 1, 0);
        resp.truncate(resp.len() - 3); // claim longer than provided
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&resp, 0), "");
        assert!(r.is_err(), "truncated response must be unevaluable: {r:?}");
        let e = r.unwrap_err();
        assert!(e.to_ascii_lowercase().contains("truncated"), "{e}");
    }

    #[test]
    fn dns_tcp_unrelated_response_is_not_accepted() {
        // Valid DNS response but wrong ID.
        let resp = dns_response([0xde, 0xad], 0x8180, 1, 0);
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&resp, 0), "");
        assert!(r.is_err(), "wrong ID must be unevaluable: {r:?}");
        let e = r.unwrap_err();
        assert!(e.contains("ID"), "{e}");
    }

    #[test]
    fn dns_tcp_wrong_question_name_is_not_accepted() {
        // Same ID/flags but question asks for other.example, not example.com.
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0xa1, 0xb2]); // id
        msg.extend_from_slice(&0x8180u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // qd
        msg.extend_from_slice(&0u16.to_be_bytes()); // an
        msg.extend_from_slice(&0u16.to_be_bytes()); // ns
        msg.extend_from_slice(&0u16.to_be_bytes()); // ar
        msg.push(5);
        msg.extend_from_slice(b"other");
        msg.push(7);
        msg.extend_from_slice(b"example");
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        out.extend_from_slice(&msg);
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&out, 0), "");
        assert!(r.is_err(), "wrong question must be unevaluable: {r:?}");
        assert!(r.unwrap_err().contains("question"), "wrong question");
    }

    #[test]
    fn dns_tcp_declared_answer_missing_is_not_accepted() {
        // Declares one answer record but does not include it.
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0xa1, 0xb2]);
        msg.extend_from_slice(&0x8180u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // qd
        msg.extend_from_slice(&1u16.to_be_bytes()); // an declared but missing
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.push(7);
        msg.extend_from_slice(b"example");
        msg.push(3);
        msg.extend_from_slice(b"com");
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        out.extend_from_slice(&msg);
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&out, 0), "");
        assert!(
            r.is_err(),
            "missing declared answer must be unevaluable: {r:?}"
        );
    }

    #[test]
    fn dns_tcp_invalid_opcode_is_not_accepted() {
        // QR=1 but opcode is non-zero (not a standard query response).
        let resp = dns_response([0xa1, 0xb2], 0x8980, 1, 0); // opcode 1
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&resp, 0), "");
        assert!(r.is_err(), "invalid opcode must be unevaluable: {r:?}");
        assert!(r.unwrap_err().contains("opcode"), "opcode");
    }

    #[test]
    fn dns_tcp_truncated_flag_is_not_accepted() {
        let resp = dns_response([0xa1, 0xb2], 0x8380, 1, 0); // TC=1
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, &dns_stdout(&resp, 0), "");
        assert!(r.is_err(), "TC=1 must be unevaluable: {r:?}");
        let err = r.unwrap_err();
        assert!(err.to_ascii_lowercase().contains("truncat"), "{err}");
    }

    #[test]
    fn dns_tcp_connection_accepted_without_response_is_unevaluable() {
        let r = classify_probe(ProbeKind::DnsTcp, 53, 0, "\nnc-exit=0 bytes=0\n", "");
        assert!(r.is_err(), "no DNS response must be unevaluable: {r:?}");
        let e = r.unwrap_err();
        assert!(
            e.contains("no DNS response") || e.contains("reachability cannot be decided"),
            "{e}"
        );
    }

    #[test]
    fn dns_tcp_probe_execution_failure_is_unevaluable() {
        let r = classify_probe(ProbeKind::DnsTcp, 53, 127, "", "/bin/sh: nc: not found\n");
        assert!(r.is_err(), "tool failure must be unevaluable: {r:?}");
    }

    #[test]
    fn dns_tcp_connection_refused_is_not_connected() {
        let r = classify_probe(
            ProbeKind::DnsTcp,
            53,
            1,
            "\nnc-exit=1 bytes=0\n",
            "nc: can't connect to remote host (1.1.1.1): Connection refused\n",
        )
        .unwrap();
        assert!(!r.connected, "{r:?}");
        assert!(r.evidence.contains("no bytes"), "{}", r.evidence);
    }
}
