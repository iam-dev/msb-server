//! Commands run inside a sandbox. Every call goes through `host::timed`.
//!
//! The helpers rely only on what `verify_tools` proves is present in the pinned image: busybox `sh`
//! with `$(( ))`, `nc -z -w`, `wget -S`, `ps`, and, inside a PTY, `tty` and `stty size`.

// Several helpers are consumed by the proofs added in later tasks.
#![allow(dead_code)]

use std::io::IsTerminal;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use microsandbox::Sandbox;

use crate::host::{GUEST_LIMIT, PROBE_LIMIT, timed};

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

/// Whether a TCP connection from inside the guest to `host:port` succeeds (`nc -z -w 3`).
/// A refused or silent destination is `Ok(false)`; `Err` means the check could not be made.
pub async fn tcp_open(sb: &Sandbox, host: &str, port: u16) -> Result<bool> {
    check_host(host)?;
    let (code, _, _) = sh_within(
        sb,
        &format!("nc -z -w 3 '{host}' {port}"),
        PROBE_LIMIT,
        "guest tcp probe",
    )
    .await?;
    Ok(code == 0)
}

/// `wget -S -T 5 -O -` from inside the guest. `Some((status, body))` when the server answered with
/// an HTTP status line (any status); `None` when no HTTP response was obtained at all.
pub async fn http_get(
    sb: &Sandbox,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Option<(u16, String)>> {
    if url.contains('\'') {
        bail!("url may not contain a single quote");
    }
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
    note("nc -z -w 3", check_nc(sb).await);
    note("wget -S -T 5 -O - with a custom header", check_wget(sb).await);
    note("ps", check_ps(sb).await);
    note("filesystem read of file bytes", check_fs_read(sb).await);
    note("tty and stty size inside an attached PTY", check_pty(sb).await);
    Ok(missing)
}

async fn check_arithmetic(sb: &Sandbox) -> Result<Option<String>> {
    let (code, out, _) = sh(sb, "echo $((2 + 3))").await?;
    Ok((code != 0 || out.trim() != "5").then(|| format!("exit {code}, printed {:?}", out.trim())))
}

async fn check_nc(sb: &Sandbox) -> Result<Option<String>> {
    // One listener on the guest's own loopback, probed once while it is up; then a port nothing uses.
    let script = "\
        (nc -l -p 18081 >/dev/null 2>&1 &) ; sleep 1; \
        nc -z -w 3 127.0.0.1 18081; open=$?; \
        nc -z -w 3 127.0.0.1 18099; closed=$?; \
        echo \"open=$open closed=$closed\"";
    let (_, out, err) = sh(sb, script).await?;
    let out = out.trim();
    let closed_nonzero = out
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("closed="))
        .is_some_and(|v| v != "0");
    if out.split_whitespace().any(|kv| kv == "open=0") && closed_nonzero {
        Ok(None)
    } else {
        Ok(Some(format!("expected open=0 and a non-zero closed, got {out:?} {}", err.trim())))
    }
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

/// `sb.attach` bridges the host terminal, so it needs one; the guest's answers are written to a file
/// inside the guest (its stdout would go to the host terminal) and read back.
async fn check_pty(sb: &Sandbox) -> Result<Option<String>> {
    if !std::io::stdin().is_terminal() {
        return Ok(Some(
            "the SDK's attach call needs a terminal on the host's stdin; run from an interactive terminal"
                .to_string(),
        ));
    }
    let script = "tty >/tmp/proof-pty.txt 2>&1; stty size >>/tmp/proof-pty.txt 2>&1";
    let exit = timed("guest pty attach", GUEST_LIMIT, async {
        sb.attach("sh", ["-c", script]).await.map_err(|e| anyhow!("{e}"))
    })
    .await?;
    let text = timed("guest pty read", GUEST_LIMIT, async {
        sb.fs().read_to_string("/tmp/proof-pty.txt").await.map_err(|e| anyhow!("{e}"))
    })
    .await
    .context("reading what the PTY session wrote")?;
    let mut lines = text.lines();
    let tty_ok = lines.next().is_some_and(is_pts_path);
    let size_ok = lines.next().and_then(parse_stty_size).is_some();
    if exit == 0 && tty_ok && size_ok {
        Ok(None)
    } else {
        Ok(Some(format!("attach exited {exit}, the session wrote {:?}", text.trim())))
    }
}

fn check_host(host: &str) -> Result<()> {
    let ok = !host.is_empty()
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
}
