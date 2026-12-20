//! `host-net`: a stand-in metadata service at 169.254.169.254:80 on a host that has none.
//!
//! `sudo msb-proofs host-net up` refuses to start when anything suggests the host already has a
//! metadata service (something answers, the address is assigned, or a specific route reaches it);
//! it adds the address to `lo`, starts a listener that answers a fixed body and stores nothing, and
//! records what it did in a state file. `down` undoes exactly what was recorded. The listener is
//! identified by pid plus process start time, never by pid alone.

// Some items are consumed by the proofs added in later tasks.
#![allow(dead_code)]

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::Router;
use tokio::net::TcpStream;

use crate::host::timed;
use crate::listener::Listener;

pub const METADATA_ADDR: &str = "169.254.169.254";
const METADATA_PORT: u16 = 80;
pub const HOST_NET_STATE_FILE: &str = "/run/msb-proofs-host-net.state";
/// The stand-in's one fixed answer: what a `Marker` probe of port 80 expects.
pub const STAND_IN_BODY: &str = "marker:80";

//--------------------------------------------------------------------------------------------------
// Is there a metadata service already?
//--------------------------------------------------------------------------------------------------

async fn connect_once(limit: Duration) -> bool {
    timed("connect to the metadata address", limit, async {
        TcpStream::connect((METADATA_ADDR, METADATA_PORT))
            .await
            .map(|_| ())
            .map_err(Into::into)
    })
    .await
    .is_ok()
}

/// Whether something answers on the metadata address (one attempt, 1 s). The proof runner only
/// ever calls this.
pub async fn metadata_service_answers() -> bool {
    connect_once(Duration::from_secs(1)).await
}

/// One `GET /` to a would-be stand-in: the body of a 200 answer, or why there was none. A TCP
/// connection alone is not an answer.
async fn stand_in_answer(
    addr: &str,
    port: u16,
    limit: Duration,
) -> std::result::Result<String, String> {
    // No redirects: the answer must come from the address itself. A redirect to some other
    // endpoint that happens to return the stand-in's body is not the stand-in.
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(limit)
        .build()
        .map_err(|e| format!("could not build an HTTP client: {e}"))?;
    let url = format!("http://{addr}:{port}/");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("no HTTP answer from {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(format!("{url} answered HTTP {status}, not 200"));
    }
    resp.text()
        .await
        .map_err(|e| format!("the answer from {url} could not be read: {e}"))
}

/// Whether `host-net up` may report success: the listener it spawned must still be running, and
/// the metadata address must answer with the stand-in's own body. Anything else accepting
/// connections there (or the right answer from a listener that has already died) is not readiness.
pub fn decide_ready(
    listener_alive: bool,
    answer: &std::result::Result<String, String>,
) -> std::result::Result<(), String> {
    if !listener_alive {
        return Err("the listener host-net up started is no longer running".to_string());
    }
    match answer {
        Ok(body) if body == STAND_IN_BODY => Ok(()),
        Ok(body) => {
            let shown: String = body.chars().take(60).collect();
            Err(format!(
                "{METADATA_ADDR}:{METADATA_PORT} answers, but not as the stand-in (expected {STAND_IN_BODY:?}, got {shown:?})"
            ))
        }
        Err(why) => Err(why.clone()),
    }
}

/// Whether `host-net up` may go ahead. `answers`: one entry per connection attempt; `recorded`: a
/// state file left by an earlier `up`; `route`: the verdict of `metadata_route_problem`.
pub fn decide_up(
    answers: &[bool],
    recorded: Option<&HostNetState>,
    route: Result<(), String>,
) -> Result<(), String> {
    if let Some(st) = recorded {
        return Err(format!(
            "a previous host-net up is recorded in {HOST_NET_STATE_FILE} ({}): run `host-net down` first",
            render_state(st).trim().replace('\n', ", ")
        ));
    }
    if answers.is_empty() {
        return Err(format!(
            "no connection attempt to {METADATA_ADDR}:{METADATA_PORT} was made; refusing"
        ));
    }
    if answers.iter().any(|a| *a) {
        return Err(format!(
            "something already answers at {METADATA_ADDR}:{METADATA_PORT}; refusing to start another metadata service"
        ));
    }
    route
}

/// From `ip -o addr show`, `ip route get 169.254.169.254` (its stdout, or its stderr when it
/// failed) and `ip -o route show match 169.254.169.254`: `Err` naming why the host may already
/// have a metadata service (or why that cannot be ruled out); `Ok` only when it clearly has none.
pub fn metadata_route_problem(
    addr_show: &str,
    route_get: Result<&str, &str>,
    route_match: &str,
) -> Result<(), String> {
    // 1. The address must not be assigned anywhere.
    for line in addr_show.lines() {
        let mut words = line.split_whitespace();
        let iface = words.nth(1).unwrap_or("?").to_string();
        if line
            .split_whitespace()
            .any(|w| w.split('/').next() == Some(METADATA_ADDR))
        {
            return Err(format!(
                "{METADATA_ADDR} is already assigned on {iface}: this host may have a metadata service, or \
                 host-net up ran before (run `host-net down`)"
            ));
        }
    }
    // 2. How the kernel would route it now.
    match route_get {
        Err(e) if e.to_ascii_lowercase().contains("network is unreachable") => {}
        Err(e) => {
            return Err(format!(
                "cannot tell how {METADATA_ADDR} is routed (`ip route get` failed: {e}); refusing"
            ));
        }
        Ok(out) => {
            let first = out.lines().next().unwrap_or("").trim();
            let words: Vec<&str> = first.split_whitespace().collect();
            if words.first() == Some(&"local") {
                return Err(format!(
                    "{METADATA_ADDR} is already a local address ({first}); refusing"
                ));
            }
            if words
                .first()
                .is_some_and(|w| matches!(*w, "unreachable" | "blackhole" | "prohibit"))
            {
                // The host deliberately does not route it: nothing to shadow.
            } else if !words.contains(&"dev") || words.first() != Some(&METADATA_ADDR) {
                return Err(format!(
                    "cannot tell how {METADATA_ADDR} is routed (`ip route get` printed {first:?}); refusing"
                ));
            }
        }
    }
    // 3. Every route matching it, other than the default route, through lo, or a deliberate block,
    //    is a route someone set up to reach something there.
    for line in route_match.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let first = words.first().copied().unwrap_or("");
        if first == "default" || matches!(first, "unreachable" | "blackhole" | "prohibit" | "throw")
        {
            continue;
        }
        let dev = words
            .iter()
            .position(|w| *w == "dev")
            .and_then(|i| words.get(i + 1))
            .copied();
        if dev == Some("lo") {
            continue;
        }
        return Err(format!(
            "a specific route reaches {METADATA_ADDR} via {} ({line}): this host may have a metadata \
             service; refusing to shadow it",
            dev.unwrap_or("an unknown device")
        ));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// State
//--------------------------------------------------------------------------------------------------

/// What `host-net up` recorded: whether it added the address, and the listener it started (pid and
/// that process's start time, field 22 of `/proc/<pid>/stat`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostNetState {
    pub address_added: bool,
    pub pid: Option<u32>,
    pub start_time: Option<u64>,
}

pub fn render_state(state: &HostNetState) -> String {
    let mut out = format!("address_added={}\n", state.address_added);
    if let Some(pid) = state.pid {
        out.push_str(&format!("pid={pid}\n"));
    }
    if let Some(t) = state.start_time {
        out.push_str(&format!("start_time={t}\n"));
    }
    out
}

pub fn parse_state(text: &str) -> Option<HostNetState> {
    let (mut added, mut pid, mut start_time) = (None, None, None);
    for line in text.lines() {
        match line.split_once('=')? {
            ("address_added", "true") => added = Some(true),
            ("address_added", "false") => added = Some(false),
            ("pid", v) => pid = Some(v.parse().ok()?),
            ("start_time", v) => start_time = Some(v.parse().ok()?),
            _ => return None,
        }
    }
    Some(HostNetState {
        address_added: added?,
        pid,
        start_time,
    })
}

pub fn read_state_file(path: &Path) -> Option<HostNetState> {
    parse_state(&std::fs::read_to_string(path).ok()?)
}

/// Write the state atomically: a temporary file next to it, then a rename.
pub fn write_state_file(path: &Path, state: &HostNetState) -> Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    let written = std::fs::write(&tmp, render_state(state))
        .and_then(|_| std::fs::File::open(&tmp)?.sync_all())
        .and_then(|_| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("writing {}", path.display()))
}

/// Removes the state file; `Ok(false)` if there was none.
pub fn remove_state_file(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

//--------------------------------------------------------------------------------------------------
// Which process is the listener
//--------------------------------------------------------------------------------------------------

/// Field 22 (start time, in clock ticks since boot) of a `/proc/<pid>/stat` line. The command name
/// (field 2) may contain spaces and parentheses, so fields are counted after its last `)`.
pub fn parse_start_time(stat: &str) -> Option<u64> {
    let after_comm = &stat[stat.rfind(')')? + 1..];
    // After the command name: field 3 (state) is the first word, so field 22 is the 20th.
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

/// Whether a process is the listener `up` started: arguments exactly `<argv0> host-net serve`, and
/// a recorded start time equal to the process's current one. Never true on pid alone.
pub fn is_listener(
    argv: &[String],
    recorded_start: Option<u64>,
    current_start: Option<u64>,
) -> bool {
    let args_match = argv.len() == 3 && argv[1] == "host-net" && argv[2] == "serve";
    args_match && recorded_start.is_some() && recorded_start == current_start
}

fn start_time_of(pid: u32) -> Option<u64> {
    parse_start_time(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Whether the recorded listener is, by `/proc`, still that very process.
fn is_our_listener(state: &HostNetState) -> bool {
    let Some(pid) = state.pid else { return false };
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let argv: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    is_listener(&argv, state.start_time, start_time_of(pid))
}

//--------------------------------------------------------------------------------------------------
// down
//--------------------------------------------------------------------------------------------------

/// What `host-net down` will do, decided from the recorded state alone. The address is deleted only
/// if `up` recorded adding it; a process is killed only if it is provably the listener `up` started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownActions {
    pub delete_address: bool,
    pub kill_pid: Option<u32>,
    pub notes: Vec<String>,
}

pub fn decide_down(state: Option<&HostNetState>, listener_is_ours: bool) -> DownActions {
    let mut a = DownActions {
        delete_address: false,
        kill_pid: None,
        notes: Vec::new(),
    };
    let Some(state) = state else {
        a.notes.push(format!(
            "no record that host-net up ran: deleting nothing and killing nothing (any {METADATA_ADDR} address was not added by us)"
        ));
        return a;
    };
    match (state.pid, listener_is_ours) {
        (Some(pid), true) => a.kill_pid = Some(pid),
        (Some(pid), false) => a.notes.push(format!(
            "pid {pid} is not the listener host-net up started (gone, or reused by another process): not killing it"
        )),
        (None, _) => a.notes.push("no listener pid was recorded".to_string()),
    }
    if state.address_added {
        a.delete_address = true;
    } else {
        a.notes.push(format!(
            "host-net up did not add {METADATA_ADDR}/32 to lo: leaving the address alone"
        ));
    }
    a
}

/// Whether `ip addr del` failed only because the address is no longer there.
pub fn address_already_gone(stderr: &str) -> bool {
    let e = stderr.to_ascii_lowercase();
    e.contains("cannot assign requested address") || e.contains("address not found")
}

/// What a rollback of `up` may do with the state record, given how removing the address went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rollback {
    /// The address is gone (removed now, or already absent): nothing is left to record.
    ClearState,
    /// Removing the address failed: it may still be on `lo`, so the record must stay.
    KeepState(String),
}

pub fn decide_rollback(delete: &std::result::Result<(), String>) -> Rollback {
    match delete {
        Ok(()) => Rollback::ClearState,
        Err(e) if address_already_gone(e) => Rollback::ClearState,
        Err(e) => Rollback::KeepState(e.clone()),
    }
}

/// Finish a rollback of `up` after `ip addr del` was attempted. The record is removed only when
/// the address is confirmed gone; otherwise it is rewritten to say the address is ours (with no
/// listener, which the caller has already stopped) so that `host-net down` can still remove it.
/// The returned error carries the original failure and, if there was one, the rollback failure.
pub fn finish_rollback(
    state_file: &Path,
    original: anyhow::Error,
    delete: std::result::Result<(), String>,
) -> anyhow::Error {
    match decide_rollback(&delete) {
        Rollback::ClearState => match remove_state_file(state_file) {
            Ok(_) => original,
            Err(e) => {
                anyhow!("{original:#}; the address was removed but the state file was not: {e:#}")
            }
        },
        Rollback::KeepState(why) => {
            let kept = HostNetState {
                address_added: true,
                pid: None,
                start_time: None,
            };
            let cidr = format!("{METADATA_ADDR}/32");
            match write_state_file(state_file, &kept) {
                Ok(()) => anyhow!(
                    "{original:#}; rollback also failed: `ip addr del {cidr} dev lo`: {why}. {cidr} may still be \
                     on lo; the state file is kept, so run `host-net down` to remove it"
                ),
                Err(e) => anyhow!(
                    "{original:#}; rollback also failed: `ip addr del {cidr} dev lo`: {why}, and the state \
                     file could not be written ({e:#}). {cidr} may still be on lo with no record: remove it \
                     by hand with `ip addr del {cidr} dev lo`"
                ),
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Commands
//--------------------------------------------------------------------------------------------------

/// The stand-in's router: every request gets 200 with `STAND_IN_BODY`. Nothing is recorded: no
/// hits, no headers, no bodies.
pub fn host_net_router() -> Router {
    Router::new().fallback(|| async { STAND_IN_BODY })
}

async fn ip(args: &[&str]) -> Result<std::result::Result<String, String>> {
    let out = tokio::process::Command::new("ip")
        .args(args)
        .output()
        .await
        .context("running `ip` (is iproute2 installed?)")?;
    Ok(if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    })
}

async fn ip_lo(verb: &str) -> Result<std::result::Result<(), String>> {
    let cidr = format!("{METADATA_ADDR}/32");
    Ok(ip(&["addr", verb, &cidr, "dev", "lo"]).await?.map(|_| ()))
}

/// Everything `up` checks before it changes anything.
async fn up_preconditions(
    recorded: Option<&HostNetState>,
) -> Result<std::result::Result<(), String>> {
    let mut answers = Vec::new();
    for _ in 0..3 {
        answers.push(connect_once(Duration::from_secs(3)).await);
    }
    let addr_show = ip(&["-o", "addr", "show"])
        .await?
        .map_err(|e| anyhow!("`ip -o addr show` failed: {e}"))?;
    let route_get = ip(&["route", "get", METADATA_ADDR]).await?;
    let route_match = ip(&["-o", "route", "show", "match", METADATA_ADDR])
        .await?
        .map_err(|e| anyhow!("`ip -o route show match {METADATA_ADDR}` failed: {e}"))?;
    let route = metadata_route_problem(
        &addr_show,
        route_get.as_deref().map_err(String::as_str),
        &route_match,
    );
    Ok(decide_up(&answers, recorded, route))
}

/// `sudo msb-proofs host-net up`: add the address to `lo` and start the listener. What it did is
/// recorded in the state file, which is all `down` will undo.
pub async fn host_net_up() -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("host-net is for Linux hosts; macOS needs no metadata address");
    }
    let state_file = Path::new(HOST_NET_STATE_FILE);
    let recorded = read_state_file(state_file);
    up_preconditions(recorded.as_ref())
        .await?
        .map_err(|e| anyhow!(e))?;
    ip_lo("add")
        .await?
        .map_err(|e| anyhow!("`ip addr add {METADATA_ADDR}/32 dev lo` failed: {e}"))?;
    // From here the address is ours; record that before anything else can fail.
    let mut state = HostNetState {
        address_added: true,
        pid: None,
        start_time: None,
    };
    if let Err(e) = write_state_file(state_file, &state) {
        let deleted = ip_lo("del").await.unwrap_or_else(|e| Err(format!("{e:#}")));
        return Err(finish_rollback(state_file, e, deleted));
    }
    let started = async {
        use std::os::unix::process::CommandExt;
        let exe = std::env::current_exe()?;
        let mut child = std::process::Command::new(exe)
            .args(["host-net", "serve"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .context("starting the metadata listener")?;
        let pid = child.id();
        let mut start_time = None;
        for _ in 0..20 {
            start_time = start_time_of(pid);
            if start_time.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let recorded = match start_time {
            None => Err(anyhow!(
                "could not read the start time of the listener (pid {pid})"
            )),
            Some(t) => {
                state.pid = Some(pid);
                state.start_time = Some(t);
                write_state_file(state_file, &state)
            }
        };
        if let Err(e) = recorded {
            // The child must not outlive a failed record: nothing could stop it later.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok::<(std::process::Child, u32), anyhow::Error>((child, pid))
    }
    .await;
    let (mut child, pid) = match started {
        Ok(started) => started,
        Err(e) => {
            // The state file goes only once the address is confirmed gone; a failed delete keeps
            // the record so `down` can still undo it, and both failures are reported.
            let deleted = ip_lo("del").await.unwrap_or_else(|e| Err(format!("{e:#}")));
            return Err(finish_rollback(state_file, e, deleted));
        }
    };
    // Ready means our listener is alive and it is the one answering: the stand-in's body comes
    // back over HTTP, and the process is still running after it did.
    let mut problem = "no readiness check was made".to_string();
    for _ in 0..20 {
        if let Some(status) = child.try_wait().context("checking the metadata listener")? {
            bail!(
                "the metadata listener (pid {pid}) exited ({status}) before it was ready; run `host-net down`"
            );
        }
        let answer = stand_in_answer(METADATA_ADDR, METADATA_PORT, Duration::from_secs(1)).await;
        let alive = matches!(child.try_wait(), Ok(None)) && is_our_listener(&state);
        match decide_ready(alive, &answer) {
            Ok(()) => {
                println!("host-net up: {METADATA_ADDR}/32 on lo, listener pid {pid}");
                return Ok(());
            }
            Err(why) => problem = why,
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!("host-net started pid {pid} but it is not ready: {problem}; run `host-net down`")
}

/// `sudo msb-proofs host-net down`: undo exactly what `up` recorded, and say what was and was not
/// done. Idempotent: an address that is already gone counts as removed. The state file goes only
/// after its actions have been carried out.
pub async fn host_net_down() -> Result<()> {
    let state_file = Path::new(HOST_NET_STATE_FILE);
    let state = read_state_file(state_file);
    let ours = state.as_ref().is_some_and(is_our_listener);
    let actions = decide_down(state.as_ref(), ours);
    for note in &actions.notes {
        println!("host-net down: {note}");
    }
    if let Some(pid) = actions.kill_pid {
        let status = tokio::process::Command::new("kill")
            .arg(pid.to_string())
            .status()
            .await?;
        if !status.success() {
            bail!(
                "could not stop host-net listener pid {pid}; state kept so `down` can be repeated"
            );
        }
        println!("host-net down: stopped listener pid {pid}");
    } else {
        println!("host-net down: no process was killed");
    }
    if actions.delete_address {
        match ip_lo("del").await? {
            Ok(()) => println!("host-net down: removed {METADATA_ADDR}/32 from lo"),
            Err(e) if address_already_gone(&e) => {
                println!("host-net down: {METADATA_ADDR}/32 was already gone from lo")
            }
            Err(e) => bail!(
                "`ip addr del {METADATA_ADDR}/32 dev lo` failed: {e}; state kept so `down` can be repeated"
            ),
        }
    } else {
        println!("host-net down: {METADATA_ADDR}/32 was not touched");
    }
    if state.is_some() {
        remove_state_file(state_file)?;
    }
    Ok(())
}

/// The long-running part of `host-net up` (hidden `host-net serve`): the stand-in on the metadata
/// address. It records nothing.
pub async fn host_net_serve() -> Result<()> {
    let ip: IpAddr = METADATA_ADDR.parse()?;
    let listener = Listener::start_with_on(ip, METADATA_PORT, host_net_router()).await?;
    let _keep = &listener;
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_clears_state_only_when_the_address_is_gone() {
        assert_eq!(decide_rollback(&Ok(())), Rollback::ClearState);
        assert_eq!(
            decide_rollback(&Err(
                "RTNETLINK answers: Cannot assign requested address".into()
            )),
            Rollback::ClearState
        );
        match decide_rollback(&Err("RTNETLINK answers: Operation not permitted".into())) {
            Rollback::KeepState(why) => assert!(why.contains("Operation not permitted"), "{why}"),
            other => panic!("a failed delete must keep the record: {other:?}"),
        }
    }

    #[test]
    fn a_failed_rollback_keeps_a_record_down_can_act_on() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state");
        let state = HostNetState {
            address_added: true,
            pid: Some(4242),
            start_time: Some(7),
        };
        write_state_file(&file, &state).unwrap();
        let e = finish_rollback(
            &file,
            anyhow!("listener did not start"),
            Err("Operation not permitted".into()),
        );
        let msg = format!("{e:#}");
        assert!(
            msg.contains("listener did not start") && msg.contains("Operation not permitted"),
            "{msg}"
        );
        assert!(
            msg.contains("host-net down"),
            "tells the operator how to recover: {msg}"
        );
        // The record survives, says the address is ours, and no longer names the dead child.
        let kept = read_state_file(&file).expect("state kept");
        assert_eq!(
            kept,
            HostNetState {
                address_added: true,
                pid: None,
                start_time: None
            }
        );
        assert!(decide_down(Some(&kept), false).delete_address);
        // A rollback that removed the address clears the record and returns the original error.
        let e = finish_rollback(&file, anyhow!("listener did not start"), Ok(()));
        assert_eq!(format!("{e:#}"), "listener did not start");
        assert!(read_state_file(&file).is_none());
    }

    const ADDR_CLEAN: &str = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 192.168.1.5/24 brd 192.168.1.255 scope global dynamic eth0\\       valid_lft 85000sec preferred_lft 85000sec
";
    const ROUTE_GET_DEFAULT: &str =
        "169.254.169.254 via 192.168.1.1 dev eth0 src 192.168.1.5 uid 1000 \n    cache \n";
    const MATCH_DEFAULT_ONLY: &str =
        "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.5 metric 100 \n";

    #[test]
    fn a_host_with_only_a_default_route_is_clear() {
        assert_eq!(
            metadata_route_problem(ADDR_CLEAN, Ok(ROUTE_GET_DEFAULT), MATCH_DEFAULT_ONLY),
            Ok(())
        );
        // No route at all to the address: nothing to shadow.
        assert_eq!(
            metadata_route_problem(
                ADDR_CLEAN,
                Err("RTNETLINK answers: Network is unreachable"),
                ""
            ),
            Ok(())
        );
    }

    #[test]
    fn an_assigned_metadata_address_is_refused() {
        let addr = format!(
            "{ADDR_CLEAN}3: eth1    inet 169.254.169.254/32 scope global eth1\\       valid_lft forever\n"
        );
        let e =
            metadata_route_problem(&addr, Ok(ROUTE_GET_DEFAULT), MATCH_DEFAULT_ONLY).unwrap_err();
        assert!(e.contains("eth1") && e.contains("already assigned"), "{e}");
        let local = "local 169.254.169.254 dev lo table local src 169.254.169.254 uid 0 \n    cache <local> \n";
        assert!(metadata_route_problem(ADDR_CLEAN, Ok(local), MATCH_DEFAULT_ONLY).is_err());
    }

    #[test]
    fn a_specific_route_to_the_metadata_address_is_refused() {
        // GCP-style host route through the gateway.
        let gcp = "169.254.169.254 via 10.128.0.1 dev ens4 proto dhcp src 10.128.0.5 metric 100 \n";
        let get = "169.254.169.254 via 10.128.0.1 dev ens4 src 10.128.0.5 uid 0 \n    cache \n";
        let m = format!("default via 10.128.0.1 dev ens4 proto dhcp metric 100 \n{gcp}");
        let e = metadata_route_problem(ADDR_CLEAN, Ok(get), &m).unwrap_err();
        assert!(
            e.contains("ens4") && e.contains("169.254.169.254 via 10.128.0.1"),
            "{e}"
        );
        // A link-scope route covering the link-local range (no gateway).
        let link = "169.254.0.0/16 dev eth0 scope link metric 1000 \n";
        let get = "169.254.169.254 dev eth0 src 192.168.1.5 uid 0 \n    cache \n";
        assert!(
            metadata_route_problem(ADDR_CLEAN, Ok(get), &format!("{MATCH_DEFAULT_ONLY}{link}"))
                .is_err()
        );
    }

    #[test]
    fn unclear_route_output_is_refused_with_a_reason() {
        let e = metadata_route_problem(ADDR_CLEAN, Ok("something odd\n"), MATCH_DEFAULT_ONLY)
            .unwrap_err();
        assert!(e.contains("cannot tell"), "{e}");
        let e = metadata_route_problem(
            ADDR_CLEAN,
            Err("Operation not permitted"),
            MATCH_DEFAULT_ONLY,
        )
        .unwrap_err();
        assert!(e.contains("Operation not permitted"), "{e}");
        // Routes through lo, and deliberate blackholes, shadow nothing of the host's.
        let lo = "169.254.169.254 dev lo scope host \nblackhole 169.254.0.0/16 \n";
        assert_eq!(
            metadata_route_problem(
                ADDR_CLEAN,
                Ok(ROUTE_GET_DEFAULT),
                &format!("{MATCH_DEFAULT_ONLY}{lo}")
            ),
            Ok(())
        );
    }

    #[test]
    fn up_refuses_when_anything_answers_or_up_was_already_recorded() {
        assert_eq!(decide_up(&[false, false, false], None, Ok(())), Ok(()));
        let e = decide_up(&[false, true, false], None, Ok(())).unwrap_err();
        assert!(e.contains("already answers"), "{e}");
        let st = HostNetState {
            address_added: true,
            pid: Some(7),
            start_time: Some(9),
        };
        assert!(
            decide_up(&[false; 3], Some(&st), Ok(()))
                .unwrap_err()
                .contains("host-net down")
        );
        let e = decide_up(&[false; 3], None, Err("a specific route".into())).unwrap_err();
        assert!(e.contains("a specific route"), "{e}");
        assert!(
            decide_up(&[], None, Ok(())).is_err(),
            "no attempt made is not evidence of absence"
        );
    }

    #[test]
    fn start_time_is_field_22_even_with_a_strange_command_name() {
        let stat = "4242 (host) net (serve)) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000000 200 18446744073709551615";
        assert_eq!(parse_start_time(stat), Some(987654));
        assert_eq!(parse_start_time("garbage"), None);
        assert_eq!(parse_start_time("1 (x) S 1 2"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn start_time_is_readable_from_proc_self_stat() {
        let own = std::fs::read_to_string("/proc/self/stat").unwrap();
        assert!(parse_start_time(&own).is_some_and(|t| t > 0), "{own}");
    }

    #[test]
    fn the_listener_is_known_by_arguments_and_start_time_never_by_pid_alone() {
        let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let ok = argv(&["/any/path/msb-proofs", "host-net", "serve"]);
        assert!(
            is_listener(&ok, Some(100), Some(100)),
            "a rebuilt binary at any path is still recognised"
        );
        assert!(
            !is_listener(&ok, Some(100), Some(101)),
            "same pid, another process"
        );
        assert!(
            !is_listener(&ok, None, Some(100)),
            "no recorded start time: never"
        );
        assert!(!is_listener(&ok, Some(100), None), "process gone");
        assert!(!is_listener(
            &argv(&["x", "host-net", "serve", "extra"]),
            Some(1),
            Some(1)
        ));
        assert!(!is_listener(&argv(&["x", "host-net"]), Some(1), Some(1)));
        assert!(!is_listener(
            &argv(&["x", "--keep", "host-net", "serve"]),
            Some(1),
            Some(1)
        ));
        assert!(!is_listener(
            &argv(&["x", "host-net", "up"]),
            Some(1),
            Some(1)
        ));
    }

    #[test]
    fn down_with_no_state_does_nothing_and_says_so() {
        let a = decide_down(None, true);
        assert!(!a.delete_address && a.kill_pid.is_none());
        assert!(a.notes.iter().any(|n| n.contains("no record")), "{a:?}");
    }

    #[test]
    fn down_undoes_only_what_up_recorded() {
        let added = HostNetState {
            address_added: true,
            pid: Some(41),
            start_time: Some(5),
        };
        let a = decide_down(Some(&added), true);
        assert!(a.delete_address && a.kill_pid == Some(41), "{a:?}");
        let a = decide_down(Some(&added), false);
        assert!(a.delete_address && a.kill_pid.is_none(), "{a:?}");
        assert!(
            a.notes.iter().any(|n| n.contains("not the listener")),
            "{a:?}"
        );
        let not_added = HostNetState {
            address_added: false,
            pid: Some(41),
            start_time: Some(5),
        };
        let a = decide_down(Some(&not_added), true);
        assert!(!a.delete_address, "{a:?}");
        assert!(a.notes.iter().any(|n| n.contains("did not add")), "{a:?}");
        let no_pid = HostNetState {
            address_added: true,
            pid: None,
            start_time: None,
        };
        let a = decide_down(Some(&no_pid), false);
        assert!(a.delete_address && a.kill_pid.is_none(), "{a:?}");
    }

    #[test]
    fn down_treats_an_address_already_gone_as_done() {
        assert!(address_already_gone(
            "RTNETLINK answers: Cannot assign requested address"
        ));
        assert!(address_already_gone("Error: ipv4: Address not found."));
        assert!(!address_already_gone(
            "RTNETLINK answers: Operation not permitted"
        ));
        assert!(!address_already_gone(""));
    }

    #[test]
    fn state_file_round_trip_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("host-net.state");
        assert_eq!(read_state_file(&p), None);
        for st in [
            HostNetState {
                address_added: true,
                pid: Some(4242),
                start_time: Some(987654),
            },
            HostNetState {
                address_added: false,
                pid: None,
                start_time: None,
            },
            HostNetState {
                address_added: true,
                pid: None,
                start_time: None,
            },
        ] {
            write_state_file(&p, &st).unwrap();
            assert_eq!(read_state_file(&p), Some(st));
            let names: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(
                names,
                vec![std::ffi::OsString::from("host-net.state")],
                "no temporary file left behind"
            );
        }
        std::fs::write(&p, "garbage").unwrap();
        assert_eq!(read_state_file(&p), None);
        assert_eq!(parse_state("address_added=yes\n"), None);
        assert_eq!(parse_state("address_added=true\nstart_time=x\n"), None);
        assert!(remove_state_file(&p).unwrap());
        assert!(!remove_state_file(&p).unwrap());
    }

    // ---- review finding 4: readiness is the stand-in's own answer from a live listener ----

    #[test]
    fn ready_needs_a_live_listener_and_the_stand_in_body() {
        assert_eq!(decide_ready(true, &Ok(STAND_IN_BODY.to_string())), Ok(()));
        let e = decide_ready(false, &Ok(STAND_IN_BODY.to_string())).unwrap_err();
        assert!(e.contains("no longer running"), "{e}");
        let e = decide_ready(true, &Ok("ami-id\ninstance-id\n".to_string())).unwrap_err();
        assert!(
            e.contains("not as the stand-in") && e.contains("ami-id"),
            "{e}"
        );
        assert_eq!(
            decide_ready(true, &Err("refused".to_string())),
            Err("refused".to_string())
        );
    }

    #[tokio::test]
    async fn the_readiness_probe_tells_the_stand_in_from_other_listeners() {
        let limit = Duration::from_secs(2);
        let local = IpAddr::from([127, 0, 0, 1]);

        let stand_in = Listener::start_with(local, host_net_router())
            .await
            .unwrap();
        let answer = stand_in_answer("127.0.0.1", stand_in.port, limit).await;
        assert_eq!(decide_ready(true, &answer), Ok(()));
        let port = stand_in.port;
        stand_in.stop().await;
        // Nothing listens there any more.
        assert!(decide_ready(true, &stand_in_answer("127.0.0.1", port, limit).await).is_err());

        // Something else answers 200 with its own body.
        let other =
            Listener::start_with(local, Router::new().fallback(|| async { "someone else" }))
                .await
                .unwrap();
        let e =
            decide_ready(true, &stand_in_answer("127.0.0.1", other.port, limit).await).unwrap_err();
        assert!(e.contains("not as the stand-in"), "{e}");
        other.stop().await;

        // The right body with the wrong status is not the stand-in either.
        let teapot = Router::new()
            .fallback(|| async { (axum::http::StatusCode::IM_A_TEAPOT, STAND_IN_BODY) });
        let odd = Listener::start_with(local, teapot).await.unwrap();
        let e =
            decide_ready(true, &stand_in_answer("127.0.0.1", odd.port, limit).await).unwrap_err();
        assert!(e.contains("418"), "{e}");
        odd.stop().await;

        // A redirect to a listener that returns the right marker is not the stand-in: the probe
        // must not follow it.
        let real = Listener::start_with(local, host_net_router())
            .await
            .unwrap();
        let target = format!("http://127.0.0.1:{}/", real.port);
        let redirector = Router::new().fallback(move || {
            let target = target.clone();
            async move { axum::response::Redirect::temporary(&target) }
        });
        let redirecting = Listener::start_with(local, redirector).await.unwrap();
        let answer = stand_in_answer("127.0.0.1", redirecting.port, limit).await;
        let e = decide_ready(true, &answer).unwrap_err();
        assert!(e.contains("307"), "{e}");
        redirecting.stop().await;
        real.stop().await;

        // A port that accepts TCP connections and never speaks HTTP: the old check passed here.
        let silent = tokio::net::TcpListener::bind((local, 0)).await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                held.push(stream);
            }
        });
        assert!(TcpStream::connect((local, silent_port)).await.is_ok());
        let answer = stand_in_answer("127.0.0.1", silent_port, Duration::from_millis(300)).await;
        assert!(decide_ready(true, &answer).is_err(), "{answer:?}");
        hold.abort();
    }

    #[tokio::test]
    async fn the_stand_in_answers_a_fixed_body_and_records_nothing() {
        let l = Listener::start_with(IpAddr::from([127, 0, 0, 1]), host_net_router())
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .post(format!("http://127.0.0.1:{}/latest/meta-data/iam", l.port))
            .header("authorization", "Bearer something")
            .body("a body")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), STAND_IN_BODY);
        assert!(l.hits().is_empty());
        l.stop().await;
    }
}
