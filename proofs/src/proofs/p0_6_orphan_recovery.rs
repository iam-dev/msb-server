//! Interrupt launchers at controlled phases, then confirm runtime absence independently.

use std::{
    collections::BTreeSet,
    io::{ErrorKind, Write},
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use microsandbox::{Sandbox, Volume};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
};

use super::reconfig_support::{fill_skips, validate_child_home};
use crate::{
    fixtures::Fixtures,
    guest,
    harness::{Expected, Kind, Outcome, ProofReport},
    host::{self, GUEST_LIMIT, LIFECYCLE_LIMIT, PROBE_LIMIT, PULL_LIMIT, ProofCx, timed},
};

const PROOF: &str = "P0-6";
const TITLE: &str = "Crash and orphan recovery";
const RECONCILE_LIMIT: Duration = Duration::from_secs(30);
const MARKER: &str = "recovery-workspace-marker";
const SAMPLES: usize = 10;

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Mode {
    Attached,
    Detached,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Attached => "attached",
            Self::Detached => "detached",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Point {
    BeforeCreate,
    AfterCreate,
    AfterStart,
    DuringCreate,
    DuringStart,
}

struct Group {
    mode: Mode,
    point: Point,
    name: &'static str,
    intent: &'static str,
    inventory: &'static str,
    absence: &'static str,
    workspace: Option<&'static str>,
    workspace_state: Option<&'static str>,
}

macro_rules! group {
    ($mode:ident, $mode_text:literal, $point:ident, $point_text:literal, $workspace:expr, $observed:expr) => {
        Group {
            mode: Mode::$mode,
            point: Point::$point,
            name: concat!($mode_text, "-", $point_text),
            intent: concat!($mode_text, "/", $point_text, "/intent-recorded"),
            inventory: concat!($mode_text, "/", $point_text, "/inventory-trusted"),
            absence: concat!($mode_text, "/", $point_text, "/absence-establishable"),
            workspace: if $workspace {
                Some(concat!($mode_text, "/", $point_text, "/workspace-kept"))
            } else {
                None
            },
            workspace_state: if $observed {
                Some(concat!($mode_text, "/", $point_text, "/workspace-state"))
            } else {
                None
            },
        }
    };
}

const GROUPS: [Group; 10] = [
    group!(
        Attached,
        "attached",
        BeforeCreate,
        "before-create",
        false,
        false
    ),
    group!(
        Attached,
        "attached",
        AfterCreate,
        "after-create",
        true,
        false
    ),
    group!(Attached, "attached", AfterStart, "after-start", true, false),
    group!(
        Attached,
        "attached",
        DuringCreate,
        "during-create",
        false,
        true
    ),
    group!(
        Attached,
        "attached",
        DuringStart,
        "during-start",
        true,
        false
    ),
    group!(
        Detached,
        "detached",
        BeforeCreate,
        "before-create",
        false,
        false
    ),
    group!(
        Detached,
        "detached",
        AfterCreate,
        "after-create",
        true,
        false
    ),
    group!(Detached, "detached", AfterStart, "after-start", true, false),
    group!(
        Detached,
        "detached",
        DuringCreate,
        "during-create",
        false,
        true
    ),
    group!(
        Detached,
        "detached",
        DuringStart,
        "during-start",
        true,
        false
    ),
];

pub fn expected(_: &Fixtures) -> Vec<Expected> {
    let common = |id, kind| Expected {
        id,
        kind,
        path: None,
    };
    let mut result = Vec::new();
    for group in GROUPS {
        for id in [
            Some(group.intent),
            Some(group.inventory),
            Some(group.absence),
            group.workspace,
        ]
        .into_iter()
        .flatten()
        {
            result.push(common(id, Kind::Required));
        }
        if let Some(id) = group.workspace_state {
            result.push(common(id, Kind::Observation));
        }
    }
    for id in [
        "delayed-completion",
        "reconcile-idempotent",
        "unknown-detected",
        "inventory-unavailable",
        "stop-failure-visible",
        "no-untracked-process",
    ] {
        result.push(common(id, Kind::Required));
    }
    for id in ["vm-survival", "launch-mode-recommendation"] {
        result.push(common(id, Kind::Observation));
    }
    result
}

#[derive(Debug)]
pub struct Inventory {
    pub trusted: bool,
    pub sandboxes: Vec<(String, String)>,
    pub problems: Vec<String>,
}

fn classify(listing: Result<Vec<(String, String)>, String>) -> Inventory {
    let mut sandboxes = match listing {
        Ok(sandboxes) => sandboxes,
        Err(problem) => {
            return Inventory {
                trusted: false,
                sandboxes: Vec::new(),
                problems: vec![problem],
            };
        }
    };
    sandboxes.sort();
    let mut problems = Vec::new();
    for (name, state) in &sandboxes {
        if !matches!(
            state.as_str(),
            "Created" | "Starting" | "Running" | "Draining" | "Paused" | "Stopped" | "Crashed"
        ) {
            problems.push(format!("{name}: unrecognized state"));
        }
    }
    if sandboxes.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        problems.push("catalog returned duplicate sandbox names".into());
    }
    Inventory {
        trusted: problems.is_empty(),
        sandboxes,
        problems,
    }
}

#[cfg(test)]
#[test]
fn unavailable_or_unknown_inventory_is_untrusted() {
    assert!(!classify(Err("catalog unavailable".into())).trusted);
    assert!(!classify(Ok(vec![("subject".into(), "Unknown".into())])).trusted);
    assert!(classify(Ok(vec![("subject".into(), "Stopped".into())])).trusted);
}

async fn listed(home: &Path) -> Result<Vec<Sandbox>> {
    let ctx = host::local_ctx(home)?;
    let mut cursor: Option<String> = None;
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    loop {
        let page = Sandbox::ctx(&ctx)
            .list_with(|l| {
                let l = l.limit(100);
                if let Some(cursor) = &cursor {
                    l.cursor(cursor.clone())
                } else {
                    l
                }
            })
            .await?;
        result.extend(page.sandboxes);
        let Some(next) = page.next_cursor else {
            return Ok(result);
        };
        ensure!(
            seen.insert(next.clone()),
            "catalog repeated a pagination cursor"
        );
        cursor = Some(next);
    }
}

pub async fn inventory(home: &Path) -> Inventory {
    let listing = timed("read recovery inventory", RECONCILE_LIMIT, async {
        let mut sandboxes = Vec::new();
        for sb in listed(home).await? {
            sandboxes.push((sb.name().to_owned(), format!("{:?}", sb.status().await?)));
        }
        Ok(sandboxes)
    })
    .await;
    classify(listing.map_err(|e| format!("{e:#}")))
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub confirmed: Vec<String>,
    pub not_confirmed: Vec<String>,
    pub problems: Vec<String>,
}

fn terminal(state: &str) -> bool {
    matches!(state, "Created" | "Stopped" | "Crashed")
}

fn runtime_name(cmdline: &[u8]) -> Option<&str> {
    let mut args = cmdline.split(|&b| b == 0);
    args.next()?;
    if !matches!(args.next()?, b"machine" | b"sandbox") {
        return None;
    }
    while let Some(arg) = args.next() {
        if arg == b"--name" {
            return std::str::from_utf8(args.next()?).ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn processes(home: &Path) -> Result<Vec<(u32, String)>> {
    use std::os::unix::fs::MetadataExt;
    let home_name = home
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid proof home name"))?;
    let prefix = home_name
        .strip_suffix("home")
        .ok_or_else(|| anyhow!("invalid proof home role"))?;
    let uid = std::fs::metadata("/proc/self")?.uid();
    let mut result = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        match std::fs::read(entry.path().join("cmdline")) {
            Ok(raw) => {
                if let Some(name) = runtime_name(&raw).filter(|n| n.starts_with(prefix)) {
                    result.push((pid, name.to_owned()));
                }
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => match entry.metadata() {
                Ok(metadata) if metadata.uid() != uid => {}
                Ok(_) => return Err(e.into()),
                Err(meta_error)
                    if meta_error.kind() == ErrorKind::NotFound
                        || meta_error.raw_os_error() == Some(3) => {}
                Err(meta_error) => return Err(meta_error.into()),
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) if e.raw_os_error() == Some(3) => {} // Process exited while reading.
            Err(e) => return Err(e.into()),
        }
    }
    result.sort();
    Ok(result)
}

#[cfg(not(target_os = "linux"))]
fn processes(_: &Path) -> Result<Vec<(u32, String)>> {
    anyhow::bail!("this proof's process inventory uses Linux procfs");
}

fn confirmed(inventory: &Inventory, ps: &[(u32, String)], name: &str) -> bool {
    inventory.trusted
        && !ps.iter().any(|(_, candidate)| candidate == name)
        && inventory
            .sandboxes
            .iter()
            .find(|(candidate, _)| candidate == name)
            .is_none_or(|(_, state)| terminal(state))
}

pub async fn reconcile(home: &Path, intent: &[String]) -> ReconcileOutcome {
    let initial = inventory(home).await;
    let mut names: BTreeSet<_> = intent.iter().cloned().collect();
    names.extend(initial.sandboxes.iter().map(|(name, _)| name.clone()));
    let mut problems = initial.problems;
    let stop = timed("reconciliation stop window", RECONCILE_LIMIT, async {
        let mut problems = Vec::new();
        for sb in listed(home).await? {
            let status = format!("{:?}", sb.status().await?);
            if !terminal(&status)
                && let Err(e) = sb.stop_with_timeout(Duration::from_secs(20)).await
            {
                problems.push(format!("{}: {e}", sb.name()));
            }
        }
        Ok(problems)
    })
    .await;
    match stop {
        Ok(stop_problems) => problems.extend(stop_problems),
        Err(e) => problems.push(format!("{e:#}")),
    }
    let final_inventory = inventory(home).await;
    names.extend(
        final_inventory
            .sandboxes
            .iter()
            .map(|(name, _)| name.clone()),
    );
    let mut outcome = ReconcileOutcome {
        confirmed: Vec::new(),
        not_confirmed: Vec::new(),
        problems,
    };
    let process_scan = processes(home);
    if let Err(e) = &process_scan {
        outcome.problems.push(format!("process scan: {e}"));
    }
    if let Ok(ps) = &process_scan {
        names.extend(ps.iter().map(|(_, name)| name.clone()));
    }
    for name in names {
        if process_scan
            .as_ref()
            .is_ok_and(|ps| confirmed(&final_inventory, ps, &name))
        {
            outcome.confirmed.push(name);
        } else {
            outcome.not_confirmed.push(name);
        }
    }
    outcome.problems.extend(final_inventory.problems);
    outcome
}

async fn gate(input: &mut Lines<BufReader<tokio::io::Stdin>>) -> Result<()> {
    timed("launcher phase release", LIFECYCLE_LIMIT, async {
        ensure!(
            input.next_line().await?.as_deref() == Some("go"),
            "parent exited before releasing launcher"
        );
        Ok(())
    })
    .await
}

pub(crate) async fn child(
    home: &Path,
    intent: &Path,
    mode: Mode,
    name: &str,
    image: &str,
) -> Result<i32> {
    validate_child_home(home, name, PROOF)?;
    ensure!(
        intent == home.join("intent.log"),
        "launcher intent must be inside the proof home"
    );
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let ctx = host::local_ctx(home)?;
    std::fs::create_dir_all(home)?;
    let mut journal = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(intent)?;
    writeln!(journal, "{name}")?;
    journal.sync_all()?;
    std::fs::File::open(home)?.sync_all()?;
    println!("intent");
    gate(&mut input).await?;
    println!("creating");
    let volume_name = format!("{name}-vol");
    let sb = timed("create recovery sandbox", PULL_LIMIT, async {
        let volume = Volume::ctx(&ctx).builder(&volume_name).create().await?;
        volume
            .fs()
            .write("/recovery-marker", MARKER.as_bytes())
            .await?;
        Ok(Sandbox::ctx(&ctx)
            .builder(name)
            .image(image)
            .volume("/workspace", |v| v.named(&volume_name))
            .detached(matches!(mode, Mode::Detached))
            .create()
            .await?)
    })
    .await?;
    println!("created");
    gate(&mut input).await?;
    println!("checking");
    let (code, out, _) = guest::sh(&sb, "printf ready").await?;
    ensure!(
        code == 0 && out == "ready",
        "guest did not answer the readiness command"
    );
    let _work = timed("launch sandbox workload", GUEST_LIMIT, async {
        Ok(sb.shell_stream("sleep 600").await?)
    })
    .await?;
    println!("started");
    let _ = gate(&mut input).await;
    Ok(0)
}

struct Launcher {
    child: Child,
    input: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
}

impl Launcher {
    async fn start(cx: &ProofCx, home: &Path, mode: Mode, name: &str) -> Result<Self> {
        let runtime = host::pinned_runtime().map_err(|e| anyhow!("{e}"))?;
        let mut child = Command::new(std::env::current_exe()?)
            .arg("p0-6-child")
            .arg("--home")
            .arg(home)
            .arg("--intent")
            .arg(home.join("intent.log"))
            .arg("--mode")
            .arg(mode.name())
            .arg("--name")
            .arg(name)
            .arg("--image")
            .arg(&cx.image)
            .env("MSB_PATH", &runtime.msb_path)
            .env("MSB_LIBKRUNFW_PATH", &runtime.libkrunfw_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| anyhow!("no launcher stdout"))?,
        )
        .lines();
        let input = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("no launcher stdin"))?;
        Ok(Self {
            child,
            input,
            stdout,
        })
    }

    async fn wait(&mut self, phase: &str, limit: Duration) -> Result<()> {
        timed(phase, limit, async {
            ensure!(
                self.stdout.next_line().await?.as_deref() == Some(phase),
                "launcher exited or missed {phase}"
            );
            Ok(())
        })
        .await
    }

    async fn release(&mut self, phase: &str) -> Result<Instant> {
        timed("release launcher", PROBE_LIMIT, async {
            Ok(self.input.write_all(b"go\n").await?)
        })
        .await?;
        self.wait(phase, LIFECYCLE_LIMIT).await?;
        Ok(Instant::now())
    }

    async fn kill(mut self) -> Result<()> {
        timed("SIGKILL launcher", PROBE_LIMIT, async {
            ensure!(self.child.try_wait()?.is_none(), "launcher already exited");
            self.child.kill().await?;
            Ok(())
        })
        .await
    }
}

async fn warm(
    cx: &ProofCx,
    home: &Path,
    mode: Mode,
    role: &str,
) -> Result<(Duration, Duration, bool)> {
    let name = cx.name(PROOF, role);
    let mut launch = Launcher::start(cx, home, mode, &name).await?;
    launch.wait("intent", LIFECYCLE_LIMIT).await?;
    let begin_create = launch.release("creating").await?;
    launch.wait("created", PULL_LIMIT).await?;
    let create = begin_create.elapsed();
    let begin_start = launch.release("checking").await?;
    launch.wait("started", GUEST_LIMIT).await?;
    let start = begin_start.elapsed();
    let detected = processes(home)?.iter().any(|(_, n)| n == &name);
    launch.kill().await?;
    let _ = reconcile(home, &[name]).await;
    Ok((create, start, detected))
}

#[derive(Default)]
struct Sample {
    intent: Option<bool>,
    trusted: Option<bool>,
    absent: Option<bool>,
    workspace: Option<bool>,
    volume_present: Option<bool>,
    survived: Option<bool>,
    live_vm_catalog_problem: Option<String>,
    catalog_active: bool,
}

impl Sample {
    fn record_inventory(
        &mut self,
        inventory: &Inventory,
        processes: Option<&[(u32, String)]>,
        name: &str,
    ) {
        let state = inventory
            .sandboxes
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, state)| state.as_str());
        self.survived = processes.map(|ps| ps.iter().any(|(_, candidate)| candidate == name));
        self.live_vm_catalog_problem = match (self.survived, state) {
            (Some(true), None) => {
                Some("the process scan found a live VM missing from the SDK catalog".into())
            }
            (Some(true), Some(state)) if terminal(state) => Some(format!(
                "the process scan found a live VM listed as {state} in the SDK catalog"
            )),
            _ => None,
        };
        self.catalog_active = matches!(state, Some("Starting" | "Running" | "Draining" | "Paused"));
        self.trusted = if !inventory.trusted || self.live_vm_catalog_problem.is_some() {
            Some(false)
        } else {
            processes.map(|_| true)
        };
    }

    fn supports_mode_recommendation(&self) -> bool {
        self.trusted == Some(true) && self.survived == Some(true) && self.catalog_active
    }
}

fn process_absence(count: usize, attached_control: bool, detached_control: bool) -> Option<bool> {
    if count > 0 {
        Some(false)
    } else {
        (attached_control && detached_control).then_some(true)
    }
}

#[cfg(test)]
mod inventory_evidence_tests {
    use super::*;

    #[test]
    fn live_vm_missing_from_catalog_fails_inventory_even_if_recovery_confirms_absence() {
        let inventory = classify(Ok(vec![]));
        let live = [(42, "subject".to_owned())];
        let mut sample = Sample {
            absent: Some(true),
            ..Sample::default()
        };
        sample.record_inventory(&inventory, Some(&live), "subject");
        assert_eq!(sample.survived, Some(true));
        assert_eq!(sample.trusted, Some(false));
        assert!(!sample.supports_mode_recommendation());
    }

    #[test]
    fn live_vm_in_terminal_catalog_state_fails_inventory_even_after_cleanup() {
        let live = [(42, "subject".to_owned())];
        let stopped = classify(Ok(vec![("subject".into(), "Stopped".into())]));
        for state in ["Created", "Stopped", "Crashed"] {
            let inventory = classify(Ok(vec![("subject".into(), state.into())]));
            let mut sample = Sample::default();
            sample.record_inventory(&inventory, Some(&live), "subject");
            sample.absent = Some(confirmed(&stopped, &[], "subject"));

            assert_eq!(sample.survived, Some(true));
            assert_eq!(sample.absent, Some(true));
            assert_eq!(sample.trusted, Some(false), "catalog state: {state}");
            assert!(!sample.supports_mode_recommendation());
        }
    }

    #[test]
    fn terminal_catalog_state_with_no_matching_live_vm_is_trusted() {
        let stopped = classify(Ok(vec![("subject".into(), "Stopped".into())]));
        let live = [(42, "other".to_owned())];
        let mut sample = Sample::default();
        sample.record_inventory(&stopped, Some(&live), "subject");

        assert_eq!(sample.survived, Some(false));
        assert_eq!(sample.trusted, Some(true));
    }

    #[test]
    fn mode_recommendation_requires_a_live_vm_listed_as_active() {
        let live = [(42, "subject".to_owned())];
        let mut sample = Sample::default();
        let stopped = classify(Ok(vec![("subject".into(), "Stopped".into())]));
        sample.record_inventory(&stopped, Some(&live), "subject");
        assert!(!sample.supports_mode_recommendation());

        let running = classify(Ok(vec![("subject".into(), "Running".into())]));
        sample.record_inventory(&running, Some(&[]), "subject");
        assert!(!sample.supports_mode_recommendation());
        sample.record_inventory(&running, Some(&live), "subject");
        assert!(sample.supports_mode_recommendation());
    }

    #[test]
    fn empty_process_inventory_requires_both_launch_mode_controls() {
        assert_eq!(process_absence(0, true, false), None);
        assert_eq!(process_absence(0, false, true), None);
        assert_eq!(process_absence(0, true, true), Some(true));
        assert_eq!(process_absence(1, false, false), Some(false));
    }

    #[test]
    fn unreadable_process_inventory_cannot_confirm_catalog_coverage() {
        let inventory = classify(Ok(vec![]));
        let mut sample = Sample::default();
        sample.record_inventory(&inventory, None, "subject");
        assert_eq!(sample.trusted, None);
        assert!(!sample.supports_mode_recommendation());
    }
}

async fn sample(
    cx: &ProofCx,
    home: &Path,
    group: &Group,
    name: &str,
    n: usize,
    durations: Option<(Duration, Duration, bool)>,
) -> Result<Option<Sample>> {
    let mut launch = Launcher::start(cx, home, group.mode, name).await?;
    launch.wait("intent", LIFECYCLE_LIMIT).await?;
    let recorded = std::fs::read_to_string(home.join("intent.log"))?
        .lines()
        .any(|line| line == name);
    let mut phase_correct = true;
    if group.point != Point::BeforeCreate {
        launch.release("creating").await?;
        if group.point == Point::DuringCreate {
            let duration = durations
                .ok_or_else(|| anyhow!("create duration unavailable"))?
                .0;
            phase_correct = tokio::time::timeout(
                duration * (n as u32 + 1) / (SAMPLES as u32 + 1),
                launch.stdout.next_line(),
            )
            .await
            .is_err();
        } else {
            launch.wait("created", LIFECYCLE_LIMIT).await?;
            if matches!(group.point, Point::AfterStart | Point::DuringStart) {
                launch.release("checking").await?;
                if group.point == Point::DuringStart {
                    let duration = durations
                        .ok_or_else(|| anyhow!("start duration unavailable"))?
                        .1;
                    phase_correct = tokio::time::timeout(
                        duration * (n as u32 + 1) / (SAMPLES as u32 + 1),
                        launch.stdout.next_line(),
                    )
                    .await
                    .is_err();
                } else {
                    launch.wait("started", GUEST_LIMIT).await?;
                }
            }
        }
    }
    launch.kill().await?;

    let mut evidence = if phase_correct {
        let first = inventory(home).await;
        let ps = processes(home);
        let mut sample = Sample {
            intent: Some(recorded),
            ..Sample::default()
        };
        sample.record_inventory(&first, ps.as_deref().ok(), name);
        Some(sample)
    } else {
        None
    };
    let recovered = timed(
        "confirm sandbox absence within thirty seconds",
        RECONCILE_LIMIT,
        async { Ok(reconcile(home, &[name.to_owned()]).await) },
    )
    .await;
    if let Some(sample) = &mut evidence {
        sample.absent = recovered
            .ok()
            .map(|r| r.confirmed.iter().any(|candidate| candidate == name));
    }
    Ok(evidence)
}

async fn workspace(
    cx: &ProofCx,
    home: &Path,
    name: &str,
    n: usize,
    group: &Group,
) -> Result<(Option<bool>, Option<bool>)> {
    let ctx = host::local_ctx(home)?;
    let volume = format!("{name}-vol");
    let found = timed("list recovery volumes", LIFECYCLE_LIMIT, async {
        Ok(Volume::ctx(&ctx)
            .list()
            .await?
            .iter()
            .any(|v| v.name() == volume))
    })
    .await?;
    if !found {
        return Ok((Some(false), Some(false)));
    }
    let reader = cx.name(PROOF, &format!("reader-{}-{n}", group.name));
    let read = timed(
        "mount recovered volume in a new guest",
        LIFECYCLE_LIMIT,
        async {
            Ok(Sandbox::ctx(&ctx)
                .builder(reader)
                .image(cx.image.as_str())
                .volume("/workspace", |v| v.named(&volume))
                .create()
                .await?)
        },
    )
    .await;
    let Ok(sb) = read else {
        return Ok((Some(true), None));
    };
    let seen = guest::sh(&sb, "if test -f /workspace/recovery-marker; then cat /workspace/recovery-marker; else exit 3; fi").await;
    let _ = timed("remove volume reader sandbox", LIFECYCLE_LIMIT, async {
        sb.stop().await?;
        sb.remove_persisted().await?;
        Ok(())
    })
    .await;
    let readable = match seen {
        Ok((0, out, _)) => Some(out == MARKER),
        Ok((3, _, _)) => Some(false),
        _ => None,
    };
    Ok((Some(true), readable))
}

fn aggregate(
    report: &mut ProofReport,
    id: &str,
    claim: &str,
    checks: impl Iterator<Item = Option<bool>>,
) {
    let (mut passed, mut failed, mut missing) = (0, 0, 0);
    for value in checks {
        match value {
            Some(true) => passed += 1,
            Some(false) => failed += 1,
            None => missing += 1,
        }
    }
    let detail = format!("{passed} passed, {failed} failed, {missing} could not be evaluated");
    if failed > 0 || (passed > 0 && missing == 0) {
        report.on(None).require(id, claim, failed == 0, detail);
    } else {
        report.on(None).skip(id, claim, detail);
    }
}

#[cfg(unix)]
struct RestoreMode {
    path: std::path::PathBuf,
    mode: std::fs::Permissions,
}

#[cfg(unix)]
impl Drop for RestoreMode {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.path, self.mode.clone());
    }
}

async fn obstruct_inventory(home: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = home.join("db/msb.db");
        let mode = std::fs::metadata(&path)?.permissions();
        let guard = RestoreMode { path, mode };
        std::fs::set_permissions(&guard.path, std::fs::Permissions::from_mode(0))?;
        ensure!(
            std::fs::File::open(&guard.path).is_err(),
            "catalog remains readable with mode 000"
        );
        let test = inventory(home).await;
        Ok(!test.trusted && !test.problems.is_empty())
    }
    #[cfg(not(unix))]
    {
        let _ = home;
        anyhow::bail!("mode injection requires Unix")
    }
}

struct Resume {
    pid: u32,
    name: String,
}

impl Drop for Resume {
    fn drop(&mut self) {
        if std::fs::read(format!("/proc/{}/cmdline", self.pid))
            .is_ok_and(|b| runtime_name(&b) == Some(self.name.as_str()))
        {
            let _ = std::process::Command::new("/bin/kill")
                .arg("-CONT")
                .arg(self.pid.to_string())
                .status();
        }
    }
}

async fn stop_failure(home: &Path, name: &str) -> Result<bool> {
    let matches: Vec<_> = processes(home)?
        .into_iter()
        .filter(|(_, n)| n == name)
        .collect();
    let [(pid, matched)] = matches.as_slice() else {
        anyhow::bail!("no unique runtime process for stop injection");
    };
    let guard = Resume {
        pid: *pid,
        name: matched.clone(),
    };
    let raw = std::fs::read(format!("/proc/{pid}/cmdline"))?;
    ensure!(
        runtime_name(&raw) == Some(name),
        "runtime PID changed before signal"
    );
    let stopped = timed("suspend test VM process", PROBE_LIMIT, async {
        Ok(Command::new("/bin/kill")
            .arg("-STOP")
            .arg(pid.to_string())
            .kill_on_drop(true)
            .status()
            .await?)
    })
    .await?;
    ensure!(stopped.success(), "could not suspend test VM");
    let result = reconcile(home, &[name.to_owned()]).await;
    drop(guard);
    Ok(result.not_confirmed.iter().any(|n| n == name) && !result.problems.is_empty())
}

async fn exercise(cx: &ProofCx, report: &mut ProofReport) -> Result<()> {
    let home = cx.home(PROOF);
    // Resolve the digest into this home's cache before timing create in either mode.
    warm(cx, &home, Mode::Attached, "populate-image-cache").await?;
    let attached = warm(cx, &home, Mode::Attached, "attached-warm").await.ok();
    let detached = warm(cx, &home, Mode::Detached, "detached-warm").await.ok();
    let mut during_create = Vec::new();
    let mut followups = tokio::task::JoinSet::new();
    let mut in_flight_valid = true;
    let mut survival = Vec::new();
    let mut recommend = Vec::new();
    for group in GROUPS {
        let warm = match group.mode {
            Mode::Attached => attached,
            Mode::Detached => detached,
        };
        let count = if matches!(group.point, Point::DuringCreate | Point::DuringStart) {
            SAMPLES
        } else {
            1
        };
        let mut trials = Vec::new();
        for n in 0..count {
            let name = cx.name(PROOF, &format!("{}-{n}", group.name));
            let evidence = sample(cx, &home, &group, &name, n, warm)
                .await
                .ok()
                .flatten();
            if group.point == Point::DuringCreate {
                let absent = evidence.as_ref().is_some_and(|s| s.absent == Some(true));
                in_flight_valid &= absent;
                if absent {
                    // Begin observing before a fresh VM mounts the recovered workspace.
                    let end = tokio::time::Instant::now() + Duration::from_secs(60);
                    let first_seen = processes(&home)
                        .map(|ps| ps.iter().any(|(_, candidate)| candidate == &name));
                    let home = home.clone();
                    let watched = name.clone();
                    followups.spawn(async move {
                        if first_seen? {
                            return Ok::<_, anyhow::Error>(false);
                        }
                        while tokio::time::Instant::now() < end {
                            let next = tokio::time::Instant::now() + Duration::from_secs(1);
                            tokio::time::sleep_until(next.min(end)).await;
                            if processes(&home)?.iter().any(|(_, name)| name == &watched) {
                                return Ok(false);
                            }
                        }
                        let fresh = inventory(&home).await;
                        ensure!(fresh.trusted, "follow-up inventory was untrusted");
                        Ok(confirmed(&fresh, &processes(&home)?, &watched))
                    });
                }
                during_create.push(name.clone());
            }
            let Some(mut evidence) = evidence else {
                trials.push(Sample::default());
                continue;
            };
            if let Some(problem) = &evidence.live_vm_catalog_problem {
                report.note(format!("In {} trial {}, {problem}", group.name, n + 1));
            }
            if group.workspace.is_some() || group.workspace_state.is_some() {
                (evidence.volume_present, evidence.workspace) =
                    workspace(cx, &home, &name, n, &group)
                        .await
                        .unwrap_or_default();
            }
            trials.push(evidence);
        }
        aggregate(
            report,
            group.intent,
            "the fsynced intent file contains the launch name",
            trials.iter().map(|s| s.intent),
        );
        aggregate(
            report,
            group.inventory,
            "a fresh SDK context gets definite inventory that accounts for the live VM",
            trials.iter().map(|s| s.trusted),
        );
        aggregate(
            report,
            group.absence,
            "reconciliation confirms no remaining VM process",
            trials.iter().map(|s| s.absent),
        );
        if let Some(id) = group.workspace {
            aggregate(
                report,
                id,
                "the workspace marker is readable in a fresh sandbox",
                trials.iter().map(|s| s.workspace),
            );
        }
        if let Some(id) = group.workspace_state {
            let details: Vec<_> = trials
                .iter()
                .map(|s| {
                    format!(
                        "volume={:?}, marker readable={:?}",
                        s.volume_present, s.workspace
                    )
                })
                .collect();
            report.on(None).observe(
                id,
                "workspace after each during-create kill",
                details.join("; "),
            );
        }
        survival.push(format!(
            "{}: {:?}",
            group.name,
            trials.iter().map(|s| s.survived).collect::<Vec<_>>()
        ));
        if group.point == Point::AfterStart
            && trials.iter().all(Sample::supports_mode_recommendation)
        {
            recommend.push(group.mode.name());
        }
    }
    report.on(None).observe(
        "vm-survival",
        "observed VM processes after killing launchers",
        survival.join("; "),
    );

    let mut delayed = false;
    while let Some(outcome) = followups.join_next().await {
        match outcome {
            Ok(Ok(ok)) => delayed |= !ok,
            _ => in_flight_valid = false,
        }
    }
    if delayed || in_flight_valid {
        report.on(None).require(
            "delayed-completion",
            "reconciled create trials stay inactive for sixty seconds",
            !delayed,
            "checked each confirmed-absent VM during its follow-up window and refreshed inventory at the end",
        );
    }

    let before = reconcile(&home, &during_create).await;
    let again = reconcile(&home, &during_create).await;
    let third = reconcile(&home, &during_create).await;
    report.on(None).require(
        "reconcile-idempotent",
        "three reconciliations return the same state without errors",
        before == again
            && again == third
            && third.problems.is_empty()
            && third.not_confirmed.is_empty(),
        format!("{before:?}; {again:?}; {third:?}"),
    );

    let ctx = host::local_ctx(&home)?;
    let unknown = cx.name(PROOF, "unknown");
    let sb = timed("create unjournaled sandbox", LIFECYCLE_LIMIT, async {
        Ok(Sandbox::ctx(&ctx)
            .builder(&unknown)
            .image(cx.image.as_str())
            .create()
            .await?)
    })
    .await?;
    let observed = inventory(&home).await;
    let intent = std::fs::read_to_string(home.join("intent.log"))?;
    report.on(None).require(
        "unknown-detected",
        "an unjournaled sandbox appears in inventory",
        observed.trusted
            && observed.sandboxes.iter().any(|(name, _)| name == &unknown)
            && !intent.lines().any(|line| line == unknown),
        "compared the catalog with the intent file",
    );
    if let Ok(ok) = stop_failure(&home, &unknown).await {
        report.on(None).require(
            "stop-failure-visible",
            "an injected stop failure remains visible",
            ok,
            "reconciled while the test VM process was suspended",
        );
    }
    let _ = timed("stop unjournaled sandbox", LIFECYCLE_LIMIT, async {
        sb.stop().await?;
        Ok(())
    })
    .await;
    drop(sb);
    drop(ctx);
    if let Ok(ok) = obstruct_inventory(&home).await {
        report.on(None).require(
            "inventory-unavailable",
            "unreadable catalog is untrusted",
            ok,
            "catalog database mode restored after probe",
        );
    }
    let _ = reconcile(&home, &[unknown]).await;
    if let Ok(ps) = processes(&home) {
        let attached_detected = attached.is_some_and(|(_, _, detected)| detected);
        let detached_detected = detached.is_some_and(|(_, _, detected)| detected);
        if let Some(absent) = process_absence(ps.len(), attached_detected, detached_detected) {
            report.on(None).require(
                "no-untracked-process",
                "no VM process remains for the proof",
                absent,
                format!(
                    "{} matching process(es), controls saw attached={attached_detected}, detached={detached_detected}",
                    ps.len()
                ),
            );
        } else {
            report.on(None).skip(
                "no-untracked-process",
                "no VM process remains for the proof",
                format!(
                    "empty scan without both controls: attached={attached_detected}, detached={detached_detected}"
                ),
            );
        }
    }
    let trusted = report
        .checks
        .iter()
        .filter(|c| c.id.ends_with("/inventory-trusted"))
        .all(|c| c.outcome == Outcome::Pass);
    report.on(None).observe(
        "launch-mode-recommendation",
        "launch modes with observed survival and trustworthy inventory",
        if trusted && !recommend.is_empty() {
            recommend.join(", ")
        } else {
            "neither mode demonstrated both conditions".to_owned()
        },
    );
    Ok(())
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(PROOF, TITLE, &cx.meta);
    let why = match exercise(cx, &mut report).await {
        Ok(()) => "the failure injection or its positive control could not be evaluated".into(),
        Err(e) => format!("recovery campaign stopped: {e:#}"),
    };
    fill_skips(&mut report, &expected(&cx.fixtures), &why);
    report
}
