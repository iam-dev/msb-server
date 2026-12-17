//! Host preflight, run metadata, per-proof homes, timeouts and cleanup.
//!
//! Cleanup only ever touches directories that sit directly under `proof_homes_root()` and whose names
//! pass `is_proof_name`, and, inside them, sandboxes and volumes whose names pass it too.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use microsandbox::sandbox::DeploymentProfile;
use microsandbox::setup::{InstallOptions, resolve_runtime, resolve_runtime_version};
use microsandbox::{Image, LocalContext, SecretStoreMode, Volume};

use crate::fixtures::Fixtures;
use crate::guest;
use crate::harness::{Check, Expected, Kind, Outcome, ProofReport, RunMeta};
use crate::proofs::ProofDef;

/// Image pull.
pub const PULL_LIMIT: Duration = Duration::from_secs(600);
/// Create, start, stop and remove of a sandbox.
pub const LIFECYCLE_LIMIT: Duration = Duration::from_secs(120);
/// A command inside the guest, unless a call says otherwise.
pub const GUEST_LIMIT: Duration = Duration::from_secs(30);
/// A connection probe.
pub const PROBE_LIMIT: Duration = Duration::from_secs(5);

//--------------------------------------------------------------------------------------------------
// Timeouts
//--------------------------------------------------------------------------------------------------

/// Run `fut` for at most `limit`. A timeout is an `Err` naming `label`; the caller decides what that
/// means for a check (never a pass).
pub async fn timed<T>(
    label: &str,
    limit: Duration,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(limit, fut).await {
        Ok(result) => result.with_context(|| label.to_string()),
        Err(_) => bail!("{label}: timed out after {}s", limit.as_secs_f32()),
    }
}

//--------------------------------------------------------------------------------------------------
// Preflight
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Preflight {
    pub can_run_vms: bool,
    pub runtime_installed: bool,
    pub msb_runtime_version: Option<String>,
    pub os: String,
    pub arch: String,
    pub problems: Vec<String>,
}

/// Inspect this host: KVM or Apple Silicon, and the microsandbox runtime. Reads only; creates,
/// starts and downloads nothing.
pub fn preflight() -> Preflight {
    let mut p = preflight_with(Path::new("/dev/kvm"), std::env::consts::OS, std::env::consts::ARCH);
    match inspect_runtime() {
        Ok(version) => {
            p.runtime_installed = true;
            if let Some(v) = &version {
                if *v != sdk_version() {
                    p.problems.push(format!(
                        "installed microsandbox runtime is {v} but this harness is built against {}",
                        sdk_version()
                    ));
                }
            }
            p.msb_runtime_version = version.map(|v| v.to_string());
        }
        Err(why) => p.problems.push(format!("microsandbox runtime not usable: {why}")),
    }
    // `preflight_with` judges the host alone; a VM also needs the runtime.
    p.can_run_vms = p.can_run_vms && p.runtime_installed;
    p
}

/// The host part of preflight, with the inputs given so it can be tested. The runtime fields are left
/// unset; `preflight` fills them in.
pub fn preflight_with(kvm_path: &Path, os: &str, arch: &str) -> Preflight {
    let mut problems = Vec::new();
    match os {
        "linux" => {
            if !kvm_path.exists() {
                problems.push("no /dev/kvm: this host cannot run microVMs".to_string());
            } else if std::fs::OpenOptions::new().read(true).write(true).open(kvm_path).is_err() {
                problems.push(format!(
                    "{} exists but this user cannot open it read-write (is the user in the kvm group?)",
                    kvm_path.display()
                ));
            }
        }
        "macos" => {
            if !matches!(arch, "aarch64" | "arm64") {
                problems.push("macOS needs Apple Silicon".to_string());
            }
        }
        other => problems.push(format!("unsupported operating system: {other}")),
    }
    Preflight {
        can_run_vms: problems.is_empty(),
        runtime_installed: false,
        msb_runtime_version: None,
        os: os.to_string(),
        arch: arch.to_string(),
        problems,
    }
}

/// The runtime version (`None` when the build records none) if a complete runtime resolves.
fn inspect_runtime() -> std::result::Result<Option<microsandbox::setup::Version>, String> {
    let ctx = LocalContext::lazy().map_err(|e| e.to_string())?;
    let runtime = resolve_runtime(ctx.config()).map_err(|e| e.to_string())?;
    resolve_runtime_version(&runtime.msb_path).map_err(|e| e.to_string())
}

/// The `microsandbox` crate version compiled in.
fn sdk_version() -> microsandbox::setup::Version {
    InstallOptions::default().version.parse().expect("the SDK's own version is semver")
}

//--------------------------------------------------------------------------------------------------
// Names and homes
//--------------------------------------------------------------------------------------------------

/// Where the proofs keep their microsandbox homes: `$XDG_STATE_HOME/msb-proofs`, else
/// `~/.local/state/msb-proofs`.
pub fn proof_homes_root() -> PathBuf {
    let xdg = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    let base = xdg.unwrap_or_else(|| {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/state"))
            .unwrap_or_else(|| std::env::temp_dir().join("msb-proofs-state"))
    });
    base.join("msb-proofs")
}

/// `proof-p<d>-<digits>-<8 lowercase hex>-<role>` with role in `[a-z0-9-]+`. Returns (run id, role).
fn parse_proof_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("proof-p")?;
    let mut parts = rest.splitn(4, '-');
    let (group, number, run, role) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let ok = group.len() == 1
        && group.bytes().all(|b| b.is_ascii_digit())
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && run.len() == 8
        && run.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !role.is_empty()
        && role.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then_some((run, role))
}

/// Whether `name` is one this harness could have created. Everything cleanup does is gated on this.
pub fn is_proof_name(name: &str) -> bool {
    parse_proof_name(name).is_some()
}

#[derive(Clone)]
pub struct ProofCx {
    pub meta: RunMeta,
    /// This proof's image family, by digest once resolved (the family's tag before that).
    pub image: String,
    pub out_dir: PathBuf,
    pub fixtures: Fixtures,
    pub keep: bool,
}

impl ProofCx {
    /// The microsandbox home of one proof of this run. Its name is itself a proof name, so cleanup
    /// can recognise it.
    pub fn home(&self, proof: &str) -> PathBuf {
        proof_homes_root().join(self.name(proof, "home"))
    }

    /// `proof-<proof id>-<run id>-<role>`, e.g. `proof-p0-10-1a2b3c4d-gw`.
    pub fn name(&self, proof: &str, role: &str) -> String {
        format!("proof-{}-{}-{}", proof.to_ascii_lowercase(), self.meta.run_id, role)
    }

    /// The same run with another image family's resolved image.
    pub fn for_family(&self, family: &str, image: &FamilyImage) -> ProofCx {
        let mut cx = self.clone();
        cx.image = image.reference.clone();
        cx.meta.image_family = family.to_string();
        cx.meta.image_digest = image.digest.clone();
        cx
    }
}

/// A `LocalContext` for one proof home: single-tenant, with stored secrets in the home's own file
/// store so that removing the home removes them. `Err` if the operator's config or managed policy
/// moves the home or any of its data directories elsewhere.
pub fn local_ctx(home: &Path) -> Result<LocalContext> {
    let ctx = LocalContext::builder()
        .home(home)
        .secret_store(SecretStoreMode::File)
        .deployment_profile(DeploymentProfile::SingleTenant)
        .build()
        .map_err(|e| anyhow!("{e}"))?;
    // The operator's user config and managed policy still layer over the builder; refuse a context
    // that would keep any proof data outside the home (it would see the operator's sandboxes, and
    // removing the home would not remove stored secrets).
    let cfg = ctx.config();
    ensure_within(
        home,
        &[
            ("home", cfg.home()),
            ("sandboxes", cfg.sandboxes_dir()),
            ("volumes", cfg.volumes_dir()),
            ("snapshots", cfg.snapshots_dir()),
            ("logs", cfg.logs_dir()),
            ("cache", cfg.cache_dir()),
            ("secrets", cfg.secrets_dir()),
            ("run", cfg.run_dir()),
        ],
    )?;
    Ok(ctx)
}


/// Resolve `p` for comparison: absolute, `.`/`..` removed lexically, and the deepest existing
/// ancestor canonicalised (so symlinks in it are followed).
fn resolve_for_compare(p: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut norm = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                norm.pop();
            }
            Component::CurDir => {}
            other => norm.push(other.as_os_str()),
        }
    }
    // Canonicalise the deepest ancestor that exists; keep the rest as written.
    let mut tail = Vec::new();
    let mut base = norm.clone();
    loop {
        if let Ok(real) = base.canonicalize() {
            return tail.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        match (base.file_name().map(|n| n.to_owned()), base.parent().map(Path::to_path_buf)) {
            (Some(name), Some(parent)) => {
                tail.push(name);
                base = parent;
            }
            _ => return norm,
        }
    }
}

/// Every `(label, path)` must lie inside `home`; otherwise an error naming the path.
fn ensure_within(home: &Path, paths: &[(&str, PathBuf)]) -> Result<()> {
    let home_real = resolve_for_compare(home);
    for (label, path) in paths {
        if !resolve_for_compare(path).starts_with(&home_real) {
            bail!(
                "the microsandbox {label} path {} is outside the proof home {}: the operator's \
                 microsandbox config or managed policy redirects it",
                path.display(),
                home.display()
            );
        }
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Run metadata
//--------------------------------------------------------------------------------------------------

fn family_tag(family: &str) -> Result<(&'static str, &'static str)> {
    match family {
        "alpine" => Ok(("alpine", "3.22")),
        "node" => Ok(("node", "24-bookworm-slim")),
        other => bail!("unknown image family {other:?}"),
    }
}

/// stdout of a command, trimmed; `None` if it cannot run or exits non-zero.
async fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let run = tokio::process::Command::new(program).args(args).output();
    let out = tokio::time::timeout(Duration::from_secs(10), run).await.ok()?.ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

async fn proofs_commit() -> String {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap_or(Path::new("."));
    let repo = repo.to_string_lossy();
    let Some(head) = command_output("git", &["-C", &repo, "rev-parse", "HEAD"]).await else {
        return "unknown".to_string();
    };
    let dirty = command_output("git", &["-C", &repo, "status", "--porcelain"])
        .await
        .is_none_or(|s| !s.is_empty());
    if dirty { format!("{head}-dirty") } else { head }
}

/// Start a run: a fresh run id and its metadata. `out_dir` is the base for reports; the run's own
/// directory `<out_dir>/<run id>` is created and becomes `ProofCx::out_dir`. `meta.supplementary`
/// starts false and `meta.image_*` start as the alpine tag with no digest; the caller sets them.
pub async fn make_cx(out_dir: &Path, fixtures: Fixtures, keep: bool) -> Result<ProofCx> {
    let run_id = format!("{:08x}", rand::random::<u32>());
    let os = match command_output("uname", &["-s"]).await.as_deref() {
        Some("Darwin") => "macos".to_string(),
        Some(other) => other.to_ascii_lowercase(),
        None => std::env::consts::OS.to_string(),
    };
    let arch = match command_output("uname", &["-m"]).await.as_deref() {
        Some("arm64") => "aarch64".to_string(),
        Some(other) => other.to_string(),
        None => std::env::consts::ARCH.to_string(),
    };
    let kernel = command_output("uname", &["-sr"]).await.unwrap_or_else(|| "unknown".to_string());
    let msb_runtime_version = match inspect_runtime() {
        Ok(Some(v)) => v.to_string(),
        Ok(None) => "unknown (the installed runtime records no version)".to_string(),
        Err(_) => "not installed".to_string(),
    };
    let started_at = command_output("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .await
        .unwrap_or_else(|| "unknown".to_string());
    let (repo, tag) = family_tag("alpine")?;
    let run_dir = out_dir.join(&run_id);
    std::fs::create_dir_all(&run_dir).with_context(|| format!("creating {}", run_dir.display()))?;
    let meta = RunMeta {
        run_id,
        started_at,
        os,
        arch,
        kernel,
        msb_runtime_version,
        msb_sdk_version: sdk_version().to_string(),
        image_family: "alpine".to_string(),
        image_digest: String::new(),
        proofs_commit: proofs_commit().await,
        fixtures_mode: fixtures.mode.clone(),
        supplementary: false,
    };
    Ok(ProofCx { meta, image: format!("{repo}:{tag}"), out_dir: run_dir, fixtures, keep })
}

//--------------------------------------------------------------------------------------------------
// Images
//--------------------------------------------------------------------------------------------------

pub struct FamilyImage {
    /// `repo@sha256:...`: what proofs of the family create sandboxes from.
    pub reference: String,
    pub digest: String,
}

/// Pull an image family's tag in a throwaway sandbox, read the digest the pull resolved to, and run
/// `guest::verify_tools` there. `Err` carries the pull or tooling problem; a family with missing
/// tools is an `Err` naming them.
pub async fn prepare_family(cx: &ProofCx, family: &str) -> Result<FamilyImage> {
    let (repo, tag) = family_tag(family)?;
    let tag_ref = format!("{repo}:{tag}");
    let home = cx.home("P0-0");
    let outcome = prepare_in(cx, &home, &tag_ref).await;
    // The throwaway sandbox never outlives this call, `--keep` or not.
    let cleanup = cleanup_home(&home).await;
    let digest = outcome?;
    if let Err(e) = cleanup {
        bail!("the throwaway sandbox could not be removed: {e:#}");
    }
    Ok(FamilyImage { reference: format!("{repo}@{digest}"), digest })
}

async fn prepare_in(cx: &ProofCx, home: &Path, tag_ref: &str) -> Result<String> {
    let ctx = local_ctx(home)?;
    let name = cx.name("P0-0", &format!("tools-{}", &tag_ref.replace([':', '.'], "-").replace('_', "-")));
    let sb = timed("image pull and sandbox create", PULL_LIMIT, async {
        microsandbox::Sandbox::ctx(&ctx)
            .builder(name.clone())
            .image(tag_ref)
            .create()
            .await
            .map_err(|e| anyhow!("{e}"))
    })
    .await
    .with_context(|| format!("image {tag_ref} could not be pulled or started"))?;
    let digest = Image::get_local(&ctx, tag_ref)
        .await
        .map_err(|e| anyhow!("{e}"))?
        .manifest_digest()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("the pulled image {tag_ref} has no manifest digest"))?;
    let missing = guest::verify_tools(&sb).await?;
    let _ = timed("stop sandbox", LIFECYCLE_LIMIT, async { sb.stop().await.map_err(|e| anyhow!("{e}")) }).await;
    if !missing.is_empty() {
        bail!("image {tag_ref} lacks what the guest helpers need: {}", missing.join("; "));
    }
    Ok(digest)
}

//--------------------------------------------------------------------------------------------------
// Reports
//--------------------------------------------------------------------------------------------------

/// The full expected inventory, nothing evaluated: Required and KnownLimit checks `Skipped`,
/// Observations `Recorded` as not run, each with `why`. The reason is also noted on the report.
pub fn skipped_inventory(def: &ProofDef, cx: &ProofCx, why: &str) -> ProofReport {
    let title = def.id;
    let mut report = ProofReport::new(def.id, title, &cx.meta);
    for e in (def.expected)(&cx.fixtures) {
        report.checks.push(inventory_entry(&e, why));
    }
    report.note(format!("not run: {why}"));
    report
}

fn inventory_entry(e: &Expected, why: &str) -> Check {
    Check {
        id: e.id.to_string(),
        path: e.path.map(str::to_string),
        kind: e.kind,
        claim: "not evaluated".to_string(),
        outcome: if e.kind == Kind::Observation { Outcome::Recorded } else { Outcome::Skipped },
        detail: why.to_string(),
    }
}

/// `<run dir>/<proof>-<os>-<arch>.json`
pub fn write_report(cx: &ProofCx, report: &ProofReport) -> Result<PathBuf> {
    let path = cx.out_dir.join(format!("{}-{}-{}.json", report.proof, cx.meta.os, cx.meta.arch));
    let json = serde_json::to_string_pretty(report)?;
    std::fs::write(&path, json).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

//--------------------------------------------------------------------------------------------------
// Running a proof
//--------------------------------------------------------------------------------------------------

/// Run one proof as its own task, so a panic cannot take the runner down. A panic becomes a common
/// Required `skip("panicked", ...)`. Unless `cx.keep`, everything the run created is then removed.
pub async fn run_proof(def: &ProofDef, cx: &ProofCx) -> ProofReport {
    let run = def.run;
    let owned = cx.clone();
    let joined = tokio::spawn(async move { run(&owned).await }).await;
    let mut report = match joined {
        Ok(report) => report,
        Err(e) => {
            let why = if e.is_panic() {
                panic_text(e.into_panic())
            } else {
                "the proof task was cancelled".to_string()
            };
            let mut report = ProofReport::new(def.id, def.id, &cx.meta);
            report.on(None).skip("panicked", "the proof ran to completion", why);
            report
        }
    };
    if !cx.keep {
        if let Err(e) = cleanup_run(&cx.meta.run_id).await {
            report.note(format!("cleanup after the proof failed: {e:#}"));
        }
    }
    report
}

fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    let text = payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a non-text panic payload".to_string());
    format!("the proof panicked: {text}")
}

//--------------------------------------------------------------------------------------------------
// Cleanup
//--------------------------------------------------------------------------------------------------

/// Proof homes directly under `root`: real directories (never symlinks) with proof names.
fn proof_homes_in(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else { return Vec::new() };
    let mut homes: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(is_proof_name))
        .filter(|e| e.path().symlink_metadata().is_ok_and(|m| m.is_dir()))
        .map(|e| e.path())
        .collect();
    homes.sort();
    homes
}

/// Remove every proof home of every run: proof sandboxes, volumes, and the home itself.
pub async fn cleanup_all() -> Result<Vec<String>> {
    cleanup_homes(proof_homes_in(&proof_homes_root())).await
}

/// Remove what one run created: its sandboxes, stored secrets, volumes and files.
pub async fn cleanup_run(run_id: &str) -> Result<Vec<String>> {
    let homes = proof_homes_in(&proof_homes_root())
        .into_iter()
        .filter(|h| {
            h.file_name()
                .and_then(|n| n.to_str())
                .and_then(parse_proof_name)
                .is_some_and(|(run, _)| run == run_id)
        })
        .collect();
    cleanup_homes(homes).await
}

async fn cleanup_homes(homes: Vec<PathBuf>) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for home in homes {
        match cleanup_home(&home).await {
            Ok(items) => removed.extend(items),
            Err(e) => failed.push(format!("{}: {e:#}", home.display())),
        }
    }
    if failed.is_empty() {
        Ok(removed)
    } else {
        bail!("cleanup incomplete. removed: [{}]. failed: [{}]", removed.join("; "), failed.join("; "))
    }
}

/// Clean one proof home. The home directory itself goes only if nothing else lives in it (a
/// sandbox or volume that is not ours means someone shares the directory: leave it).
async fn cleanup_home(home: &Path) -> Result<Vec<String>> {
    let name = home.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if !is_proof_name(name) {
        bail!("{} is not a proof home", home.display());
    }
    if !home.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Ok(Vec::new());
    }
    let ctx = local_ctx(home)?;
    let mut removed = Vec::new();
    let mut failed = Vec::new();

    let mut cursor: Option<String> = None;
    let mut foreign = false;
    loop {
        let page = timed("list sandboxes", LIFECYCLE_LIMIT, async {
            microsandbox::Sandbox::ctx(&ctx)
                .list_with(|l| {
                    let l = l.limit(100);
                    match &cursor {
                        Some(c) => l.cursor(c.clone()),
                        None => l,
                    }
                })
                .await
                .map_err(|e| anyhow!("{e}"))
        })
        .await?;
        for sb in &page.sandboxes {
            let sb_name = sb.name().to_string();
            if !is_proof_name(&sb_name) {
                foreign = true;
                continue;
            }
            // A stopped sandbox cannot be killed; that error is expected and does not matter.
            let _ = timed("kill sandbox", LIFECYCLE_LIMIT, async { sb.kill().await.map_err(|e| anyhow!("{e}")) }).await;
            let gone = timed("remove sandbox", LIFECYCLE_LIMIT, async {
                microsandbox::Sandbox::ctx(&ctx).remove(&sb_name).await.map_err(|e| anyhow!("{e}"))
            })
            .await;
            match gone {
                Ok(()) => removed.push(format!("sandbox {sb_name}")),
                Err(e) => failed.push(format!("sandbox {sb_name}: {e:#}")),
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }

    let volumes = timed("list volumes", LIFECYCLE_LIMIT, async {
        Volume::ctx(&ctx).list().await.map_err(|e| anyhow!("{e}"))
    })
    .await?;
    for v in &volumes {
        let v_name = v.name().to_string();
        if !is_proof_name(&v_name) {
            foreign = true;
            continue;
        }
        let gone = timed("remove volume", LIFECYCLE_LIMIT, async {
            Volume::ctx(&ctx).remove(&v_name).await.map_err(|e| anyhow!("{e}"))
        })
        .await;
        match gone {
            Ok(()) => removed.push(format!("volume {v_name}")),
            Err(e) => failed.push(format!("volume {v_name}: {e:#}")),
        }
    }
    drop(ctx);

    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    if !foreign {
        // Stored secrets (file store) and run files live inside the home.
        std::fs::remove_dir_all(home).with_context(|| format!("removing {}", home.display()))?;
    }
    Ok(removed)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::{Kind, Outcome};
    use crate::proofs::{ProofDef, RunSpec};

    fn test_cx() -> ProofCx {
        ProofCx {
            meta: RunMeta {
                run_id: "1a2b3c4d".to_string(),
                started_at: "t".to_string(),
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
                kernel: "k".to_string(),
                msb_runtime_version: "0.8.5".to_string(),
                msb_sdk_version: "0.8.5".to_string(),
                image_family: "alpine".to_string(),
                image_digest: String::new(),
                proofs_commit: "c".to_string(),
                fixtures_mode: "none".to_string(),
                supplementary: false,
            },
            image: "alpine:3.22".to_string(),
            out_dir: PathBuf::from("/nonexistent"),
            fixtures: Fixtures::none(),
            keep: true,
        }
    }

    #[test]
    fn proof_name_format() {
        let cx = test_cx();
        let n = cx.name("P0-10", "a");
        assert!(n.starts_with("proof-p0-10-"), "{n}");
        assert_eq!(n, "proof-p0-10-1a2b3c4d-a");
        assert!(is_proof_name(&n));
        assert!(is_proof_name(&cx.name("P1-7", "gw-2")));
    }

    #[test]
    fn is_proof_name_rejects_user_names() {
        for bad in [
            "devbox",
            "proof",
            "proof-mine",
            "opencode-demo",
            "proof-p0-1-zzzzzzzz-a",
            "proof-p0-1-1a2b3c4d-",
            "proof-p0-1-1A2B3C4D-a",
            "proof-p0-1-1a2b3c4-a",
            "proof-p00-1-1a2b3c4d-a",
            "proof-p0--1a2b3c4d-a",
            "xproof-p0-1-1a2b3c4d-a",
            "proof-p0-1-1a2b3c4d-A",
            "proof-p0-1-1a2b3c4d-a_b",
        ] {
            assert!(!is_proof_name(bad), "{bad:?} must not be a proof name");
        }
    }

    #[test]
    fn preflight_reports_missing_kvm() {
        let p = preflight_with(Path::new("/nonexistent/kvm"), "linux", "x86_64");
        assert!(p.problems.contains(&"no /dev/kvm: this host cannot run microVMs".to_string()), "{:?}", p.problems);
        assert!(!p.can_run_vms);
    }

    #[test]
    fn preflight_macos_intel_is_a_problem() {
        let p = preflight_with(Path::new("/nonexistent"), "macos", "x86_64");
        assert!(p.problems.contains(&"macOS needs Apple Silicon".to_string()), "{:?}", p.problems);
        assert!(!p.can_run_vms);
    }

    #[test]
    fn preflight_macos_arm_can_run() {
        let p = preflight_with(Path::new("/nonexistent"), "macos", "aarch64");
        assert!(p.can_run_vms, "{:?}", p.problems);
        assert!(p.problems.is_empty());
    }

    #[test]
    fn homes_are_per_proof_and_under_root() {
        let cx = test_cx();
        let (a, b) = (cx.home("P0-1"), cx.home("P0-2"));
        assert_ne!(a, b);
        for h in [&a, &b] {
            assert_eq!(h.parent(), Some(proof_homes_root().as_path()));
            assert!(is_proof_name(h.file_name().unwrap().to_str().unwrap()));
        }
    }

    #[tokio::test]
    async fn timed_returns_err_naming_the_label_on_timeout() {
        let err = timed("slow thing", Duration::from_millis(10), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(())
        })
        .await
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("slow thing") && text.contains("timed out"), "{text}");
    }

    fn panicking_proof() -> ProofDef {
        ProofDef {
            id: "PX-0",
            mandatory: false,
            image_family: "alpine",
            runs: &[] as &[RunSpec],
            expected: |_| Vec::new(),
            run: |_cx| Box::pin(async { panic!("boom") }),
        }
    }

    #[tokio::test]
    async fn run_proof_turns_a_panic_into_a_skip() {
        let report = run_proof(&panicking_proof(), &test_cx()).await;
        let check = report.checks.iter().find(|c| c.id == "panicked").expect("a panicked check");
        assert_eq!(check.outcome, Outcome::Skipped);
        assert_eq!(check.kind, Kind::Required);
        assert_eq!(check.path, None);
        assert!(check.detail.contains("boom"), "{}", check.detail);
    }

    #[test]
    fn cleanup_considers_only_proof_named_real_directories() {
        let root = tempfile::tempdir().unwrap();
        let mk = |n: &str| std::fs::create_dir(root.path().join(n)).unwrap();
        mk("proof-p0-1-1a2b3c4d-home");
        mk("devbox");
        mk("proof-mine");
        std::fs::write(root.path().join("proof-p0-2-1a2b3c4d-home"), b"a file").unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("proof-p0-3-1a2b3c4d-home")).unwrap();
        let homes = proof_homes_in(root.path());
        assert_eq!(homes, vec![root.path().join("proof-p0-1-1a2b3c4d-home")]);
    }

    #[tokio::test]
    async fn cleanup_run_with_no_matching_home_removes_nothing() {
        // No home for this run id exists under the real root, so nothing is listed and nothing touched.
        let removed = cleanup_run("00000000").await.unwrap();
        assert!(removed.is_empty());
    }

    #[test]
    fn skipped_inventory_has_every_expected_check() {
        let mut def = panicking_proof();
        def.expected = |_| {
            vec![
                Expected { id: "r", path: None, kind: Kind::Required },
                Expected { id: "k", path: Some("p"), kind: Kind::KnownLimit },
                Expected { id: "o", path: None, kind: Kind::Observation },
            ]
        };
        let cx = test_cx();
        let report = skipped_inventory(&def, &cx, "no kvm");
        assert!(report.missing(&(def.expected)(&cx.fixtures)).is_empty());
        assert!(report.unexpected(&(def.expected)(&cx.fixtures)).is_empty());
        assert_eq!(report.verdict(&(def.expected)(&cx.fixtures)), crate::harness::Verdict::Inconclusive);
        assert!(report.notes.iter().any(|n| n.contains("no kvm")));
    }

    #[test]
    fn paths_inside_the_home_are_accepted() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        std::fs::create_dir(&home).unwrap();
        let ok = ensure_within(
            &home,
            &[("home", home.clone()), ("secrets", home.join("secrets")), ("cache", home.join("a/b/cache"))],
        );
        assert!(ok.is_ok(), "{ok:?}");
    }

    #[test]
    fn a_path_outside_the_home_is_refused_and_named() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        std::fs::create_dir(&home).unwrap();
        let other = t.path().join("elsewhere/secrets");
        let err = ensure_within(&home, &[("secrets", other.clone())]).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains(&other.display().to_string()), "{text}");
        assert!(text.contains("config or managed policy redirects"), "{text}");
    }

    #[test]
    fn a_dotdot_escape_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        std::fs::create_dir(&home).unwrap();
        let sneaky = home.join("volumes/../../outside");
        assert!(ensure_within(&home, &[("volumes", sneaky)]).is_err());
        // a sibling that merely shares the name prefix is outside too
        assert!(ensure_within(&home, &[("logs", t.path().join("h2/logs"))]).is_err());
    }

    #[test]
    fn a_symlink_out_of_the_home_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        std::fs::create_dir(&home).unwrap();
        let outside = t.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("cache")).unwrap();
        assert!(ensure_within(&home, &[("cache", home.join("cache"))]).is_err());
    }

    #[test]
    fn a_redirected_home_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        let other = t.path().join("other");
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&other).unwrap();
        assert!(ensure_within(&home, &[("home", other)]).is_err());
    }
}
