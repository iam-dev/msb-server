//! Host preflight, run metadata, per-proof homes, timeouts and cleanup.
//!
//! Cleanup only ever touches directories that sit directly under `proof_homes_root()` and whose names
//! pass `is_proof_name`, and, inside them, sandboxes and volumes whose names pass it too.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use microsandbox::sandbox::DeploymentProfile;
use microsandbox::setup::{InstallOptions, resolve_runtime, resolve_runtime_version};
use microsandbox::{
    Image, LocalContext, SecretStoreMode, SecretStoreSource, SecretStoreStatus, Volume,
};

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
/// One whole proof, from start to report. On expiry the proof is abandoned with a common Required
/// skip and cleanup still runs.
pub const PROOF_DEADLINE: Duration = Duration::from_secs(30 * 60);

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
    /// The runtime every proof context of this process is pinned to (see `pinned_runtime`).
    pub msb_path: Option<PathBuf>,
    pub os: String,
    pub arch: String,
    pub problems: Vec<String>,
}

/// Inspect this host: KVM or Apple Silicon, and the microsandbox runtime. Reads only; creates,
/// starts and downloads nothing.
pub fn preflight() -> Preflight {
    let mut p = preflight_with(
        Path::new("/dev/kvm"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    match pinned_runtime() {
        Ok(runtime) => {
            p.runtime_installed = true;
            p.msb_path = Some(runtime.msb_path.clone());
            if let Some(v) = &runtime.version {
                if *v != sdk_version().to_string() {
                    p.problems.push(format!(
                        "installed microsandbox runtime is {v} but this harness is built against {}",
                        sdk_version()
                    ));
                }
            }
            p.msb_runtime_version = runtime.version.clone();
        }
        Err(why) => p
            .problems
            .push(format!("microsandbox runtime not usable: {why}")),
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
            } else if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(kvm_path)
                .is_err()
            {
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
        msb_path: None,
        os: os.to_string(),
        arch: arch.to_string(),
        problems,
    }
}

/// The microsandbox runtime (`msb` and its `libkrunfw`) this process uses for preflight, run
/// metadata and every proof context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedRuntime {
    pub msb_path: PathBuf,
    pub libkrunfw_path: PathBuf,
    /// `None` when the runtime build records no version.
    pub version: Option<String>,
}

impl PinnedRuntime {
    /// `<msb path> (version <v>)`, for preflight output and report notes.
    pub fn describe(&self) -> String {
        format!(
            "{} (version {})",
            self.msb_path.display(),
            self.version
                .as_deref()
                .unwrap_or("not recorded by the runtime")
        )
    }
}

static PINNED_RUNTIME: OnceLock<std::result::Result<PinnedRuntime, String>> = OnceLock::new();

/// Resolve the runtime once, as the operator's own context resolves it (`MSB_PATH`, then
/// `paths.msb`, then `<operator home>/bin`, then the SDK package), and pin that pair for the whole
/// process with the SDK's process-level overrides (`config::set_sdk_msb_path`,
/// `set_libkrunfw_path`): a proof context's home has no `bin/`, so without the pin it would resolve
/// differently. `local_ctx` refuses a context that still resolves another pair (e.g. a managed
/// policy override). Reads only; installs nothing.
pub fn pinned_runtime() -> std::result::Result<&'static PinnedRuntime, String> {
    PINNED_RUNTIME
        .get_or_init(|| {
            let ctx = LocalContext::lazy().map_err(|e| e.to_string())?;
            let runtime = resolve_runtime(ctx.config()).map_err(|e| e.to_string())?;
            let version = resolve_runtime_version(&runtime.msb_path).map_err(|e| e.to_string())?;
            microsandbox::config::set_sdk_msb_path(&runtime.msb_path);
            microsandbox::set_libkrunfw_path(&runtime.libkrunfw_path);
            Ok(PinnedRuntime {
                msb_path: runtime.msb_path,
                libkrunfw_path: runtime.libkrunfw_path,
                version: version.map(|v| v.to_string()),
            })
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Why a context resolving `msb`/`libkrunfw` is not on the pinned runtime, if it is not.
fn runtime_mismatch(pinned: &PinnedRuntime, msb: &Path, libkrunfw: &Path) -> Option<String> {
    (msb != pinned.msb_path || libkrunfw != pinned.libkrunfw_path).then(|| {
        format!(
            "this proof context resolves the runtime {} with {}, not the pinned {} with {}",
            msb.display(),
            libkrunfw.display(),
            pinned.msb_path.display(),
            pinned.libkrunfw_path.display()
        )
    })
}

/// The `microsandbox` crate version compiled in.
fn sdk_version() -> microsandbox::setup::Version {
    InstallOptions::default()
        .version
        .parse()
        .expect("the SDK's own version is semver")
}

//--------------------------------------------------------------------------------------------------
// Names and homes
//--------------------------------------------------------------------------------------------------

/// Where the proofs keep their microsandbox homes: `$XDG_STATE_HOME/msb-proofs`, else
/// `~/.local/state/msb-proofs`.
pub fn proof_homes_root() -> PathBuf {
    let xdg = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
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
        && run
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !role.is_empty()
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then_some((run, role))
}

/// Whether `name` is one this harness could have created. Everything cleanup does is gated on this.
pub fn is_proof_name(name: &str) -> bool {
    parse_proof_name(name).is_some()
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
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

    /// `proof-<proof id>-<run id>-<role>`, e.g. `proof-p0-10-1a2b3c4d-gw`. The role is lowercased.
    ///
    /// Panics if the result is not a proof name (e.g. a role with `_` or an empty role): cleanup
    /// would not recognise such a sandbox and would keep its home, secrets included. `run_proof`
    /// turns the panic into a visible skip.
    pub fn name(&self, proof: &str, role: &str) -> String {
        let name = format!(
            "proof-{}-{}-{}",
            proof.to_ascii_lowercase(),
            self.meta.run_id,
            role.to_ascii_lowercase()
        );
        assert!(
            is_proof_name(&name),
            "{name:?} is not a proof name: the role must be [a-z0-9-]+"
        );
        name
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
    let status = ctx
        .secret_store_status()
        .map_err(|e| anyhow!("the secret store cannot be resolved: {e}"))?;
    check_isolation(&status, cfg.deployment_profile, home)?;
    if let Some(Ok(pinned)) = PINNED_RUNTIME.get() {
        let runtime =
            resolve_runtime(cfg).map_err(|e| anyhow!("the proof context has no runtime: {e}"))?;
        if let Some(why) = runtime_mismatch(pinned, &runtime.msb_path, &runtime.libkrunfw_path) {
            bail!("{why}: the operator's config or managed policy overrides it");
        }
    }
    Ok(ctx)
}

/// The settings `local_ctx` asks the builder for must be the effective ones: the operator's
/// `managed.json` and `MSB_SECRET_STORE` outrank the builder, and a managed deployment profile
/// outranks it too. Stored proof secrets must go to the file store inside the home (never the
/// operator's OS keyring), and sandboxes must be single-tenant.
pub fn check_isolation(
    store: &SecretStoreStatus,
    profile: Option<DeploymentProfile>,
    home: &Path,
) -> Result<()> {
    if store.mode != SecretStoreMode::File {
        let by = match store.source {
            SecretStoreSource::Env => "the MSB_SECRET_STORE environment variable".to_string(),
            SecretStoreSource::ManagedConfig => format!(
                "the operator's managed policy{}",
                store
                    .source_path
                    .as_ref()
                    .map(|p| format!(" ({})", p.display()))
                    .unwrap_or_default()
            ),
            SecretStoreSource::UserConfig => format!(
                "the operator's config{}",
                store
                    .source_path
                    .as_ref()
                    .map(|p| format!(" ({})", p.display()))
                    .unwrap_or_default()
            ),
            SecretStoreSource::Default => "the built-in default".to_string(),
        };
        bail!(
            "the effective secret store is {} (selected by {by}), not the file store in the proof home: \
             proof secrets would land outside it",
            store.mode
        );
    }
    if let Some(dir) = &store.file_dir {
        ensure_within(home, &[("secret store", dir.clone())])?;
    }
    match profile {
        Some(DeploymentProfile::SingleTenant) => Ok(()),
        Some(other) => bail!(
            "the effective deployment profile is {}, not single-tenant: the operator's config or \
             managed policy overrides it",
            format!("{other:?}").to_ascii_lowercase()
        ),
        None => bail!("no deployment profile is in effect; the proofs need single-tenant"),
    }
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
        match (
            base.file_name().map(|n| n.to_owned()),
            base.parent().map(Path::to_path_buf),
        ) {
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
    let out = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .ok()?
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The commit this binary was built from (embedded by `build.rs`), `-dirty` when the tree had
/// changes or their absence could not be established, `unknown` without git.
pub fn proofs_commit() -> String {
    commit_label(env!("MSB_PROOFS_COMMIT"), env!("MSB_PROOFS_DIRTY"))
}

fn commit_label(commit: &str, dirty: &str) -> String {
    match (commit, dirty) {
        ("unknown", _) | ("", _) => "unknown".to_string(),
        (c, "false") => c.to_string(),
        (c, _) => format!("{c}-dirty"),
    }
}

/// How many run ids `new_run_dir` tries before giving up.
const RUN_ID_ATTEMPTS: usize = 16;

/// The directory under the proof homes root that holds one reservation file per run id in use.
/// Its name is not a proof name, so cleanup never mistakes it for a home.
const RUN_ID_RESERVATIONS: &str = "run-ids";

/// Claim `run_id` for this run, host-wide: `Ok(true)` if the reservation file was created,
/// `Ok(false)` if another run already holds the id. Creating the file is atomic, so two runs that
/// draw the same id at the same moment, with different `--out` directories and before either has
/// a proof home, cannot both get it.
fn reserve_run_id(homes_root: &Path, run_id: &str, out_dir: &Path) -> Result<bool> {
    use std::io::Write;
    let dir = homes_root.join(RUN_ID_RESERVATIONS);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(run_id);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut f) => {
            // For whoever finds a stale reservation; nothing reads it back.
            let _ = writeln!(f, "pid={}\nout={}", std::process::id(), out_dir.display());
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => {
            Err(e).with_context(|| format!("reserving run id {run_id} at {}", path.display()))
        }
    }
}

fn release_run_id_in(homes_root: &Path, run_id: &str) -> Result<()> {
    let path = homes_root.join(RUN_ID_RESERVATIONS).join(run_id);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => {
            Err(e).with_context(|| format!("releasing run id {run_id} at {}", path.display()))
        }
    }
}

/// Give a finished run's id back. Call it only once nothing of the run is left on the host: while
/// a home with the id exists (`--keep`, or a cleanup that failed or kept a home), the id must stay
/// taken. A reservation a run never released (it crashed, or kept its homes) goes when
/// `msb-proofs cleanup` has removed the run's homes.
pub fn release_run_id(run_id: &str) -> Result<()> {
    release_run_id_in(&proof_homes_root(), run_id)
}

/// Drop every reservation whose run has no proof home left under `root`. Only `cleanup_all` calls
/// this: like the rest of `msb-proofs cleanup`, it assumes no run is in progress.
fn release_unused_run_ids(root: &Path) -> Result<()> {
    let dir = root.join(RUN_ID_RESERVATIONS);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("listing {}", dir.display())),
    };
    let in_use = run_ids_with_homes(root)?;
    for entry in entries {
        let entry = entry.with_context(|| format!("reading an entry of {}", dir.display()))?;
        if let Some(id) = entry.file_name().to_str() {
            if !in_use.iter().any(|u| u == id) {
                release_run_id_in(root, id)?;
            }
        }
    }
    Ok(())
}

/// The run ids the proof homes under `root` carry.
fn run_ids_with_homes(root: &Path) -> Result<Vec<String>> {
    Ok(proof_homes_in(root)?
        .iter()
        .filter_map(|h| {
            h.file_name()
                .and_then(|n| n.to_str())
                .and_then(parse_proof_name)
        })
        .map(|(run, _)| run.to_string())
        .collect())
}

/// A run id nothing on this host uses yet, and the directory `<out_dir>/<run id>` created for it.
///
/// The id stays 8 hex digits because it is part of every sandbox and home name, so uniqueness comes
/// from checking, not from width. The id is first reserved atomically under the proof homes root,
/// which every run on the host shares whatever its `--out` (`reserve_run_id`), so two concurrent
/// runs cannot hold the same id. It is also refused when a proof home of an earlier run still
/// carries it (this run's cleanup would remove that run's sandboxes), and the directory is created
/// exclusively, so a run can never write into, or over, another run's evidence.
fn new_run_dir(out_dir: &Path, homes_root: &Path) -> Result<(String, PathBuf)> {
    new_run_dir_with(out_dir, homes_root, || {
        format!("{:08x}", rand::random::<u32>())
    })
}

fn new_run_dir_with(
    out_dir: &Path,
    homes_root: &Path,
    mut next_id: impl FnMut() -> String,
) -> Result<(String, PathBuf)> {
    std::fs::create_dir_all(out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
    for _ in 0..RUN_ID_ATTEMPTS {
        let run_id = next_id();
        if !reserve_run_id(homes_root, &run_id, out_dir)? {
            continue;
        }
        // The id is ours from here. Homes are listed after the reservation, so a home another run
        // made from an id it never reserved (an older binary) is still seen.
        if run_ids_with_homes(homes_root)?.contains(&run_id) {
            // That run's homes exist, so its id stays reserved: `cleanup` releases it with them.
            continue;
        }
        let run_dir = out_dir.join(&run_id);
        // `create_dir`, never `create_dir_all`: an existing directory is another run's evidence.
        match std::fs::create_dir(&run_dir) {
            Ok(()) => return Ok((run_id, run_dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                release_run_id_in(homes_root, &run_id)?;
                continue;
            }
            Err(e) => {
                let _ = release_run_id_in(homes_root, &run_id);
                return Err(e).with_context(|| format!("creating {}", run_dir.display()));
            }
        }
    }
    bail!(
        "no unused run id after {RUN_ID_ATTEMPTS} attempts under {} and {}",
        out_dir.display(),
        homes_root.display()
    )
}

/// Start a run: a fresh run id and its metadata. `out_dir` is the base for reports; the run's own
/// directory `<out_dir>/<run id>` is created (see `new_run_dir`) and becomes `ProofCx::out_dir`.
/// `meta.supplementary` starts false and `meta.image_*` start as the alpine tag with no digest; the
/// caller sets them.
pub async fn make_cx(out_dir: &Path, fixtures: Fixtures, keep: bool) -> Result<ProofCx> {
    let (run_id, run_dir) = new_run_dir(out_dir, &proof_homes_root())?;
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
    let kernel = command_output("uname", &["-sr"])
        .await
        .unwrap_or_else(|| "unknown".to_string());
    let msb_runtime_version = match pinned_runtime() {
        Ok(PinnedRuntime {
            version: Some(v), ..
        }) => v.clone(),
        Ok(_) => "unknown (the installed runtime records no version)".to_string(),
        Err(_) => "not installed".to_string(),
    };
    let started_at = command_output("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .await
        .unwrap_or_else(|| "unknown".to_string());
    let (repo, tag) = family_tag("alpine")?;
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
        proofs_commit: proofs_commit(),
        fixtures_mode: fixtures.mode.clone(),
        supplementary: false,
    };
    Ok(ProofCx {
        meta,
        image: format!("{repo}:{tag}"),
        out_dir: run_dir,
        fixtures,
        keep,
    })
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
/// the tools used by that family’s proofs. Node slim does not include Alpine’s BusyBox applets.
pub async fn prepare_family(cx: &ProofCx, family: &str) -> Result<FamilyImage> {
    let (repo, tag) = family_tag(family)?;
    let tag_ref = format!("{repo}:{tag}");
    let home = cx.home("P0-0");
    let outcome = prepare_in(cx, &home, family, &tag_ref).await;
    // The throwaway sandbox never outlives this call, `--keep` or not.
    let cleanup = cleanup_home(&home).await;
    let digest = outcome?;
    match cleanup {
        Err(e) => bail!("the throwaway sandbox could not be removed: {e:#}"),
        Ok(cleaned) if !cleaned.kept.is_empty() => {
            bail!(
                "the throwaway sandbox's home could not be removed: {}",
                cleaned.kept.join("; ")
            )
        }
        Ok(_) => {}
    }
    Ok(FamilyImage {
        reference: format!("{repo}@{digest}"),
        digest,
    })
}

async fn prepare_in(cx: &ProofCx, home: &Path, family: &str, tag_ref: &str) -> Result<String> {
    let ctx = local_ctx(home)?;
    let name = cx.name(
        "P0-0",
        &format!(
            "tools-{}",
            &tag_ref.replace([':', '.'], "-").replace('_', "-")
        ),
    );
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
    let missing = if family == "node" {
        let (code, stdout, _) = guest::sh(
            &sb,
            r#"set -eu
npm --version >/dev/null
mkdir -p /tmp/proof-tools
node -e 'process.stdout.write("node-ready")' >/tmp/proof-tools/marker
cat /tmp/proof-tools/marker"#,
        )
        .await?;
        if code == 0 && stdout == "node-ready" {
            Vec::new()
        } else {
            vec!["sh, node, npm, mkdir and cat must run and preserve stdout".to_owned()]
        }
    } else {
        guest::verify_tools(&sb).await?
    };
    let _ = timed("stop sandbox", LIFECYCLE_LIMIT, async {
        sb.stop().await.map_err(|e| anyhow!("{e}"))
    })
    .await;
    if !missing.is_empty() {
        bail!(
            "image {tag_ref} lacks what the guest helpers need: {}",
            missing.join("; ")
        );
    }
    Ok(digest)
}

//--------------------------------------------------------------------------------------------------
// Reports
//--------------------------------------------------------------------------------------------------

/// `cx.meta` as it applies to `def`: the proof's own image family. The digest is kept only when
/// `cx` already holds that family's resolved image; otherwise it is empty (not resolved).
fn meta_for(def: &ProofDef, cx: &ProofCx) -> RunMeta {
    let mut meta = cx.meta.clone();
    if meta.image_family != def.image_family {
        meta.image_family = def.image_family.to_string();
        meta.image_digest = String::new();
    }
    meta
}

/// A report for `def` with its title and image family, and its full inventory unevaluated.
fn inventory_report(def: &ProofDef, cx: &ProofCx, why: &str) -> ProofReport {
    let mut report = ProofReport::new(def.id, def.title, &meta_for(def, cx));
    for (name, role) in crate::proofs::declared_paths(def.id) {
        report.declare_path(name, *role);
    }
    for e in (def.expected)(&cx.fixtures) {
        report.checks.push(inventory_entry(&e, why));
    }
    report
}

/// The full expected inventory, nothing evaluated: Required and KnownLimit checks `Skipped`,
/// Observations `Recorded` as not run, each with `why`. The reason is also noted on the report.
pub fn skipped_inventory(def: &ProofDef, cx: &ProofCx, why: &str) -> ProofReport {
    let mut report = inventory_report(def, cx, why);
    report.note(format!("not run: {why}"));
    report
}

fn inventory_entry(e: &Expected, why: &str) -> Check {
    Check {
        id: e.id.to_string(),
        path: e.path.map(str::to_string),
        kind: e.kind,
        claim: "not evaluated".to_string(),
        outcome: if e.kind == Kind::Observation {
            Outcome::Recorded
        } else {
            Outcome::Skipped
        },
        detail: why.to_string(),
    }
}

/// `<run dir>/<proof>-<os>-<arch>.json`. The file is created, never replaced: a report that is
/// already there is evidence, and writing over it is an error.
pub fn write_report(cx: &ProofCx, report: &ProofReport) -> Result<PathBuf> {
    use std::io::Write;
    let path = cx.out_dir.join(format!(
        "{}-{}-{}.json",
        report.proof, cx.meta.os, cx.meta.arch
    ));
    let json = serde_json::to_string_pretty(report)?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| f.write_all(json.as_bytes()))
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

//--------------------------------------------------------------------------------------------------
// Running a proof
//--------------------------------------------------------------------------------------------------

/// Exit code of a run whose automatic cleanup failed: sandboxes, volumes or stored secrets of the run
/// may still be on the host, whatever the proofs themselves established.
pub const EXIT_CLEANUP_FAILED: i32 = 4;

/// What became of the automatic cleanup after a proof. Kept apart from the report's verdict: the
/// verdict says what the proof established, this says what the run left on the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanupStatus {
    /// `--keep`: nothing was removed, by request.
    Kept,
    /// Everything the run created is gone.
    Clean,
    /// Nothing failed, but a proof home of this run was kept because something that is not ours
    /// lives in it. The foreign entries are untouched; the run's own files in that home, stored
    /// secrets included, are still there. The text names the homes.
    Incomplete(String),
    /// Sandboxes, volumes or stored secrets of this run may remain; the text says what failed.
    Failed(String),
}

impl CleanupStatus {
    /// Why the run may have left something of its own on the host, if it may have.
    pub fn problem(&self) -> Option<&str> {
        match self {
            CleanupStatus::Kept | CleanupStatus::Clean => None,
            CleanupStatus::Incomplete(why) | CleanupStatus::Failed(why) => Some(why),
        }
    }
}

/// What a cleanup did. `kept` is not an error (foreign entries are deliberately left alone), but a
/// cleanup with anything in it is not complete: the run's own state remains in those homes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleaned {
    /// Sandboxes, volumes and homes that are gone.
    pub removed: Vec<String>,
    /// Proof homes left in place, each with the foreign entries that kept it.
    pub kept: Vec<String>,
}

impl Cleaned {
    pub fn is_complete(&self) -> bool {
        self.kept.is_empty()
    }

    fn status(&self) -> CleanupStatus {
        if self.is_complete() {
            CleanupStatus::Clean
        } else {
            CleanupStatus::Incomplete(self.kept.join("; "))
        }
    }
}

/// A proof's report and what its cleanup did.
pub struct ProofRun {
    pub report: ProofReport,
    pub cleanup: CleanupStatus,
}

/// Run one proof as its own task, so a panic cannot take the runner down, for at most
/// `PROOF_DEADLINE`. A panic becomes a common Required `skip("panicked", ...)`, an expired deadline a
/// common Required `skip("deadline", ...)`; either report also lists the proof's inventory as not
/// evaluated. Unless `cx.keep`, everything the run created is then removed, whatever happened; a
/// cleanup that fails, or that has to keep a home, is noted on the report and returned as
/// `CleanupStatus::Failed` or `Incomplete`, so the caller can fail the run without touching the
/// proof's verdict.
pub async fn run_proof(def: &ProofDef, cx: &ProofCx) -> ProofRun {
    run_proof_with(def, cx, PROOF_DEADLINE, &proof_homes_root()).await
}

async fn run_proof_with(def: &ProofDef, cx: &ProofCx, deadline: Duration, root: &Path) -> ProofRun {
    let run = def.run;
    let owned = cx.clone();
    let mut task = tokio::spawn(async move { run(&owned).await });
    let mut report = match tokio::time::timeout(deadline, &mut task).await {
        Ok(Ok(report)) => report,
        Ok(Err(e)) => {
            let why = if e.is_panic() {
                panic_text(e.into_panic())
            } else {
                "the proof task was cancelled".to_string()
            };
            let mut report = inventory_report(def, cx, &why);
            report
                .on(None)
                .skip("panicked", "the proof ran to completion", why);
            report
        }
        Err(_) => {
            task.abort();
            let _ = task.await;
            let why = format!(
                "proof exceeded overall deadline of {} s",
                deadline.as_secs_f32()
            );
            let mut report = inventory_report(def, cx, &why);
            report.on(None).skip(
                "deadline",
                "the proof finished within its overall deadline",
                why,
            );
            report
        }
    };
    // Whatever the proof built its report from, the report describes this proof's own image family.
    if report.meta.image_family != def.image_family {
        report.meta.image_family = def.image_family.to_string();
        report.meta.image_digest = String::new();
    }
    if report.title.is_empty() || report.title == def.id {
        report.title = def.title.to_string();
    }
    let cleanup = if cx.keep {
        CleanupStatus::Kept
    } else {
        match cleanup_run_in(root, &cx.meta.run_id).await {
            Ok(cleaned) => {
                if cleaned.removed.is_empty() {
                    report.note("cleanup ran: nothing of this run was left");
                } else {
                    report.note(format!("cleanup ran: {}", cleaned.removed.join("; ")));
                }
                if !cleaned.is_complete() {
                    report.note(format!("cleanup incomplete: {}", cleaned.kept.join("; ")));
                }
                cleaned.status()
            }
            Err(e) => {
                let why = format!("{e:#}");
                report.note(format!("cleanup after the proof failed: {why}"));
                CleanupStatus::Failed(why)
            }
        }
    };
    ProofRun { report, cleanup }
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

/// Proof homes directly under `root`: real directories (never symlinks) with proof names. Only a
/// root that does not exist counts as "no homes"; a root or entry that cannot be read is an error,
/// so cleanup never reports success for homes it could not see.
fn proof_homes_in(root: &Path) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(e).with_context(|| format!("listing the proof root {}", root.display()));
        }
    };
    let mut homes = Vec::new();
    for entry in entries {
        let entry = entry
            .with_context(|| format!("reading an entry of the proof root {}", root.display()))?;
        if !entry.file_name().to_str().is_some_and(is_proof_name) {
            continue;
        }
        let path = entry.path();
        let meta = path
            .symlink_metadata()
            .with_context(|| format!("inspecting {}", path.display()))?;
        if meta.is_dir() {
            homes.push(path);
        }
    }
    homes.sort();
    Ok(homes)
}

/// Remove every proof home of every run: proof sandboxes, volumes, and the home itself. Run id
/// reservations whose homes are all gone are released.
pub async fn cleanup_all() -> Result<Cleaned> {
    cleanup_all_in(&proof_homes_root()).await
}

async fn cleanup_all_in(root: &Path) -> Result<Cleaned> {
    let cleaned = cleanup_homes(proof_homes_in(root)?).await?;
    release_unused_run_ids(root)?;
    Ok(cleaned)
}

/// Remove what one run created: its sandboxes, stored secrets, volumes and files.
pub async fn cleanup_run(run_id: &str) -> Result<Cleaned> {
    cleanup_run_in(&proof_homes_root(), run_id).await
}

/// `cleanup_run` under `root` instead of `proof_homes_root()`.
async fn cleanup_run_in(root: &Path, run_id: &str) -> Result<Cleaned> {
    let homes = proof_homes_in(root)?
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

async fn cleanup_homes(homes: Vec<PathBuf>) -> Result<Cleaned> {
    let mut all = Cleaned::default();
    let mut failed = Vec::new();
    for home in homes {
        match cleanup_home(&home).await {
            Ok(cleaned) => {
                all.removed.extend(cleaned.removed);
                all.kept.extend(cleaned.kept);
            }
            Err(e) => failed.push(format!("{}: {e:#}", home.display())),
        }
    }
    if failed.is_empty() {
        Ok(all)
    } else {
        bail!(
            "cleanup incomplete. removed: [{}]. kept: [{}]. failed: [{}]",
            all.removed.join("; "),
            all.kept.join("; "),
            failed.join("; ")
        )
    }
}

/// Clean one proof home. The home directory itself goes only if nothing else lives in it (a
/// sandbox or volume that is not ours means someone shares the directory: leave it). A home left
/// that way is returned in `Cleaned::kept`, never in `removed`: the stored secrets and files of
/// the run are still inside it.
async fn cleanup_home(home: &Path) -> Result<Cleaned> {
    let name = home
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !is_proof_name(name) {
        bail!("{} is not a proof home", home.display());
    }
    if !home.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Ok(Cleaned::default());
    }
    let ctx = local_ctx(home)?;
    let mut removed = Vec::new();
    let mut failed = Vec::new();

    let mut cursor: Option<String> = None;
    let mut foreign: Vec<String> = Vec::new();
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
                foreign.push(format!("sandbox {sb_name}"));
                continue;
            }
            // A stopped sandbox cannot be killed; that error is expected and does not matter.
            let _ = timed("kill sandbox", LIFECYCLE_LIMIT, async {
                sb.kill().await.map_err(|e| anyhow!("{e}"))
            })
            .await;
            let gone = timed("remove sandbox", LIFECYCLE_LIMIT, async {
                microsandbox::Sandbox::ctx(&ctx)
                    .remove(&sb_name)
                    .await
                    .map_err(|e| anyhow!("{e}"))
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
            foreign.push(format!("volume {v_name}"));
            continue;
        }
        let gone = timed("remove volume", LIFECYCLE_LIMIT, async {
            Volume::ctx(&ctx)
                .remove(&v_name)
                .await
                .map_err(|e| anyhow!("{e}"))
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
    Ok(finish_home(home, removed, &foreign)?)
}

/// The last step of `cleanup_home`, once the proof's own sandboxes and volumes are gone: remove
/// the home, or keep it (and say so in `kept`) when foreign entries live in it.
fn finish_home(home: &Path, removed: Vec<String>, foreign: &[String]) -> Result<Cleaned> {
    let mut cleaned = Cleaned {
        removed,
        kept: Vec::new(),
    };
    match kept_home_line(foreign) {
        // Stored secrets (file store) and run files live inside the home.
        None => {
            #[cfg(target_os = "linux")]
            if home
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("proof-p0-6-") && name.ends_with("-home"))
            {
                let remaining =
                    crate::proofs::p0_6_orphan_recovery::processes(home).with_context(|| {
                        format!(
                            "checking for orphan VM processes before removing {}",
                            home.display()
                        )
                    })?;
                anyhow::ensure!(
                    remaining.is_empty(),
                    "kept {}: live proof VM processes remain {remaining:?}",
                    home.display()
                );
            }
            std::fs::remove_dir_all(home).with_context(|| format!("removing {}", home.display()))?
        }
        Some(line) => cleaned.kept.push(format!("{}: {line}", home.display())),
    }
    Ok(cleaned)
}

/// What cleanup says about a home it keeps because something not ours lives in it.
fn kept_home_line(foreign: &[String]) -> Option<String> {
    (!foreign.is_empty()).then(|| format!("home kept: foreign entries {}", foreign.join(", ")))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::{Kind, Outcome};
    use crate::proofs::{ProofDef, RunSpec};
    use microsandbox::{SecretStoreSource, SecretStoreStatus};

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
        assert!(
            p.problems
                .contains(&"no /dev/kvm: this host cannot run microVMs".to_string()),
            "{:?}",
            p.problems
        );
        assert!(!p.can_run_vms);
    }

    #[test]
    fn preflight_macos_intel_is_a_problem() {
        let p = preflight_with(Path::new("/nonexistent"), "macos", "x86_64");
        assert!(
            p.problems
                .contains(&"macOS needs Apple Silicon".to_string()),
            "{:?}",
            p.problems
        );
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
        assert!(
            text.contains("slow thing") && text.contains("timed out"),
            "{text}"
        );
    }

    fn panicking_proof() -> ProofDef {
        ProofDef {
            id: "PX-0",
            title: "Panicking proof",
            mandatory: false,
            image_family: "alpine",
            runs: &[] as &[RunSpec],
            expected: |_| Vec::new(),
            run: |_cx| Box::pin(async { panic!("boom") }),
        }
    }

    #[tokio::test]
    async fn run_proof_turns_a_panic_into_a_skip() {
        let run = run_proof(&panicking_proof(), &test_cx()).await;
        assert_eq!(run.cleanup, CleanupStatus::Kept);
        let report = run.report;
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "panicked")
            .expect("a panicked check");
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
        std::os::unix::fs::symlink(outside.path(), root.path().join("proof-p0-3-1a2b3c4d-home"))
            .unwrap();
        let homes = proof_homes_in(root.path()).unwrap();
        assert_eq!(homes, vec![root.path().join("proof-p0-1-1a2b3c4d-home")]);
    }

    /// Only a proof root that does not exist is "nothing to remove". A root that cannot be listed
    /// is an error, so cleanup never reports success for homes it could not see. (The unreadable
    /// root here is a plain file: permission bits do not stop a root user, which tests may run as.)
    #[tokio::test]
    async fn an_unreadable_proof_root_is_an_error_and_an_absent_one_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("never-created");
        assert_eq!(proof_homes_in(&absent).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(
            cleanup_run_in(&absent, "1a2b3c4d").await.unwrap(),
            Cleaned::default()
        );

        let not_a_dir = dir.path().join("root-is-a-file");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let e =
            proof_homes_in(&not_a_dir).expect_err("a root that cannot be listed must be an error");
        assert!(format!("{e:#}").contains("listing the proof root"), "{e:#}");
        let e = cleanup_run_in(&not_a_dir, "1a2b3c4d")
            .await
            .expect_err("cleanup must not report success");
        assert!(format!("{e:#}").contains("root-is-a-file"), "{e:#}");
    }

    /// Review finding 2: a cleanup that fails is not just a note. The status says so, apart from
    /// the report, and the report's checks (so its verdict) are what the proof recorded.
    #[tokio::test]
    async fn a_failed_cleanup_is_reported_apart_from_the_proofs_result() {
        let mut def = panicking_proof();
        def.run = |cx| {
            let meta = cx.meta.clone();
            Box::pin(async move {
                let mut report = ProofReport::new("PX-0", "A passing proof", &meta);
                report.on(None).require("a", "a", true, "");
                report
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let not_a_dir = dir.path().join("root-is-a-file");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let mut cx = test_cx();
        cx.keep = false;
        let run = run_proof_with(&def, &cx, Duration::from_secs(5), &not_a_dir).await;
        match &run.cleanup {
            CleanupStatus::Failed(why) => assert!(why.contains("root-is-a-file"), "{why}"),
            other => panic!("expected a failed cleanup, got {other:?}"),
        }
        assert_eq!(run.report.checks.len(), 1);
        assert_eq!(run.report.checks[0].outcome, Outcome::Pass);
        assert!(
            run.report
                .notes
                .iter()
                .any(|n| n.contains("cleanup after the proof failed")),
            "{:?}",
            run.report.notes
        );

        // With `--keep` nothing is attempted, so nothing can fail.
        cx.keep = true;
        assert_eq!(
            run_proof_with(&def, &cx, Duration::from_secs(5), &not_a_dir)
                .await
                .cleanup,
            CleanupStatus::Kept
        );
    }

    // ---- PR 5 review, finding 1: a kept home is not a clean cleanup ----

    #[test]
    fn a_home_kept_for_foreign_entries_is_reported_as_kept_and_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("proof-p0-1-1a2b3c4d-home");
        std::fs::create_dir(&home).unwrap();
        std::fs::write(home.join("secret"), b"stored secret").unwrap();
        let cleaned = finish_home(
            &home,
            vec!["sandbox proof-p0-1-1a2b3c4d-a".to_string()],
            &["sandbox devbox".to_string()],
        )
        .unwrap();
        assert_eq!(
            cleaned.removed,
            vec!["sandbox proof-p0-1-1a2b3c4d-a".to_string()]
        );
        assert_eq!(cleaned.kept.len(), 1);
        assert!(
            cleaned.kept[0].contains("home kept: foreign entries sandbox devbox"),
            "{:?}",
            cleaned.kept
        );
        assert!(!cleaned.is_complete());
        assert!(home.join("secret").exists(), "a kept home is not touched");
        match cleaned.status() {
            CleanupStatus::Incomplete(why) => {
                assert!(why.contains("proof-p0-1-1a2b3c4d-home"), "{why}")
            }
            other => panic!("expected an incomplete cleanup, got {other:?}"),
        }

        // With nothing foreign the home goes and the cleanup is complete.
        let cleaned = finish_home(&home, Vec::new(), &[]).unwrap();
        assert!(cleaned.is_complete() && !home.exists());
        assert_eq!(cleaned.status(), CleanupStatus::Clean);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_cleanup_keeps_the_home_until_matching_processes_are_gone() {
        use std::process::{Command, Stdio};

        let root = tempfile::tempdir().unwrap();
        let prefix = format!("proof-p0-6-{:08x}-", std::process::id());
        let home = root.path().join(format!("{prefix}home"));
        let journal = home.join("intent.log");
        std::fs::create_dir(&home).unwrap();
        std::fs::write(&journal, b"saved evidence").unwrap();
        std::fs::write(root.path().join("machine"), b"IFS= read -r input\n").unwrap();
        let mut runtime = Command::new("/bin/sh")
            .args(["machine", "--name", &format!("{prefix}orphan")])
            .current_dir(root.path())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();

        let first = finish_home(&home, Vec::new(), &[]);
        runtime.kill().unwrap();
        runtime.wait().unwrap();

        assert!(first.is_err(), "cleanup accepted a home with a live orphan");
        assert_eq!(std::fs::read(journal).unwrap(), b"saved evidence");
        assert!(finish_home(&home, Vec::new(), &[]).is_ok());
        assert!(!home.exists());
    }

    #[test]
    fn only_incomplete_and_failed_cleanups_are_problems() {
        assert_eq!(CleanupStatus::Kept.problem(), None);
        assert_eq!(CleanupStatus::Clean.problem(), None);
        assert_eq!(
            CleanupStatus::Incomplete("home x".into()).problem(),
            Some("home x")
        );
        assert_eq!(CleanupStatus::Failed("boom".into()).problem(), Some("boom"));
    }

    // ---- PR 5 review, finding 3: run ids are reserved host-wide ----

    #[test]
    fn two_runs_with_different_out_directories_cannot_share_a_run_id() {
        let homes = tempfile::tempdir().unwrap();
        let (out_a, out_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        // Both runs draw the same id first; neither has a proof home yet.
        let mut a = ["aaaaaaaa", "bbbbbbbb"].into_iter();
        let mut b = ["aaaaaaaa", "cccccccc"].into_iter();
        let (id_a, _) =
            new_run_dir_with(out_a.path(), homes.path(), || a.next().unwrap().to_string()).unwrap();
        let (id_b, _) =
            new_run_dir_with(out_b.path(), homes.path(), || b.next().unwrap().to_string()).unwrap();
        assert_eq!((id_a.as_str(), id_b.as_str()), ("aaaaaaaa", "cccccccc"));
        assert!(!out_b.path().join("aaaaaaaa").exists());
        assert!(
            homes
                .path()
                .join(RUN_ID_RESERVATIONS)
                .join("aaaaaaaa")
                .is_file()
        );
    }

    #[test]
    fn a_reservation_is_exclusive_and_can_be_released() {
        let homes = tempfile::tempdir().unwrap();
        let out = Path::new("out");
        assert!(reserve_run_id(homes.path(), "aaaaaaaa", out).unwrap());
        assert!(!reserve_run_id(homes.path(), "aaaaaaaa", out).unwrap());
        release_run_id_in(homes.path(), "aaaaaaaa").unwrap();
        release_run_id_in(homes.path(), "aaaaaaaa").unwrap();
        assert!(reserve_run_id(homes.path(), "aaaaaaaa", out).unwrap());
    }

    #[test]
    fn many_threads_drawing_one_id_get_exactly_one_reservation() {
        let homes = tempfile::tempdir().unwrap();
        let root = homes.path().to_path_buf();
        let won: usize = std::thread::scope(|s| {
            let handles: Vec<_> = (0..16)
                .map(|_| s.spawn(|| reserve_run_id(&root, "aaaaaaaa", Path::new("out")).unwrap()))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap() as usize)
                .sum()
        });
        assert_eq!(won, 1);
    }

    #[test]
    fn the_reservation_directory_is_not_a_proof_home() {
        let homes = tempfile::tempdir().unwrap();
        assert!(reserve_run_id(homes.path(), "aaaaaaaa", Path::new("out")).unwrap());
        assert!(!is_proof_name(RUN_ID_RESERVATIONS));
        assert_eq!(proof_homes_in(homes.path()).unwrap(), Vec::<PathBuf>::new());
    }

    #[tokio::test]
    async fn cleanup_all_releases_only_reservations_without_homes() {
        let homes = tempfile::tempdir().unwrap();
        let out = Path::new("out");
        assert!(reserve_run_id(homes.path(), "aaaaaaaa", out).unwrap());
        assert!(reserve_run_id(homes.path(), "bbbbbbbb", out).unwrap());
        std::fs::create_dir(homes.path().join("proof-p0-1-bbbbbbbb-home")).unwrap();
        release_unused_run_ids(homes.path()).unwrap();
        let dir = homes.path().join(RUN_ID_RESERVATIONS);
        assert!(!dir.join("aaaaaaaa").exists());
        assert!(
            dir.join("bbbbbbbb").exists(),
            "a run whose home remains keeps its id"
        );
        // No reservations at all is fine too.
        cleanup_all_in(tempfile::tempdir().unwrap().path())
            .await
            .unwrap();
    }

    // ---- review finding 5: run ids and evidence are never reused or overwritten ----

    #[test]
    fn a_run_id_whose_directory_exists_is_not_reused() {
        let out = tempfile::tempdir().unwrap();
        let homes = tempfile::tempdir().unwrap();
        let earlier = out.path().join("aaaaaaaa");
        std::fs::create_dir(&earlier).unwrap();
        std::fs::write(earlier.join("P0-1-linux-x86_64.json"), b"earlier evidence").unwrap();
        let mut ids = ["aaaaaaaa", "aaaaaaaa", "bbbbbbbb"].into_iter();
        let (id, dir) =
            new_run_dir_with(out.path(), homes.path(), || ids.next().unwrap().to_string()).unwrap();
        assert_eq!(id, "bbbbbbbb");
        assert_eq!(dir, out.path().join("bbbbbbbb"));
        assert!(dir.is_dir());
        assert_eq!(
            std::fs::read(earlier.join("P0-1-linux-x86_64.json")).unwrap(),
            b"earlier evidence"
        );
    }

    #[test]
    fn a_run_id_an_existing_proof_home_carries_is_not_reused() {
        let out = tempfile::tempdir().unwrap();
        let homes = tempfile::tempdir().unwrap();
        std::fs::create_dir(homes.path().join("proof-p0-1-aaaaaaaa-home")).unwrap();
        let mut ids = ["aaaaaaaa", "cccccccc"].into_iter();
        let (id, _) =
            new_run_dir_with(out.path(), homes.path(), || ids.next().unwrap().to_string()).unwrap();
        assert_eq!(id, "cccccccc");
        assert!(!out.path().join("aaaaaaaa").exists());
    }

    #[test]
    fn running_out_of_run_ids_is_an_error_and_the_out_base_is_created() {
        let base = tempfile::tempdir().unwrap();
        let out = base.path().join("nested/out");
        let homes = base.path().join("no-homes-yet");
        let (id, dir) = new_run_dir_with(&out, &homes, || "aaaaaaaa".to_string()).unwrap();
        assert_eq!((id.as_str(), dir.is_dir()), ("aaaaaaaa", true));
        let e = new_run_dir_with(&out, &homes, || "aaaaaaaa".to_string()).unwrap_err();
        assert!(format!("{e:#}").contains("no unused run id"), "{e:#}");
    }

    #[test]
    fn fresh_run_ids_are_proof_name_run_ids() {
        let out = tempfile::tempdir().unwrap();
        let homes = tempfile::tempdir().unwrap();
        let (id, _) = new_run_dir(out.path(), homes.path()).unwrap();
        assert!(is_proof_name(&format!("proof-p0-1-{id}-home")), "{id}");
    }

    #[test]
    fn a_report_is_never_written_over_an_existing_one() {
        let out = tempfile::tempdir().unwrap();
        let mut cx = test_cx();
        cx.out_dir = out.path().to_path_buf();
        let mut report = ProofReport::new("P0-1", "t", &cx.meta);
        report.note("first");
        let path = write_report(&cx, &report).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        report.note("second");
        let e = write_report(&cx, &report).unwrap_err();
        assert!(format!("{e:#}").contains("P0-1-linux-x86_64.json"), "{e:#}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
    }

    #[tokio::test]
    async fn cleanup_run_with_no_matching_home_removes_nothing() {
        // A root holding another run's home and a foreign directory: nothing matches this run id.
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("proof-p0-1-1a2b3c4d-home")).unwrap();
        std::fs::create_dir(root.path().join("devbox")).unwrap();
        let removed = cleanup_run_in(root.path(), "00000000")
            .await
            .unwrap()
            .removed;
        assert!(removed.is_empty());
        assert!(root.path().join("proof-p0-1-1a2b3c4d-home").is_dir());
        assert!(root.path().join("devbox").is_dir());
    }

    // ---- I4: roles ----

    #[test]
    fn name_lowercases_the_role() {
        let cx = test_cx();
        assert_eq!(cx.name("P0-3", "A"), "proof-p0-3-1a2b3c4d-a");
        assert_eq!(cx.name("P0-3", "Gw-B"), "proof-p0-3-1a2b3c4d-gw-b");
    }

    #[test]
    #[should_panic(expected = "not a proof name")]
    fn name_refuses_a_role_cleanup_could_not_recognise() {
        test_cx().name("P0-3", "a_b");
    }

    #[test]
    #[should_panic(expected = "not a proof name")]
    fn name_refuses_an_empty_role() {
        test_cx().name("P0-3", "");
    }

    #[test]
    fn a_kept_home_names_its_foreign_entries() {
        assert_eq!(kept_home_line(&[]), None);
        let line =
            kept_home_line(&["sandbox devbox".to_string(), "volume data".to_string()]).unwrap();
        assert_eq!(
            line,
            "home kept: foreign entries sandbox devbox, volume data"
        );
    }

    // ---- I8: titles and image family ----

    #[test]
    fn skipped_reports_carry_the_proofs_own_family_and_title() {
        let reg = crate::proofs::registry();
        let p17 = reg.iter().find(|d| d.id == "P1-7").unwrap();
        let mut cx = test_cx();
        cx.meta.image_digest = "sha256:alpine-digest".to_string();
        let report = skipped_inventory(p17, &cx, "no kvm");
        assert_eq!(report.meta.image_family, "node");
        assert_eq!(
            report.meta.image_digest, "",
            "the node digest was never resolved"
        );
        assert_eq!(report.title, "OpenCode against a gateway");
        for d in &reg {
            assert_ne!(d.title, d.id, "{} needs a real title", d.id);
            assert!(!d.title.is_empty());
        }
    }

    #[tokio::test]
    async fn a_panicked_report_carries_the_proofs_own_family_and_title() {
        let mut def = panicking_proof();
        def.image_family = "node";
        def.title = "A panicking proof";
        let report = run_proof(&def, &test_cx()).await.report;
        assert_eq!(report.title, "A panicking proof");
        assert_eq!(report.meta.image_family, "node");
        assert_eq!(report.meta.image_digest, "");
    }

    // ---- overall deadline ----

    #[tokio::test]
    async fn a_proof_past_its_deadline_is_skipped_and_cleanup_still_runs() {
        let mut def = panicking_proof();
        def.run = |_cx| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                unreachable!()
            })
        };
        // An empty root, so the cleanup that must follow touches nothing real; it reports what it did.
        let root = tempfile::tempdir().unwrap();
        let mut cx = test_cx();
        cx.keep = false;
        let started = std::time::Instant::now();
        let run = run_proof_with(&def, &cx, Duration::from_millis(50), root.path()).await;
        assert_eq!(run.cleanup, CleanupStatus::Clean);
        let report = run.report;
        assert!(started.elapsed() < Duration::from_secs(5));
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "deadline")
            .expect("a deadline check");
        assert_eq!(
            (check.kind, check.outcome, check.path.clone()),
            (Kind::Required, Outcome::Skipped, None)
        );
        assert!(
            check.detail.contains("proof exceeded overall deadline"),
            "{}",
            check.detail
        );
        assert!(
            report.notes.iter().any(|n| n.contains("cleanup ran")),
            "{:?}",
            report.notes
        );
    }

    // ---- I1: effective secret store and deployment profile ----

    fn status(
        mode: SecretStoreMode,
        source: SecretStoreSource,
        file_dir: Option<&Path>,
    ) -> SecretStoreStatus {
        SecretStoreStatus {
            mode,
            source,
            source_path: None,
            file_dir: file_dir.map(Path::to_path_buf),
        }
    }

    #[test]
    fn isolation_needs_the_file_store_in_the_home_and_single_tenant() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        std::fs::create_dir(&home).unwrap();
        let secrets = home.join("secrets");
        let ok = status(
            SecretStoreMode::File,
            SecretStoreSource::UserConfig,
            Some(&secrets),
        );
        assert!(check_isolation(&ok, Some(DeploymentProfile::SingleTenant), &home).is_ok());

        let env = status(SecretStoreMode::Keyring, SecretStoreSource::Env, None);
        let e = format!(
            "{:#}",
            check_isolation(&env, Some(DeploymentProfile::SingleTenant), &home).unwrap_err()
        );
        assert!(
            e.contains("keyring") && e.contains("MSB_SECRET_STORE"),
            "{e}"
        );

        let mut managed = status(
            SecretStoreMode::Keyring,
            SecretStoreSource::ManagedConfig,
            None,
        );
        managed.source_path = Some(PathBuf::from("/etc/microsandbox/managed.json"));
        let e = format!(
            "{:#}",
            check_isolation(&managed, Some(DeploymentProfile::SingleTenant), &home).unwrap_err()
        );
        assert!(
            e.contains("managed") && e.contains("/etc/microsandbox/managed.json"),
            "{e}"
        );

        let elsewhere = status(
            SecretStoreMode::File,
            SecretStoreSource::ManagedConfig,
            Some(&t.path().join("x")),
        );
        assert!(check_isolation(&elsewhere, Some(DeploymentProfile::SingleTenant), &home).is_err());

        let e = format!(
            "{:#}",
            check_isolation(&ok, Some(DeploymentProfile::MultiTenant), &home).unwrap_err()
        );
        assert!(
            e.contains("deployment profile") && e.contains("multi"),
            "{e}"
        );
        assert!(check_isolation(&ok, None, &home).is_err());
    }

    // ---- I2: one runtime for preflight, metadata and every proof context ----

    /// Against the real SDK (no VM needed): a context for a fresh home passes the isolation checks
    /// and, once the runtime is pinned, resolves exactly the pinned pair.
    #[test]
    fn a_fresh_home_gets_an_isolated_context_on_the_pinned_runtime() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("proof-p0-0-1a2b3c4d-home");
        let ctx = local_ctx(&home).expect("a fresh proof home is isolated");
        let status = ctx.secret_store_status().unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(
            ctx.config().deployment_profile,
            Some(DeploymentProfile::SingleTenant)
        );
        if let Ok(pinned) = pinned_runtime() {
            let ctx =
                local_ctx(&home).expect("the pinned runtime is what a proof context resolves");
            let runtime = resolve_runtime(ctx.config()).unwrap();
            assert_eq!(runtime.msb_path, pinned.msb_path);
            assert_eq!(runtime.libkrunfw_path, pinned.libkrunfw_path);
        }
    }

    #[test]
    fn the_commit_is_embedded_at_build_time() {
        assert_eq!(commit_label("abc123", "false"), "abc123");
        assert_eq!(commit_label("abc123", "true"), "abc123-dirty");
        assert_eq!(
            commit_label("abc123", "unknown"),
            "abc123-dirty",
            "unproven clean is not clean"
        );
        assert_eq!(commit_label("unknown", "unknown"), "unknown");
        let c = proofs_commit();
        assert!(
            c == "unknown" || c.split('-').next().is_some_and(|h| h.len() == 40),
            "{c}"
        );
    }

    #[test]
    fn a_context_resolving_another_runtime_is_refused() {
        let pinned = PinnedRuntime {
            msb_path: PathBuf::from("/opt/msb/bin/msb"),
            libkrunfw_path: PathBuf::from("/opt/msb/lib/libkrunfw.so"),
            version: Some("0.8.5".to_string()),
        };
        assert_eq!(
            runtime_mismatch(&pinned, &pinned.msb_path, &pinned.libkrunfw_path),
            None
        );
        let m = runtime_mismatch(
            &pinned,
            Path::new("/home/x/.microsandbox/bin/msb"),
            &pinned.libkrunfw_path,
        )
        .unwrap();
        assert!(
            m.contains("/opt/msb/bin/msb") && m.contains("/home/x/.microsandbox/bin/msb"),
            "{m}"
        );
        assert!(
            runtime_mismatch(&pinned, &pinned.msb_path, Path::new("/other/libkrunfw.so")).is_some()
        );
        assert_eq!(pinned.describe(), "/opt/msb/bin/msb (version 0.8.5)");
    }

    #[test]
    fn skipped_inventory_has_every_expected_check() {
        let mut def = panicking_proof();
        def.expected = |_| {
            vec![
                Expected {
                    id: "r",
                    path: None,
                    kind: Kind::Required,
                },
                Expected {
                    id: "k",
                    path: Some("p"),
                    kind: Kind::KnownLimit,
                },
                Expected {
                    id: "o",
                    path: None,
                    kind: Kind::Observation,
                },
            ]
        };
        let cx = test_cx();
        let report = skipped_inventory(&def, &cx, "no kvm");
        assert!(report.missing(&(def.expected)(&cx.fixtures)).is_empty());
        assert!(report.unexpected(&(def.expected)(&cx.fixtures)).is_empty());
        assert_eq!(
            report.verdict(&(def.expected)(&cx.fixtures)),
            crate::harness::Verdict::Inconclusive
        );
        assert!(report.notes.iter().any(|n| n.contains("no kvm")));
    }

    #[test]
    fn paths_inside_the_home_are_accepted() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        std::fs::create_dir(&home).unwrap();
        let ok = ensure_within(
            &home,
            &[
                ("home", home.clone()),
                ("secrets", home.join("secrets")),
                ("cache", home.join("a/b/cache")),
            ],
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
        assert!(
            text.contains("config or managed policy redirects"),
            "{text}"
        );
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
