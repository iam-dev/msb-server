mod fixtures;
mod guest;
mod harness;
mod host;
mod host_net;
mod listener;
mod probe;
mod proofs;
mod report;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail};
use clap::{Parser, Subcommand};

use crate::fixtures::Fixtures;
use crate::harness::Verdict;
use crate::host::{CleanupStatus, FamilyImage, ProofCx};
use crate::proofs::{FixtureNeed, ProofDef, RunSpec};

#[derive(Parser)]
#[command(
    name = "msb-proofs",
    about = "Technical proofs against microsandbox microVMs"
)]
struct Cli {
    /// Keep sandboxes and stored secrets after the run.
    #[arg(long, global = true)]
    keep: bool,
    /// Path to the fixtures file.
    #[arg(long, global = true)]
    fixtures: Option<PathBuf>,
    /// Use public hostnames as stand-ins for provider and control hosts.
    #[arg(long, global = true)]
    public_fixtures: bool,
    /// Run supplementary (non-approval) runs.
    #[arg(long, global = true)]
    supplementary: bool,
    /// Directory for reports (each run writes `<out>/<run id>/`). Relative to the current directory.
    #[arg(long, global = true, default_value = "proofs/out")]
    out: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the host for KVM and the microsandbox runtime.
    Preflight,
    /// Run one proof by id.
    Run { id: String },
    /// Run every proof.
    All,
    /// Remove every `proof-*` sandbox under the proof homes.
    Cleanup,
    /// Build the results matrix from stored reports.
    Report {
        /// Run id under the report directory. Place Apple Silicon reports in its mac/ directory.
        #[arg(long)]
        run: String,
    },
    /// Run the secret receiver (plain HTTP; put your own TLS in front) with admin endpoints.
    Receiver {
        /// Address to listen on, e.g. 127.0.0.1:8080.
        #[arg(long)]
        listen: std::net::SocketAddr,
        /// File holding the admin token: owner-only (chmod 600), not empty.
        #[arg(long)]
        admin_token_file: PathBuf,
    },
    /// Prepare or remove the host metadata address (privileged).
    #[command(name = "host-net")]
    HostNet {
        #[command(subcommand)]
        action: HostNetAction,
    },
    /// Create one sandbox, run `echo ok`, print `verify_tools`, and leave it behind for a cleanup check.
    #[command(hide = true)]
    Smoke,
    /// Run `assert_denied` three ways against one host listener (needs a KVM host).
    #[command(hide = true)]
    ProbeSelftest,
    #[command(name = "p0-5-worker", hide = true)]
    P05Worker,
    #[command(name = "p0-6-child", hide = true)]
    P06Child {
        #[arg(long)]
        home: PathBuf,
        #[arg(long)]
        intent: PathBuf,
        #[arg(long)]
        mode: proofs::p0_6_orphan_recovery::Mode,
        #[arg(long)]
        name: String,
        #[arg(long)]
        image: String,
    },
    #[command(name = "p0-5-child", hide = true)]
    P05Child {
        #[arg(long)]
        home: PathBuf,
        #[arg(long)]
        image: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        allow_host: String,
    },
}

#[derive(Subcommand)]
enum HostNetAction {
    /// Add 169.254.169.254/32 to lo and start a listener there (run with sudo).
    Up,
    /// Stop the listener and remove the address (run with sudo).
    Down,
    /// The listener `up` starts.
    #[command(hide = true)]
    Serve,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match dispatch(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

async fn dispatch(cli: Cli) -> Result<i32> {
    match &cli.command {
        Command::Preflight => Ok(print_preflight()),
        Command::Run { id } => run_selected(&cli, Some(id)).await,
        Command::All => run_selected(&cli, None).await,
        Command::Cleanup => cleanup().await,
        Command::Smoke => smoke(&cli.out).await,
        Command::P06Child {
            home,
            intent,
            mode,
            name,
            image,
        } => proofs::p0_6_orphan_recovery::child(home, intent, *mode, name, image).await,
        Command::P05Worker => proofs::p0_5_secrets::worker().await,
        Command::P05Child {
            home,
            image,
            name,
            allow_host,
        } => proofs::p0_5_secrets::child(home, image, name, allow_host).await,
        Command::ProbeSelftest => probe::selftest(&cli.out).await,
        Command::Receiver {
            listen,
            admin_token_file,
        } => receiver(*listen, admin_token_file).await,
        Command::HostNet { action } => {
            match action {
                HostNetAction::Up => host_net::host_net_up().await?,
                HostNetAction::Down => host_net::host_net_down().await?,
                HostNetAction::Serve => host_net::host_net_serve().await?,
            }
            Ok(0)
        }
        Command::Report { run } => {
            let default = Path::new("proofs/fixtures.toml");
            let path = cli
                .fixtures
                .as_deref()
                .or_else(|| (!cli.public_fixtures && default.is_file()).then_some(default));
            let fixtures = fixtures::load(path, cli.public_fixtures)?;
            report::run(&cli.out, run, &fixtures)
        }
    }
}

//--------------------------------------------------------------------------------------------------
// preflight, cleanup
//--------------------------------------------------------------------------------------------------

fn print_preflight() -> i32 {
    let p = host::preflight();
    println!("os: {}", p.os);
    println!("arch: {}", p.arch);
    println!("can_run_vms: {}", p.can_run_vms);
    println!("runtime_installed: {}", p.runtime_installed);
    println!(
        "msb_runtime_version: {}",
        p.msb_runtime_version
            .as_deref()
            .unwrap_or("(none recorded)")
    );
    println!(
        "msb_path: {}",
        p.msb_path
            .as_ref()
            .map(|m| m.display().to_string())
            .as_deref()
            .unwrap_or("(no runtime resolved)")
    );
    for problem in &p.problems {
        println!("problem: {problem}");
    }
    if p.problems.is_empty() { 0 } else { 2 }
}

async fn cleanup() -> Result<i32> {
    match host::cleanup_all().await {
        Ok(cleaned) => {
            cleaned
                .removed
                .iter()
                .for_each(|line| println!("removed {line}"));
            if !cleaned.is_complete() {
                // Foreign entries are left alone on purpose, but the proofs' own state in those
                // homes (stored secrets included) is still there: that is not a clean host.
                cleaned
                    .kept
                    .iter()
                    .for_each(|line| eprintln!("kept {line}"));
                return Ok(1);
            }
            if cleaned.removed.is_empty() {
                println!("nothing to remove");
            }
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            return Ok(1);
        }
    }
    Ok(0)
}

//--------------------------------------------------------------------------------------------------
// receiver
//--------------------------------------------------------------------------------------------------

/// Serve until interrupted. Refuses to start without a usable admin token file.
async fn receiver(listen: std::net::SocketAddr, token_file: &Path) -> Result<i32> {
    let listener = listener::start_admin_receiver(listen, token_file).await?;
    println!(
        "receiver listening on http://{}:{} (plain HTTP; put TLS in front)",
        listener.addr, listener.port
    );
    tokio::signal::ctrl_c().await?;
    listener.stop().await;
    Ok(0)
}

//--------------------------------------------------------------------------------------------------
// run, all
//--------------------------------------------------------------------------------------------------

/// The exit code of a run. Operational failures come first, because they are about the run and the
/// host, not about what the proofs established: 2 if any report could not be written (the run's
/// record is incomplete), else `host::EXIT_CLEANUP_FAILED` if any automatic cleanup failed (the
/// run may have left sandboxes, volumes or stored secrets behind), otherwise `exit_code`. The
/// verdicts are untouched either way: they are printed and stored in the reports.
fn finish(verdicts: &[Verdict], write_errors: &[String], cleanup_errors: &[String]) -> i32 {
    if !write_errors.is_empty() {
        2
    } else if !cleanup_errors.is_empty() {
        host::EXIT_CLEANUP_FAILED
    } else {
        exit_code(verdicts)
    }
}

/// 0 if every verdict is Pass or FallbackVerified; 1 if any is Fail; 3 otherwise. No verdicts at all
/// proves nothing, so it is 3.
fn exit_code(verdicts: &[Verdict]) -> i32 {
    if verdicts.contains(&Verdict::Fail) {
        1
    } else if !verdicts.is_empty()
        && verdicts
            .iter()
            .all(|v| matches!(v, Verdict::Pass | Verdict::FallbackVerified))
    {
        0
    } else {
        3
    }
}

/// The run this host does of a proof in this mode, if the manifest has one.
fn run_spec<'a>(def: &'a ProofDef, os: &str, supplementary: bool) -> Option<&'a RunSpec> {
    def.runs
        .iter()
        .find(|r| r.os == os && r.approval != supplementary)
}

/// Why a run cannot start for lack of fixtures, if it cannot.
fn fixtures_problem(need: &FixtureNeed, fx: &Fixtures) -> Option<String> {
    match need {
        FixtureNeed::Controlled if fx.mode != "controlled" => Some(format!(
            "this run needs controlled fixtures, but the fixtures mode is {:?}",
            fx.mode
        )),
        FixtureNeed::AnyDeclared if fx.mode == "none" => {
            Some("this run needs declared fixtures, but none are declared".to_string())
        }
        _ => None,
    }
}

async fn run_selected(cli: &Cli, id: Option<&String>) -> Result<i32> {
    let fixtures = fixtures::load(cli.fixtures.as_deref(), cli.public_fixtures)?;
    let os = std::env::consts::OS;
    let registry = proofs::registry();
    let mode = if cli.supplementary {
        "supplementary"
    } else {
        "approval"
    };
    let selected: Vec<&ProofDef> = match id {
        Some(id) => {
            let def = registry
                .iter()
                .find(|d| d.id.eq_ignore_ascii_case(id))
                .ok_or_else(|| {
                    let ids: Vec<_> = registry.iter().map(|d| d.id).collect();
                    anyhow!("no proof {id:?}; known proofs: {}", ids.join(", "))
                })?;
            if run_spec(def, os, cli.supplementary).is_none() {
                bail!("{} has no {mode} run on {os}", def.id);
            }
            vec![def]
        }
        None => registry
            .iter()
            .filter(|d| run_spec(d, os, cli.supplementary).is_some())
            .collect(),
    };

    // Preflight first: it pins the runtime every proof context and the run metadata will use.
    let pre = host::preflight();
    let runtime_note = match host::pinned_runtime() {
        Ok(r) => format!("microsandbox runtime: {}", r.describe()),
        Err(why) => format!("microsandbox runtime: none resolved ({why})"),
    };
    let mut cx = host::make_cx(&cli.out, fixtures, cli.keep).await?;
    cx.meta.supplementary = cli.supplementary;
    println!(
        "run {} ({mode}, {} proofs) -> {}",
        cx.meta.run_id,
        selected.len(),
        cx.out_dir.display()
    );

    let blocked = (!pre.problems.is_empty()).then(|| pre.problems.join("; "));
    // Fixtures are validated from this host once, and only when a runnable proof needs them.
    let needs_fixtures = blocked.is_none()
        && selected.iter().any(|d| {
            run_spec(d, os, cli.supplementary)
                .is_some_and(|r| !matches!(r.fixtures, FixtureNeed::NotUsed))
        });
    let fixture_problems = if needs_fixtures {
        fixtures::validate(&cx.fixtures).await
    } else {
        Vec::new()
    };
    let mut prepared: HashMap<&str, std::result::Result<FamilyImage, String>> = HashMap::new();
    let mut verdicts = Vec::new();
    let mut write_errors = Vec::new();
    let mut cleanup_errors = Vec::new();

    for def in selected {
        let spec = run_spec(def, os, cli.supplementary).expect("selected proofs have a run here");
        let mut why = blocked
            .clone()
            .or_else(|| fixtures_problem(&spec.fixtures, &cx.fixtures));
        if why.is_none()
            && !matches!(spec.fixtures, FixtureNeed::NotUsed)
            && !fixture_problems.is_empty()
        {
            why = Some(format!(
                "the fixtures are not usable from this host: {}",
                fixture_problems.join("; ")
            ));
        }
        let mut proof_cx: Option<ProofCx> = None;
        if why.is_none() {
            if !prepared.contains_key(def.image_family) {
                let outcome = host::prepare_family(&cx, def.image_family)
                    .await
                    .map_err(|e| format!("{e:#}"));
                prepared.insert(def.image_family, outcome);
            }
            match &prepared[def.image_family] {
                Ok(image) => proof_cx = Some(cx.for_family(def.image_family, image)),
                Err(reason) => why = Some(reason.clone()),
            }
        }
        let expected = (def.expected)(&cx.fixtures);
        let mut report = match (&why, &proof_cx) {
            (None, Some(pcx)) => {
                let run = host::run_proof(def, pcx).await;
                if let Some(e) = run.cleanup.problem() {
                    let what = match run.cleanup {
                        CleanupStatus::Incomplete(_) => "was incomplete",
                        _ => "failed",
                    };
                    eprintln!("{}: cleanup after the proof {what}: {e}", def.id);
                    cleanup_errors.push(format!("{}: {e}", def.id));
                }
                run.report
            }
            (why, _) => host::skipped_inventory(def, &cx, why.as_deref().unwrap_or("not run")),
        };
        report.note(runtime_note.clone());
        let verdict = report.verdict(&expected);
        // One report that cannot be written must not stop the others.
        match host::write_report(&cx, &report) {
            Ok(path) => println!("{} {verdict} -> {}", def.id, path.display()),
            Err(e) => {
                eprintln!(
                    "{} {verdict}: the report could not be written: {e:#}",
                    def.id
                );
                write_errors.push(format!("{}: {e:#}", def.id));
            }
        }
        if verdict != Verdict::Pass && verdict != Verdict::FallbackVerified {
            for note in &report.notes {
                println!("  {note}");
            }
        }
        verdicts.push(verdict);
    }
    if !write_errors.is_empty() {
        eprintln!(
            "{} report(s) could not be written: {}",
            write_errors.len(),
            write_errors.join("; ")
        );
    }
    if !cleanup_errors.is_empty() {
        eprintln!(
            "cleanup failed or was incomplete after {} proof(s): sandboxes, volumes or stored secrets of \
             run {} may remain; run `msb-proofs cleanup`",
            cleanup_errors.len(),
            cx.meta.run_id
        );
    } else if !cli.keep {
        // Nothing of the run is left, so its id is free again. With `--keep`, or after a cleanup
        // problem, the homes remain and the id stays taken until `msb-proofs cleanup`.
        if let Err(e) = host::release_run_id(&cx.meta.run_id) {
            eprintln!("warning: {e:#}");
        }
    }
    Ok(finish(&verdicts, &write_errors, &cleanup_errors))
}

//--------------------------------------------------------------------------------------------------
// smoke
//--------------------------------------------------------------------------------------------------

/// A hands-on check for a KVM host: create a proof sandbox, run `echo ok`, print what `verify_tools`
/// found, and exit without cleaning up so `cleanup` can be checked against it.
async fn smoke(out_base: &Path) -> Result<i32> {
    host::pinned_runtime().map_err(|why| anyhow!("microsandbox runtime not usable: {why}"))?;
    let cx = host::make_cx(out_base, Fixtures::none(), true).await?;
    let name = cx.name("P0-0", "smoke");
    let home = cx.home("P0-0");
    let ctx = host::local_ctx(&home)?;
    let sb = host::timed("image pull and sandbox create", host::PULL_LIMIT, async {
        microsandbox::Sandbox::ctx(&ctx)
            .builder(name.clone())
            .image(cx.image.as_str())
            .create()
            .await
            .map_err(|e| anyhow!("{e}"))
    })
    .await?;
    let (code, stdout, stderr) = guest::sh(&sb, "echo ok").await?;
    if code != 0 || stdout.trim() != "ok" {
        bail!(
            "`echo ok` gave exit {code}, stdout {:?}, stderr {:?}",
            stdout.trim(),
            stderr.trim()
        );
    }
    let missing = guest::verify_tools(&sb).await?;
    println!("sandbox {name} in {}", home.display());
    println!("verify_tools missing: {missing:?}");
    // Deliberately no cleanup, and no destructor: `msb-proofs cleanup` is what is being exercised.
    std::process::exit(if missing.is_empty() { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_follows_the_verdicts() {
        use Verdict::*;
        assert_eq!(exit_code(&[Pass, FallbackVerified]), 0);
        assert_eq!(exit_code(&[Pass, Inconclusive]), 3);
        assert_eq!(exit_code(&[Inconclusive, Inconclusive]), 3);
        assert_eq!(exit_code(&[Pass, Inconclusive, Fail]), 1);
        assert_eq!(exit_code(&[Fail]), 1);
        assert_eq!(exit_code(&[]), 3);
    }

    #[test]
    fn run_spec_matches_os_and_approval_mode() {
        let reg = proofs::registry();
        let p01 = reg.iter().find(|d| d.id == "P0-1").unwrap();
        assert!(run_spec(p01, "linux", false).is_some());
        assert!(run_spec(p01, "linux", true).is_none());
        assert!(run_spec(p01, "macos", true).is_some());
        assert!(run_spec(p01, "macos", false).is_none());
        let p10 = reg.iter().find(|d| d.id == "P0-10").unwrap();
        assert!(run_spec(p10, "macos", false).is_some());
    }

    #[test]
    fn out_defaults_to_proofs_out_under_the_current_directory() {
        let cli = Cli::try_parse_from(["msb-proofs", "all"]).unwrap();
        assert_eq!(cli.out, PathBuf::from("proofs/out"));
        assert!(cli.out.is_relative());
        let cli =
            Cli::try_parse_from(["msb-proofs", "run", "P0-1", "--out", "/srv/reports"]).unwrap();
        assert_eq!(cli.out, PathBuf::from("/srv/reports"));
        let cli = Cli::try_parse_from(["msb-proofs", "--out", "x", "probe-selftest"]).unwrap();
        assert_eq!(cli.out, PathBuf::from("x"));
    }

    #[test]
    fn a_report_that_could_not_be_written_makes_the_run_exit_non_zero() {
        use Verdict::*;
        assert_eq!(finish(&[Pass, Pass], &[], &[]), 0);
        assert_eq!(
            finish(&[Pass, Pass], &["P0-2: disk full".to_string()], &[]),
            2
        );
        assert_eq!(finish(&[Fail], &["x".to_string()], &[]), 2);
        assert_eq!(finish(&[Inconclusive], &[], &[]), 3);
    }

    #[test]
    fn a_failed_cleanup_makes_the_run_exit_non_zero_whatever_the_verdicts() {
        use Verdict::*;
        let failed = ["P0-1: could not remove a sandbox".to_string()];
        assert_eq!(finish(&[Pass, FallbackVerified], &[], &failed), 4);
        assert_eq!(finish(&[Fail], &[], &failed), 4);
        assert_eq!(finish(&[Inconclusive], &[], &failed), 4);
        // An unwritten report is still the more serious problem.
        assert_eq!(finish(&[Pass], &["x".to_string()], &failed), 2);
        assert_eq!(host::EXIT_CLEANUP_FAILED, 4);
    }

    #[test]
    fn manifest_has_the_ten_proofs() {
        let ids: Vec<_> = proofs::registry().iter().map(|d| d.id).collect();
        assert_eq!(
            ids,
            [
                "P0-1", "P0-2", "P0-3", "P0-4", "P0-5", "P0-6", "P0-10", "P1-7", "P1-8", "P2-9"
            ]
        );
        assert_eq!(proofs::registry().iter().filter(|d| d.mandatory).count(), 7);
    }
}

#[cfg(test)]
mod report_cli_tests {
    use super::*;

    #[test]
    fn report_accepts_an_explicit_run_id() {
        assert!(Cli::try_parse_from(["msb-proofs", "report", "--run", "c0ffee00"]).is_ok());
    }
}
