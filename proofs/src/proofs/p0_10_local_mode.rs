//! Test SDK discovery and management of sandboxes created by the real msb CLI.

use std::{
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};

use anyhow::{Result, anyhow, ensure};
use microsandbox::{
    LocalContext, Sandbox,
    sandbox::{RootfsSource, SandboxStatus, VolumeMount},
};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

use super::reconfig_support::{fill_skips, random_value, search_home};
use crate::{
    fixtures::Fixtures,
    guest,
    harness::{Expected, Kind, ProofReport},
    host::{self, GUEST_LIMIT, LIFECYCLE_LIMIT, PROBE_LIMIT, PULL_LIMIT, ProofCx, timed},
};

const PROOF: &str = "P0-10";
const TITLE: &str = "Local mode on Linux and Apple Silicon";
const LABEL: &str = "msb-server.managed";
const FILE: &str = "/tmp/local-proof-file";
const FILE_MARKER: &str = "local proof data";

const CHECKS: [(&str, Kind); 13] = [
    ("cli-present", Kind::Required),
    ("discover", Kind::Required),
    ("config-readable", Kind::Required),
    ("manage-without-rewrite", Kind::Required),
    ("cli-still-works", Kind::Required),
    ("exec", Kind::Required),
    ("files-running", Kind::Required),
    ("folder-mount", Kind::Required),
    ("concurrent-owner", Kind::Required),
    ("home-isolation", Kind::Required),
    ("files-stopped", Kind::Observation),
    ("external-marker", Kind::Observation),
    ("platform-notes", Kind::Observation),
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

fn cli(home: &Path) -> Result<Command> {
    let runtime = host::pinned_runtime().map_err(|why| anyhow!("{why}"))?;
    let mut command = Command::new(&runtime.msb_path);
    command
        .env("MSB_HOME", home)
        .env("MSB_CONFIG_PATH", home.join("config.json"))
        .env("MSB_PATH", &runtime.msb_path)
        .env("MSB_LIBKRUNFW_PATH", &runtime.libkrunfw_path)
        .env("MSB_SECRET_STORE", "file")
        .kill_on_drop(true);
    Ok(command)
}

async fn cli_call(home: &Path, args: &[&str], label: &str, limit: Duration) -> Result<Output> {
    timed(label, limit, async {
        Ok(cli(home)?.args(args).output().await?)
    })
    .await
}

/// The documented inspect result distinguishes persisted configuration from live status,
/// active configuration and storage usage. Restrict the comparison to its saved config object.
fn saved_config(output: &[u8]) -> Result<Value> {
    let value: Value = serde_json::from_slice(output)?;
    let config = value
        .get("config")
        .filter(|config| config.is_object())
        .ok_or_else(|| anyhow!("inspect did not return persisted configuration"))?;
    Ok(config.clone())
}

async fn inspect(home: &Path, name: &str) -> Result<Value> {
    let out = cli_call(
        home,
        &["inspect", "--local", "--format", "json", name],
        "inspect CLI sandbox",
        LIFECYCLE_LIMIT,
    )
    .await?;
    ensure!(
        out.status.success(),
        "CLI inspect exited with {}",
        out.status
    );
    saved_config(&out.stdout)
}

async fn find(ctx: &LocalContext, name: &str) -> Result<Option<Sandbox>> {
    timed("discover local sandbox", LIFECYCLE_LIMIT, async {
        let page = Sandbox::ctx(ctx).list().await?;
        Ok(page.sandboxes.into_iter().find(|sb| sb.name() == name))
    })
    .await
}

async fn add_cli_secret(home: &Path, reference: &str, secret: &str) -> Result<()> {
    timed("set isolated CLI secret", PROBE_LIMIT, async {
        let mut child = cli(home)?
            .args(["secret", "set", "--local", "--value-stdin", reference])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("missing secret input pipe"))?;
        stdin.write_all(secret.as_bytes()).await?;
        drop(stdin);
        ensure!(child.wait().await?.success(), "CLI secret set failed");
        Ok(())
    })
    .await
}

async fn owner_test(home: &Path, cx: &ProofCx, ctx: &LocalContext) -> Result<bool> {
    let name = cx.name(PROOF, "cli-owner");
    let mut child = cli(home)?
        .args([
            "run",
            "--local",
            "-t",
            "--name",
            &name,
            "--deployment-profile",
            "single-tenant",
            "--no-net",
            &cx.image,
            "--",
            "sh",
            "-c",
            "test -t 1 || exit 4; printf 'proof-tty-ready\\n'; sleep 600",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("missing CLI output"))?,
    )
    .lines();
    timed("wait for interactive CLI guest", LIFECYCLE_LIMIT, async {
        while let Some(line) = output.next_line().await? {
            if line.trim() == "proof-tty-ready" {
                return Ok(());
            }
        }
        anyhow::bail!("the attached CLI session did not report a guest PTY")
    })
    .await?;
    let sb = find(ctx, &name).await?;
    let configured = if let Some(sb) = sb {
        timed("inspect the CLI-owned sandbox", LIFECYCLE_LIMIT, async {
            Ok(sb.config().await?.local_spec().is_some())
        })
        .await?
    } else {
        false
    };
    let alive = child.try_wait()?.is_none();
    if alive {
        timed("end interactive proof session", LIFECYCLE_LIMIT, async {
            Ok(child.kill().await?)
        })
        .await?;
    }
    Ok(configured && alive)
}

async fn isolate(
    cx: &ProofCx,
    primary: &Path,
    primary_ctx: &LocalContext,
    existing: &Sandbox,
) -> Result<(bool, String)> {
    let other = host::proof_homes_root().join(cx.name(PROOF, "isolated-home"));
    let other_ctx = host::local_ctx(&other)?;
    let other_name = cx.name(PROOF, "other-home");
    let other_sb = timed("create isolated SDK sandbox", PULL_LIMIT, async {
        Ok(Sandbox::ctx(&other_ctx)
            .builder(&other_name)
            .image(cx.image.as_str())
            .label(LABEL, "true")
            .create()
            .await?)
    })
    .await?;
    let a = random_value();
    let b = random_value();
    add_cli_secret(primary, "local-proof-a", &a).await?;
    add_cli_secret(&other, "local-proof-b", &b).await?;
    let a_store = primary_ctx.config().secrets_dir();
    let b_store = other_ctx.config().secrets_dir();
    let controls = find(primary_ctx, existing.name()).await?.is_some()
        && find(&other_ctx, &other_name).await?.is_some()
        && !search_home(&a_store, &a).await?.is_empty()
        && !search_home(&b_store, &b).await?.is_empty();
    let isolated = find(primary_ctx, &other_name).await?.is_none()
        && find(&other_ctx, existing.name()).await?.is_none()
        && search_home(&a_store, &b).await?.is_empty()
        && search_home(&b_store, &a).await?.is_empty();
    let marker = timed("inspect ownership labels", LIFECYCLE_LIMIT, async {
        let external = existing.config().await?;
        let ours = other_sb.config().await?;
        Ok(external
            .local_spec()
            .is_some_and(|s| !s.labels.contains_key(LABEL))
            && ours
                .local_spec()
                .is_some_and(|s| s.labels.get(LABEL).is_some_and(|v| v == "true")))
    })
    .await?;
    Ok((
        controls && isolated,
        if marker {
            format!(
                "the application label {LABEL} was persisted on the SDK-created sandbox and absent from the CLI-created one"
            )
        } else {
            "the tested label did not distinguish the two sandboxes".into()
        },
    ))
}

async fn exercise(cx: &ProofCx, report: &mut ProofReport) -> Result<()> {
    let home = cx.home(PROOF);
    let ctx = host::local_ctx(&home)?;
    let version = cli_call(
        &home,
        &["--version"],
        "check installed CLI version",
        PROBE_LIMIT,
    )
    .await?;
    let version_ok =
        version.status.success() && String::from_utf8_lossy(&version.stdout).trim() == "msb 0.8.5";
    report.on(None).require(
        "cli-present",
        "the CLI reports SDK-compatible version 0.8.5",
        version_ok,
        if version_ok {
            "msb 0.8.5"
        } else {
            "the version command did not report the expected version"
        },
    );
    ensure!(version_ok, "the required CLI version was not reported");

    let folder = home.join("mounted");
    tokio::fs::create_dir_all(&folder).await?;
    // Canonicalize on both platforms, where the proof home can have symlinked ancestors.
    let folder = tokio::fs::canonicalize(folder).await?;
    tokio::fs::write(folder.join("from-host"), "host-marker").await?;
    let mount = format!("{}:/proof-host:rw", folder.display());
    let name = cx.name(PROOF, "cli-existing");
    let created = cli_call(
        &home,
        &[
            "create",
            "--local",
            "--name",
            &name,
            "--deployment-profile",
            "single-tenant",
            "--cpus",
            "1",
            "--memory",
            "256M",
            "--no-net",
            "--volume",
            &mount,
            &cx.image,
        ],
        "create CLI sandbox",
        PULL_LIMIT,
    )
    .await?;
    ensure!(
        created.status.success(),
        "msb create exited with {}",
        created.status
    );
    let found = find(&ctx, &name).await?;
    let Some(sb) = found else {
        report.on(None).require(
            "discover",
            "the SDK lists a CLI-created sandbox",
            false,
            "catalog has no matching sandbox",
        );
        return Ok(());
    };

    let (observed, state) = timed(
        "read discovered configuration and status",
        LIFECYCLE_LIMIT,
        async { Ok((sb.config().await?, sb.status().await?)) },
    )
    .await?;
    let spec = observed
        .local_spec()
        .ok_or_else(|| anyhow!("local configuration unavailable"))?;
    let image = match &spec.image {
        RootfsSource::Oci(image) => image.reference.as_str(),
        _ => "",
    };
    let matching_image = image
        .rsplit_once('@')
        .zip(cx.image.rsplit_once('@'))
        .is_some_and(|((_, actual), (_, expected))| actual == expected);
    report.on(None).require(
        "discover",
        "the SDK lists the name, image and state of the CLI sandbox",
        matching_image && state == SandboxStatus::Running,
        format!("{}: {image}, {state:?}", sb.name()),
    );
    let has_mount = spec.mounts.iter().any(|m| matches!(m, VolumeMount::Bind { guest, host, .. } if guest == "/proof-host" && host == &folder));
    report.on(None).require(
        "config-readable",
        "the SDK exposes persisted image, CPU, memory, mount and network configuration",
        matching_image
            && spec.resources.cpus == 1
            && spec.resources.memory_mib == 256
            && has_mount
            && spec.network.policy.is_some(),
        format!(
            "image={image}, cpus={}, memory={} MiB, expected mount={has_mount}, policy present={}",
            spec.resources.cpus,
            spec.resources.memory_mib,
            spec.network.policy.is_some()
        ),
    );

    let before = inspect(&home, &name).await?;
    let restarted = timed(
        "stop and start CLI-created sandbox from the SDK",
        LIFECYCLE_LIMIT,
        async {
            sb.stop().await?;
            Ok(Sandbox::ctx(&ctx).start(&name).await?)
        },
    )
    .await?;
    let after = inspect(&home, &name).await?;
    let changed = cli_call(
        &home,
        &[
            "modify",
            "--local",
            "--env",
            "MSB_PROOF_CONTROL=changed",
            &name,
        ],
        "change persisted CLI configuration as a control",
        LIFECYCLE_LIMIT,
    )
    .await?;
    let control = if changed.status.success() {
        Some(inspect(&home, &name).await? != after)
    } else {
        None
    };
    let claim = "SDK stop and start preserve the saved CLI configuration";
    match control {
        Some(true) => report.on(None).require(
            "manage-without-rewrite",
            claim,
            before == after,
            "compared persisted inspect JSON and verified the env-change control",
        ),
        _ if before != after => report.on(None).require(
            "manage-without-rewrite",
            claim,
            false,
            "saved configuration differed after restart",
        ),
        _ => report.on(None).skip(
            "manage-without-rewrite",
            claim,
            "the CLI env-change control did not change persisted inspection JSON",
        ),
    }
    let out = cli_call(
        &home,
        &["exec", "--local", &name, "--", "echo", "ok"],
        "exec via original CLI",
        GUEST_LIMIT,
    )
    .await?;
    report.on(None).require(
        "cli-still-works",
        "CLI exec succeeds after SDK restart",
        out.status.success(),
        format!("exit {}", out.status),
    );
    let (code, out, _) = guest::sh(&restarted, "echo ok").await?;
    report.on(None).require(
        "exec",
        "SDK echo ok returns ok",
        code == 0 && out == "ok\n",
        format!("exit {code}; exact output compared"),
    );

    let files = timed("round-trip file through SDK", GUEST_LIMIT, async {
        let fs = restarted.fs();
        fs.write(FILE, FILE_MARKER).await?;
        let listed = fs
            .list("/tmp")
            .await?
            .iter()
            .any(|e| e.path.rsplit('/').next() == Some("local-proof-file"));
        let read = fs.read_to_string(FILE).await?;
        fs.remove(FILE).await?;
        let deleted = !fs.exists(FILE).await?;
        fs.write(FILE, FILE_MARKER).await?;
        Ok(listed && read == FILE_MARKER && deleted)
    })
    .await;
    if let Ok(ok) = files {
        report.on(None).require(
            "files-running",
            "SDK writes, lists, reads and deletes a file while running",
            ok,
            "compared file listing, exact bytes and deletion",
        );
    }

    let mounted = timed(
        "read and write the mounted folder from the SDK",
        GUEST_LIMIT,
        async {
            let fs = restarted.fs();
            let host = fs.read_to_string("/proof-host/from-host").await?;
            fs.write("/proof-host/from-guest", "guest-marker").await?;
            let guest = tokio::fs::read_to_string(folder.join("from-guest")).await?;
            Ok(host == "host-marker" && guest == "guest-marker")
        },
    )
    .await;
    if let Ok(ok) = mounted {
        report.on(None).require(
            "folder-mount",
            "host bind mount propagates in both directions",
            ok,
            "compared markers written on opposite sides",
        );
    }

    if let Ok(ok) = owner_test(&home, cx, &ctx).await {
        report.on(None).require(
            "concurrent-owner",
            "listing and inspection leave an attached CLI owner alive",
            ok,
            "the CLI reported a guest PTY before SDK inspection and was checked afterward",
        );
    }
    if let Ok((ok, marker)) = isolate(cx, &home, &ctx, &restarted).await {
        report.on(None).require(
            "home-isolation",
            "both homes see only their own sandboxes and stored secrets",
            ok,
            "checked both catalogs and byte-searched both file stores with positive controls",
        );
        report.on(None).observe(
            "external-marker",
            "persisted marker distinguishes CLI and SDK creation",
            marker,
        );
    }

    timed("seed stopped-file positive control", GUEST_LIMIT, async {
        let fs = restarted.fs();
        fs.write(FILE, FILE_MARKER).await?;
        ensure!(
            fs.read_to_string(FILE).await? == FILE_MARKER,
            "running file control could not read the marker"
        );
        Ok(())
    })
    .await?;
    let stopped = timed("stop the SDK-managed sandbox", LIFECYCLE_LIMIT, async {
        restarted.stop().await?;
        Ok(Sandbox::ctx(&ctx).get(&name).await?)
    })
    .await?;
    timed("check stopped file behavior", GUEST_LIMIT, async {
        let before = stopped.status().await?;
        ensure!(
            before == SandboxStatus::Stopped,
            "sandbox was not stopped at the start of the file probe"
        );
        let read = stopped.fs().read_to_string(FILE).await;
        let after = stopped.status().await?;
        let explanation = match (read, after) {
            (Ok(value), SandboxStatus::Stopped) if value == FILE_MARKER => {
                "fs().read_to_string read the original bytes while the sandbox stayed stopped"
                    .into()
            }
            (Ok(value), state) if value == FILE_MARKER => format!(
                "fs().read_to_string returned the bytes but changed the sandbox to {state:?}"
            ),
            (Ok(_), state) => {
                format!("fs().read_to_string returned different bytes; state is {state:?}")
            }
            (Err(_), state) => {
                format!("fs().read_to_string could not read the file; state is {state:?}")
            }
        };
        report.on(None).observe(
            "files-stopped",
            "supported SDK access to a stopped sandbox file",
            explanation,
        );
        Ok(())
    })
    .await?;
    Ok(())
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(PROOF, TITLE, &cx.meta);
    report.on(None).observe(
        "platform-notes",
        "platform used for this local-mode run",
        format!(
            "{} {} with the shared CLI and SDK procedure",
            cx.meta.os, cx.meta.arch
        ),
    );
    let why = match exercise(cx, &mut report).await {
        Ok(()) => "the required CLI or SDK operation did not complete".into(),
        Err(e) => format!("local mode setup or lifecycle could not finish: {e:#}"),
    };
    fill_skips(&mut report, &expected(&cx.fixtures), &why);
    report
}
