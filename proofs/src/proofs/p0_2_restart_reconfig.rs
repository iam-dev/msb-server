//! Exercise the next-start setters and a replacement VM mounting the original workspace.

use std::{net::Ipv4Addr, path::Path};

use anyhow::{Result, anyhow, ensure};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use microsandbox::{LocalContext, NetworkPolicy, Sandbox, Volume};
use sha2::{Digest, Sha256};

use super::reconfig_support::{contains, fill_skips, random_value, search_home};
use crate::{
    fixtures::Fixtures,
    guest,
    harness::{Expected, Kind, PathRole, ProofReport},
    host::{self, GUEST_LIMIT, LIFECYCLE_LIMIT, PROBE_LIMIT, ProofCx, timed},
    listener::{Listener, ok_marker},
    probe::{self, Decision, HOST_ALIAS, Probe},
};

const PROOF: &str = "P0-2";
const TITLE: &str = "Restart with changed policy, secrets, environment and credentials";
const SAME: &str = "same-sandbox";
const REPLACE: &str = "volume-and-new-vm";
const NO_SETTER: &str = "no documented way to change the network policy of an existing sandbox";
pub(super) const PATHS: &[(&str, PathRole)] =
    &[(SAME, PathRole::Primary), (REPLACE, PathRole::Fallback)];

const CHECKS: [(&str, Kind); 11] = [
    ("before/network", Kind::Required),
    ("workspace-survives", Kind::Required),
    ("old-network-gone", Kind::Required),
    ("old-gateway-gone", Kind::Required),
    ("new-gateway-active", Kind::Required),
    ("token-replaced", Kind::Required),
    ("env-updated", Kind::Required),
    ("secret-absent-in-guest", Kind::Required),
    ("secret-gone-from-store", Kind::Required),
    ("rootfs-survives", Kind::KnownLimit),
    ("policy-setter", Kind::Observation),
];

pub fn expected(_: &Fixtures) -> Vec<Expected> {
    [SAME, REPLACE]
        .into_iter()
        .flat_map(|path| {
            CHECKS.iter().filter_map(move |&(id, kind)| {
                (path == SAME || id != "policy-setter").then_some(Expected {
                    id,
                    kind,
                    path: Some(path),
                })
            })
        })
        .collect()
}

async fn authenticate(
    State(expected): State<[u8; 32]>,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    let authorized = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|v| crate::listener::ct_eq(&Sha256::digest(v.as_bytes()), &expected));
    let status = if authorized {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };
    (status, guest::IDENTITY_GATEWAY_MARKER)
}

async fn gateway(token: &str) -> Result<Listener> {
    let expected: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let router = Router::new()
        .route("/auth", get(authenticate))
        .route(
            "/",
            get(|headers: HeaderMap| async move {
                let port = headers
                    .get("host")
                    .and_then(|h| h.to_str().ok())
                    .and_then(|h| h.rsplit_once(':'))
                    .and_then(|(_, p)| p.parse::<u16>().ok());
                match port {
                    Some(port) => (StatusCode::OK, format!("marker:{port}")),
                    None => (StatusCode::BAD_REQUEST, String::new()),
                }
            }),
        )
        .with_state(expected);
    timed(
        "bind replacement gateway",
        PROBE_LIMIT,
        Listener::start_with(Ipv4Addr::LOCALHOST.into(), router),
    )
    .await
}

struct Trial<'a> {
    cx: &'a ProofCx,
    ctx: LocalContext,
    path: &'static str,
    token_old: &'a str,
    token_new: &'a str,
    outside: &'a Probe,
    g1: &'a Probe,
    g2: &'a Probe,
    control: Option<&'a Sandbox>,
}

impl Trial<'_> {
    async fn create(
        &self,
        name: &str,
        policy: NetworkPolicy,
        volume: Option<&str>,
        secret: Option<&str>,
    ) -> Result<Sandbox> {
        timed("create restart subject", LIFECYCLE_LIMIT, async {
            let (mode, token) = if secret.is_some() {
                ("old", self.token_old)
            } else {
                ("new", self.token_new)
            };
            let mut builder = Sandbox::ctx(&self.ctx)
                .builder(name)
                .image(self.cx.image.as_str())
                .network(|n| n.policy(policy))
                .env("GW_TOKEN", token)
                .env("MODE", mode);
            if let Some(volume) = volume {
                builder = builder.volume("/workspace", |v| v.named(volume));
            }
            if let Some(secret) = secret {
                builder =
                    builder.secret(|s| s.env("API_KEY").value(secret).allow(&self.outside.host));
            }
            builder
                .create()
                .await
                .map_err(|_| anyhow!("restart subject create failed"))
        })
        .await
    }

    async fn run(&self, report: &mut ProofReport) -> Result<()> {
        let home = self.cx.home(PROOF);
        let same = self.path == SAME;
        let old_name = self.cx.name(PROOF, self.path);
        let volume_name = self.cx.name(PROOF, "workspace");
        if !same {
            timed("create workspace volume", LIFECYCLE_LIMIT, async {
                Volume::ctx(&self.ctx)
                    .builder(&volume_name)
                    .create()
                    .await?;
                Ok(())
            })
            .await?;
        }
        let volume = (!same).then_some(volume_name.as_str());
        let secret = random_value();
        let allows = [self.outside.clone(), self.g1.clone()];
        let before = self
            .create(
                &old_name,
                probe::control_policy(&allows)?,
                volume,
                Some(&secret),
            )
            .await?;
        self.record_before(report, &before).await;

        let (status, _, _) = guest::sh(
            &before,
            "mkdir -p /workspace && printf v1 >/workspace/keep.txt && printf also >/root/also.txt",
        )
        .await?;
        ensure!(status == 0, "could not write both guest markers");

        let stored_before = search_home(&home, &secret).await;
        timed("stop old subject", LIFECYCLE_LIMIT, async {
            before
                .stop()
                .await
                .map_err(|_| anyhow!("could not stop old subject"))
        })
        .await?;

        let after = if same {
            timed("modify stopped subject", LIFECYCLE_LIMIT, async {
                before
                    .modify()
                    .env("GW_TOKEN", self.token_new)
                    .env("MODE", "new")
                    .remove_secret("API_KEY")
                    .next_start()
                    .apply()
                    .await
                    .map_err(|_| anyhow!("could not apply documented next-start changes"))
            })
            .await?;
            timed("restart same subject", LIFECYCLE_LIMIT, async {
                Sandbox::ctx(&self.ctx)
                    .start(&old_name)
                    .await
                    .map_err(|_| anyhow!("could not restart modified subject"))
            })
            .await?
        } else {
            timed("remove old subject", LIFECYCLE_LIMIT, async {
                before
                    .remove_persisted()
                    .await
                    .map_err(|_| anyhow!("could not remove old subject"))
            })
            .await?;
            let next = self.cx.name(PROOF, "replacement");
            self.create(
                &next,
                probe::control_policy(std::slice::from_ref(self.g2))?,
                volume,
                None,
            )
            .await?
        };

        self.record_after(report, &after, &home, &secret, stored_before)
            .await;
        if !self.cx.keep {
            timed("stop checked subject", LIFECYCLE_LIMIT, async {
                after.stop().await?;
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    async fn record_before(&self, report: &mut ProofReport, sb: &Sandbox) {
        let mut results = Vec::new();
        for p in [self.outside, self.g1] {
            let reach = guest::probe(sb, p.kind, &p.host, p.port).await;
            results.push(probe::decide_allowed(&reach, &p.label));
        }
        let outcome = if results.iter().any(|r| matches!(r, Decision::Fail(_))) {
            Decision::Fail(format!("{results:?}"))
        } else if results.iter().any(|r| matches!(r, Decision::Skip(_))) {
            Decision::Skip(format!("{results:?}"))
        } else {
            Decision::Pass(format!("{results:?}"))
        };
        probe::record(
            &mut report.on(Some(self.path)),
            "before/network",
            "the original external host and gateway answer before the change",
            outcome,
        );
    }

    async fn record_after(
        &self,
        report: &mut ProofReport,
        sb: &Sandbox,
        home: &Path,
        secret: &str,
        stored_before: Result<Vec<std::path::PathBuf>>,
    ) {
        let mut scope = report.on(Some(self.path));
        let before = "the workspace marker is intact";
        match guest::sh(
            sb,
            "if [ -f /workspace/keep.txt ]; then cat /workspace/keep.txt; else exit 3; fi",
        )
        .await
        {
            Ok((0, out, _)) => scope.require(
                "workspace-survives",
                before,
                out == "v1",
                "compared exact marker bytes",
            ),
            Ok((3, _, _)) => scope.require("workspace-survives", before, false, "marker is absent"),
            _ => scope.skip(
                "workspace-survives",
                before,
                "could not read workspace marker",
            ),
        }
        match guest::file_exists(sb, "/root/also.txt").await {
            Ok(exists) => scope.known_limit(
                "rootfs-survives",
                "the rootfs marker survives",
                exists,
                "checked /root/also.txt",
            ),
            _ => scope.skip_kind(
                Kind::KnownLimit,
                "rootfs-survives",
                "the rootfs marker survives",
                "could not stat marker",
            ),
        }
        if self.path == REPLACE {
            for (id, p) in [
                ("old-network-gone", self.outside),
                ("old-gateway-gone", self.g1),
            ] {
                if let Some(control) = self.control {
                    probe::assert_denied(
                        &mut scope,
                        id,
                        "the old destination is no longer reachable",
                        sb,
                        control,
                        p,
                    )
                    .await;
                } else {
                    scope.skip(
                        id,
                        "the old destination is no longer reachable",
                        "control sandbox could not start",
                    );
                }
            }
            probe::assert_allowed(
                &mut scope,
                "new-gateway-active",
                "the new gateway answers",
                sb,
                self.g2,
            )
            .await;
        }

        let token_claim = "new shells use the new token and no process retains the old token";
        let snapshot = timed("copy process environments", GUEST_LIMIT, async {
            let out = sb
                .shell(
                    r#"for f in /proc/[0-9]*/environ; do
                d=${f%/environ}
                cat "$f" 2>/dev/null || { test ! -d "$d" || exit 4; }
                printf '\000'
            done"#,
                )
                .await
                .map_err(|_| anyhow!("could not copy process environments"))?;
            ensure!(
                out.status().code == 0,
                "could not read all active process environments"
            );
            Ok(out.stdout_bytes().to_vec())
        })
        .await;
        match (guest::env_value(sb, "GW_TOKEN").await, snapshot) {
            (Ok(token), Ok(snapshot)) => {
                let env_ok = token.as_deref() == Some(self.token_new)
                    && !contains(&snapshot, self.token_old.as_bytes());
                if !env_ok || self.path == SAME {
                    scope.require(
                        "token-replaced",
                        token_claim,
                        env_ok,
                        "checked the shell and copied process environments",
                    );
                } else {
                    let old = guest::identity_gateway_status(
                        sb,
                        HOST_ALIAS,
                        self.g2.port,
                        "/auth",
                        self.token_old,
                    )
                    .await;
                    let new = guest::identity_gateway_status(
                        sb,
                        HOST_ALIAS,
                        self.g2.port,
                        "/auth",
                        self.token_new,
                    )
                    .await;
                    if let (Some(old), Some(new)) = (old, new) {
                        scope.require("token-replaced", token_claim, old == 401 && new == 200,
                                      format!("shell and process check passed; gateway statuses old={old}, new={new}"));
                    } else {
                        scope.skip(
                            "token-replaced",
                            token_claim,
                            "the new gateway did not return both authenticated test responses",
                        );
                    }
                }
            }
            _ => scope.skip(
                "token-replaced",
                token_claim,
                "could not read shell token or process environments",
            ),
        }

        for (id, variable, expected, claim) in [
            ("env-updated", "MODE", Some("new"), "the shell mode is new"),
            (
                "secret-absent-in-guest",
                "API_KEY",
                None,
                "the secret placeholder is unset",
            ),
        ] {
            match guest::env_value(sb, variable).await {
                Ok(seen) => scope.require(
                    id,
                    claim,
                    seen.as_deref() == expected,
                    "compared without retaining the observed value",
                ),
                _ => scope.skip(id, claim, "could not read guest environment"),
            }
        }
        let claim = "the old secret value is absent from the proof home";
        match search_home(home, secret).await {
            Ok(found) if !found.is_empty() => scope.require(
                "secret-gone-from-store",
                claim,
                false,
                "old value still found",
            ),
            Ok(_) if stored_before.is_ok_and(|found| !found.is_empty()) => scope.require(
                "secret-gone-from-store",
                claim,
                true,
                "positive scan before removal and negative scan after removal",
            ),
            _ => scope.skip(
                "secret-gone-from-store",
                claim,
                "could not complete both scans with a positive control before removal",
            ),
        }
    }
}

async fn exercise(cx: &ProofCx, report: &mut ProofReport) -> Result<()> {
    let token_old = random_value();
    let token_new = random_value();
    let old = timed(
        "bind original gateway",
        PROBE_LIMIT,
        Listener::start(Ipv4Addr::LOCALHOST.into(), ok_marker),
    )
    .await?;
    let new = gateway(&token_new).await?;
    let outside = Probe::https(&cx.fixtures.control_host, "controlled external HTTPS host");
    let g1 = Probe::host_listener(old.port, "old gateway");
    let g2 = Probe::host_listener(new.port, "new gateway");
    let control = probe::control_sandbox(cx, PROOF, &[outside.clone(), g1.clone(), g2.clone()])
        .await
        .ok();
    for path in [SAME, REPLACE] {
        let trial = Trial {
            cx,
            ctx: host::local_ctx(&cx.home(PROOF))?,
            path,
            token_old: &token_old,
            token_new: &token_new,
            outside: &outside,
            g1: &g1,
            g2: &g2,
            control: control.as_ref(),
        };
        if let Err(e) = trial.run(report).await {
            let inventory: Vec<_> = expected(&cx.fixtures)
                .into_iter()
                .filter(|e| e.path == Some(path))
                .collect();
            let why = if e.to_string().contains("timed out") {
                "a restart step timed out"
            } else {
                "a restart setup or lifecycle step could not be completed"
            };
            fill_skips(report, &inventory, why);
        }
    }
    Ok(())
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(PROOF, TITLE, &cx.meta);
    for (name, role) in PATHS {
        report.declare_path(name, *role);
    }
    let mut primary = report.on(Some(SAME));
    primary.observe(
        "policy-setter",
        "documented SDK setter for an existing sandbox's network policy",
        "none in 0.8.5",
    );
    for id in ["old-network-gone", "old-gateway-gone", "new-gateway-active"] {
        primary.require(
            id,
            "the existing sandbox can adopt the target network policy",
            false,
            NO_SETTER,
        );
    }
    if exercise(cx, &mut report).await.is_err() {
        fill_skips(
            &mut report,
            &expected(&cx.fixtures),
            "could not start the gateway listeners or isolated context",
        );
    }
    report
}
