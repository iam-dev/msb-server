//! The proof manifest: which proofs exist, where and how each runs.
use std::future::Future;
use std::pin::Pin;

use crate::fixtures::Fixtures;
use crate::harness::{Expected, PathRole, ProofReport};
use crate::host::ProofCx;

mod p0_10_local_mode;
mod p0_1_gateway_port;
mod p0_2_restart_reconfig;
mod p0_3_identity;
mod p0_4_rule_precedence;
pub(crate) mod p0_5_secrets;
pub(crate) mod p0_6_orphan_recovery;
mod p1_7_opencode;
mod p1_8_terminal;
mod p2_9_denied_feed;
mod reconfig_support;

pub enum FixtureNeed {
    Controlled,
    AnyDeclared,
    NotUsed,
}

pub struct RunSpec {
    pub os: &'static str,
    /// false = supplementary
    pub approval: bool,
    pub fixtures: FixtureNeed,
}

/// A proof's entry point. Written `|cx| Box::pin(run(cx))` for an `async fn run(&ProofCx)`.
pub type ProofFn =
    for<'a> fn(&'a ProofCx) -> Pin<Box<dyn Future<Output = ProofReport> + Send + 'a>>;

pub struct ProofDef {
    pub id: &'static str,
    /// The proof's title, from the plan's task heading.
    pub title: &'static str,
    pub mandatory: bool,
    pub image_family: &'static str,
    pub runs: &'static [RunSpec],
    pub expected: fn(&Fixtures) -> Vec<Expected>,
    pub run: ProofFn,
}

/// Paths remain declared even when host preflight prevents a proof from running.
pub fn declared_paths(id: &str) -> &'static [(&'static str, PathRole)] {
    match id {
        "P0-2" => p0_2_restart_reconfig::PATHS,
        "P2-9" => &[
            ("default-level", PathRole::Primary),
            ("debug-level", PathRole::Fallback),
        ],
        _ => &[],
    }
}

const LINUX_CONTROLLED: RunSpec = RunSpec {
    os: "linux",
    approval: true,
    fixtures: FixtureNeed::Controlled,
};
const LINUX_UNUSED: RunSpec = RunSpec {
    os: "linux",
    approval: true,
    fixtures: FixtureNeed::NotUsed,
};

/// The proof manifest: the single source for what a complete campaign is.
pub fn registry() -> Vec<ProofDef> {
    vec![
        ProofDef {
            id: "P0-1",
            title: "A sandbox can reach exactly one host port",
            mandatory: true,
            image_family: "alpine",
            runs: &[
                LINUX_CONTROLLED,
                RunSpec {
                    os: "macos",
                    approval: false,
                    fixtures: FixtureNeed::AnyDeclared,
                },
            ],
            expected: p0_1_gateway_port::expected,
            run: |cx| Box::pin(p0_1_gateway_port::run(cx)),
        },
        ProofDef {
            id: "P0-2",
            title: "Restart with changed policy, secrets, environment and credentials",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: p0_2_restart_reconfig::expected,
            run: |cx| Box::pin(p0_2_restart_reconfig::run(cx)),
        },
        ProofDef {
            id: "P0-3",
            title: "Gateway identity isolation",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: p0_3_identity::expected,
            run: |cx| Box::pin(p0_3_identity::run(cx)),
        },
        ProofDef {
            id: "P0-4",
            title: "Mandatory rules win; what single-tenant gives up",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: p0_4_rule_precedence::expected,
            run: |cx| Box::pin(p0_4_rule_precedence::run(cx)),
        },
        ProofDef {
            id: "P0-5",
            title: "Secret binding, rotation and removal",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: p0_5_secrets::expected,
            run: |cx| Box::pin(p0_5_secrets::run(cx)),
        },
        ProofDef {
            id: "P0-6",
            title: "Crash and orphan recovery",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_UNUSED],
            expected: p0_6_orphan_recovery::expected,
            run: |cx| Box::pin(p0_6_orphan_recovery::run(cx)),
        },
        ProofDef {
            id: "P0-10",
            title: "Local mode on Linux and Apple Silicon",
            mandatory: true,
            image_family: "alpine",
            runs: &[
                LINUX_UNUSED,
                RunSpec {
                    os: "macos",
                    approval: true,
                    fixtures: FixtureNeed::NotUsed,
                },
            ],
            expected: p0_10_local_mode::expected,
            run: |cx| Box::pin(p0_10_local_mode::run(cx)),
        },
        ProofDef {
            id: "P1-7",
            title: "OpenCode against a gateway",
            mandatory: false,
            image_family: "node",
            runs: &[LINUX_UNUSED],
            expected: p1_7_opencode::expected,
            run: |cx| Box::pin(p1_7_opencode::run(cx)),
        },
        ProofDef {
            id: "P1-8",
            title: "Interactive terminal with resize",
            mandatory: false,
            image_family: "alpine",
            runs: &[LINUX_UNUSED],
            expected: p1_8_terminal::expected,
            run: |cx| Box::pin(p1_8_terminal::run(cx)),
        },
        ProofDef {
            id: "P2-9",
            title: "Denied-connection feed",
            mandatory: false,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: p2_9_denied_feed::expected,
            run: |cx| Box::pin(p2_9_denied_feed::run(cx)),
        },
    ]
}

#[cfg(test)]
mod restart_inventory_tests {
    use super::*;
    use crate::harness::Kind;

    #[test]
    fn restart_requires_both_paths_to_record_the_before_control() {
        let def = registry().into_iter().find(|def| def.id == "P0-2").unwrap();
        let checks = (def.expected)(&Fixtures::none());
        for path in ["same-sandbox", "volume-and-new-vm"] {
            assert!(
                checks.iter().any(|e| {
                    e.id == "before/network" && e.path == Some(path) && e.kind == Kind::Required
                }),
                "missing positive control for {path}"
            );
        }
    }
}

#[cfg(test)]
mod new_proof_inventory_tests {
    use super::*;
    use crate::harness::Kind;

    #[test]
    fn secret_report_requires_a_leak_check() {
        let def = registry().into_iter().find(|def| def.id == "P0-5").unwrap();
        assert!(
            (def.expected)(&Fixtures::none()).iter().any(|e| {
                e.id == "report-clean" && e.path.is_none() && e.kind == Kind::Required
            })
        );
    }

    #[test]
    fn orphan_proof_requires_a_stable_inventory_after_each_death_point() {
        let def = registry().into_iter().find(|def| def.id == "P0-6").unwrap();
        let checks = (def.expected)(&Fixtures::none());
        for mode in ["attached", "detached"] {
            for point in [
                "before-create",
                "after-create",
                "after-start",
                "during-create",
                "during-start",
            ] {
                let id = format!("{mode}/{point}/inventory-trusted");
                assert!(
                    checks
                        .iter()
                        .any(|e| e.id == id && e.kind == Kind::Required),
                    "{id}"
                );
            }
        }
    }

    #[test]
    fn local_mode_requires_a_cli_owned_sandbox() {
        let def = registry()
            .into_iter()
            .find(|def| def.id == "P0-10")
            .unwrap();
        let checks = (def.expected)(&Fixtures::none());
        for id in ["discover", "concurrent-owner", "home-isolation"] {
            assert!(
                checks
                    .iter()
                    .any(|e| e.id == id && e.kind == Kind::Required),
                "{id}"
            );
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_requests_have_their_own_inventory() {
        let manifest = registry();
        let proof = manifest.iter().find(|proof| proof.id == "P1-7").unwrap();
        let expected = (proof.expected)(&Fixtures::none());
        assert_eq!(expected.len(), 13);
        assert!(expected.iter().any(|check| check.id == "second-turn"));
    }

    #[test]
    fn terminal_inventory_requires_exit_and_resize() {
        let manifest = registry();
        let proof = manifest.iter().find(|proof| proof.id == "P1-8").unwrap();
        let ids = (proof.expected)(&Fixtures::none());
        for id in ["exit-status", "resize", "idle-120s"] {
            assert!(ids.iter().any(|entry| entry.id == id), "missing {id}");
        }
    }

    #[test]
    fn denied_feed_checks_both_verbosity_paths() {
        let manifest = registry();
        let proof = manifest.iter().find(|proof| proof.id == "P2-9").unwrap();
        let expected = (proof.expected)(&Fixtures::none());
        for path in ["default-level", "debug-level"] {
            assert_eq!(
                expected
                    .iter()
                    .filter(|check| { check.path == Some(path) && check.id.ends_with("/visible") })
                    .count(),
                5
            );
        }
    }
}
