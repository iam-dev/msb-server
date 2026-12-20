//! The proof manifest: which proofs exist, where and how each runs.
//!
//! An entry whose proof module exists points at its `expected` and `run`; every other entry is a
//! stub: no expected checks, and a report with no checks (so its verdict is `Inconclusive`).

use std::future::Future;
use std::pin::Pin;

use crate::fixtures::Fixtures;
use crate::harness::{Expected, ProofReport};
use crate::host::ProofCx;

mod p0_1_gateway_port;
mod p0_3_identity;
mod p0_4_rule_precedence;
mod p1_7_opencode;
mod p1_8_terminal;
mod p2_9_denied_feed;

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

fn no_expected(_: &Fixtures) -> Vec<Expected> {
    Vec::new()
}

/// A placeholder `run`: a report with no checks, titled like its entry.
macro_rules! stub {
    ($id:literal) => {
        |cx| {
            Box::pin(async move {
                let title = registry()
                    .into_iter()
                    .find(|d| d.id == $id)
                    .map(|d| d.title)
                    .unwrap_or($id);
                ProofReport::new($id, title, &cx.meta)
            })
        }
    };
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
            expected: no_expected,
            run: stub!("P0-2"),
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
            expected: no_expected,
            run: stub!("P0-5"),
        },
        ProofDef {
            id: "P0-6",
            title: "Crash and orphan recovery",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_UNUSED],
            expected: no_expected,
            run: stub!("P0-6"),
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
            expected: no_expected,
            run: stub!("P0-10"),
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
