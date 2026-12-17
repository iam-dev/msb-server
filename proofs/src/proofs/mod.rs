//! The proof manifest: which proofs exist, where and how each runs.
//!
//! Every entry is a stub for now: no expected checks, and a report with no checks (so its verdict is
//! `Inconclusive`). Each later task replaces its stub with the real module.

use std::future::Future;
use std::pin::Pin;

use crate::fixtures::Fixtures;
use crate::harness::{Expected, ProofReport};
use crate::host::ProofCx;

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
pub type ProofFn = for<'a> fn(&'a ProofCx) -> Pin<Box<dyn Future<Output = ProofReport> + Send + 'a>>;

pub struct ProofDef {
    pub id: &'static str,
    // Read by the completeness check in the report command.
    #[allow(dead_code)]
    pub mandatory: bool,
    pub image_family: &'static str,
    pub runs: &'static [RunSpec],
    pub expected: fn(&Fixtures) -> Vec<Expected>,
    pub run: ProofFn,
}

fn no_expected(_: &Fixtures) -> Vec<Expected> {
    Vec::new()
}

/// A placeholder `run`: a report with no checks.
macro_rules! stub {
    ($id:literal, $title:literal) => {
        |cx| Box::pin(async move { ProofReport::new($id, $title, &cx.meta) })
    };
}

const LINUX_CONTROLLED: RunSpec = RunSpec { os: "linux", approval: true, fixtures: FixtureNeed::Controlled };
const LINUX_UNUSED: RunSpec = RunSpec { os: "linux", approval: true, fixtures: FixtureNeed::NotUsed };

/// The proof manifest: the single source for what a complete campaign is.
pub fn registry() -> Vec<ProofDef> {
    vec![
        ProofDef {
            id: "P0-1",
            mandatory: true,
            image_family: "alpine",
            runs: &[
                LINUX_CONTROLLED,
                RunSpec { os: "macos", approval: false, fixtures: FixtureNeed::AnyDeclared },
            ],
            expected: no_expected,
            run: stub!("P0-1", "A sandbox can reach exactly one host port"),
        },
        ProofDef {
            id: "P0-2",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: no_expected,
            run: stub!("P0-2", "Restart with changed policy, secrets, environment and credentials"),
        },
        ProofDef {
            id: "P0-3",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: no_expected,
            run: stub!("P0-3", "Gateway identity isolation"),
        },
        ProofDef {
            id: "P0-4",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: no_expected,
            run: stub!("P0-4", "Mandatory rules win; what single-tenant gives up"),
        },
        ProofDef {
            id: "P0-5",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: no_expected,
            run: stub!("P0-5", "Secret binding, rotation and removal"),
        },
        ProofDef {
            id: "P0-6",
            mandatory: true,
            image_family: "alpine",
            runs: &[LINUX_UNUSED],
            expected: no_expected,
            run: stub!("P0-6", "Crash and orphan recovery"),
        },
        ProofDef {
            id: "P0-10",
            mandatory: true,
            image_family: "alpine",
            runs: &[
                LINUX_UNUSED,
                RunSpec { os: "macos", approval: true, fixtures: FixtureNeed::NotUsed },
            ],
            expected: no_expected,
            run: stub!("P0-10", "Local mode on Linux and Apple Silicon"),
        },
        ProofDef {
            id: "P1-7",
            mandatory: false,
            image_family: "node",
            runs: &[LINUX_UNUSED],
            expected: no_expected,
            run: stub!("P1-7", "OpenCode against a gateway"),
        },
        ProofDef {
            id: "P1-8",
            mandatory: false,
            image_family: "alpine",
            runs: &[LINUX_UNUSED],
            expected: no_expected,
            run: stub!("P1-8", "Interactive terminal with resize"),
        },
        ProofDef {
            id: "P2-9",
            mandatory: false,
            image_family: "alpine",
            runs: &[LINUX_CONTROLLED],
            expected: no_expected,
            run: stub!("P2-9", "Denied-connection feed"),
        },
    ]
}
