//! Checks, paths, verdicts, the expected-check inventory and Markdown rendering.

// Consumed by the proof modules added in later tasks; the CLI skeleton does not use it yet.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Required,
    KnownLimit,
    Observation,
}

/// `Recorded` is used only for `Observation` checks.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    Skipped,
    Recorded,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathRole {
    Primary,
    Fallback,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    FallbackVerified,
    Fail,
    Inconclusive,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Verdict::Pass => "Pass",
            Verdict::FallbackVerified => "FallbackVerified",
            Verdict::Fail => "Fail",
            Verdict::Inconclusive => "Inconclusive",
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Check {
    pub id: String,
    pub path: Option<String>,
    pub kind: Kind,
    pub claim: String,
    pub outcome: Outcome,
    pub detail: String,
}

/// One entry of a proof's expected-check inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expected {
    pub id: &'static str,
    pub path: Option<&'static str>,
    pub kind: Kind,
}

/// Reproducibility data for a run.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RunMeta {
    pub run_id: String,
    pub started_at: String,
    pub os: String,
    pub arch: String,
    pub kernel: String,
    pub msb_runtime_version: String,
    pub msb_sdk_version: String,
    pub image_family: String,
    pub image_digest: String,
    pub proofs_commit: String,
    pub fixtures_mode: String,
    pub supplementary: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProofReport {
    pub proof: String,
    pub title: String,
    pub meta: RunMeta,
    pub paths: Vec<(String, PathRole)>,
    pub checks: Vec<Check>,
    pub notes: Vec<String>,
}

/// Records checks against one path (or the common checks when `path` is `None`).
pub struct Scope<'a> {
    report: &'a mut ProofReport,
    path: Option<String>,
}

impl Scope<'_> {
    fn push(&mut self, id: &str, kind: Kind, claim: &str, outcome: Outcome, detail: String) {
        self.report.checks.push(Check {
            id: id.to_string(),
            path: self.path.clone(),
            kind,
            claim: claim.to_string(),
            outcome,
            detail,
        });
    }

    pub fn require(&mut self, id: &str, claim: &str, ok: bool, detail: impl Into<String>) {
        let outcome = if ok { Outcome::Pass } else { Outcome::Fail };
        self.push(id, Kind::Required, claim, outcome, detail.into());
    }

    /// A Required check that could not be evaluated (`skip_kind(Kind::Required, ..)`).
    pub fn skip(&mut self, id: &str, claim: &str, why: impl Into<String>) {
        self.skip_kind(Kind::Required, id, claim, why);
    }

    /// A check of any kind that could not be evaluated. A skipped `KnownLimit` or `Observation`
    /// satisfies the inventory entry of the same id, path and kind, and (like every non-Required
    /// check) never affects the verdict.
    pub fn skip_kind(&mut self, kind: Kind, id: &str, claim: &str, why: impl Into<String>) {
        self.push(id, kind, claim, Outcome::Skipped, why.into());
    }

    /// `holds == false` records the limitation as present; it never changes a verdict.
    pub fn known_limit(&mut self, id: &str, claim: &str, holds: bool, detail: impl Into<String>) {
        let outcome = if holds { Outcome::Pass } else { Outcome::Fail };
        self.push(id, Kind::KnownLimit, claim, outcome, detail.into());
    }

    pub fn observe(&mut self, id: &str, what: &str, detail: impl Into<String>) {
        self.push(id, Kind::Observation, what, Outcome::Recorded, detail.into());
    }
}

/// A check satisfies an inventory entry only when id, path and kind all agree.
fn matches(c: &Check, e: &Expected) -> bool {
    c.id == e.id && c.path.as_deref() == e.path && c.kind == e.kind
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathState {
    Satisfied,
    Failed,
    Undecided,
}

impl ProofReport {
    pub fn new(proof: &str, title: &str, meta: &RunMeta) -> Self {
        ProofReport {
            proof: proof.to_string(),
            title: title.to_string(),
            meta: meta.clone(),
            paths: Vec::new(),
            checks: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn declare_path(&mut self, name: &str, role: PathRole) {
        self.paths.push((name.to_string(), role));
    }

    pub fn on(&mut self, path: Option<&str>) -> Scope<'_> {
        Scope { report: self, path: path.map(str::to_string) }
    }

    pub fn note(&mut self, text: impl Into<String>) {
        self.notes.push(text.into());
    }

    /// Expected check ids absent from the report, in inventory order.
    pub fn missing(&self, expected: &[Expected]) -> Vec<String> {
        expected
            .iter()
            .filter(|e| !self.checks.iter().any(|c| matches(c, e)))
            .map(|e| e.id.to_string())
            .collect()
    }

    /// Check ids in the report that the inventory does not list, in report order.
    pub fn unexpected(&self, expected: &[Expected]) -> Vec<String> {
        self.checks
            .iter()
            .filter(|c| !expected.iter().any(|e| matches(c, e)))
            .map(|c| c.id.clone())
            .collect()
    }

    /// Paths that checks or the inventory use but `declare_path` never declared, in first-use
    /// order (recorded checks first, then the inventory).
    pub fn undeclared_paths(&self, expected: &[Expected]) -> Vec<String> {
        let declared = |p: &str| self.paths.iter().any(|(n, _)| n == p);
        let mut out: Vec<String> = Vec::new();
        let used = self
            .checks
            .iter()
            .filter_map(|c| c.path.as_deref())
            .chain(expected.iter().filter_map(|e| e.path));
        for p in used {
            if !declared(p) && !out.iter().any(|o| o == p) {
                out.push(p.to_string());
            }
        }
        out
    }

    /// Recorded Required checks the inventory does not list, in report order.
    fn unexpected_required(&self, expected: &[Expected]) -> Vec<String> {
        self.checks
            .iter()
            .filter(|c| c.kind == Kind::Required && !expected.iter().any(|e| matches(c, e)))
            .map(|c| c.id.clone())
            .collect()
    }

    /// Ids of every Required check recorded as `Fail`, whatever the verdict, in report order.
    pub fn failed_required(&self) -> Vec<String> {
        self.checks
            .iter()
            .filter(|c| c.kind == Kind::Required && c.outcome == Outcome::Fail)
            .map(|c| c.id.clone())
            .collect()
    }

    fn required<'a>(&'a self, path: Option<&'a str>) -> impl Iterator<Item = &'a Check> {
        self.checks
            .iter()
            .filter(move |c| c.kind == Kind::Required && c.path.as_deref() == path)
    }

    fn path_state(&self, name: &str) -> PathState {
        let mut any = false;
        let mut all_pass = true;
        for c in self.required(Some(name)) {
            any = true;
            match c.outcome {
                Outcome::Fail => return PathState::Failed,
                Outcome::Pass => {}
                _ => all_pass = false,
            }
        }
        if any && all_pass { PathState::Satisfied } else { PathState::Undecided }
    }

    /// Rule 6: the Primary if satisfied, else the first satisfied Fallback.
    pub fn selected_path(&self, _expected: &[Expected]) -> Option<String> {
        let primary = self.paths.iter().find(|(_, r)| *r == PathRole::Primary);
        if let Some((name, _)) = primary {
            if self.path_state(name) == PathState::Satisfied {
                return Some(name.clone());
            }
        }
        self.paths
            .iter()
            .find(|(n, r)| *r == PathRole::Fallback && self.path_state(n) == PathState::Satisfied)
            .map(|(n, _)| n.clone())
    }

    /// The single verdict rule (see the plan's "Verdict rule").
    ///
    /// Before rule 1 (all `Inconclusive`, the report or inventory is malformed): a check or an
    /// inventory entry on a path that was never declared, or a recorded Required check the inventory
    /// does not list. A failure in such a report is still a failure on the page: `render_markdown`
    /// lists every failed Required check whatever the verdict. Likewise, when rule 1 (a missing
    /// check) and a `Fail` coexist the verdict is `Inconclusive` by design: an incomplete report
    /// proves nothing either way, and the failure is shown regardless.
    pub fn verdict(&self, expected: &[Expected]) -> Verdict {
        // 0. Well-formedness.
        if !self.undeclared_paths(expected).is_empty() || !self.unexpected_required(expected).is_empty() {
            return Verdict::Inconclusive;
        }
        // 1. Completeness.
        if !self.missing(expected).is_empty() {
            return Verdict::Inconclusive;
        }
        // 2 is implicit: only Required checks are consulted below.
        // 3. Common Required checks.
        if self.required(None).any(|c| c.outcome == Outcome::Fail) {
            return Verdict::Fail;
        }
        if self.required(None).any(|c| c.outcome == Outcome::Skipped) {
            return Verdict::Inconclusive;
        }
        // 5. No declared paths: judged on common checks.
        if self.paths.is_empty() {
            return if self.required(None).next().is_some() {
                Verdict::Pass
            } else {
                Verdict::Inconclusive
            };
        }
        // 6 and 7.
        if let Some(sel) = self.selected_path(expected) {
            let is_primary = self.paths.iter().any(|(n, r)| *n == sel && *r == PathRole::Primary);
            return if is_primary { Verdict::Pass } else { Verdict::FallbackVerified };
        }
        if self.paths.iter().all(|(n, _)| self.path_state(n) == PathState::Failed) {
            Verdict::Fail
        } else {
            Verdict::Inconclusive
        }
    }

    fn count(&self, kind: Kind, outcome: Option<Outcome>) -> usize {
        self.checks
            .iter()
            .filter(|c| c.kind == kind && outcome.is_none_or(|o| c.outcome == o))
            .count()
    }
}

/// Escape a table cell: backslashes and pipes are escaped, newlines become spaces.
fn cell(s: &str) -> String {
    s.replace('\\', "\\\\").replace('|', "\\|").replace("\r\n", " ").replace(['\n', '\r'], " ")
}

fn outcome_str(o: Outcome) -> &'static str {
    match o {
        Outcome::Pass => "Pass",
        Outcome::Fail => "Fail",
        Outcome::Skipped => "Skipped",
        Outcome::Recorded => "Recorded",
    }
}

fn check_table(out: &mut String, checks: &[&Check]) {
    out.push_str("| Path | Check | Claim | Outcome | Detail |\n|---|---|---|---|---|\n");
    for c in checks {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            cell(c.path.as_deref().unwrap_or("common")),
            cell(&c.id),
            cell(&c.claim),
            outcome_str(c.outcome),
            cell(&c.detail)
        ));
    }
    out.push('\n');
}

pub fn render_markdown(reports: &[(ProofReport, Vec<Expected>)], missing_proofs: &[String]) -> String {
    let mut out = String::new();
    out.push_str("# Milestone 0 results\n\n");

    if let Some((first, _)) = reports.first() {
        let m = &first.meta;
        out.push_str("## Reproducibility\n\n");
        let rows: [(&str, String); 11] = [
            ("Run id", m.run_id.clone()),
            ("Started at", m.started_at.clone()),
            ("OS / arch", format!("{} / {}", m.os, m.arch)),
            ("Kernel", m.kernel.clone()),
            ("Runtime version", m.msb_runtime_version.clone()),
            ("SDK version", m.msb_sdk_version.clone()),
            ("Image family", m.image_family.clone()),
            ("Image digest", m.image_digest.clone()),
            ("Proofs commit", m.proofs_commit.clone()),
            ("Fixtures mode", m.fixtures_mode.clone()),
            ("Supplementary", m.supplementary.to_string()),
        ];
        out.push_str("| Field | Value |\n|---|---|\n");
        for (k, v) in rows {
            out.push_str(&format!("| {} | {} |\n", k, cell(&v)));
        }
        out.push('\n');
    }

    out.push_str("## Summary\n\n");
    out.push_str(
        "| Proof | Platform | Verdict | Required passed | Required failed | Required skipped | Known limits | Observations |\n\
         |---|---|---|---|---|---|---|---|\n",
    );
    for (r, exp) in reports {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            cell(&r.proof),
            cell(&r.meta.os),
            r.verdict(exp),
            r.count(Kind::Required, Some(Outcome::Pass)),
            r.count(Kind::Required, Some(Outcome::Fail)),
            r.count(Kind::Required, Some(Outcome::Skipped)),
            r.count(Kind::KnownLimit, None),
            r.count(Kind::Observation, None),
        ));
    }
    for p in missing_proofs {
        out.push_str(&format!("| {} | - | Missing | - | - | - | - | - |\n", cell(p)));
    }
    out.push('\n');

    for (r, exp) in reports {
        out.push_str(&format!("## {}: {}\n\n", cell(&r.proof), cell(&r.title)));
        out.push_str(&format!("Verdict: **{}**", r.verdict(exp)));
        if let Some(sel) = r.selected_path(exp) {
            out.push_str(&format!(" (selected path: {})", cell(&sel)));
        }
        out.push_str("\n\n");

        let missing = r.missing(exp);
        if !missing.is_empty() {
            out.push_str(&format!("Missing expected checks: {}\n\n", cell(&missing.join(", "))));
        }
        let unexpected = r.unexpected(exp);
        if !unexpected.is_empty() {
            out.push_str(&format!("Unexpected checks: {}\n\n", cell(&unexpected.join(", "))));
        }
        let undeclared = r.undeclared_paths(exp);
        if !undeclared.is_empty() {
            out.push_str(&format!("Undeclared paths: {}\n\n", cell(&undeclared.join(", "))));
        }
        let failed = r.failed_required();
        if !failed.is_empty() {
            out.push_str(&format!("Failed checks: {}\n\n", cell(&failed.join(", "))));
        }

        out.push_str("### Required checks\n\n");
        let mut groups: Vec<Option<&str>> = vec![None];
        groups.extend(r.paths.iter().map(|(n, _)| Some(n.as_str())));
        let required: Vec<&Check> = groups
            .iter()
            .flat_map(|g| r.checks.iter().filter(move |c| c.kind == Kind::Required && c.path.as_deref() == *g))
            .collect();
        check_table(&mut out, &required);
        // Checks on paths that were never declared are still shown, each under its own heading.
        for p in &undeclared {
            let on_p: Vec<&Check> = r
                .checks
                .iter()
                .filter(|c| c.kind == Kind::Required && c.path.as_deref() == Some(p.as_str()))
                .collect();
            if !on_p.is_empty() {
                out.push_str(&format!("#### undeclared path: {}\n\n", cell(p)));
                check_table(&mut out, &on_p);
            }
        }

        out.push_str("### Known limits\n\n");
        let limits: Vec<&Check> = r.checks.iter().filter(|c| c.kind == Kind::KnownLimit).collect();
        check_table(&mut out, &limits);

        out.push_str("### Observations\n\n");
        let obs: Vec<&Check> = r.checks.iter().filter(|c| c.kind == Kind::Observation).collect();
        check_table(&mut out, &obs);

        if !r.notes.is_empty() {
            out.push_str("### Notes\n\n");
            for n in &r.notes {
                out.push_str(&format!("- {}\n", n.replace(['\n', '\r'], " ")));
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> RunMeta {
        RunMeta {
            run_id: "deadbeef".into(),
            started_at: "2026-12-17T00:00:00Z".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel: "6.1".into(),
            msb_runtime_version: "0.8.5".into(),
            msb_sdk_version: "0.8.5".into(),
            image_family: "alpine".into(),
            image_digest: "sha256:abc".into(),
            proofs_commit: "0123456".into(),
            fixtures_mode: "controlled".into(),
            supplementary: false,
        }
    }

    fn report() -> ProofReport {
        ProofReport::new("P0-X", "Test proof", &meta())
    }

    fn exp(id: &'static str, path: Option<&'static str>, kind: Kind) -> Expected {
        Expected { id, path, kind }
    }

    /// The inventory that exactly matches what `r` recorded (test helper; leaks the ids).
    fn inv(r: &ProofReport) -> Vec<Expected> {
        r.checks
            .iter()
            .map(|c| Expected {
                id: Box::leak(c.id.clone().into_boxed_str()),
                path: c.path.clone().map(|p| &*Box::leak(p.into_boxed_str())),
                kind: c.kind,
            })
            .collect()
    }

    // ---- verdict ----

    #[test]
    fn common_fail_is_fail() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.on(Some("primary")).require("p", "p", true, "");
        r.on(None).require("c", "c", false, "");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Fail);
    }

    #[test]
    fn common_skip_is_inconclusive() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.on(Some("primary")).require("p", "p", true, "");
        r.on(None).skip("c", "c", "timeout");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Inconclusive);
    }

    #[test]
    fn no_paths_all_pass_is_pass() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).require("b", "b", true, "");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Pass);
    }

    #[test]
    fn no_paths_no_checks_is_inconclusive() {
        assert_eq!(report().verdict(&[]), Verdict::Inconclusive);
    }

    #[test]
    fn primary_satisfied_is_pass() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", true, "");
        r.on(Some("fallback")).require("f", "f", true, "");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Pass);
    }

    #[test]
    fn primary_failed_fallback_satisfied_is_fallback_verified() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", false, "");
        r.on(Some("fallback")).require("f", "f", true, "");
        assert_eq!(r.verdict(&inv(&r)), Verdict::FallbackVerified);
    }

    #[test]
    fn primary_failed_fallback_failed_is_fail() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", false, "");
        r.on(Some("fallback")).require("f", "f", false, "");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Fail);
    }

    #[test]
    fn primary_failed_fallback_skipped_is_inconclusive() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", false, "");
        r.on(Some("fallback")).skip("f", "f", "not run");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Inconclusive);
    }

    #[test]
    fn known_limit_false_does_not_change_verdict() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", false, "");
        r.on(Some("fallback")).require("f", "f", true, "");
        r.on(Some("fallback")).known_limit("k", "limit", false, "present");
        assert_eq!(r.verdict(&inv(&r)), Verdict::FallbackVerified);
    }

    #[test]
    fn observation_does_not_change_verdict_or_counts() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).observe("o1", "o", "x");
        r.on(None).observe("o2", "o", "y");
        r.on(None).observe("o3", "o", "z");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Pass);
        let md = { let e = inv(&r); render_markdown(&[(r, e)], &[]) };
        let row = md.lines().find(|l| l.starts_with("| P0-X |")).unwrap();
        let cols: Vec<&str> = row.split('|').map(str::trim).collect();
        // ["", proof, platform, verdict, passed, failed, skipped, limits, observations, ""]
        assert_eq!(cols[4], "1", "Required passed");
        assert_eq!(cols[8], "3", "Observations");
    }

    #[test]
    fn missing_expected_required_is_inconclusive() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        let e = [exp("a", None, Kind::Required), exp("x", None, Kind::Required)];
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
        assert_eq!(r.missing(&e), vec!["x".to_string()]);
    }

    #[test]
    fn missing_expected_observation_is_inconclusive() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        let e = [exp("a", None, Kind::Required), exp("o", None, Kind::Observation)];
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
        assert_eq!(r.missing(&e), vec!["o".to_string()]);
    }

    #[test]
    fn primary_pass_with_skipped_fallback_is_pass() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", true, "");
        r.on(Some("fallback")).skip("f", "f", "not needed");
        assert_eq!(r.verdict(&inv(&r)), Verdict::Pass);
    }

    #[test]
    fn primary_skipped_fallback_satisfied_is_fallback_verified() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).skip("p", "p", "timeout");
        r.on(Some("fallback")).require("f", "f", true, "");
        assert_eq!(r.verdict(&inv(&r)), Verdict::FallbackVerified);
    }

    #[test]
    fn selected_path_names_the_winner() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", true, "");
        r.on(Some("fallback")).require("f", "f", true, "");
        assert_eq!(r.selected_path(&[]), Some("primary".to_string()));

        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", false, "");
        r.on(Some("fallback")).require("f", "f", true, "");
        assert_eq!(r.selected_path(&[]), Some("fallback".to_string()));

        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("p", "p", false, "");
        r.on(Some("fallback")).require("f", "f", false, "");
        assert_eq!(r.selected_path(&[]), None);
    }

    #[test]
    fn unexpected_check_is_listed() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).require("y", "y", true, "");
        let e = [exp("a", None, Kind::Required)];
        assert_eq!(r.unexpected(&e), vec!["y".to_string()]);
        assert!(r.missing(&e).is_empty());
    }

    #[test]
    fn path_with_no_required_checks_is_not_satisfied() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.on(Some("primary")).observe("o", "o", "only an observation");
        assert_eq!(r.selected_path(&[]), None);
        assert_eq!(r.verdict(&inv(&r)), Verdict::Inconclusive);
    }

    // ---- completeness matches id, path and kind ----

    #[test]
    fn same_id_expected_on_two_paths_needs_both() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.declare_path("fallback", PathRole::Fallback);
        r.on(Some("primary")).require("same", "c", true, "");
        let e = [
            exp("same", Some("primary"), Kind::Required),
            exp("same", Some("fallback"), Kind::Required),
        ];
        assert_eq!(r.missing(&e), vec!["same".to_string()]);
        assert!(r.unexpected(&e).is_empty());
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
    }

    #[test]
    fn wrong_kind_counts_as_missing_and_unexpected() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).observe("b", "b", "recorded as observation");
        let e = [exp("a", None, Kind::Required), exp("b", None, Kind::Required)];
        assert_eq!(r.missing(&e), vec!["b".to_string()]);
        assert_eq!(r.unexpected(&e), vec!["b".to_string()]);
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
    }

    #[test]
    fn render_lists_missing_and_unexpected_checks() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).observe("b", "b", "wrong kind");
        let e = vec![exp("a", None, Kind::Required), exp("b", None, Kind::Required)];
        let md = render_markdown(&[(r, e)], &[]);
        assert!(md.contains("Missing expected checks: b"), "{md}");
        assert!(md.contains("Unexpected checks: b"), "{md}");
    }

    // ---- rendering ----

    #[test]
    fn summary_row_counts_required_only() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).require("b", "b", true, "");
        r.on(None).require("c", "c", false, "");
        r.on(None).skip("d", "d", "why");
        r.on(None).known_limit("k", "k", false, "");
        r.on(None).observe("o", "o", "");
        let md = { let e = inv(&r); render_markdown(&[(r, e)], &[]) };
        let row = md.lines().find(|l| l.starts_with("| P0-X |")).unwrap();
        let cols: Vec<&str> = row.split('|').map(str::trim).collect();
        assert_eq!(&cols[1..9], ["P0-X", "linux", "Fail", "2", "1", "1", "1", "1"]);
    }

    #[test]
    fn missing_proof_gets_a_missing_row() {
        let md = render_markdown(&[], &["P0-6".to_string()]);
        let row = md.lines().find(|l| l.starts_with("| P0-6 |")).unwrap();
        assert!(row.contains("Missing"));
    }

    #[test]
    fn cells_escape_pipes_and_newlines() {
        assert_eq!(cell("a|b\nc"), "a\\|b c");
        let mut r = report();
        r.on(None).require("id", "claim", true, "a|b\nc");
        let md = { let e = inv(&r); render_markdown(&[(r, e)], &[]) };
        assert!(md.contains("a\\|b c"));
        assert!(!md.contains("a|b"));
    }

    // ---- undeclared paths and unexpected checks (C2) ----

    #[test]
    fn required_fail_on_an_undeclared_path_is_inconclusive_and_rendered() {
        let mut r = report();
        r.on(None).require("c", "c", true, "");
        r.on(Some("primary")).require("p", "p claim", false, "it broke");
        let e = vec![exp("c", None, Kind::Required), exp("p", Some("primary"), Kind::Required)];
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
        let md = render_markdown(&[(r, e)], &[]);
        assert!(md.contains("undeclared path: primary"), "{md}");
        assert!(md.contains("| primary | p | p claim | Fail | it broke |"), "{md}");
    }

    #[test]
    fn a_fail_on_a_typod_path_next_to_a_passing_declared_path_is_inconclusive() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.on(Some("primary")).require("p", "p", true, "");
        r.on(Some("primry")).require("q", "q", false, "typo");
        let e = vec![exp("p", Some("primary"), Kind::Required), exp("q", Some("primry"), Kind::Required)];
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
        let md = render_markdown(&[(r, e)], &[]);
        assert!(md.contains("undeclared path: primry"), "{md}");
        assert!(md.contains("| primry | q | q | Fail | typo |"), "{md}");
    }

    #[test]
    fn an_observation_on_an_undeclared_path_is_inconclusive() {
        let mut r = report();
        r.on(None).require("c", "c", true, "");
        r.on(Some("ghost")).observe("o", "o", "x");
        let e = inv(&r);
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
    }

    #[test]
    fn an_expected_check_on_an_undeclared_path_is_inconclusive() {
        let mut r = report();
        r.on(None).require("c", "c", true, "");
        // The check is absent too, but the undeclared path alone must decide.
        let mut e = inv(&r);
        e.push(exp("p", Some("primary"), Kind::KnownLimit));
        r.on(Some("primary")).known_limit("p", "p", true, "");
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
        r.declare_path("primary", PathRole::Primary);
        // Declared now, but the path has no Required checks: still not a pass, for the usual reason.
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
    }

    #[test]
    fn empty_inventory_with_a_passing_check_is_inconclusive() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        assert_eq!(r.verdict(&[]), Verdict::Inconclusive);
        assert_eq!(r.verdict(&inv(&r)), Verdict::Pass);
    }

    #[test]
    fn an_unexpected_required_check_is_inconclusive_even_when_it_fails() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).require("extra", "extra", false, "boom");
        let e = vec![exp("a", None, Kind::Required)];
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
        let md = render_markdown(&[(r, e)], &[]);
        assert!(md.contains("Failed checks: extra"), "{md}");
        assert!(md.contains("| common | extra | extra | Fail | boom |"), "{md}");
    }

    #[test]
    fn an_unexpected_observation_does_not_change_the_verdict() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).observe("extra", "o", "x");
        assert_eq!(r.verdict(&[exp("a", None, Kind::Required)]), Verdict::Pass);
    }

    #[test]
    fn a_fail_next_to_a_missing_check_is_inconclusive_but_the_fail_is_shown() {
        let mut r = report();
        r.on(None).require("a", "a", false, "broken");
        let e = vec![exp("a", None, Kind::Required), exp("b", None, Kind::Required)];
        assert_eq!(r.verdict(&e), Verdict::Inconclusive);
        let md = render_markdown(&[(r, e)], &[]);
        assert!(md.contains("Failed checks: a"), "{md}");
        assert!(md.contains("Missing expected checks: b"), "{md}");
    }

    // ---- skip_kind (I5) ----

    #[test]
    fn a_skipped_known_limit_satisfies_the_inventory_and_not_the_verdict() {
        let mut r = report();
        r.on(None).require("a", "a", true, "");
        r.on(None).skip_kind(Kind::KnownLimit, "k", "limit", "could not evaluate");
        r.on(None).skip_kind(Kind::Observation, "o", "obs", "could not evaluate");
        let e = vec![
            exp("a", None, Kind::Required),
            exp("k", None, Kind::KnownLimit),
            exp("o", None, Kind::Observation),
        ];
        assert!(r.missing(&e).is_empty(), "{:?}", r.missing(&e));
        assert!(r.unexpected(&e).is_empty());
        assert_eq!(r.verdict(&e), Verdict::Pass);
        let k = r.checks.iter().find(|c| c.id == "k").unwrap();
        assert_eq!((k.kind, k.outcome), (Kind::KnownLimit, Outcome::Skipped));
    }

    #[test]
    fn skip_is_the_required_shorthand_of_skip_kind() {
        let mut a = report();
        a.on(None).skip("x", "c", "why");
        let mut b = report();
        b.on(None).skip_kind(Kind::Required, "x", "c", "why");
        assert_eq!(a.checks, b.checks);
    }

    #[test]
    fn cells_escape_backslashes() {
        assert_eq!(cell("a\\|b"), "a\\\\\\|b");
        assert_eq!(cell("C:\\x"), "C:\\\\x");
    }

    #[test]
    fn report_round_trips_json() {
        let mut r = report();
        r.declare_path("primary", PathRole::Primary);
        r.on(Some("primary")).require("p", "claim", true, "d");
        r.on(None).observe("o", "what", "detail");
        r.note("a note");
        let json = serde_json::to_string(&r).unwrap();
        let back: ProofReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
    }
}
