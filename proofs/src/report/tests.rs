use super::*;
use crate::harness::{Expected, Kind, RunMeta};

fn proof(id: &'static str, image_family: &'static str, runs: &'static [RunSpec]) -> ProofDef {
    ProofDef {
        id,
        title: id,
        mandatory: true,
        image_family,
        runs,
        expected: |_| {
            vec![Expected {
                id: "live-check",
                path: None,
                kind: Kind::Required,
            }]
        },
        run: |_| unreachable!("report generation must never start a sandbox"),
    }
}

const CONTROLLED: RunSpec = RunSpec {
    os: "linux",
    approval: true,
    fixtures: FixtureNeed::Controlled,
};
const UNUSED: RunSpec = RunSpec {
    os: "linux",
    approval: true,
    fixtures: FixtureNeed::NotUsed,
};
const MAC: RunSpec = RunSpec {
    os: "macos",
    approval: true,
    fixtures: FixtureNeed::NotUsed,
};
const SUPPLEMENTARY_MAC: RunSpec = RunSpec {
    os: "macos",
    approval: false,
    fixtures: FixtureNeed::AnyDeclared,
};

fn manifest() -> Vec<ProofDef> {
    vec![
        proof("P0-1", "alpine", &[CONTROLLED, SUPPLEMENTARY_MAC]),
        proof("P0-3", "alpine", &[CONTROLLED]),
        proof("P0-4", "alpine", &[CONTROLLED]),
        proof("P0-10", "alpine", &[UNUSED, MAC]),
        proof("P1-7", "node", &[UNUSED]),
    ]
}

fn campaign() -> Loaded {
    let mut reports = Vec::new();
    for def in manifest() {
        for run in def.runs.iter().filter(|run| run.approval) {
            let mut report = ProofReport::new(
                def.id,
                def.title,
                &RunMeta {
                    run_id: if run.os == "linux" {
                        "a1000001"
                    } else {
                        "b2000002"
                    }
                    .to_owned(),
                    started_at: "2026-12-17T17:00:00Z".to_owned(),
                    os: run.os.to_owned(),
                    arch: if run.os == "linux" {
                        "x86_64"
                    } else {
                        "aarch64"
                    }
                    .to_owned(),
                    kernel: "kernel-version".to_owned(),
                    msb_runtime_version: "0.8.5".to_owned(),
                    msb_sdk_version: "0.8.5".to_owned(),
                    image_family: def.image_family.to_owned(),
                    image_digest: if def.image_family == "node" {
                        "sha256:node"
                    } else {
                        "sha256:alpine"
                    }
                    .to_owned(),
                    proofs_commit: "abcdef0123456789abcdef0123456789abcdef01".to_owned(),
                    fixtures_mode: if matches!(run.fixtures, FixtureNeed::Controlled) {
                        "controlled"
                    } else {
                        "none"
                    }
                    .to_owned(),
                    supplementary: false,
                },
            );
            report
                .on(None)
                .require("live-check", "live check passed", true, "peer replied");
            reports.push(report);
        }
    }
    Loaded {
        reports,
        warnings: Vec::new(),
    }
}

fn problems(loaded: &Loaded) -> Vec<String> {
    completeness(&manifest(), loaded, &Fixtures::none())
}

#[test]
fn bad_json_file_is_a_warning_not_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let mac = dir.path().join("mac");
    fs::create_dir(&mac).unwrap();
    fs::write(mac.join("broken.json"), "not a report").unwrap();
    fs::write(dir.path().join("README.txt"), "not a report either").unwrap();
    let valid = campaign().reports.remove(0);
    fs::write(mac.join("valid.json"), serde_json::to_vec(&valid).unwrap()).unwrap();
    let nested = mac.join("nested");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("ignored.json"), "not a report").unwrap();

    let loaded = load_reports(dir.path());
    assert_eq!(loaded.reports, vec![valid]);
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("mac/broken.json"));
}

#[test]
fn missing_proof_report_is_a_completeness_problem() {
    let mut loaded = campaign();
    loaded.reports.retain(|report| report.proof != "P0-3");
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("missing report for P0-3 linux"))
    );
}

#[test]
fn missing_mac_report_for_p0_10_is_a_problem() {
    let mut loaded = campaign();
    loaded.reports.retain(|report| report.meta.os != "macos");
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("missing report for P0-10 macos"))
    );
}

#[test]
fn missing_required_check_is_a_completeness_problem() {
    let mut loaded = campaign();
    loaded.reports[0].checks.clear();
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("missing checks: live-check"))
    );
}

#[test]
fn mixed_digests_within_a_family_is_a_problem() {
    let mut loaded = campaign();
    loaded.reports[0].meta.image_digest = "sha256:other-alpine".to_owned();
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("linux alpine uses multiple image digests"))
    );
}

#[test]
fn different_families_may_differ() {
    let mut loaded = campaign();
    loaded
        .reports
        .iter_mut()
        .find(|r| r.proof == "P1-7")
        .unwrap()
        .meta
        .image_digest = "sha256:third-digest".to_owned();
    assert_eq!(problems(&loaded), Vec::<String>::new());
}

#[test]
fn public_fixtures_where_controlled_is_needed_is_a_problem() {
    let mut loaded = campaign();
    loaded
        .reports
        .iter_mut()
        .find(|r| r.proof == "P0-4")
        .unwrap()
        .meta
        .fixtures_mode = "public".to_owned();
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("P0-4 linux needs controlled fixtures"))
    );
}

#[test]
fn no_fixtures_is_fine_where_not_used() {
    let loaded = campaign();
    let p0_10 = loaded.reports.iter().filter(|r| r.proof == "P0-10");
    assert!(p0_10.clone().all(|r| r.meta.fixtures_mode == "none"));
    assert!(problems(&loaded).is_empty());
}

#[test]
fn supplementary_reports_are_not_judged() {
    let mut loaded = campaign();
    let mut supplementary = loaded.reports[0].clone();
    supplementary.meta.supplementary = true;
    supplementary.meta.os = "macos".to_owned();
    supplementary.meta.arch = "x86_64".to_owned();
    supplementary.meta.fixtures_mode = "public".to_owned();
    supplementary.meta.proofs_commit = "dirty-dirty".to_owned();
    supplementary.checks.clear();
    loaded.reports.push(supplementary);
    assert!(problems(&loaded).is_empty());
    let (rendered, approved) = matrix(&manifest(), &loaded, &Fixtures::none());
    assert!(approved);
    let (approval, supplementary) = rendered.split_once("## Supplementary evidence").unwrap();
    assert!(!approval.contains("| P0-1 | macos |"));
    assert!(supplementary.contains("| P0-1 | macos | Inconclusive |"));
}

#[test]
fn duplicate_report_is_a_problem() {
    let mut loaded = campaign();
    loaded.reports.push(loaded.reports[0].clone());
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("duplicate approval reports for P0-1 linux"))
    );
    assert!(!matrix(&manifest(), &loaded, &Fixtures::none()).1);
}

#[test]
fn duplicate_check_id_is_a_problem() {
    let mut loaded = campaign();
    let report = &mut loaded.reports[0];
    report.checks.push(report.checks[0].clone());
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("duplicate check live-check"))
    );
}

#[test]
fn dirty_commit_is_a_problem() {
    let mut loaded = campaign();
    loaded
        .reports
        .iter_mut()
        .filter(|r| r.meta.os == "linux")
        .for_each(|r| r.meta.proofs_commit.push_str("-dirty"));
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("dirty proofs commit"))
    );
    assert!(!matrix(&manifest(), &loaded, &Fixtures::none()).1);
}

#[test]
fn different_linux_and_mac_revisions_cannot_approve_the_campaign() {
    let mut loaded = campaign();
    for report in loaded.reports.iter_mut().filter(|r| r.meta.os == "macos") {
        report.meta.proofs_commit = "0123456789abcdef0123456789abcdef01234567".to_owned();
    }
    let (rendered, approved) = matrix(&manifest(), &loaded, &Fixtures::none());
    assert!(!approved);
    assert!(rendered.contains("approval reports use multiple proofs commits"));
}

#[test]
fn unverified_proofs_revisions_cannot_approve_the_campaign() {
    for revision in [
        "",
        "unknown",
        "abcdef01",
        "g123456789abcdef0123456789abcdef01234567",
    ] {
        let mut loaded = campaign();
        for report in &mut loaded.reports {
            report.meta.proofs_commit = revision.to_owned();
        }
        let (rendered, approved) = matrix(&manifest(), &loaded, &Fixtures::none());
        assert!(!approved, "approved revision {revision:?}");
        assert!(rendered.contains("invalid proofs commit"));
    }
}

#[test]
fn intel_mac_evidence_cannot_approve_the_campaign() {
    let mut loaded = campaign();
    for report in loaded.reports.iter_mut().filter(|r| r.meta.os == "macos") {
        report.meta.arch = "x86_64".to_owned();
    }
    let (rendered, approved) = matrix(&manifest(), &loaded, &Fixtures::none());
    assert!(!approved);
    assert!(rendered.contains("P0-10 macos needs Apple Silicon"));
}

#[test]
fn mac_approval_accepts_arm64_architecture_label() {
    let mut loaded = campaign();
    for report in loaded.reports.iter_mut().filter(|r| r.meta.os == "macos") {
        report.meta.arch = "arm64".to_owned();
    }
    assert!(matrix(&manifest(), &loaded, &Fixtures::none()).1);
}

#[test]
fn complete_clean_run_has_no_problems() {
    let loaded = campaign();
    assert!(problems(&loaded).is_empty());
    assert!(matrix(&manifest(), &loaded, &Fixtures::none()).1);
}

#[test]
fn a_skipped_mandatory_run_cannot_approve_the_campaign() {
    let mut loaded = campaign();
    let report = &mut loaded.reports[0];
    report.checks.clear();
    report
        .on(None)
        .skip("live-check", "live check passed", "KVM unavailable");
    assert!(problems(&loaded).is_empty());
    assert!(!matrix(&manifest(), &loaded, &Fixtures::none()).1);
}

#[test]
fn unfamiliar_approval_report_is_a_completeness_problem() {
    let mut loaded = campaign();
    loaded.reports[0].meta.os = "other".to_owned();
    assert!(
        problems(&loaded)
            .iter()
            .any(|problem| problem.contains("no approval run in the manifest"))
    );
}

#[test]
fn rejects_invented_or_reassigned_approval_paths() {
    use crate::harness::PathRole::{Fallback, Primary};

    let mut loaded = campaign();
    loaded.reports[0].paths.push(("invented".into(), Fallback));
    assert!(
        problems(&loaded)
            .iter()
            .any(|issue| issue.contains("path declarations"))
    );

    let mut registry = manifest();
    registry[0].id = "P2-9";
    loaded.reports[0].proof = "P2-9".into();
    let canonical = vec![
        ("default-level".into(), Primary),
        ("debug-level".into(), Fallback),
    ];
    loaded.reports[0].paths = canonical.clone();
    assert!(completeness(&registry, &loaded, &Fixtures::none()).is_empty());
    for invalid in [
        vec![canonical[0].clone(), canonical[0].clone()],
        vec![
            ("default-level".into(), Fallback),
            ("debug-level".into(), Primary),
        ],
        vec![canonical[0].clone()],
    ] {
        loaded.reports[0].paths = invalid;
        assert!(
            completeness(&registry, &loaded, &Fixtures::none())
                .iter()
                .any(|issue| issue.contains("path declarations"))
        );
    }
}
