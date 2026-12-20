//! Load proof evidence, check it against the approval manifest, and render the campaign.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::fixtures::Fixtures;
use crate::harness::{ProofReport, Verdict, render_markdown};
use crate::proofs::{FixtureNeed, ProofDef, RunSpec};

pub struct Loaded {
    pub reports: Vec<ProofReport>,
    pub warnings: Vec<String>,
}

pub fn load_reports(dir: &Path) -> Loaded {
    let mut loaded = Loaded {
        reports: Vec::new(),
        warnings: Vec::new(),
    };
    read_directory(dir, true, &mut loaded);
    loaded
}

fn read_directory(dir: &Path, one_level_more: bool, loaded: &mut Loaded) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            loaded.warnings.push(format!(
                "cannot read report directory {} ({error})",
                dir.display()
            ));
            return;
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(error) => loaded.warnings.push(format!(
                "cannot read an entry in {} ({error})",
                dir.display()
            )),
        }
    }
    paths.sort_unstable();
    for path in paths {
        let kind = match path.symlink_metadata() {
            Ok(metadata) => metadata.file_type(),
            Err(error) => {
                loaded
                    .warnings
                    .push(format!("cannot inspect {} ({error})", path.display()));
                continue;
            }
        };
        if one_level_more && kind.is_dir() {
            read_directory(&path, false, loaded);
        } else if path.extension().is_some_and(|ext| ext == "json") {
            if !kind.is_file() {
                loaded
                    .warnings
                    .push(format!("{} is not a regular report file", path.display()));
                continue;
            }
            match fs::read(&path) {
                Ok(bytes) => match serde_json::from_slice(&bytes) {
                    Ok(report) => loaded.reports.push(report),
                    Err(error) => loaded.warnings.push(format!(
                        "invalid report JSON at {} (line {}, column {})",
                        path.display(),
                        error.line(),
                        error.column()
                    )),
                },
                Err(error) => loaded
                    .warnings
                    .push(format!("cannot read {} ({error})", path.display())),
            }
        }
    }
}

fn approval_runs(registry: &[ProofDef]) -> impl Iterator<Item = (&ProofDef, &RunSpec)> {
    registry.iter().flat_map(|def| {
        def.runs
            .iter()
            .filter(|run| run.approval)
            .map(move |run| (def, run))
    })
}

fn approval_key(report: &ProofReport) -> (&str, &str) {
    (&report.proof, &report.meta.os)
}

fn missing_reports<'a>(registry: &'a [ProofDef], loaded: &Loaded) -> Vec<(&'a str, &'a str)> {
    let present: BTreeSet<_> = loaded
        .reports
        .iter()
        .filter(|report| !report.meta.supplementary)
        .map(approval_key)
        .collect();
    approval_runs(registry)
        .filter_map(|(def, run)| (!present.contains(&(def.id, run.os))).then_some((def.id, run.os)))
        .collect()
}

pub fn completeness(registry: &[ProofDef], loaded: &Loaded, fx: &Fixtures) -> Vec<String> {
    let manifest: BTreeMap<_, _> = approval_runs(registry)
        .map(|(def, run)| ((def.id, run.os), (def, run)))
        .collect();
    let mut problems = loaded.warnings.clone();
    let mut seen: BTreeMap<_, usize> = BTreeMap::new();
    let mut meta_by_os: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut commits = BTreeSet::new();
    let mut digests: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for report in loaded
        .reports
        .iter()
        .filter(|report| !report.meta.supplementary)
    {
        let (id, os) = approval_key(report);
        let label = format!("{id} {os}");
        let count = seen.entry((id, os)).or_default();
        *count += 1;
        let Some(&(def, run)) = manifest.get(&(id, os)) else {
            problems.push(format!("{label} has no approval run in the manifest"));
            continue;
        };
        let meta = &report.meta;
        meta_by_os.entry(os).or_default().push(meta);
        digests
            .entry((os, def.image_family))
            .or_default()
            .insert(meta.image_digest.as_str());
        if meta.image_family != def.image_family {
            problems.push(format!(
                "{label} uses image family {:?}; expected {:?}",
                meta.image_family, def.image_family
            ));
        }
        if meta.proofs_commit.ends_with("-dirty") {
            problems.push(format!(
                "{label} has a dirty proofs commit ({})",
                meta.proofs_commit
            ));
        } else if meta.proofs_commit.len() != 40
            || !meta
                .proofs_commit
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            problems.push(format!(
                "{label} has an invalid proofs commit ({:?}); expected a full Git commit hash",
                meta.proofs_commit
            ));
        } else {
            commits.insert(meta.proofs_commit.as_str());
        }
        if os == "macos" && !matches!(meta.arch.as_str(), "aarch64" | "arm64") {
            problems.push(format!(
                "{label} needs Apple Silicon, got architecture {:?}",
                meta.arch
            ));
        }
        let mode = meta.fixtures_mode.as_str();
        let fixture_problem = match run.fixtures {
            FixtureNeed::Controlled if mode != "controlled" => Some("controlled fixtures"),
            FixtureNeed::AnyDeclared if !matches!(mode, "controlled" | "public") => {
                Some("declared fixtures")
            }
            _ => None,
        };
        if let Some(need) = fixture_problem {
            problems.push(format!("{label} needs {need}, got {mode:?}"));
        }

        // The verdict depends on which path is primary. Never let a report
        // supply its own fallback or promote a failed path to an optional one.
        let paths = crate::proofs::declared_paths(id);
        if paths.len() != report.paths.len()
            || !paths.iter().all(|(name, role)| {
                report
                    .paths
                    .iter()
                    .any(|(actual, kind)| actual == name && kind == role)
            })
        {
            problems.push(format!("{label} has invalid path declarations"));
        }

        let mut keys = BTreeSet::new();
        let mut duplicates = BTreeSet::new();
        for check in &report.checks {
            let key = (check.path.as_deref(), check.id.as_str());
            if !keys.insert(key) && duplicates.insert(key) {
                problems.push(format!(
                    "{label} has duplicate check {} on {}",
                    check.id,
                    check.path.as_deref().unwrap_or("the common path")
                ));
            }
        }
        let expected = (def.expected)(fx);
        for (issue, values) in [
            ("missing checks", report.missing(&expected)),
            ("unexpected checks", report.unexpected(&expected)),
            ("malformed checks", report.malformed()),
            ("undeclared paths", report.undeclared_paths(&expected)),
        ] {
            if !values.is_empty() {
                problems.push(format!("{label} has {issue}: {}", values.join(", ")));
            }
        }
    }
    for ((id, os), count) in seen {
        if count > 1 {
            problems.push(format!(
                "duplicate approval reports for {id} {os} ({count})"
            ));
        }
    }
    for (id, os) in missing_reports(registry, loaded) {
        problems.push(format!("missing report for {id} {os}"));
    }
    if commits.len() > 1 {
        problems.push("approval reports use multiple proofs commits".to_owned());
    }
    for (os, metadata) in meta_by_os {
        let first = metadata[0];
        for (field, differs) in [
            (
                "run ids",
                metadata.iter().any(|meta| meta.run_id != first.run_id),
            ),
            (
                "runtime versions",
                metadata
                    .iter()
                    .any(|meta| meta.msb_runtime_version != first.msb_runtime_version),
            ),
            (
                "SDK versions",
                metadata
                    .iter()
                    .any(|meta| meta.msb_sdk_version != first.msb_sdk_version),
            ),
        ] {
            if differs {
                problems.push(format!("{os} uses multiple {field}"));
            }
        }
    }
    for ((os, family), values) in digests {
        if values.len() > 1 {
            problems.push(format!("{os} {family} uses multiple image digests"));
        }
    }
    problems
}

fn matrix(registry: &[ProofDef], loaded: &Loaded, fx: &Fixtures) -> (String, bool) {
    let (mut approval, mut supplementary): (Vec<_>, Vec<_>) = loaded
        .reports
        .iter()
        .map(|report| {
            let expected = registry
                .iter()
                .find(|def| def.id == report.proof)
                .map_or_else(Vec::new, |def| (def.expected)(fx));
            (report.clone(), expected)
        })
        .partition(|(report, _)| !report.meta.supplementary);
    let order = |(report, _): &(ProofReport, Vec<_>)| {
        (
            registry.iter().position(|def| def.id == report.proof),
            report.meta.os != "linux",
        )
    };
    approval.sort_by_key(order);
    supplementary.sort_by_key(order);
    let missing: Vec<_> = missing_reports(registry, loaded)
        .into_iter()
        .map(|(id, os)| format!("{id} ({os})"))
        .collect();
    let problems = completeness(registry, loaded, fx);
    let passed = problems.is_empty()
        && approval_runs(registry)
            .filter(|(def, _)| def.mandatory)
            .all(|(def, run)| {
                approval
                    .iter()
                    .find(|(report, _)| approval_key(report) == (def.id, run.os))
                    .is_some_and(|(report, expected)| {
                        matches!(
                            report.verdict(expected),
                            Verdict::Pass | Verdict::FallbackVerified
                        )
                    })
            });
    let mut output = render_markdown(&approval, &missing);
    output.push_str("## Completeness\n\n");
    if problems.is_empty() {
        output.push_str("Complete.\n\n");
    } else {
        output.push_str("**Inconclusive.**\n\n");
        for problem in problems {
            output.push_str("- ");
            output.push_str(&problem.replace(['\n', '\r'], " "));
            output.push('\n');
        }
        output.push('\n');
    }
    output.push_str("## Supplementary evidence\n\n");
    if supplementary.is_empty() {
        output.push_str("No supplementary reports supplied.\n");
    } else {
        let rendered = render_markdown(&supplementary, &[]);
        for line in rendered.lines().skip(2) {
            if line.starts_with("##") {
                output.push('#');
            }
            output.push_str(line);
            output.push('\n');
        }
    }
    (output, passed)
}

pub fn run(out: &Path, run_id: &str, fx: &Fixtures) -> Result<i32> {
    if run_id.len() != 8
        || !run_id
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        bail!("a run id must be eight lowercase hexadecimal characters");
    }
    let run_dir = out.join(run_id);
    let mut loaded = load_reports(&run_dir);
    for report in loaded
        .reports
        .iter()
        .filter(|r| r.meta.os == "linux" && !r.meta.supplementary && r.meta.run_id != run_id)
    {
        loaded.warnings.push(format!(
            "{} linux belongs to run {:?}, expected {run_id}",
            report.proof, report.meta.run_id
        ));
    }
    let (results, passed) = matrix(&crate::proofs::registry(), &loaded, fx);
    let path = Path::new("docs/proofs/RESULTS.md");
    fs::create_dir_all(path.parent().expect("results have a parent directory"))?;
    fs::write(path, results).with_context(|| format!("writing {}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(if passed { 0 } else { 1 })
}

#[cfg(test)]
mod tests;
