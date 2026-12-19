//! Embeds the commit the binary was built from, so a binary copied to another host still records
//! it: `MSB_PROOFS_COMMIT` (full hash, or "unknown" without git or a repository) and
//! `MSB_PROOFS_DIRTY` ("true", "false" or "unknown").
//!
//! The dirty flag is as of the build. The build script re-runs when HEAD, the branch ref, the index
//! or this crate's sources change; an edit elsewhere in the repository that is never staged does
//! not trigger a re-run.

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn main() {
    let manifest = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    );
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=src");

    let commit = git(&manifest, &["rev-parse", "HEAD"]);
    let dirty = match &commit {
        Some(_) => match git(&manifest, &["status", "--porcelain"]) {
            Some(s) if s.is_empty() => "false",
            Some(_) => "true",
            None => "unknown",
        },
        None => "unknown",
    };
    if let Some(git_dir) = git(&manifest, &["rev-parse", "--absolute-git-dir"]) {
        let git_dir = PathBuf::from(git_dir);
        // A path that does not exist would make cargo re-run this script on every build.
        let mut watch = vec![
            git_dir.join("HEAD"),
            git_dir.join("index"),
            git_dir.join("packed-refs"),
        ];
        if let Some(head_ref) = git(&manifest, &["symbolic-ref", "-q", "HEAD"]) {
            watch.push(git_dir.join(head_ref));
        }
        for path in watch.iter().filter(|p| p.exists()) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    println!(
        "cargo:rustc-env=MSB_PROOFS_COMMIT={}",
        commit.as_deref().unwrap_or("unknown")
    );
    println!("cargo:rustc-env=MSB_PROOFS_DIRTY={dirty}");
}
