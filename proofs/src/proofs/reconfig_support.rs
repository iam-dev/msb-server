use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use tokio::io::AsyncReadExt;

use crate::harness::{Expected, ProofReport};
use crate::host::{LIFECYCLE_LIMIT, timed};

pub(super) fn fill_skips(report: &mut ProofReport, inventory: &[Expected], why: &str) {
    for entry in inventory {
        if !report
            .checks
            .iter()
            .any(|c| c.id == entry.id && c.path.as_deref() == entry.path && c.kind == entry.kind)
        {
            report
                .on(entry.path)
                .skip_kind(entry.kind, entry.id, entry.id, why);
        }
    }
}

pub(super) fn random_value() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

pub(super) fn contains(bytes: &[u8], value: &[u8]) -> bool {
    !value.is_empty() && bytes.windows(value.len()).any(|window| window == value)
}

/// Return the regular files containing an exact byte sequence. Never follow symlinks,
/// open special files, or export any contents. Only disappearing files can be ignored.
pub(super) async fn search_home(home: &Path, value: &str) -> Result<Vec<PathBuf>> {
    timed("search proof home", LIFECYCLE_LIMIT, async {
        let mut pending = vec![home.to_owned()];
        let mut found = Vec::new();
        while let Some(path) = pending.pop() {
            let metadata = match tokio::fs::symlink_metadata(&path).await {
                Ok(metadata) => metadata,
                Err(e) if e.kind() == ErrorKind::NotFound && path != home => continue,
                Err(e) => return Err(e.into()),
            };
            if metadata.is_dir() {
                let mut entries = tokio::fs::read_dir(&path).await?;
                while let Some(entry) = entries.next_entry().await? {
                    pending.push(entry.path());
                }
            } else if metadata.is_file() {
                let mut file = match tokio::fs::File::open(&path).await {
                    Ok(file) => file,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                if read_contains(&mut file, value.as_bytes()).await? {
                    found.push(path.strip_prefix(home)?.to_owned());
                }
            }
        }
        found.sort();
        Ok(found)
    })
    .await
}

async fn read_contains(file: &mut tokio::fs::File, value: &[u8]) -> Result<bool> {
    let overlap = value
        .len()
        .checked_sub(1)
        .ok_or_else(|| anyhow!("empty search value"))?;
    const ZEROES: [u8; 128 * 1024] = [0; 128 * 1024];
    let mut buffer = vec![0; ZEROES.len() + overlap];
    let may_skip_zeroes = !value.contains(&0);
    let mut carried = 0;
    loop {
        let read = file.read(&mut buffer[carried..]).await?;
        if read == 0 {
            return Ok(false);
        }
        let end = carried + read;
        // VM disk images are sparse. A hole cannot contain or continue a nonzero value.
        if may_skip_zeroes && buffer[carried..end] == ZEROES[..read] {
            carried = 0;
            continue;
        }
        if contains(&buffer[..end], value) {
            return Ok(true);
        }
        carried = end.min(overlap);
        buffer.copy_within(end - carried..end, 0);
    }
}

/// Hidden launchers may create only the proof's own sandbox under its designated home.
pub(super) fn validate_child_home(home: &Path, name: &str, proof: &str) -> Result<()> {
    let prefix = format!("proof-{}-", proof.to_ascii_lowercase());
    let run = name
        .strip_prefix(&prefix)
        .and_then(|s| s.split_once('-'))
        .map(|(run, _)| run);
    let Some(run) = run.filter(|_| crate::host::is_proof_name(name)) else {
        anyhow::bail!("launcher requires its own proof sandbox name");
    };
    let expected = crate::host::proof_homes_root().join(format!("{prefix}{run}-home"));
    anyhow::ensure!(
        home == expected,
        "launcher home does not match the proof sandbox"
    );
    if let Ok(metadata) = std::fs::symlink_metadata(home) {
        anyhow::ensure!(metadata.is_dir(), "launcher home must be a real directory");
    }
    Ok(())
}
