use crate::{LaunchConfig, Result, RuntimeError};
use oci_spec::distribution::Reference;

pub(crate) const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn guest_path(path: &str, allow_root: bool) -> Result<&str> {
    let path = if path == "/" {
        path
    } else {
        path.trim_end_matches('/')
    };
    if !path.starts_with('/')
        || path.contains('\0')
        || path.contains("//")
        || path.split('/').any(|part| matches!(part, "." | ".."))
        || (!allow_root && path == "/")
    {
        return Err(RuntimeError::Invalid("invalid absolute guest path".into()));
    }
    Ok(path)
}

pub(crate) fn file_size(size: usize) -> Result<()> {
    if size > MAX_FILE_BYTES {
        return Err(RuntimeError::Invalid(
            "file exceeds the runtime transfer limit".into(),
        ));
    }
    Ok(())
}

pub(crate) fn terminal_size(rows: u16, cols: u16) -> Result<()> {
    if rows == 0 || cols == 0 {
        return Err(RuntimeError::Invalid(
            "terminal rows and columns must be positive".into(),
        ));
    }
    Ok(())
}

pub(crate) fn resources(config: &LaunchConfig) -> Result<(u8, u32, u32)> {
    if config.name.is_empty() || config.image.is_empty() {
        return Err(RuntimeError::Invalid(
            "sandbox name and image are required".into(),
        ));
    }
    let cpus = u8::try_from(config.cpu).ok().filter(|value| *value > 0);
    let memory = u32::try_from(config.memory_mib)
        .ok()
        .filter(|value| *value > 0);
    let disk = u32::try_from(config.disk_mib)
        .ok()
        .filter(|value| *value > 0);
    let (Some(cpus), Some(memory), Some(disk)) = (cpus, memory, disk) else {
        return Err(RuntimeError::Invalid(
            "invalid runtime resource allocation".into(),
        ));
    };
    for mount in &config.mounts {
        if !mount.host.is_absolute() {
            return Err(RuntimeError::Invalid(
                "host mount must use an absolute path".into(),
            ));
        }
        guest_path(&mount.guest, false)?;
    }
    Ok((cpus, memory, disk))
}

pub(crate) fn normalize_ref(reference: &str) -> Result<String> {
    if bare_digest(reference) {
        return Ok(reference.to_ascii_lowercase());
    }
    Ok(parse_reference(reference)?.whole())
}

fn bare_digest(reference: &str) -> bool {
    reference
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn parse_reference(reference: &str) -> Result<Reference> {
    reference
        .parse()
        .map_err(|_| RuntimeError::Invalid("invalid OCI image reference".into()))
}

/// Canonical identity for comparing OCI references. A digest takes precedence over a tag.
pub fn image_reference_key(reference: &str) -> Result<String> {
    if bare_digest(reference) {
        return Ok(reference.to_ascii_lowercase());
    }
    let parsed = parse_reference(reference)?;
    let registry = parsed.registry().to_ascii_lowercase();
    let registry = if registry == "index.docker.io" {
        "docker.io"
    } else {
        registry.as_str()
    };
    let repository = parsed.repository();
    let namespace = if registry == "docker.io" && !repository.contains('/') {
        "library/"
    } else {
        ""
    };
    let name = format!("{registry}/{namespace}{repository}");
    Ok(match parsed.digest() {
        Some(digest) => format!("{name}@{}", digest.to_ascii_lowercase()),
        None => format!("{name}:{}", parsed.tag().unwrap_or("latest")),
    })
}

/// The digest pinned by a valid OCI reference or supplied as a bare SHA-256 digest.
pub fn image_reference_digest(reference: &str) -> Option<String> {
    if bare_digest(reference) {
        return Some(reference.to_ascii_lowercase());
    }
    parse_reference(reference)
        .ok()?
        .digest()
        .map(str::to_ascii_lowercase)
}

pub(crate) fn repository_digest(reference: &str) -> Option<&str> {
    if reference.starts_with("sha256:") {
        return Some(reference);
    }
    reference.rsplit_once('@').map(|(_, digest)| digest)
}
