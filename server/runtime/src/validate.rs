use crate::{LaunchConfig, Result, RuntimeError};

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
    if reference.starts_with("sha256:")
        && reference.len() == 71
        && reference[7..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Ok(reference.to_ascii_lowercase());
    }
    let parsed: oci_spec::distribution::Reference = reference
        .parse()
        .map_err(|_| RuntimeError::Invalid("invalid OCI image reference".into()))?;
    Ok(parsed.whole())
}

pub(crate) fn repository_digest(reference: &str) -> Option<&str> {
    if reference.starts_with("sha256:") {
        return Some(reference);
    }
    reference.rsplit_once('@').map(|(_, digest)| digest)
}
