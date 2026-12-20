use anyhow::{Result, anyhow};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};

pub(crate) fn validate_username(value: &str) -> Result<(), &'static str> {
    if !(1..=64).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("Username must be 1–64 letters, digits, periods, underscores, or hyphens");
    }
    Ok(())
}

pub(crate) fn validate_password(value: &str) -> Result<(), &'static str> {
    if !(12..=1024).contains(&value.len()) {
        return Err("Password must be 12–1024 bytes");
    }
    Ok(())
}

pub(crate) fn hash(value: &str) -> Result<String> {
    let salt =
        SaltString::encode_b64(&rand::random::<[u8; 16]>()).map_err(|error| anyhow!(error))?;
    Ok(Argon2::default()
        .hash_password(value.as_bytes(), &salt)
        .map_err(|error| anyhow!(error))?
        .to_string())
}

pub(crate) fn verify(value: &str, encoded: &str) -> bool {
    PasswordHash::new(encoded).is_ok_and(|hash| {
        hash.algorithm.as_str() == "argon2id"
            && Argon2::default()
                .verify_password(value.as_bytes(), &hash)
                .is_ok()
    })
}
