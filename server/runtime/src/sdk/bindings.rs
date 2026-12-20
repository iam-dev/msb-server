use std::collections::{BTreeMap, BTreeSet};

use microsandbox::sandbox::{HostPattern, SecretViolationAction};
use microsandbox::{SandboxConfig, SecretSource};
use serde::{Deserialize, Serialize};

use crate::{LaunchConfig, Result, RuntimeError};

pub(super) const LABEL: &str = "msb-server.binding-keys";
const GATEWAY_URL: &str = "SANDBOX_GATEWAY_URL";
const GATEWAY_TOKEN: &str = "SANDBOX_GATEWAY_TOKEN";
const OPENCODE_TOKEN: &str = "OPENCODE_GATEWAY_TOKEN";
const OPENCODE_CONFIG: &[&str] = &[
    "OPENCODE_CONFIG_CONTENT",
    "OPENCODE_DISABLE_MODELS_FETCH",
    "OPENCODE_DISABLE_PROJECT_CONFIG",
];
const RESERVED_ENV: &[&str] = &[GATEWAY_URL, GATEWAY_TOKEN, OPENCODE_TOKEN];
type Environment = BTreeMap<String, String>;
type SecretHosts = BTreeMap<String, Vec<String>>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BindingKeys {
    pub(super) gateway_env: BTreeSet<String>,
    pub(super) secret_env: BTreeSet<String>,
}

impl BindingKeys {
    pub(super) fn from_config(config: &SandboxConfig) -> Result<Self> {
        let labels = &config.spec.labels;
        if labels.get(super::MANAGED).map(String::as_str) != Some("1") {
            return Err(RuntimeError::Unavailable(
                "saved binding ownership is missing".into(),
            ));
        }
        let Some(label) = labels.get(LABEL) else {
            return Err(RuntimeError::Unavailable(
                "saved binding ownership is missing".into(),
            ));
        };
        let invalid = || RuntimeError::Unavailable("saved binding ownership is invalid".into());
        let keys: Self = serde_json::from_str(label).map_err(|_| invalid())?;
        if !keys.gateway_env.iter().all(|key| {
            RESERVED_ENV.contains(&key.as_str()) || OPENCODE_CONFIG.contains(&key.as_str())
        }) || !keys.secret_env.iter().all(|key| {
            valid_env(key)
                && !RESERVED_ENV.contains(&key.as_str())
                && !keys.gateway_env.contains(key)
        }) {
            return Err(invalid());
        }
        Ok(keys)
    }

    pub(super) fn present_in(&self, config: &SandboxConfig) -> Result<Self> {
        let gateway_env = config
            .spec
            .env
            .iter()
            .filter(|entry| self.gateway_env.contains(&entry.key))
            .map(|entry| entry.key.clone())
            .collect();
        let mut secret_env = BTreeSet::new();
        for entry in config
            .spec
            .network
            .secrets
            .iter()
            .flat_map(|secrets| &secrets.secrets)
            .filter(|entry| self.secret_env.contains(&entry.env_var))
        {
            if entry.source.as_ref().is_some_and(|source| {
                !matches!(source, SecretSource::Store { reference } if reference.starts_with("msb-managed/"))
            }) {
                return Err(RuntimeError::Unavailable("saved secret ownership is invalid".into()));
            }
            secret_env.insert(entry.env_var.clone());
        }
        Ok(Self {
            gateway_env,
            secret_env,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.gateway_env.is_empty() && self.secret_env.is_empty()
    }
}

pub(super) fn binding_env(launch: &LaunchConfig) -> Result<(Environment, BTreeSet<String>)> {
    let mut env = launch.env.clone();
    if env.contains_key(GATEWAY_URL) || env.contains_key(GATEWAY_TOKEN) {
        return Err(RuntimeError::Invalid(
            "gateway environment is reserved".into(),
        ));
    }

    let mut keys = BTreeSet::new();
    if let Some(opencode) = env.get(OPENCODE_TOKEN) {
        if !launch
            .gateway
            .as_ref()
            .is_some_and(|gateway| gateway.token == *opencode)
        {
            return Err(RuntimeError::Invalid(
                "invalid OpenCode gateway environment".into(),
            ));
        }
        keys.insert(OPENCODE_TOKEN.to_owned());
        keys.extend(
            OPENCODE_CONFIG
                .iter()
                .filter(|key| env.contains_key(**key))
                .map(|key| (*key).to_owned()),
        );
    }
    if let Some(gateway) = &launch.gateway {
        if gateway.token.is_empty() {
            return Err(RuntimeError::Invalid(
                "gateway session token is missing".into(),
            ));
        }
        env.insert(
            GATEWAY_URL.into(),
            format!("http://host.microsandbox.internal:{}/v1", gateway.port),
        );
        env.insert(GATEWAY_TOKEN.into(), gateway.token.clone());
        keys.extend([GATEWAY_URL.to_owned(), GATEWAY_TOKEN.to_owned()]);
    }
    Ok((env, keys))
}

pub(super) fn secret_hosts(launch: &LaunchConfig, env: &Environment) -> Result<SecretHosts> {
    let mut allowed = BTreeMap::new();
    for secret in &launch.secrets {
        if secret.value.is_empty() || secret.value.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(RuntimeError::Invalid(
                "secret value cannot be used in an authorization header".into(),
            ));
        }
        if secret.hosts.is_empty() || !secret.hosts.iter().all(|host| exact_domain(host)) {
            return Err(RuntimeError::Invalid(
                "secret destinations must be exact DNS names".into(),
            ));
        }
        if !valid_env(&secret.env)
            || secret.env.starts_with("MSB_")
            || env.contains_key(&secret.env)
            || RESERVED_ENV.contains(&secret.env.as_str())
            || allowed.contains_key(&secret.env)
        {
            return Err(RuntimeError::Invalid(
                "secret environment conflicts with launch environment".into(),
            ));
        }
        allowed.insert(
            secret.env.clone(),
            secret
                .hosts
                .iter()
                .map(|host| host.to_ascii_lowercase())
                .collect(),
        );
    }
    Ok(allowed)
}

fn exact_domain(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_env(key: &str) -> bool {
    key.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub(super) fn check_effective_bindings(
    config: &SandboxConfig,
    launch: &LaunchConfig,
    env: &Environment,
    hosts: &SecretHosts,
    bindings: &BindingKeys,
    encoded_keys: &str,
) -> Result<()> {
    let spec = &config.spec;
    let conflict =
        || RuntimeError::Unavailable("microsandbox settings conflict with managed bindings".into());
    if spec.labels.get(super::MANAGED).map(String::as_str) != Some("1")
        || spec.labels.get(LABEL).map(String::as_str) != Some(encoded_keys)
    {
        return Err(conflict());
    }
    for key in RESERVED_ENV
        .iter()
        .copied()
        .chain(bindings.gateway_env.iter().map(String::as_str))
    {
        let expected = bindings
            .gateway_env
            .contains(key)
            .then(|| env.get(key))
            .flatten();
        let mut effective = spec.env.iter().filter(|entry| entry.key == key);
        if effective.next().map(|entry| &entry.value) != expected || effective.next().is_some() {
            return Err(conflict());
        }
    }
    let network = &spec.network;
    let secrets = network.secrets.as_ref();
    let effective = secrets
        .map(|secrets| secrets.secrets.as_slice())
        .unwrap_or_default();
    if effective.len() != launch.secrets.len() {
        return Err(conflict());
    }
    if effective.is_empty() {
        return Ok(());
    }
    let values: BTreeSet<_> = launch
        .secrets
        .iter()
        .map(|secret| secret.value.as_str())
        .collect();
    let tls_valid = network.tls.as_ref().is_some_and(|tls| {
        tls.enabled
            && tls.verify_upstream
            && tls.block_quic_on_intercept
            && tls.intercepted_ports == [443]
            && tls.bypass.is_empty()
            && tls.upstream_ca_cert.is_empty()
            && tls.scoped_upstream_ca_cert.is_empty()
            && tls.scoped_verify_upstream.is_empty()
            && tls.intercept_ca.cert_path.is_none()
            && tls.intercept_ca.key_path.is_none()
    });
    if !tls_valid
        || secrets.is_some_and(|secrets| {
            secrets.violation_action != SecretViolationAction::BlockAndLog
                || secrets
                    .passthrough_hosts
                    .as_ref()
                    .is_some_and(|hosts| !hosts.is_empty())
        })
    {
        return Err(conflict());
    }
    for secret in &launch.secrets {
        let expected_hosts = hosts[&secret.env].iter().cloned().map(HostPattern::Exact);
        let Some(entry) = effective.iter().find(|entry| entry.env_var == secret.env) else {
            return Err(conflict());
        };
        if spec.env.iter().any(|entry| entry.key == secret.env)
            || entry.value.as_str() != secret.value
            || values.contains(entry.placeholder.as_str())
            || entry.source.is_some()
            || !entry.require_tls_identity
            || !entry.allowed_hosts.iter().cloned().eq(expected_hosts)
            || !entry.passthrough_hosts.is_empty()
            || entry.violation_action != Some(SecretViolationAction::BlockAndLog)
            || !entry.substitution.headers
            || entry.substitution.header_fields != ["authorization"]
            || entry.substitution.query
            || entry.substitution.body
        {
            return Err(conflict());
        }
    }
    Ok(())
}
