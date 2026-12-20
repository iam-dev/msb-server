//! The fixtures a proof run is configured with.
//!
//! Controlled fixtures come from a TOML file (see `fixtures.example.toml`); `--public-fixtures` loads
//! `fixtures.public.toml` instead and labels the run "public". `validate` checks the declared hosts
//! from this machine; its decisions are made by pure functions so they can be tested offline.

// Fields are read by the proofs added in later tasks.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Fixtures {
    /// "controlled" | "public" | "none"
    pub mode: String,
    /// Stands in for an LLM provider; HTTPS on 443.
    pub provider_host: String,
    /// Another host under the same registrable domain as `provider_host`.
    pub provider_sibling_host: String,
    /// That domain with a leading dot, e.g. ".example.net".
    pub provider_suffix: String,
    /// HTTPS on 443, different registrable domain and different IPs from `provider_host`.
    pub control_host: String,
    /// An operator-run `msb-proofs receiver` reachable over public HTTPS.
    pub secret_receiver_url: Option<String>,
    /// Required with `secret_receiver_url`.
    pub secret_receiver_admin_token_file: Option<PathBuf>,
}

impl Fixtures {
    /// No fixtures declared: mode "none", empty hosts, no receiver.
    pub fn none() -> Self {
        Fixtures {
            mode: "none".to_string(),
            provider_host: String::new(),
            provider_sibling_host: String::new(),
            provider_suffix: String::new(),
            control_host: String::new(),
            secret_receiver_url: None,
            secret_receiver_admin_token_file: None,
        }
    }
}

/// What was observed about one host from this machine.
#[derive(Clone, Debug)]
pub struct HostFacts {
    /// The addresses the name resolved to, or why it did not resolve.
    pub ips: Result<BTreeSet<IpAddr>, String>,
    pub answers_443: bool,
}

/// The shape of a fixtures file. `mode` is not a key: a file is always "controlled".
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FixturesFile {
    provider_host: String,
    provider_sibling_host: String,
    provider_suffix: String,
    control_host: String,
    secret_receiver_url: Option<String>,
    secret_receiver_admin_token_file: Option<PathBuf>,
}

impl FixturesFile {
    fn into_fixtures(self, mode: &str, base: Option<&Path>) -> Fixtures {
        let token = self.secret_receiver_admin_token_file.map(|p| match base {
            Some(dir) if p.is_relative() => dir.join(p),
            _ => p,
        });
        Fixtures {
            mode: mode.to_string(),
            provider_host: self.provider_host,
            provider_sibling_host: self.provider_sibling_host,
            provider_suffix: self.provider_suffix,
            control_host: self.control_host,
            secret_receiver_url: self.secret_receiver_url,
            secret_receiver_admin_token_file: token,
        }
    }
}

/// `public`: the built-in public stand-ins, mode "public". Otherwise `path`: the file, mode
/// "controlled". Neither: `Fixtures::none()`. Both is ambiguous and an error.
pub fn load(path: Option<&Path>, public: bool) -> anyhow::Result<Fixtures> {
    use anyhow::Context;
    match (path, public) {
        (Some(_), true) => {
            anyhow::bail!("--fixtures and --public-fixtures cannot be used together")
        }
        (None, true) => {
            let file: FixturesFile = toml::from_str(include_str!("../fixtures.public.toml"))
                .context("the built-in fixtures.public.toml")?;
            Ok(file.into_fixtures("public", None))
        }
        (Some(path), false) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading fixtures file {}", path.display()))?;
            let file: FixturesFile = toml::from_str(&text)
                .with_context(|| format!("parsing fixtures file {}", path.display()))?;
            Ok(file.into_fixtures("controlled", path.parent()))
        }
        (None, false) => Ok(Fixtures::none()),
    }
}

fn is_under(host: &str, suffix: &str) -> bool {
    let (host, suffix) = (host.to_ascii_lowercase(), suffix.to_ascii_lowercase());
    host.ends_with(&suffix) || Some(host.as_str()) == suffix.strip_prefix('.')
}

/// Problems that need no network.
pub fn static_problems(fx: &Fixtures) -> Vec<String> {
    let mut p = Vec::new();
    for (name, v) in [
        ("provider_host", &fx.provider_host),
        ("provider_sibling_host", &fx.provider_sibling_host),
        ("provider_suffix", &fx.provider_suffix),
        ("control_host", &fx.control_host),
    ] {
        if v.trim().is_empty() {
            p.push(format!("{name} is empty"));
        }
    }
    if !fx.provider_suffix.is_empty() && !fx.provider_suffix.starts_with('.') {
        p.push(format!(
            "provider_suffix {:?} must start with a dot",
            fx.provider_suffix
        ));
    }
    if !fx.provider_suffix.is_empty() {
        if !fx.provider_sibling_host.is_empty()
            && !is_under(&fx.provider_sibling_host, &fx.provider_suffix)
        {
            p.push(format!(
                "provider_sibling_host {:?} does not end with provider_suffix {:?}",
                fx.provider_sibling_host, fx.provider_suffix
            ));
        }
        if !fx.provider_host.is_empty() && !is_under(&fx.provider_host, &fx.provider_suffix) {
            p.push(format!(
                "provider_host {:?} does not end with provider_suffix {:?}",
                fx.provider_host, fx.provider_suffix
            ));
        }
        if !fx.control_host.is_empty() && is_under(&fx.control_host, &fx.provider_suffix) {
            p.push(format!(
                "control_host {:?} is under provider_suffix {:?}; it must be on a different registrable domain",
                fx.control_host, fx.provider_suffix
            ));
        }
    }
    if !fx.provider_host.is_empty()
        && fx
            .provider_host
            .eq_ignore_ascii_case(&fx.provider_sibling_host)
    {
        p.push("provider_sibling_host must differ from provider_host".to_string());
    }
    if let Some(url) = &fx.secret_receiver_url {
        if !url.starts_with("https://") {
            p.push(format!(
                "secret_receiver_url {url:?} must be an https:// URL"
            ));
        }
        if fx.secret_receiver_admin_token_file.is_none() {
            p.push("secret_receiver_url needs secret_receiver_admin_token_file".to_string());
        }
    }
    p
}

/// Problems given what was observed about each host (keyed by host name).
pub fn problems_with(fx: &Fixtures, facts: &BTreeMap<String, HostFacts>) -> Vec<String> {
    let mut p = Vec::new();
    for (role, host) in [
        ("provider_host", &fx.provider_host),
        ("provider_sibling_host", &fx.provider_sibling_host),
        ("control_host", &fx.control_host),
    ] {
        match facts.get(host.as_str()) {
            None => p.push(format!("{role} {host:?} was not checked")),
            Some(f) => {
                if let Err(why) = &f.ips {
                    p.push(format!("{role} {host:?} does not resolve: {why}"));
                }
                if !f.answers_443 {
                    p.push(format!("{role} {host:?} does not answer on port 443"));
                }
            }
        }
    }
    if let (Some(Ok(a)), Some(Ok(b))) = (
        facts.get(fx.provider_host.as_str()).map(|f| &f.ips),
        facts.get(fx.control_host.as_str()).map(|f| &f.ips),
    ) {
        let shared: Vec<String> = a.intersection(b).map(|ip| ip.to_string()).collect();
        if !shared.is_empty() {
            p.push(format!(
                "provider_host and control_host share the address {}: they must not share any",
                shared.join(", ")
            ));
        }
    }
    p
}

/// From this machine: each host resolves and answers on 443, provider and control share no address,
/// the sibling lies under the suffix, and a declared receiver's admin token file is usable. Returns
/// the problems; empty means usable. Mode "none" declares nothing and has nothing to check.
pub async fn validate(fx: &Fixtures) -> Vec<String> {
    if fx.mode == "none" {
        return Vec::new();
    }
    let mut problems = static_problems(fx);
    if let Some(file) = &fx.secret_receiver_admin_token_file {
        if let Err(e) = crate::listener::read_admin_token(file) {
            problems.push(format!("secret_receiver_admin_token_file: {e:#}"));
        }
    }
    let mut facts = BTreeMap::new();
    for host in [
        &fx.provider_host,
        &fx.provider_sibling_host,
        &fx.control_host,
    ] {
        if !host.is_empty() && !facts.contains_key(host.as_str()) {
            facts.insert(host.clone(), observe_host(host).await);
        }
    }
    problems.extend(problems_with(fx, &facts));
    problems
}

async fn observe_host(host: &str) -> HostFacts {
    use crate::host::{PROBE_LIMIT, timed};
    let ips = timed("resolve", PROBE_LIMIT, async {
        let addrs = tokio::net::lookup_host((host, 443)).await?;
        Ok(addrs.map(|a| a.ip()).collect::<BTreeSet<_>>())
    })
    .await
    .map_err(|e| format!("{e:#}"))
    .and_then(|set| {
        if set.is_empty() {
            Err("no addresses".to_string())
        } else {
            Ok(set)
        }
    });
    let answers_443 = match &ips {
        Ok(set) => {
            let mut up = false;
            for ip in set {
                let connect = timed("connect", PROBE_LIMIT, async {
                    tokio::net::TcpStream::connect((*ip, 443))
                        .await
                        .map(|_| ())
                        .map_err(Into::into)
                })
                .await;
                if connect.is_ok() {
                    up = true;
                    break;
                }
            }
            up
        }
        Err(_) => false,
    };
    HostFacts { ips, answers_443 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Fixtures {
        Fixtures {
            mode: "controlled".into(),
            provider_host: "api.example.net".into(),
            provider_sibling_host: "alt.example.net".into(),
            provider_suffix: ".example.net".into(),
            control_host: "ctl.example.org".into(),
            secret_receiver_url: None,
            secret_receiver_admin_token_file: None,
        }
    }

    fn facts(ips: &[&str], up: bool) -> HostFacts {
        HostFacts {
            ips: Ok(ips.iter().map(|i| i.parse().unwrap()).collect()),
            answers_443: up,
        }
    }

    fn all_up(fx: &Fixtures) -> BTreeMap<String, HostFacts> {
        BTreeMap::from([
            (fx.provider_host.clone(), facts(&["192.0.2.1"], true)),
            (
                fx.provider_sibling_host.clone(),
                facts(&["192.0.2.2"], true),
            ),
            (fx.control_host.clone(), facts(&["198.51.100.1"], true)),
        ])
    }

    #[test]
    fn fixtures_reject_sibling_outside_suffix() {
        let mut fx = good();
        assert!(
            static_problems(&fx).is_empty(),
            "{:?}",
            static_problems(&fx)
        );
        fx.provider_sibling_host = "alt.other.net".into();
        let problems = static_problems(&fx);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("provider_sibling_host") && p.contains(".example.net")),
            "{problems:?}"
        );
    }

    #[test]
    fn fixtures_public_mode_is_labelled() {
        let fx = load(None, true).unwrap();
        assert_eq!(fx.mode, "public");
        assert_eq!(fx.provider_host, "example.com");
        assert_eq!(fx.provider_sibling_host, "www.example.com");
        assert_eq!(fx.provider_suffix, ".example.com");
        assert_eq!(fx.control_host, "one.one.one.one");
        assert!(fx.secret_receiver_url.is_none());
        assert!(static_problems(&fx).is_empty());
    }

    #[test]
    fn fixtures_none_when_no_file_and_not_public() {
        let fx = load(None, false).unwrap();
        assert_eq!(fx.mode, "none");
        assert_eq!(fx, Fixtures::none());
    }

    #[test]
    fn fixtures_file_loads_as_controlled_and_rejects_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.toml");
        std::fs::write(&path, include_str!("../fixtures.example.toml")).unwrap();
        let fx = load(Some(&path), false).unwrap();
        assert_eq!(fx.mode, "controlled");
        assert!(
            static_problems(&fx).is_empty(),
            "{:?}",
            static_problems(&fx)
        );
        std::fs::write(&path, "mode = \"public\"\n").unwrap();
        assert!(load(Some(&path), false).is_err());
        assert!(
            load(Some(&path), true).is_err(),
            "a file and --public-fixtures together is ambiguous"
        );
    }

    #[test]
    fn shared_ip_between_provider_and_control_is_a_problem() {
        let fx = good();
        let mut f = all_up(&fx);
        assert!(problems_with(&fx, &f).is_empty());
        f.insert(
            fx.control_host.clone(),
            facts(&["192.0.2.1", "198.51.100.1"], true),
        );
        let problems = problems_with(&fx, &f);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("share") && p.contains("192.0.2.1")),
            "{problems:?}"
        );
    }

    #[test]
    fn unresolved_or_silent_hosts_are_problems() {
        let fx = good();
        let mut f = all_up(&fx);
        f.insert(
            fx.provider_host.clone(),
            HostFacts {
                ips: Err("no such host".into()),
                answers_443: false,
            },
        );
        f.insert(fx.control_host.clone(), facts(&["198.51.100.1"], false));
        let problems = problems_with(&fx, &f);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("api.example.net") && p.contains("no such host")),
            "{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("ctl.example.org") && p.contains("443")),
            "{problems:?}"
        );
        f.remove(&fx.provider_sibling_host);
        assert!(
            problems_with(&fx, &f)
                .iter()
                .any(|p| p.contains("alt.example.net"))
        );
    }

    #[test]
    fn receiver_url_needs_https_and_a_token_file() {
        let mut fx = good();
        fx.secret_receiver_url = Some("http://r.example.net".into());
        let problems = static_problems(&fx);
        assert!(problems.iter().any(|p| p.contains("https")), "{problems:?}");
        assert!(
            problems
                .iter()
                .any(|p| p.contains("secret_receiver_admin_token_file")),
            "{problems:?}"
        );
    }
}
