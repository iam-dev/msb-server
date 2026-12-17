//! The fixtures a proof run is configured with.
//!
//! Only the type lives here for now: loading, validation and the example files are added with the
//! listener and probe work.

// Fields are read by the proofs added in later tasks.
#![allow(dead_code)]

use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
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
