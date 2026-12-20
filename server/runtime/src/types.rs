use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RuntimeError>;

#[derive(Debug, Error)]
pub enum RuntimeError {
    /// Configuration or runtime preflight failed before dispatching a create.
    #[error("sandbox creation was not dispatched: {0}")]
    BeforeCreate(Box<RuntimeError>),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Backend(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub id: String,
    pub name: String,
    pub image: Option<String>,
    /// The resolved OCI manifest digest reported by the runtime.
    pub image_digest: Option<String>,
    /// Only the presence of runtime-owned credentials, never their values.
    #[serde(default)]
    pub has_managed_bindings: bool,
    pub state: SandboxState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Running,
    Stopped,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageInfo {
    pub reference: String,
    pub digest: String,
    pub size_bytes: u64,
    pub architecture: String,
    pub used_by: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkRule {
    pub action: NetworkAction,
    pub destination: String,
    pub protocol: Option<NetworkProtocol>,
    pub port: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAction {
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MountConfig {
    pub host: PathBuf,
    pub guest: String,
    pub read_only: bool,
}

#[derive(Clone)]
pub struct GatewayConfig {
    pub port: u16,
    pub token: String,
}

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayConfig")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct SecretBinding {
    pub name: String,
    pub env: String,
    pub value: String,
    pub hosts: Vec<String>,
}

impl fmt::Debug for SecretBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretBinding")
            .field("name", &self.name)
            .field("env", &self.env)
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct LaunchConfig {
    pub name: String,
    pub image: String,
    pub cpu: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
    pub command: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub rules: Vec<NetworkRule>,
    pub gateway: Option<GatewayConfig>,
    pub secrets: Vec<SecretBinding>,
    pub mounts: Vec<MountConfig>,
}

impl Default for LaunchConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            image: String::new(),
            cpu: 1,
            memory_mib: 256,
            disk_mib: 1024,
            command: Vec::new(),
            env: BTreeMap::new(),
            rules: Vec::new(),
            gateway: None,
            secrets: Vec::new(),
            mounts: Vec::new(),
        }
    }
}

impl fmt::Debug for LaunchConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LaunchConfig")
            .field("name", &self.name)
            .field("image", &self.image)
            .field("cpu", &self.cpu)
            .field("memory_mib", &self.memory_mib)
            .field("disk_mib", &self.disk_mib)
            .field("rules", &self.rules)
            .field("gateway", &self.gateway)
            .field("secrets", &self.secrets)
            .field("mounts", &self.mounts)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub source: String,
    pub data: Vec<u8>,
}

pub type LogStream = Pin<Box<dyn Stream<Item = Result<LogEntry>> + Send>>;
pub type TerminalStream = Pin<Box<dyn Stream<Item = Result<Vec<u8>>> + Send>>;

pub struct Terminal {
    pub control: Arc<dyn TerminalControl>,
    pub output: TerminalStream,
}

#[async_trait]
pub trait TerminalControl: Send + Sync {
    async fn write(&self, data: &[u8]) -> Result<()>;
    async fn resize(&self, rows: u16, cols: u16) -> Result<()>;
    async fn close(&self) -> Result<()>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub kind: FileKind,
    pub size_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Runtime operations against a single microsandbox catalog.
#[async_trait]
pub trait Runtime: Send + Sync {
    fn version(&self) -> &str;

    /// A failed observation is an error. An empty inventory is authoritative only on success.
    async fn inventory(&self) -> Result<Vec<SandboxInfo>>;

    /// Create a persisted sandbox and start it in detached mode.
    async fn create(&self, config: &LaunchConfig) -> Result<SandboxInfo>;

    /// Start an existing sandbox. Passing no configuration preserves an external sandbox's settings.
    async fn start(&self, id: &str, config: Option<&LaunchConfig>) -> Result<SandboxInfo>;

    /// Stop and confirm a terminal VM state before returning success.
    async fn stop(&self, id: &str) -> Result<()>;
    /// Remove server-owned credentials from a confirmed stopped managed sandbox.
    async fn clear_bindings(&self, id: &str) -> Result<()>;
    /// Remove an already stopped sandbox and its persisted storage.
    async fn delete(&self, id: &str) -> Result<()>;

    async fn list_images(&self) -> Result<Vec<ImageInfo>>;
    async fn pull_image(&self, reference: &str) -> Result<ImageInfo>;
    async fn remove_image(&self, reference: &str) -> Result<()>;
    async fn prune_images(&self, keep: &[String]) -> Result<Vec<String>>;

    async fn logs(&self, id: &str, tail: usize, follow: bool) -> Result<LogStream>;
    async fn list_files(&self, id: &str, path: &str) -> Result<Vec<FileEntry>>;
    async fn read_file(&self, id: &str, path: &str) -> Result<Vec<u8>>;
    async fn write_file(&self, id: &str, path: &str, data: &[u8]) -> Result<()>;
    async fn delete_file(&self, id: &str, path: &str) -> Result<()>;

    /// Open a guest process with a PTY. Empty commands use the default shell.
    async fn terminal(
        &self,
        id: &str,
        command: &[String],
        rows: u16,
        cols: u16,
    ) -> Result<Terminal>;
}
