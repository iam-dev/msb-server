use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{StreamExt, stream};
use microsandbox::config::RegistryOptions;
use microsandbox::sandbox::exec::{ExecOptions, ExecSink, StdinMode};
use microsandbox::sandbox::fs::FsEntryKind;
use microsandbox::sandbox::{
    DeploymentProfile, LogOptions, LogSource, RootfsSource, SandboxRecord, SandboxStatus,
};
use microsandbox::{
    Context, ExecControl, ExecEvent, Image, ImageHandle, LocalContext, MicrosandboxError,
    NetworkPolicy, Sandbox, SandboxConfig, SandboxListBuilder,
};
use microsandbox_image::{
    GlobalCache, ImageError, Platform, PullOptions, PullPolicy, Reference, Registry,
};
use oci_client::errors::{OciDistributionError, OciErrorCode};
use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::validate::{
    file_size, guest_path, normalize_ref, repository_digest, resources, terminal_size,
};
use crate::*;

mod bindings;

use bindings::{BindingKeys, binding_env, check_effective_bindings, secret_hosts};

const STOP_TIMEOUT: Duration = Duration::from_secs(30);
const GUEST_START_TIMEOUT: Duration = Duration::from_secs(30);
const SDK_VERSION: &str = "0.8.5";
const CONNECTION_LIMIT: usize = 1024;
const MANAGED: &str = "msb-server.managed";
const DECLARED_ENV: &str = "msb-server.env-keys";
const DECLARED_COMMAND: &str = "msb-server.command";
const DNS_PORT: u16 = 53;

/// Adapter for the local microsandbox 0.8.5 catalog.
pub struct MicrosandboxRuntime {
    local: LocalContext,
    context: Arc<dyn Context>,
    image_operations: Mutex<()>,
    lifecycle: Mutex<BTreeMap<String, Weak<Mutex<()>>>>,
    local_mode: bool,
}

impl MicrosandboxRuntime {
    /// Use the operator's catalog in local mode, or the supplied isolated home in server mode.
    pub fn new(home: Option<PathBuf>) -> Result<Self> {
        let local_mode = home.is_none();
        let builder = LocalContext::builder();
        let local = match home {
            Some(home) => {
                let home = std::path::absolute(home)
                    .map_err(|_| RuntimeError::Invalid("invalid microsandbox home".into()))?;
                let local = builder
                    .home(&home)
                    .config_path(home.join("config.json"))
                    .deployment_profile(DeploymentProfile::SingleTenant)
                    .build()
                    .map_err(|error| sdk_error("open isolated catalog", error))?;
                check_home(&home, &local)?;
                local
            }
            None => builder
                .build()
                .map_err(|error| sdk_error("open local catalog", error))?,
        };
        let context = Arc::new(local.clone());
        Ok(Self {
            local,
            context,
            image_operations: Mutex::new(()),
            lifecycle: Mutex::new(BTreeMap::new()),
            local_mode,
        })
    }

    async fn lock_sandbox(&self, name: &str) -> OwnedMutexGuard<()> {
        let lock = {
            let mut lifecycle = self.lifecycle.lock().await;
            lifecycle.retain(|_, lock| lock.strong_count() > 0);
            let lock = lifecycle.entry(name.to_owned()).or_default();
            lock.upgrade().unwrap_or_else(|| {
                let active = Arc::new(Mutex::new(()));
                *lock = Arc::downgrade(&active);
                active
            })
        };
        lock.lock_owned().await
    }

    fn verify_launch_runtime(&self) -> Result<()> {
        use microsandbox::setup::{resolve_runtime, resolve_runtime_version};
        let runtime = resolve_runtime(self.local.config())
            .map_err(|error| sdk_error("find launch runtime", error))?;
        let version = resolve_runtime_version(runtime.msb_path)
            .map_err(|error| sdk_error("verify launch runtime version", error))?;
        if version.is_none_or(|version| version.to_string() != SDK_VERSION) {
            return Err(RuntimeError::Unavailable(format!(
                "sandbox launches require microsandbox {SDK_VERSION}"
            )));
        }
        Ok(())
    }

    async fn start_command(&self, record: &SandboxRecord, command: &[String]) -> Result<()> {
        let Some((program, args)) = command.split_first() else {
            return Ok(());
        };
        let config = active_config(record)?;
        let options = ExecOptions {
            args: args.to_vec(),
            ..Default::default()
        };
        let mut handle = self
            .context
            .sandbox_ops()
            .exec_stream(
                self.context.clone(),
                record.name(),
                &config,
                program.clone(),
                options,
            )
            .await
            .map_err(|error| sdk_error("start guest workload", error))?;
        wait_for_exec_start(&mut handle, "guest workload").await?;
        // Drain output to release guest backpressure. The SDK keeps the output in
        // the sandbox's own log store, without retaining a host buffer here.
        tokio::spawn(async move { while handle.recv().await.is_some() {} });
        Ok(())
    }

    async fn records(&self) -> Result<Vec<SandboxRecord>> {
        let mut records = Vec::new();
        let mut cursor = None::<String>;
        let mut seen = BTreeSet::new();
        loop {
            let mut query = SandboxListBuilder::default().limit(100);
            if let Some(cursor) = cursor {
                query = query.cursor(cursor);
            }
            let page = self
                .context
                .sandbox_ops()
                .list(self.context.clone(), query)
                .await
                .map_err(|error| sdk_error("list sandboxes", error))?;
            records.extend(page.sandboxes);
            match page.next_cursor {
                Some(next) if seen.insert(next.clone()) => cursor = Some(next),
                Some(_) => {
                    return Err(RuntimeError::Unavailable(
                        "runtime repeated its inventory cursor".into(),
                    ));
                }
                None => return Ok(records),
            }
        }
    }

    async fn record(&self, selector: &str) -> Result<SandboxRecord> {
        if selector.starts_with("local:") {
            return self
                .records()
                .await?
                .into_iter()
                .find(|record| record.id().as_str() == selector)
                .ok_or_else(|| RuntimeError::NotFound("sandbox not found".into()));
        }
        self.context
            .sandbox_ops()
            .get(self.context.clone(), selector)
            .await
            .map_err(|error| sdk_error("find sandbox", error))
    }

    async fn running(&self, selector: &str) -> Result<SandboxRecord> {
        let record = self.record(selector).await?;
        if record.status_snapshot() != SandboxStatus::Running {
            return Err(RuntimeError::Conflict("sandbox is not running".into()));
        }
        Ok(record)
    }

    async fn launch_config(&self, launch: &LaunchConfig) -> Result<SandboxConfig> {
        resources(launch)?;
        if launch.gateway.is_some() {
            return Err(RuntimeError::Unsupported(
                "runtime gateway isolation is awaiting P0-1 and P0-3 verification".into(),
            ));
        }
        if !launch.secrets.is_empty() {
            return Err(RuntimeError::Unsupported(
                "runtime secret binding and cleanup are awaiting P0-5 verification".into(),
            ));
        }
        if !self.local_mode && !launch.mounts.is_empty() {
            return Err(RuntimeError::Unsupported(
                "host folder mounts require local mode".into(),
            ));
        }
        self.build_sdk_config(launch).await
    }

    async fn build_sdk_config(&self, launch: &LaunchConfig) -> Result<SandboxConfig> {
        let (cpus, memory, disk) = resources(launch)?;
        let reference = normalize_ref(&launch.image)?;
        if reference.starts_with("sha256:") {
            return Err(RuntimeError::Invalid(
                "an OCI digest requires its repository name".into(),
            ));
        }
        let policy = compile_policy(
            &launch.rules,
            launch.gateway.as_ref().map(|gateway| gateway.port),
        )?;
        let (env, gateway_keys) = binding_env(launch)?;
        let hosts = secret_hosts(launch, &env)?;
        let bindings = BindingKeys {
            gateway_env: gateway_keys,
            secret_env: hosts.keys().cloned().collect(),
        };
        let binding_keys = encode(&bindings)?;
        let declared_env = encode(&env.keys().collect::<Vec<_>>())?;
        let declared_command = encode(&launch.command)?;
        let mut builder = Sandbox::ctx(&self.local)
            .builder(&launch.name)
            .image(reference)
            .cpus(cpus)
            .memory(memory)
            .root_disk(disk)
            .deployment_profile(DeploymentProfile::SingleTenant)
            .ephemeral(false)
            .network(|network| {
                network
                    .enabled(true)
                    .policy(policy.clone())
                    .strict(true)
                    .dns(|dns| dns.rebind_protection(true))
                    .trust_host_cas(false)
                    .max_tcp_connections(CONNECTION_LIMIT)
                    .max_udp_connections(CONNECTION_LIMIT)
            })
            .envs(env.clone())
            .label(MANAGED, "1")
            .label(DECLARED_ENV, &declared_env)
            .label(bindings::LABEL, &binding_keys)
            .label(DECLARED_COMMAND, &declared_command);
        for secret in &launch.secrets {
            builder = builder.secret(|entry| {
                let mut entry = entry
                    .env(&secret.env)
                    .value(&secret.value)
                    .require_tls_identity(true)
                    .substitute_in_header_fields(["authorization"])
                    .substitute_in_body(false)
                    .substitute_in_query(false)
                    .violation_action(microsandbox::sandbox::SecretViolationAction::BlockAndLog);
                for host in &hosts[&secret.env] {
                    entry = entry.allow(host);
                }
                entry
            });
        }
        if !launch.command.is_empty() {
            builder = builder
                .entrypoint(launch.command.clone())
                .cmd(Vec::<String>::new());
        }
        for mount in &launch.mounts {
            builder = builder.volume(&mount.guest, |builder| {
                let builder = builder.bind(&mount.host);
                if mount.read_only {
                    builder.readonly()
                } else {
                    builder
                }
            });
        }
        let config = builder
            .build()
            .await
            .map_err(|error| sdk_error("validate launch", error))?;
        let network = &config.spec.network;
        let matches_policy = serde_json::to_value(&network.policy).map_err(|_| {
            RuntimeError::Backend("stored network policy could not be encoded".into())
        })? == serde_json::to_value(Some(policy)).map_err(|_| {
            RuntimeError::Backend("compiled network policy could not be encoded".into())
        })?;
        let conflicts = [
            (!network.enabled, "network disabled"),
            (!network.strict, "relaxed network policy"),
            (!network.ports.is_empty(), "published ports"),
            (
                network
                    .interface
                    .as_ref()
                    .is_some_and(|interface| *interface != Default::default()),
                "interface override",
            ),
            (network.outbound_proxy.is_some(), "outbound proxy"),
            (network.trust_host_cas, "host CA trust"),
            (
                network
                    .dns
                    .as_ref()
                    .is_some_and(|dns| !dns.rebind_protection),
                "disabled DNS rebinding protection",
            ),
            (
                network.max_tcp_connections != Some(CONNECTION_LIMIT),
                "TCP connection limit",
            ),
            (
                network.max_udp_connections != Some(CONNECTION_LIMIT),
                "UDP connection limit",
            ),
            (!matches_policy, "network policy"),
            (
                config.spec.labels.get(DECLARED_ENV) != Some(&declared_env)
                    || config.spec.labels.get(DECLARED_COMMAND) != Some(&declared_command),
                "managed configuration ownership",
            ),
            (
                config.spec.deployment_profile != DeploymentProfile::SingleTenant,
                "deployment profile",
            ),
        ];
        let settings = conflicts
            .into_iter()
            .filter_map(|(conflict, setting)| conflict.then_some(setting))
            .collect::<Vec<_>>();
        if !settings.is_empty() {
            return Err(RuntimeError::Unavailable(format!(
                "microsandbox settings conflict with managed sandbox restrictions ({})",
                settings.join(", ")
            )));
        }
        check_effective_bindings(&config, launch, &env, &hosts, &bindings, &binding_keys)?;
        Ok(config)
    }

    async fn update_for_start(&self, record: &SandboxRecord, launch: &LaunchConfig) -> Result<()> {
        let desired = self.launch_config(launch).await?;
        let current = record
            .config()
            .map_err(|error| sdk_error("read saved settings", error))?;
        if record.name() != launch.name {
            return Err(RuntimeError::Invalid(
                "configuration belongs to another sandbox".into(),
            ));
        }
        if current.spec.labels.get(MANAGED).map(String::as_str) != Some("1") {
            return Err(RuntimeError::Conflict(
                "managed restart requires a server-created sandbox".into(),
            ));
        }
        check_saved_settings(&current, &desired)?;

        let (cpus, memory, disk) = resources(launch)?;
        let (launch_env, _) = binding_env(launch)?;
        let old_keys = current.spec.labels.get(DECLARED_ENV).ok_or_else(|| {
            RuntimeError::Unavailable("saved environment ownership is missing".into())
        })?;
        let old_keys: Vec<String> = serde_json::from_str(old_keys).map_err(|_| {
            RuntimeError::Unavailable("saved environment ownership is invalid".into())
        })?;
        let env_now: BTreeMap<_, _> = current
            .spec
            .env
            .iter()
            .map(|variable| (variable.key.as_str(), variable.value.as_str()))
            .collect();
        let mut modification = record
            .modify()
            .next_start()
            .cpus(cpus)
            .memory(memory)
            .root_disk_size(disk)
            .label(DECLARED_ENV, &desired.spec.labels[DECLARED_ENV]);
        for key in old_keys {
            if !launch_env.contains_key(&key) {
                modification = modification.remove_env(key);
            }
        }
        for (key, value) in &launch_env {
            if env_now.get(key.as_str()).copied() != Some(value.as_str()) {
                modification = modification.env(key, value);
            }
        }
        modification
            .apply()
            .await
            .map_err(|error| sdk_error("update saved settings", error))?;
        Ok(())
    }

    async fn images_with_uses(&self, handles: Vec<ImageHandle>) -> Result<Vec<ImageInfo>> {
        let mut uses = BTreeMap::<String, Vec<String>>::new();
        for record in self.records().await? {
            let config = record
                .config()
                .map_err(|error| sdk_error("read image ownership", error))?;
            if let Some(digest) = config.manifest_digest() {
                uses.entry(digest.to_owned())
                    .or_default()
                    .push(record.id().to_string());
            }
        }
        let mut images = handles
            .into_iter()
            .map(|handle| {
                let digest = handle.manifest_digest().unwrap_or_default().to_owned();
                ImageInfo {
                    reference: handle.reference().to_owned(),
                    size_bytes: handle
                        .size_bytes()
                        .and_then(|bytes| u64::try_from(bytes).ok())
                        .unwrap_or_default(),
                    architecture: handle.architecture().unwrap_or_default().to_owned(),
                    used_by: uses.get(&digest).cloned().unwrap_or_default(),
                    digest,
                }
            })
            .collect::<Vec<_>>();
        images.sort_by(|first, second| first.reference.cmp(&second.reference));
        Ok(images)
    }

    async fn image_references(&self) -> Result<BTreeSet<String>> {
        let images = Image::list_local(&self.local)
            .await
            .map_err(|error| sdk_error("list cached image references", error))?;
        Ok(images
            .into_iter()
            .map(|image| image.reference().to_owned())
            .collect())
    }
}

#[async_trait]
impl Runtime for MicrosandboxRuntime {
    fn version(&self) -> &str {
        SDK_VERSION
    }

    async fn inventory(&self) -> Result<Vec<SandboxInfo>> {
        self.records().await?.iter().map(info).collect()
    }

    async fn create(&self, launch: &LaunchConfig) -> Result<SandboxInfo> {
        let _operation = self.lock_sandbox(&launch.name).await;
        let before_create = |error| RuntimeError::BeforeCreate(Box::new(error));
        let config = self.launch_config(launch).await.map_err(before_create)?;
        self.verify_launch_runtime().map_err(before_create)?;
        let sandbox = Sandbox::ctx(&self.local)
            .create_detached(config)
            .await
            .map_err(|error| sdk_error("create and start sandbox", error))?;
        let record = self.record(sandbox.name()).await?;
        if record.id() != sandbox.id() {
            return Err(RuntimeError::Conflict(
                "launched sandbox was replaced".into(),
            ));
        }
        self.start_command(&record, &launch.command).await?;
        info(&record)
    }

    async fn start(&self, id: &str, config: Option<&LaunchConfig>) -> Result<SandboxInfo> {
        let record = self.record(id).await?;
        let _operation = self.lock_sandbox(record.name()).await;
        let record = record
            .refresh()
            .await
            .map_err(|error| sdk_error("check sandbox before start", error))?;
        match (state(record.status_snapshot()), config) {
            (SandboxState::Running, None) => return info(&record),
            (SandboxState::Stopped, Some(config)) => {
                self.verify_launch_runtime()?;
                self.update_for_start(&record, config).await?;
            }
            (SandboxState::Stopped, None) => {}
            _ => return Err(RuntimeError::Conflict("sandbox is not stopped".into())),
        }
        let _sandbox = record
            .start_detached()
            .await
            .map_err(|error| sdk_error("start sandbox", error))?;
        let record = record
            .refresh()
            .await
            .map_err(|error| sdk_error("confirm sandbox start", error))?;
        if let Some(config) = config {
            self.start_command(&record, &config.command).await?;
        }
        info(&record)
    }

    async fn stop(&self, id: &str) -> Result<()> {
        let record = self.record(id).await?;
        let _operation = self.lock_sandbox(record.name()).await;
        let record = record
            .refresh()
            .await
            .map_err(|error| sdk_error("check sandbox before stop", error))?;
        if state(record.status_snapshot()) == SandboxState::Stopped {
            return Ok(());
        }
        record
            .stop_with_timeout(STOP_TIMEOUT)
            .await
            .map_err(|error| sdk_error("stop sandbox", error))?;
        match tokio::time::timeout(STOP_TIMEOUT, record.wait_until_stopped()).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => Err(sdk_error("confirm sandbox stop", error)),
            Err(_) => Err(RuntimeError::Unavailable(
                "sandbox stop remains unconfirmed".into(),
            )),
        }
    }

    async fn clear_bindings(&self, id: &str) -> Result<()> {
        let record = self.record(id).await?;
        if record.id().as_str() != id {
            return Err(RuntimeError::Invalid(
                "binding cleanup requires the sandbox ID".into(),
            ));
        }
        let _operation = self.lock_sandbox(record.name()).await;
        let record = record
            .refresh()
            .await
            .map_err(|error| sdk_error("check sandbox before binding cleanup", error))?;
        let stopped = |record: &SandboxRecord| {
            if state(record.status_snapshot()) != SandboxState::Stopped {
                return Err(RuntimeError::Conflict("sandbox is not stopped".into()));
            }
            Ok(())
        };
        stopped(&record)?;
        let config = record
            .config()
            .map_err(|error| sdk_error("read saved bindings", error))?;
        // This is invoked only for managed launches with pending bindings.
        // Missing ownership metadata cannot establish that cleanup succeeded.
        let keys = BindingKeys::from_config(&config)?;
        let before = keys.present_in(&config)?;
        let verify_inactive = |record: &SandboxRecord| -> Result<()> {
            if let Some(active) = record
                .active_config()
                .map_err(|error| sdk_error("read active bindings", error))?
                && !keys.present_in(&active)?.is_empty()
            {
                return Err(RuntimeError::Unavailable(
                    "active sandbox bindings remain unconfirmed".into(),
                ));
            }
            Ok(())
        };
        verify_inactive(&record)?;
        if before.is_empty() {
            return Ok(());
        }
        let mut modification = record.modify().next_start();
        for key in before.gateway_env {
            modification = modification.remove_env(key);
        }
        for key in before.secret_env {
            modification = modification.remove_secret(key);
        }
        // The SDK retires its managed store entries on a best-effort basis.
        // The saved and active configs confirm unbinding. P0-5 must verify
        // host-store erasure before the launch gate can be removed.
        modification
            .apply()
            .await
            .map_err(|error| sdk_error("remove saved bindings", error))?;
        let record = record
            .refresh()
            .await
            .map_err(|error| sdk_error("verify binding cleanup", error))?;
        stopped(&record)?;
        verify_inactive(&record)?;
        let config = record
            .config()
            .map_err(|error| sdk_error("verify saved bindings", error))?;
        if !keys.present_in(&config)?.is_empty() {
            return Err(RuntimeError::Unavailable(
                "saved sandbox bindings could not be cleared".into(),
            ));
        }
        Ok(())
    }

    async fn delete(&self, id: &str) -> Result<()> {
        let record = self.record(id).await?;
        let _operation = self.lock_sandbox(record.name()).await;
        record
            .remove()
            .await
            .map_err(|error| sdk_error("delete sandbox", error))
    }

    async fn list_images(&self) -> Result<Vec<ImageInfo>> {
        let handles = Image::list_local(&self.local)
            .await
            .map_err(|error| sdk_error("list images", error))?;
        self.images_with_uses(handles).await
    }

    async fn pull_image(&self, reference: &str) -> Result<ImageInfo> {
        let reference: Reference = reference
            .parse()
            .map_err(|_| RuntimeError::Invalid("invalid OCI image reference".into()))?;
        let _operation = self.image_operations.lock().await;
        let settings = self
            .local
            .registry_config(reference.registry(), RegistryOptions::default())
            .await
            .map_err(|error| sdk_error("resolve registry settings", error))?;
        let cache = GlobalCache::new(&self.local.cache_dir())
            .map_err(|_| RuntimeError::Unavailable("image cache could not be opened".into()))?;
        let cache_operation = cache.operation();
        let registry = Registry::builder(Platform::host_linux(), cache_operation.clone())
            .auth(settings.auth)
            .extra_ca_certs(settings.ca_certs)
            .add_insecure_registries(settings.insecure_registries)
            .build()
            .map_err(|_| {
                RuntimeError::Unavailable("registry client could not be configured".into())
            })?;
        let options = PullOptions {
            pull_policy: PullPolicy::Always,
            ..Default::default()
        };
        let (_, metadata) = registry
            .pull_with_metadata(&reference, &options, None)
            .await
            .map_err(image_pull_error)?;
        let reference = reference.whole();
        Image::persist(&self.local, &reference, metadata)
            .await
            .map_err(|error| sdk_error("record pulled image", error))?;
        drop(cache_operation);
        let handle = Image::get_local(&self.local, &reference)
            .await
            .map_err(|error| sdk_error("read pulled image", error))?;
        self.images_with_uses(vec![handle])
            .await?
            .pop()
            .ok_or_else(|| RuntimeError::Backend("image metadata is missing".into()))
    }

    async fn remove_image(&self, reference: &str) -> Result<()> {
        let _operation = self.image_operations.lock().await;
        let reference = normalize_ref(reference)?;
        Image::remove_local(&self.local, &reference, false)
            .await
            .map_err(|error| sdk_error("remove image", error))
    }

    async fn prune_images(&self, keep: &[String]) -> Result<Vec<String>> {
        let _operation = self.image_operations.lock().await;
        let mut protected_refs = BTreeSet::new();
        let mut protected_digests = BTreeSet::new();
        for reference in keep {
            let reference = normalize_ref(reference)?;
            if let Some(digest) = repository_digest(&reference) {
                protected_digests.insert(digest.to_owned());
            }
            if !reference.starts_with("sha256:") {
                protected_refs.insert(reference);
            }
        }
        let handles = Image::list_local(&self.local)
            .await
            .map_err(|error| sdk_error("list images before prune", error))?;
        let mut before = BTreeSet::new();
        for image in handles {
            before.insert(image.reference().to_owned());
            if image
                .manifest_digest()
                .is_some_and(|digest| protected_digests.contains(digest))
            {
                protected_refs.insert(image.reference().to_owned());
            }
        }
        Image::prune_local_with_keep(&self.local, protected_refs)
            .await
            .map_err(|error| sdk_error("prune images", error))?;
        let after = self.image_references().await?;
        Ok(before.difference(&after).cloned().collect())
    }

    async fn logs(&self, id: &str, tail: usize, follow: bool) -> Result<LogStream> {
        let record = self.record(id).await?;
        let options = LogOptions {
            tail: Some(tail.min(10_000)),
            ..Default::default()
        };
        if !follow {
            let logs = record
                .logs(&options)
                .await
                .map_err(|error| sdk_error("read logs", error))?;
            return Ok(Box::pin(stream::iter(
                logs.into_iter().map(|entry| Ok(log_entry(entry))),
            )));
        }
        let mut logs = record
            .follow_logs(&options)
            .await
            .map_err(|error| sdk_error("follow logs", error))?;
        // The SDK log iterator follows a path keyed by name. Recheck the stable ID
        // before forwarding each entry in case an external client deletes/reuses it.
        let context = self.context.clone();
        let name = record.name().to_owned();
        let id = record.id();
        Ok(Box::pin(async_stream::try_stream! {
            while let Some(entry) = logs.next().await {
                let entry = entry.map_err(|error| sdk_error("follow logs", error))?;
                let current = context.sandbox_ops().get(context.clone(), &name).await
                    .map_err(|error| sdk_error("confirm log sandbox identity", error))?;
                if current.id() != id {
                    Err(RuntimeError::Conflict("log sandbox was replaced".into()))?;
                }
                yield log_entry(entry);
            }
        }))
    }

    // The SDK's high-level guest methods prepare or start a sandbox. The local
    // provider operations below dial the existing agent only.
    async fn list_files(&self, id: &str, path: &str) -> Result<Vec<FileEntry>> {
        let path = guest_path(path, true)?;
        let record = self.running(id).await?;
        let entries = self
            .context
            .sandbox_ops()
            .fs_list(self.context.clone(), record.name(), path)
            .await
            .map_err(|error| sdk_error("list guest directory", error))?;
        let mut entries = entries
            .into_iter()
            .filter_map(|entry| {
                let name = entry.path.rsplit('/').find(|segment| !segment.is_empty())?;
                Some(FileEntry {
                    name: name.to_owned(),
                    kind: file_kind(entry.kind),
                    size_bytes: entry.size,
                })
            })
            .collect::<Vec<_>>();
        entries.sort_by(|first, second| first.name.cmp(&second.name));
        Ok(entries)
    }

    async fn read_file(&self, id: &str, path: &str) -> Result<Vec<u8>> {
        let path = guest_path(path, false)?;
        let record = self.running(id).await?;
        let mut file = self
            .context
            .sandbox_ops()
            .fs_read_stream(self.context.clone(), record.name(), path)
            .await
            .map_err(|error| sdk_error("open guest file", error))?;
        let mut data = Vec::new();
        while let Some(chunk) = file
            .recv()
            .await
            .map_err(|error| sdk_error("read guest file", error))?
        {
            file_size(data.len().saturating_add(chunk.len()))?;
            data.extend_from_slice(&chunk);
        }
        Ok(data)
    }

    async fn write_file(&self, id: &str, path: &str, data: &[u8]) -> Result<()> {
        let path = guest_path(path, false)?;
        file_size(data.len())?;
        let record = self.running(id).await?;
        self.context
            .sandbox_ops()
            .fs_write(self.context.clone(), record.name(), path, data.to_vec())
            .await
            .map_err(|error| sdk_error("write guest file", error))
    }

    async fn delete_file(&self, id: &str, path: &str) -> Result<()> {
        let path = guest_path(path, false)?;
        let record = self.running(id).await?;
        self.context
            .sandbox_ops()
            .fs_remove(self.context.clone(), record.name(), path, false)
            .await
            .map_err(|error| sdk_error("remove guest file", error))
    }

    async fn terminal(
        &self,
        id: &str,
        command: &[String],
        rows: u16,
        cols: u16,
    ) -> Result<Terminal> {
        terminal_size(rows, cols)?;
        let record = self.running(id).await?;
        let config = active_config(&record)?;
        let fallback_shell = config.spec.runtime.shell.as_deref().unwrap_or("/bin/sh");
        let (command, args) = command
            .split_first()
            .map_or((fallback_shell, &[][..]), |(command, args)| {
                (command.as_str(), args)
            });
        let options = ExecOptions {
            args: args.to_vec(),
            stdin: StdinMode::Pipe,
            tty: true,
            ..Default::default()
        };
        let mut handle = self
            .context
            .sandbox_ops()
            .exec_stream(
                self.context.clone(),
                record.name(),
                &config,
                command.to_owned(),
                options,
            )
            .await
            .map_err(|error| sdk_error("open terminal", error))?;
        let control = handle.control();
        let stdin = handle
            .take_stdin()
            .ok_or_else(|| RuntimeError::Backend("terminal stdin is unavailable".into()))?;
        let terminal = Arc::new(SdkTerminal {
            control,
            stdin,
            closed: AtomicBool::new(false),
        });
        wait_for_exec_start(&mut handle, "guest terminal process").await?;
        terminal.resize(rows, cols).await?;
        let output = Box::pin(async_stream::try_stream! {
            while let Some(event) = handle.recv().await {
                match event {
                    ExecEvent::Stdout(data) | ExecEvent::Stderr(data) => yield data.to_vec(),
                    ExecEvent::Failed(_) => Err(RuntimeError::Backend("guest terminal process failed".into()))?,
                    ExecEvent::StdinError(_) => Err(RuntimeError::Backend("guest terminal stdin failed".into()))?,
                    ExecEvent::Exited { .. } => break,
                    ExecEvent::Started { .. } => {}
                }
            }
        });
        Ok(Terminal {
            control: terminal,
            output,
        })
    }
}

fn active_config(record: &SandboxRecord) -> Result<SandboxConfig> {
    record
        .active_config()
        .and_then(|active| active.map_or_else(|| record.config(), Ok))
        .map_err(|error| sdk_error("read active sandbox configuration", error))
}

async fn wait_for_exec_start(handle: &mut microsandbox::ExecHandle, program: &str) -> Result<()> {
    match tokio::time::timeout(GUEST_START_TIMEOUT, handle.recv()).await {
        Ok(Some(ExecEvent::Started { .. })) => Ok(()),
        Ok(_) => Err(RuntimeError::Backend(format!("{program} did not start"))),
        Err(_) => Err(RuntimeError::Unavailable(format!(
            "{program} startup is unconfirmed"
        ))),
    }
}

fn info(record: &SandboxRecord) -> Result<SandboxInfo> {
    let config = record
        .config()
        .map_err(|error| sdk_error("read sandbox configuration", error))?;
    let image = match &config.spec.image {
        RootfsSource::Oci(image) => Some(image.reference.clone()),
        _ => None,
    };
    // A snapshot can predate the current launch. Treat malformed ownership
    // metadata on a managed record conservatively, without failing inventory
    // for other sandboxes or inspecting credentials on external records.
    let has_managed_bindings = config.spec.labels.get(MANAGED).map(String::as_str) == Some("1")
        && config.spec.labels.contains_key(bindings::LABEL)
        && BindingKeys::from_config(&config)
            .and_then(|keys| keys.present_in(&config))
            .map_or(true, |keys| !keys.is_empty());
    Ok(SandboxInfo {
        id: record.id().to_string(),
        name: record.name().to_owned(),
        image,
        image_digest: config.manifest_digest().map(str::to_owned),
        has_managed_bindings,
        state: state(record.status_snapshot()),
    })
}

fn state(state: SandboxStatus) -> SandboxState {
    match state {
        SandboxStatus::Running => SandboxState::Running,
        SandboxStatus::Created | SandboxStatus::Stopped | SandboxStatus::Crashed => {
            SandboxState::Stopped
        }
        SandboxStatus::Starting | SandboxStatus::Draining | SandboxStatus::Paused => {
            SandboxState::Unknown
        }
    }
}

fn file_kind(kind: FsEntryKind) -> FileKind {
    match kind {
        FsEntryKind::File => FileKind::File,
        FsEntryKind::Directory => FileKind::Directory,
        FsEntryKind::Symlink => FileKind::Symlink,
        FsEntryKind::Other => FileKind::Other,
    }
}

fn log_entry(entry: microsandbox::sandbox::LogEntry) -> LogEntry {
    let source = match entry.source {
        LogSource::Stdout => "stdout",
        LogSource::Stderr => "stderr",
        LogSource::Output => "output",
        LogSource::System => "system",
    };
    LogEntry {
        timestamp: entry.timestamp.to_rfc3339(),
        source: source.into(),
        data: entry.data.to_vec(),
    }
}

fn check_saved_settings(current: &SandboxConfig, desired: &SandboxConfig) -> Result<()> {
    let current_image = match &current.spec.image {
        RootfsSource::Oci(image) => Some(image.reference.as_str()),
        _ => None,
    };
    let desired_image = match &desired.spec.image {
        RootfsSource::Oci(image) => Some(image.reference.as_str()),
        _ => None,
    };
    let same_network = encode(&current.spec.network)? == encode(&desired.spec.network)?;
    let same_mounts = encode(&current.spec.mounts)? == encode(&desired.spec.mounts)?;
    if current_image != desired_image
        || !same_network
        || !same_mounts
        || current.spec.labels.get(DECLARED_COMMAND) != desired.spec.labels.get(DECLARED_COMMAND)
    {
        return Err(RuntimeError::Unsupported(
            "microsandbox cannot change the image, startup command, mounts or network policy on a saved sandbox".into(),
        ));
    }
    Ok(())
}

fn compile_policy(rules: &[NetworkRule], gateway_port: Option<u16>) -> Result<NetworkPolicy> {
    let mut policy = NetworkPolicy::builder()
        .default_deny()
        .egress(|rule| rule.tcp().udp().port(DNS_PORT).allow_host())
        .egress(|rule| rule.tcp().udp().port(DNS_PORT).deny().any())
        .egress(|rule| rule.deny_meta())
        .egress(|rule| rule.deny_loopback());
    if let Some(port) = gateway_port {
        if port == 0 || port == DNS_PORT {
            return Err(RuntimeError::Invalid("invalid sandbox gateway port".into()));
        }
        policy = policy.egress(|rule| rule.tcp().port(port).allow_host());
    }
    policy = policy.egress(|rule| rule.deny_host());
    for rule in rules {
        let target = rule.destination.to_ascii_lowercase();
        let group = target.strip_prefix("group:").unwrap_or(&target);
        let known_group = matches!(
            group,
            "public"
                | "private"
                | "metadata"
                | "meta"
                | "host"
                | "loopback"
                | "linklocal"
                | "link-local"
                | "link_local"
                | "multicast"
        );
        if (target.starts_with("group:") && !known_group)
            || target.is_empty()
            || rule.port == Some(0)
        {
            return Err(RuntimeError::Invalid(
                "invalid network rule destination or port".into(),
            ));
        }
        policy = policy.egress(|builder| {
            match rule.protocol {
                Some(NetworkProtocol::Tcp) => {
                    builder.tcp();
                }
                Some(NetworkProtocol::Udp) => {
                    builder.udp();
                }
                None => {}
            }
            if let Some(port) = rule.port {
                builder.port(port);
            }
            match (rule.action, group) {
                (NetworkAction::Allow, "public") => builder.allow_public(),
                (NetworkAction::Deny, "public") => builder.deny_public(),
                (NetworkAction::Allow, "private") => builder.allow_private(),
                (NetworkAction::Deny, "private") => builder.deny_private(),
                (NetworkAction::Allow, "metadata" | "meta") => builder.allow_meta(),
                (NetworkAction::Deny, "metadata" | "meta") => builder.deny_meta(),
                (NetworkAction::Allow, "host") => builder.allow_host(),
                (NetworkAction::Deny, "host") => builder.deny_host(),
                (NetworkAction::Allow, "loopback") => builder.allow_loopback(),
                (NetworkAction::Deny, "loopback") => builder.deny_loopback(),
                (NetworkAction::Allow, "linklocal" | "link-local" | "link_local") => {
                    builder.allow_link_local()
                }
                (NetworkAction::Deny, "linklocal" | "link-local" | "link_local") => {
                    builder.deny_link_local()
                }
                (NetworkAction::Allow, "multicast") => builder.allow_multicast(),
                (NetworkAction::Deny, "multicast") => builder.deny_multicast(),
                (action, _) => {
                    let destination = match action {
                        NetworkAction::Allow => builder.allow(),
                        NetworkAction::Deny => builder.deny(),
                    };
                    if matches!(target.as_str(), "*" | "any") {
                        destination.any()
                    } else if let Some(suffix) = target
                        .strip_prefix("*.")
                        .or_else(|| target.strip_prefix("suffix:"))
                    {
                        destination.domain_suffix(suffix)
                    } else if target.contains('/') {
                        destination.cidr(target.as_str())
                    } else if target.parse::<IpAddr>().is_ok() {
                        destination.ip(target.as_str())
                    } else {
                        destination.domain(target.strip_prefix("domain:").unwrap_or(&target))
                    }
                }
            }
        });
    }
    policy
        .build()
        .map_err(|_| RuntimeError::Invalid("invalid network policy".into()))
}

fn check_home(home: &Path, local: &LocalContext) -> Result<()> {
    let config = local.config();
    let canonical_home = resolve_path(home)?;
    let paths = [
        config.home(),
        config.sandboxes_dir(),
        config.volumes_dir(),
        config.snapshots_dir(),
        config.cache_dir(),
        config.logs_dir(),
        config.secrets_dir(),
        config.run_dir(),
    ];
    if resolve_path(&config.home())? != canonical_home {
        return Err(RuntimeError::Unavailable(
            "microsandbox redirected the isolated home".into(),
        ));
    }
    for path in paths {
        if !resolve_path(&path)?.starts_with(&canonical_home) {
            return Err(RuntimeError::Unavailable(
                "microsandbox redirected isolated catalog data".into(),
            ));
        }
    }
    Ok(())
}

fn resolve_path(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)
        .map_err(|_| RuntimeError::Invalid("invalid microsandbox path".into()))?;
    let mut tail = Vec::new();
    let mut ancestor = path.as_path();
    loop {
        match ancestor.canonicalize() {
            Ok(real) => {
                return Ok(tail
                    .into_iter()
                    .rev()
                    .fold(real, |base, entry| base.join(entry)));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(RuntimeError::Unavailable(
                    "cannot resolve microsandbox path".into(),
                ));
            }
        }
        let name = ancestor.file_name().ok_or_else(|| {
            RuntimeError::Unavailable("cannot resolve microsandbox path component".into())
        })?;
        tail.push(name);
        ancestor = ancestor.parent().ok_or_else(|| {
            RuntimeError::Unavailable("cannot resolve microsandbox path parent".into())
        })?;
    }
}

fn encode(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|_| RuntimeError::Backend("runtime settings could not be encoded".into()))
}

fn image_pull_error(error: ImageError) -> RuntimeError {
    // Require a definitive absence code in every entry before reporting a missing image.
    if let ImageError::Registry(OciDistributionError::RegistryError { envelope, .. }) = error
        && !envelope.errors.is_empty()
        && envelope.errors.iter().all(|entry| {
            matches!(
                entry.code,
                OciErrorCode::ManifestUnknown | OciErrorCode::NameUnknown
            )
        })
    {
        return RuntimeError::NotFound("registry image not found".into());
    }
    RuntimeError::Backend("registry image pull failed".into())
}

fn sdk_error(operation: &str, error: MicrosandboxError) -> RuntimeError {
    // The SDK can include guest output, configuration, or registry details in
    // diagnostics. Only operation names and stable classifications cross this boundary.
    let message = |reason| format!("{operation}: {reason}");
    match error {
        MicrosandboxError::SandboxNotFound(_) | MicrosandboxError::ImageNotFound(_) => {
            RuntimeError::NotFound(message("resource not found"))
        }
        MicrosandboxError::SandboxAlreadyExists(_)
        | MicrosandboxError::SandboxNotRunning(_)
        | MicrosandboxError::SandboxStillRunning(_)
        | MicrosandboxError::SandboxReplaced { .. }
        | MicrosandboxError::ImageInUse(_) => RuntimeError::Conflict(message(
            "resource is busy, replaced or in an incompatible state",
        )),
        MicrosandboxError::InvalidConfig(_)
        | MicrosandboxError::InvalidWorkdir { .. }
        | MicrosandboxError::NetworkBuilder(_) => {
            RuntimeError::Invalid(message("configuration rejected"))
        }
        MicrosandboxError::Unsupported { .. } => {
            RuntimeError::Unsupported(message("operation unsupported"))
        }
        MicrosandboxError::RuntimeNotInstalled(_)
        | MicrosandboxError::RuntimeIncomplete(_)
        | MicrosandboxError::LibkrunfwNotFound(_)
        | MicrosandboxError::Database(_)
        | MicrosandboxError::SandboxStopTimedOut { .. }
        | MicrosandboxError::StopTimeout { .. } => {
            RuntimeError::Unavailable(message("runtime unavailable or outcome unconfirmed"))
        }
        _ => RuntimeError::Backend(message("microsandbox operation failed")),
    }
}

struct SdkTerminal {
    control: ExecControl,
    stdin: ExecSink,
    closed: AtomicBool,
}

#[async_trait]
impl TerminalControl for SdkTerminal {
    async fn write(&self, data: &[u8]) -> Result<()> {
        self.stdin
            .write(data)
            .await
            .map_err(|error| sdk_error("write terminal input", error))
    }

    async fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        terminal_size(rows, cols)?;
        self.control
            .resize(rows, cols)
            .await
            .map_err(|error| sdk_error("resize terminal", error))
    }

    async fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        match self.control.kill().await {
            Ok(()) => Ok(()),
            Err(error) => {
                self.closed.store(false, Ordering::Release);
                Err(sdk_error("close terminal", error))
            }
        }
    }
}

impl Drop for SdkTerminal {
    fn drop(&mut self) {
        if !self.closed.load(Ordering::Acquire)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let control = self.control.clone();
            runtime.spawn(async move {
                let _ = control.kill().await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox::SecretSource;
    use microsandbox::sandbox::{HostPattern, SecretViolationAction};
    use oci_client::errors::{OciEnvelope, OciError};

    #[test]
    fn pull_errors_report_missing_images_from_oci_codes() {
        use OciErrorCode::{BlobUnknown, Denied, ManifestUnknown, NameUnknown, Unauthorized};

        let cases = [
            (vec![ManifestUnknown], true),
            (vec![NameUnknown], true),
            (vec![NameUnknown, ManifestUnknown], true),
            (vec![], false),
            (vec![Denied], false),
            (vec![ManifestUnknown, Denied], false),
            (vec![Unauthorized, NameUnknown], false),
            (vec![ManifestUnknown, BlobUnknown], false),
            (vec![OciErrorCode::Other("VENDOR_FAILURE".into())], false),
        ];
        for (codes, not_found) in cases {
            let case = format!("{codes:?}");
            let envelope = OciEnvelope {
                errors: codes
                    .into_iter()
                    .map(|code| OciError {
                        code,
                        message: "MANIFEST_UNKNOWN synthetic registry message".into(),
                        detail: serde_json::json!({"value": "synthetic registry detail"}),
                    })
                    .collect(),
            };
            let error =
                image_pull_error(ImageError::Registry(OciDistributionError::RegistryError {
                    envelope,
                    url: "https://registry.example.invalid/v2/private/image/manifests/missing"
                        .into(),
                }));

            if not_found {
                assert!(
                    matches!(error, RuntimeError::NotFound(ref message) if message == "registry image not found"),
                    "{case}: {error:?}"
                );
            } else {
                assert!(
                    matches!(error, RuntimeError::Backend(ref message) if message == "registry image pull failed"),
                    "{case}: {error:?}"
                );
            }
        }
    }

    #[test]
    fn pull_errors_without_authoritative_oci_codes_remain_backend_errors() {
        let detail = "MANIFEST_UNKNOWN synthetic registry diagnostic";
        let cases = [
            ImageError::Registry(OciDistributionError::ServerError {
                code: 404,
                url: "https://registry.example.invalid/v2/private/image/manifests/missing".into(),
                message: detail.into(),
            }),
            ImageError::Registry(OciDistributionError::AuthenticationFailure(detail.into())),
            ImageError::Registry(OciDistributionError::ImageManifestNotFoundError(
                detail.into(),
            )),
            ImageError::ManifestParse(detail.into()),
        ];
        for error in cases {
            let case = format!("{error:?}");
            let result = image_pull_error(error);
            assert!(
                matches!(result, RuntimeError::Backend(ref message) if message == "registry image pull failed"),
                "{case}: {result:?}"
            );
        }
    }

    fn launch() -> LaunchConfig {
        LaunchConfig {
            name: "launch-test".into(),
            image: "docker.io/library/alpine:latest".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn gateway_build_limits_host_access_and_injects_the_session_environment() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let mut launch = launch();
        launch.gateway = Some(GatewayConfig {
            port: 41000,
            token: "synthetic-session-token".into(),
        });
        launch.rules.push(NetworkRule {
            action: NetworkAction::Allow,
            destination: "group:public".into(),
            protocol: None,
            port: None,
        });
        let config = runtime.build_sdk_config(&launch).await.unwrap();
        let env: BTreeMap<_, _> = config
            .spec
            .env
            .iter()
            .map(|variable| (variable.key.as_str(), variable.value.as_str()))
            .collect();
        assert_eq!(
            env.get("SANDBOX_GATEWAY_URL"),
            Some(&"http://host.microsandbox.internal:41000/v1")
        );
        assert!(env.get("SANDBOX_GATEWAY_TOKEN") == Some(&"synthetic-session-token"));
        let policy = serde_json::to_value(config.spec.network.policy).unwrap();
        assert_eq!(policy["default_egress"], "deny");
        assert_eq!(policy["default_ingress"], "deny");
        let rules = policy["rules"].as_array().unwrap();
        assert_eq!(rules[4]["action"], "allow");
        assert_eq!(rules[4]["destination"], serde_json::json!({"group":"host"}));
        assert_eq!(rules[4]["protocols"], serde_json::json!(["tcp"]));
        assert_eq!(
            rules[4]["ports"],
            serde_json::json!([{"start":41000,"end":41000}])
        );
        assert_eq!(rules[5]["action"], "deny");
        assert_eq!(rules[5]["destination"], serde_json::json!({"group":"host"}));
        assert_eq!(rules[6]["action"], "allow");
        assert_eq!(
            rules[6]["destination"],
            serde_json::json!({"group":"public"})
        );
    }

    fn with_secret() -> LaunchConfig {
        let mut launch = launch();
        launch.rules.push(NetworkRule {
            action: NetworkAction::Allow,
            destination: "receiver.example".into(),
            protocol: Some(NetworkProtocol::Tcp),
            port: Some(443),
        });
        launch.secrets.push(SecretBinding {
            name: "test-key".into(),
            env: "TEST_KEY".into(),
            value: "synthetic-value".into(),
            hosts: vec!["receiver.example".into()],
        });
        launch
    }

    #[tokio::test]
    async fn secret_build_limits_substitution_to_verified_https_authorization() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let config = runtime.build_sdk_config(&with_secret()).await.unwrap();
        assert!(config.spec.env.iter().all(|env| env.key != "TEST_KEY"));
        let network = config.spec.network;
        let tls = network.tls.unwrap();
        assert!(
            network.strict && tls.enabled && tls.verify_upstream && tls.block_quic_on_intercept
        );
        assert_eq!(tls.intercepted_ports, [443]);
        assert!(tls.bypass.is_empty() && tls.scoped_verify_upstream.is_empty());
        let bound = network.secrets.unwrap();
        assert_eq!(bound.violation_action, SecretViolationAction::BlockAndLog);
        assert_eq!(bound.secrets.len(), 1);
        let secret = &bound.secrets[0];
        assert_eq!(secret.env_var, "TEST_KEY");
        assert!(secret.value.as_str() == "synthetic-value");
        assert!(secret.require_tls_identity && secret.passthrough_hosts.is_empty());
        assert_eq!(
            secret.allowed_hosts,
            [HostPattern::Exact("receiver.example".into())]
        );
        assert!(secret.substitution.headers);
        assert_eq!(secret.substitution.header_fields, ["authorization"]);
        assert!(!secret.substitution.body && !secret.substitution.query);
    }

    #[tokio::test]
    async fn secret_build_rejects_relaxed_effective_tls_settings() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let launch = with_secret();
        let mut config = runtime.build_sdk_config(&launch).await.unwrap();
        config.spec.network.tls.as_mut().unwrap().verify_upstream = false;
        let owned = BindingKeys::from_config(&config).unwrap();
        let encoded = &config.spec.labels[bindings::LABEL];
        let env = BTreeMap::new();
        let hosts = secret_hosts(&launch, &env).unwrap();
        assert!(matches!(
            check_effective_bindings(&config, &launch, &env, &hosts, &owned, encoded),
            Err(RuntimeError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn secret_build_rejects_wildcard_destinations() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let mut launch = with_secret();
        launch.secrets[0].hosts = vec!["*.receiver.example".into()];
        assert!(matches!(
            runtime.build_sdk_config(&launch).await,
            Err(RuntimeError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn cleanup_selects_labeled_bindings_only() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let mut launch = with_secret();
        launch
            .env
            .insert("PROJECT_SETTING".into(), "fixture".into());
        launch.gateway = Some(GatewayConfig {
            port: 41000,
            token: "synthetic-session-token".into(),
        });
        let mut config = runtime.build_sdk_config(&launch).await.unwrap();
        let secrets = &mut config.spec.network.secrets.as_mut().unwrap().secrets;
        let mut other = secrets[0].clone();
        other.env_var = "EXTERNAL_KEY".into();
        other.value.clear();
        other.source = Some(SecretSource::store("user/fixture"));
        secrets.push(other);
        let owned = BindingKeys::from_config(&config).unwrap();
        let bindings = owned.present_in(&config).unwrap();
        assert_eq!(
            bindings.gateway_env,
            BTreeSet::from(["SANDBOX_GATEWAY_TOKEN".into(), "SANDBOX_GATEWAY_URL".into()])
        );
        assert_eq!(bindings.secret_env, BTreeSet::from(["TEST_KEY".into()]));
        let label = config.spec.labels.remove(bindings::LABEL).unwrap();
        assert!(BindingKeys::from_config(&config).is_err());
        config.spec.labels.insert(bindings::LABEL.to_owned(), label);
        config.spec.labels.remove(MANAGED);
        assert!(BindingKeys::from_config(&config).is_err());
    }

    #[tokio::test]
    async fn standard_launch_keeps_default_deny_and_runtime_restrictions() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let config = runtime.launch_config(&launch()).await.unwrap();
        assert_eq!(config.spec.network.max_tcp_connections, Some(1024));
        assert_eq!(config.spec.network.max_udp_connections, Some(1024));
        assert!(!config.spec.network.trust_host_cas);
        assert!(config.spec.network.ports.is_empty());
        let policy = serde_json::to_value(config.spec.network.policy).unwrap();
        assert_eq!(policy["default_egress"], "deny");
        assert_eq!(policy["default_ingress"], "deny");
    }

    #[tokio::test]
    async fn launch_rejects_unverified_gateway_and_secret_bindings() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let mut launch = launch();
        launch.gateway = Some(GatewayConfig {
            port: 4000,
            token: "session-token".into(),
        });
        assert!(matches!(
            runtime.launch_config(&launch).await,
            Err(RuntimeError::Unsupported(_))
        ));
        assert!(matches!(
            runtime.create(&launch).await,
            Err(RuntimeError::BeforeCreate(_))
        ));
        launch.gateway = None;
        launch.secrets.push(SecretBinding {
            name: "test-key".into(),
            env: "TEST_KEY".into(),
            value: "private".into(),
            hosts: vec!["receiver.example".into()],
        });
        assert!(matches!(
            runtime.launch_config(&launch).await,
            Err(RuntimeError::Unsupported(_))
        ));
    }

    #[tokio::test]
    async fn restart_fails_when_it_would_use_a_stale_network_policy() {
        let home = tempfile::tempdir().unwrap();
        let runtime = MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap();
        let mut launch = launch();
        let current = runtime.launch_config(&launch).await.unwrap();
        launch.rules.push(NetworkRule {
            action: NetworkAction::Deny,
            destination: "blocked.example".into(),
            protocol: None,
            port: None,
        });
        let desired = runtime.launch_config(&launch).await.unwrap();
        assert!(matches!(
            check_saved_settings(&current, &desired),
            Err(RuntimeError::Unsupported(_))
        ));
    }
}
