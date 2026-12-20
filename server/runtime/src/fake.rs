use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::stream;
use tokio::sync::{Mutex, broadcast, mpsc, oneshot, watch};

use crate::validate::{
    file_size, guest_path, normalize_ref, repository_digest, resources, terminal_size,
};
use crate::*;

const LOG_HISTORY: usize = 1024;
const DIRECTORIES: &[&str] = &["/", "/etc", "/home", "/root", "/tmp", "/usr", "/var"];

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn secret_binding_presence_survives_stop_until_cleared() {
        let runtime = FakeRuntime::default();
        let sandbox = runtime
            .create(&LaunchConfig {
                name: "sandbox".into(),
                image: "alpine:latest".into(),
                secrets: vec![SecretBinding {
                    name: "fixture".into(),
                    env: "TEST_KEY".into(),
                    value: "synthetic-value".into(),
                    hosts: vec!["receiver.example".into()],
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(runtime.has_bindings(&sandbox.id).await);
        assert!(matches!(
            runtime.clear_bindings(&sandbox.id).await,
            Err(RuntimeError::Conflict(_))
        ));
        runtime.stop(&sandbox.id).await.unwrap();
        assert!(runtime.has_bindings(&sandbox.id).await);
        runtime.clear_bindings(&sandbox.id).await.unwrap();
        runtime.clear_bindings(&sandbox.id).await.unwrap();
        assert!(!runtime.has_bindings(&sandbox.id).await);
    }
}

#[derive(Default)]
pub struct FakeRuntime {
    state: Arc<Mutex<State>>,
    create_pause: PausePoint,
    start_pause: PausePoint,
    stop_pause: PausePoint,
    list_images_pause: PausePoint,
    pull_image_pause: PausePoint,
    prune_images_pause: PausePoint,
}

struct Pause {
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

#[derive(Default)]
struct PausePoint(Mutex<Option<Pause>>);

impl PausePoint {
    async fn arm(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, wait) = oneshot::channel();
        let (resume, paused) = oneshot::channel();
        *self.0.lock().await = Some(Pause {
            entered,
            resume: paused,
        });
        (wait, resume)
    }

    async fn wait(&self) {
        let pause = self.0.lock().await.take();
        if let Some(pause) = pause {
            let _ = pause.entered.send(());
            let _ = pause.resume.await;
        }
    }
}

impl FakeRuntime {
    /// Pause the next create before it adds a sandbox to inventory.
    pub async fn pause_next_create(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        self.create_pause.arm().await
    }

    /// Pause the next start before it changes the saved sandbox's state.
    pub async fn pause_next_start(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        self.start_pause.arm().await
    }

    /// Hold a stop request while concurrent log reads are in flight.
    pub async fn pause_next_stop(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        self.stop_pause.arm().await
    }

    /// Return the supplied error from the next create without adding a sandbox.
    pub async fn fail_next_create(&self, error: RuntimeError) {
        self.state.lock().await.create_error = Some(error);
    }

    /// Simulate a sandbox that exits before create returns its information.
    pub async fn finish_next_create_stopped(&self) {
        self.state.lock().await.create_stopped = true;
    }

    /// Pause the next image listing before it reads the catalog.
    pub async fn pause_next_list_images(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        self.list_images_pause.arm().await
    }

    /// Pause the next image pull before it changes the catalog.
    pub async fn pause_next_pull_image(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        self.pull_image_pause.arm().await
    }

    /// Pause the next image prune before it changes the catalog.
    pub async fn pause_next_prune_images(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        self.prune_images_pause.arm().await
    }

    /// Return the supplied error from the next image pull without changing the catalog.
    pub async fn fail_next_pull_image(&self, error: RuntimeError) {
        self.state.lock().await.pull_image_error = Some(error);
    }

    /// Simulate an unavailable credential store across stop and reconciliation.
    pub async fn set_cleanup_unavailable(&self, unavailable: bool) {
        self.state.lock().await.cleanup_unavailable = unavailable;
    }

    /// Report whether a test sandbox has bindings without keeping their values.
    pub async fn has_bindings(&self, id: &str) -> bool {
        let state = self.state.lock().await;
        state
            .sandbox_key(id)
            .is_ok_and(|key| state.sandboxes[&key].info.has_managed_bindings)
    }
}

#[derive(Default)]
struct State {
    cleanup_unavailable: bool,
    create_error: Option<RuntimeError>,
    create_stopped: bool,
    pull_image_error: Option<RuntimeError>,
    next_id: u64,
    sandboxes: BTreeMap<String, FakeSandbox>,
    images: BTreeMap<String, ImageInfo>,
}

struct FakeSandbox {
    info: SandboxInfo,
    files: BTreeMap<String, Vec<u8>>,
    running: watch::Sender<bool>,
    history: VecDeque<LogEntry>,
    logs: broadcast::Sender<LogEntry>,
}

impl State {
    fn sandbox_key(&self, selector: &str) -> Result<String> {
        self.sandboxes
            .iter()
            .find(|(name, sandbox)| name.as_str() == selector || sandbox.info.id == selector)
            .map(|(name, _)| name.clone())
            .ok_or_else(|| RuntimeError::NotFound("sandbox not found".into()))
    }

    fn image(&mut self, reference: &str) -> Result<ImageInfo> {
        let reference: oci_spec::distribution::Reference = reference
            .parse()
            .map_err(|_| RuntimeError::Invalid("invalid OCI image reference".into()))?;
        let normalized = reference.whole();
        let image = self.images.entry(normalized.clone()).or_insert_with(|| {
            self.next_id += 1;
            ImageInfo {
                reference: normalized,
                digest: reference
                    .digest()
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_else(|| format!("sha256:{:064x}", self.next_id)),
                size_bytes: 1,
                architecture: std::env::consts::ARCH.to_owned(),
                used_by: Vec::new(),
            }
        });
        Ok(image.clone())
    }

    fn uses(&self, image: &ImageInfo) -> Vec<String> {
        self.sandboxes
            .values()
            .filter(|sandbox| sandbox.info.image_digest.as_deref() == Some(image.digest.as_str()))
            .map(|sandbox| sandbox.info.id.clone())
            .collect()
    }
}

fn running(sandbox: &FakeSandbox) -> Result<()> {
    if sandbox.info.state != SandboxState::Running {
        return Err(RuntimeError::Conflict("sandbox is stopped".into()));
    }
    Ok(())
}

#[async_trait]
impl Runtime for FakeRuntime {
    fn version(&self) -> &str {
        "fake"
    }

    async fn inventory(&self) -> Result<Vec<SandboxInfo>> {
        Ok(self
            .state
            .lock()
            .await
            .sandboxes
            .values()
            .map(|sandbox| sandbox.info.clone())
            .collect())
    }

    async fn create(&self, config: &LaunchConfig) -> Result<SandboxInfo> {
        resources(config)?;
        self.create_pause.wait().await;
        let mut state = self.state.lock().await;
        if let Some(error) = state.create_error.take() {
            return Err(error);
        }
        if state.sandboxes.contains_key(&config.name) {
            return Err(RuntimeError::Conflict("sandbox already exists".into()));
        }
        let image = state.image(&config.image)?;
        state.next_id += 1;
        let running = !std::mem::take(&mut state.create_stopped);
        let info = SandboxInfo {
            id: format!("fake:{}", state.next_id),
            name: config.name.clone(),
            image: Some(image.reference),
            image_digest: Some(image.digest),
            has_managed_bindings: has_bindings(config),
            state: if running {
                SandboxState::Running
            } else {
                SandboxState::Stopped
            },
        };
        state.sandboxes.insert(
            config.name.clone(),
            FakeSandbox {
                info: info.clone(),
                files: BTreeMap::new(),
                running: watch::channel(running).0,
                history: VecDeque::new(),
                logs: broadcast::channel(64).0,
            },
        );
        Ok(info)
    }

    async fn start(&self, id: &str, config: Option<&LaunchConfig>) -> Result<SandboxInfo> {
        self.start_pause.wait().await;
        let mut state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = state
            .sandboxes
            .get_mut(&key)
            .expect("sandbox selected under lock");
        if let Some(config) = config {
            resources(config)?;
            if config.name != key {
                return Err(RuntimeError::Invalid(
                    "configuration belongs to another sandbox".into(),
                ));
            }
        }
        if sandbox.info.state != SandboxState::Running {
            if let Some(config) = config {
                sandbox.info.has_managed_bindings = has_bindings(config);
            }
            sandbox.info.state = SandboxState::Running;
            sandbox.running = watch::channel(true).0;
        } else if config.is_some() {
            return Err(RuntimeError::Conflict("sandbox is already running".into()));
        }
        Ok(sandbox.info.clone())
    }

    async fn stop(&self, id: &str) -> Result<()> {
        self.stop_pause.wait().await;
        let mut state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = state
            .sandboxes
            .get_mut(&key)
            .expect("sandbox selected under lock");
        sandbox.info.state = SandboxState::Stopped;
        sandbox.running.send_replace(false);
        Ok(())
    }

    async fn clear_bindings(&self, id: &str) -> Result<()> {
        let mut state = self.state.lock().await;
        if state.cleanup_unavailable {
            return Err(RuntimeError::Conflict(
                "credential store unavailable".into(),
            ));
        }
        let key = state.sandbox_key(id)?;
        let sandbox = state
            .sandboxes
            .get_mut(&key)
            .expect("sandbox selected under lock");
        if sandbox.info.state != SandboxState::Stopped {
            return Err(RuntimeError::Conflict("sandbox is not stopped".into()));
        }
        sandbox.info.has_managed_bindings = false;
        Ok(())
    }

    async fn delete(&self, id: &str) -> Result<()> {
        let mut state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        if state.sandboxes[&key].info.state != SandboxState::Stopped {
            return Err(RuntimeError::Conflict(
                "stop the sandbox before deleting it".into(),
            ));
        }
        state.sandboxes.remove(&key);
        Ok(())
    }

    async fn list_images(&self) -> Result<Vec<ImageInfo>> {
        self.list_images_pause.wait().await;
        let state = self.state.lock().await;
        Ok(state
            .images
            .values()
            .cloned()
            .map(|mut image| {
                image.used_by = state.uses(&image);
                image
            })
            .collect())
    }

    async fn pull_image(&self, reference: &str) -> Result<ImageInfo> {
        self.pull_image_pause.wait().await;
        let mut state = self.state.lock().await;
        if let Some(error) = state.pull_image_error.take() {
            return Err(error);
        }
        let mut image = state.image(reference)?;
        image.used_by = state.uses(&image);
        Ok(image)
    }

    async fn remove_image(&self, reference: &str) -> Result<()> {
        let mut state = self.state.lock().await;
        let reference = normalize_ref(reference)?;
        let image = state
            .images
            .get(&reference)
            .ok_or_else(|| RuntimeError::NotFound("image not found".into()))?;
        if !state.uses(image).is_empty() {
            return Err(RuntimeError::Conflict("image is used by a sandbox".into()));
        }
        state.images.remove(&reference);
        Ok(())
    }

    async fn prune_images(&self, keep: &[String]) -> Result<Vec<String>> {
        self.prune_images_pause.wait().await;
        let mut state = self.state.lock().await;
        let keep = keep
            .iter()
            .map(|reference| normalize_ref(reference))
            .collect::<Result<Vec<_>>>()?;
        let removed = state
            .images
            .values()
            .filter(|image| {
                !keep.contains(&image.reference)
                    && !keep.iter().any(|reference| {
                        repository_digest(reference) == Some(image.digest.as_str())
                    })
                    && state.uses(image).is_empty()
            })
            .map(|image| image.reference.clone())
            .collect::<Vec<_>>();
        for reference in &removed {
            state.images.remove(reference);
        }
        Ok(removed)
    }

    async fn logs(&self, id: &str, tail: usize, follow: bool) -> Result<LogStream> {
        let state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = &state.sandboxes[&key];
        let history = sandbox
            .history
            .iter()
            .skip(sandbox.history.len().saturating_sub(tail))
            .cloned()
            .collect::<Vec<_>>();
        let mut receiver = sandbox.logs.subscribe();
        Ok(Box::pin(async_stream::try_stream! {
            for entry in history {
                yield entry;
            }
            if follow {
                loop {
                    match receiver.recv().await {
                        Ok(entry) => yield entry,
                        Err(broadcast::error::RecvError::Closed) => break,
                        Err(broadcast::error::RecvError::Lagged(_)) =>
                            Err(RuntimeError::Unavailable("log consumer fell behind".into()))?,
                    }
                }
            }
        }))
    }

    async fn list_files(&self, id: &str, path: &str) -> Result<Vec<FileEntry>> {
        let path = guest_path(path, true)?;
        let state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = &state.sandboxes[&key];
        running(sandbox)?;
        if !DIRECTORIES.contains(&path) {
            return Err(RuntimeError::NotFound("directory not found".into()));
        }
        let directory = if path == "/" {
            String::from("/")
        } else {
            format!("{path}/")
        };
        let mut entries = Vec::new();
        for path in DIRECTORIES {
            if let Some(name) = child_name(path, &directory) {
                entries.push(FileEntry {
                    name,
                    kind: FileKind::Directory,
                    size_bytes: 0,
                });
            }
        }
        for (path, data) in &sandbox.files {
            if let Some(name) = child_name(path, &directory) {
                entries.push(FileEntry {
                    name,
                    kind: FileKind::File,
                    size_bytes: data.len() as u64,
                });
            }
        }
        entries.sort_by(|first, second| first.name.cmp(&second.name));
        Ok(entries)
    }

    async fn read_file(&self, id: &str, path: &str) -> Result<Vec<u8>> {
        let path = guest_path(path, false)?;
        let state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = &state.sandboxes[&key];
        running(sandbox)?;
        sandbox
            .files
            .get(path)
            .cloned()
            .ok_or_else(|| RuntimeError::NotFound("file not found".into()))
    }

    async fn write_file(&self, id: &str, path: &str, data: &[u8]) -> Result<()> {
        let path = guest_path(path, false)?;
        file_size(data.len())?;
        let mut state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = state
            .sandboxes
            .get_mut(&key)
            .expect("sandbox selected under lock");
        running(sandbox)?;
        let (parent, _) = path.rsplit_once('/').expect("absolute path");
        if !DIRECTORIES.contains(&(if parent.is_empty() { "/" } else { parent })) {
            return Err(RuntimeError::NotFound("parent directory not found".into()));
        }
        if DIRECTORIES.contains(&path) {
            return Err(RuntimeError::Conflict("path is a directory".into()));
        }
        sandbox.files.insert(path.to_owned(), data.to_vec());
        Ok(())
    }

    async fn delete_file(&self, id: &str, path: &str) -> Result<()> {
        let path = guest_path(path, false)?;
        let mut state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = state
            .sandboxes
            .get_mut(&key)
            .expect("sandbox selected under lock");
        running(sandbox)?;
        sandbox
            .files
            .remove(path)
            .map(|_| ())
            .ok_or_else(|| RuntimeError::NotFound("file not found".into()))
    }

    async fn terminal(
        &self,
        id: &str,
        _command: &[String],
        rows: u16,
        cols: u16,
    ) -> Result<Terminal> {
        terminal_size(rows, cols)?;
        let state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        let sandbox = &state.sandboxes[&key];
        running(sandbox)?;
        let (send, mut receive) = mpsc::channel(32);
        let (closed, mut close) = watch::channel(false);
        let mut run = sandbox.running.subscribe();
        let control = Arc::new(FakeTerminal {
            send,
            closed,
            running: run.clone(),
            id: sandbox.info.id.clone(),
            state: self.state.clone(),
        });
        let output = stream::poll_fn(move |cx| receive.poll_recv(cx));
        let output = Box::pin(async_stream::stream! {
            tokio::pin!(output);
            loop {
                use futures_util::StreamExt;
                let data = tokio::select! {
                    biased;
                    _ = run.changed() => break,
                    _ = close.changed() => break,
                    data = output.next() => data,
                };
                match data {
                    Some(data) => yield Ok(data),
                    None => break,
                }
            }
        });
        Ok(Terminal { control, output })
    }
}

fn has_bindings(config: &LaunchConfig) -> bool {
    config.gateway.is_some() || !config.secrets.is_empty()
}

fn child_name(path: &str, directory: &str) -> Option<String> {
    path.strip_prefix(directory)
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .map(str::to_owned)
}

struct FakeTerminal {
    send: mpsc::Sender<Vec<u8>>,
    closed: watch::Sender<bool>,
    running: watch::Receiver<bool>,
    id: String,
    state: Arc<Mutex<State>>,
}

impl FakeTerminal {
    fn check(&self) -> Result<()> {
        if *self.closed.borrow() || !*self.running.borrow() || self.running.has_changed().is_err() {
            return Err(RuntimeError::Conflict("terminal is closed".into()));
        }
        Ok(())
    }
}

#[async_trait]
impl TerminalControl for FakeTerminal {
    async fn write(&self, data: &[u8]) -> Result<()> {
        self.check()?;
        let mut running = self.running.clone();
        let mut closed = self.closed.subscribe();
        tokio::select! {
            biased;
            _ = running.changed() => return Err(RuntimeError::Conflict("terminal is closed".into())),
            _ = closed.changed() => return Err(RuntimeError::Conflict("terminal is closed".into())),
            sent = self.send.send(data.to_vec()) => sent
                .map_err(|_| RuntimeError::Conflict("terminal is closed".into()))?,
        }
        let mut state = self.state.lock().await;
        self.check()?;
        let key = state.sandbox_key(&self.id)?;
        let sandbox = state
            .sandboxes
            .get_mut(&key)
            .expect("sandbox selected under lock");
        let entry = LogEntry {
            timestamp: "1970-01-01T00:00:00Z".into(),
            source: "output".into(),
            data: data.to_vec(),
        };
        if sandbox.history.len() >= LOG_HISTORY {
            sandbox.history.pop_front();
        }
        sandbox.history.push_back(entry.clone());
        let _ = sandbox.logs.send(entry);
        Ok(())
    }

    async fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        terminal_size(rows, cols)?;
        self.check()
    }

    async fn close(&self) -> Result<()> {
        self.closed.send_replace(true);
        Ok(())
    }
}
