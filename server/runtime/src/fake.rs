use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::stream;
use tokio::sync::{Mutex, broadcast, mpsc, watch};

use crate::validate::{file_size, guest_path, resources, terminal_size};
use crate::*;

const LOG_HISTORY: usize = 1024;
const DIRECTORIES: &[&str] = &["/", "/etc", "/home", "/root", "/tmp", "/usr", "/var"];

#[derive(Default)]
pub struct FakeRuntime {
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    next_id: u64,
    sandboxes: BTreeMap<String, FakeSandbox>,
    images: BTreeMap<String, ImageInfo>,
}

struct FakeSandbox {
    info: SandboxInfo,
    image_digest: String,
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
                    .map(str::to_owned)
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
            .filter(|sandbox| sandbox.image_digest == image.digest)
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
        let mut state = self.state.lock().await;
        if state.sandboxes.contains_key(&config.name) {
            return Err(RuntimeError::Conflict("sandbox already exists".into()));
        }
        let image = state.image(&config.image)?;
        state.next_id += 1;
        let info = SandboxInfo {
            id: format!("fake:{}", state.next_id),
            name: config.name.clone(),
            image: Some(image.reference),
            state: SandboxState::Running,
        };
        state.sandboxes.insert(
            config.name.clone(),
            FakeSandbox {
                info: info.clone(),
                image_digest: image.digest,
                files: BTreeMap::new(),
                running: watch::channel(true).0,
                history: VecDeque::new(),
                logs: broadcast::channel(64).0,
            },
        );
        Ok(info)
    }

    async fn start(&self, id: &str, config: Option<&LaunchConfig>) -> Result<SandboxInfo> {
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
            sandbox.info.state = SandboxState::Running;
            sandbox.running = watch::channel(true).0;
        } else if config.is_some() {
            return Err(RuntimeError::Conflict("sandbox is already running".into()));
        }
        Ok(sandbox.info.clone())
    }

    async fn stop(&self, id: &str) -> Result<()> {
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

    async fn delete(&self, id: &str) -> Result<()> {
        let mut state = self.state.lock().await;
        let key = state.sandbox_key(id)?;
        state.sandboxes.remove(&key);
        Ok(())
    }

    async fn list_images(&self) -> Result<Vec<ImageInfo>> {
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
        let mut state = self.state.lock().await;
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
                    && !keep.contains(&image.digest)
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
