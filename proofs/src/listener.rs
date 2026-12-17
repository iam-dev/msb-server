//! Host-side listeners: plain HTTP marker listeners on OS-chosen ports, the TLS secret receiver (in
//! process, or run by an operator with admin endpoints), and the metadata-address helper behind
//! `host-net`.
//!
//! Secret handling: the receiver's `/check` never returns, logs, stores or prints the bearer value it
//! is given. It hashes the value, compares digests in constant time, and keeps counters only.
//! `/reflect` is the one endpoint that echoes by design, for non-secret test values.

// Several items are consumed by the proofs added in later tasks.
#![allow(dead_code)]

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result as AResult, anyhow, bail};
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::host::{PROBE_LIMIT, timed};

/// The name the receiver's certificate is issued for: how a guest reaches the host.
pub const RECEIVER_HOST: &str = "host.microsandbox.internal";

//--------------------------------------------------------------------------------------------------
// Listeners
//--------------------------------------------------------------------------------------------------

/// One request a plain listener saw. `path` is the request path without the query string.
/// `Debug` never shows `authorization`: only its length and the first 8 hex characters of its SHA-256.
#[derive(Clone)]
pub struct Hit {
    pub path: String,
    pub authorization: Option<String>,
    pub peer: SocketAddr,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for Hit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let authorization = self.authorization.as_ref().map(|a| {
            let digest = hex::encode(Sha256::digest(a.as_bytes()));
            format!("<redacted len: {}, sha256: {}..>", a.len(), &digest[..8])
        });
        f.debug_struct("Hit")
            .field("path", &self.path)
            .field("authorization", &format_args!("{}", authorization.as_deref().unwrap_or("None")))
            .field("peer", &self.peer)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[derive(Clone, Copy)]
struct Peer(SocketAddr);

thread_local! {
    /// The port of the listener whose `respond` is running; read by `ok_marker`.
    static CURRENT_PORT: Cell<u16> = const { Cell::new(0) };
}

/// 200 with `marker:<port>` of the listener that received the request.
pub fn ok_marker(_hit: &Hit) -> (u16, String) {
    (200, format!("marker:{}", CURRENT_PORT.with(Cell::get)))
}

pub struct Listener {
    pub port: u16,
    pub addr: IpAddr,
    hits: Arc<Mutex<Vec<Hit>>>,
    task: Option<JoinHandle<()>>,
}

struct Recorder {
    hits: Arc<Mutex<Vec<Hit>>>,
    respond: fn(&Hit) -> (u16, String),
    port: u16,
}

async fn record(State(st): State<Arc<Recorder>>, Extension(Peer(peer)): Extension<Peer>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.map(|b| b.to_vec()).unwrap_or_default();
    let hit = Hit {
        path: parts.uri.path().to_string(),
        authorization: parts
            .headers
            .get(header::AUTHORIZATION)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()),
        peer,
        body,
    };
    CURRENT_PORT.with(|p| p.set(st.port));
    let (status, text) = (st.respond)(&hit);
    st.hits.lock().unwrap_or_else(|e| e.into_inner()).push(hit);
    (StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), text).into_response()
}

/// Accept connections until the task is aborted. Dropping the `JoinSet` aborts every connection, so
/// aborting this task releases the port and everything holding it.
async fn serve(listener: TcpListener, router: Router, tls: Option<tokio_rustls::TlsAcceptor>) {
    let mut conns = JoinSet::new();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        while conns.try_join_next().is_some() {}
        let app = router.clone().layer(Extension(Peer(peer)));
        let tls = tls.clone();
        conns.spawn(async move {
            let service = TowerToHyperService::new(app);
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            match tls {
                Some(acceptor) => {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        let _ = builder.serve_connection(TokioIo::new(stream), service).await;
                    }
                }
                None => {
                    let _ = builder.serve_connection(TokioIo::new(stream), service).await;
                }
            }
        });
    }
}

impl Listener {
    /// Plain HTTP on `bind` at an OS-chosen port; every request is recorded and answered by `respond`.
    pub async fn start(bind: IpAddr, respond: fn(&Hit) -> (u16, String)) -> AResult<Listener> {
        Self::start_on(bind, 0, respond).await
    }

    /// As `start`, on a specific port; `Err` if it is taken.
    pub async fn start_on(bind: IpAddr, port: u16, respond: fn(&Hit) -> (u16, String)) -> AResult<Listener> {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let shared = hits.clone();
        Self::launch(bind, port, None, hits, move |port| {
            Router::new().fallback(record).with_state(Arc::new(Recorder { hits: shared, respond, port }))
        })
        .await
    }

    /// Plain HTTP with the caller's router. `hits()` stays empty: the router does its own recording.
    pub async fn start_with(bind: IpAddr, router: Router) -> AResult<Listener> {
        Self::launch(bind, 0, None, Arc::default(), move |_| router).await
    }

    async fn launch(
        bind: IpAddr,
        port: u16,
        tls: Option<tokio_rustls::TlsAcceptor>,
        hits: Arc<Mutex<Vec<Hit>>>,
        router: impl FnOnce(u16) -> Router,
    ) -> AResult<Listener> {
        let socket = TcpListener::bind(SocketAddr::new(bind, port))
            .await
            .with_context(|| format!("binding {bind}:{port}"))?;
        let local = socket.local_addr()?;
        let router = router(local.port());
        let task = tokio::spawn(serve(socket, router, tls));
        Ok(Listener { port: local.port(), addr: local.ip(), hits, task: Some(task) })
    }

    pub fn hits(&self) -> Vec<Hit> {
        self.hits.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn clear(&self) {
        self.hits.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Whether a TCP connection from this process to the listener succeeds.
    pub async fn reachable_from_host(&self) -> bool {
        let ip = if self.addr.is_unspecified() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { self.addr };
        timed("connect to listener", PROBE_LIMIT, async {
            TcpStream::connect((ip, self.port)).await.map(|_| ()).map_err(Into::into)
        })
        .await
        .is_ok()
    }

    /// Stop serving and free the port, closing any open connection.
    pub async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// The receiver
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiverLog {
    /// Every `/check` request: `matched + mismatched + saw_placeholder + no_credential`.
    pub requests: u32,
    pub matched: u32,
    pub mismatched: u32,
    /// The bearer value was an unsubstituted placeholder such as `$MSB_API_KEY`.
    pub saw_placeholder: u32,
    /// No bearer credential at all.
    pub no_credential: u32,
}

#[async_trait]
pub trait ReceiverHandle {
    async fn set_expected(&self, sha256: [u8; 32]) -> AResult<()>;
    async fn log(&self) -> AResult<ReceiverLog>;
    async fn reset(&self) -> AResult<()>;
    fn url(&self) -> String;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    Matched,
    Mismatched,
    Placeholder,
    NoCredential,
}

/// Equal-length-safe constant-time comparison: no early exit on content.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The credential in `Authorization: Bearer <value>`, if that is what the header holds.
fn bearer_value(authorization: &[u8]) -> Option<&[u8]> {
    let split = authorization.iter().position(|b| *b == b' ')?;
    let (scheme, rest) = authorization.split_at(split);
    if !scheme.eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    let value = rest.trim_ascii_start();
    (!value.is_empty()).then_some(value)
}

/// Decide what a `/check` request was. The value is hashed here and never leaves this function.
pub fn classify_bearer(authorization: Option<&[u8]>, expected: Option<[u8; 32]>) -> CheckKind {
    let Some(value) = authorization.and_then(bearer_value) else {
        return CheckKind::NoCredential;
    };
    let digest: [u8; 32] = Sha256::digest(value).into();
    let matches = expected.is_some_and(|e| ct_eq(&digest, &e));
    if matches {
        CheckKind::Matched
    } else if value.starts_with(b"$") {
        CheckKind::Placeholder
    } else {
        CheckKind::Mismatched
    }
}

#[derive(Default)]
struct ReceiverCore {
    expected: Mutex<Option<[u8; 32]>>,
    log: Mutex<ReceiverLog>,
}

impl ReceiverCore {
    fn set_expected(&self, sha256: [u8; 32]) {
        *self.expected.lock().unwrap_or_else(|e| e.into_inner()) = Some(sha256);
    }
    fn log(&self) -> ReceiverLog {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn reset(&self) {
        *self.log.lock().unwrap_or_else(|e| e.into_inner()) = ReceiverLog::default();
    }
    fn count(&self, kind: CheckKind) {
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        log.requests += 1;
        match kind {
            CheckKind::Matched => log.matched += 1,
            CheckKind::Mismatched => log.mismatched += 1,
            CheckKind::Placeholder => log.saw_placeholder += 1,
            CheckKind::NoCredential => log.no_credential += 1,
        }
    }
}

/// `{"matched":true|false}` and nothing else: no echo, no value, no digest.
async fn check(State(core): State<Arc<ReceiverCore>>, headers: HeaderMap) -> Response {
    let expected = *core.expected.lock().unwrap_or_else(|e| e.into_inner());
    let kind = classify_bearer(headers.get(header::AUTHORIZATION).map(|v| v.as_bytes()), expected);
    core.count(kind);
    let body = if kind == CheckKind::Matched { r#"{"matched":true}"# } else { r#"{"matched":false}"# };
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Echo the request: line, every header, then the body. Only for non-secret test values.
async fn reflect(method: Method, OriginalUri(uri): OriginalUri, headers: HeaderMap, body: Bytes) -> Response {
    let mut out = format!("{method} {}\n", uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path()));
    for (name, value) in &headers {
        out.push_str(&format!("{}: {}\n", name.as_str(), String::from_utf8_lossy(value.as_bytes())));
    }
    out.push('\n');
    out.push_str(&String::from_utf8_lossy(&body));
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], out).into_response()
}

async fn admin_get_log(State(core): State<Arc<ReceiverCore>>) -> Json<ReceiverLog> {
    Json(core.log())
}

async fn admin_reset(State(core): State<Arc<ReceiverCore>>) -> Response {
    core.reset();
    ([(header::CONTENT_TYPE, "application/json")], r#"{"reset":true}"#).into_response()
}

async fn admin_put_expected(State(core): State<Arc<ReceiverCore>>, body: Bytes) -> Response {
    let parsed = std::str::from_utf8(&body)
        .ok()
        .and_then(|t| hex::decode(t.trim()).ok())
        .and_then(|v| <[u8; 32]>::try_from(v).ok());
    match parsed {
        Some(digest) => {
            core.set_expected(digest);
            ([(header::CONTENT_TYPE, "application/json")], r#"{"ok":true}"#).into_response()
        }
        None => (StatusCode::BAD_REQUEST, "the body is 64 hex characters").into_response(),
    }
}

/// Any request without the right admin token is a 404, as if the path did not exist.
async fn require_admin(State(admin_digest): State<Arc<[u8; 32]>>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| bearer_value(v.as_bytes()))
        .map(|v| <[u8; 32]>::from(Sha256::digest(v)));
    if presented.is_some_and(|d| ct_eq(&d, &admin_digest[..])) {
        next.run(req).await
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

fn receiver_router(core: Arc<ReceiverCore>, admin: Option<Arc<[u8; 32]>>) -> Router {
    let mut router = Router::new()
        .route("/check", post(check))
        .route("/reflect", post(reflect))
        .with_state(core.clone());
    if let Some(digest) = admin {
        let admin_routes = Router::new()
            .route("/admin/expected", put(admin_put_expected))
            .route("/admin/log", get(admin_get_log))
            .route("/admin/reset", post(admin_reset))
            .route_layer(middleware::from_fn_with_state(digest, require_admin))
            .with_state(core);
        router = router.merge(admin_routes);
    }
    router
}

/// The admin token from its file. Refuses a missing or empty file and, on Unix, one that group or
/// others can read. Errors name the file, never its content.
pub fn read_admin_token(path: &Path) -> AResult<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|e| anyhow!("admin token file {}: {e}", path.display()))?;
    if !meta.is_file() {
        bail!("admin token file {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "admin token file {} is readable by group or others (mode {mode:03o}); chmod 600 it",
                path.display()
            );
        }
    }
    let bytes = std::fs::read(path).map_err(|e| anyhow!("admin token file {}: {e}", path.display()))?;
    let token = bytes.trim_ascii();
    if token.is_empty() {
        bail!("admin token file {} is empty", path.display());
    }
    Ok(token.to_vec())
}

/// Start the operator's receiver: `/check` and `/reflect` plus the admin endpoints, in plain HTTP
/// (the operator puts their own TLS in front). Refuses to start unless the token file is usable.
pub async fn start_admin_receiver(bind: SocketAddr, token_file: &Path) -> AResult<Listener> {
    let token = read_admin_token(token_file)?;
    let digest = Arc::new(<[u8; 32]>::from(Sha256::digest(&token)));
    let router = receiver_router(Arc::new(ReceiverCore::default()), Some(digest));
    Listener::launch(bind.ip(), bind.port(), None, Arc::default(), move |_| router).await
}

/// An in-process HTTPS receiver with a certificate for `host.microsandbox.internal` issued by a CA
/// generated for this run. It binds loopback only: the sandbox gateway reaches the host there.
pub struct Receiver {
    pub listener: Listener,
    pub ca_pem: String,
    core: Arc<ReceiverCore>,
}

fn tls_material() -> AResult<(String, tokio_rustls::TlsAcceptor)> {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.distinguished_name.push(DnType::CommonName, "msb-proofs receiver CA (one run)");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_pem = ca_cert.pem();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(vec![RECEIVER_HOST.to_string()])?;
    leaf_params.distinguished_name.push(DnType::CommonName, RECEIVER_HOST);
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;

    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((ca_pem, tokio_rustls::TlsAcceptor::from(Arc::new(config))))
}

impl Receiver {
    /// POST `/check` compares the SHA-256 of the bearer value with `expected_sha256` and answers
    /// exactly `{"matched":true|false}`. POST `/reflect` echoes the request.
    pub async fn start(expected_sha256: [u8; 32]) -> AResult<Receiver> {
        let (ca_pem, acceptor) = tls_material()?;
        let core = Arc::new(ReceiverCore::default());
        core.set_expected(expected_sha256);
        let router = receiver_router(core.clone(), None);
        let listener =
            Listener::launch(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, Some(acceptor), Arc::default(), move |_| router)
                .await?;
        Ok(Receiver { listener, ca_pem, core })
    }

    pub fn set_expected(&self, sha256: [u8; 32]) {
        self.core.set_expected(sha256);
    }

    pub fn log(&self) -> ReceiverLog {
        self.core.log()
    }
}

#[async_trait]
impl ReceiverHandle for Receiver {
    async fn set_expected(&self, sha256: [u8; 32]) -> AResult<()> {
        self.core.set_expected(sha256);
        Ok(())
    }
    async fn log(&self) -> AResult<ReceiverLog> {
        Ok(self.core.log())
    }
    async fn reset(&self) -> AResult<()> {
        self.core.reset();
        Ok(())
    }
    fn url(&self) -> String {
        format!("https://{RECEIVER_HOST}:{}", self.listener.port)
    }
}

/// An operator-run receiver, driven over its admin endpoints. The admin token stays in this process.
pub struct RemoteReceiver {
    base: String,
    token: String,
    client: reqwest::Client,
}

impl RemoteReceiver {
    pub fn new(url: &str, token_file: &Path) -> AResult<RemoteReceiver> {
        let token = String::from_utf8(read_admin_token(token_file)?)
            .map_err(|_| anyhow!("admin token file {} is not UTF-8", token_file.display()))?;
        let parsed = reqwest::Url::parse(url).with_context(|| format!("receiver url {url:?}"))?;
        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(15));
        let loopback = match parsed.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        match parsed.scheme() {
            "https" => {}
            "http" if loopback => {}
            "http" => bail!(
                "receiver url {url:?} is plain http to a non-loopback host: the admin token would cross \
                 the network in clear; use https"
            ),
            other => bail!("receiver url {url:?} has scheme {other:?}; use https"),
        }
        if loopback {
            builder = builder.no_proxy();
        }
        Ok(RemoteReceiver { base: url.trim_end_matches('/').to_string(), token, client: builder.build()? })
    }

    async fn call(&self, method: Method, path: &str, body: Option<String>) -> AResult<reqwest::Response> {
        let mut req = self.client.request(method.clone(), format!("{}{path}", self.base)).bearer_auth(&self.token);
        if let Some(body) = body {
            req = req.body(body);
        }
        let resp = req.send().await.map_err(|e| anyhow!("{method} {path} on the receiver: {}", e.without_url()))?;
        if !resp.status().is_success() {
            bail!("{method} {path} on the receiver answered {}", resp.status());
        }
        Ok(resp)
    }
}

#[async_trait]
impl ReceiverHandle for RemoteReceiver {
    async fn set_expected(&self, sha256: [u8; 32]) -> AResult<()> {
        self.call(Method::PUT, "/admin/expected", Some(hex::encode(sha256))).await.map(|_| ())
    }
    async fn log(&self) -> AResult<ReceiverLog> {
        let resp = self.call(Method::GET, "/admin/log", None).await?;
        resp.json().await.map_err(|e| anyhow!("the receiver's log was not valid JSON: {}", e.without_url()))
    }
    async fn reset(&self) -> AResult<()> {
        self.call(Method::POST, "/admin/reset", None).await.map(|_| ())
    }
    fn url(&self) -> String {
        self.base.clone()
    }
}

//--------------------------------------------------------------------------------------------------
// host-net: the metadata address
//--------------------------------------------------------------------------------------------------

pub const METADATA_ADDR: &str = "169.254.169.254";
const METADATA_PORT: u16 = 80;
pub const HOST_NET_PID_FILE: &str = "/run/msb-proofs-host-net.pid";
pub const HOST_NET_STATE_FILE: &str = "/run/msb-proofs-host-net.state";

/// Whether something answers on the metadata address. The proof runner only ever calls this.
pub async fn metadata_service_answers() -> bool {
    timed("connect to the metadata address", Duration::from_secs(1), async {
        TcpStream::connect((METADATA_ADDR, METADATA_PORT)).await.map(|_| ()).map_err(Into::into)
    })
    .await
    .is_ok()
}

/// Whether `host-net up` may go ahead. `pid` is the pid file's content, `pid_alive` whether that
/// process is one of ours.
pub fn decide_up(answers: bool, pid: Option<u32>, pid_alive: bool) -> Result<(), String> {
    if let (Some(pid), true) = (pid, pid_alive) {
        return Err(format!("host-net is already up (pid {pid}); run `host-net down` first"));
    }
    if answers {
        return Err(format!(
            "something already answers at {METADATA_ADDR}:{METADATA_PORT}; refusing to start another metadata service"
        ));
    }
    Ok(())
}

pub fn read_pid_file(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

pub fn write_pid_file(path: &Path, pid: u32) -> AResult<()> {
    std::fs::write(path, format!("{pid}\n")).with_context(|| format!("writing {}", path.display()))
}

/// Removes the pid file; `Ok(false)` if there was none.
pub fn remove_pid_file(path: &Path) -> AResult<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

/// What `host-net up` recorded: whether it added the address, and the listener it started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostNetState {
    pub address_added: bool,
    pub pid: Option<u32>,
}

pub fn render_state(state: &HostNetState) -> String {
    let mut out = format!("address_added={}\n", state.address_added);
    if let Some(pid) = state.pid {
        out.push_str(&format!("pid={pid}\n"));
    }
    out
}

pub fn parse_state(text: &str) -> Option<HostNetState> {
    let (mut added, mut pid) = (None, None);
    for line in text.lines() {
        match line.split_once('=')? {
            ("address_added", "true") => added = Some(true),
            ("address_added", "false") => added = Some(false),
            ("pid", v) => pid = Some(v.parse().ok()?),
            _ => return None,
        }
    }
    Some(HostNetState { address_added: added?, pid })
}

pub fn read_state_file(path: &Path) -> Option<HostNetState> {
    parse_state(&std::fs::read_to_string(path).ok()?)
}

pub fn write_state_file(path: &Path, state: &HostNetState) -> AResult<()> {
    std::fs::write(path, render_state(state)).with_context(|| format!("writing {}", path.display()))
}

/// What `host-net down` will do, decided from the recorded state alone. The address is deleted only
/// if `up` recorded adding it; a process is killed only if it is provably the listener `up` started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownActions {
    pub delete_address: bool,
    pub kill_pid: Option<u32>,
    pub notes: Vec<String>,
}

pub fn decide_down(state: Option<&HostNetState>, pid_is_ours: bool) -> DownActions {
    let mut a = DownActions { delete_address: false, kill_pid: None, notes: Vec::new() };
    let Some(state) = state else {
        a.notes.push(format!(
            "no record that host-net up ran: deleting nothing and killing nothing (any {METADATA_ADDR} address was not added by us)"
        ));
        return a;
    };
    match (state.pid, pid_is_ours) {
        (Some(pid), true) => a.kill_pid = Some(pid),
        (Some(pid), false) => a.notes.push(format!(
            "pid {pid} is not the listener host-net up started (gone, or reused by another process): not killing it"
        )),
        (None, _) => a.notes.push("no listener pid was recorded".to_string()),
    }
    if state.address_added {
        a.delete_address = true;
    } else {
        a.notes.push(format!("host-net up did not add {METADATA_ADDR}/32 to lo: leaving the address alone"));
    }
    a
}

/// Whether a process is the listener `up` starts: its executable is `our_exe` and its arguments are
/// exactly `<argv0> host-net serve`.
pub fn process_matches(exe: Option<&Path>, argv: &[String], our_exe: &Path) -> bool {
    exe == Some(our_exe) && argv.len() == 3 && argv[1] == "host-net" && argv[2] == "serve"
}

/// Whether `pid` is, by `/proc`, the `host-net serve` process of this very executable.
fn is_our_listener(pid: u32) -> bool {
    let Ok(our_exe) = std::env::current_exe() else { return false };
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else { return false };
    let argv: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    process_matches(exe.as_deref(), &argv, &our_exe)
}

async fn ip_lo(verb: &str) -> AResult<()> {
    let out = tokio::process::Command::new("ip")
        .args(["addr", verb, &format!("{METADATA_ADDR}/32"), "dev", "lo"])
        .output()
        .await
        .context("running `ip` (is iproute2 installed?)")?;
    if out.status.success() {
        Ok(())
    } else {
        bail!("`ip addr {verb} {METADATA_ADDR}/32 dev lo` failed: {}", String::from_utf8_lossy(&out.stderr).trim())
    }
}

/// `sudo msb-proofs host-net up`: add the address to `lo` and start the listener. What it did is
/// recorded in the state file, which is all `down` will undo.
pub async fn host_net_up() -> AResult<()> {
    if !cfg!(target_os = "linux") {
        bail!("host-net is for Linux hosts; macOS needs no metadata address");
    }
    let pid_file = Path::new(HOST_NET_PID_FILE);
    let state_file = Path::new(HOST_NET_STATE_FILE);
    let pid = read_state_file(state_file).and_then(|s| s.pid);
    decide_up(metadata_service_answers().await, pid, pid.is_some_and(is_our_listener))
        .map_err(|e| anyhow!(e))?;
    ip_lo("add").await?;
    // From here the address is ours; record that before anything else can fail.
    let mut state = HostNetState { address_added: true, pid: None };
    if let Err(e) = write_state_file(state_file, &state) {
        let _ = ip_lo("del").await;
        return Err(e);
    }
    let started = (|| -> AResult<u32> {
        use std::os::unix::process::CommandExt;
        let exe = std::env::current_exe()?;
        let mut child = std::process::Command::new(exe)
            .args(["host-net", "serve"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .context("starting the metadata listener")?;
        let pid = child.id();
        state.pid = Some(pid);
        let recorded = write_state_file(state_file, &state).and_then(|_| write_pid_file(pid_file, pid));
        if let Err(e) = recorded {
            // The child must not outlive a failed record: nothing could stop it later.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(pid)
    })();
    let pid = match started {
        Ok(pid) => pid,
        Err(e) => {
            let _ = ip_lo("del").await;
            let _ = remove_pid_file(state_file);
            let _ = remove_pid_file(pid_file);
            return Err(e);
        }
    };
    for _ in 0..20 {
        if metadata_service_answers().await {
            println!("host-net up: {METADATA_ADDR}/32 on lo, listener pid {pid}");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!("host-net started pid {pid} but nothing answers at {METADATA_ADDR}:{METADATA_PORT}; run `host-net down`")
}

/// `sudo msb-proofs host-net down`: undo exactly what `up` recorded, and say what was and was not
/// done. The state file goes only after its actions have been carried out.
pub async fn host_net_down() -> AResult<()> {
    let pid_file = Path::new(HOST_NET_PID_FILE);
    let state_file = Path::new(HOST_NET_STATE_FILE);
    let state = read_state_file(state_file);
    let actions = decide_down(state.as_ref(), state.as_ref().and_then(|s| s.pid).is_some_and(is_our_listener));
    for note in &actions.notes {
        println!("host-net down: {note}");
    }
    if let Some(pid) = actions.kill_pid {
        let status = tokio::process::Command::new("kill").arg(pid.to_string()).status().await?;
        if !status.success() {
            bail!("could not stop host-net listener pid {pid}; state kept so `down` can be repeated");
        }
        println!("host-net down: stopped listener pid {pid}");
    } else {
        println!("host-net down: no process was killed");
    }
    if actions.delete_address {
        ip_lo("del").await.map_err(|e| anyhow!("{e:#}; state kept so `down` can be repeated"))?;
        println!("host-net down: removed {METADATA_ADDR}/32 from lo");
    } else {
        println!("host-net down: {METADATA_ADDR}/32 was not touched");
    }
    if state.is_some() {
        remove_pid_file(state_file)?;
        remove_pid_file(pid_file)?;
    }
    Ok(())
}

/// The long-running part of `host-net up` (hidden `host-net serve`): a marker listener on the
/// metadata address.
pub async fn host_net_serve() -> AResult<()> {
    let ip: IpAddr = METADATA_ADDR.parse()?;
    let listener = Listener::start_on(ip, METADATA_PORT, ok_marker).await?;
    let _keep = &listener;
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod pure_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    fn sha(s: &str) -> [u8; 32] {
        Sha256::digest(s.as_bytes()).into()
    }

    #[test]
    fn classify_covers_every_case() {
        let e = Some(sha("right"));
        assert_eq!(classify_bearer(Some(b"Bearer right"), e), CheckKind::Matched);
        assert_eq!(classify_bearer(Some(b"bearer right"), e), CheckKind::Matched);
        assert_eq!(classify_bearer(Some(b"Bearer wrong"), e), CheckKind::Mismatched);
        assert_eq!(classify_bearer(Some(b"Bearer $MSB_API_KEY"), e), CheckKind::Placeholder);
        assert_eq!(classify_bearer(Some(b"Bearer "), e), CheckKind::NoCredential);
        assert_eq!(classify_bearer(Some(b"Basic abc"), e), CheckKind::NoCredential);
        assert_eq!(classify_bearer(None, e), CheckKind::NoCredential);
        assert_eq!(classify_bearer(Some(b"Bearer right"), None), CheckKind::Mismatched);
        // A value that happens to be the expected one wins over the placeholder test.
        assert_eq!(classify_bearer(Some(b"Bearer $odd"), Some(sha("$odd"))), CheckKind::Matched);
        assert_eq!(classify_bearer(Some(b"Bearer \xff\xfe"), e), CheckKind::Mismatched);
    }

    #[test]
    fn constant_time_compare_is_correct() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn admin_token_file_must_be_present_non_empty_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t");
        let err = read_admin_token(&p).unwrap_err().to_string();
        assert!(err.contains("admin token"), "{err}");
        std::fs::write(&p, "  \n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_admin_token(&p).unwrap_err().to_string().contains("empty"));
        std::fs::write(&p, "s3cr3t-admin\n").unwrap();
        for mode in [0o640, 0o604, 0o644, 0o660] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = read_admin_token(&p).unwrap_err().to_string();
            assert!(err.contains("group or others"), "{mode:o}: {err}");
            assert!(!err.contains("s3cr3t-admin"));
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_admin_token(&p).unwrap(), b"s3cr3t-admin");
    }

    #[test]
    fn hit_debug_never_shows_the_authorization_value() {
        let hit = Hit {
            path: "/p".into(),
            authorization: Some("Bearer sk-live-secret".into()),
            peer: "127.0.0.1:1".parse().unwrap(),
            body: b"b".to_vec(),
        };
        let dbg = format!("{hit:?}");
        assert!(!dbg.contains("sk-live-secret") && !dbg.contains("Bearer"), "{dbg}");
        let prefix = &hex::encode(Sha256::digest(b"Bearer sk-live-secret"))[..8];
        assert!(dbg.contains("len: 21") && dbg.contains(prefix), "{dbg}");
        let none = Hit { authorization: None, ..hit };
        assert!(format!("{none:?}").contains("authorization: None"));
    }

    #[test]
    fn a_remote_receiver_over_plain_http_must_be_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t");
        std::fs::write(&p, "tok\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = RemoteReceiver::new("http://receiver.example.net", &p).err().expect("refused").to_string();
        assert!(err.contains("https"), "{err}");
        assert!(RemoteReceiver::new("http://127.0.0.1:8080", &p).is_ok());
        assert!(RemoteReceiver::new("http://localhost:8080", &p).is_ok());
        assert!(RemoteReceiver::new("http://[::1]:8080", &p).is_ok());
        assert!(RemoteReceiver::new("https://receiver.example.net", &p).is_ok());
        assert!(RemoteReceiver::new("ftp://receiver.example.net", &p).is_err());
    }

    #[test]
    fn down_with_no_state_does_nothing_and_says_so() {
        let a = decide_down(None, true);
        assert!(!a.delete_address && a.kill_pid.is_none());
        assert!(a.notes.iter().any(|n| n.contains("no record")), "{a:?}");
    }

    #[test]
    fn down_undoes_only_what_up_recorded() {
        let added = HostNetState { address_added: true, pid: Some(41) };
        let a = decide_down(Some(&added), true);
        assert!(a.delete_address && a.kill_pid == Some(41), "{a:?}");
        let a = decide_down(Some(&added), false);
        assert!(a.delete_address && a.kill_pid.is_none(), "{a:?}");
        assert!(a.notes.iter().any(|n| n.contains("not the listener")), "{a:?}");
        let not_added = HostNetState { address_added: false, pid: Some(41) };
        let a = decide_down(Some(&not_added), true);
        assert!(!a.delete_address, "{a:?}");
        assert!(a.notes.iter().any(|n| n.contains("did not add")), "{a:?}");
        let no_pid = HostNetState { address_added: true, pid: None };
        let a = decide_down(Some(&no_pid), false);
        assert!(a.delete_address && a.kill_pid.is_none(), "{a:?}");
    }

    #[test]
    fn process_identity_needs_exe_and_exact_arguments() {
        let exe = Path::new("/usr/bin/msb-proofs");
        let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let ok = argv(&["/usr/bin/msb-proofs", "host-net", "serve"]);
        assert!(process_matches(Some(exe), &ok, exe));
        assert!(!process_matches(Some(Path::new("/bin/sleep")), &ok, exe), "other exe");
        assert!(!process_matches(None, &ok, exe), "exe unreadable");
        assert!(!process_matches(Some(exe), &argv(&["x", "host-net", "serve", "extra"]), exe));
        assert!(!process_matches(Some(exe), &argv(&["x", "host-net"]), exe));
        assert!(!process_matches(Some(exe), &argv(&["x", "--keep", "host-net", "serve"]), exe));
        assert!(!process_matches(Some(exe), &argv(&["x", "host-net", "up"]), exe));
    }

    #[test]
    fn state_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("host-net.state");
        assert_eq!(read_state_file(&p), None);
        for st in [
            HostNetState { address_added: true, pid: Some(4242) },
            HostNetState { address_added: false, pid: None },
            HostNetState { address_added: true, pid: None },
        ] {
            write_state_file(&p, &st).unwrap();
            assert_eq!(read_state_file(&p), Some(st));
        }
        std::fs::write(&p, "garbage").unwrap();
        assert_eq!(read_state_file(&p), None);
        assert_eq!(parse_state("address_added=yes\n"), None);
    }

    #[test]
    fn host_net_up_refuses_when_something_answers_or_is_already_up() {
        assert!(decide_up(false, None, false).is_ok());
        assert!(decide_up(true, None, false).unwrap_err().contains("already answers"));
        assert!(decide_up(false, Some(77), true).unwrap_err().contains("already up"));
        // A stale pid file (process gone) does not block, but something answering still does.
        assert!(decide_up(false, Some(77), false).is_ok());
        assert!(decide_up(true, Some(77), true).is_err());
    }

    #[test]
    fn pid_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("host-net.pid");
        assert_eq!(read_pid_file(&p), None);
        write_pid_file(&p, 4242).unwrap();
        assert_eq!(read_pid_file(&p), Some(4242));
        std::fs::write(&p, "not a pid").unwrap();
        assert_eq!(read_pid_file(&p), None);
        assert!(remove_pid_file(&p).unwrap());
        assert!(!remove_pid_file(&p).unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn sha(s: &str) -> [u8; 32] {
        Sha256::digest(s.as_bytes()).into()
    }

    fn plain_client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(10)).build().unwrap()
    }

    /// A client that trusts the receiver's per-run CA and reaches it by its certificate name.
    fn tls_client(r: &Receiver) -> (reqwest::Client, String) {
        let ca = reqwest::Certificate::from_pem(r.ca_pem.as_bytes()).unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(10))
            .add_root_certificate(ca)
            .resolve("host.microsandbox.internal", SocketAddr::new(LOOPBACK, r.listener.port))
            .build()
            .unwrap();
        (client, format!("https://host.microsandbox.internal:{}", r.listener.port))
    }

    #[tokio::test]
    async fn listener_records_hits_on_an_os_chosen_port() {
        let l = Listener::start(LOOPBACK, ok_marker).await.unwrap();
        assert_ne!(l.port, 0);
        let body = plain_client()
            .post(format!("http://127.0.0.1:{}/probe", l.port))
            .header("authorization", "Bearer abc")
            .body("hello")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, format!("marker:{}", l.port));
        let hits = l.hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/probe");
        assert_eq!(hits[0].body, b"hello");
        assert_eq!(hits[0].authorization.as_deref(), Some("Bearer abc"));
        assert!(hits[0].peer.ip().is_loopback());
        assert!(l.reachable_from_host().await);
        l.clear();
        assert!(l.hits().is_empty());
        l.stop().await;
    }

    #[tokio::test]
    async fn two_listeners_get_different_ports() {
        let a = Listener::start(LOOPBACK, ok_marker).await.unwrap();
        let b = Listener::start(LOOPBACK, ok_marker).await.unwrap();
        assert_ne!(a.port, b.port);
        a.stop().await;
        b.stop().await;
    }

    #[tokio::test]
    async fn start_on_fails_when_port_is_taken() {
        let a = Listener::start(LOOPBACK, ok_marker).await.unwrap();
        assert!(Listener::start_on(LOOPBACK, a.port, ok_marker).await.is_err());
        a.stop().await;
    }

    #[tokio::test]
    async fn stop_frees_the_port() {
        let a = Listener::start(LOOPBACK, ok_marker).await.unwrap();
        let port = a.port;
        // An open keep-alive connection must not keep the port.
        let client = plain_client();
        client.get(format!("http://127.0.0.1:{port}/x")).send().await.unwrap();
        a.stop().await;
        let again = Listener::start_on(LOOPBACK, port, ok_marker).await.unwrap();
        assert_eq!(again.port, port);
        again.stop().await;
    }

    #[tokio::test]
    async fn receiver_check_never_returns_the_value() {
        let secret = "sk-test-value-123456";
        let r = Receiver::start(sha(secret)).await.unwrap();
        let (client, base) = tls_client(&r);
        let resp = client.post(format!("{base}/check")).bearer_auth(secret).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.text().await.unwrap();
        assert_eq!(body, r#"{"matched":true}"#);
        assert!(!body.contains(secret));
        assert!(r.listener.hits().is_empty(), "the check path stores no hit that could carry the value");
        assert_eq!(r.log(), ReceiverLog { requests: 1, matched: 1, ..Default::default() });
        let debug = format!("{:?}", r.log());
        assert!(!debug.contains(secret));
        r.listener.stop().await;
    }

    #[tokio::test]
    async fn receiver_counts_mismatch_and_placeholder() {
        let r = Receiver::start(sha("right")).await.unwrap();
        let (client, base) = tls_client(&r);
        let check = |auth: Option<&'static str>| {
            let client = client.clone();
            let url = format!("{base}/check");
            async move {
                let mut req = client.post(url);
                if let Some(a) = auth {
                    req = req.header("authorization", a);
                }
                req.send().await.unwrap().text().await.unwrap()
            }
        };
        assert_eq!(check(Some("Bearer wrong")).await, r#"{"matched":false}"#);
        assert_eq!(check(Some("Bearer $MSB_API_KEY")).await, r#"{"matched":false}"#);
        assert_eq!(check(None).await, r#"{"matched":false}"#);
        assert_eq!(check(Some("Basic abc")).await, r#"{"matched":false}"#);
        assert_eq!(check(Some("Bearer right")).await, r#"{"matched":true}"#);
        let log = r.log();
        assert_eq!(log.mismatched, 1);
        assert_eq!(log.saw_placeholder, 1);
        assert_eq!(log.no_credential, 2);
        assert_eq!(log.matched, 1);
        assert_eq!(log.requests, 5);
        r.set_expected(sha("other"));
        assert_eq!(check(Some("Bearer right")).await, r#"{"matched":false}"#);
        r.listener.stop().await;
    }

    #[tokio::test]
    async fn reflect_returns_headers_query_and_body() {
        let r = Receiver::start(sha("x")).await.unwrap();
        let (client, base) = tls_client(&r);
        let text = client
            .post(format!("{base}/reflect?q=Z"))
            .header("X-Other", "Y")
            .body("BODY-B")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(text.contains("x-other: Y"), "{text}");
        assert!(text.contains("/reflect?q=Z"), "{text}");
        assert!(text.contains("q=Z"), "{text}");
        assert!(text.contains("BODY-B"), "{text}");
        r.listener.stop().await;
    }

    fn token_file(dir: &Path, token: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("admin.token");
        std::fs::write(&p, format!("{token}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    #[tokio::test]
    async fn admin_endpoints_need_the_admin_token() {
        let dir = tempfile::tempdir().unwrap();
        let admin = "admin-token-for-test";
        let path = token_file(dir.path(), admin);
        let l = start_admin_receiver(SocketAddr::new(LOOPBACK, 0), &path).await.unwrap();
        let base = format!("http://127.0.0.1:{}", l.port);
        let c = plain_client();

        for req in [
            c.get(format!("{base}/admin/log")),
            c.get(format!("{base}/admin/log")).bearer_auth("wrong"),
            c.put(format!("{base}/admin/expected")).body(hex::encode(sha("v"))),
            c.post(format!("{base}/admin/reset")),
        ] {
            assert_eq!(req.send().await.unwrap().status(), 404);
        }
        // A rejected request changed nothing.
        let remote = RemoteReceiver::new(&base, &path).unwrap();
        assert_eq!(remote.log().await.unwrap(), ReceiverLog::default());

        let secret = "rotating-value-1";
        remote.set_expected(sha(secret)).await.unwrap();
        let check = |v: &'static str| {
            let (c, url) = (c.clone(), format!("{base}/check"));
            async move { c.post(url).bearer_auth(v).send().await.unwrap().text().await.unwrap() }
        };
        assert_eq!(check("rotating-value-1").await, r#"{"matched":true}"#);
        remote.set_expected(sha("rotating-value-2")).await.unwrap();
        assert_eq!(check("rotating-value-1").await, r#"{"matched":false}"#);
        assert_eq!(check("rotating-value-2").await, r#"{"matched":true}"#);
        let log = remote.log().await.unwrap();
        assert_eq!((log.requests, log.matched, log.mismatched), (3, 2, 1));
        let raw = c.get(format!("{base}/admin/log")).bearer_auth(admin).send().await.unwrap();
        assert_eq!(raw.status(), 200);
        let json = raw.text().await.unwrap();
        assert!(json.contains("\"matched\":2"), "{json}");
        assert!(!json.contains(secret) && !json.contains(admin));
        remote.reset().await.unwrap();
        assert_eq!(remote.log().await.unwrap(), ReceiverLog::default());
        assert_eq!(remote.url(), base);
        l.stop().await;
    }
}
