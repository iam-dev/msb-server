//! Protected operations shared by local mode and the service.
use crate::{
    AppState, Credential, Principal,
    audit::{AuditEvent, record},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get as route_get, post, put},
};
use msb_runtime::{Runtime, SandboxState};
use rusqlite::{Connection, Transaction, params};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use uuid::Uuid;
mod admission;
mod gateway;
mod guest;
mod lifecycle;
mod metrics;
mod opencode;
mod quotas;
mod resources;
mod store;
use guest::*;
use lifecycle::*;
use resources::*;
use store::*;

#[derive(Debug)]
struct Fault(StatusCode, &'static str, Vec<String>);
impl Fault {
    fn new(status: StatusCode, message: &'static str) -> Self {
        Self(status, message, Vec::new())
    }

    fn bad(s: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, s)
    }
    fn deny() -> Self {
        Self::new(StatusCode::FORBIDDEN, "access denied")
    }
    fn missing() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not found")
    }
    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "state unavailable")
    }
    fn conflict(s: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, s)
    }
    fn unavailable(s: &'static str) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, s)
    }
}
impl From<rusqlite::Error> for Fault {
    fn from(_: rusqlite::Error) -> Self {
        Self::internal()
    }
}
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        let body = if self.2.is_empty() {
            json!({"error":self.1})
        } else {
            json!({"error":format!("{} ({})",self.1,self.2.join(", ")),"affected":self.2})
        };
        (self.0, Json(body)).into_response()
    }
}
type Result<T> = std::result::Result<T, Fault>;
type Reply = Result<Json<Value>>;
type C = Arc<Control>;
struct Control {
    app: AppState,
    rt: Arc<dyn Runtime>,
    demo: bool,
    local: bool,
    vault: Vault,
    trusted: AtomicBool,
    operations: Arc<tokio::sync::Mutex<()>>,
    image_writes: tokio::sync::Mutex<()>,
    template_writes: tokio::sync::Mutex<()>,
    gateway: gateway::Gateway,
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn admin(p: &Principal) -> Result<()> {
    if p.admin { Ok(()) } else { Err(Fault::deny()) }
}
fn authorize(p: &Principal, b: &Value) -> Result<()> {
    if p.admin || b["owner"] == p.id {
        Ok(())
    } else {
        Err(Fault::missing())
    }
}
fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}
fn num(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_default()
}
fn strings(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}
fn grant(p: &Principal, v: &Value) -> bool {
    p.admin
        || v["public"] == true
        || strings(&v["users"]).any(|id| id == p.id)
        || strings(&v["groups"]).any(|id| p.groups.iter().any(|g| g == id))
}
fn event(p: &Principal, action: &'static str, id: &str) -> AuditEvent {
    AuditEvent::new(&p.username, action, id, "success", "")
}
fn runtime_error<E>(_: E) -> Fault {
    Fault::unavailable("runtime operation failed; check host readiness")
}

/// Recover orphaned gateway reservations during service startup.
/// Call after initializing the control routes, while holding the database's exclusive
/// instance lease and before serving requests.
pub fn recover_interrupted_calls(store: &crate::store::Store) -> rusqlite::Result<()> {
    store.write(gateway::recover_interrupted)
}

pub async fn routes(
    app: AppState,
    rt: Arc<dyn Runtime>,
    demo: bool,
    local: bool,
    key: Option<&[u8]>,
) -> anyhow::Result<Router<AppState>> {
    let gateway = gateway::Gateway::default();
    app.store.write(|tx| -> rusqlite::Result<()> {
        migrate(tx).map_err(|_| rusqlite::Error::InvalidQuery)?;
        gateway::migrate(tx)?;
        opencode::migrate(tx).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if !local {
            quotas::migrate(tx)?;
        }
        tx.execute_batch("CREATE TABLE IF NOT EXISTS runtime_binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),demo INTEGER NOT NULL);")?;
        tx.execute("INSERT OR IGNORE INTO runtime_binding VALUES(1,?)",[demo])?;
        let persisted:bool=tx.query_row("SELECT demo FROM runtime_binding WHERE singleton=1",[],|row|row.get(0))?;
        if persisted!=demo {return Err(rusqlite::Error::InvalidParameterName("use separate data directories for demo and live runtimes".into()))}
        Ok(())
    })?;
    let c = Arc::new(Control {
        app,
        rt,
        demo,
        local,
        vault: Vault::new(key)?,
        trusted: AtomicBool::new(false),
        operations: Default::default(),
        image_writes: Default::default(),
        template_writes: Default::default(),
        gateway,
    });
    if let Err(e) = reconcile(&c).await {
        tracing::warn!("initial inventory unavailable: {}", e.1);
    }
    anyhow::ensure!(
        !c.app.store.needs_restore_reconciliation()?,
        "restore reconciliation is incomplete; check the runtime inventory"
    );
    let signal = Arc::new(tokio::sync::Notify::new());
    let wake = signal.clone();
    let control = Arc::downgrade(&c);
    c.app
        .on_disable
        .set(Box::new(move |ids| {
            if let Some(c) = control.upgrade() {
                for id in ids {
                    gateway::cancel(&c, id);
                }
                wake.notify_one();
            }
        }))
        .map_err(|_| anyhow::anyhow!("control routes already registered"))?;
    let bg = Arc::downgrade(&c);
    tokio::spawn(async move {
        loop {
            tokio::select! { _=tokio::time::sleep(std::time::Duration::from_secs(2))=>(), _=signal.notified()=>() }
            let Some(bg) = bg.upgrade() else { break };
            if let Err(e) = reconcile(&bg).await {
                bg.trusted.store(false, Ordering::Release);
                tracing::warn!("reconciliation: {}", e.1);
            }
        }
    });
    let mut r = Router::new()
        .route("/overview", route_get(overview))
        .route("/settings", route_get(read_settings).put(update_settings))
        .route("/sandboxes", route_get(list_boxes).post(create))
        .route("/sandboxes/restart-outdated", post(restart_outdated))
        .route("/sandboxes/{id}", route_get(detail).delete(remove))
        .route("/sandboxes/{id}/start", post(start))
        .route("/sandboxes/{id}/stop", post(stop))
        .route("/sandboxes/{id}/cancel", post(cancel_launch))
        .route("/sandboxes/{id}/logs", route_get(logs))
        .route(
            "/sandboxes/{id}/gateway-refusals",
            route_get(gateway_refusals),
        )
        .route("/sandboxes/{id}/terminal", route_get(terminal))
        .route(
            "/sandboxes/{id}/files",
            route_get(files)
                .put(upload)
                .delete(delete_file)
                .layer(axum::extract::DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route("/images", route_get(images).post(pull).delete(remove_image))
        .route("/images/prune", post(prune))
        .route("/gateway", route_get(gateway::status))
        .route("/models/{id}/probe", post(gateway::probe))
        .route("/gateway/sessions/{id}", delete(revoke))
        .route("/policies/{id}/history", route_get(versions))
        .merge(resource_routes());
    if !local {
        r = r
            .route("/users/{id}/stop-sandboxes", post(stop_user_sandboxes))
            .route("/quotas", route_get(quotas::list))
            .route("/quotas/{scope}/{id}", put(quotas::update));
    }
    Ok(Router::new().nest("/api/v1", r.layer(Extension(c))))
}

fn ready(c: &Control) -> Result<()> {
    if !c.trusted.load(Ordering::Acquire) || c.app.store.needs_restore_reconciliation()? {
        return Err(Fault::unavailable("runtime inventory unavailable"));
    }
    Ok(())
}

fn recheck(c: &Control, db: &Connection, cred: &Credential) -> Result<Principal> {
    cred.recheck_in(&c.app, db).map_err(|_| Fault::deny())
}
