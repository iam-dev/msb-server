//! Protected operations shared by local mode and the service.
use crate::{
    AppState, Principal,
    audit::{AuditEvent, record},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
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
mod resources;
mod store;
use guest::*;
use lifecycle::*;
use resources::*;
use store::*;

#[derive(Debug)]
struct Fault(StatusCode, &'static str);
impl Fault {
    fn bad(s: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, s)
    }
    fn deny() -> Self {
        Self(StatusCode::FORBIDDEN, "access denied")
    }
    fn missing() -> Self {
        Self(StatusCode::NOT_FOUND, "not found")
    }
    fn internal() -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, "state unavailable")
    }
    fn conflict(s: &'static str) -> Self {
        Self(StatusCode::CONFLICT, s)
    }
    fn unavailable(s: &'static str) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, s)
    }
}
impl From<rusqlite::Error> for Fault {
    fn from(_: rusqlite::Error) -> Self {
        Self::internal()
    }
}
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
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
    operations: tokio::sync::Mutex<()>,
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
    AuditEvent::new(&p.id, action, id, "success", "")
}
fn runtime_error<E>(_: E) -> Fault {
    Fault::unavailable("runtime operation failed; check host readiness")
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
        gateway,
    });
    let bg = c.clone();
    tokio::spawn(async move {
        loop {
            if let Err(e) = reconcile(&bg).await {
                bg.trusted.store(false, Ordering::Release);
                tracing::warn!("reconciliation: {}", e.1);
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });
    let r = Router::new()
        .route("/overview", get(overview))
        .route("/settings", get(read_settings).put(update_settings))
        .route("/sandboxes", get(list_boxes).post(create))
        .route("/sandboxes/restart-outdated", post(restart_outdated))
        .route("/sandboxes/{id}", get(detail).delete(remove))
        .route("/sandboxes/{id}/start", post(start))
        .route("/sandboxes/{id}/stop", post(stop))
        .route("/sandboxes/{id}/logs", get(logs))
        .route("/sandboxes/{id}/terminal", get(terminal))
        .route(
            "/sandboxes/{id}/files",
            get(files).put(upload).delete(delete_file),
        )
        .route("/images", get(images).post(pull).delete(remove_image))
        .route("/images/prune", post(prune))
        .route("/gateway", get(gateway::status))
        .route("/models/{id}/probe", post(gateway::probe))
        .route("/gateway/sessions/{id}", delete(revoke))
        .route("/policies/{id}/history", get(versions))
        .merge(resource_routes())
        .layer(Extension(c));
    Ok(Router::new().nest("/api/v1", r))
}
