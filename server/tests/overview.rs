use std::{path::Path, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use msb_runtime::FakeRuntime;
use msb_server::{AppState, Mode, app, audit::AuditEvent, control, store::Store};
use serde_json::{Value, json};
use tower::ServiceExt;

const AUTHORITY: &str = "control.example";
const PASSWORD: &str = "a sufficiently long password";

fn open(path: &Path, mode: Mode) -> AppState {
    AppState::open(path, mode, AUTHORITY.into()).unwrap()
}

async fn router(state: &AppState) -> Router {
    let control = control::routes(
        state.clone(),
        Arc::new(FakeRuntime::default()),
        true,
        state.mode == Mode::Local,
        None,
    )
    .await
    .unwrap();
    app(state.clone(), control)
}

async fn login(router: &Router, username: &str) -> String {
    let request = Request::post("/api/v1/login")
        .header("host", AUTHORITY)
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"username": username, "password": PASSWORD}).to_string(),
        ))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn refusals(router: &Router, (header, value): (&str, &str)) -> Value {
    let request = Request::get("/api/v1/overview")
        .header("host", AUTHORITY)
        .header(header, value)
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice::<Value>(&body).unwrap()["refusals"].clone()
}

#[tokio::test]
async fn overview_uses_actor_ids_after_a_username_is_reassigned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let snapshot = dir.path().join("backup");
    let state = open(&path, Mode::Server);
    state.store.init_admin("admin", PASSWORD, false).unwrap();
    state
        .store
        .write(|tx| {
            tx.execute_batch(
                "INSERT INTO users SELECT 'previous', 'shared', password_hash, 0, 1, created_at
         FROM users WHERE username = 'admin';
         CREATE TABLE refusals(actor TEXT,reason TEXT,time INTEGER);
         INSERT INTO refusals VALUES ('shared', 'host quota reached', unixepoch());",
            )
        })
        .unwrap();
    state
        .store
        .audit(&AuditEvent::new(
            "previous",
            "sandbox.start",
            "old-sandbox",
            "denied",
            "host quota reached",
        ))
        .unwrap();
    state.store.backup(&snapshot).unwrap();
    state
        .store
        .write(|tx| {
            tx.execute_batch(
                "DELETE FROM users WHERE id = 'previous';
                 INSERT INTO users SELECT 'current', 'shared', password_hash, 0, 1, created_at
                 FROM users WHERE username = 'admin';",
            )
        })
        .unwrap();
    drop(state);

    Store::restore(&path, &snapshot, Mode::Server).unwrap();
    let state = open(&path, Mode::Server);
    let router = router(&state).await;
    let current = login(&router, "shared").await;
    let admin = login(&router, "admin").await;
    assert_eq!(refusals(&router, ("cookie", &current)).await, json!([]));

    state
        .store
        .audit(&AuditEvent::new(
            "current",
            "gateway.refuse",
            "current-sandbox",
            "deny",
            "gateway access denied",
        ))
        .unwrap();
    let visible = refusals(&router, ("cookie", &current)).await;
    assert_eq!(visible.as_array().unwrap().len(), 1);
    assert_eq!(visible[0]["username"], "shared");
    assert_eq!(visible[0]["reason"], "gateway access denied");
    let all = refusals(&router, ("cookie", &admin)).await;
    assert_eq!(all.as_array().unwrap().len(), 2);
    assert_eq!(all[0], visible[0]);
    assert_eq!(all[1]["username"], ":restored:previous");
    assert_eq!(all[1]["reason"], "host quota reached");
}

#[tokio::test]
async fn overview_refusals_follow_general_audit_retention() {
    let dir = tempfile::tempdir().unwrap();
    let state = open(&dir.path().join("db"), Mode::Local);
    let router = router(&state).await;
    let token = format!("Bearer {}", state.local_token().unwrap());
    let authorization = ("authorization", token.as_str());
    let (fresh, expired) = state.store.write(|tx| -> rusqlite::Result<(i64, i64)> {
        tx.execute_batch(
            "INSERT INTO audit_events (event_id, time, actor, action, target, outcome, reason, versions)
             VALUES ('fresh-start', unixepoch()-129600, 'local', 'sandbox.start', 'box', 'denied', 'host quota reached', '{}'),
                    ('fresh-gateway', unixepoch()-129600, 'local', 'gateway.refuse', 'box', 'deny', 'gateway access denied', '{}'),
                    ('old-start', unixepoch()-259200, 'local', 'sandbox.start', 'box', 'denied', 'user quota reached', '{}'),
                    ('old-gateway', unixepoch()-259200, 'local', 'gateway.refuse', 'box', 'deny', 'gateway unavailable', '{}'),
                    ('old-unknown', unixepoch()-259200, 'local', 'gateway.refuse', 'box', 'deny', 'unrecognized reason', '{\"sandbox\":\"box\"}'),
                    ('failed-launch', unixepoch(), 'local', 'sandbox.start', 'box', 'failed', 'runtime error', '{}'),
                    ('gateway-call', unixepoch(), 'local', 'gateway.call', 'box', 'deny', 'not a refusal', '{}'),
                    ('unknown-actor', unixepoch(), 'missing', 'sandbox.start', 'box', 'denied', 'unknown actor', '{}');
             INSERT INTO refusals VALUES ('local', 'expired legacy reason', unixepoch()-259200),
                                         ('local', 'retained legacy reason', unixepoch()-129600);",
        )?;
        let time = |id| tx.query_row("SELECT time FROM audit_events WHERE event_id = ?", [id], |r| r.get(0));
        Ok((time("fresh-start")?, time("old-start")?))
    }).unwrap();

    let gateway = json!({"username": "local", "reason": "gateway access denied", "time": fresh});
    let launch = json!({"username": "local", "reason": "host quota reached", "time": fresh});
    assert_eq!(
        refusals(&router, authorization).await,
        json!([
            gateway,
            launch,
            {"username": "local", "reason": "gateway request refused", "time": expired},
            {"username": "local", "reason": "gateway unavailable", "time": expired},
            {"username": "local", "reason": "user quota reached", "time": expired},
        ])
    );

    state.store.prune_audit(2, 1).unwrap();
    assert_eq!(
        refusals(&router, authorization).await,
        json!([gateway, launch])
    );
    state
        .store
        .read(|db| -> rusqlite::Result<()> {
            let mut query = db.prepare("SELECT reason FROM refusals ORDER BY rowid")?;
            let remaining = query
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(remaining, ["retained legacy reason"]);
            Ok(())
        })
        .unwrap();
}
