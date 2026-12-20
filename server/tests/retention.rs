use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
};
use msb_runtime::FakeRuntime;
use msb_server::{AppState, Mode, app, control};
use serde_json::{Value, json};
use tower::ServiceExt;

const AUTHORITY: &str = "control.example";
const PASSWORD: &str = "a sufficiently long password";

async fn open(state: &AppState) -> Router {
    let routes = control::routes(
        state.clone(),
        Arc::new(FakeRuntime::default()),
        true,
        state.mode == Mode::Local,
        None,
    )
    .await
    .unwrap();
    app(state.clone(), routes)
}

async fn request(
    router: &Router,
    method: &str,
    path: &str,
    body: Value,
    headers: &HeaderMap,
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header("host", AUTHORITY)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    request.headers_mut().extend(headers.clone());
    let response = router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, 1024 * 1024).await.unwrap();
    let body = serde_json::from_slice(&body).unwrap();
    (parts.status, parts.headers, body)
}

async fn settings(
    router: &Router,
    method: &str,
    body: Value,
    headers: &HeaderMap,
    expected: StatusCode,
) -> Value {
    let (status, _, response) = request(router, method, "/settings", body, headers).await;
    assert_eq!(status, expected, "{method} /settings: {response}");
    response
}

fn local_headers(state: &AppState) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", state.local_token().unwrap())
            .parse()
            .unwrap(),
    );
    headers
}

#[tokio::test]
async fn legacy_capacity_settings_have_unlocked_retention_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db"), Mode::Local, AUTHORITY.into()).unwrap();
    let router = open(&state).await;
    let headers = local_headers(&state);
    state
        .store
        .write(|tx| {
            tx.execute(
                "INSERT INTO resources VALUES('settings','default',1,?,NULL,0)",
                [r#"{"id":"default","version":1,"max_cpu":5}"#],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let legacy = settings(&router, "GET", Value::Null, &headers, StatusCode::OK).await;
    assert_eq!(legacy["version"], 1);
    assert_eq!(legacy["max_cpu"], 5);
    assert_eq!(legacy["audit_retention_days"], 180);
    assert_eq!(legacy["gateway_audit_retention_days"], 30);
    assert_eq!(legacy["audit_retention_locked"], false);
    assert_eq!(legacy["gateway_audit_retention_locked"], false);
}

#[tokio::test]
async fn settings_updates_check_versions_for_retention_and_versioned_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db"), Mode::Local, AUTHORITY.into()).unwrap();
    let router = open(&state).await;
    let headers = local_headers(&state);
    for input in [
        json!({"audit_retention_days":12}),
        json!({"audit_retention_days":12,"version":null}),
        json!({"audit_retention_days":12,"version":"0"}),
        json!({"audit_retention_days":12,"version":1}),
    ] {
        settings(&router, "PUT", input, &headers, StatusCode::CONFLICT).await;
    }
    let update = settings(
        &router,
        "PUT",
        json!({"version":0,"audit_retention_days":12,"max_cpu":5,"audit_retention_locked":true,"unknown":"untrusted"}),
        &headers,
        StatusCode::OK,
    )
    .await;
    assert_eq!(update["version"], 1);
    assert_eq!(update["audit_retention_days"], 12);
    assert_eq!(update["gateway_audit_retention_days"], 30);
    assert_eq!(update["max_cpu"], 5);
    assert_eq!(update["audit_retention_locked"], false);
    assert!(update.get("unknown").is_none());
    for version in [json!(0), Value::Null, json!("1"), json!(1.0), json!(true)] {
        settings(
            &router,
            "PUT",
            json!({"version":version,"max_cpu":8}),
            &headers,
            StatusCode::CONFLICT,
        )
        .await;
    }
    let capacity = settings(
        &router,
        "PUT",
        json!({"max_cpu":8}),
        &headers,
        StatusCode::OK,
    )
    .await;
    assert_eq!(capacity["version"], 2);
    assert_eq!(capacity["audit_retention_days"], 12);
    assert_eq!(capacity["max_cpu"], 8);
    let updated_capacity = settings(
        &router,
        "PUT",
        json!({"version":2,"max_cpu":10}),
        &headers,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated_capacity["version"], 3);
    assert_eq!(updated_capacity["max_cpu"], 10);
    for input in [
        json!({"version":2,"max_cpu":8,"max_memory_mb":4096}),
        json!({"version":2,"max_cpu":8,"gateway_audit_retention_days":9}),
    ] {
        settings(&router, "PUT", input, &headers, StatusCode::CONFLICT).await;
    }
    let current = settings(&router, "GET", Value::Null, &headers, StatusCode::OK).await;
    assert_eq!(current, updated_capacity);
    let audit: Vec<Value> = state
        .store
        .read(|db| {
            let mut query = db.prepare(
                "SELECT versions FROM audit_events WHERE action='settings.update' ORDER BY sequence",
            )?;
            query
                .query_map([], |row| row.get::<_, String>(0))?
                .map(|row| row.map(|body| serde_json::from_str(&body).unwrap()))
                .collect::<rusqlite::Result<_>>()
        })
        .unwrap();
    assert_eq!(
        audit,
        vec![
            json!({"settings":"1","audit_retention_days":"12"}),
            json!({"settings":"2"}),
            json!({"settings":"3"})
        ]
    );
}

#[tokio::test]
async fn retention_days_require_positive_u32_values() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db"), Mode::Local, AUTHORITY.into()).unwrap();
    let router = open(&state).await;
    let headers = local_headers(&state);
    for input in [
        Value::Null,
        json!(0),
        json!(-1),
        json!(1.5),
        json!("2"),
        json!(4294967296u64),
    ] {
        settings(
            &router,
            "PUT",
            json!({"version":0,"gateway_audit_retention_days":input}),
            &headers,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    let response = settings(
        &router,
        "PUT",
        json!({"version":0,"audit_retention_days":1,"gateway_audit_retention_days":4294967295u64}),
        &headers,
        StatusCode::OK,
    )
    .await;
    assert_eq!(response["audit_retention_days"], 1);
    assert_eq!(response["gateway_audit_retention_days"], 4294967295u64);
}

async fn login(router: &Router, username: &str) -> HeaderMap {
    let (status, response_headers, response) = request(
        router,
        "POST",
        "/login",
        json!({"username":username,"password":PASSWORD}),
        &HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let mut headers = HeaderMap::new();
    let cookie = response_headers["set-cookie"].to_str().unwrap();
    headers.insert("cookie", cookie.split(';').next().unwrap().parse().unwrap());
    headers.insert("origin", "https://control.example".parse().unwrap());
    headers.insert(
        "x-csrf-token",
        response["csrf"].as_str().unwrap().parse().unwrap(),
    );
    headers
}

#[tokio::test]
async fn settings_reads_and_writes_require_an_administrator() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db"), Mode::Server, AUTHORITY.into()).unwrap();
    state.store.init_admin("admin", PASSWORD, false).unwrap();
    let router = open(&state).await;
    let admin = login(&router, "admin").await;
    let (status, _, response) = request(
        &router,
        "POST",
        "/users",
        json!({"username":"member","password":PASSWORD}),
        &admin,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    let member = login(&router, "member").await;
    for (headers, status) in [
        (&HeaderMap::new(), StatusCode::UNAUTHORIZED),
        (&member, StatusCode::FORBIDDEN),
    ] {
        settings(&router, "GET", Value::Null, headers, status).await;
        settings(
            &router,
            "PUT",
            json!({"version":0,"audit_retention_days":1}),
            headers,
            status,
        )
        .await;
    }
    let current = settings(&router, "GET", Value::Null, &admin, StatusCode::OK).await;
    assert_eq!(current["version"], 0);
    assert_eq!(current["audit_retention_days"], 180);
}

struct LocalProcess {
    child: tokio::process::Child,
    client: reqwest::Client,
    url: String,
    token: String,
}

impl LocalProcess {
    async fn start(directory: &tempfile::TempDir, flags: &[&str]) -> Self {
        use std::{process::Stdio, time::Duration};
        use tokio::io::{AsyncBufReadExt, BufReader};

        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_msb-server"))
            .args(["local", "--demo", "--no-open", "--data-dir"])
            .arg(directory.path())
            .args(flags)
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let url = tokio::time::timeout(Duration::from_secs(30), output.lines().next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let (origin, token) = url.split_once("/#token=").unwrap();
        Self {
            child,
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            url: format!("{origin}/api/v1/settings"),
            token: token.to_owned(),
        }
    }

    async fn settings(&self, input: Option<Value>, expected: StatusCode) -> Value {
        let request = match input {
            Some(input) => self.client.put(&self.url).json(&input),
            None => self.client.get(&self.url),
        };
        let reply = request.bearer_auth(&self.token).send().await.unwrap();
        let status = reply.status();
        let response = reply.json::<Value>().await.unwrap();
        assert_eq!(status, expected, "{response}");
        response
    }

    async fn stop(mut self) {
        self.child.kill().await.unwrap();
    }
}

#[tokio::test]
async fn explicit_host_flags_lock_each_field_without_changing_saved_retention() {
    let dir = tempfile::tempdir().unwrap();
    let unpinned = LocalProcess::start(&dir, &[]).await;
    let saved = unpinned
        .settings(
            Some(json!({"version":0,"audit_retention_days":24,"gateway_audit_retention_days":12})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(saved["audit_retention_days"], 24);
    assert_eq!(saved["gateway_audit_retention_days"], 12);
    unpinned.stop().await;

    let pinned = LocalProcess::start(&dir, &["--audit-retention-days", "180"]).await;
    let effective = pinned.settings(None, StatusCode::OK).await;
    assert_eq!(effective["version"], 1);
    assert_eq!(effective["audit_retention_days"], 180);
    assert_eq!(effective["audit_retention_locked"], true);
    assert_eq!(effective["gateway_audit_retention_days"], 12);
    assert_eq!(effective["gateway_audit_retention_locked"], false);
    pinned
        .settings(
            Some(json!({"version":1,"audit_retention_days":24,"gateway_audit_retention_days":8})),
            StatusCode::CONFLICT,
        )
        .await;
    let updated = pinned
        .settings(
            Some(json!({"version":1,"gateway_audit_retention_days":8})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(updated["version"], 2);
    assert_eq!(updated["audit_retention_days"], 180);
    assert_eq!(updated["gateway_audit_retention_days"], 8);
    pinned.stop().await;

    let gateway_pinned = LocalProcess::start(&dir, &["--gateway-audit-retention-days", "30"]).await;
    let effective = gateway_pinned.settings(None, StatusCode::OK).await;
    assert_eq!(effective["audit_retention_days"], 24);
    assert_eq!(effective["audit_retention_locked"], false);
    assert_eq!(effective["gateway_audit_retention_days"], 30);
    assert_eq!(effective["gateway_audit_retention_locked"], true);
    gateway_pinned.stop().await;

    let unpinned = LocalProcess::start(&dir, &[]).await;
    let saved = unpinned.settings(None, StatusCode::OK).await;
    assert_eq!(saved["version"], 2);
    assert_eq!(saved["gateway_audit_retention_days"], 8);
    assert_eq!(saved["gateway_audit_retention_locked"], false);
    unpinned.stop().await;
}

const DAY: i64 = 86_400;
const AT: i64 = 1_800_000_000;

fn audit_rows(state: &AppState) -> (Vec<String>, Vec<String>, Vec<String>) {
    state
        .store
        .read(|db| {
            let strings = |sql| -> rusqlite::Result<Vec<String>> {
                let mut query = db.prepare(sql)?;
                query.query_map([], |row| row.get(0))?.collect()
            };
            Ok::<_, rusqlite::Error>((
                strings("SELECT target FROM audit_events WHERE actor='fixture' ORDER BY sequence")?,
                strings("SELECT reason FROM refusals ORDER BY rowid")?,
                strings("SELECT outcome FROM gateway_calls ORDER BY id")?,
            ))
        })
        .unwrap()
}

fn seed_audit(state: &AppState) {
    state
        .store
        .write(|tx| {
            for (id, action, age) in [
                ("old general", "account.update", 3 * DAY + 1),
                ("boundary general", "gateway.refuse", 3 * DAY),
                ("recent general", "sandbox.start", 2 * DAY),
                ("old gateway", "gateway.call", DAY + 1),
                ("boundary gateway", "gateway.call", DAY),
            ] {
                tx.execute(
                    "INSERT INTO audit_events(event_id,time,actor,action,target,outcome,reason,versions)
                     VALUES (?1,?2,'fixture',?3,?1,'deny','','{}')",
                    rusqlite::params![id, AT - age, action],
                )?;
            }
            for (reason, age) in [("old", 3 * DAY + 1), ("boundary", 3 * DAY)] {
                tx.execute("INSERT INTO refusals VALUES('fixture',?,?)", (reason, AT - age))?;
            }
            for (outcome, age) in [
                ("success", DAY + 1),
                ("failed", DAY),
                ("pending", 7 * DAY),
            ] {
                tx.execute(
                    "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
                     VALUES ('fixture','test','demo',?,100,0,0,?)",
                    (AT - age, outcome),
                )?;
            }
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
}

#[tokio::test]
async fn maintenance_prunes_separate_windows_and_preserves_cutoff_and_pending_calls() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db"), Mode::Local, AUTHORITY.into()).unwrap();
    let router = open(&state).await;
    let headers = local_headers(&state);
    settings(
        &router,
        "PUT",
        json!({"version":0,"audit_retention_days":3,"gateway_audit_retention_days":1}),
        &headers,
        StatusCode::OK,
    )
    .await;
    seed_audit(&state);
    state
        .maintain_audit(std::time::UNIX_EPOCH + std::time::Duration::from_secs(AT as u64))
        .unwrap();
    let (events, refusals, calls) = audit_rows(&state);
    assert_eq!(
        events,
        ["boundary general", "recent general", "boundary gateway"]
    );
    assert_eq!(refusals, ["boundary"]);
    assert_eq!(calls, ["failed", "pending"]);
}

#[tokio::test]
async fn unreadable_retention_does_not_prune_any_records() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db"), Mode::Local, AUTHORITY.into()).unwrap();
    let _router = open(&state).await;
    seed_audit(&state);
    let before = audit_rows(&state);
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs((AT + 200 * DAY) as u64);
    for (id, version, body) in [
        (
            "default",
            1,
            r#"{"id":"default","version":1,"audit_retention_days":1,"gateway_audit_retention_days":null}"#,
        ),
        ("default", 1, "{"),
        ("default", -1, r#"{"id":"default","version":-1}"#),
        ("default", 0, r#"{"id":"default","version":0}"#),
        ("unexpected", 1, r#"{"id":"unexpected","version":1}"#),
    ] {
        state
            .store
            .write(|tx| {
                tx.execute("DELETE FROM resources WHERE kind='settings'", [])?;
                tx.execute(
                    "INSERT INTO resources VALUES('settings',?,?,?,NULL,0)",
                    (id, version, body),
                )?;
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        assert!(
            state.maintain_audit(at).is_err(),
            "accepted {id}:{version} {body}"
        );
        assert_eq!(audit_rows(&state), before);
    }
}

#[tokio::test]
async fn invalid_fallback_does_not_block_retention() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db"), Mode::Local, AUTHORITY.into()).unwrap();
    let _router = open(&state).await;
    seed_audit(&state);
    let fallback = state
        .store
        .path()
        .with_extension("audit-fallback")
        .join("broken.json");
    std::fs::write(&fallback, "{").unwrap();
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs((AT + 200 * DAY) as u64);
    state.maintain_audit(at).unwrap();
    assert!(fallback.is_file());
    let (events, refusals, calls) = audit_rows(&state);
    assert!(events.is_empty());
    assert!(refusals.is_empty());
    assert_eq!(calls, ["pending"]);
}

#[tokio::test]
async fn worker_prunes_an_idle_instance_using_the_effective_windows() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(
        dir.path().join(msb_server::store::DATABASE_NAME),
        Mode::Local,
        AUTHORITY.into(),
    )
    .unwrap();
    let router = open(&state).await;
    settings(
        &router,
        "PUT",
        json!({"version":0,"audit_retention_days":1,"gateway_audit_retention_days":10}),
        &local_headers(&state),
        StatusCode::OK,
    )
    .await;
    drop(router);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 2 * DAY;
    state
        .store
        .write(|tx| {
            tx.execute(
                "INSERT INTO audit_events(event_id,time,actor,action,target,outcome,reason,versions)
                 VALUES ('general',?1,'fixture','gateway.refuse','general','deny','','{}'),
                        ('gateway',?1,'fixture','gateway.call','gateway','success','','{}')",
                [time],
            )?;
            tx.execute(
                "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
                 VALUES ('fixture','test','demo',?1,100,0,0,'success'),
                        ('fixture','test','demo',?1,100,0,0,'pending'),
                        ('fixture','test','demo',?2,100,0,0,'pending')",
                [time, time + 2 * DAY],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();

    let child = LocalProcess::start(
        &dir,
        &[
            "--audit-retention-days",
            "3",
            "--gateway-audit-retention-days",
            "1",
        ],
    )
    .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (events, _, calls) = audit_rows(&state);
            if calls == ["interrupted"] && events == ["general"] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("startup must recover interrupted calls and prune only expired history");
    child.stop().await;
}
