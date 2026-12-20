use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use msb_runtime::{FakeRuntime, Runtime, SandboxState};
use msb_server::{AppState, Mode, app, control, store::Store};
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const AUTHORITY: &str = "control.example";
const ORIGIN: &str = "https://control.example";
const PASSWORD: &str = "a sufficiently long password";

fn setup(mode: Mode) -> (TempDir, AppState, Router) {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path().join("db.sqlite3"), mode, AUTHORITY.into()).unwrap();
    if mode == Mode::Server {
        state.store.init_admin("admin", PASSWORD, false).unwrap();
    }
    let router = app(state.clone(), Router::new());
    (dir, state, router)
}

async fn call(
    router: &Router,
    method: &str,
    route: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("/api/v1{route}"));
    if !headers.iter().any(|(name, _)| *name == "host") {
        request = request.header("host", AUTHORITY);
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = if body.is_null() {
        request.body(Body::empty()).unwrap()
    } else {
        request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let response = router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (parts.status, parts.headers, body)
}

async fn login(router: &Router) -> (String, String) {
    let (status, headers, body) = call(
        router,
        "POST",
        "/login",
        json!({"username":"admin", "password":PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = headers["set-cookie"].to_str().unwrap();
    assert!(
        cookie.contains("; Secure")
            && cookie.contains("; HttpOnly")
            && cookie.contains("; SameSite=Strict")
    );
    (
        cookie.split(';').next().unwrap().into(),
        body["csrf"].as_str().unwrap().into(),
    )
}

fn browser<'a>(cookie: &'a str, csrf: &'a str) -> [(&'a str, &'a str); 3] {
    [
        ("cookie", cookie),
        ("origin", ORIGIN),
        ("x-csrf-token", csrf),
    ]
}

#[tokio::test]
async fn server_bootstrap_manages_users_groups_tokens_and_audits_changes() {
    let (_dir, _state, router) = setup(Mode::Server);
    assert_eq!(
        call(&router, "GET", "/status", Value::Null, &[]).await.2["mode"],
        "server"
    );
    assert_eq!(
        call(&router, "GET", "/audit", Value::Null, &[]).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (cookie, csrf) = login(&router).await;
    let browser = browser(&cookie, &csrf);
    let (status, _, user) = call(
        &router,
        "POST",
        "/users",
        json!({"username":"operator", "password":PASSWORD}),
        &browser,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{user}");
    let user_id = user["id"].as_str().unwrap();
    let (_, _, users) = call(&router, "GET", "/users", Value::Null, &browser).await;
    assert_eq!(users.as_array().unwrap().len(), 2);
    let (status, _, group) = call(
        &router,
        "POST",
        "/groups",
        json!({"name":"engineering"}),
        &browser,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let group_id = group["id"].as_str().unwrap();
    let member_route = format!("/groups/{group_id}/members/{user_id}");
    assert_eq!(
        call(&router, "PUT", &member_route, Value::Null, &browser)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, headers, operator) = call(
        &router,
        "POST",
        "/login",
        json!({"username":"operator", "password":PASSWORD}),
        &[],
    )
    .await;
    let operator_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let mut operator_csrf = [
        ("cookie", operator_cookie),
        ("origin", ORIGIN),
        ("x-csrf-token", operator["csrf"].as_str().unwrap()),
    ];
    assert_eq!(
        call(&router, "GET", "/me", Value::Null, &operator_csrf)
            .await
            .2["groups"],
        json!([group_id])
    );
    assert_eq!(
        call(&router, "GET", "/users", Value::Null, &operator_csrf)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            "GET",
            "/audit?q=user&limit=1",
            Value::Null,
            &operator_csrf,
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&router, "DELETE", &member_route, Value::Null, &browser)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&router, "GET", "/me", Value::Null, &operator_csrf)
            .await
            .2["groups"],
        json!([])
    );
    let (status, _, token) = call(
        &router,
        "POST",
        "/tokens",
        json!({"name":"work laptop"}),
        &operator_csrf,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{token}");
    let secret = token["token"].as_str().unwrap();
    let bearer = format!("Bearer {secret}");
    assert_eq!(
        call(
            &router,
            "GET",
            "/me",
            Value::Null,
            &[("authorization", &bearer)]
        )
        .await
        .2["id"],
        user_id
    );
    let (_, _, tokens) = call(&router, "GET", "/tokens", Value::Null, &operator_csrf).await;
    assert!(tokens[0]["last_used_at"].is_number());
    assert!(!tokens.to_string().contains(secret));
    let token_id = token["id"].as_str().unwrap();
    assert_eq!(
        call(
            &router,
            "DELETE",
            &format!("/tokens/{token_id}"),
            Value::Null,
            &operator_csrf
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &router,
            "GET",
            "/me",
            Value::Null,
            &[("authorization", &bearer)]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&router, "POST", "/logout", Value::Null, &operator_csrf)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    operator_csrf[2].1 = "";
    assert_eq!(
        call(&router, "GET", "/me", Value::Null, &operator_csrf)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (_, _, events) = call(&router, "GET", "/audit", Value::Null, &browser).await;
    let actions: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["action"].as_str().unwrap())
        .collect();
    for action in [
        "admin.initialize",
        "auth.login",
        "user.create",
        "group.create",
        "group.member.add",
        "group.member.remove",
        "token.issue",
        "token.revoke",
        "auth.logout",
    ] {
        assert!(actions.contains(&action), "missing {action}: {events}");
    }
    assert!(!events.to_string().contains(secret));
    assert!(!events.to_string().contains(PASSWORD));
}

#[tokio::test]
async fn audit_searches_and_pages_retained_history() {
    let (_dir, state, router) = setup(Mode::Server);
    let (cookie, csrf) = login(&router).await;
    let browser = browser(&cookie, &csrf);
    let older = "00000000000000000000000000000001";
    let first_tie = "0000000000000000000000000000000f";
    let second_tie = "00000000000000000000000000000002";
    state
        .store
        .write::<_, rusqlite::Error>(|db| {
            let mut insert = db.prepare(
                "INSERT INTO audit_events (event_id,time,actor,action,target,outcome,reason,versions)
                 VALUES (?1,?2,'system','template.update',?3,'allow','updated',?4)",
            )?;
            let versions = r#"{"template":"RÉLEASE_%"}"#;
            insert.execute(rusqlite::params![first_tie, 2, "first", versions])?;
            insert.execute(rusqlite::params![second_tie, 2, "second", versions])?;
            insert.execute(rusqlite::params![older, 1, "older", versions])?;
            for index in 0..1000 {
                insert.execute(rusqlite::params![
                    format!("filler-{index}"),
                    3,
                    "filler",
                    r#"{"template":"RÉLEASE22"}"#,
                ])?;
            }
            Ok(())
        })
        .unwrap();

    let (status, _, default) = call(&router, "GET", "/audit", Value::Null, &browser).await;
    assert_eq!(status, StatusCode::OK);
    let default = default.as_array().unwrap();
    assert_eq!(default.len(), 1000);
    assert!(default.iter().all(|event| event["id"] != second_tie));

    let (status, _, found) = call(
        &router,
        "GET",
        "/audit?q=+r%C3%A9lease_%25+&limit=1",
        Value::Null,
        &browser,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(found.as_array().unwrap().len(), 1);
    assert_eq!(found[0]["id"], second_tie);
    assert_eq!(found[0]["versions"], json!({"template":"RÉLEASE_%"}));

    let (status, _, page) = call(
        &router,
        "GET",
        &format!("/audit?q=r%C3%A9lease_%25&before={second_tie}&limit=2"),
        Value::Null,
        &browser,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.as_array().unwrap().len(), 2);
    assert_eq!(page[0]["id"], first_tie);
    assert_eq!(page[1]["id"], older);

    let (status, _, page) = call(
        &router,
        "GET",
        &format!("/audit?q={older}&before={first_tie}"),
        Value::Null,
        &browser,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.as_array().unwrap().len(), 1);
    assert_eq!(page[0]["id"], older);

    let (status, _, page) = call(
        &router,
        "GET",
        &format!("/audit?before={older}"),
        Value::Null,
        &browser,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page, json!([]));

    state.store.prune_audit(1, 1).unwrap();
    assert_eq!(
        call(
            &router,
            "GET",
            &format!("/audit?before={older}"),
            Value::Null,
            &browser,
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn audit_rejects_invalid_query_values() {
    let (_dir, _state, router) = setup(Mode::Server);
    let (cookie, csrf) = login(&router).await;
    let browser = browser(&cookie, &csrf);
    let long_query = format!("q={}", "x".repeat(257));
    for query in [
        "limit=0",
        "limit=1001",
        "limit=-1",
        "limit=one",
        "limit=1&limit=2",
        "before=",
        "before=unknown",
        &long_query,
    ] {
        let (status, _, body) = call(
            &router,
            "GET",
            &format!("/audit?{query}"),
            Value::Null,
            &browser,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert!(body["error"].is_string(), "{query}: {body}");
    }

    let query_at_limit = format!("/audit?q=+{}+", "%C3%A9".repeat(256));
    let (status, _, body) = call(&router, "GET", &query_at_limit, Value::Null, &browser).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([]));
}

#[tokio::test]
async fn cookie_writes_require_csrf_origin_and_expected_host() {
    let (_dir, _state, router) = setup(Mode::Server);
    let (cookie, csrf) = login(&router).await;
    for headers in [
        vec![("cookie", cookie.as_str())],
        vec![
            ("cookie", cookie.as_str()),
            ("origin", ORIGIN),
            ("x-csrf-token", "wrong"),
        ],
        vec![
            ("cookie", cookie.as_str()),
            ("origin", "https://attacker.example"),
            ("x-csrf-token", csrf.as_str()),
        ],
        vec![
            ("cookie", cookie.as_str()),
            ("host", "attacker.example"),
            ("origin", ORIGIN),
            ("x-csrf-token", csrf.as_str()),
        ],
    ] {
        assert_eq!(
            call(
                &router,
                "POST",
                "/groups",
                json!({"name":"blocked"}),
                &headers
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        call(
            &router,
            "GET",
            "/groups",
            Value::Null,
            &browser(&cookie, &csrf)
        )
        .await
        .2,
        json!([])
    );
}

#[tokio::test]
async fn audit_failure_rolls_back_ordinary_changes_and_retries_revocation_event() {
    let (_dir, state, router) = setup(Mode::Server);
    let (cookie, csrf) = login(&router).await;
    let browser = browser(&cookie, &csrf);
    let (_, _, token) = call(
        &router,
        "POST",
        "/tokens",
        json!({"name":"laptop"}),
        &browser,
    )
    .await;
    let bearer = format!("Bearer {}", token["token"].as_str().unwrap());
    state.store.write::<_, rusqlite::Error>(|db| db.execute_batch("CREATE TRIGGER broken_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")).unwrap();
    assert_eq!(
        call(
            &router,
            "POST",
            "/groups",
            json!({"name":"never saved"}),
            &browser
        )
        .await
        .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        call(&router, "GET", "/groups", Value::Null, &browser)
            .await
            .2,
        json!([])
    );
    let token_id = token["id"].as_str().unwrap();
    assert_eq!(
        call(
            &router,
            "DELETE",
            &format!("/tokens/{token_id}"),
            Value::Null,
            &browser
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &router,
            "GET",
            "/me",
            Value::Null,
            &[("authorization", &bearer)]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    state
        .store
        .write::<_, rusqlite::Error>(|db| db.execute_batch("DROP TRIGGER broken_audit"))
        .unwrap();
    assert_eq!(state.store.retry_fallback().unwrap(), 1);
    assert_eq!(state.store.retry_fallback().unwrap(), 0);
    let (_, _, events) = call(&router, "GET", "/audit", Value::Null, &browser).await;
    assert!(
        events
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["action"] == "token.revoke")
    );
}

#[tokio::test]
async fn local_credentials_are_per_start_and_server_routes_are_absent() {
    let (_local_dir, local, local_router) = setup(Mode::Local);
    let (_server_dir, _server, server_router) = setup(Mode::Server);
    let token = local.local_token().unwrap();
    let bearer = format!("Bearer {token}");
    let bearer = [("authorization", bearer.as_str())];
    assert_eq!(
        call(&local_router, "GET", "/status", Value::Null, &[])
            .await
            .2["mode"],
        "local"
    );
    assert_eq!(
        call(&local_router, "GET", "/me", Value::Null, &bearer)
            .await
            .2["admin"],
        true
    );
    assert_eq!(
        call(&server_router, "GET", "/me", Value::Null, &bearer)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (cookie, _) = login(&server_router).await;
    assert_eq!(
        call(
            &local_router,
            "GET",
            "/me",
            Value::Null,
            &[("cookie", &cookie)]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    for (method, route) in [
        ("POST", "/login"),
        ("GET", "/users"),
        ("GET", "/groups"),
        ("GET", "/tokens"),
    ] {
        assert_eq!(
            call(&local_router, method, route, Value::Null, &bearer)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        call(&server_router, "POST", "/local/session", Value::Null, &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, headers, body) = call(
        &local_router,
        "POST",
        "/local/session",
        json!({"token":token}),
        &[("origin", ORIGIN)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let local_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert_eq!(
        call(
            &local_router,
            "GET",
            "/me",
            Value::Null,
            &[("cookie", local_cookie)]
        )
        .await
        .0,
        StatusCode::OK
    );
    let restarted_state =
        AppState::open(local.store.path(), Mode::Local, AUTHORITY.into()).unwrap();
    assert_ne!(restarted_state.local_token().unwrap(), token);
    let restarted = app(restarted_state, Router::new());
    assert_eq!(
        call(&restarted, "GET", "/me", Value::Null, &bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &restarted,
            "GET",
            "/me",
            Value::Null,
            &[("cookie", local_cookie)]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn restore_after_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite3");
    let state = AppState::open(&path, Mode::Server, AUTHORITY.into()).unwrap();
    state.store.init_admin("admin", PASSWORD, false).unwrap();
    let runtime = Arc::new(FakeRuntime::default());
    let routes = control::routes(state.clone(), runtime.clone(), true, false, Some(&[1; 32]))
        .await
        .unwrap();
    let router = app(state.clone(), routes);

    let (cookie, csrf) = login(&router).await;
    let (other_cookie, other_csrf) = login(&router).await;
    let signed_in = browser(&cookie, &csrf);
    let still_active = browser(&other_cookie, &other_csrf);
    let mut tokens = Vec::new();
    for (name, headers) in [("revoked", &signed_in), ("still active", &still_active)] {
        let (status, _, token) =
            call(&router, "POST", "/tokens", json!({"name":name}), headers).await;
        assert_eq!(status, StatusCode::CREATED, "{token}");
        let bearer = format!("Bearer {}", token["token"].as_str().unwrap());
        assert_eq!(
            call(
                &router,
                "GET",
                "/me",
                Value::Null,
                &[("authorization", &bearer)],
            )
            .await
            .0,
            StatusCode::OK
        );
        tokens.push((token["id"].as_str().unwrap().to_owned(), bearer));
    }
    let snapshot = dir.path().join("backup.sqlite3");
    let generation = state.store.generation().unwrap();
    state.store.backup(&snapshot).unwrap();
    let (revoked_id, revoked_bearer) = &tokens[0];
    assert_eq!(
        call(
            &router,
            "DELETE",
            &format!("/tokens/{revoked_id}"),
            Value::Null,
            &signed_in
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&router, "POST", "/logout", Value::Null, &signed_in)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    for headers in [
        &[("authorization", revoked_bearer.as_str())][..],
        &signed_in,
    ] {
        assert_eq!(
            call(&router, "GET", "/me", Value::Null, headers).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    let post = |route, data| call(&router, "POST", route, data, &still_active);
    let (status, _, policy) = post(
        "/policies",
        json!({"name":"restricted","default":"deny","rules":[
            {"action":"allow","host":"private.example.org","port":443}
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    let (status, _, secret) = post(
        "/secrets",
        json!({"name":"private","env":"ACCESS","hosts":["private.example.org"],"value":"fixture"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{secret}");
    let (status, _, template) = post(
        "/templates",
        json!({"name":"alpine","image":"docker.io/library/alpine:latest","cpu":1,
            "memory_mb":256,"policy_id":policy["id"],"secret_ids":[secret["id"]]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let (status, _, guest) = post(
        "/sandboxes",
        json!({"name":"newer","template_id":template["id"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{guest}");
    assert_eq!(guest["state"], "running");
    let runtime_id = guest["runtime_id"].as_str().unwrap();
    assert!(runtime.has_bindings(runtime_id).await);

    drop(router);
    drop(state);
    Store::restore(&path, &snapshot, Mode::Server).unwrap();
    let state = AppState::open(&path, Mode::Server, AUTHORITY.into()).unwrap();
    assert!(state.store.generation().unwrap() > generation);
    assert!(state.store.needs_restore_reconciliation().unwrap());
    let routes = control::routes(state.clone(), runtime.clone(), true, false, Some(&[1; 32]))
        .await
        .unwrap();
    assert!(!state.store.needs_restore_reconciliation().unwrap());
    let restored = app(state, routes);
    for headers in [
        &signed_in[..],
        &still_active,
        &[("authorization", tokens[0].1.as_str())],
        &[("authorization", tokens[1].1.as_str())],
    ] {
        assert_eq!(
            call(&restored, "GET", "/me", Value::Null, headers).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    let (new_cookie, new_csrf) = login(&restored).await;
    let (status, _, guests) = call(
        &restored,
        "GET",
        "/sandboxes",
        Value::Null,
        &browser(&new_cookie, &new_csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{guests}");
    assert_eq!(guests.as_array().unwrap().len(), 1);
    let quarantined = &guests[0];
    assert_ne!(quarantined["id"], guest["id"]);
    assert_eq!(quarantined["runtime_id"], runtime_id);
    assert_eq!(quarantined["state"], "quarantined");
    assert_eq!(quarantined["quarantined"], true);
    assert_eq!(quarantined["confirmed_stopped"], true);
    assert_eq!(quarantined["bindings_pending"], false);
    let inventory = runtime.inventory().await.unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].id, runtime_id);
    assert_eq!(inventory[0].state, SandboxState::Stopped);
    assert!(!runtime.has_bindings(runtime_id).await);
}

#[tokio::test]
async fn restore_into_uninitialized_server_keeps_the_snapshot_admin() {
    let (dir, state, _router) = setup(Mode::Server);
    let snapshot = dir.path().join("backup.sqlite3");
    state.store.backup(&snapshot).unwrap();
    let target = dir.path().join("empty.sqlite3");
    drop(Store::open(&target, Mode::Server).unwrap());
    Store::restore(&target, &snapshot, Mode::Server).unwrap();
    let restored = AppState::open(&target, Mode::Server, AUTHORITY.into()).unwrap();
    login(&app(restored, Router::new())).await;
}

#[tokio::test]
async fn in_place_restore_preserves_admin_password_reset() {
    const CURRENT_PASSWORD: &str = "the replacement administrator password";
    let (dir, state, router) = setup(Mode::Server);
    let path = state.store.path().to_owned();
    let snapshot = dir.path().join("backup.sqlite3");
    state.store.backup(&snapshot).unwrap();
    state
        .store
        .init_admin("admin", CURRENT_PASSWORD, true)
        .unwrap();
    drop(router);
    drop(state);

    Store::restore(&path, &snapshot, Mode::Server).unwrap();
    let restored = AppState::open(&path, Mode::Server, AUTHORITY.into()).unwrap();
    let restored = app(restored, Router::new());
    for (input, expected) in [
        (PASSWORD, StatusCode::UNAUTHORIZED),
        (CURRENT_PASSWORD, StatusCode::OK),
    ] {
        assert_eq!(
            call(
                &restored,
                "POST",
                "/login",
                json!({"username":"admin", "password":input}),
                &[],
            )
            .await
            .0,
            expected
        );
    }
}

#[tokio::test]
async fn in_place_restore_preserves_account_and_role_revocations() {
    let (dir, state, router) = setup(Mode::Server);
    let path = state.store.path().to_owned();
    let (cookie, csrf) = login(&router).await;
    let headers = browser(&cookie, &csrf);
    let (status, _, operator) = call(
        &router,
        "POST",
        "/users",
        json!({"username":"operator", "password":PASSWORD}),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{operator}");
    let (status, _, manager) = call(
        &router,
        "POST",
        "/users",
        json!({"username":"manager", "password":PASSWORD, "admin":true}),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manager}");
    let (status, _, group) = call(
        &router,
        "POST",
        "/groups",
        json!({"name":"engineering"}),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let operator_id = operator["id"].as_str().unwrap();
    let manager_id = manager["id"].as_str().unwrap();
    let group_id = group["id"].as_str().unwrap();
    let membership = format!("/groups/{group_id}/members/{manager_id}");
    assert_eq!(
        call(&router, "PUT", &membership, Value::Null, &headers)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let snapshot = dir.path().join("backup.sqlite3");
    state.store.backup(&snapshot).unwrap();
    for (id, fields) in [
        (operator_id, json!({"active":false})),
        (manager_id, json!({"admin":false})),
    ] {
        assert_eq!(
            call(&router, "PATCH", &format!("/users/{id}"), fields, &headers)
                .await
                .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        call(&router, "DELETE", &membership, Value::Null, &headers)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    drop(router);
    drop(state);

    Store::restore(&path, &snapshot, Mode::Server).unwrap();
    let restored = AppState::open(&path, Mode::Server, AUTHORITY.into()).unwrap();
    let principal = restored
        .store
        .lookup_principal(manager_id)
        .unwrap()
        .unwrap();
    assert_eq!((principal.admin, principal.groups), (false, vec![]));
    let restored = app(restored, Router::new());
    assert_eq!(
        call(
            &restored,
            "POST",
            "/login",
            json!({"username":"operator", "password":PASSWORD}),
            &[],
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn in_place_restore_uses_destination_identities_even_when_usernames_match() {
    const DESTINATION_PASSWORD: &str = "the destination administrator password";
    let (dir, source, source_router) = setup(Mode::Server);
    let (cookie, csrf) = login(&source_router).await;
    let (status, _, user) = call(
        &source_router,
        "POST",
        "/users",
        json!({"username":"source-user", "password":PASSWORD, "admin":true}),
        &browser(&cookie, &csrf),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{user}");
    let snapshot = dir.path().join("backup.sqlite3");
    source.store.backup(&snapshot).unwrap();
    let target = dir.path().join("target.sqlite3");
    let destination = Store::open(&target, Mode::Server).unwrap();
    destination
        .init_admin("admin", DESTINATION_PASSWORD, false)
        .unwrap();
    let admin_id: String = destination
        .read::<_, rusqlite::Error>(|db| {
            db.query_row("SELECT id FROM users WHERE username = 'admin'", [], |row| {
                row.get(0)
            })
        })
        .unwrap();
    drop(destination);

    Store::restore(&target, &snapshot, Mode::Server).unwrap();
    let restored = AppState::open(&target, Mode::Server, AUTHORITY.into()).unwrap();
    assert!(
        restored
            .store
            .lookup_principal(&admin_id)
            .unwrap()
            .is_some()
    );
    let restored = app(restored, Router::new());
    for (username, input, expected) in [
        ("admin", PASSWORD, StatusCode::UNAUTHORIZED),
        ("admin", DESTINATION_PASSWORD, StatusCode::OK),
        ("source-user", PASSWORD, StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(
            call(
                &restored,
                "POST",
                "/login",
                json!({"username":username, "password":input}),
                &[],
            )
            .await
            .0,
            expected,
            "{username}"
        );
    }

    let new_path = dir.path().join("new.sqlite3");
    Store::restore(&new_path, &snapshot, Mode::Server).unwrap();
    let fresh = AppState::open(&new_path, Mode::Server, AUTHORITY.into()).unwrap();
    login(&app(fresh, Router::new())).await;
}

#[tokio::test]
async fn expired_credentials_and_disabled_users_are_rejected() {
    let (_dir, state, router) = setup(Mode::Server);
    let (cookie, csrf) = login(&router).await;
    let browser = browser(&cookie, &csrf);
    let (_, _, user) = call(
        &router,
        "POST",
        "/users",
        json!({"username":"operator", "password":PASSWORD}),
        &browser,
    )
    .await;
    let user_id = user["id"].as_str().unwrap();
    let (_, headers, signed_in) = call(
        &router,
        "POST",
        "/login",
        json!({"username":"operator", "password":PASSWORD}),
        &[],
    )
    .await;
    let operator_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let operator = [
        ("cookie", operator_cookie),
        ("origin", ORIGIN),
        ("x-csrf-token", signed_in["csrf"].as_str().unwrap()),
    ];
    let (_, _, first) = call(
        &router,
        "POST",
        "/tokens",
        json!({"name":"first"}),
        &operator,
    )
    .await;
    let (_, _, second) = call(
        &router,
        "POST",
        "/tokens",
        json!({"name":"second"}),
        &operator,
    )
    .await;
    state
        .store
        .write::<_, rusqlite::Error>(|tx| {
            tx.execute(
                "UPDATE api_tokens SET expires_at = 0 WHERE id = ?1",
                [first["id"].as_str().unwrap()],
            )?;
            Ok(())
        })
        .unwrap();
    let expired = format!("Bearer {}", first["token"].as_str().unwrap());
    assert_eq!(
        call(
            &router,
            "GET",
            "/me",
            Value::Null,
            &[("authorization", &expired)]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let active = format!("Bearer {}", second["token"].as_str().unwrap());
    assert_eq!(
        call(
            &router,
            "GET",
            "/me",
            Value::Null,
            &[("authorization", &active)]
        )
        .await
        .0,
        StatusCode::OK
    );
    let route = format!("/users/{user_id}");
    assert_eq!(
        call(&router, "PATCH", &route, json!({"active":false}), &browser)
            .await
            .0,
        StatusCode::OK
    );
    assert!(state.store.lookup_principal(user_id).unwrap().is_none());
    assert_eq!(
        call(&router, "GET", "/me", Value::Null, &operator).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&router, "PATCH", &route, json!({"active":true}), &browser)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &router,
            "GET",
            "/me",
            Value::Null,
            &[("authorization", &active)]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn version_reference_fields_with_secret_names_are_redacted_before_persistence() {
    use msb_server::audit::AuditEvent;
    let (_dir, state, _) = setup(Mode::Server);
    let event = AuditEvent::new(
        "admin",
        "template.update",
        "template-id",
        "allow",
        "updated",
    )
    .with_version("template", "template-version")
    .with_version("secret_value", "credentials must never appear");
    state.store.audit(&event).unwrap();
    let audit = serde_json::to_string(&state.store.audit_events().unwrap()).unwrap();
    assert!(audit.contains("template-version"));
    assert!(!audit.contains("credentials must never appear"));
}

#[test]
fn role_and_ownership_checks_never_grant_a_peer_access() {
    use msb_server::{Principal, authz};
    let mut principal = Principal {
        id: "alice".into(),
        username: "alice".into(),
        admin: false,
        groups: vec!["team".into()],
    };
    assert!(authz::owns_or_admin(&principal, "alice"));
    assert!(!authz::owns_or_admin(&principal, "bob"));
    assert!(!authz::can_manage(&principal));
    principal.admin = true;
    assert!(authz::owns_or_admin(&principal, "bob"));
    assert!(authz::can_manage(&principal));
}

#[tokio::test]
async fn cookie_session_expires_when_idle_or_past_absolute_expiry() {
    let (_dir, state, router) = setup(Mode::Server);
    let (cookie, csrf) = login(&router).await;
    state
        .store
        .write::<_, rusqlite::Error>(|db| {
            db.execute_batch("UPDATE sessions SET idle_expires_at = 0")
        })
        .unwrap();
    assert_eq!(
        call(&router, "GET", "/me", Value::Null, &browser(&cookie, &csrf))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (cookie, csrf) = login(&router).await;
    state
        .store
        .write::<_, rusqlite::Error>(|db| db.execute_batch("UPDATE sessions SET expires_at = 0"))
        .unwrap();
    assert_eq!(
        call(&router, "GET", "/me", Value::Null, &browser(&cookie, &csrf))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn opening_a_database_in_the_other_mode_is_rejected() {
    let (_dir, state, _) = setup(Mode::Server);
    assert!(AppState::open(state.store.path(), Mode::Local, AUTHORITY.into()).is_err());
}

fn bind_runtime(store: &Store, demo: bool) {
    store.write::<_, rusqlite::Error>(|db| {
        db.execute_batch("CREATE TABLE runtime_binding (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), demo INTEGER NOT NULL)")?;
        db.execute("INSERT INTO runtime_binding VALUES (1, ?1)", [demo])?;
        Ok(())
    }).unwrap();
}

fn runtime_mode(store: &Store) -> bool {
    store
        .read::<_, rusqlite::Error>(|db| {
            db.query_row(
                "SELECT demo FROM runtime_binding WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
        })
        .unwrap()
}

fn instance_id(store: &Store) -> String {
    store
        .read::<_, rusqlite::Error>(|db| {
            db.query_row("SELECT id FROM instance WHERE singleton = 1", [], |row| {
                row.get(0)
            })
        })
        .unwrap()
}

#[test]
fn restore_rejects_a_different_runtime_without_modifying_destination() {
    let dir = tempfile::tempdir().unwrap();
    for destination_demo in [false, true] {
        let source = Store::open(
            dir.path().join(format!("source-{destination_demo}.sqlite")),
            Mode::Server,
        )
        .unwrap();
        let destination_path = dir
            .path()
            .join(format!("destination-{destination_demo}.sqlite"));
        let destination = Store::open(&destination_path, Mode::Server).unwrap();
        bind_runtime(&source, !destination_demo);
        bind_runtime(&destination, destination_demo);
        let original_id = instance_id(&destination);
        let generation = destination.generation().unwrap();
        let snapshot = dir.path().join(format!("backup-{destination_demo}.sqlite"));
        source.backup(&snapshot).unwrap();
        drop(destination);

        let error = Store::restore(&destination_path, &snapshot, Mode::Server).unwrap_err();
        assert!(error.to_string().contains("runtime"), "{error}");
        let destination = Store::open(&destination_path, Mode::Server).unwrap();
        assert_eq!(runtime_mode(&destination), destination_demo);
        assert_eq!(instance_id(&destination), original_id);
        assert_eq!(destination.generation().unwrap(), generation);
    }
}

#[test]
fn restore_preserves_destination_binding_and_identity_when_snapshot_predates_binding() {
    let dir = tempfile::tempdir().unwrap();
    let source = Store::open(dir.path().join("source.sqlite"), Mode::Server).unwrap();
    source
        .write::<_, rusqlite::Error>(|db| {
            db.execute_batch("INSERT INTO groups VALUES ('group-id', 'restored group')")
        })
        .unwrap();
    let destination_path = dir.path().join("destination.sqlite");
    let destination = Store::open(&destination_path, Mode::Server).unwrap();
    bind_runtime(&destination, false);
    let original_id = instance_id(&destination);
    let generation = destination.generation().unwrap();
    let snapshot = dir.path().join("backup.sqlite");
    source.backup(&snapshot).unwrap();
    drop(destination);

    Store::restore(&destination_path, &snapshot, Mode::Server).unwrap();
    let destination = Store::open(&destination_path, Mode::Server).unwrap();
    assert!(!runtime_mode(&destination));
    assert_eq!(instance_id(&destination), original_id);
    assert!(destination.generation().unwrap() > generation);
    let group: String = destination
        .read::<_, rusqlite::Error>(|db| {
            db.query_row("SELECT name FROM groups WHERE id = 'group-id'", [], |row| {
                row.get(0)
            })
        })
        .unwrap();
    assert_eq!(group, "restored group");
}

#[test]
fn restore_keeps_a_matching_binding_and_allocates_an_identity_for_a_new_destination() {
    let dir = tempfile::tempdir().unwrap();
    let source = Store::open(dir.path().join("source.sqlite"), Mode::Server).unwrap();
    bind_runtime(&source, true);
    let snapshot = dir.path().join("backup.sqlite");
    source.backup(&snapshot).unwrap();

    let existing_path = dir.path().join("existing.sqlite");
    let existing = Store::open(&existing_path, Mode::Server).unwrap();
    bind_runtime(&existing, true);
    let existing_id = instance_id(&existing);
    drop(existing);
    Store::restore(&existing_path, &snapshot, Mode::Server).unwrap();
    let existing = Store::open(&existing_path, Mode::Server).unwrap();
    assert!(runtime_mode(&existing));
    assert_eq!(instance_id(&existing), existing_id);

    let new_path = dir.path().join("new.sqlite");
    Store::restore(&new_path, &snapshot, Mode::Server).unwrap();
    let new = Store::open(&new_path, Mode::Server).unwrap();
    assert!(runtime_mode(&new));
    assert_ne!(instance_id(&new), instance_id(&source));
    assert_ne!(instance_id(&new), existing_id);
}

#[tokio::test]
async fn stale_tab_cannot_read_the_replacement_browser_session() {
    let (_dir, _state, router) = setup(Mode::Server);
    let (_old_cookie, old_csrf) = login(&router).await;
    let (cookie, csrf) = login(&router).await;
    assert_ne!(csrf, old_csrf);
    let (status, _, body) = call(
        &router,
        "GET",
        "/users",
        Value::Null,
        &browser(&cookie, &old_csrf),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!body.to_string().contains("admin"));
    assert_eq!(
        call(
            &router,
            "GET",
            "/users",
            Value::Null,
            &browser(&cookie, &csrf)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&router, "GET", "/me", Value::Null, &[("cookie", &cookie)])
            .await
            .0,
        StatusCode::OK
    );
}
