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
const ORIGIN: &str = "https://control.example";
const PASSWORD: &str = "a sufficiently long password";

#[derive(Clone)]
struct Client {
    router: Router,
    headers: HeaderMap,
}

impl Client {
    async fn request(
        &self,
        method: &str,
        path: &str,
        data: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("host", AUTHORITY)
            .header("content-type", "application/json")
            .body(Body::from(data.to_string()))
            .unwrap();
        request.headers_mut().extend(self.headers.clone());
        let reply = self.router.clone().oneshot(request).await.unwrap();
        let (parts, body) = reply.into_parts();
        let body = to_bytes(body, 1024 * 1024).await.unwrap();
        (
            parts.status,
            parts.headers,
            serde_json::from_slice(&body).unwrap_or(Value::Null),
        )
    }

    async fn ok(&self, method: &str, path: &str, data: Value) -> Value {
        let (status, _, body) = self.request(method, path, data).await;
        assert!(status.is_success(), "{method} {path}: {status} {body}");
        body
    }

    async fn expect(&self, status: StatusCode, method: &str, path: &str, data: Value) -> Value {
        let (actual, _, body) = self.request(method, path, data).await;
        assert_eq!(actual, status, "{method} {path}: {body}");
        body
    }

    async fn login(&self, username: &str) -> Self {
        let (status, headers, body) = self
            .request(
                "POST",
                "/login",
                json!({"username": username, "password": PASSWORD}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut client = self.clone();
        let cookie = headers["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        client.headers.insert("cookie", cookie.parse().unwrap());
        client.headers.insert("origin", ORIGIN.parse().unwrap());
        client.headers.insert(
            "x-csrf-token",
            body["csrf"].as_str().unwrap().parse().unwrap(),
        );
        client
    }

    async fn template(&self) -> String {
        let policy = self
            .ok(
                "POST",
                "/policies",
                json!({"name":"internal","rules":[],"default":"deny"}),
            )
            .await;
        let template = self
            .ok(
                "POST",
                "/templates",
                json!({
                    "name":"alpine",
                    "image": format!("docker.io/library/alpine@sha256:{}", "a".repeat(64)),
                    "cpu":2, "memory_mb":512, "disk_mb":45,
                    "policy_id":policy["id"], "public":true
                }),
            )
            .await;
        id(&template).to_owned()
    }
}

struct TestApp {
    _dir: tempfile::TempDir,
    state: AppState,
    client: Client,
}

impl TestApp {
    async fn open(mode: Mode) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path().join("db"), mode, AUTHORITY.into()).unwrap();
        if mode == Mode::Server {
            state.store.init_admin("admin", PASSWORD, false).unwrap();
        }
        let control = control::routes(
            state.clone(),
            Arc::new(FakeRuntime::default()),
            true,
            mode == Mode::Local,
            None,
        )
        .await
        .unwrap();
        let client = Client {
            router: app(state.clone(), control),
            headers: HeaderMap::new(),
        };
        Self {
            _dir: dir,
            state,
            client,
        }
    }

    async fn member(&self, admin: &Client) -> (String, Client) {
        let member = admin
            .ok(
                "POST",
                "/users",
                json!({"username":"member","password":PASSWORD}),
            )
            .await;
        (id(&member).to_owned(), self.client.login("member").await)
    }
}

fn id(value: &Value) -> &str {
    value["id"].as_str().unwrap()
}

#[tokio::test]
async fn team_quota_updates_are_sparse_validated_and_audited() {
    let app = TestApp::open(Mode::Server).await;
    app.client
        .expect(StatusCode::UNAUTHORIZED, "GET", "/quotas", Value::Null)
        .await;
    let admin = app.client.login("admin").await;
    let (member_id, member) = app.member(&admin).await;
    let group = admin.ok("POST", "/groups", json!({"name":"ops"})).await;
    let group_id = id(&group);
    let user_quota = format!("/quotas/users/{member_id}");
    let group_quota = format!("/quotas/groups/{group_id}");
    let empty = json!({"users":{},"groups":{}});
    assert_eq!(admin.ok("GET", "/quotas", Value::Null).await, empty);
    member
        .expect(StatusCode::FORBIDDEN, "GET", "/quotas", Value::Null)
        .await;
    member
        .expect(
            StatusCode::FORBIDDEN,
            "PUT",
            &user_quota,
            json!({"count":2}),
        )
        .await;
    for path in [
        "/quotas/users/member",
        "/quotas/groups/ops",
        "/quotas/other/id",
    ] {
        admin
            .expect(StatusCode::NOT_FOUND, "PUT", path, json!({}))
            .await;
    }
    for invalid in [
        Value::Null,
        json!([]),
        json!({"count":null}),
        json!({"count":false}),
        json!({"count":"2"}),
        json!({"count":2.5}),
        json!({"count":0}),
        json!({"count":-1}),
        json!({"count":1000000001}),
        json!({"memory":128}),
    ] {
        admin
            .expect(StatusCode::BAD_REQUEST, "PUT", &user_quota, invalid)
            .await;
    }
    let initial = json!({"cpu":1,"memory_mb":1000000000});
    assert_eq!(admin.ok("PUT", &user_quota, initial.clone()).await, initial);
    let group_limits = json!({"count":2,"disk_mb":8192});
    assert_eq!(
        admin.ok("PUT", &group_quota, group_limits.clone()).await,
        group_limits
    );
    let replacement = json!({"count":1});
    assert_eq!(
        admin.ok("PUT", &user_quota, replacement.clone()).await,
        replacement
    );
    let expected = json!({"users":{(&member_id):replacement},"groups":{(group_id):group_limits}});
    assert_eq!(admin.ok("GET", "/quotas", Value::Null).await, expected);

    let audit = admin.ok("GET", "/audit", Value::Null).await;
    assert!(audit.as_array().unwrap().iter().any(|entry| {
        entry["action"] == "quota.update"
            && entry["actor"] == "admin"
            && entry["target"] == format!("users/{member_id}")
    }));
    app.state
        .store
        .write::<_, rusqlite::Error>(|db| {
            db.execute_batch(
                "CREATE TRIGGER quota_audit_failure BEFORE INSERT ON audit_events
                 BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
            )
        })
        .unwrap();
    admin
        .expect(
            StatusCode::INTERNAL_SERVER_ERROR,
            "PUT",
            &user_quota,
            json!({"count":3}),
        )
        .await;
    assert_eq!(admin.ok("GET", "/quotas", Value::Null).await, expected);
    app.state
        .store
        .write::<_, rusqlite::Error>(|db| db.execute_batch("DROP TRIGGER quota_audit_failure"))
        .unwrap();

    assert_eq!(admin.ok("PUT", &user_quota, json!({})).await, json!({}));
    admin
        .ok("DELETE", &format!("/groups/{group_id}"), Value::Null)
        .await;
    admin
        .expect(
            StatusCode::NOT_FOUND,
            "PUT",
            &group_quota,
            json!({"count":2}),
        )
        .await;
    admin.ok("POST", "/groups", json!({"name":"ops"})).await;
    assert_eq!(admin.ok("GET", "/quotas", Value::Null).await, empty);
}

#[tokio::test]
async fn team_admission_resolves_current_owner_capacity_for_each_dimension() {
    let app = TestApp::open(Mode::Server).await;
    let admin = app.client.login("admin").await;
    let (member_id, member) = app.member(&admin).await;
    let user_quota = format!("/quotas/users/{member_id}");
    let admin_id = admin.ok("GET", "/me", Value::Null).await;
    let template = admin.template().await;
    let launch = |name| json!({"name":name,"template_id":template});
    admin
        .ok(
            "PUT",
            "/settings",
            json!({"max_cpu":8,"max_per_user":1,"user_cpu":2,"user_memory_mb":512,"user_disk_mb":45}),
        )
        .await;

    let first = member.ok("POST", "/sandboxes", launch("one")).await;
    member
        .expect(StatusCode::CONFLICT, "POST", "/sandboxes", launch("two"))
        .await;
    let group_a = admin.ok("POST", "/groups", json!({"name":"ops"})).await;
    let group_b = admin.ok("POST", "/groups", json!({"name":"dev"})).await;
    let member_route = |group: &Value| format!("/groups/{}/members/{member_id}", id(group));
    for (group, limits) in [
        (
            &group_a,
            json!({"count":2,"cpu":3,"memory_mb":1024,"disk_mb":80}),
        ),
        (
            &group_b,
            json!({"count":1,"cpu":4,"memory_mb":512,"disk_mb":90}),
        ),
    ] {
        admin.ok("PUT", &member_route(group), Value::Null).await;
        admin
            .ok("PUT", &format!("/quotas/groups/{}", id(group)), limits)
            .await;
    }
    let second = member.ok("POST", "/sandboxes", launch("two")).await;

    let separate = admin.ok("POST", "/sandboxes", launch("one")).await;
    assert_eq!(separate["owner"], id(&admin_id));
    let separate_path = format!("/sandboxes/{}", id(&separate));
    admin
        .ok("POST", &format!("{separate_path}/stop"), Value::Null)
        .await;
    admin.ok("DELETE", &separate_path, Value::Null).await;

    let first_path = format!("/sandboxes/{}", id(&first));
    let restart = format!("{first_path}/start");
    let stop = format!("{first_path}/stop");
    member.ok("POST", &stop, Value::Null).await;
    // The stopped sandbox leaves room in count, CPU and memory only.
    member
        .expect(StatusCode::CONFLICT, "POST", "/sandboxes", launch("three"))
        .await;

    admin
        .ok(
            "PUT",
            &format!("/quotas/users/{}", id(&admin_id)),
            json!({"count":8,"cpu":8,"memory_mb":4096,"disk_mb":1000}),
        )
        .await;
    admin.ok("PUT", &user_quota, json!({"cpu":3})).await;
    let denial = admin
        .expect(StatusCode::CONFLICT, "POST", &restart, Value::Null)
        .await;
    assert_eq!(denial["error"], "user quota reached");
    admin.ok("PUT", &user_quota, json!({})).await;
    assert_eq!(
        admin.ok("POST", &restart, Value::Null).await["owner"],
        member_id
    );
    member.ok("POST", &stop, Value::Null).await;

    admin.ok("PUT", "/settings", json!({"max_cpu":3})).await;
    let denial = admin
        .expect(StatusCode::CONFLICT, "POST", &restart, Value::Null)
        .await;
    assert_eq!(denial["error"], "host quota reached");
    admin.ok("PUT", "/settings", json!({"max_cpu":8})).await;

    admin
        .ok("DELETE", &member_route(&group_a), Value::Null)
        .await;
    admin
        .expect(StatusCode::CONFLICT, "POST", &restart, Value::Null)
        .await;
    admin.ok("PUT", &member_route(&group_a), Value::Null).await;
    admin
        .ok("DELETE", &format!("/groups/{}", id(&group_b)), Value::Null)
        .await;
    admin
        .expect(StatusCode::CONFLICT, "POST", &restart, Value::Null)
        .await;
    assert_eq!(
        member
            .ok("GET", &format!("/sandboxes/{}", id(&second)), Value::Null)
            .await["state"],
        "running"
    );
}

#[tokio::test]
async fn local_admission_uses_host_ceilings() {
    let mut app = TestApp::open(Mode::Local).await;
    app.client.headers.insert(
        "authorization",
        format!("Bearer {}", app.state.local_token().unwrap())
            .parse()
            .unwrap(),
    );
    let client = &app.client;
    client
        .expect(StatusCode::NOT_FOUND, "GET", "/quotas", Value::Null)
        .await;
    client
        .expect(
            StatusCode::NOT_FOUND,
            "PUT",
            "/quotas/users/local",
            json!({"cpu":1}),
        )
        .await;
    let template = client.template().await;
    client
        .ok(
            "PUT",
            "/settings",
            json!({"max_cpu":2,"user_cpu":1,"user_memory_mb":1,"user_disk_mb":1}),
        )
        .await;
    let launch = |name| json!({"name":name,"template_id":template});
    client.ok("POST", "/sandboxes", launch("one")).await;
    let denial = client
        .expect(StatusCode::CONFLICT, "POST", "/sandboxes", launch("two"))
        .await;
    assert_eq!(denial["error"], "host quota reached");
}
