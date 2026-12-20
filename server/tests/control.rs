use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use futures_util::FutureExt;
use msb_runtime::FakeRuntime;
use msb_server::{AppState, Mode, app, control};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

struct Demo {
    _tmp: tempfile::TempDir,
    state: AppState,
    router: Router,
}
impl Demo {
    async fn new() -> Self {
        Self::with_demo(true).await
    }

    async fn with_demo(demo: bool) -> Self {
        let demo = Self::open(
            tempfile::tempdir().unwrap(),
            Arc::new(FakeRuntime::default()),
            demo,
        )
        .await;
        for _ in 0..100 {
            if demo.get("/overview").await["inventory_trusted"] == true {
                return demo;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("demo inventory never ready")
    }
    async fn open(tmp: tempfile::TempDir, runtime: Arc<FakeRuntime>, demo: bool) -> Self {
        let state = AppState::open(tmp.path().join("db"), Mode::Local, "localhost".into()).unwrap();
        let extra = control::routes(state.clone(), runtime, demo, true, Some(&[1; 32]))
            .await
            .unwrap();
        Self {
            _tmp: tmp,
            router: app(state.clone(), extra),
            state,
        }
    }
    fn close(self) -> tempfile::TempDir {
        self._tmp
    }
    async fn call(&self, method: &str, path: &str, data: Value) -> (StatusCode, Value) {
        let r = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("host", "localhost")
            .header(
                "authorization",
                format!("Bearer {}", self.state.local_token().unwrap()),
            )
            .header("content-type", "application/json")
            .body(Body::from(data.to_string()))
            .unwrap();
        let reply = self.router.clone().oneshot(r).await.unwrap();
        let code = reply.status();
        let body = to_bytes(reply.into_body(), 1024 * 1024).await.unwrap();
        (
            code,
            serde_json::from_slice(&body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&body))),
        )
    }
    async fn ok(&self, method: &str, path: &str, data: Value) -> Value {
        let (status, res) = self.call(method, path, data).await;
        assert!(status.is_success(), "{method} {path}: {status} {res}");
        res
    }
    async fn get(&self, path: &str) -> Value {
        self.ok("GET", path, Value::Null).await
    }
    async fn post(&self, path: &str, v: Value) -> Value {
        self.ok("POST", path, v).await
    }
    async fn template(&self) -> Value {
        let policy = self
            .post(
                "/policies",
                json!({"name":"internal","rules":[],"default":"deny"}),
            )
            .await;
        self.post("/templates",json!({"name":"alpine","image":"docker.io/library/alpine:latest","cpu":1,"memory_mb":256,"policy_id":policy["id"]})).await
    }
}
#[tokio::test]
async fn one_slot_then_stop_restart_and_delete() {
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let template = d.template().await;
    d.ok("PUT", "/settings", json!({"max_sandboxes":1})).await;
    let start = |name: &str| {
        d.call(
            "POST",
            "/sandboxes",
            json!({"name":name,"template_id":template["id"]}),
        )
    };
    let (entered, resume) = runtime.pause_next_create().await;
    let competing_request = async {
        tokio::time::timeout(Duration::from_secs(5), entered)
            .await
            .expect("launch did not reach runtime create")
            .unwrap();
        let pending = d.get("/sandboxes").await;
        assert_eq!(pending.as_array().unwrap().len(), 1);
        assert_eq!(pending[0]["state"], "starting");
        assert_eq!(d.get("/overview").await["reserved_cpu"], 1);

        let mut second = std::pin::pin!(start("two"));
        // Poll while the first launch holds the reservation. The second request
        // can reject immediately or wait for the in-flight launch to finish.
        let reply = second.as_mut().now_or_never();
        resume.send(()).unwrap();
        match reply {
            Some(reply) => reply,
            None => second.await,
        }
    };
    let (ok, bad) = tokio::join!(start("one"), competing_request);
    assert_eq!(bad.0, 409, "{bad:?}");
    assert_eq!(ok.1["state"], "running");
    assert_eq!(d.get("/sandboxes").await.as_array().unwrap().len(), 1);
    let path = format!("/sandboxes/{}", ok.1["id"].as_str().unwrap());
    assert_eq!(d.get("/overview").await["reserved_cpu"], 1);
    d.ok("PUT", &format!("{path}/files?path=/tmp/a"), json!("hello"))
        .await;
    assert_eq!(
        d.get(&format!("{path}/files?path=/tmp/a&download=true"))
            .await,
        "hello"
    );
    d.post(&format!("{path}/stop"), Value::Null).await;
    let stats = d.get("/overview").await;
    assert_eq!(stats["reserved_cpu"], 0);
    assert_eq!(stats["reserved_disk_mb"], 4096);
    let policy = format!("/policies/{}", template["policy_id"].as_str().unwrap());
    d.ok("PUT",&policy,json!({"name":"internal","rules":[{"action":"deny","host":"example.org"}],"default":"deny"})).await;
    assert_eq!(d.get(&path).await["outdated"], true);
    assert_eq!(
        d.post(&format!("{path}/start"), Value::Null).await["policy_version"],
        2
    );
    d.post(&format!("{path}/stop"), Value::Null).await;
    d.ok("DELETE", &path, Value::Null).await;
    assert_eq!(d.get("/sandboxes").await, json!([]));
}

async fn stopped_workspace_with_file(d: &Demo) -> (Value, String) {
    let template = d.template().await;
    let original = d
        .post(
            "/sandboxes",
            json!({"template_id":template["id"],"name":"workspace"}),
        )
        .await;
    let path = format!("/sandboxes/{}", original["id"].as_str().unwrap());
    d.ok("PUT", &format!("{path}/files?path=/tmp/a"), json!("hello"))
        .await;
    d.post(&format!("{path}/stop"), Value::Null).await;
    (original, path)
}

async fn wait_for_sandbox_state(d: &Demo, path: &str, state: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let sandbox = d.get(path).await;
            if sandbox["state"] == state {
                break sandbox;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{path} did not reach {state}"))
}

#[tokio::test]
async fn restart_completes_after_client_disconnect() {
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let (original, path) = stopped_workspace_with_file(&d).await;
    let (entered, resume) = runtime.pause_next_start().await;
    let start = format!("{path}/start");
    let mut request = Box::pin(d.call("POST", &start, Value::Null));
    tokio::select! {
        reply = &mut request => panic!("start completed before the runtime pause: {reply:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), entered) => {
            result.expect("restart did not reach runtime start").unwrap();
        }
    }
    assert_eq!(d.get(&path).await["state"], "starting");
    drop(request);
    resume
        .send(())
        .expect("disconnect dropped the runtime start");

    let running = wait_for_sandbox_state(&d, &path, "running").await;
    assert_eq!(running["id"], original["id"]);
    assert_eq!(running["runtime_id"], original["runtime_id"]);
    assert_eq!(
        d.get(&format!("{path}/files?path=/tmp/a&download=true"))
            .await,
        "hello"
    );
}

#[tokio::test]
async fn cancelled_restart_stops_after_client_disconnect() {
    use msb_runtime::{Runtime, SandboxState};

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let (original, path) = stopped_workspace_with_file(&d).await;
    let (entered, resume) = runtime.pause_next_start().await;
    let start = format!("{path}/start");
    let mut request = Box::pin(d.call("POST", &start, Value::Null));
    tokio::select! {
        reply = &mut request => panic!("start completed before the runtime pause: {reply:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), entered) => {
            result.expect("restart did not reach runtime start").unwrap();
        }
    }
    let pending = d.get(&path).await;
    assert_eq!(pending["state"], "starting");
    let ack = tokio::time::timeout(
        Duration::from_secs(5),
        d.post(
            &format!("{path}/cancel"),
            json!({"launch_id":pending["launch_id"]}),
        ),
    )
    .await
    .expect("cancellation waited for runtime start");
    assert_eq!(ack["cancel_requested"], true);
    assert_eq!(d.get(&path).await["state"], "stopping");
    drop(request);
    resume
        .send(())
        .expect("disconnect dropped the cancelled runtime start");

    let stopped = wait_for_sandbox_state(&d, &path, "stopped").await;
    assert_eq!(stopped["confirmed_stopped"], true);
    assert_eq!(stopped["runtime_id"], original["runtime_id"]);
    let guests = runtime.inventory().await.unwrap();
    assert_eq!(guests.len(), 1);
    assert_eq!(guests[0].state, SandboxState::Stopped);
    let running = d.post(&start, Value::Null).await;
    assert_eq!(running["id"], original["id"]);
    assert_eq!(running["runtime_id"], original["runtime_id"]);
    assert_eq!(
        d.get(&format!("{path}/files?path=/tmp/a&download=true"))
            .await,
        "hello"
    );
}

#[tokio::test]
async fn write_only_and_destination_validation() {
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let secret=d.post("/secrets",json!({"name":"private","env":"ACCESS","hosts":["private.example.org"],"value":"example-credential"})).await;
    assert!(secret.get("value").is_none());
    for route in ["/secrets", "/audit"] {
        assert!(
            !d.get(route)
                .await
                .to_string()
                .contains("example-credential")
        )
    }
    let mut tpl = d.template().await;
    tpl["secret_ids"] = json!([secret["id"]]);
    let path = format!("/templates/{}", tpl["id"].as_str().unwrap());
    assert_eq!(d.call("PUT", &path, tpl.clone()).await.0, 400);
    let policy = format!("/policies/{}", tpl["policy_id"].as_str().unwrap());
    d.ok("PUT",&policy,json!({"name":"internal","rules":[{"action":"allow","host":"private.example.org","port":443}],"default":"deny"})).await;
    d.ok("PUT", &path, tpl.clone()).await;
    let b = d
        .post("/sandboxes", json!({"template_id":tpl["id"],"name":"test"}))
        .await;
    let secret_id = secret["id"].as_str().unwrap();
    let runtime_id = b["runtime_id"].as_str().unwrap();
    assert_eq!(b["secret_versions"][secret_id], 1);
    let provider = json!({"name":"demo","url":"https://private.example.org","key":"provider-credential","enabled":true});
    assert_eq!(d.call("POST", "/providers", provider).await.0, 409);
    assert!(d.get("/providers").await.as_array().unwrap().is_empty());
    let secret_path = format!("/secrets/{}", secret["id"].as_str().unwrap());
    let rotated = d.ok(
        "PUT",
        &secret_path,
        json!({"name":"private","env":"ACCESS","hosts":["private.example.org"],"value":"rotated"}),
    )
    .await;
    assert_eq!(rotated["version"], 2);
    assert!(rotated.get("value").is_none());
    let running = &d.get("/sandboxes").await[0];
    assert_eq!(running["state"], "running");
    assert_eq!(running["generation"], b["generation"]);
    assert_eq!(running["secret_versions"][secret_id], 1);
    assert_eq!(running["outdated"], true);
    assert!(runtime.has_bindings(runtime_id).await);
    assert_eq!(
        d.post("/sandboxes/restart-outdated", Value::Null).await,
        json!([b["id"]])
    );
    let restarted = &d.get("/sandboxes").await[0];
    assert_eq!(restarted["secret_versions"][secret_id], 2);
    assert_eq!(restarted["outdated"], false);
}

#[tokio::test]
async fn demo_cannot_reconcile_a_live_catalog() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::open(tmp.path().join("db"), Mode::Local, "localhost".into()).unwrap();
    let rt = Arc::new(FakeRuntime::default());
    let router = control::routes(state.clone(), rt.clone(), false, true, None)
        .await
        .unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/sandboxes/restart-outdated")
        .header("host", "localhost")
        .header(
            "authorization",
            format!("Bearer {}", state.local_token().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app(state.clone(), router)
            .oneshot(req)
            .await
            .unwrap()
            .status(),
        503
    );
    assert!(control::routes(state, rt, true, true, None).await.is_err());
}

#[tokio::test]
async fn opencode_is_seeded_once_and_requires_a_model() {
    let d = Demo::new().await;
    let templates = d.get("/templates").await;
    let mut template = templates
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "opencode")
        .expect("built-in template is available on first startup")
        .clone();
    assert_eq!(template["version"], 1);
    assert_eq!(template["public"], false);
    assert_eq!(template["models"], json!([]));
    assert_eq!(
        template["image"],
        "ghcr.io/anomalyco/opencode:1.18.4@sha256:a55db0fdcaca7b28651014f2f7ff8164d6cd188fa0be2fcedf2e4222e5c3b2c9"
    );
    let policies = d.get("/policies").await;
    let policy = policies
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == template["policy_id"])
        .unwrap();
    assert_eq!(policy["default"], "deny");
    assert_eq!(policy["rules"], json!([]));

    let input = json!({"name":"workspace","template_id":"opencode"});
    assert_eq!(d.call("POST", "/sandboxes", input.clone()).await.0, 400);
    assert_eq!(d.get("/sandboxes").await, json!([]));
    let provider = d
        .post(
            "/providers",
            json!({
                "name":"Test provider", "url":"https://provider.example.org/v1", "enabled":true,
                "key":"test-provider-key"
            }),
        )
        .await;
    let model = d.post("/models", json!({
        "name":"Team model", "upstream":"provider/native-model", "provider_id":provider["id"]
    })).await;
    template["models"] = json!([model["id"]]);
    d.ok("PUT", "/templates/opencode", template).await;
    let b = d.post("/sandboxes", input).await;
    assert_eq!(b["model_id"], model["id"]);
    assert_eq!(b["state"], "running");
    assert!(!b.to_string().contains("test-provider-key"));

    let reopened = Demo::open(d.close(), Arc::new(FakeRuntime::default()), true).await;
    let templates = reopened.get("/templates").await;
    assert_eq!(templates.as_array().unwrap().len(), 1);
    assert_eq!(templates[0]["version"], 2);
    assert_eq!(templates[0]["models"], json!([model["id"]]));
    assert_eq!(reopened.get("/policies").await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn opencode_policy_and_launch_settings_survive_a_rename() {
    let d = Demo::new().await;
    let mut template = d.get("/templates").await[0].clone();
    assert_eq!(template["id"], "opencode");
    template["name"] = json!("Review workspace");
    let policy = d.post("/policies", json!({"name":"Extra access","default":"deny","rules":[{"action":"allow","host":"git.example.org","port":443}]})).await;
    template["policy_id"] = policy["id"].clone();
    d.ok("PUT", "/templates/opencode", template.clone()).await;
    let path = format!("/policies/{}", policy["id"].as_str().unwrap());
    for (field, invalid) in [
        ("default", json!("allow")),
        ("rules", json!([{"action":"allow","host":"group:public"}])),
    ] {
        let mut broad = policy.clone();
        broad[field] = invalid;
        assert_eq!(d.call("PUT", &path, broad).await.0, 400);
    }
    for (field, invalid) in [
        ("allow_broad_internet", json!(true)),
        ("image", json!("ghcr.io/anomalyco/opencode:latest")),
        ("env", json!({"OPENAI_API_KEY":"test-provider-key"})),
        ("secret_ids", json!(["test-secret"])),
        ("command", json!(["/bin/false"])),
    ] {
        let mut replacement = template.clone();
        replacement[field] = invalid;
        assert_eq!(
            d.call("PUT", "/templates/opencode", replacement).await.0,
            400,
            "{field}"
        );
    }
    let templates = d.get("/templates").await;
    assert_eq!(templates[0]["name"], "Review workspace");
    assert_eq!(templates[0]["version"], 2);
}

#[tokio::test]
async fn opencode_keeps_live_gateway_launches_gated() {
    let d = Demo::with_demo(false).await;
    let mut template = d.get("/templates").await[0].clone();
    let provider = d
        .post(
            "/providers",
            json!({
                "name":"Test provider", "url":"https://provider.example.org/v1", "enabled":true,
                "key":"test-provider-key"
            }),
        )
        .await;
    let model = d.post("/models", json!({
        "name":"Team model", "upstream":"provider/native-model", "provider_id":provider["id"]
    })).await;
    template["models"] = json!([model["id"]]);
    d.ok("PUT", "/templates/opencode", template).await;
    let (status, error) = d
        .call(
            "POST",
            "/sandboxes",
            json!({"name":"workspace","template_id":"opencode"}),
        )
        .await;
    assert_eq!(status, 503);
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("live proof approval")
    );
    assert_eq!(d.get("/sandboxes").await, json!([]));
}

#[tokio::test]
async fn rejected_create_releases_disk_and_allows_the_same_name() {
    use msb_runtime::{Runtime, RuntimeError};

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), false).await;
    let template = d.template().await;
    d.ok(
        "PUT",
        "/settings",
        json!({"max_disk_mb":template["disk_mb"]}),
    )
    .await;
    runtime
        .fail_next_create(RuntimeError::BeforeCreate(Box::new(
            RuntimeError::Unavailable("launch preflight failed".into()),
        )))
        .await;

    let request = json!({"name":"retry", "template_id":template["id"]});
    assert_eq!(d.call("POST", "/sandboxes", request.clone()).await.0, 503);
    assert!(runtime.inventory().await.unwrap().is_empty());
    let tmp = d.close();
    let d = Demo::open(tmp, runtime, false).await;
    let overview = d.get("/overview").await;
    assert_eq!(overview["inventory_trusted"], true);
    assert_eq!(overview["reserved_disk_mb"], 0);
    assert_eq!(d.get("/sandboxes").await, json!([]));
    assert_eq!(d.post("/sandboxes", request).await["state"], "running");
}

#[tokio::test]
async fn rejected_recreation_restores_the_existing_sandbox_record() {
    use msb_runtime::{Runtime, RuntimeError};

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let template = d.template().await;
    let launched = d
        .post(
            "/sandboxes",
            json!({"name":"retry", "template_id":template["id"]}),
        )
        .await;
    let path = format!("/sandboxes/{}", launched["id"].as_str().unwrap());
    let runtime_id = launched["runtime_id"].as_str().unwrap();
    let tmp = d.close();
    runtime.stop(runtime_id).await.unwrap();
    runtime.delete(runtime_id).await.unwrap();
    let d = Demo::open(tmp, runtime.clone(), true).await;
    let previous = d.get(&path).await;
    assert_eq!(previous["state"], "error");
    assert!(previous["runtime_id"].is_null());
    runtime
        .fail_next_create(RuntimeError::BeforeCreate(Box::new(
            RuntimeError::Unavailable("launch preflight failed".into()),
        )))
        .await;

    assert_eq!(
        d.call("POST", &format!("{path}/start"), Value::Null)
            .await
            .0,
        503
    );
    assert_eq!(d.get(&path).await, previous);
}

#[tokio::test]
async fn unconfirmed_create_keeps_disk_and_quarantine() {
    use msb_runtime::RuntimeError;

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), false).await;
    let template = d.template().await;
    runtime
        .fail_next_create(RuntimeError::Unavailable("create outcome unknown".into()))
        .await;

    let request = json!({"name":"pending", "template_id":template["id"]});
    assert_eq!(d.call("POST", "/sandboxes", request).await.0, 503);
    let tmp = d.close();
    let d = Demo::open(tmp, runtime, false).await;
    let overview = d.get("/overview").await;
    assert_eq!(overview["inventory_trusted"], false);
    assert_eq!(overview["reserved_disk_mb"], template["disk_mb"]);
    assert_eq!(d.get("/sandboxes").await[0]["state"], "quarantined");
}

#[tokio::test]
async fn cancel_starting_launch_before_activation_and_keep_port_until_cleanup() {
    use msb_runtime::{Runtime, SandboxState};

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let provider = d
        .post(
            "/providers",
            json!({"name":"Test","url":"https://provider.example.org","enabled":true,"key":"fixture-key"}),
        )
        .await;
    let model = d
        .post(
            "/models",
            json!({"name":"Model","provider_id":provider["id"],"upstream":"model"}),
        )
        .await;
    let mut template = d.template().await;
    template["models"] = json!([model["id"]]);
    d.ok(
        "PUT",
        &format!("/templates/{}", template["id"].as_str().unwrap()),
        template.clone(),
    )
    .await;

    let (creating, resume_create) = runtime.pause_next_create().await;
    let (stopping, resume_stop) = runtime.pause_next_stop().await;
    let launch = d.call(
        "POST",
        "/sandboxes",
        json!({"template_id":template["id"],"name":"pending"}),
    );
    let cancel = async {
        creating.await.unwrap();
        let pending = &d.get("/sandboxes").await[0];
        assert_eq!(pending["state"], "starting");
        let token = pending["launch_id"].as_str().expect("launch ID in list");
        uuid::Uuid::parse_str(token).unwrap();
        let path = format!("/sandboxes/{}", pending["id"].as_str().unwrap());
        let detail = d.get(&path).await;
        assert_eq!(detail["launch_id"], token);
        let port = detail["gateway_port"].as_u64().unwrap() as u16;
        let cancel_path = format!("{path}/cancel");
        let malformed = Request::post(format!("/api/v1{cancel_path}"))
            .header("host", "localhost")
            .header(
                "authorization",
                format!("Bearer {}", d.state.local_token().unwrap()),
            )
            .header("content-type", "application/json")
            .body(Body::from("{"))
            .unwrap();
        let response = d.router.clone().oneshot(malformed).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&error).unwrap(),
            json!({"error":"Invalid JSON request"})
        );
        for bad in [json!({}), json!({"launch_id":"invalid"})] {
            assert_eq!(d.call("POST", &cancel_path, bad).await.0, 400);
        }
        assert_eq!(
            d.call(
                "POST",
                &cancel_path,
                json!({"launch_id":uuid::Uuid::new_v4().to_string()})
            )
            .await
            .0,
            409
        );
        assert_eq!(d.get(&path).await["state"], "starting");

        let body = json!({"launch_id":token});
        assert_eq!(
            d.call("POST", &cancel_path, body.clone()).await,
            (StatusCode::OK, json!({"cancel_requested":true}))
        );
        let cancelled = d.get(&path).await;
        assert_eq!(cancelled["state"], "stopping");
        assert_eq!(cancelled["confirmed_stopped"], false);
        assert!(cancelled["launch_id"].is_null());
        assert!(cancelled["cancel_requested"].is_null());
        assert_eq!(cancelled["gateway_port"], port);
        assert_eq!(d.get("/overview").await["reserved_cpu"], 1);
        assert_eq!(d.call("POST", &cancel_path, body.clone()).await.0, 409);

        resume_create.send(()).unwrap();
        stopping.await.unwrap();
        let inventory = runtime.inventory().await.unwrap();
        assert_eq!(inventory[0].state, SandboxState::Running);
        assert!(runtime.has_bindings(&inventory[0].id).await);
        assert_eq!(d.get(&path).await["state"], "stopping");
        assert_eq!(d.get("/overview").await["running"], 0);
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok(),
            "gateway listener must remain bound before runtime stop confirmation"
        );
        runtime.set_cleanup_unavailable(true).await;
        resume_stop.send(()).unwrap();
        (path, body, port)
    };
    let (reply, (path, body, port)) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(launch, cancel)
    })
    .await
    .expect("cancellation must complete while runtime create is paused");
    assert_eq!(reply.0, 409, "{reply:?}");
    let pending = d.get(&path).await;
    assert_eq!(pending["state"], "stopping");
    assert_eq!(pending["confirmed_stopped"], false);
    assert_eq!(pending["gateway_port"], port);
    assert_eq!(d.get("/overview").await["reserved_cpu"], 1);
    assert!(
        runtime
            .has_bindings(pending["runtime_id"].as_str().unwrap())
            .await
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
    );

    runtime.set_cleanup_unavailable(false).await;
    let stopped = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let row = d.get(&path).await;
            if row["state"] == "stopped" {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("reconciliation must resume binding cleanup");
    assert_eq!(stopped["confirmed_stopped"], true);
    assert!(stopped["gateway_port"].is_null());
    let inventory = runtime.inventory().await.unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].state, SandboxState::Stopped);
    assert!(!runtime.has_bindings(&inventory[0].id).await);
    let overview = d.get("/overview").await;
    assert_eq!(overview["reserved_cpu"], 0);
    assert_eq!(overview["reserved_memory_mb"], 0);
    assert_eq!(overview["reserved_disk_mb"], template["disk_mb"]);

    let replacement = d.post(&format!("{path}/start"), Value::Null).await;
    assert_eq!(d.call("POST", &format!("{path}/cancel"), body).await.0, 409);
    assert_eq!(d.get(&path).await["state"], "running");
    assert_eq!(
        d.get("/gateway").await["sessions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        d.get(&path).await["gateway_port"],
        replacement["gateway_port"]
    );
}

#[tokio::test]
async fn cancelled_create_rollback_rejects_stale_id_after_generation_reuse() {
    use msb_runtime::{Runtime, RuntimeError};

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let template = d.template().await;
    let launch = d
        .post(
            "/sandboxes",
            json!({"template_id":template["id"],"name":"retry"}),
        )
        .await;
    let path = format!("/sandboxes/{}", launch["id"].as_str().unwrap());
    let runtime_id = launch["runtime_id"].as_str().unwrap();
    runtime.stop(runtime_id).await.unwrap();
    runtime.delete(runtime_id).await.unwrap();
    let d = Demo::open(d.close(), runtime.clone(), true).await;
    let previous = d.get(&path).await;
    assert_eq!(previous["state"], "error");
    let start_path = format!("{path}/start");
    let cancel_path = format!("{path}/cancel");

    runtime
        .fail_next_create(RuntimeError::BeforeCreate(Box::new(
            RuntimeError::Unavailable("preflight failed".into()),
        )))
        .await;
    let (entered, resume) = runtime.pause_next_create().await;
    let (reply, first) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(d.call("POST", &start_path, Value::Null), async {
            entered.await.unwrap();
            let pending = d.get(&path).await;
            assert_eq!(
                d.call(
                    "POST",
                    &cancel_path,
                    json!({"launch_id":pending["launch_id"]})
                )
                .await
                .0,
                200
            );
            resume.send(()).unwrap();
            pending
        })
    })
    .await
    .unwrap();
    assert_eq!(reply.0, 409, "{reply:?}");
    assert_eq!(d.get(&path).await, previous);

    let (entered, resume) = runtime.pause_next_create().await;
    let (reply, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(d.call("POST", &start_path, Value::Null), async {
            entered.await.unwrap();
            let second = d.get(&path).await;
            assert_eq!(second["generation"], first["generation"]);
            assert_ne!(second["launch_id"], first["launch_id"]);
            assert_eq!(
                d.call(
                    "POST",
                    &cancel_path,
                    json!({"launch_id":first["launch_id"]})
                )
                .await
                .0,
                409
            );
            resume.send(()).unwrap();
        })
    })
    .await
    .unwrap();
    assert_eq!(reply.0, 200, "{reply:?}");
    assert_eq!(reply.1["state"], "running");
    assert!(reply.1["launch_id"].is_null());
}

#[tokio::test]
async fn cancelled_launch_releases_reservations_only_after_proven_preflight_failure() {
    use msb_runtime::RuntimeError;

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), false).await;
    let template = d.template().await;
    let cancel_create = |error| async {
        runtime.fail_next_create(error).await;
        let (entered, resume) = runtime.pause_next_create().await;
        let (reply, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                d.call(
                    "POST",
                    "/sandboxes",
                    json!({"template_id":template["id"],"name":"retry"}),
                ),
                async {
                    entered.await.unwrap();
                    let pending = &d.get("/sandboxes").await[0];
                    let path = format!("/sandboxes/{}/cancel", pending["id"].as_str().unwrap());
                    assert_eq!(
                        d.call("POST", &path, json!({"launch_id":pending["launch_id"]}))
                            .await
                            .0,
                        200
                    );
                    resume.send(()).unwrap();
                },
            )
        })
        .await
        .unwrap();
        reply.0
    };
    assert_eq!(
        cancel_create(RuntimeError::BeforeCreate(Box::new(
            RuntimeError::Unavailable("preflight failed".into())
        )))
        .await,
        409
    );
    assert_eq!(d.get("/sandboxes").await, json!([]));
    assert_eq!(d.get("/overview").await["reserved_disk_mb"], 0);
    assert_eq!(
        cancel_create(RuntimeError::Unavailable("create outcome unknown".into())).await,
        503
    );
    let d = Demo::open(d.close(), runtime, false).await;
    assert_eq!(d.get("/sandboxes").await[0]["state"], "quarantined");
    let overview = d.get("/overview").await;
    assert_eq!(overview["inventory_trusted"], false);
    assert_eq!(overview["reserved_cpu"], 1);
    assert_eq!(overview["reserved_disk_mb"], template["disk_mb"]);
}

#[tokio::test]
async fn cancelled_create_confirms_a_vm_that_already_stopped() {
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let template = d.template().await;
    runtime.finish_next_create_stopped().await;
    let (entered, resume) = runtime.pause_next_create().await;
    let (reply, path) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            d.call(
                "POST",
                "/sandboxes",
                json!({"template_id":template["id"], "name":"exited"}),
            ),
            async {
                entered.await.unwrap();
                let pending = &d.get("/sandboxes").await[0];
                let path = format!("/sandboxes/{}", pending["id"].as_str().unwrap());
                assert_eq!(
                    d.post(
                        &format!("{path}/cancel"),
                        json!({"launch_id":pending["launch_id"]})
                    )
                    .await,
                    json!({"cancel_requested":true})
                );
                resume.send(()).unwrap();
                path
            },
        )
    })
    .await
    .unwrap();
    assert_eq!(reply.0, 409, "{reply:?}");
    let stopped = d.get(&path).await;
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(stopped["confirmed_stopped"], true);
    assert!(stopped["runtime_id"].is_string());
    assert_eq!(d.get("/overview").await["reserved_cpu"], 0);
    assert_eq!(
        d.get("/overview").await["reserved_disk_mb"],
        template["disk_mb"]
    );
}

#[tokio::test]
async fn cancel_rejects_an_external_sandbox() {
    use msb_runtime::{LaunchConfig, Runtime, SandboxState};

    let runtime = Arc::new(FakeRuntime::default());
    runtime
        .create(&LaunchConfig {
            name: "external".into(),
            image: "alpine:latest".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let external = &d.get("/sandboxes").await[0];
    assert_eq!(external["external"], true);
    assert!(external["launch_id"].is_null());
    let path = format!("/sandboxes/{}/cancel", external["id"].as_str().unwrap());
    assert_eq!(
        d.call(
            "POST",
            &path,
            json!({"launch_id":uuid::Uuid::new_v4().to_string()})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        runtime.inventory().await.unwrap()[0].state,
        SandboxState::Running
    );
}

#[tokio::test]
async fn interrupted_launch_retains_reservations_until_the_late_vm_is_stopped() {
    use msb_runtime::{LaunchConfig, Runtime, SandboxState};

    // Simulate process loss after storing the launch intent, before receiving an SDK ID.
    let tmp = Demo::with_demo(false).await.close();
    let path = tmp.path().join("db");
    let row = json!({
        "id":"pending", "runtime_name":"msb-pending", "name":"pending", "owner":"local",
        "state":"starting", "external":false, "gateway_port":49999,
        "cpu":2, "memory_mb":512, "disk_mb":1024
    });
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO instances(id,body) VALUES('pending',?)",
            [row.to_string()],
        )
        .unwrap();
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tmp, runtime.clone(), false).await;
    let overview = d.get("/overview").await;
    assert_eq!(overview["inventory_trusted"], false);
    assert_eq!(overview["reserved_cpu"], 2);
    assert_eq!(d.get("/sandboxes/pending").await["gateway_port"], 49999);
    assert_eq!(
        d.call("POST", "/sandboxes", json!({"name":"other"}))
            .await
            .0,
        503
    );
    let tmp = d.close();

    runtime
        .create(&LaunchConfig {
            name: "msb-pending".into(),
            image: "alpine:latest".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let d = Demo::open(tmp, runtime.clone(), false).await;
    assert_eq!(
        runtime.inventory().await.unwrap()[0].state,
        SandboxState::Stopped
    );
    let stopped = d.get("/sandboxes/pending").await;
    assert!(stopped["gateway_port"].is_null());
    assert_eq!(stopped["confirmed_stopped"], true);
    assert_eq!(d.get("/overview").await["reserved_cpu"], 0);
    assert_eq!(d.get("/overview").await["inventory_trusted"], true);
}

#[tokio::test]
async fn provider_during_start_checks_the_reserved_policy_before_publishing() {
    // Materialize the committed reservation seen by a concurrent provider writer.
    // The SDK has not yet supplied the immutable runtime ID.
    let d = Demo::with_demo(false).await;
    let db = rusqlite::Connection::open(d._tmp.path().join("db")).unwrap();
    let pending = json!({
        "id":"pending", "runtime_name":"msb-pending", "name":"pending", "owner":"local",
        "state":"starting", "external":false, "default":"deny", "network_generation":0,
        "rules":[{"action":"allow", "host":"reachable.example.org", "port":443}]
    });
    db.execute(
        "INSERT INTO instances(id,body) VALUES('pending',?)",
        [pending.to_string()],
    )
    .unwrap();
    let generation = || {
        db.query_row("SELECT version FROM network_epoch", [], |row| {
            row.get::<_, u64>(0)
        })
        .unwrap()
    };
    let provider = |domain: &str| {
        json!({
            "name":"Test","url":format!("https://{domain}/v1"),"key":"fixture-key","enabled":true
        })
    };
    let (status, error) = d
        .call("POST", "/providers", provider("reachable.example.org"))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["affected"], json!(["pending"]));
    assert_eq!(generation(), 0);
    assert_eq!(d.get("/providers").await, json!([]));
    let published = d.post("/providers", provider("isolated.example.org")).await;
    assert_eq!(published["enabled"], true);
    assert_eq!(generation(), 1);
    assert_eq!(d.get("/providers").await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn provider_publication_during_create_rechecks_the_network_generation() {
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let template = d.template().await;
    let policy = format!("/policies/{}", template["policy_id"].as_str().unwrap());
    d.ok(
        "PUT",
        &policy,
        json!({
            "name":"internal", "default":"deny",
            "rules":[{"action":"allow", "host":"reachable.example.org", "port":443}]
        }),
    )
    .await;
    let generation = || {
        d.state
            .store
            .read::<_, rusqlite::Error>(|db| {
                db.query_row("SELECT version FROM network_epoch", [], |row| {
                    row.get::<_, u64>(0)
                })
            })
            .unwrap()
    };
    let provider = |domain: &str| {
        json!({
            "name":"Test","url":format!("https://{domain}/v1"),"key":"fixture-key","enabled":true
        })
    };
    let (entered, resume) = runtime.pause_next_create().await;
    let launch = d.post(
        "/sandboxes",
        json!({"template_id":template["id"],"name":"pending"}),
    );
    let publish = async {
        entered.await.unwrap();
        let rows = d.get("/sandboxes").await;
        assert_eq!(rows.as_array().unwrap().len(), 1);
        let pending = &rows[0];
        assert_eq!(pending["state"], "starting");
        assert!(pending["runtime_id"].is_null());
        let initial_generation = generation();
        assert_eq!(pending["launch_network_generation"], initial_generation);

        let (status, error) = d
            .call("POST", "/providers", provider("reachable.example.org"))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(error["affected"], json!([pending["id"]]));
        assert_eq!(generation(), initial_generation);
        assert_eq!(d.get("/providers").await, json!([]));

        let published = d.post("/providers", provider("isolated.example.org")).await;
        assert_eq!(published["enabled"], true);
        assert_eq!(generation(), initial_generation + 1);
        resume.send(()).unwrap();
        (pending["id"].clone(), initial_generation)
    };
    let (active, (id, initial_generation)) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(launch, publish)
    })
    .await
    .expect("launch and provider publication did not complete");
    assert_eq!(active["id"], id);
    assert_eq!(active["state"], "running");
    assert_eq!(active["outdated"], false);
    assert_eq!(active["launch_network_generation"], initial_generation);
    assert_eq!(active["network_generation"], initial_generation + 1);
}

#[tokio::test]
async fn unrecognized_running_inventory_is_quarantined_only_on_the_server() {
    use msb_runtime::{LaunchConfig, Runtime, SandboxState};
    for local in [true, false] {
        let runtime = Arc::new(FakeRuntime::default());
        let guest = runtime
            .create(&LaunchConfig {
                name: "unrelated".into(),
                image: "alpine:latest".into(),
                gateway: Some(msb_runtime::GatewayConfig {
                    port: 41900,
                    token: "synthetic".into(),
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mode = if local { Mode::Local } else { Mode::Server };
        let state = AppState::open(tmp.path().join("db"), mode, "localhost".into()).unwrap();
        let _router = control::routes(state.clone(), runtime.clone(), false, local, None)
            .await
            .unwrap();
        let body: String = state
            .store
            .read::<_, rusqlite::Error>(|db| {
                db.query_row("SELECT body FROM instances", [], |row| row.get(0))
            })
            .unwrap();
        let row: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(row["runtime_id"], guest.id);
        assert_eq!(row["external"], local);
        assert_eq!(runtime.has_bindings(&guest.id).await, local);
        assert_eq!(row["quarantined"], !local);
        let inventory = runtime.inventory().await.unwrap();
        assert_eq!(inventory.len(), 1);
        if local {
            assert_eq!(inventory[0], guest);
            assert_eq!(row["state"], "running");
        } else {
            assert_eq!(inventory[0].state, SandboxState::Stopped);
            assert_eq!(row["state"], "quarantined");
            assert_eq!(row["confirmed_stopped"], true);
        }
    }
}

#[tokio::test]
async fn external_sandbox_reconciles_its_next_stop_after_restart() {
    use msb_runtime::{LaunchConfig, Runtime};

    for start_using_api in [true, false] {
        let runtime = Arc::new(FakeRuntime::default());
        let guest = runtime
            .create(&LaunchConfig {
                name: "external".into(),
                image: "alpine:latest".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), false).await;
        let listed = d.get("/sandboxes").await;
        let path = format!("/sandboxes/{}", listed[0]["id"].as_str().unwrap());
        let stopped = d.post(&format!("{path}/stop"), Value::Null).await;
        assert_eq!(stopped["confirmed_stopped"], true);

        let d = if start_using_api {
            d.post(&format!("{path}/start"), Value::Null).await;
            d
        } else {
            let tmp = d.close();
            runtime.start(&guest.id, None).await.unwrap();
            Demo::open(tmp, runtime.clone(), false).await
        };
        let running = d.get(&path).await;
        assert_eq!(running["state"], "running");
        assert_eq!(
            running["confirmed_stopped"], false,
            "API start: {start_using_api}"
        );

        let tmp = d.close();
        runtime.stop(&guest.id).await.unwrap();
        let d = Demo::open(tmp, runtime, false).await;
        let stopped = d.get(&path).await;
        assert_eq!(stopped["state"], "stopped", "API start: {start_using_api}");
        assert_eq!(stopped["confirmed_stopped"], true);
    }
}

#[tokio::test]
async fn local_external_restart_obeys_known_host_capacity() {
    use msb_runtime::{LaunchConfig, Runtime, SandboxInfo, SandboxState};

    let runtime = Arc::new(FakeRuntime::default());
    let config = |name: &str| LaunchConfig {
        name: name.into(),
        image: "alpine:latest".into(),
        ..Default::default()
    };
    let first = runtime.create(&config("first")).await.unwrap();
    let second = runtime.create(&config("second")).await.unwrap();
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), false).await;
    let listed = d.get("/sandboxes").await;
    let sandbox_id = |guest: &SandboxInfo| {
        listed
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["runtime_id"] == guest.id)
            .unwrap()["id"]
            .as_str()
            .unwrap()
    };
    let id = sandbox_id(&first);
    let path = format!("/sandboxes/{id}");
    d.post(&format!("{path}/stop"), Value::Null).await;
    d.ok(
        "PUT",
        "/settings",
        json!({"max_sandboxes":1,"max_cpu":1,"max_memory_mb":1,"max_disk_mb":1}),
    )
    .await;

    let stopped = d.get(&path).await;
    let start = format!("{path}/start");
    let (status, body) = d.call("POST", &start, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "host quota reached");
    assert_eq!(d.get(&path).await, stopped);
    let inventory = runtime.inventory().await.unwrap();
    assert!(
        inventory
            .iter()
            .any(|guest| { guest.id == first.id && guest.state == SandboxState::Stopped })
    );
    assert_eq!(
        d.get("/overview").await["refusals"][0]["reason"],
        "host quota reached"
    );
    assert!(
        d.get("/audit")
            .await
            .as_array()
            .unwrap()
            .iter()
            .any(|event| {
                event["target"] == id
                    && event["action"] == "sandbox.start"
                    && event["outcome"] == "denied"
                    && event["reason"] == "host quota reached"
            })
    );

    d.post(
        &format!("/sandboxes/{}/stop", sandbox_id(&second)),
        Value::Null,
    )
    .await;
    assert_eq!(d.post(&start, Value::Null).await["state"], "running");
}

#[tokio::test]
async fn external_restart_keeps_capacity_after_runtime_success_and_save_failure() {
    use msb_runtime::{LaunchConfig, Runtime, SandboxState};

    let runtime = Arc::new(FakeRuntime::default());
    for name in ["first", "second"] {
        let guest = runtime
            .create(&LaunchConfig {
                name: name.into(),
                image: "alpine:latest".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        runtime.stop(&guest.id).await.unwrap();
    }
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), false).await;
    d.ok("PUT", "/settings", json!({"max_sandboxes":1})).await;
    let listed = d.get("/sandboxes").await;
    let path = |i: usize| format!("/sandboxes/{}", listed[i]["id"].as_str().unwrap());
    let first = path(0);
    let second = path(1);
    let db = rusqlite::Connection::open(d.state.store.path()).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_running BEFORE UPDATE ON instances
        WHEN json_extract(NEW.body,'$.state') = 'running'
        BEGIN SELECT RAISE(ABORT,'no space'); END;",
    )
    .unwrap();
    assert_eq!(
        d.call("POST", &format!("{first}/start"), Value::Null)
            .await
            .0,
        500
    );
    assert_eq!(d.get(&first).await["state"], "starting");
    assert_eq!(d.get(&first).await["confirmed_stopped"], false);
    db.execute_batch("DROP TRIGGER fail_running").unwrap();
    drop(db);
    let (status, _) = d
        .call("POST", &format!("{second}/start"), Value::Null)
        .await;
    assert!(matches!(
        status,
        StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE
    ));
    let inventory = runtime.inventory().await.unwrap();
    assert_eq!(
        inventory
            .iter()
            .filter(|entry| entry.state == SandboxState::Running)
            .count(),
        1
    );
    let reopened = Demo::open(d.close(), runtime, false).await;
    assert_eq!(reopened.get(&first).await["state"], "running");
    assert_eq!(reopened.get(&second).await["state"], "stopped");
}

#[tokio::test]
async fn external_stop_reconciles_a_stale_stop_confirmation() {
    use msb_runtime::{LaunchConfig, Runtime};

    let runtime = Arc::new(FakeRuntime::default());
    let guest = runtime
        .create(&LaunchConfig {
            name: "external".into(),
            image: "alpine:latest".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), false).await;
    let listed = d.get("/sandboxes").await;
    let id = listed[0]["id"].as_str().unwrap();
    let tmp = d.close();
    rusqlite::Connection::open(tmp.path().join("db"))
        .unwrap()
        .execute(
            "UPDATE instances SET body=json_set(body,'$.confirmed_stopped',json('true')) WHERE id=?",
            [id],
        )
        .unwrap();
    runtime.stop(&guest.id).await.unwrap();
    let d = Demo::open(tmp, runtime, false).await;
    assert_eq!(d.get(&format!("/sandboxes/{id}")).await["state"], "stopped");
}

#[tokio::test]
async fn launch_contract_refuses_malformed_settings_and_gateway_variable_collisions() {
    let d = Demo::new().await;
    let template = d.template().await;
    let path = format!("/templates/{}", template["id"].as_str().unwrap());
    for (field, invalid) in [
        ("command", json!("echo")),
        ("command", json!(["", "arg"])),
        ("command", json!(["echo", 17])),
        ("command", json!(["echo", "a\0b"])),
        ("env", json!({"MSB_RESERVED":"wrong"})),
        ("env", json!({"SANDBOX_GATEWAY_URL":"wrong"})),
        ("env", json!({"SANDBOX_GATEWAY_TOKEN":"wrong"})),
        ("env", json!({"OPENCODE_GATEWAY_TOKEN":"wrong"})),
        ("env", json!({"ENV":"a\0b"})),
        ("idle_seconds", json!(-1)),
        ("lifetime_seconds", json!("60")),
        ("cpu", json!(256)),
    ] {
        let mut updated = template.clone();
        updated[field] = invalid;
        assert_eq!(d.call("PUT", &path, updated).await.0, 400, "{field}");
    }
    let body = json!({"name":"credential","env":"SANDBOX_GATEWAY_TOKEN","hosts":["private.example.org"],"value":"fixture"});
    assert_eq!(d.call("POST", "/secrets", body).await.0, 400);
}

#[tokio::test]
async fn secret_bindings_require_a_permitted_https_connection() {
    let d = Demo::new().await;
    let mut template = d.template().await;
    let secret = d.post("/secrets", json!({"name":"credential","env":"ACCESS","hosts":["private.example.org"],"value":"fixture"})).await;
    template["secret_ids"] = json!([secret["id"]]);
    let policy = format!("/policies/{}", template["policy_id"].as_str().unwrap());
    let path = format!("/templates/{}", template["id"].as_str().unwrap());
    let rules =
        json!([{"action":"allow","host":"private.example.org","port":443,"protocol":"udp"}]);
    d.ok(
        "PUT",
        &policy,
        json!({"name":"internal","default":"deny","rules":rules}),
    )
    .await;
    assert_eq!(d.call("PUT", &path, template.clone()).await.0, 400);
    let rules =
        json!([{"action":"allow","host":"private.example.org","port":443,"protocol":"tcp"}]);
    d.ok(
        "PUT",
        &policy,
        json!({"name":"internal","default":"deny","rules":rules}),
    )
    .await;
    d.ok("PUT", &path, template.clone()).await;
    d.post("/providers",json!({"name":"provider","url":"https://private.example.org","enabled":true,"key":"fixture"})).await;
    assert_eq!(d.call("PUT", &path, template.clone()).await.0, 400);
    assert_eq!(
        d.call(
            "POST",
            "/sandboxes",
            json!({"template_id":template["id"],"name":"test"})
        )
        .await
        .0,
        400
    );
}

#[tokio::test]
async fn audit_outage_allows_only_strict_resource_revocations() {
    let d = Demo::new().await;
    let provider = d.post("/providers", json!({
        "name":"Test","url":"https://provider.example.org","enabled":true,"key":"fixture-key"
    })).await;
    let model = d.post("/models",json!({
        "name":"Model", "provider_id":provider["id"], "upstream":"model", "public":true, "users":["one"]
    })).await;
    let mut template = d.template().await;
    template["groups"] = json!(["team"]);
    let template_path = format!("/templates/{}", template["id"].as_str().unwrap());
    d.ok("PUT", &template_path, template.clone()).await;
    let model_path = format!("/models/{}", model["id"].as_str().unwrap());
    let provider_path = format!("/providers/{}", provider["id"].as_str().unwrap());
    let sql = |statement: &str| {
        d.state
            .store
            .write::<_, rusqlite::Error>(|db| db.execute_batch(statement))
            .unwrap()
    };
    sql(
        "CREATE TRIGGER broken_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    );
    let mut reduced = model.clone();
    reduced["public"] = json!(false);
    reduced["users"] = json!(["new-member"]);
    assert_eq!(d.call("PUT", &model_path, reduced.clone()).await.0, 500);
    reduced["users"] = json!([]);
    d.ok("PUT", &model_path, reduced).await;
    assert_eq!(d.call("PUT", &model_path, model).await.0, 500);
    template["groups"] = json!([]);
    d.ok("PUT", &template_path, template).await;
    let mut disabled = provider;
    disabled["enabled"] = json!(false);
    disabled["key"] = json!("new-key");
    assert_eq!(d.call("PUT", &provider_path, disabled.clone()).await.0, 500);
    disabled.as_object_mut().unwrap().remove("key");
    d.ok("PUT", &provider_path, disabled).await;
    d.ok("DELETE", &model_path, Value::Null).await;
    sql("DROP TRIGGER broken_audit");
    assert_eq!(d.state.store.retry_fallback().unwrap(), 4);
    assert_eq!(d.state.store.retry_fallback().unwrap(), 0);
    assert_eq!(d.get("/providers").await[0]["enabled"], false);
    assert_eq!(d.get("/models").await, json!([]));
}

#[tokio::test]
async fn stale_conformance_never_selects_an_unusable_capped_model() {
    let d = Demo::new().await;
    let provider = d.post("/providers", json!({
        "name":"Test","url":"https://provider.example.org","enabled":true,"key":"fixture-key"
    })).await;
    let mut capped = d
        .post(
            "/models",
            json!({
                "name":"Capped", "provider_id":provider["id"], "upstream":"capped"
            }),
        )
        .await;
    let other = d
        .post(
            "/models",
            json!({
                "name":"Other", "provider_id":provider["id"], "upstream":"other"
            }),
        )
        .await;
    let db = rusqlite::Connection::open(d.state.store.path()).unwrap();
    db.execute("INSERT INTO gateway_probes(model,provider,version,upstream,factor) VALUES(?,?,1,'capped',2)",
      rusqlite::params![capped["id"].as_str(),provider["id"].as_str()]).unwrap();
    capped["daily_limit"] = json!(10000);
    d.ok(
        "PUT",
        &format!("/models/{}", capped["id"].as_str().unwrap()),
        capped.clone(),
    )
    .await;
    let mut template = d.template().await;
    template["models"] = json!([capped["id"], other["id"]]);
    d.ok(
        "PUT",
        &format!("/templates/{}", template["id"].as_str().unwrap()),
        template.clone(),
    )
    .await;
    let mut rotated = provider;
    rotated["key"] = json!("rotated-key");
    d.ok(
        "PUT",
        &format!("/providers/{}", rotated["id"].as_str().unwrap()),
        rotated,
    )
    .await;
    assert_eq!(
        d.call(
            "POST",
            "/sandboxes",
            json!({"template_id":template["id"],"name":"refuse","model":capped["id"]})
        )
        .await
        .0,
        400
    );
    let b = d
        .post(
            "/sandboxes",
            json!({"template_id":template["id"],"name":"usable"}),
        )
        .await;
    assert_eq!(b["model_id"], other["id"]);
}

#[tokio::test]
async fn disabling_a_provider_does_not_require_decrypting_its_key() {
    let d = Demo::new().await;
    let mut provider = d.post("/providers", json!({
        "name":"Test","url":"https://provider.example.org","enabled":true,"key":"fixture-key"
    })).await;
    let path = format!("/providers/{}", provider["id"].as_str().unwrap());
    let tmp = d.close();
    let state = AppState::open(tmp.path().join("db"), Mode::Local, "localhost".into()).unwrap();
    let extra = control::routes(
        state.clone(),
        Arc::new(FakeRuntime::default()),
        true,
        true,
        None,
    )
    .await
    .unwrap();
    let d = Demo {
        _tmp: tmp,
        router: app(state.clone(), extra),
        state,
    };
    provider["enabled"] = json!(false);
    d.ok("PUT", &path, provider.clone()).await;
    provider["enabled"] = json!(true);
    assert_eq!(d.call("PUT", &path, provider.clone()).await.0, 400);
    let with_key = Demo::open(d.close(), Arc::new(FakeRuntime::default()), true).await;
    with_key.ok("PUT", &path, provider).await;
}

#[tokio::test]
async fn image_digest_is_recorded_for_a_tagged_launch_and_survives_restart() {
    let demo = Demo::new().await;
    let image = demo.post("/images", json!({"reference":"alpine"})).await;
    let template = demo.template().await;
    let guest = demo
        .post(
            "/sandboxes",
            json!({"name":"alpine-dev", "template_id":template["id"]}),
        )
        .await;
    let id = guest["id"].as_str().unwrap();
    let path = format!("/sandboxes/{id}");
    assert!(image["digest"].as_str().unwrap().starts_with("sha256:"));
    assert_eq!(guest["image_digest"], image["digest"]);
    assert_eq!(demo.get(&path).await["image_digest"], image["digest"]);
    demo.post(&format!("{path}/stop"), Value::Null).await;
    let restarted = demo.post(&format!("{path}/start"), Value::Null).await;
    assert_eq!(restarted["image_digest"], image["digest"]);
}

#[tokio::test]
async fn image_digest_is_discovered_and_backfilled_for_external_inventory() {
    use msb_runtime::{LaunchConfig, Runtime};

    let runtime = Arc::new(FakeRuntime::default());
    let image = runtime.pull_image("alpine").await.unwrap();
    runtime
        .create(&LaunchConfig {
            name: "external-dev".into(),
            image: "alpine".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let demo = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let inventory = demo.get("/sandboxes").await;
    assert_eq!(inventory[0]["external"], true);
    assert_eq!(inventory[0]["image_digest"], image.digest);

    // Simulate an existing database from before the digest field was recorded.
    demo.state
        .store
        .write(|tx| {
            tx.execute(
                "UPDATE instances SET body=json_remove(body,'$.image_digest')",
                [],
            )
        })
        .unwrap();
    let demo = Demo::open(demo.close(), runtime, true).await;
    assert_eq!(
        demo.get("/sandboxes").await[0]["image_digest"],
        image.digest
    );
}

#[tokio::test]
async fn image_cache_protects_template_digests_and_oci_aliases() {
    let demo = Demo::new().await;
    let tag = demo
        .post("/images", json!({"reference":"index.docker.io/alpine"}))
        .await;
    let digest = tag["digest"].as_str().unwrap();
    let alias = format!("mirror.example/alpine@{digest}");
    demo.post("/images", json!({"reference":alias})).await;
    demo.post("/images", json!({"reference":"alpine:unrelated"}))
        .await;
    let template = demo.template().await;
    let (status, _) = demo
        .call("DELETE", "/images?reference=alpine", Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = demo
        .call("DELETE", &format!("/images?reference={alias}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let template_ref = format!("alpine:other-tag@{digest}");
    let response = demo
        .ok(
            "PUT",
            &format!("/templates/{}", template["id"].as_str().unwrap()),
            json!({"name":"alpine", "image":template_ref, "cpu":1,
                   "memory_mb":256, "policy_id":template["policy_id"]}),
        )
        .await;
    assert_eq!(response["image"], template_ref);

    for selector in ["alpine", &alias, digest] {
        let (status, _) = demo
            .call(
                "DELETE",
                &format!("/images?reference={selector}"),
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{selector}");
    }
    let images = demo.get("/images").await;
    for image in images.as_array().unwrap() {
        if image["digest"] == digest {
            assert_eq!(image["templates"], json!(["alpine"]));
        } else {
            assert_eq!(image["templates"], json!([]));
        }
    }
    assert_eq!(
        demo.post("/images/prune", Value::Null).await,
        json!(["docker.io/library/alpine:unrelated"])
    );
    assert_eq!(demo.get("/images").await.as_array().unwrap().len(), 2);

    // Older cache catalogs can hold distinct entries for equivalent registry spellings.
    let ref_with_capitals = "REGISTRY.example/dev:latest";
    let protected = demo
        .post("/images", json!({"reference":ref_with_capitals}))
        .await;
    demo.post(
        "/images",
        json!({"reference":"registry.example/dev:latest"}),
    )
    .await;
    let alias = format!(
        "mirror.example/dev@{}",
        protected["digest"].as_str().unwrap()
    );
    demo.post("/images", json!({"reference":alias})).await;
    demo.ok(
        "PUT",
        &format!("/templates/{}", template["id"].as_str().unwrap()),
        json!({"name":"alpine", "image":ref_with_capitals, "cpu":1,
               "memory_mb":256, "policy_id":template["policy_id"]}),
    )
    .await;
    let (status, _) = demo
        .call("DELETE", &format!("/images?reference={alias}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

async fn send(
    router: &Router,
    method: &str,
    path: &str,
    body: Value,
    session: Option<&(String, String)>,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header("host", "localhost")
        .header("origin", "https://localhost")
        .header("content-type", "application/json");
    if let Some((cookie, csrf)) = session {
        req = req.header("cookie", cookie).header("x-csrf-token", csrf);
    }
    let req = req.body(Body::from(body.to_string())).unwrap();
    router.clone().oneshot(req).await.unwrap()
}

async fn request(
    router: &Router,
    method: &str,
    path: &str,
    body: Value,
    session: Option<&(String, String)>,
) -> (Option<String>, Value) {
    let res = send(router, method, path, body, session).await;
    let (parts, body) = res.into_parts();
    let body = to_bytes(body, 1024 * 1024).await.unwrap();
    assert!(
        parts.status.is_success(),
        "{method} {path}: {} {body:?}",
        parts.status
    );
    let cookie = parts
        .headers
        .get("set-cookie")
        .map(|raw| raw.to_str().unwrap().split(';').next().unwrap().to_owned());
    (cookie, serde_json::from_slice(&body).unwrap())
}

async fn login(router: &Router, username: &str) -> (String, String) {
    let (cookie, result) = request(
        router,
        "POST",
        "/login",
        json!({"username":username, "password":"a sufficiently long password"}),
        None,
    )
    .await;
    (cookie.unwrap(), result["csrf"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn cancel_checks_ownership_and_audits_even_during_an_audit_outage() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::open(tmp.path().join("db"), Mode::Server, "localhost".into()).unwrap();
    state
        .store
        .init_admin("admin", "a sufficiently long password", false)
        .unwrap();
    state
        .store
        .write(|tx| {
            tx.execute_batch(
                "INSERT INTO users SELECT 'member-id', 'member', password_hash, 0, 1, created_at
             FROM users WHERE username = 'admin';
         INSERT INTO users SELECT 'other-id', 'other', password_hash, 0, 1, created_at
             FROM users WHERE username = 'admin';",
            )
        })
        .unwrap();
    let runtime = Arc::new(FakeRuntime::default());
    let extra = control::routes(state.clone(), runtime.clone(), true, false, Some(&[1; 32]))
        .await
        .unwrap();
    let router = app(state.clone(), extra);
    let admin = login(&router, "admin").await;
    let member = login(&router, "member").await;
    let other = login(&router, "other").await;
    let (_, policy) = request(
        &router,
        "POST",
        "/policies",
        json!({"name":"internal","rules":[],"default":"deny"}),
        Some(&admin),
    )
    .await;
    let (_, template) = request(
        &router,
        "POST",
        "/templates",
        json!({"name":"alpine","image":"alpine:latest","cpu":1,"memory_mb":256,"policy_id":policy["id"],"public":true}),
        Some(&admin),
    )
    .await;

    let admin_id = state
        .store
        .read(|db| {
            db.query_row("SELECT id FROM users WHERE username='admin'", [], |row| {
                row.get::<_, String>(0)
            })
        })
        .unwrap();
    for (name, actor, session) in [
        ("owner", "member-id", &member),
        ("admin", admin_id.as_str(), &admin),
    ] {
        let (entered, resume) = runtime.pause_next_create().await;
        let launch = send(
            &router,
            "POST",
            "/sandboxes",
            json!({"template_id":template["id"],"name":name}),
            Some(&member),
        );
        let cancel = async {
            entered.await.unwrap();
            let (_, rows) = request(&router, "GET", "/sandboxes", Value::Null, Some(&member)).await;
            let pending = rows
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == name)
                .unwrap();
            let id = pending["id"].as_str().unwrap();
            let body = json!({"launch_id":pending["launch_id"]});
            let path = format!("/sandboxes/{id}/cancel");
            assert_eq!(
                send(&router, "POST", &path, body.clone(), None)
                    .await
                    .status(),
                401
            );
            assert_eq!(
                send(&router, "POST", &path, body.clone(), Some(&other))
                    .await
                    .status(),
                404
            );
            state.store.write(|tx| tx.execute_batch(
                "CREATE TRIGGER broken_cancel_audit BEFORE INSERT ON audit_events
                 WHEN NEW.action='sandbox.cancel' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
            )).unwrap();
            let reply = send(&router, "POST", &path, body, Some(session)).await;
            assert_eq!(reply.status(), 200);
            state
                .store
                .write(|tx| tx.execute_batch("DROP TRIGGER broken_cancel_audit"))
                .unwrap();
            assert_eq!(state.store.retry_fallback().unwrap(), 1);
            let (logged_actor, target, outcome): (String, String, String) = state.store.read(|db| {
                db.query_row(
                    "SELECT actor,target,outcome FROM audit_events WHERE action='sandbox.cancel' AND target=?",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
            }).unwrap();
            assert_eq!(logged_actor, actor);
            assert_eq!(target, id);
            assert_eq!(outcome, "requested");
            resume.send(()).unwrap();
        };
        let (reply, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(launch, cancel)
        })
        .await
        .unwrap();
        assert_eq!(reply.status(), 409);
    }

    // Disabling an account also records a stop intent. It preserves the
    // launch failure response when no caller requested cancellation.
    runtime
        .fail_next_create(msb_runtime::RuntimeError::BeforeCreate(Box::new(
            msb_runtime::RuntimeError::Unavailable("preflight failed".into()),
        )))
        .await;
    let (entered, resume) = runtime.pause_next_create().await;
    let (reply, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            send(
                &router,
                "POST",
                "/sandboxes",
                json!({"template_id":template["id"],"name":"disabled"}),
                Some(&member),
            ),
            async {
                entered.await.unwrap();
                request(
                    &router,
                    "PATCH",
                    "/users/member-id",
                    json!({"active":false}),
                    Some(&admin),
                )
                .await;
                resume.send(()).unwrap();
            },
        )
    })
    .await
    .unwrap();
    assert_eq!(reply.status(), 503);
}

struct GatewayUsage {
    _tmp: tempfile::TempDir,
    state: AppState,
    router: Router,
    admin: (String, String),
    member: (String, String),
}

impl GatewayUsage {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let state =
            AppState::open(tmp.path().join("db"), Mode::Server, "localhost".into()).unwrap();
        state
            .store
            .init_admin("admin", "a sufficiently long password", false)
            .unwrap();
        let routes = control::routes(
            state.clone(),
            Arc::new(FakeRuntime::default()),
            true,
            false,
            Some(&[1; 32]),
        )
        .await
        .unwrap();
        let router = app(state.clone(), routes);
        let admin = login(&router, "admin").await;
        request(
            &router,
            "POST",
            "/providers",
            json!({"name":"Provider","url":"https://provider.example.org","enabled":true,"key":"fixture-key"}),
            Some(&admin),
        )
        .await;
        state.store.write(|tx| tx.execute_batch(
            r#"INSERT INTO users SELECT 'member-id', 'member', password_hash, 0, 1, created_at
                   FROM users WHERE username = 'admin';
               INSERT INTO resources(kind,id,version,body) VALUES
                   ('models','capped',1,'{"id":"capped","version":1,"name":"Capped","upstream":"private-alias","users":["member-id"],"request_limit":4,"daily_limit":100}'),
                   ('models','unlimited',1,'{"id":"unlimited","version":1,"name":"Unlimited","upstream":"another-alias","public":true}'),
                   ('models','hidden',1,'{"id":"hidden","version":1,"name":"Hidden","upstream":"hidden-alias"}'),
                   ('policies','deny',1,'{"id":"deny","version":1,"name":"Deny","rules":[],"default":"deny"}'),
                   ('templates','gateway',1,'{"id":"gateway","version":1,"name":"Gateway","image":"alpine:latest","cpu":1,"memory_mb":256,"disk_mb":1024,"policy_id":"deny","models":["capped"],"public":true}');
               UPDATE resources SET body=json_set(body,'$.provider_id',(SELECT id FROM resources WHERE kind='providers'))
                   WHERE kind='models';
               INSERT INTO gateway_probes(model,provider,version,upstream,factor)
                   SELECT 'capped',id,1,'private-alias',1 FROM resources WHERE kind='providers';"#,
        )).unwrap();
        let member = login(&router, "member").await;
        let launch = |name, session| {
            request(
                &router,
                "POST",
                "/sandboxes",
                json!({"template_id":"gateway","name":name}),
                Some(session),
            )
        };
        let (_, own) = launch("member-box", &member).await;
        let (_, other) = launch("admin-box", &admin).await;
        state.store.write(|tx| tx.execute(
            "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome) VALUES
                ('member-id',?1,'capped',unixepoch(),13,8,5,'pending'),
                ('member-id',?1,'capped',unixepoch()-5,5,4,1,'success'),
                ('member-id','former-box','capped',unixepoch()-120,7,5,2,'interrupted'),
                ('member-id',?1,'capped',unixepoch()-86500,91,90,1,'interrupted'),
                ('member-id','former-box','hidden',unixepoch()-3600,12,10,2,'drift'),
                ((SELECT id FROM users WHERE admin=1),?2,'capped',unixepoch(),11,9,2,'success'),
                ((SELECT id FROM users WHERE admin=1),'former-box','hidden',unixepoch(),19,15,4,'interrupted'),
                ((SELECT id FROM users WHERE admin=1),'former-box','unlimited',unixepoch()+120,8,7,1,'success')",
            [own["id"].as_str().unwrap(), other["id"].as_str().unwrap()],
        )).unwrap();
        state
            .store
            .audit(&msb_server::audit::AuditEvent::new(
                "member-id",
                "gateway.refuse",
                own["id"].as_str().unwrap(),
                "deny",
                "model allowance exhausted",
            ))
            .unwrap();
        Self {
            _tmp: tmp,
            state,
            router,
            admin,
            member,
        }
    }

    async fn get(&self, path: &str, session: &(String, String)) -> Value {
        request(&self.router, "GET", path, Value::Null, Some(session))
            .await
            .1
    }
}

#[tokio::test]
async fn gateway_usage_reports_recent_calls_and_scoped_sessions() {
    let d = GatewayUsage::new().await;
    let member = d.get("/gateway", &d.member).await;
    assert_eq!(member["requests_last_minute"], 2);
    assert_eq!(member["requests"], 4);
    assert_eq!(member["errors"], 2);
    assert!(member.get("models_with_drift").is_none());
    assert_eq!(member["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(member["sessions"][0]["sandbox"], "member-box");
    assert_eq!(member["sessions"][0]["used"], 18);

    let admin = d.get("/gateway", &d.admin).await;
    assert_eq!(admin["requests_last_minute"], 4);
    assert_eq!(admin["requests"], 7);
    assert_eq!(admin["errors"], 3);
    assert_eq!(admin["models_with_drift"], json!(["hidden"]));
    assert_eq!(admin["sessions"].as_array().unwrap().len(), 2);
    let other = admin["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["sandbox"] == "admin-box")
        .unwrap();
    assert_eq!(other["used"], 11);
}

#[tokio::test]
async fn gateway_usage_saturates_active_session_totals() {
    let d = GatewayUsage::new().await;
    d.state
        .store
        .write(|tx| {
            tx.execute_batch(
        "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
         SELECT user,sandbox,model,unixepoch(),9223372036854775807,0,0,'drift'
         FROM gateway_calls CROSS JOIN (VALUES (1), (2), (3))
         WHERE user='member-id' AND outcome='pending';",
    )
        })
        .unwrap();
    let member = d.get("/gateway", &d.member).await;
    assert_eq!(member["sessions"][0]["used"], u64::MAX);
}

#[tokio::test]
async fn sandbox_usage_saturates_independently_in_inventory() {
    let d = GatewayUsage::new().await;
    let before = d.get("/sandboxes", &d.admin).await;
    let id = |name| {
        before
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
    };
    let member_id = id("member-box");
    let admin_id = id("admin-box");
    let insert =
        "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
                  SELECT user,sandbox,model,unixepoch()-86300,0,
                         CASE WHEN sandbox=?1 THEN 9223372036854775807 ELSE 3 END,
                         CASE WHEN sandbox=?2 THEN 9223372036854775807 ELSE 2 END,
                         'success'
                  FROM gateway_calls CROSS JOIN (VALUES (1), (2), (3))
                  WHERE (sandbox=?1 AND outcome='pending') OR sandbox=?2";
    d.state
        .store
        .write(|tx| tx.execute(insert, [member_id, admin_id]))
        .unwrap();

    let stats = |b: &Value| json!([b["requests"], b["input_tokens"], b["output_tokens"]]);
    let admin_list = d.get("/sandboxes", &d.admin).await;
    let boxes = admin_list.as_array().unwrap();
    assert_eq!(boxes.len(), 2);
    for (id, session, expected) in [
        (member_id, &d.member, json!([5, u64::MAX, 12])),
        (admin_id, &d.admin, json!([4, 18, u64::MAX])),
    ] {
        let listed = boxes.iter().find(|b| b["id"] == id).unwrap();
        let detail = d.get(&format!("/sandboxes/{id}"), session).await;
        assert_eq!(stats(listed), expected);
        assert_eq!(stats(&detail), expected);
    }

    let member_list = d.get("/sandboxes", &d.member).await;
    assert_eq!(member_list.as_array().unwrap().len(), 1);
    assert_eq!(member_list[0]["id"], member_id);
    assert_eq!(
        send(
            &d.router,
            "GET",
            &format!("/sandboxes/{admin_id}"),
            Value::Null,
            Some(&d.member),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND,
    );
}

#[tokio::test]
async fn model_usage_is_per_caller_and_includes_pending_reservations() {
    let d = GatewayUsage::new().await;
    let member = d.get("/models", &d.member).await;
    assert_eq!(
        member,
        json!([
            {"id":"capped","name":"Capped","version":1,"request_limit":4,"requests_used":3,"daily_limit":100,"used":25},
            {"id":"unlimited","name":"Unlimited","version":1,"request_limit":0,"requests_used":0,"daily_limit":0,"used":0},
        ])
    );

    let admin = d.get("/models", &d.admin).await;
    let capped = &admin[0];
    assert_eq!(capped["requests_used"], 1);
    assert_eq!(capped["used"], 11);
    assert_eq!(capped["users"], json!(["member-id"]));
    assert_eq!(admin[1]["request_limit"], 0);
    assert_eq!(admin[1]["requests_used"], 1);
    assert_eq!(admin[1]["used"], 8);
    assert_eq!(admin[2]["id"], "hidden");
    assert_eq!(admin[2]["requests_used"], 1);
    assert_eq!(admin[2]["used"], 19);

    d.state
        .store
        .write(|tx| {
            tx.execute_batch(
        "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
         SELECT 'member-id','former-box','capped',unixepoch(),9223372036854775807,0,0,'drift'
         FROM gateway_calls WHERE user='member-id' AND model='capped' LIMIT 3;",
    )
        })
        .unwrap();
    let member = d.get("/models", &d.member).await;
    assert_eq!(member[0]["requests_used"], 6);
    assert_eq!(member[0]["used"], u64::MAX);
}

#[tokio::test]
async fn model_usage_fields_allow_grant_removal_after_probe_drift() {
    let d = GatewayUsage::new().await;
    d.state.store.write(|tx| tx.execute_batch(
        "UPDATE resources SET body=json_remove(body,'$.request_limit') WHERE kind='models' AND id='capped';
         UPDATE gateway_probes SET factor=NULL WHERE model='capped';",
    )).unwrap();
    let mut model = d.get("/models", &d.admin).await[0].clone();
    model["users"] = json!([]);
    model["request_limit"] = json!(0);

    let mut renamed = model.clone();
    renamed["name"] = json!("Renamed");
    assert_eq!(
        send(&d.router, "PUT", "/models/capped", renamed, Some(&d.admin))
            .await
            .status(),
        StatusCode::BAD_REQUEST,
    );

    let (_, updated) = request(&d.router, "PUT", "/models/capped", model, Some(&d.admin)).await;
    assert_eq!(updated["users"], json!([]));
    for derived in ["requests_used", "used", "enforceable"] {
        assert!(updated.get(derived).is_none());
    }
    let member = d.get("/models", &d.member).await;
    assert_eq!(member.as_array().unwrap().len(), 1);
    assert_eq!(member[0]["id"], "unlimited");
}

struct SandboxLogs {
    _tmp: tempfile::TempDir,
    state: AppState,
    runtime: Arc<FakeRuntime>,
    router: Router,
    admin: (String, String),
    owner: (String, String),
    owner_id: String,
    sandbox_id: String,
    path: String,
}

impl SandboxLogs {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let state =
            AppState::open(tmp.path().join("db"), Mode::Server, "localhost".into()).unwrap();
        state
            .store
            .init_admin("admin", "a sufficiently long password", false)
            .unwrap();
        let runtime = Arc::new(FakeRuntime::default());
        let routes = control::routes(state.clone(), runtime.clone(), true, false, None)
            .await
            .unwrap();
        let router = app(state.clone(), routes);
        let admin = login(&router, "admin").await;
        let (_, owner) = request(
            &router,
            "POST",
            "/users",
            json!({"username":"owner", "password":"a sufficiently long password"}),
            Some(&admin),
        )
        .await;
        let owner_id = owner["id"].as_str().unwrap().to_owned();
        let owner = login(&router, "owner").await;
        let (_, policy) = request(
            &router,
            "POST",
            "/policies",
            json!({"name":"internal", "rules":[], "default":"deny"}),
            Some(&admin),
        )
        .await;
        let (_, template) = request(
            &router,
            "POST",
            "/templates",
            json!({"name":"alpine", "image":format!("alpine@sha256:{}", "a".repeat(64)),
                   "cpu":1, "memory_mb":256, "policy_id":policy["id"], "public":true}),
            Some(&admin),
        )
        .await;
        let (_, sandbox) = request(
            &router,
            "POST",
            "/sandboxes",
            json!({"name":"logs", "template_id":template["id"]}),
            Some(&owner),
        )
        .await;
        let sandbox_id = sandbox["id"].as_str().unwrap().to_owned();
        let path = format!("/sandboxes/{sandbox_id}");
        Self {
            _tmp: tmp,
            state,
            runtime,
            router,
            admin,
            owner,
            owner_id,
            sandbox_id,
            path,
        }
    }

    async fn detail(&self) -> Value {
        request(
            &self.router,
            "GET",
            &self.path,
            Value::Null,
            Some(&self.owner),
        )
        .await
        .1
    }
}

#[tokio::test]
async fn sandbox_logs_gateway_refusals_are_scoped_ordered_and_retained() {
    let d = SandboxLogs::new().await;
    let path = format!("{}/gateway-refusals", d.path);
    let history = || async {
        request(&d.router, "GET", &path, Value::Null, Some(&d.owner))
            .await
            .1
    };
    let last_activity = d.detail().await["last_activity"].clone();
    assert_eq!(history().await, json!([]));
    let (_, foreign) = request(
        &d.router,
        "POST",
        "/users",
        json!({"username":"foreign", "password":"a sufficiently long password"}),
        Some(&d.admin),
    )
    .await;
    let foreign_id = foreign["id"].as_str().unwrap();
    let foreign = login(&d.router, "foreign").await;
    let recent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 10;
    let expired = recent - 2 * 86_400;
    let insert = |db: &rusqlite::Connection, actor, action, target, outcome, reason, time| {
        db.execute(
            "INSERT INTO audit_events (event_id,time,actor,action,target,outcome,reason,versions)
             VALUES (lower(hex(randomblob(16))),?,?,?,?,?,?, '{\"metadata\":\"private\"}')",
            rusqlite::params![time, actor, action, target, outcome, reason],
        )
    };
    d.state
        .store
        .write(|tx| -> rusqlite::Result<()> {
            let (owner, id) = (d.owner_id.as_str(), d.sandbox_id.as_str());
            for (actor, action, target, outcome) in [
                (foreign_id, "gateway.refuse", id, "deny"),
                (owner, "gateway.refuse", "other-sandbox", "deny"),
                (owner, "gateway.call", id, "deny"),
                (owner, "gateway.refuse", id, "success"),
            ] {
                insert(
                    tx,
                    actor,
                    action,
                    target,
                    outcome,
                    "gateway unavailable",
                    recent + 1,
                )?;
            }
            for (time, reason) in [
                (recent, "gateway access denied"),
                (expired, "invalid gateway request"),
                (recent, "model allowance exhausted"),
                (recent, "credential=private-provider-key"),
            ] {
                insert(tx, owner, "gateway.refuse", id, "deny", reason, time)?;
            }
            Ok(())
        })
        .unwrap();

    let expected = json!([
        {"time":recent, "reason":"gateway request refused"},
        {"time":recent, "reason":"model allowance exhausted"},
        {"time":recent, "reason":"gateway access denied"},
        {"time":expired, "reason":"invalid gateway request"}
    ]);
    assert_eq!(history().await, expected);
    let (_, admin_history) = request(&d.router, "GET", &path, Value::Null, Some(&d.admin)).await;
    assert_eq!(admin_history, expected);
    for (session, status) in [
        (Some(&foreign), StatusCode::NOT_FOUND),
        (None, StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(
            send(&d.router, "GET", &path, Value::Null, session)
                .await
                .status(),
            status
        );
    }
    let detail = d.detail().await;
    assert!(detail["last_admin_access"].is_null());
    assert_eq!(detail["last_activity"], last_activity);
    d.state.store.prune_audit(1, 0).unwrap();
    assert_eq!(history().await, json!(&expected.as_array().unwrap()[..3]));

    d.state
        .store
        .write(|tx| -> rusqlite::Result<()> {
            for offset in 1..=55 {
                insert(
                    tx,
                    d.owner_id.as_str(),
                    "gateway.refuse",
                    d.sandbox_id.as_str(),
                    "deny",
                    "gateway unavailable",
                    recent - offset,
                )?;
            }
            Ok(())
        })
        .unwrap();
    let mut expected = expected.as_array().unwrap()[..3].to_vec();
    expected.extend(
        (1..=47).map(|offset| json!({"time":recent-offset, "reason":"gateway unavailable"})),
    );
    let (_, stopped) = request(
        &d.router,
        "POST",
        &format!("{}/stop", d.path),
        Value::Null,
        Some(&d.owner),
    )
    .await;
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(history().await, json!(expected));
    request(&d.router, "DELETE", &d.path, Value::Null, Some(&d.owner)).await;
    for session in [&d.owner, &d.admin] {
        assert_eq!(
            send(&d.router, "GET", &path, Value::Null, Some(session))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn sandbox_logs_admin_access_is_visible_and_audited_without_guest_activity() {
    use msb_runtime::Runtime;

    let d = SandboxLogs::new().await;
    let path = format!("{}/logs", d.path);
    let (_, sandbox) = request(&d.router, "GET", &d.path, Value::Null, Some(&d.admin)).await;
    let terminal = d
        .runtime
        .terminal(sandbox["runtime_id"].as_str().unwrap(), &[], 24, 80)
        .await
        .unwrap();
    terminal
        .control
        .write(b"gateway unavailable")
        .await
        .unwrap();
    terminal.control.close().await.unwrap();
    d.state
        .store
        .write(|tx| {
            tx.execute(
                "UPDATE instances SET body=json_set(body,'$.last_activity',123) WHERE id=?",
                [&d.sandbox_id],
            )
        })
        .unwrap();

    let logs = |session| send(&d.router, "GET", &path, Value::Null, Some(session));
    let admin_log_events = || {
        d.state.store.read(|db| {
        db.query_row("SELECT count(*) FROM audit_events WHERE actor='admin' AND action='sandbox.logs' AND target=? AND outcome='success'", [&d.sandbox_id], |row| row.get::<_, u64>(0))
    }).unwrap()
    };
    let own_logs = logs(&d.owner).await;
    assert_eq!(own_logs.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(own_logs.into_body(), 1024).await.unwrap(),
        "gateway unavailable\n"
    );
    assert!(d.detail().await["last_admin_access"].is_null());

    d.state.store.write(|tx| tx.execute_batch("CREATE TRIGGER broken_logs_audit BEFORE INSERT ON audit_events WHEN NEW.action='sandbox.logs' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")).unwrap();
    assert_eq!(
        logs(&d.admin).await.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(d.detail().await["last_admin_access"].is_null());
    assert_eq!(admin_log_events(), 0);
    d.state
        .store
        .write(|tx| tx.execute_batch("DROP TRIGGER broken_logs_audit"))
        .unwrap();

    assert_eq!(logs(&d.admin).await.status(), StatusCode::OK);
    let detail = d.detail().await;
    assert_eq!(detail["last_activity"], 123);
    assert_eq!(detail["last_admin_access"]["by"], "admin");
    assert_eq!(detail["last_admin_access"]["action"], "sandbox.logs");
    assert!(detail["last_admin_access"]["time"].as_u64().unwrap() > 123);
    assert_eq!(admin_log_events(), 1);

    let (_, history) = request(
        &d.router,
        "GET",
        &format!("{}/gateway-refusals", d.path),
        Value::Null,
        Some(&d.owner),
    )
    .await;
    assert_eq!(history, json!([]));
    for action in ["stop", "start"] {
        let (_, updated) = request(
            &d.router,
            "POST",
            &format!("{}/{action}", d.path),
            Value::Null,
            Some(&d.owner),
        )
        .await;
        assert_eq!(updated["last_admin_access"], detail["last_admin_access"]);
        assert_eq!(
            d.detail().await["last_admin_access"],
            detail["last_admin_access"]
        );
    }
}

#[tokio::test]
async fn sandbox_logs_stop_response_includes_concurrent_admin_access() {
    let d = SandboxLogs::new().await;
    let (entered, resume) = d.runtime.pause_next_stop().await;
    let stop_path = format!("{}/stop", d.path);
    let read = async {
        tokio::time::timeout(Duration::from_secs(5), entered)
            .await
            .unwrap()
            .unwrap();
        let response = send(
            &d.router,
            "GET",
            &format!("{}/logs", d.path),
            Value::Null,
            Some(&d.admin),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        resume.send(()).unwrap();
    };
    let ((_, stopped), ()) = tokio::join!(
        request(&d.router, "POST", &stop_path, Value::Null, Some(&d.owner)),
        read
    );
    let current = d.detail().await;
    assert_eq!(current["last_admin_access"]["action"], "sandbox.logs");
    assert_eq!(stopped["last_admin_access"], current["last_admin_access"]);
}

#[tokio::test]
async fn sandbox_logs_failed_read_does_not_claim_successful_admin_access() {
    let d = SandboxLogs::new().await;
    let (_, sandbox) = request(&d.router, "GET", &d.path, Value::Null, Some(&d.admin)).await;
    use msb_runtime::Runtime;
    let id = sandbox["runtime_id"].as_str().unwrap();
    d.runtime.stop(id).await.unwrap();
    d.runtime.delete(id).await.unwrap();
    let response = send(
        &d.router,
        "GET",
        &format!("{}/logs", d.path),
        Value::Null,
        Some(&d.admin),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(d.detail().await["last_admin_access"].is_null());
    let accesses: i64 = d.state.store.read(|db| {
        db.query_row("SELECT count(*) FROM audit_events WHERE action='sandbox.logs' AND outcome='success'", [], |row| row.get(0))
    }).unwrap();
    assert_eq!(accesses, 0);
}

#[tokio::test]
async fn image_associations_follow_template_grants_and_sandbox_ownership() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::open(tmp.path().join("db"), Mode::Server, "localhost".into()).unwrap();
    state
        .store
        .init_admin("admin", "a sufficiently long password", false)
        .unwrap();
    let runtime = Arc::new(FakeRuntime::default());
    let routes = control::routes(state.clone(), runtime.clone(), true, false, None)
        .await
        .unwrap();
    let router = app(state, routes);
    let admin = login(&router, "admin").await;
    let (_, operator) = request(
        &router,
        "POST",
        "/users",
        json!({"username":"operator", "password":"a sufficiently long password"}),
        Some(&admin),
    )
    .await;
    let operator_session = login(&router, "operator").await;
    let (_, policy) = request(
        &router,
        "POST",
        "/policies",
        json!({"name":"internal", "rules":[], "default":"deny"}),
        Some(&admin),
    )
    .await;
    let (_, image) = request(
        &router,
        "POST",
        "/images",
        json!({"reference":"alpine"}),
        Some(&admin),
    )
    .await;
    let pinned = format!("alpine@{}", image["digest"].as_str().unwrap());
    let mut granted_template = Value::Null;
    for (name, users) in [
        ("granted-template", json!([operator["id"]])),
        ("private-template", json!([])),
    ] {
        let (_, template) = request(
            &router,
            "POST",
            "/templates",
            json!({"name":name, "users":users, "image":pinned, "cpu":1,
                   "memory_mb":256, "policy_id":policy["id"]}),
            Some(&admin),
        )
        .await;
        if name == "granted-template" {
            granted_template = template["id"].clone();
        }
    }
    for (name, session) in [
        ("foreign-guest", &admin),
        ("owned-guest", &operator_session),
    ] {
        request(
            &router,
            "POST",
            "/sandboxes",
            json!({"name":name, "template_id":granted_template}),
            Some(session),
        )
        .await;
    }
    let (_, images) = request(
        &router,
        "GET",
        "/images",
        Value::Null,
        Some(&operator_session),
    )
    .await;
    let rows = images.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["digest"], image["digest"]);
        assert_eq!(row["templates"], json!(["granted-template"]));
        assert_eq!(row["sandboxes"], json!(["owned-guest"]));
    }

    let (entered, resume) = runtime.pause_next_list_images().await;
    let listing = send(&router, "GET", "/images", Value::Null, Some(&admin));
    let revoke = async {
        entered.await.unwrap();
        let logout = send(&router, "POST", "/logout", Value::Null, Some(&admin)).await;
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        resume.send(()).unwrap();
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(listing, revoke)
    })
    .await
    .expect("image listing and logout did not complete");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn managed_bindings_are_cleared_on_stop_and_during_recovery() {
    use msb_runtime::Runtime;
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let secret = d
        .post(
            "/secrets",
            json!({
                "name":"private", "env":"ACCESS", "hosts":["private.example.org"], "value":"fixture"
            }),
        )
        .await;
    let mut template = d.template().await;
    let policy = format!("/policies/{}", template["policy_id"].as_str().unwrap());
    d.ok("PUT", &policy, json!({"name":"internal","rules":[{"action":"allow","host":"private.example.org","port":443}],"default":"deny"})).await;
    template["secret_ids"] = json!([secret["id"]]);
    let path = format!("/templates/{}", template["id"].as_str().unwrap());
    d.ok("PUT", &path, template.clone()).await;
    let b = d
        .post(
            "/sandboxes",
            json!({"template_id":template["id"],"name":"test"}),
        )
        .await;
    let rid = b["runtime_id"].as_str().unwrap();
    let path = format!("/sandboxes/{}", b["id"].as_str().unwrap());
    assert!(runtime.has_bindings(rid).await);
    d.post(&format!("{path}/stop"), Value::Null).await;
    assert!(!runtime.has_bindings(rid).await);
    d.post(&format!("{path}/start"), Value::Null).await;
    assert!(runtime.has_bindings(rid).await);

    // Loss of the server between the runtime stop and durable finalization.
    // An older database snapshot can say that the previous start was
    // already cleaned up. The runtime still has the newer bindings.
    d.state.store.write::<_,rusqlite::Error>(|db|
        db.execute_batch("UPDATE instances SET body=json_set(body,'$.bindings_pending',json('false'),'$.state','stopped','$.confirmed_stopped',json('true'))")
    ).unwrap();
    let tmp = d.close();
    runtime.stop(rid).await.unwrap();
    assert!(runtime.has_bindings(rid).await);
    let reopened = Demo::open(tmp, runtime.clone(), true).await;
    assert!(!runtime.has_bindings(rid).await);
    assert_eq!(reopened.get(&path).await["state"], "stopped");
}

#[tokio::test]
async fn managed_bindings_cleanup_failure_retains_the_port_and_capacity_until_retry() {
    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    let provider = d.post("/providers", json!({
        "name":"Test","url":"https://provider.example.org","enabled":true,"key":"fixture-key"
    })).await;
    let model = d
        .post(
            "/models",
            json!({
                "name":"Model", "provider_id":provider["id"], "upstream":"model"
            }),
        )
        .await;
    let mut t = d.template().await;
    t["models"] = json!([model["id"]]);
    let template = format!("/templates/{}", t["id"].as_str().unwrap());
    d.ok("PUT", &template, t.clone()).await;
    let request = json!({"template_id":t["id"],"name":"test"});
    let db = rusqlite::Connection::open(d.state.store.path()).unwrap();
    db.execute_batch("CREATE TRIGGER fail_launch BEFORE UPDATE ON instances WHEN json_extract(NEW.body,'$.gateway_port') IS NOT NULL BEGIN SELECT RAISE(ABORT,'no space'); END;").unwrap();
    assert_eq!(d.call("POST", "/sandboxes", request.clone()).await.0, 500);
    db.execute_batch("DROP TRIGGER fail_launch").unwrap();
    drop(db);
    assert_eq!(d.get("/sandboxes").await, json!([]));
    let b = d.post("/sandboxes", request).await;
    let rid = b["runtime_id"].as_str().unwrap();
    let path = format!("/sandboxes/{}", b["id"].as_str().unwrap());
    assert!(runtime.has_bindings(rid).await);
    assert!(b["gateway_port"].is_number());
    runtime.set_cleanup_unavailable(true).await;
    assert_eq!(
        d.call("POST", &format!("{path}/stop"), Value::Null).await.0,
        503
    );
    let stopped = d.get(&path).await;
    assert_eq!(stopped["state"], "stopping");
    assert_eq!(stopped["gateway_port"], b["gateway_port"]);
    assert_eq!(stopped["confirmed_stopped"], false);
    assert_eq!(d.get("/overview").await["reserved_cpu"], 1);
    assert!(runtime.has_bindings(rid).await);
    let tmp = d.close();
    runtime.set_cleanup_unavailable(false).await;
    let reopened = Demo::open(tmp, runtime.clone(), true).await;
    assert!(!runtime.has_bindings(rid).await);
    let clean = reopened.get(&path).await;
    assert_eq!(clean["state"], "stopped");
    assert!(clean["gateway_port"].is_null());
    assert_eq!(reopened.get("/overview").await["reserved_cpu"], 0);
}
