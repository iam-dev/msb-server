//! Launch races driven by deterministic runtime pauses.
use super::*;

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
    let stopped = wait_for_sandbox_state(&d, &path, "stopped").await;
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
