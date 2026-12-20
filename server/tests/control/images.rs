use super::*;

const REFERENCE: &str = "registry.example/cache-test:v1";
const REMOVE: &str = "/images?reference=registry.example/cache-test:v1";

fn image_events(state: &AppState, action: &str) -> Vec<Value> {
    let mut events: Vec<_> = state
        .store
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .filter(|event| event["action"] == action)
        .collect();
    events.reverse();
    events
}

fn assert_image_operation(events: &[Value], outcome: &str) {
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["outcome"], "started");
    assert_eq!(events[1]["outcome"], outcome);
    assert_ne!(events[0]["id"], events[1]["id"]);
    let operation = events[0]["versions"]["operation"].as_str().unwrap();
    uuid::Uuid::parse_str(operation).unwrap();
    assert_eq!(events[1]["versions"]["operation"], operation);
    for event in events {
        assert_eq!(event["target"], "cache");
        assert!(!event.to_string().contains(REFERENCE));
    }
}

#[tokio::test]
async fn image_failures_return_safe_client_errors_and_do_not_claim_success() {
    let d = Demo::new().await;
    let invalid = "invalid image reference with private input";
    for (method, path, body) in [
        ("POST", "/images".to_owned(), json!({"reference":invalid})),
        (
            "DELETE",
            "/images?reference=invalid+image+reference+with+private+input".to_owned(),
            Value::Null,
        ),
    ] {
        let (status, body) = d.call(method, &path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, json!({"error":"invalid OCI image reference"}));
    }
    assert!(image_events(&d.state, "image.pull").is_empty());
    assert!(image_events(&d.state, "image.remove").is_empty());

    let (status, body) = d.call("DELETE", REMOVE, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"error":"image not found"}));
    assert_image_operation(&image_events(&d.state, "image.remove"), "error");
}

#[tokio::test]
async fn image_mutations_audit_one_correlated_outcome_per_dispatch() {
    let d = Demo::new().await;
    let first = d.post("/images", json!({"reference":REFERENCE})).await;
    assert_eq!(first["reference"], REFERENCE);
    d.ok("DELETE", REMOVE, Value::Null).await;
    let second = "registry.example/cache-test:v2";
    d.post("/images", json!({"reference":second})).await;
    assert_eq!(d.post("/images/prune", Value::Null).await, json!([second]));

    let pulls = image_events(&d.state, "image.pull");
    assert_eq!(pulls.len(), 4, "{pulls:?}");
    assert_image_operation(&pulls[..2], "success");
    assert_image_operation(&pulls[2..], "success");
    assert_ne!(pulls[0]["versions"], pulls[2]["versions"]);
    assert_image_operation(&image_events(&d.state, "image.remove"), "success");
    assert_image_operation(&image_events(&d.state, "image.prune"), "success");
}

#[tokio::test]
async fn image_intent_write_failure_prevents_all_mutations() {
    let d = Demo::new().await;
    d.post("/images", json!({"reference":REFERENCE})).await;
    d.state.store.write(|tx| tx.execute_batch(
        "CREATE TRIGGER broken_image_intent BEFORE INSERT ON audit_events
         WHEN NEW.action IN ('image.pull', 'image.remove', 'image.prune') AND NEW.outcome = 'started'
         BEGIN SELECT RAISE(ABORT, 'image intent unavailable'); END",
    )).unwrap();

    let before = d.get("/images").await;
    for (method, path, body) in [
        (
            "POST",
            "/images",
            json!({"reference":"registry.example/cache-test:blocked"}),
        ),
        ("DELETE", REMOVE, Value::Null),
        ("POST", "/images/prune", Value::Null),
    ] {
        let (status, body) = d.call(method, path, body).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, json!({"error":"state unavailable"}));
        assert_eq!(d.get("/images").await, before);
    }
    assert_eq!(image_events(&d.state, "image.pull").len(), 2);
    assert!(image_events(&d.state, "image.remove").is_empty());
    assert!(image_events(&d.state, "image.prune").is_empty());
    assert_eq!(d.state.store.retry_fallback().unwrap(), 0);
}

#[tokio::test]
async fn image_results_survive_an_audit_write_failure() {
    let d = Demo::new().await;
    d.state
        .store
        .write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER broken_image_result BEFORE INSERT ON audit_events
         WHEN NEW.action IN ('image.pull', 'image.remove') AND NEW.outcome != 'started'
         BEGIN SELECT RAISE(ABORT, 'image result unavailable'); END",
            )
        })
        .unwrap();

    assert_eq!(
        d.post("/images", json!({"reference":REFERENCE})).await["reference"],
        REFERENCE
    );
    assert_eq!(
        d.call(
            "DELETE",
            "/images?reference=registry.example/cache-test:absent",
            Value::Null,
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    for action in ["image.pull", "image.remove"] {
        let events = image_events(&d.state, action);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["outcome"], "started");
    }

    d.state
        .store
        .write(|tx| tx.execute_batch("DROP TRIGGER broken_image_result"))
        .unwrap();
    assert_eq!(d.state.store.retry_fallback().unwrap(), 2);
    assert_eq!(d.state.store.retry_fallback().unwrap(), 0);
    assert_image_operation(&image_events(&d.state, "image.pull"), "success");
    assert_image_operation(&image_events(&d.state, "image.remove"), "error");
}

#[tokio::test]
async fn image_removal_protected_by_a_template_is_audited_as_denied() {
    let d = Demo::new().await;
    d.template().await;
    d.post("/images", json!({"reference":"alpine"})).await;
    let (status, body) = d
        .call("DELETE", "/images?reference=alpine", Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error":"image referenced"}));
    let events = image_events(&d.state, "image.remove");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["outcome"], "denied");
    assert_eq!(events[0]["target"], "cache");
    assert!(!events[0].to_string().contains("alpine"));
    assert_eq!(d.get("/images").await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn image_pull_audits_the_result_and_withholds_metadata_after_logout() {
    use msb_runtime::Runtime;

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
    let router = app(state.clone(), routes);
    let admin = login(&router, "admin").await;

    let (entered, resume) = runtime.pause_next_pull_image().await;
    let pull = send(
        &router,
        "POST",
        "/images",
        json!({"reference":REFERENCE}),
        Some(&admin),
    );
    let revoke = async {
        entered.await.unwrap();
        let pending = image_events(&state, "image.pull");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["outcome"], "started");
        assert!(runtime.list_images().await.unwrap().is_empty());
        let logout = send(&router, "POST", "/logout", Value::Null, Some(&admin)).await;
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        resume.send(()).unwrap();
    };
    let (response, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(pull, revoke) })
            .await
            .expect("image pull and logout did not complete");
    assert_eq!(runtime.list_images().await.unwrap()[0].reference, REFERENCE);
    assert_image_operation(&image_events(&state, "image.pull"), "success");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn image_prune_audits_the_result_and_withholds_removed_references_after_logout() {
    use msb_runtime::Runtime;

    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::open(tmp.path().join("db"), Mode::Server, "localhost".into()).unwrap();
    state
        .store
        .init_admin("admin", "a sufficiently long password", false)
        .unwrap();
    let runtime = Arc::new(FakeRuntime::default());
    runtime.pull_image(REFERENCE).await.unwrap();
    let routes = control::routes(state.clone(), runtime.clone(), true, false, None)
        .await
        .unwrap();
    let router = app(state.clone(), routes);
    let admin = login(&router, "admin").await;

    let (entered, resume) = runtime.pause_next_prune_images().await;
    let prune = send(&router, "POST", "/images/prune", Value::Null, Some(&admin));
    let revoke = async {
        entered.await.unwrap();
        let pending = image_events(&state, "image.prune");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["outcome"], "started");
        assert_eq!(runtime.list_images().await.unwrap()[0].reference, REFERENCE);
        let logout = send(&router, "POST", "/logout", Value::Null, Some(&admin)).await;
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        resume.send(()).unwrap();
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(prune, revoke)
    })
    .await
    .expect("image prune and logout did not complete");
    assert!(runtime.list_images().await.unwrap().is_empty());
    assert_image_operation(&image_events(&state, "image.prune"), "success");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error":"access denied"})
    );
}

#[tokio::test]
async fn image_pull_reports_runtime_configuration_errors_safely() {
    use msb_runtime::RuntimeError;

    let runtime = Arc::new(FakeRuntime::default());
    let d = Demo::open(tempfile::tempdir().unwrap(), runtime.clone(), true).await;
    runtime
        .fail_next_pull_image(RuntimeError::Invalid("private registry details".into()))
        .await;
    let (status, body) = d
        .call("POST", "/images", json!({"reference":REFERENCE}))
        .await;
    let message = "runtime operation failed; check host readiness";
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"error":message}));
    let events = image_events(&d.state, "image.pull");
    assert_image_operation(&events, "error");
    assert_eq!(events[1]["reason"], message);
    assert_eq!(d.get("/images").await, json!([]));
}
