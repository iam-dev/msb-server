use super::*;
use std::sync::Barrier;

#[test]
fn simultaneous_requests_can_only_reserve_one_remaining_allowance() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.sqlite");
    migrate(&Connection::open(&path).unwrap()).unwrap();
    let barrier = Barrier::new(2);
    let allowed = std::thread::scope(|scope| {
        let contenders: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    let mut db = Connection::open(&path).unwrap();
                    db.busy_timeout(Duration::from_secs(2)).unwrap();
                    barrier.wait();
                    let tx = db
                        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                        .unwrap();
                    let admission = reserve(&tx, "user", "box", "model", 12, 8, 24, 0);
                    tx.commit().unwrap();
                    match admission {
                        Ok(_) => true,
                        Err(Fault(code, ..)) => {
                            assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
                            false
                        }
                    }
                })
            })
            .collect();
        contenders
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|allowed| *allowed)
            .count()
    });
    assert_eq!(allowed, 1);
    assert_eq!(
        usage(&Connection::open(&path).unwrap(), "user", "model").unwrap(),
        20
    );
}

#[test]
fn interrupted_request_is_charged_at_its_enforced_output_bound() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let reservation = reserve(&db, "user", "box", "model", 12, 10, 17, 0).unwrap();
    assert_eq!(reservation.output, 5);
    settle(&db, &reservation, None, "interrupted").unwrap();
    assert_eq!(usage(&db, "user", "model").unwrap(), 17);
}

#[test]
fn retention_is_not_applied_when_reserving_a_new_call() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let completed = reserve(&db, "user", "completed", "model", 12, 8, 0, 0).unwrap();
    settle(&db, &completed, None, "success").unwrap();
    reserve(&db, "user", "active", "model", 12, 8, 0, 0).unwrap();
    db.execute("UPDATE gateway_calls SET started=started-31*86400", [])
        .unwrap();

    reserve(&db, "user", "new", "model", 12, 8, 20, 1).unwrap();

    let calls = db
        .prepare("SELECT sandbox, outcome FROM gateway_calls ORDER BY id")
        .unwrap()
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        calls
            .iter()
            .map(|(sandbox, outcome)| (sandbox.as_str(), outcome.as_str()))
            .collect::<Vec<_>>(),
        [
            ("completed", "success"),
            ("active", "pending"),
            ("new", "pending")
        ]
    );
}

#[tokio::test]
async fn retention_startup_recovers_pending_calls_at_their_original_charge_and_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.sqlite");
    let (as_of, recent, old) = (100 * 86400, 99 * 86400, 65 * 86400);
    {
        let app = AppState::open(&path, crate::Mode::Local, "http://127.0.0.1".into()).unwrap();
        app.store
            .write(|tx| {
                migrate(tx)?;
                tx.execute(
                    "INSERT INTO gateway_calls(user,sandbox,model,started,duration_ms,charged,prompt,output,outcome)
                     VALUES ('user','box','model',?1,NULL,20,12,8,'pending'),
                            ('user','box','model',?2,NULL,16,5,11,'pending'),
                            ('user','box','model',?1,150,9,7,2,'success')",
                    params![recent, old],
                )
            })
            .unwrap();
    }

    let _lease = crate::store::InstanceLease::acquire(&path).unwrap();
    let app = AppState::open(&path, crate::Mode::Local, "http://127.0.0.1".into()).unwrap();
    let _routes = routes(
        app.clone(),
        Arc::new(msb_runtime::FakeRuntime::default()),
        true,
        true,
        None,
    )
    .await
    .unwrap();
    recover_interrupted_calls(&app.store).unwrap();

    app.store
        .read(|db| -> rusqlite::Result<()> {
            let mut query = db.prepare(
                "SELECT started,duration_ms,charged,prompt,output,outcome FROM gateway_calls ORDER BY id",
            )?;
            let calls = query
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get::<_, String>(5)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(
                calls,
                [
                    (recent, None, 20, 12, 8, "interrupted".into()),
                    (old, None, 16, 5, 11, "interrupted".into()),
                    (recent, Some(150), 9, 7, 2, "success".into()),
                ],
            );
            assert_eq!(model_usage(db, "user", "model", as_of)?, (2, 29));
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn retention_opening_other_control_routes_leaves_live_calls_pending() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.sqlite");
    let _lease = crate::store::InstanceLease::acquire(&path).unwrap();
    let app = AppState::open(&path, crate::Mode::Local, "http://127.0.0.1".into()).unwrap();
    let rt = Arc::new(msb_runtime::FakeRuntime::default());
    let _routes = routes(app.clone(), rt.clone(), true, true, None)
        .await
        .unwrap();
    app.store
        .write(|tx| reserve(tx, "user", "box", "model", 12, 8, 0, 0))
        .unwrap();

    let other = AppState::open(&path, crate::Mode::Local, "http://127.0.0.1".into()).unwrap();
    let _other_routes = routes(other, rt, true, true, None).await.unwrap();

    let outcome: String = app
        .store
        .read(|db| db.query_row("SELECT outcome FROM gateway_calls", [], |row| row.get(0)))
        .unwrap();
    assert_eq!(outcome, "pending");
}

#[test]
fn charged_usage_is_scoped_to_user_model_and_rolling_day() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    for (user, model) in [("a", "m"), ("b", "m"), ("a", "n"), ("a", "m")] {
        reserve(&db, user, "box", model, 20, 2, 0, 0).unwrap();
    }
    db.execute(
        "UPDATE gateway_calls SET started=started-86401 WHERE id=(SELECT min(id) FROM gateway_calls)",
        [],
    )
    .unwrap();
    assert_eq!(usage(&db, "a", "m").unwrap(), 22);
}

#[test]
fn gateway_usage_counts_only_the_last_sixty_seconds() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    for (started, outcome) in [
        (939, "success"),
        (940, "success"),
        (941, "success"),
        (999, "interrupted"),
        (1000, "pending"),
        (1001, "success"),
    ] {
        db.execute(
            "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
             VALUES ('a','box','m',?,1,1,0,?)",
            params![started, outcome],
        )
        .unwrap();
    }
    assert_eq!(request_counts(&db, 1000, None).unwrap(), (6, 1, 3));
}

#[test]
fn usage_drift_invalidates_matching_probe_without_discarding_the_overage() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let model = json!({"id":"m","upstream":"upstream","provider_id":"p"});
    let provider = json!({"id":"p","version":1});
    let binding = Binding::new(&model, &provider);
    save_probe(&db, &binding, 0, Some(2)).unwrap();
    assert!(enforceable(&db, &model, &provider).unwrap());

    let reservation = reserve(&db, "user", "box", "m", 12, 5, 17, 0).unwrap();
    let usage_data = Meter {
        prompt: 10,
        completion: 8,
        total: 18,
        complete: true,
    };
    assert!(reservation.drift(usage_data));
    settle(&db, &reservation, Some(usage_data), "drift").unwrap();
    invalidate_probe(&db, &binding).unwrap();

    assert!(!enforceable(&db, &model, &provider).unwrap());
    assert_eq!(usage(&db, "user", "m").unwrap(), 18);
}

#[test]
fn split_echo_is_blocked_at_each_transport_byte_offset() {
    const KEY: &str = "synthetic-provider-key";
    for offset in 1..KEY.len() {
        let mut frames = Frames::new(KEY);
        let prefix = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}",
            &KEY[..offset]
        );
        let suffix = format!("{}\"}}}}]}}\n\n", &KEY[offset..]);
        frames.push(prefix.as_bytes()).unwrap();
        assert!(frames.next().unwrap().is_none());
        frames.push(suffix.as_bytes()).unwrap();
        assert_eq!(frames.next().unwrap_err(), UpstreamProblem::Echo);
    }
}

fn delta_event(content: &str) -> String {
    let payload = json!({"choices":[{"index":0,"delta":{"content":content}}]});
    format!("data: {payload}\n\n")
}

#[test]
fn provider_echo_split_between_sse_events_is_blocked() {
    for offset in 1..TEST_PROVIDER_KEY.len() {
        let mut frames = Frames::new(TEST_PROVIDER_KEY);
        frames
            .push(delta_event(&TEST_PROVIDER_KEY[..offset]).as_bytes())
            .unwrap();
        assert!(frames.next().unwrap().is_none());
        frames
            .push(b": keepalive\n\ndata: {\"choices\":[]}\n\n")
            .unwrap();
        assert!(frames.next().unwrap().is_none());
        frames
            .push(delta_event(&TEST_PROVIDER_KEY[offset..]).as_bytes())
            .unwrap();
        assert_eq!(frames.next().unwrap_err(), UpstreamProblem::Echo);
    }
}

#[test]
fn mismatched_prefix_releases_queued_events_in_order_without_another_read() {
    let mut frames = Frames::new("synthetic-key");
    let prefix = delta_event("some synthetic-");
    let usage = "data: {\"usage\":{\"total_tokens\":7}}\n\n";
    let rest = delta_event("data");
    frames
        .push(format!("{prefix}{usage}{rest}").as_bytes())
        .unwrap();
    assert_eq!(frames.next().unwrap().unwrap().bytes, prefix.as_bytes());
    assert_eq!(frames.take_meter().unwrap().total, 7);
    assert_eq!(frames.next().unwrap().unwrap().bytes, usage.as_bytes());
    assert_eq!(frames.next().unwrap().unwrap().bytes, rest.as_bytes());
    assert!(frames.next().unwrap().is_none());
}

#[test]
fn completed_stream_can_end_in_a_coincidental_prefix() {
    let mut frames = Frames::new(TEST_PROVIDER_KEY);
    let partial = delta_event("answers");
    frames.push(partial.as_bytes()).unwrap();
    assert!(frames.next().unwrap().is_none());
    frames.push(b"data: [DONE]\n\n").unwrap();
    assert_eq!(frames.next().unwrap().unwrap().bytes, partial.as_bytes());
    assert!(frames.next().unwrap().unwrap().done);
}

#[test]
fn unresolved_echo_cannot_buffer_unbounded_keepalives() {
    let mut frames = Frames::new(TEST_PROVIDER_KEY);
    frames.push(delta_event("synthetic-").as_bytes()).unwrap();
    assert!(frames.next().unwrap().is_none());
    let comment = format!(": {}\n\n", "x".repeat(1024 * 1024));
    frames.push(comment.as_bytes()).unwrap();
    assert!(frames.next().unwrap().is_none());
    assert_eq!(
        frames.push(comment.as_bytes()),
        Err(UpstreamProblem::Invalid)
    );
}

#[test]
fn usage_before_revocation_replaces_the_reservation() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let reservation = reserve(&db, "user", "box", "model", 12, 8, 24, 0).unwrap();
    let meter = Meter {
        prompt: 8,
        completion: 2,
        total: 10,
        complete: true,
    };
    settle(&db, &reservation, Some(meter), "revoked").unwrap();
    assert_eq!(usage(&db, "user", "model").unwrap(), 10);
}

#[test]
fn escaped_echo_in_an_upstream_json_string_is_blocked() {
    let mut frames = Frames::new("synthetic-provider-key");
    frames
        .push(
            br#"data: {"choices":[{"index":0,"delta":{"content":"\u0073ynthetic-provider-key"}}]}"#,
        )
        .unwrap();
    frames.push(b"\n\n").unwrap();
    assert_eq!(frames.next().unwrap_err(), UpstreamProblem::Echo);
}

#[test]
fn provider_version_change_invalidates_probe_evidence() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let model = json!({"id":"m","upstream":"upstream","provider_id":"p"});
    let provider = json!({"id":"p","version":1});
    let binding = Binding::new(&model, &provider);
    save_probe(&db, &binding, 0, Some(2)).unwrap();
    assert!(enforceable(&db, &model, &provider).unwrap());
    assert!(!enforceable(&db, &model, &json!({"id":"p","version":2})).unwrap());
}

const TEST_PROVIDER_KEY: &str = "synthetic-gateway-test-credential";
const FIRST_STREAM_EVENT: &str =
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial answer\"}}]}\n\n";

struct LoopbackGateway {
    control: C,
    client: reqwest::Client,
    requests: tokio::sync::mpsc::UnboundedReceiver<(HeaderMap, Value)>,
    provider: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl LoopbackGateway {
    async fn new() -> Self {
        Self::with_probe(true, None).await
    }

    async fn with_probe(demo: bool, resume_probe: Option<Arc<tokio::sync::Notify>>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sent, requests) = tokio::sync::mpsc::unbounded_channel();
        let provider = Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let sent = sent.clone();
                let resume_probe = resume_probe.clone();
                async move {
                    let streaming = body["stream"] == true;
                    let first_message = &body["messages"][0]["content"];
                    let guest = first_message == "A short example.";
                    let pause = !streaming && first_message == "Reply with one word.";
                    let interrupted = body["model"] == "provider/interrupted";
                    let echo = body["model"] == "provider/split-echo";
                    let failing = body["model"] == "provider/failing-model";
                    sent.send((headers, body)).unwrap();
                    if interrupted && streaming {
                        let usage = json!({"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}});
                        let events = format!("{}data: {usage}\n\n", delta_event("answers"));
                        return ([(header::CONTENT_TYPE, "text/event-stream")], events).into_response();
                    }
                    if echo && streaming {
                        let (prefix, suffix) = TEST_PROVIDER_KEY.split_at(TEST_PROVIDER_KEY.len()-1);
                        let events = format!("{FIRST_STREAM_EVENT}{}{}data: [DONE]\n\n", delta_event(prefix), delta_event(suffix));
                        return ([(header::CONTENT_TYPE, "text/event-stream")], events).into_response();
                    }
                    if failing {
                        return StatusCode::BAD_GATEWAY.into_response();
                    }
                    if !guest {
                        if pause && let Some(resume) = &resume_probe {
                            resume.notified().await;
                        }
                        if streaming {
                            return ([(header::CONTENT_TYPE, "text/event-stream")],
                                concat!(
                                    "data: {\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":1,\"total_tokens\":5}}\n\n",
                                    "data: [DONE]\n\n"
                                )).into_response();
                        }
                        return Json(json!({"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}})).into_response();
                    }
                    if resume_probe.is_some() {
                        return Json(json!({"usage":{"prompt_tokens":4,"completion_tokens":8}})).into_response();
                    }
                    if streaming {
                        let stream = async_stream::stream! {
                            yield Ok::<_, std::convert::Infallible>(FIRST_STREAM_EVENT);
                            std::future::pending::<()>().await;
                        };
                        return (
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(stream),
                        )
                            .into_response();
                    }
                    Json(json!({
                        "choices":[{"index":0,"message":{"role":"assistant","content":"answer"}}],
                        "usage":{"prompt_tokens":11,"completion_tokens":2,"total_tokens":13}
                    }))
                    .into_response()
                }
            }),
        );
        let provider = tokio::spawn(async move { axum::serve(listener, provider).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let app = AppState::open(
            dir.path().join("gateway.sqlite"),
            crate::Mode::Local,
            "http://127.0.0.1".into(),
        )
        .unwrap();
        let vault = Vault::new(Some(&[1; 32])).unwrap();
        let provider_key = vault.seal("provider", TEST_PROVIDER_KEY).unwrap();
        app.store
            .write(|tx| -> Result<_> {
                super::super::store::migrate(tx)?;
                migrate(tx)?;
                append(
                    tx,
                    "providers",
                    &json!({
                        "id":"provider","version":1,"enabled":true,
                        "url":format!("http://{address}/v1")
                    }),
                    Some(provider_key),
                    false,
                )?;
                append(
                    tx,
                    "models",
                    &json!({
                        "id":"model","version":1,"name":"Workspace model",
                        "provider_id":"provider","upstream":"provider/concrete-model"
                    }),
                    None,
                    false,
                )?;
                append(
                    tx,
                    "templates",
                    &json!({"id":"template","version":1,"models":["model"]}),
                    None,
                    false,
                )
            })
            .unwrap();

        // Only this fixture's HTTP client accepts the synthetic provider's loopback URL.
        let client = upstream::client(false).unwrap();
        let control = Arc::new(Control {
            app,
            rt: Arc::new(msb_runtime::FakeRuntime::default()),
            demo,
            local: true,
            vault,
            trusted: AtomicBool::new(true),
            operations: Default::default(),
            image_writes: Default::default(),
            template_writes: Default::default(),
            gateway: Gateway {
                leases: Mutex::default(),
                client: Some(client.clone()),
            },
        });
        Self {
            control,
            client,
            requests,
            provider,
            _dir: dir,
        }
    }

    async fn launch(&self, id: &str) -> msb_runtime::GatewayConfig {
        let mut row = json!({
            "id":id,"owner":"local","state":"starting","model_id":"model","template_id":"template",
            "runtime_id":format!("fake:{id}")
        });
        self.control.app.store.write(|tx| save(tx, &row)).unwrap();
        let session = launch(&self.control, id).await.unwrap();
        row["state"] = json!("running");
        row["gateway_port"] = json!(session.port);
        self.control.app.store.write(|tx| save(tx, &row)).unwrap();
        session
    }

    async fn chat(&self, port: u16, token: &str, model: &str, stream: bool) -> reqwest::Response {
        self.client
            .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .bearer_auth(token)
            .timeout(Duration::from_secs(5))
            .json(&json!({
                "model": model,
                "messages": [{"role":"user","content":"A short example."}],
                "max_tokens": 5,
                "stream": stream,
            }))
            .send()
            .await
            .unwrap()
    }

    fn usage(&self) -> u64 {
        self.control
            .app
            .store
            .read(|db| usage(db, "local", "model"))
            .unwrap()
    }
}

impl Drop for LoopbackGateway {
    fn drop(&mut self) {
        self.provider.abort();
    }
}

#[tokio::test]
async fn gateway_refuses_an_authenticated_request_during_launch_cancellation() {
    use axum::http::Request;
    use tower::ServiceExt;

    let mut gateway = LoopbackGateway::new().await;
    let c = &gateway.control;
    let launch_id = Uuid::new_v4().to_string();
    let mut row = json!({
        "id":"pending","owner":"local","state":"starting","launch_id":launch_id,
        "model_id":"model","template_id":"template"
    });
    c.app.store.write(|tx| save(tx, &row)).unwrap();
    let session = launch(c, "pending").await.unwrap();
    row["gateway_port"] = json!(session.port);
    c.app.store.write(|tx| save(tx, &row)).unwrap();

    let pending = gateway
        .chat(session.port, &session.token, "Workspace model", false)
        .await;
    assert_eq!(pending.status(), StatusCode::FORBIDDEN);
    let router = crate::app(
        c.app.clone(),
        Router::new()
            .route(
                "/api/v1/sandboxes/{id}/cancel",
                post(super::super::lifecycle::cancel_launch),
            )
            .layer(Extension(c.clone())),
    );
    let request = Request::post("/api/v1/sandboxes/pending/cancel")
        .header("host", "127.0.0.1")
        .header(
            "authorization",
            format!("Bearer {}", c.app.local_token().unwrap()),
        )
        .header("content-type", "application/json")
        .body(Body::from(json!({"launch_id":launch_id}).to_string()))
        .unwrap();
    assert_eq!(
        router.oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
    let cancelled = gateway
        .chat(session.port, &session.token, "Workspace model", false)
        .await;
    assert_eq!(cancelled.status(), StatusCode::UNAUTHORIZED);
    assert!(matches!(
        gateway.requests.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(gateway.usage(), 0);
}

#[tokio::test]
async fn gateway_only_forwards_the_owning_token_and_resolves_the_model_alias() {
    let mut gateway = LoopbackGateway::new().await;
    let a = gateway.launch("a").await;
    let b = gateway.launch("b").await;
    assert_ne!(a.port, b.port);

    let foreign = gateway
        .chat(b.port, &a.token, "Workspace model", false)
        .await;
    assert_eq!(foreign.status(), StatusCode::UNAUTHORIZED);
    let upstream_id = gateway
        .chat(a.port, &a.token, "provider/concrete-model", false)
        .await;
    assert_eq!(upstream_id.status(), StatusCode::FORBIDDEN);
    assert!(matches!(
        gateway.requests.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(gateway.usage(), 0);
    gateway
        .control
        .app
        .store
        .read(|db| -> rusqlite::Result<()> {
            let mut query = db.prepare(
                "SELECT actor, target, outcome, reason FROM audit_events WHERE action = 'gateway.refuse'",
            )?;
            let mut rows = query.query([])?;
            let refusal = rows.next()?.expect("gateway refusal");
            assert_eq!(refusal.get::<_, String>(0)?, "local");
            assert_eq!(refusal.get::<_, String>(1)?, "a");
            assert_eq!(refusal.get::<_, String>(2)?, "deny");
            assert_eq!(refusal.get::<_, String>(3)?, "gateway access denied");
            assert!(rows.next()?.is_none());
            let cached: u64 = db.query_row("SELECT count(*) FROM refusals", [], |row| row.get(0))?;
            assert_eq!(cached, 0);
            Ok(())
        })
        .unwrap();

    let accepted = gateway
        .chat(a.port, &a.token, "Workspace model", false)
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let body = accepted.json::<Value>().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "answer");
    assert!(!body.to_string().contains(TEST_PROVIDER_KEY));
    let (headers, outbound) = gateway.requests.try_recv().unwrap();
    assert_eq!(
        headers[header::AUTHORIZATION].to_str().unwrap(),
        format!("Bearer {TEST_PROVIDER_KEY}")
    );
    assert_eq!(outbound["model"], "provider/concrete-model");
    assert_eq!(outbound["max_tokens"], 5);
    assert_eq!(gateway.usage(), 13);
}

#[tokio::test]
async fn malformed_gateway_requests_are_audited_only_for_bound_sessions() {
    let gateway = LoopbackGateway::new().await;
    let owner = gateway.launch("owner").await;
    let foreign = gateway.launch("foreign").await;
    let post = |token: &str| {
        gateway
            .client
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                owner.port
            ))
            .bearer_auth(token)
            .timeout(Duration::from_secs(5))
            .header(header::CONTENT_TYPE, "application/json")
            .body(r#"{"messages":[{"content":"synthetic private payload"}"#)
            .send()
    };
    let store = &gateway.control.app.store;
    let denials = || {
        store.read(|db| -> rusqlite::Result<Vec<Value>> {
        let mut query = db.prepare(
            "SELECT actor, target, outcome, reason, versions FROM audit_events WHERE action = 'gateway.refuse'",
        )?;
        query.query_map([], |row| {
            Ok(json!([
                row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                row.get::<_, String>(3)?, row.get::<_, String>(4)?,
            ]))
        })?.collect()
    }).unwrap()
    };

    assert_eq!(
        post(&foreign.token).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(denials().is_empty());

    let malformed = post(&owner.token).await.unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        malformed.json::<Value>().await.unwrap(),
        json!({"error":"invalid chat completion request"})
    );
    let event = json!(["local", "owner", "deny", "invalid gateway request", "{}"]);
    assert_eq!(denials(), [event.clone()]);

    store
        .write(|tx| {
            tx.execute(
                "UPDATE instance SET credential_generation = credential_generation + 1",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        post(&owner.token).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(denials(), [event]);
}

async fn streaming_fixture(upstream: &str) -> LoopbackGateway {
    let gateway = LoopbackGateway::new().await;
    gateway
        .control
        .app
        .store
        .write(|tx| {
            append(
                tx,
                "models",
                &json!({
                    "id":"model","version":2,"name":"Workspace model",
                    "provider_id":"provider","upstream":upstream
                }),
                None,
                false,
            )
        })
        .unwrap();
    gateway
}

#[tokio::test]
async fn interrupted_stream_accounts_for_usage_behind_an_unresolved_prefix() {
    let gateway = streaming_fixture("provider/interrupted").await;
    let session = gateway.launch("interrupted").await;
    let response = gateway
        .chat(session.port, &session.token, "model", true)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.bytes().await.unwrap().is_empty());
    assert_eq!(gateway.usage(), 6);
}

#[tokio::test]
async fn guest_receives_only_safe_bytes_before_a_split_provider_echo() {
    let gateway = streaming_fixture("provider/split-echo").await;
    let session = gateway.launch("split-echo").await;
    let response = gateway
        .chat(session.port, &session.token, "model", true)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let received = response.bytes().await.unwrap();
    assert_eq!(received.as_ref(), FIRST_STREAM_EVENT.as_bytes());
    let outcome = gateway
        .control
        .app
        .store
        .read(|db| {
            db.query_row("SELECT outcome FROM gateway_calls", [], |row| {
                row.get::<_, String>(0)
            })
        })
        .unwrap();
    assert_eq!(outcome, "echo");
}

#[tokio::test]
async fn revoking_a_live_gateway_stream_keeps_the_unreported_reservation_charged() {
    let mut gateway = LoopbackGateway::new().await;
    let session = gateway.launch("running-box").await;
    let mut response = gateway
        .chat(session.port, &session.token, "model", true)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut received = Vec::new();
    while received.len() < FIRST_STREAM_EVENT.len() {
        received.extend(response.chunk().await.unwrap().expect("first stream event"));
    }
    assert_eq!(received, FIRST_STREAM_EVENT.as_bytes());
    let (_, outbound) = gateway.requests.try_recv().unwrap();
    assert_eq!(outbound["stream_options"]["include_usage"], true);
    let reserved = gateway.usage();
    assert!(reserved > 5);

    cancel(&gateway.control, "running-box");
    let next = tokio::time::timeout(Duration::from_secs(3), response.chunk())
        .await
        .expect("revocation terminates the stream while the upstream is still open")
        .unwrap();
    assert!(next.is_none());
    assert_eq!(gateway.usage(), reserved);
    let outcome = gateway
        .control
        .app
        .store
        .read(|db| {
            db.query_row("SELECT outcome FROM gateway_calls", [], |row| {
                row.get::<_, String>(0)
            })
        })
        .unwrap();
    assert_eq!(outcome, "revoked");

    let refused = gateway
        .chat(session.port, &session.token, "model", true)
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(gateway.usage(), reserved);
}

#[test]
fn usage_drift_cannot_hide_behind_unused_prompt_capacity() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let reservation = reserve(&db, "user", "box", "m", 100, 5, 0, 0).unwrap();
    let usage = json!({"usage":{"prompt_tokens":4,"completion_tokens":5,"total_tokens":18}});
    assert!(reservation.drift(Meter::read(&usage).unwrap()));
    let usage = json!({"usage":{"prompt_tokens":4,"completion_tokens":8}});
    let partial = Meter::read(&usage).unwrap();
    assert!(reservation.drift(partial));
    settle(&db, &reservation, Some(partial), "drift").unwrap();
    assert_eq!(super::usage(&db, "user", "m").unwrap(), 108);
}

async fn admin_call(c: C, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    use tower::ServiceExt;
    let app = crate::app(
        c.app.clone(),
        Router::new().nest(
            "/api/v1",
            super::super::resources::resource_routes()
                .route("/models/{id}/probe", post(probe))
                .layer(Extension(c.clone())),
        ),
    );
    let request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", c.app.local_token().unwrap()),
        )
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn stale_probe_cannot_restore_a_binding_invalidated_by_live_drift() {
    let resume = Arc::new(tokio::sync::Notify::new());
    let mut gateway = LoopbackGateway::with_probe(true, Some(resume.clone())).await;
    gateway
        .control
        .app
        .store
        .write(|tx| -> Result<_> {
            let model = get(tx, "models", "model")?;
            let provider = get(tx, "providers", "provider")?;
            save_probe(tx, &Binding::new(&model, &provider), 0, Some(2))?;
            Ok(())
        })
        .unwrap();

    let manual_probe = tokio::spawn(admin_call(
        gateway.control.clone(),
        "POST",
        "/api/v1/models/model/probe",
        Value::Null,
    ));
    tokio::time::timeout(Duration::from_secs(3), gateway.requests.recv())
        .await
        .unwrap()
        .expect("probe reached the synthetic provider");

    let session = gateway.launch("conforming-box").await;
    let reply = gateway
        .chat(session.port, &session.token, "model", false)
        .await;
    assert_eq!(reply.status(), StatusCode::BAD_GATEWAY);
    assert!(gateway.usage() > 8);

    resume.notify_one();
    let (status, _) = tokio::time::timeout(Duration::from_secs(3), manual_probe)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::CONFLICT);
    let status = gateway
        .control
        .app
        .store
        .read(|db| {
            let model = get(db, "models", "model")?;
            let provider = get(db, "providers", "provider")?;
            Ok::<_, Fault>(enforceable(db, &model, &provider)?)
        })
        .unwrap();
    assert!(!status);

    resume.notify_one();
    let (status, reply) = admin_call(
        gateway.control.clone(),
        "POST",
        "/api/v1/models/model/probe",
        Value::Null,
    )
    .await;
    // The second probe may begin after the invalidation.
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply["enforceable"], true);
}

#[tokio::test]
async fn new_model_is_created_even_if_its_automatic_probe_fails() {
    let mut gateway = LoopbackGateway::with_probe(false, None).await;
    let control = gateway.control.clone();
    let create = |model| {
        admin_call(
            control.clone(),
            "POST",
            "/api/v1/models",
            json!({"name":model,"upstream":model,"provider_id":"provider"}),
        )
    };
    let (status, good) = create("provider/probed-model").await;
    assert!(status.is_success());
    assert_eq!(good["enforceable"], true);
    for _ in 0..8 {
        assert_eq!(
            gateway.requests.try_recv().unwrap().1["model"],
            "provider/probed-model"
        );
    }

    let (status, failed) = create("provider/failing-model").await;
    assert!(status.is_success());
    assert_eq!(failed["enforceable"], false);
    assert_eq!(
        gateway.requests.try_recv().unwrap().1["model"],
        "provider/failing-model"
    );
    let (status, models) = admin_call(
        gateway.control.clone(),
        "GET",
        "/api/v1/models",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        models
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == failed["id"])
    );
}

#[tokio::test]
async fn demo_model_creation_does_not_send_probe_requests() {
    let mut gateway = LoopbackGateway::new().await;
    let (status, created) = admin_call(
        gateway.control.clone(),
        "POST",
        "/api/v1/models",
        json!({"name":"Demo model","upstream":"provider/new-model","provider_id":"provider"}),
    )
    .await;
    assert!(status.is_success());
    assert_eq!(created["enforceable"], false);
    assert!(matches!(
        gateway.requests.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[test]
fn legacy_probe_migration_retains_current_evidence() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE gateway_probes(
            model TEXT NOT NULL, provider TEXT NOT NULL, version INTEGER NOT NULL,
            upstream TEXT NOT NULL, factor INTEGER,
            PRIMARY KEY(model,provider,version,upstream)
         );
         INSERT INTO gateway_probes VALUES ('m','p',1,'upstream',2);",
    )
    .unwrap();
    migrate(&db).unwrap();
    migrate(&db).unwrap();
    let model = json!({"id":"m","upstream":"upstream","provider_id":"p"});
    let provider = json!({"id":"p","version":1});
    let binding = Binding::new(&model, &provider);
    assert!(enforceable(&db, &model, &provider).unwrap());
    assert_eq!(binding.revision(&db).unwrap(), 0);
    invalidate_probe(&db, &binding).unwrap();
    assert_eq!(binding.revision(&db).unwrap(), 1);
    assert!(!save_probe(&db, &binding, 0, Some(2)).unwrap());
    assert!(!enforceable(&db, &model, &provider).unwrap());
}

#[tokio::test]
async fn disabling_provider_interrupts_a_probe_before_its_next_request() {
    let resume = Arc::new(tokio::sync::Notify::new());
    let mut gateway = LoopbackGateway::with_probe(true, Some(resume.clone())).await;
    let probe = tokio::spawn(admin_call(
        gateway.control.clone(),
        "POST",
        "/api/v1/models/model/probe",
        Value::Null,
    ));
    tokio::time::timeout(Duration::from_secs(3), gateway.requests.recv())
        .await
        .unwrap()
        .expect("probe reached the fixture");
    gateway
        .control
        .app
        .store
        .write(|tx| -> Result<_> {
            let mut provider = get(tx, "providers", "provider")?;
            provider["enabled"] = json!(false);
            provider["version"] = json!(2);
            append(tx, "providers", &provider, None, false)
        })
        .unwrap();
    resume.notify_one();
    assert_eq!(probe.await.unwrap().0, StatusCode::CONFLICT);
    assert!(matches!(
        gateway.requests.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[test]
fn failed_conformance_prevents_stale_success_from_reenabling_a_model() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let binding = Binding {
        model: "model".into(),
        provider: "provider".into(),
        version: 1,
        upstream: "upstream".into(),
    };
    for _ in 0..2 {
        let revision = binding.revision(&db).unwrap();
        assert!(save_probe(&db, &binding, revision, None).unwrap());
        assert!(!save_probe(&db, &binding, revision, Some(2)).unwrap());
        assert_eq!(binding.factor(&db).unwrap(), None);
        let fresh = binding.revision(&db).unwrap();
        assert!(save_probe(&db, &binding, fresh, Some(2)).unwrap());
    }
}
