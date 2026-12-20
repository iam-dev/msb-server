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
fn usage_drift_invalidates_matching_probe_without_discarding_the_overage() {
    let db = Connection::open_in_memory().unwrap();
    migrate(&db).unwrap();
    let model = json!({"id":"m","upstream":"upstream","provider_id":"p"});
    let provider = json!({"id":"p","version":1});
    let binding = Binding::new(&model, &provider);
    save_probe(&db, &binding, Some(2)).unwrap();
    assert!(enforceable(&db, &model, &provider).unwrap());

    let reservation = reserve(&db, "user", "box", "m", 12, 5, 17, 0).unwrap();
    let usage_data = Meter {
        prompt: 10,
        completion: 8,
        total: 18,
    };
    assert!(reservation.drift(usage_data));
    settle(&db, &reservation, Some(usage_data), "drift").unwrap();
    save_probe(&db, &binding, None).unwrap();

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

#[test]
fn provider_echo_split_between_sse_events_is_blocked() {
    let mut frames = Frames::new("synthetic-provider-key");
    frames
        .push(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"synthetic-\"}}]}\n\n")
        .unwrap();
    assert!(frames.next().unwrap().is_some());
    frames
        .push(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"provider-key\"}}]}\r\n\r\n",
        )
        .unwrap();
    assert_eq!(frames.next().unwrap_err(), UpstreamProblem::Echo);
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
    save_probe(&db, &binding, Some(2)).unwrap();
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
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sent, requests) = tokio::sync::mpsc::unbounded_channel();
        let provider = Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let sent = sent.clone();
                async move {
                    let streaming = body["stream"] == true;
                    sent.send((headers, body)).unwrap();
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
            demo: true,
            local: true,
            vault,
            trusted: AtomicBool::new(true),
            operations: Default::default(),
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
    gateway.control.app.store.read(|db| -> rusqlite::Result<()> {
        let denials: u64 = db.query_row("SELECT count(*) FROM audit_events WHERE action='gateway.refuse' AND outcome='deny' AND target='a'", [], |row| row.get(0))?;
        assert_eq!(denials, 1);
        let reason: String = db.query_row("SELECT reason FROM refusals WHERE actor='local'", [], |row| row.get(0))?;
        assert!(!reason.contains("provider/concrete-model"));
        Ok(())
    }).unwrap();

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
