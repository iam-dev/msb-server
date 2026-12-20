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
