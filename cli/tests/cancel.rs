use serde_json::{Value, json};
use std::{process::Output, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
    time::timeout,
};

async fn run_cancel(launch_id: &'static str, status: &'static str, body: &'static str) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config_root = tempfile::tempdir().unwrap();
    let config_dir = config_root.path().join("msbctl");
    std::fs::create_dir(&config_dir).unwrap();
    let config = json!({
        "selected": "local",
        "instances": {"local": {
            "url": format!("http://{}", listener.local_addr().unwrap()),
            "token": "test-token"
        }}
    });
    std::fs::write(config_dir.join("instances.json"), config.to_string()).unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut request_line = String::new();
        stream.read_line(&mut request_line).await.unwrap();
        assert_eq!(
            request_line,
            "POST /api/v1/sandboxes/sandbox-42/cancel HTTP/1.1\r\n"
        );

        let mut headers = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            headers.push_str(&line);
        }
        assert!(headers.contains("authorization: Bearer test-token\r\n"));
        assert!(headers.contains("content-type: application/json\r\n"));
        let length = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap()
            .parse()
            .unwrap();
        let mut request_body = vec![0; length];
        stream.read_exact(&mut request_body).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&request_body).unwrap(),
            json!({"launch_id": launch_id})
        );

        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        stream
            .get_mut()
            .write_all(response.as_bytes())
            .await
            .unwrap();
    });

    let limit = Duration::from_secs(10);
    let output = timeout(
        limit,
        Command::new(env!("CARGO_BIN_EXE_msbctl"))
            .kill_on_drop(true)
            .env("XDG_CONFIG_HOME", config_root.path())
            .args(["sandbox", "cancel", "sandbox-42", launch_id])
            .output(),
    )
    .await
    .expect("cancel command timed out")
    .unwrap();
    if server.is_finished() {
        server.await.unwrap();
    } else {
        server.abort();
        panic!(
            "cancel command did not complete the request: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    output
}

#[tokio::test]
async fn cancel_requests_the_exact_launch_attempt() {
    let output = run_cancel(
        "7a07d028-2c12-44e1-bc20-856349f09ad1",
        "200 OK",
        r#"{"cancel_requested":true}"#,
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"cancel_requested": true})
    );
}

#[tokio::test]
async fn cancel_reports_a_stale_launch_as_an_error() {
    let output = run_cancel(
        "44d3cb49-c4ee-46be-9f4f-4f4f85e71638",
        "409 Conflict",
        r#"{"error":"launch attempt changed"}"#,
    )
    .await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("409 Conflict"), "{stderr}");
    assert!(stderr.contains("launch attempt changed"), "{stderr}");
}
