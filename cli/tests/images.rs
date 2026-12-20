use serde_json::{Value, json};
use std::{process::Output, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
    time::timeout,
};

async fn run_images(
    args: &[&str],
    request: &str,
    body: Option<Value>,
    status: &str,
    response: &Value,
) -> Output {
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

    let response = response.to_string();
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
        response.len(),
    );
    let serve = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim_end(), format!("{request} HTTP/1.1"));

        let mut headers = String::new();
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            headers.push_str(&line);
        }
        assert!(headers.contains("authorization: Bearer test-token\r\n"));
        let length = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap_or("0")
            .parse()
            .unwrap();
        if let Some(body) = body {
            assert!(headers.contains("content-type: application/json\r\n"));
            let mut data = vec![0; length];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&data).unwrap(), body);
        } else {
            assert_eq!(length, 0);
        }
        stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
    };

    let mut command = Command::new(env!("CARGO_BIN_EXE_msbctl"));
    let output = command
        .kill_on_drop(true)
        .env("XDG_CONFIG_HOME", config_root.path())
        .arg("images")
        .args(args)
        .output();
    tokio::pin!(output);
    timeout(Duration::from_secs(10), async {
        tokio::select! {
            biased;
            () = serve => output.await.unwrap(),
            result = &mut output => panic!(
                "images {args:?} exited before completing its request: {}",
                String::from_utf8_lossy(&result.unwrap().stderr),
            ),
        }
    })
    .await
    .expect("images command timed out")
}

fn assert_json(output: Output, response: &Value) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        &serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        response
    );
}

#[tokio::test]
async fn images_lists_without_a_subcommand() {
    let response = json!([]);
    let output = run_images(&[], "GET /api/v1/images", None, "200 OK", &response).await;
    assert_json(output, &response);
}

#[tokio::test]
async fn images_pull_sends_the_reference_as_json() {
    let reference = "registry.example.invalid:5000/team/image:tag";
    let response = json!({
        "reference": reference,
        "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "size_bytes": 2048,
        "architecture": "amd64",
        "used_by": []
    });
    let output = run_images(
        &["pull", reference],
        "POST /api/v1/images",
        Some(json!({"reference": reference})),
        "200 OK",
        &response,
    )
    .await;
    assert_json(output, &response);
}

#[tokio::test]
async fn images_remove_encodes_the_digest_reference_as_a_query_value() {
    let response = json!({});
    let output = run_images(
        &[
            "remove",
            "registry.example.invalid:5000/team/image@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ],
        "DELETE /api/v1/images?reference=registry.example.invalid%3A5000%2Fteam%2Fimage%40sha256%3A0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        None,
        "200 OK",
        &response,
    )
    .await;
    assert_json(output, &response);
}

#[tokio::test]
async fn images_prune_prints_the_removed_references() {
    let response = json!(["registry.example.invalid/team/unused:tag"]);
    let output = run_images(
        &["prune"],
        "POST /api/v1/images/prune",
        None,
        "200 OK",
        &response,
    )
    .await;
    assert_json(output, &response);
}

#[tokio::test]
async fn images_remove_reports_the_server_error_for_an_invalid_reference() {
    let output = run_images(
        &["remove", "image?literal=%2F&second=x+y#frag"],
        "DELETE /api/v1/images?reference=image%3Fliteral%3D%252F%26second%3Dx%2By%23frag",
        None,
        "400 Bad Request",
        &json!({"error": "invalid OCI image reference"}),
    )
    .await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("400 Bad Request"), "{stderr}");
    assert!(stderr.contains("invalid OCI image reference"), "{stderr}");
}
