use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
};

async fn assert_logout_after_revoke_failure(
    url: &str,
    instance_override: Option<&str>,
    expected_error: &str,
) {
    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join("msbctl");
    std::fs::create_dir(&config_dir).unwrap();
    let config_path = config_dir.join("instances.json");
    let mut config = json!({
        "selected": "default",
        "instances": {
            "default": {"url": "https://default.example", "token": "default-token", "token_id": "default-id"},
            "other": {"url": "https://other.example", "token": "other-token", "token_id": "other-id"}
        }
    });
    let name = instance_override.unwrap_or("default");
    config["instances"][name]["url"] = json!(url);
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_msbctl"));
    command.env("XDG_CONFIG_HOME", root.path()).arg("logout");
    if let Some(name) = instance_override {
        command.args(["--instance", name]);
    }
    let output = command.output().await.unwrap();

    config["instances"][name]["token"] = json!("");
    config["instances"][name]["token_id"] = Value::Null;
    let saved: Value = serde_json::from_slice(&std::fs::read(config_path).unwrap()).unwrap();
    assert_eq!(saved, config);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("revoke"), "{stderr}");
    assert!(stderr.contains(expected_error), "{stderr}");
}

#[tokio::test]
async fn logout_clears_only_the_overridden_instance_when_the_token_has_expired() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        loop {
            let mut line = String::new();
            let size = stream.read_line(&mut line).await.unwrap();
            if size == 0 || line == "\r\n" {
                break;
            }
            request.push_str(&line);
        }
        stream
            .get_mut()
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        request
    });

    assert_logout_after_revoke_failure(&url, Some("other"), "401 Unauthorized").await;
    let request = server.await.unwrap();
    assert!(request.starts_with("DELETE /api/v1/tokens/other-id HTTP/1.1\r\n"));
    assert!(request.contains("authorization: Bearer other-token\r\n"));
}

#[tokio::test]
async fn logout_clears_the_selected_instance_when_the_server_is_unavailable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);

    assert_logout_after_revoke_failure(&url, None, "error sending request").await;
}
