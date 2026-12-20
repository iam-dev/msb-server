use std::time::Duration;

use futures_util::StreamExt;
use msb_runtime::{FakeRuntime, FileKind, LaunchConfig, Runtime, SandboxState};

const IMAGE: &str = "docker.io/library/alpine:latest";
const NAME: &str = "runtime-contract";

async fn contract(runtime: &dyn Runtime) {
    assert!(runtime.inventory().await.unwrap().is_empty());
    let image = runtime.pull_image(IMAGE).await.unwrap();
    assert!(!image.digest.is_empty());
    assert!(!image.architecture.is_empty());
    assert!(
        runtime
            .prune_images(&[IMAGE.to_owned()])
            .await
            .unwrap()
            .is_empty()
    );

    let launch = LaunchConfig {
        name: NAME.to_owned(),
        image: IMAGE.to_owned(),
        cpu: 1,
        memory_mib: 256,
        disk_mib: 1024,
        ..Default::default()
    };
    let sandbox = runtime.create(&launch).await.unwrap();
    assert_eq!(sandbox.state, SandboxState::Running);
    assert_eq!(runtime.inventory().await.unwrap(), [sandbox.clone()]);
    assert!(runtime.create(&launch).await.is_err());
    let images = runtime.list_images().await.unwrap();
    assert!(
        images.iter().any(|entry| entry.digest == image.digest
            && entry.used_by.iter().any(|id| id == &sandbox.id))
    );
    assert!(runtime.remove_image(IMAGE).await.is_err());

    let path = "/tmp/runtime-contract.bin";
    runtime
        .write_file(&sandbox.id, path, b"\x00\x7f\xff")
        .await
        .unwrap();
    assert_eq!(
        runtime.read_file(&sandbox.id, path).await.unwrap(),
        b"\x00\x7f\xff"
    );
    assert!(
        runtime
            .list_files(&sandbox.id, "/tmp")
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.name == "runtime-contract.bin"
                && entry.kind == FileKind::File
                && entry.size_bytes == 3)
    );
    assert!(
        runtime
            .read_file(&sandbox.id, "/tmp/../etc/passwd")
            .await
            .is_err()
    );

    let mut terminal = runtime
        .terminal(&sandbox.id, &["cat".to_owned()], 24, 80)
        .await
        .unwrap();
    terminal.control.resize(43, 107).await.unwrap();
    terminal.control.write(b"vm-terminal\n").await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let marker = b"vm-terminal";
        let mut output = Vec::new();
        while !output.windows(marker.len()).any(|chunk| chunk == marker) {
            output.extend(terminal.output.next().await.unwrap().unwrap());
        }
    })
    .await
    .unwrap();
    terminal.control.close().await.unwrap();
    drop(terminal);

    let _logs = runtime
        .logs(&sandbox.id, 20, false)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    runtime.stop(&sandbox.id).await.unwrap();
    assert_eq!(
        runtime.inventory().await.unwrap()[0].state,
        SandboxState::Stopped
    );
    assert!(runtime.read_file(&sandbox.id, path).await.is_err());
    assert_eq!(
        runtime
            .start(&sandbox.id, Some(&launch))
            .await
            .unwrap()
            .state,
        SandboxState::Running
    );
    assert_eq!(
        runtime.read_file(&sandbox.id, path).await.unwrap(),
        b"\x00\x7f\xff"
    );
    runtime.delete_file(&sandbox.id, path).await.unwrap();
    assert!(runtime.read_file(&sandbox.id, path).await.is_err());
    runtime.stop(&sandbox.id).await.unwrap();
    assert_eq!(
        runtime.start(&sandbox.id, None).await.unwrap().state,
        SandboxState::Running
    );
    runtime.delete(&sandbox.id).await.unwrap();
    assert!(runtime.inventory().await.unwrap().is_empty());
    assert!(
        runtime
            .prune_images(&[])
            .await
            .unwrap()
            .contains(&image.reference)
    );
}

#[tokio::test]
async fn fake_contract() {
    contract(&FakeRuntime::default()).await;
}

#[cfg(feature = "sdk")]
#[tokio::test]
#[ignore = "requires microsandbox 0.8.5, KVM or Apple Silicon, and registry access"]
async fn microsandbox_contract() {
    let home = tempfile::tempdir().unwrap();
    contract(&msb_runtime::MicrosandboxRuntime::new(Some(home.path().to_owned())).unwrap()).await;
}

#[tokio::test]
async fn fake_terminal_ends_when_the_vm_stops() {
    let runtime = FakeRuntime::default();
    let launch = LaunchConfig {
        name: NAME.to_owned(),
        image: IMAGE.to_owned(),
        ..Default::default()
    };
    let sandbox = runtime.create(&launch).await.unwrap();
    let mut terminal = runtime.terminal(&sandbox.id, &[], 24, 80).await.unwrap();
    runtime.stop(&sandbox.id).await.unwrap();
    assert!(terminal.control.write(b"still running?\n").await.is_err());
    assert!(terminal.output.next().await.is_none());
}

#[test]
fn credential_debug_output_is_redacted() {
    use msb_runtime::{GatewayConfig, SecretBinding};
    let launch = LaunchConfig {
        gateway: Some(GatewayConfig {
            port: 4321,
            token: "gateway-credential".to_owned(),
        }),
        secrets: vec![SecretBinding {
            name: "example".to_owned(),
            env: "EXAMPLE".to_owned(),
            value: "secret-credential".to_owned(),
            hosts: vec!["example.com".to_owned()],
        }],
        env: [("AUTH".to_owned(), "environment-credential".to_owned())].into(),
        ..Default::default()
    };
    let debug = format!("{launch:?}");
    assert!(!debug.contains("gateway-credential"));
    assert!(!debug.contains("secret-credential"));
    assert!(!debug.contains("environment-credential"));
}
