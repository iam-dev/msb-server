use std::{
    io::Write,
    process::{Command, Stdio},
};

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_msb-server"))
}

#[test]
fn bind_policy_rejects_non_loopback_without_explicit_opt_in() {
    let data = tempfile::tempdir().unwrap();
    let serve = command()
        .args(["serve", "--listen", "0.0.0.0:0", "--data-dir"])
        .arg(data.path())
        .output()
        .unwrap();
    assert!(!serve.status.success());
    assert!(String::from_utf8_lossy(&serve.stderr).contains("--allow-non-loopback"));
    let local = command()
        .args(["local", "--listen", "0.0.0.0:0", "--data-dir"])
        .arg(data.path())
        .output()
        .unwrap();
    assert!(!local.status.success());
    assert!(String::from_utf8_lossy(&local.stderr).contains("127.0.0.1"));
}

#[test]
fn password_is_read_from_stdin_and_host_bootstrap_requires_explicit_reset() {
    let data = tempfile::tempdir().unwrap();
    let invoke = |reset| {
        let mut cmd = command();
        cmd.args(["init-admin", "admin", "--password-stdin", "--data-dir"])
            .arg(data.path());
        if reset {
            cmd.arg("--reset");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"test password from host\n")
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let first = invoke(false);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(!String::from_utf8_lossy(&first.stdout).contains("test password"));
    assert!(!invoke(false).status.success());
    assert!(invoke(true).status.success());
}
