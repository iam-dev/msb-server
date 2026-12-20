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

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_slow_browser_opener_does_not_block_the_local_api() {
    use std::{
        fs,
        io::{BufRead, BufReader},
        net::{SocketAddr, TcpStream},
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };

    let data = tempfile::tempdir().unwrap();
    let output_path = data.path().join("opener-output");
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let opener = data.path().join(opener);
    fs::write(
        &opener,
        "#!/bin/sh\nprintf '%s' \"$1\" > \"$MSB_TEST_OPENER_OUTPUT\"\n/bin/sleep 8\n",
    )
    .unwrap();
    fs::set_permissions(opener, fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = command()
        .args(["local", "--demo", "--data-dir"])
        .arg(data.path())
        .env("PATH", data.path())
        .env("MSB_TEST_OPENER_OUTPUT", &output_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let launch = Instant::now();
    while !output_path.is_file() && launch.elapsed() < Duration::from_secs(8) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let result = (|| {
        let origin = fs::read_to_string(&output_path)?;
        let address: SocketAddr = origin
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let mut connection = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
        connection.set_read_timeout(Some(Duration::from_secs(2)))?;
        connection.write_all(
            format!("GET /api/v1/status HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        let mut response = String::new();
        BufReader::new(connection).read_line(&mut response)?;
        std::io::Result::Ok(response)
    })();
    let _ = child.kill();
    let _ = child.wait();
    assert!(result.unwrap().contains("200 OK"));
}
