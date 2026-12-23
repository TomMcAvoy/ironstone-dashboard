//! The binary's own argument handling, exercised as a process: `main` and the two flags.
//!
//! `CARGO_BIN_EXE_dashboard-api` is set by cargo for integration tests, so this runs the real
//! binary the same way `scripts/e2e-authz.sh` does — which is the only way to cover `main`.

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_dashboard-api")
}

#[test]
fn help_exits_zero_and_prints_usage() {
    for flag in ["--help", "-h"] {
        let out = Command::new(bin()).arg(flag).output().expect("run");
        assert!(out.status.success(), "{flag} must exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("usage: ironstone-dashboard [--db data/dashboard.db] [--addr 127.0.0.1:8096]"),
            "usage line for {flag}: {stdout}"
        );
    }
}

#[test]
fn an_unknown_argument_exits_two() {
    let out = Command::new(bin()).arg("--nope").output().expect("run");
    assert_eq!(out.status.code(), Some(2), "unknown flag is a usage error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown argument: --nope"), "stderr: {stderr}");
}

#[test]
fn a_flag_without_a_value_fails() {
    for flag in ["--db", "--addr"] {
        let out = Command::new(bin()).arg(flag).output().expect("run");
        assert!(!out.status.success(), "{flag} without a value must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("needs a value"), "{flag}: {stderr}");
    }
}

/// The real server: `serve()` opens the database, seeds authz, binds, says so on stderr, and
/// answers `/health`. Everything in the binary that only runs when it actually serves is here.
#[test]
fn the_server_binds_reports_itself_and_answers_health() {
    use std::io::{BufRead, Read as _, Write as _};
    use std::process::Stdio;

    let db = std::env::temp_dir().join(format!("dashboard-serve-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&db);
    // pick a free port, then let the binary take it
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().unwrap().port()
    };
    let addr = format!("127.0.0.1:{port}");
    let mut child = Command::new(bin())
        .args(["--db", db.to_str().unwrap(), "--addr", &addr])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the server");

    let mut stderr = std::io::BufReader::new(child.stderr.take().expect("stderr pipe"));
    let mut line = String::new();
    let mut listening = false;
    for _ in 0..50 {
        line.clear();
        if stderr.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if line.contains("listening on") {
            listening = true;
            break;
        }
    }
    assert!(listening, "the server printed no listening line (last: {line:?})");

    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect to the server");
    sock.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write the request");
    let mut resp = String::new();
    sock.read_to_string(&mut resp).expect("read the reply");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&db);

    assert!(resp.starts_with("HTTP/1.1 200"), "health reply: {resp}");
    assert!(resp.contains("\"status\":\"ok\""), "health body: {resp}");
}
