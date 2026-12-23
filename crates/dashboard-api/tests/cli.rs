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
