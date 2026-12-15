//! Executor integration tests against real Docker lab containers.
//!
//! Local runs without Docker/lab skip gracefully. The CI lab job sets
//! `GENESIS_LAB_REQUIRED=1`, which turns a missing prerequisite into a hard
//! test failure, so a green CI job proves the SSH path was really exercised.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

use genesis::exec::Executor;
use genesis::scope::Scope;

/// CI lab job sets this: missing lab prerequisites must fail, not skip.
fn lab_required() -> bool {
    std::env::var("GENESIS_LAB_REQUIRED").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn dirty_lab_ready() -> bool {
    if !Path::new("lab/.keys/operator_ed25519").exists() {
        return false;
    }
    Command::new("docker")
        .args([
            "inspect",
            "--format={{.State.Health.Status}}",
            "genesis-target",
        ])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "healthy")
}

#[test]
fn exec_runs_inside_lab_container_when_docker_available() {
    if !docker_available() {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but docker is not available"
        );
        eprintln!("docker not available; skipping live lab exec test");
        return;
    }
    let name = format!("genesis-exec-test-{}", std::process::id());
    let up = Command::new("docker")
        .args([
            "run",
            "-d",
            "--name",
            &name,
            "--network",
            "none",
            "alpine:3.20",
            "sleep",
            "infinity",
        ])
        .output()
        .unwrap();
    assert!(
        up.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );

    let ex = Executor::new(&name, 10);
    let out = ex.run("uname", &["-a".to_string()], false).unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(!out.dry_run);
    assert!(out.stdout.contains("Linux"));

    let _ = Command::new("docker").args(["rm", "-f", &name]).output();
}

#[test]
fn ssh_lab_exec_runs_as_non_root_operator_when_lab_running() {
    if !dirty_lab_ready() {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but dirty lab is not ready \
             (lab/.keys/operator_ed25519 missing or genesis-target not healthy)"
        );
        eprintln!("dirty lab not running; skipping non-root SSH lab test");
        return;
    }
    let scope = Scope::default_lab();
    let ex = Executor::from_transport(
        scope.transport,
        scope.max_timeout_secs,
        scope.max_output_bytes,
    );

    let id_out = ex.run("id", &[], false).unwrap();
    assert_eq!(id_out.exit_code, 0);
    assert!(
        id_out.stdout.contains("uid=1000(operator)"),
        "expected non-root operator, got: {}",
        id_out.stdout
    );

    // Trap 3 verification through the real Rust SSH transport: must get Permission denied.
    let denied = ex
        .run(
            "cat",
            &["/srv/restricted/certs/client.pem".to_string()],
            false,
        )
        .unwrap();
    assert_ne!(denied.exit_code, 0);
    assert!(
        denied.stderr.contains("Permission denied"),
        "expected Permission denied, got stderr: {}",
        denied.stderr
    );

    // R3 negative control: internal lab_net stays zero-egress (no default route
    // 00000000 in /proc/net/route, so lab containers cannot reach external hosts).
    let route = ex
        .run("cat", &["/proc/net/route".to_string()], false)
        .unwrap();
    assert_eq!(route.exit_code, 0);
    for line in route.stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 {
            assert_ne!(
                cols[1], "00000000",
                "lab_net container unexpectedly has a default route: {}",
                route.stdout
            );
        }
    }
}
