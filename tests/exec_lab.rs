//! Executor integration test against a real lab container.
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Skips gracefully when docker is unavailable (e.g., a sandbox without docker).

use std::process::Command;

use genesis::exec::Executor;

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn exec_runs_inside_lab_container_when_docker_available() {
    if !docker_available() {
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
