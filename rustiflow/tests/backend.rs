#![cfg(target_os = "linux")]

use std::{fs, process::Command};

#[test]
fn invalid_capture_selection_preserves_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("existing.csv");
    for (experiment, flags, expected) in [
        (None, vec![], "invalid network interface"),
        (None, vec!["--backend", "tc"], "invalid network interface"),
        (Some("verbs"), vec![], "--ingress-only"),
        (Some("verbs"), vec!["--backend", "tc"], "conflicts"),
        (Some("xdp-skb"), vec!["--backend", "verbs"], "conflicts"),
        (
            None,
            vec!["--backend", "verbs", "--promiscuous"],
            "--promiscuous",
        ),
        (
            None,
            vec!["--backend", "verbs"],
            if cfg!(feature = "verbs-ingress") {
                "invalid network interface"
            } else {
                "--features verbs-ingress"
            },
        ),
    ] {
        fs::write(&path, "original").unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_rustiflow"));
        command.env_remove("RUSTIFLOW_EXPERIMENT_INGRESS");
        if let Some(value) = experiment {
            command.env("RUSTIFLOW_EXPERIMENT_INGRESS", value);
        }
        let result = command
            .args(["-f", "basic", "-o", "csv", "--export-path"])
            .arg(&path)
            .args(["realtime", "not/an/interface"])
            .args(flags)
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(diagnostic.contains(expected), "{diagnostic}");
        assert_eq!(
            (
                result.status.code(),
                result.stdout,
                fs::read(&path).unwrap()
            ),
            (Some(1), Vec::new(), b"original".to_vec())
        );
    }
}
