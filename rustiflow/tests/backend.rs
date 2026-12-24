#![cfg(target_os = "linux")]

use std::{fs, process::Command};

#[test]
fn invalid_capture_selection_preserves_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("existing.csv");
    for (experiment, flags, expected) in [
        (None, vec![], "invalid network interface"),
        (None, vec!["--verify-rss"], "--backend verbs"),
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

#[test]
fn multiple_interfaces_require_explicit_scope_and_distinct_file_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("output");
    for (format, options, expected) in [
        ("csv", vec!["a", "b"], "--domain"),
        ("csv", vec!["--backend", "verbs", "a", "b"], "--domain"),
        (
            "csv",
            vec!["--domain", "independent", "a", "b"],
            "--backend verbs",
        ),
        (
            "csv",
            vec!["--domain", "independent", "--backend", "tc", "a", "b"],
            "--backend verbs",
        ),
        (
            "csv",
            vec!["--domain", "independent", "--backend", "verbs", "a"],
            "at least two",
        ),
        (
            "csv",
            vec![
                "--domain",
                "independent",
                "--backend",
                "verbs",
                "a",
                "b",
                "b",
            ],
            "duplicate",
        ),
        (
            "print",
            vec!["--backend", "verbs", "--domain", "independent", "a", "b"],
            "file output",
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_rustiflow"))
            .env_remove("RUSTIFLOW_EXPERIMENT_INGRESS")
            .current_dir(dir.path())
            .args(["-f", "rustiflow", "-o", format, "--export-path"])
            .arg(&path)
            .arg("realtime")
            .args(options)
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(diagnostic.contains(expected), "{diagnostic}");
        assert_eq!(
            (
                result.status.code(),
                result.stdout,
                fs::read_dir(dir.path()).unwrap().count()
            ),
            (Some(1), Vec::new(), 0)
        );
    }
}

#[test]
fn status_stream_reports_failures_before_readiness_without_printing_flows() {
    for (format, options, expected) in [
        (
            "csv",
            vec!["a", "b"],
            "specify --domain for multiple interfaces",
        ),
        (
            "print",
            vec!["a"],
            "--status-json needs file output without a packet graph",
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_rustiflow"))
            .env_remove("RUSTIFLOW_EXPERIMENT_INGRESS")
            .args(["-f", "rustiflow", "-o", format, "realtime", "--status-json"])
            .args(options)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap(),
            serde_json::json!({"version":1,"event":"failed","error":expected})
        );
    }
}
