//! GPU configuration checks require neither an NVIDIA driver nor a device.
#![cfg(feature = "gpu-fold")]

use std::process::Command;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustiflow"));
    command
        .env_remove("RUSTIFLOW_GPU_LIBRARY")
        .env_remove("RUSTIFLOW_GPU_SLOTS");
    command
}

#[test]
fn gpu_errors_precede_export_creation() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("flows.csv");
    std::fs::write(&output, "original").unwrap();
    for (slots, path, diagnostic) in [
        ("4294967295", None, "RUSTIFLOW_GPU_SLOTS"),
        ("1048577", None, "RUSTIFLOW_GPU_SLOTS"),
        ("1", None, "RUSTIFLOW_GPU_LIBRARY"),
        ("1", Some("relative.so"), "absolute path"),
    ] {
        let mut command = cli();
        command.env("RUSTIFLOW_GPU_SLOTS", slots);
        if let Some(path) = path {
            command.env("RUSTIFLOW_GPU_LIBRARY", path);
        }
        let result = command
            .args(["-f", "rustiflow", "-o", "csv", "--export-path"])
            .arg(&output)
            .args(["pcap", "unused.pcap"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(diagnostic), "{stderr}");
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "original");
    }
}

#[test]
fn cpu_only_command_ignores_library() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("empty.pcap");
    let header = [
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    std::fs::write(&input, header).unwrap();
    for (features, slots) in [
        ("rustiflow", None),
        ("rustiflow", Some("0")),
        ("basic", Some("1")),
    ] {
        let mut command = cli();
        command.env("RUSTIFLOW_GPU_LIBRARY", "unused");
        if let Some(slots) = slots {
            command.env("RUSTIFLOW_GPU_SLOTS", slots);
        }
        let result = command
            .args(["-f", features, "-o", "print", "pcap"])
            .arg(&input)
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
