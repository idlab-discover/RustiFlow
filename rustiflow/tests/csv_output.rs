use std::{fs, process::Command};

#[test]
fn text_queue_size_preserves_rows_and_invalid_values_leave_the_file_intact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.csv");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rustiflow"));
    cmd.args([
        "--threads",
        "1",
        "-f",
        "rustiflow",
        "-o",
        "csv",
        "--header",
        "--export-path",
    ])
    .arg(&path)
    .args([
        "pcap",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/nmap_udp_version.pcap"
        ),
    ]);
    let mut expected = Vec::new();
    for capacity in ["1", "8192"] {
        let result = cmd
            .env("RUSTIFLOW_TEXT_QUEUE_CAPACITY", capacity)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let mut rows: Vec<_> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert!(rows.len() > 2);
        rows[1..].sort_unstable();
        if expected.is_empty() {
            expected = rows;
        } else {
            assert_eq!(rows, expected);
        }
    }

    let before = fs::read(&path).unwrap();
    for capacity in ["0", "invalid", "18446744073709551615"] {
        let result = cmd
            .env("RUSTIFLOW_TEXT_QUEUE_CAPACITY", capacity)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("RUSTIFLOW_TEXT_QUEUE_CAPACITY"));
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}
