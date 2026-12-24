use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const FIXTURE: &[u8] = include_bytes!("data/nmap_udp_version.pcap");

fn run(dir: &Path, path: &str, format: &str, threads: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustiflow"))
        .current_dir(dir)
        .args([
            "-f",
            "rustiflow",
            "-o",
            format,
            "--header",
            "--threads",
            threads,
            "--export-path",
            path,
            "pcap",
            "in.pcap",
        ])
        .output()
        .unwrap()
}

#[test]
fn invalid_inputs_leave_explicit_output_intact() {
    for format in ["csv", "parquet"] {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        fs::write(&out, b"preserve").unwrap();
        for (contents, threads) in [
            (None, "1"),
            (Some(&b"bad header"[..]), "1"),
            (Some(FIXTURE), "0"),
        ] {
            if let Some(data) = contents {
                fs::write(dir.path().join("in.pcap"), data).unwrap();
            }
            let result = run(dir.path(), "out", format, threads);
            assert!(!result.status.success());
            assert_eq!(fs::read(&out).unwrap(), b"preserve");
        }
    }
}

#[test]
fn output_cannot_overwrite_its_input_or_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.pcap");
    fs::write(&input, FIXTURE).unwrap();
    fs::hard_link(&input, dir.path().join("alias")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&input, dir.path().join("link")).unwrap();
    for format in ["csv", "parquet"] {
        for name in [
            "in.pcap",
            "alias",
            #[cfg(unix)]
            "link",
        ] {
            let result = run(dir.path(), name, format, "1");
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("same file"));
            assert_eq!(fs::read(&input).unwrap(), FIXTURE);
        }
    }
}

#[test]
fn explicit_regular_file_is_replaced_after_successful_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    fs::write(dir.path().join("in.pcap"), FIXTURE).unwrap();
    fs::write(&out, [0xff; 65536]).unwrap();
    let result = run(dir.path(), "out", "csv", "1");
    assert!(result.status.success(), "{result:?}");
    assert!(fs::read_to_string(out).unwrap().starts_with("flow_id,"));
}

#[test]
fn configured_output_cannot_replace_the_settings_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("settings.toml");
    let settings = "[config]\nfeatures = 'Basic'\n[output]\nexport_path = 'alias'\n";
    fs::write(&config, settings).unwrap();
    fs::hard_link(&config, dir.path().join("alias")).unwrap();
    fs::write(dir.path().join("in.pcap"), FIXTURE).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_rustiflow"))
        .current_dir(dir.path())
        .args(["-c", "settings.toml", "pcap", "in.pcap"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("same file"));
    assert_eq!(fs::read_to_string(config).unwrap(), settings);
}
