use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/nmap_udp_version.pcap"
);

fn run(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustiflow"))
        .current_dir(dir)
        .args(["-c", "settings.toml", "pcap", FIXTURE])
        .output()
        .unwrap()
}

#[test]
fn missing_settings_must_not_create_a_default_export() {
    let dir = tempfile::tempdir().unwrap();
    let result = run(dir.path());
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("settings.toml"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn reject_ignored_settings_before_opening_output() {
    let dir = tempfile::tempdir().unwrap();
    for settings in [
        "[confgi]\nfeatures = 'Rustiflow'",
        "[config]\nfeatures = 'Rustiflow'\n[ouptut]\ndrop_contaminant_features = true",
        "[config]\nfeatures = 'Rustiflow'\nactive_timout = 5",
        "[config]\nfeatures = 'Rustiflow'\n[output]\ndrop_contaminant_feature = true",
    ] {
        let path = dir.path().join("settings.toml");
        fs::write(&path, settings).unwrap();
        let result = run(dir.path());
        assert!(!result.status.success(), "{settings}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("settings.toml"));
        assert_eq!(fs::read_to_string(path).unwrap(), settings);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[test]
fn valid_settings_keep_legacy_alias_and_clean_schema() {
    let dir = tempfile::tempdir().unwrap();
    let settings = "[config]\nfeatures = 'Rustiflow'\n[output]\noutput = 'Csv'\nheader = true\nperformance_mode = false\ndrop_contaminant_features = true";
    fs::write(dir.path().join("settings.toml"), settings).unwrap();
    let result = run(dir.path());
    assert!(result.status.success(), "{result:?}");
    let csv = fs::read_to_string(dir.path().join("output.csv")).unwrap();
    let columns: Vec<_> = csv.lines().next().unwrap().split(',').collect();
    assert_eq!(columns.len(), 194);
    assert!(!columns.contains(&"source_ip"));
    assert!(!columns.contains(&"destination_ip"));
}
