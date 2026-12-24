use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/nmap_udp_version.pcap"
);

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustiflow"))
        .current_dir(dir)
        .args(args)
        .args(["pcap", FIXTURE])
        .output()
        .unwrap()
}

#[test]
fn invalid_rotation_never_touches_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.csv");
    fs::write(&path, "keep").unwrap();
    for (format, size) in [
        ("csv", "0"),
        ("parquet", "18446744073709551615"),
        ("print", "1"),
    ] {
        let out = run(
            dir.path(),
            &[
                "-f",
                "basic",
                "-o",
                format,
                "--export-path",
                "flows.csv",
                "--rotate-mib",
                size,
            ],
        );
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[test]
fn numbered_output_is_create_only_with_cli_or_toml() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("flows.test.csv");
    fs::write(&base, "keep").unwrap();
    let path = dir.path().join("flows.test.000001.csv");
    let args = [
        "-f",
        "basic",
        "-o",
        "csv",
        "--header",
        "--export-path",
        "flows.test.csv",
        "--rotate-mib",
        "1",
    ];
    let result = run(dir.path(), &args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&base).unwrap(), b"keep");
    let original = fs::read(&path).unwrap();
    assert!(!run(dir.path(), &args).status.success());
    assert_eq!(fs::read(&path).unwrap(), original);
    fs::write(
        dir.path().join("config.toml"),
        "[config]\nfeatures='Basic'\n[output]\nrotate_mib=1\n",
    )
    .unwrap();
    let result = run(dir.path(), &["-c", "config.toml"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(dir.path().join("output.000001.parquet").is_file());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
}
