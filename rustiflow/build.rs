use std::{env, process::Command};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(embedded_ebpf)");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    if env::var("PROFILE").as_deref() == Ok("release") && env::var("HOST") == env::var("TARGET") {
        build_capture();
    }
    #[cfg(feature = "verbs-ingress")]
    {
        let shim = "src/realtime/verbs/receive.c";
        println!("cargo:rerun-if-changed={shim}");
        println!("cargo:rerun-if-changed=src/realtime/verbs/striding.h");
        cc::Build::new().file(shim).compile("rustiflow_receive");
        println!("cargo:rustc-link-lib=ibverbs");
        println!("cargo:rustc-link-lib=mlx5");
    }
}

// Isolate nested Cargo invocations from the userspace target lock, Rust flags
// and stable toolchain. Each eBPF crate pins its own nightly and build-std.
fn build_capture() {
    println!("cargo:rerun-if-env-changed=PATH");
    for path in ["../common", "../ebpf-ipv4", "../ebpf-ipv6"] {
        println!("cargo:rerun-if-changed={path}");
    }
    if !Command::new("bpf-linker")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        println!(
            "cargo:warning=bpf-linker unavailable. Realtime TC requires external eBPF objects."
        );
        return;
    }
    for family in ["ipv4", "ipv6"] {
        let status = Command::new("cargo")
            .current_dir(format!("../ebpf-{family}"))
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTC")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTFLAGS")
            .env("RUSTUP_AUTO_INSTALL", "0")
            .env("CARGO_TARGET_DIR", env::var_os("OUT_DIR").unwrap())
            .args([
                "build",
                "--release",
                "--locked",
                "--bin",
                &format!("rustiflow-ebpf-{family}"),
            ])
            .status()
            .expect("starting Cargo for eBPF");
        assert!(
            status.success(),
            "failed to build eBPF for {family}, check the pinned nightly and rust-src"
        );
    }
    println!("cargo:rustc-cfg=embedded_ebpf");
}
