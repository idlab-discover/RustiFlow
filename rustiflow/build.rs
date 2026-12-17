fn main() {
    #[cfg(feature = "verbs-ingress")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        let shim = "src/realtime/verbs/receive.c";
        println!("cargo:rerun-if-changed={shim}");
        println!("cargo:rerun-if-changed=src/realtime/verbs/striding.h");
        cc::Build::new().file(shim).compile("rustiflow_receive");
        println!("cargo:rustc-link-lib=ibverbs");
        println!("cargo:rustc-link-lib=mlx5");
    }
}
