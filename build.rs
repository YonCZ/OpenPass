fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/macos_auth.m");
        cc::Build::new()
            .file("src/macos_auth.m")
            .flag("-fobjc-arc")
            .flag("-fmodules")
            .compile("openpass_macos_auth");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=AppKit");
    }
}
