fn main() {
    #[cfg(target_os = "macos")]
    mac_helpers();
    tauri_build::build()
}

#[cfg(target_os = "macos")]
fn mac_helpers() {
    use std::{env, path::PathBuf, process::Command};

    fn xcrun(args: &[&str]) -> PathBuf {
        let output = Command::new("xcrun").args(args).output().expect("xcrun");
        assert!(output.status.success(), "xcrun {args:?} failed");
        PathBuf::from(String::from_utf8(output.stdout).unwrap().trim())
    }

    let swift = xcrun(&["--find", "swiftc"]);
    let sdk = xcrun(&["--sdk", "macosx", "--show-sdk-path"]);
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        _ => panic!("unsupported macOS architecture"),
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("WirePilotNative.o");
    let mut compiler = Command::new(&swift);
    compiler
        .args([
            "-swift-version",
            "5",
            "-parse-as-library",
            "-O",
            "-whole-module-optimization",
        ])
        .args([
            "-module-name",
            "WirePilotNative",
            "-target",
            &format!("{arch}-apple-macosx13.0"),
        ])
        .arg("-sdk")
        .arg(&sdk)
        .args(["-emit-object", "-o"])
        .arg(&out);
    for path in [
        "src/imports/keychain.swift",
        "src/cisco/mac.swift",
        "src/cisco/auth.swift",
        "src/mac_system.swift",
        "src/locale.swift",
    ] {
        println!("cargo:rerun-if-changed={path}");
        if std::path::Path::new(path).exists() {
            compiler.arg(path);
        }
    }
    assert!(
        compiler.status().expect("swiftc").success(),
        "Swift build failed"
    );
    // Rust invokes clang for linking. Provide both Swift's SDK stubs and
    // the compatibility libraries emitted by the selected toolchain.
    let usr = swift.parent().unwrap().parent().unwrap();
    for dir in [sdk.join("usr/lib/swift"), usr.join("lib/swift/macosx")] {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
    for name in [
        "AppKit",
        "Foundation",
        "CryptoKit",
        "Security",
        "ServiceManagement",
        "NetworkExtension",
        "SystemExtensions",
        "SystemConfiguration",
        "UserNotifications",
    ] {
        println!("cargo:rustc-link-lib=framework={name}");
    }
    println!("cargo:rustc-link-arg={}", out.display());
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}
