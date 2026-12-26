use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/darwin.c");
    println!("cargo:rerun-if-changed=src/darwin_route.c");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    // Let the SDK describe the libproc and routing ABIs. No platform structs
    // or kernel offsets cross the Rust boundary.
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => panic!("unsupported macOS architecture"),
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let archive = out.join("libwp_darwin.a");
    let objects = ["darwin", "darwin_route"].map(|name| {
        let object = out.join(format!("{name}.o"));
        let compile = Command::new("xcrun")
            .args([
                "--sdk", "macosx", "clang", "-arch", arch, "-O2", "-Wall", "-Wextra",
            ])
            .args(["-c", &format!("src/{name}.c"), "-o"])
            .arg(&object)
            .status()
            .expect("macOS Command Line Tools required");
        assert!(compile.success(), "{name} compilation failed");
        object
    });
    let pack = Command::new("xcrun")
        .args(["ar", "rcs"])
        .arg(archive)
        .args(objects)
        .status()
        .expect("macOS Command Line Tools required");
    assert!(pack.success(), "Darwin adapter archive failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=wp_darwin");
}
