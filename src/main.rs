#[cfg(any(
    windows,
    all(target_os = "macos", target_arch = "aarch64", feature = "desktop")
))]
mod engine;
#[cfg(all(target_os = "macos", target_arch = "aarch64", feature = "desktop"))]
mod mac_relay;
#[cfg(any(
    windows,
    test,
    all(target_os = "macos", target_arch = "aarch64", feature = "desktop")
))]
mod supervisor;

use std::process::ExitCode;

#[cfg(any(
    windows,
    all(target_os = "macos", target_arch = "aarch64", feature = "desktop")
))]
fn run() -> Result<(), &'static str> {
    use std::{env, io};

    #[cfg(feature = "desktop")]
    let (mode, usage) = ("--desktop", "wp-manager --desktop");
    #[cfg(all(windows, not(feature = "desktop")))]
    let (mode, usage) = ("--core", "wirepilot --core <absolute path to sing-box.exe>");
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("{usage}\nJSON Lines on stdin/stdout: start, replace, stop, status, quit.");
        return Ok(());
    }
    #[cfg(any(target_os = "macos", feature = "desktop"))]
    let engine = {
        if args.len() != 1 || args[0] != mode {
            return Err(usage);
        }
        engine::SingBox::bundled()?
    };
    #[cfg(all(windows, not(feature = "desktop")))]
    let engine = {
        if args.len() != 2 || args[0] != mode {
            return Err(usage);
        }
        engine::SingBox::open(std::path::Path::new(&args[1]))?
    };
    #[cfg(windows)]
    wirepilot::windows::contain_children().map_err(|_| "job_unavailable")?;
    supervisor::serve(engine, io::stdin().lock(), io::stdout().lock())
        .map_err(|_| "control_pipe_failed")
}

#[cfg(not(any(
    windows,
    all(target_os = "macos", target_arch = "aarch64", feature = "desktop")
)))]
fn run() -> Result<(), &'static str> {
    Err("Requires Windows or an Apple Silicon desktop build.")
}

fn main() -> ExitCode {
    #[cfg(all(target_os = "macos", target_arch = "aarch64", feature = "desktop"))]
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsStr::new("--mac-relay")])
    {
        return mac_relay::run();
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
    }
}
