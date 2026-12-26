//! Desktop traffic interception controller and worker.
#[cfg(windows)]
mod controller;
#[cfg(windows)]
mod guard;
#[cfg(windows)]
mod ingress;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod owner;
#[cfg(any(windows, test))]
mod plan;
#[cfg(windows)]
mod routes;
#[cfg(any(windows, test))]
mod rules;
#[cfg(windows)]
mod runtime;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    if let Err(code) = runtime::run() {
        eprintln!("{code}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
