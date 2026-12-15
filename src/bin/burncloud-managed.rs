//! Single-node deployment supervisor. Its private pipe belongs to a trusted Router coordinator.
#[cfg(target_os = "linux")]
mod managed;

#[cfg(target_os = "linux")]
fn main() -> Result<(), burncloud_inference::Error> {
    managed::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("Linux worker locks and host probes required");
    std::process::ExitCode::FAILURE
}
