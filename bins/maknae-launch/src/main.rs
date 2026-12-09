//! `maknae-launch --runtime-dir <dir> --state-dir <dir>`: one user's or agent's launch helper.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    let started: Result<(), String> = Err("tool execution is not built on macOS (#478)".into());
    #[cfg(target_os = "linux")]
    let started = maknae_launch::start::run();
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("maknae-launch: refusing to start: {e}");
            ExitCode::FAILURE
        }
    }
}
