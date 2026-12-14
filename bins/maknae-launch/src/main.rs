//! `maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]`: one
//! user's or agent's launch helper.
//! `maknae-launch relay --listen <addr> --upstream <addr> --cgroup <path>`: a launch's relay.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    let started: Result<(), String> = Err("tool execution is not built on macOS (#478)".into());
    #[cfg(target_os = "linux")]
    let started = maknae_launch::start::dispatch(std::env::args());
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("maknae-launch: refusing to start: {e}");
            ExitCode::FAILURE
        }
    }
}
