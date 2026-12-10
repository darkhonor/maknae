//! `maknae-launch --runtime-dir <dir> --state-dir <dir>`: one user's or agent's launch helper.
//! `maknae-launch relay --listen <addr> --upstream <addr> --cgroup <path>`: a launch's relay.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    let started: Result<(), String> = Err("tool execution is not built on macOS (#478)".into());
    #[cfg(target_os = "linux")]
    let started = match std::env::args().nth(1).as_deref() {
        Some(maknae_launch::relay::SUBCOMMAND) => {
            maknae_launch::relay::start(std::env::args().skip(2), maknae_io::cgroup::join)
        }
        _ => maknae_launch::start::run(),
    };
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("maknae-launch: refusing to start: {e}");
            ExitCode::FAILURE
        }
    }
}
