//! `maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]`: one
//! user's or agent's launch helper.
//! `maknae-launch relay --listen <addr> --upstream <addr> --cgroup <path>`: a launch's relay.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    let started: Result<(), maknae_launch_gate::exit::End> =
        Err(String::from("tool execution is not built on macOS (#478)").into());
    #[cfg(target_os = "linux")]
    let started = maknae_launch::start::dispatch(std::env::args());
    ExitCode::from(maknae_launch_gate::exit::status(
        "maknae-launch",
        started,
        &mut std::io::stderr(),
    ))
}
