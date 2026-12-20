//! `maknae-confine -- <argv...>`: the entrypoint of a tool container (#811).
//! `maknae-confine --forward-only <port> <socket>`: the in-container proxy forwarder (#845).
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    let code = maknae_confine::start(std::env::args_os().skip(1));
    #[cfg(not(target_os = "linux"))]
    let code = {
        eprintln!("maknae-confine: tool confinement is not built on macOS (#478)");
        maknae_confine::REFUSED
    };
    ExitCode::from(code)
}
