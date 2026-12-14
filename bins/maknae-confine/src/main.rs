//! `maknae-confine -- <argv...>`: the entrypoint of a tool container (#811).
//! `maknae-confine --forward-only <port> <socket>`: the in-container proxy forwarder (#845).
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    let refusal = "tool confinement is not built on macOS (#478)".to_string();
    #[cfg(target_os = "linux")]
    let refusal = maknae_confine::run(std::env::args_os().skip(1)).to_string();
    eprintln!("maknae-confine: {refusal}");
    ExitCode::from(maknae_confine::REFUSED)
}
