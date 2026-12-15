//! `maknae-tool-run --audience people|agents`: the rootful tool runner for one socket (#845).
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    let refusal = "rootful tool execution is not built on macOS (#478)".to_string();
    #[cfg(target_os = "linux")]
    let Err(refusal) = maknae_tool_run::run::main(
        std::env::args().skip(1),
        std::path::Path::new(maknae_tool_run::trust::ETC),
    );
    eprintln!("maknae-tool-run: refusing to start: {refusal}");
    ExitCode::FAILURE
}
