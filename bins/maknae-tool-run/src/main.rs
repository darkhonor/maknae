//! `maknae-tool-run --audience people|agents`: the rootful tool runner for one socket (#845).
//! `maknae-tool-run --mode` prints the `runtime.mode` it reads from `launch.yaml`.
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == [maknae_tool_run::MODE_FLAG] {
        let file = std::path::Path::new(maknae_config::LAUNCH_DIR).join(maknae_config::LAUNCH_FILE);
        return ExitCode::from(maknae_tool_run::report_mode(
            &file,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ));
    }
    #[cfg(not(target_os = "linux"))]
    let ended: Result<(), maknae_launch_gate::exit::End> =
        Err(String::from("rootful tool execution is not built on macOS (#478)").into());
    #[cfg(target_os = "linux")]
    let ended = maknae_tool_run::run::main(
        args,
        std::path::Path::new(maknae_tool_run::trust::ETC),
        std::path::Path::new(maknae_vault::HOST_EXTERNAL_PATH),
    );
    ExitCode::from(maknae_launch_gate::exit::status(
        "maknae-tool-run",
        ended,
        &mut std::io::stderr(),
    ))
}
