//! `maknae-tool-run --audience people|agents`: the rootful tool runner for one socket (#845).
//! `maknae-tool-run --mode` prints the `runtime.mode` it reads from `launch.yaml`.
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == [maknae_tool_run::MODE_FLAG] {
        let file = std::path::Path::new(maknae_config::LAUNCH_DIR).join(maknae_config::LAUNCH_FILE);
        return match maknae_tool_run::mode(&file) {
            Ok(mode) => {
                println!("{mode}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                eprintln!("maknae-tool-run: {why}");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(not(target_os = "linux"))]
    let refusal = "rootful tool execution is not built on macOS (#478)".to_string();
    #[cfg(target_os = "linux")]
    let Err(refusal) =
        maknae_tool_run::run::main(args, std::path::Path::new(maknae_tool_run::trust::ETC));
    eprintln!("maknae-tool-run: refusing to start: {refusal}");
    ExitCode::FAILURE
}
