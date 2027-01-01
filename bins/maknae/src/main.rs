//! maknae — Maknae CLI, untrusted interaction plane (spec §3). Thin entrypoint:
//! all logic lives in `cli::run_cli` (T3 — arg parse + orchestration, no
//! decision logic of its own).
#![cfg_attr(not(test), deny(clippy::print_stderr))]

mod agent;
mod agent_session;
mod audit_readers;
mod board;
mod cli;
mod conversation_scope;
mod enroll;
mod first_start;
mod forge;
mod login;
mod policy_sync;
mod reseed;
mod screen;
mod session_screen;
mod stderr;
mod tasking;
mod tools;
mod tools_admin;
mod tty;

use crate::stderr::errln;
use std::process::ExitCode;

#[global_allocator]
static HEAP: maknae_sys::WipeOnFree = maknae_sys::WipeOnFree;

fn main() -> ExitCode {
    // FIRST, and specifically before the runtime is built (#318):
    // `remove_var` is only sound while the process is single-threaded, and
    // building the multi-threaded runtime below ends that. `sudo -E maknae
    // enroll` carries the operator's whole shell, so this is the CLI's
    // in-process half — there is no init-system half for a user-invoked
    // binary at all. The names, and the
    // ones deliberately kept (MAKNAE_CONFIG_DIR, HOME, SUDO_*, LANG, PATH),
    // are `maknae_vault::{SCRUBBED_ENV, NEVER_SCRUB_ENV}`.
    maknae_vault::scrub_with(|k| std::env::remove_var(k));
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(tty::block_prompt_signals)
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            errln!("maknae: cannot start runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(cli::run_cli());
    // A timed-out namespace syscall may still be running. Runtime teardown
    // must not wait forever for it; this does not imply cancellation or rollback.
    runtime.shutdown_timeout(std::time::Duration::ZERO);
    result
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]

    /// The scrub runs BEFORE the tokio runtime is built (#318) — not a
    /// stylistic preference: `std::env::remove_var` is only sound while the
    /// process is single-threaded, and `new_multi_thread().build()` ends that.
    /// It also precedes `cli::run_cli`, which is what reaches a Vault client.
    /// Pinned by source order because a T3 `main` is not behaviourally
    /// reachable; the assertion names the WHOLE call site, remover included.
    #[test]
    fn main_scrubs_the_environment_before_the_runtime_and_the_cli() {
        let src = include_str!("main.rs");
        let at = |needle: &str| {
            src.find(needle)
                .unwrap_or_else(|| panic!("{needle} not in main.rs"))
        };
        // Split so this literal is NOT itself findable in main.rs: the test
        // source is part of the file it scans, and a contiguous needle here
        // would match the TEST rather than the call site (observed while
        // writing this test — it failed on its own text).
        let scrub = at(concat!(
            "maknae_vault::scrub_with(|k| ",
            "std::env::remove_var(k))"
        ));
        // The FULL builder path, so a mention of the bare method name in a
        // comment cannot satisfy this (observed: the first version of this
        // test matched its own explanatory comment).
        let runtime = at("tokio::runtime::Builder::new_multi_thread");
        let cli = at("cli::run_cli()");
        assert!(
            scrub < runtime,
            "the scrub must precede the runtime build: remove_var needs a single-threaded process"
        );
        assert!(scrub < cli, "the scrub must precede any Vault client");
    }

    #[test]
    fn the_runtime_is_built_with_the_prompt_signal_hook() {
        let src = include_str!("main.rs");
        let builder = src
            .find("tokio::runtime::Builder::new_multi_thread")
            .unwrap();
        let hook = src
            .find(concat!(".on_thread_start(", "tty::block_prompt_signals)"))
            .expect("the runtime does not block the prompt signals on its threads");
        let build = builder + src[builder..].find(".build()").unwrap();
        assert!(
            builder < hook && hook < build,
            "the hook is outside the runtime builder"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_program_wipes_what_it_frees() {
        use std::hint::black_box;
        use std::os::unix::fs::FileExt;

        const CHILD_ENV: &str = "MAKNAE_TEST_WIPE_CHILD";
        const MARK: [u8; 8] = *b"wipe:pg\x04";
        if std::env::var_os(CHILD_ENV).is_some() {
            let mem = std::fs::File::open("/proc/self/mem").expect("open /proc/self/mem");
            let mut buf = Box::new([0u8; 4096]);
            let block = black_box(MARK.repeat(512));
            let addr = block.as_ptr() as u64;
            let hold = black_box(vec![1u8; 4096]);
            drop(block);
            mem.read_exact_at(&mut buf[..], addr)
                .expect("read the block's address");
            let marks = buf
                .as_chunks::<8>()
                .0
                .iter()
                .filter(|c| **c == MARK)
                .count();
            assert_eq!(marks, 0);
            drop(hold);
            return;
        }
        let name = concat!(module_path!(), "::the_program_wipes_what_it_frees");
        let name = name.split_once("::").map_or(name, |(_, rest)| rest);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "child failed: {stdout}");
        assert!(
            stdout.contains("1 passed"),
            "the child ran no test: {stdout}"
        );
    }
}
