//! Where the kernel graph store lives (#488). The CLI and `maknaed` both name these
//! paths, so they live here rather than in `maknae-state`, which the CLI never links.

#[cfg(target_os = "macos")]
pub const STATE_DIR: &str = "/usr/local/var/db/maknae/state";
#[cfg(not(target_os = "macos"))]
pub const STATE_DIR: &str = "/var/lib/maknae";

pub const STORE_FILE: &str = "kernel.graph";
pub const MIRROR_FILE: &str = "bindings.mirror.yaml";
pub const MARKER_FILE: &str = "reseed.authorized";
pub const MARKER_MAX_BYTES: u64 = 4096;

pub const CONVERSATIONS_DIR: &str = "conversations";
pub const TASKS_DIR: &str = "tasks";
pub const BOARD_DIR: &str = "board";
pub const CONTROL_DIR: &str = "control";
