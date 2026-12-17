#![cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) mod runner;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub fn file(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) {
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

pub fn dir(path: impl AsRef<Path>) {
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}
