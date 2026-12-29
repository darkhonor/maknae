//! The programs a Maknae binary may execute, each at one absolute path (#327).

use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    SystemdCreds,
    Setfacl,
    Getfacl,
    Restorecon,
    ApparmorParser,
    Usermod,
    Dseditgroup,
    Sudo,
    Env,
    Id,
    Security,
    Codesign,
    Chmod,
    Ls,
    Systemctl,
    Launchctl,
    Stat,
    Nft,
    Pgrep,
    Podman,
    Cosign,
    MaknaeLaunch,
    SelinuxPorts,
    ConfineInContainer,
    Setpriv,
}

impl Program {
    pub const ALL: [Program; 25] = [
        Program::SystemdCreds,
        Program::Setfacl,
        Program::Getfacl,
        Program::Restorecon,
        Program::ApparmorParser,
        Program::Usermod,
        Program::Dseditgroup,
        Program::Sudo,
        Program::Env,
        Program::Id,
        Program::Security,
        Program::Codesign,
        Program::Chmod,
        Program::Ls,
        Program::Systemctl,
        Program::Launchctl,
        Program::Stat,
        Program::Nft,
        Program::Pgrep,
        Program::Podman,
        Program::Cosign,
        Program::MaknaeLaunch,
        Program::SelinuxPorts,
        Program::ConfineInContainer,
        Program::Setpriv,
    ];

    pub fn path(self) -> &'static Path {
        Path::new(match self {
            Program::SystemdCreds => "/usr/bin/systemd-creds",
            Program::Setfacl => "/usr/bin/setfacl",
            Program::Getfacl => "/usr/bin/getfacl",
            Program::Restorecon => "/usr/sbin/restorecon",
            Program::ApparmorParser => "/usr/sbin/apparmor_parser",
            Program::Usermod => "/usr/sbin/usermod",
            Program::Dseditgroup => "/usr/sbin/dseditgroup",
            Program::Sudo => "/usr/bin/sudo",
            Program::Env => "/usr/bin/env",
            Program::Id => "/usr/bin/id",
            Program::Security => "/usr/bin/security",
            Program::Codesign => "/usr/bin/codesign",
            Program::Chmod => "/bin/chmod",
            Program::Ls => "/bin/ls",
            Program::Systemctl => "/usr/bin/systemctl",
            Program::Launchctl => "/bin/launchctl",
            Program::Stat => "/usr/bin/stat",
            Program::Nft => "/usr/sbin/nft",
            Program::Pgrep => "/usr/bin/pgrep",
            Program::Podman => "/usr/bin/podman",
            Program::Cosign => "/usr/bin/cosign",
            Program::MaknaeLaunch => "/usr/bin/maknae-launch",
            Program::SelinuxPorts => "/usr/libexec/maknae/maknae-selinux-ports.sh",
            Program::ConfineInContainer => "/.maknae/maknae-confine",
            Program::Setpriv => "/usr/bin/setpriv",
        })
    }
}

impl std::fmt::Display for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.path().display().fmt(f)
    }
}

/// The one place a Maknae binary builds a process; `Command` does not search
/// `PATH` for a program named by absolute path.
pub fn command(program: Program) -> std::process::Command {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one trusted spawn point (#327)"
    )]
    let command = std::process::Command::new(program.path());
    command
}

/// The child `cmd` spawns has `fd` at descriptor 3, open across its exec.
#[cfg(target_os = "linux")]
pub fn pass_descriptor_3(cmd: &mut std::process::Command, fd: std::os::fd::OwnedFd) {
    maknae_sys::pass_as_descriptor_3(cmd, fd);
}

/// `command` with an emptied environment and exactly `env` set.
pub fn command_clean(program: Program, env: &[(&str, &std::ffi::OsStr)]) -> std::process::Command {
    let mut cmd = command(program);
    cmd.env_clear();
    cmd.envs(env.iter().copied());
    cmd
}

/// A regular file at the absolute `path`, followed through symlinks as exec follows them,
/// that this process's effective ids may execute.
pub fn executable(path: &Path) -> bool {
    use rustix::fs::{Access, AtFlags, FileType, CWD};
    path.is_absolute()
        && rustix::fs::stat(path)
            .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::RegularFile)
        && rustix::fs::accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS).is_ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    fn position(p: Program) -> usize {
        match p {
            Program::SystemdCreds => 0,
            Program::Setfacl => 1,
            Program::Getfacl => 2,
            Program::Restorecon => 3,
            Program::ApparmorParser => 4,
            Program::Usermod => 5,
            Program::Dseditgroup => 6,
            Program::Sudo => 7,
            Program::Env => 8,
            Program::Id => 9,
            Program::Security => 10,
            Program::Codesign => 11,
            Program::Chmod => 12,
            Program::Ls => 13,
            Program::Systemctl => 14,
            Program::Launchctl => 15,
            Program::Stat => 16,
            Program::Nft => 17,
            Program::Pgrep => 18,
            Program::Podman => 19,
            Program::Cosign => 20,
            Program::MaknaeLaunch => 21,
            Program::SelinuxPorts => 22,
            Program::ConfineInContainer => 23,
            Program::Setpriv => 24,
        }
    }

    /// A new variant does not compile until `position` names it, and then this
    /// fails until `ALL` lists it.
    #[test]
    fn all_lists_every_variant_once() {
        let mut seen = [false; Program::ALL.len()];
        for p in Program::ALL {
            assert_eq!(Program::ALL.get(position(p)), Some(&p), "{p:?}");
            seen[position(p)] = true;
        }
        assert!(seen.iter().all(|s| *s));
        assert_eq!(position(Program::Setpriv), Program::ALL.len() - 1);
    }

    #[test]
    fn nft_is_pinned_at_usr_sbin() {
        assert_eq!(Program::Nft.path(), Path::new("/usr/sbin/nft"));
    }

    #[test]
    fn a_program_displays_as_its_path() {
        for p in Program::ALL {
            assert_eq!(p.to_string(), p.path().to_str().unwrap(), "{p:?}");
        }
    }

    #[test]
    fn every_program_path_is_absolute() {
        for p in Program::ALL {
            assert!(p.path().is_absolute(), "{p:?}");
        }
    }

    #[test]
    fn command_runs_the_named_path_not_a_path_search() {
        for p in Program::ALL {
            assert_eq!(command(p).get_program(), p.path().as_os_str(), "{p:?}");
        }
    }

    fn table() -> Vec<(Program, &'static str)> {
        Program::ALL
            .into_iter()
            .map(|p| (p, p.path().to_str().unwrap()))
            .collect()
    }

    #[test]
    fn every_path_is_pinned() {
        assert_eq!(
            table(),
            vec![
                (Program::SystemdCreds, "/usr/bin/systemd-creds"),
                (Program::Setfacl, "/usr/bin/setfacl"),
                (Program::Getfacl, "/usr/bin/getfacl"),
                (Program::Restorecon, "/usr/sbin/restorecon"),
                (Program::ApparmorParser, "/usr/sbin/apparmor_parser"),
                (Program::Usermod, "/usr/sbin/usermod"),
                (Program::Dseditgroup, "/usr/sbin/dseditgroup"),
                (Program::Sudo, "/usr/bin/sudo"),
                (Program::Env, "/usr/bin/env"),
                (Program::Id, "/usr/bin/id"),
                (Program::Security, "/usr/bin/security"),
                (Program::Codesign, "/usr/bin/codesign"),
                (Program::Chmod, "/bin/chmod"),
                (Program::Ls, "/bin/ls"),
                (Program::Systemctl, "/usr/bin/systemctl"),
                (Program::Launchctl, "/bin/launchctl"),
                (Program::Stat, "/usr/bin/stat"),
                (Program::Nft, "/usr/sbin/nft"),
                (Program::Pgrep, "/usr/bin/pgrep"),
                (Program::Podman, "/usr/bin/podman"),
                (Program::Cosign, "/usr/bin/cosign"),
                (Program::MaknaeLaunch, "/usr/bin/maknae-launch"),
                (
                    Program::SelinuxPorts,
                    "/usr/libexec/maknae/maknae-selinux-ports.sh"
                ),
                (Program::ConfineInContainer, "/.maknae/maknae-confine"),
                (Program::Setpriv, "/usr/bin/setpriv"),
            ]
        );
    }

    #[test]
    fn the_runtime_programs_are_at_fixed_paths() {
        assert_eq!(Program::Podman.path(), Path::new("/usr/bin/podman"));
        assert_eq!(Program::Cosign.path(), Path::new("/usr/bin/cosign"));
        assert_eq!(
            Program::MaknaeLaunch.path(),
            Path::new("/usr/bin/maknae-launch")
        );
    }

    #[test]
    fn command_clean_passes_only_the_named_environment() {
        let value = std::ffi::OsStr::new("/run/maknae-launch/1001/launches/x/config");
        let cmd = command_clean(
            Program::Podman,
            &[("HOME", value), ("PATH", "/usr/bin:/usr/sbin".as_ref())],
        );
        assert_eq!(cmd.get_program(), Program::Podman.path().as_os_str());
        let envs: Vec<_> = cmd.get_envs().collect();
        assert_eq!(
            envs,
            vec![
                (std::ffi::OsStr::new("HOME"), Some(value)),
                (
                    std::ffi::OsStr::new("PATH"),
                    Some(std::ffi::OsStr::new("/usr/bin:/usr/sbin"))
                ),
            ]
        );
        let out = command_clean(Program::Env, &[("MAKNAE_ONLY", "sentinel-807".as_ref())])
            .output()
            .unwrap();
        assert_eq!(out.stdout, b"MAKNAE_ONLY=sentinel-807\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_passed_descriptor_is_the_programs_descriptor_3() {
        use std::io::Read;
        let (mut ours, theirs) = std::io::pipe().unwrap();
        let mut cmd = command(Program::Env);
        cmd.args(["/bin/sh", "-c", "printf sentinel-881-route >&3"]);
        pass_descriptor_3(&mut cmd, theirs.into());
        assert!(cmd.status().unwrap().success());
        drop(cmd);
        let mut got = String::new();
        ours.read_to_string(&mut got).unwrap();
        assert_eq!(got, "sentinel-881-route");
    }

    #[test]
    fn only_a_regular_file_this_process_may_execute_is_executable() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let file = |name: &str, mode: u32| {
            let p = d.path().join(name);
            std::fs::write(&p, b"").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        assert!(executable(&file("owner", 0o700)));
        let link = d.path().join("link");
        std::os::unix::fs::symlink(d.path().join("owner"), &link).unwrap();
        assert!(executable(&link));
        let other_only = file("other-only", 0o001);
        if !nix::unistd::geteuid().is_root() {
            assert!(!executable(&other_only), "an execute bit for another uid");
        }
        assert!(!executable(&file("plain", 0o644)));
        assert!(!executable(d.path()));
        assert!(!executable(&d.path().join("absent")));
        assert!(!executable(Path::new("owner")));
    }
}
