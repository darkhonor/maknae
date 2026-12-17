//! The real `Exec`: each spec is spawned by `command_clean`, so the child gets exactly the
//! spec's environment. Standard error is never read.
use super::seam::{
    BoxFuture, Exec, ExecChild, ExecOutput, ExecSpec, Limited, MAX_LINE, MAX_STDOUT,
};
use super::target::{Proc, PAUSE_COMM};
use maknae_io::cgroup::CgroupOps;
use maknae_io::container::Reached;
use maknae_io::{StrategyPref, TargetRequired, Zeroizing};
use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct HostExec;

pub struct HostProc;

impl Proc for HostProc {
    fn reach(&self, pid: u32, path: &Path) -> io::Result<Reached> {
        maknae_io::container::reach(pid, path)
    }

    fn mount_devices(&self) -> io::Result<std::collections::BTreeSet<u64>> {
        maknae_io::container::mount_devices()
    }

    fn end_pause(&self, pid_file: &Path) -> io::Result<bool> {
        maknae_io::container::end_named(pid_file, PAUSE_COMM)
    }

    fn pause_alive(&self, pid_file: &Path) -> io::Result<bool> {
        maknae_io::container::names_live(pid_file, &[PAUSE_COMM])
    }

    fn adopt_named(
        &self,
        pid_file: &Path,
        comms: &[&str],
        into: &dyn CgroupOps,
    ) -> io::Result<bool> {
        maknae_io::container::adopt_named(pid_file, comms, |pid| into.adopt(pid))
    }
}

#[cfg(target_os = "linux")]
fn within(cmd: &mut std::process::Command, cgroup: &str) -> io::Result<()> {
    maknae_io::cgroup::spawn_within(cmd, cgroup)
}

#[cfg(not(target_os = "linux"))]
fn within(_: &mut std::process::Command, _: &str) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn command(spec: &ExecSpec) -> io::Result<tokio::process::Command> {
    let env: Vec<(&str, &OsStr)> = spec.env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let mut std = maknae_io::program::command_clean(spec.program, &env);
    if let Some(cgroup) = &spec.cgroup {
        within(&mut std, cgroup)?;
    }
    let mut cmd = tokio::process::Command::from(std);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    Ok(cmd)
}

fn stdin_bytes(spec: &ExecSpec) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(path) = &spec.stdin else {
        return Ok(None);
    };
    let owner_only = TargetRequired {
        owner: Some(maknae_io::effective_uid()),
        mode_mask: Some(0o077),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: None,
    };
    maknae_io::read_absolute(path, owner_only, StrategyPref::Auto)
        .map(|o| Some(o.value))
        .map_err(|e| io::Error::other(e.to_string()))
}

fn start(
    mut cmd: tokio::process::Command,
    stdin: Option<Zeroizing<Vec<u8>>>,
) -> io::Result<tokio::process::Child> {
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
        tokio::spawn(async move {
            let _ = pipe.write_all(&bytes).await;
        });
    }
    Ok(child)
}

struct HostChild(tokio::process::Child);

impl ExecChild for HostChild {
    fn wait(&mut self) -> BoxFuture<'_, io::Result<Option<i32>>> {
        Box::pin(async move { Ok(self.0.wait().await?.code()) })
    }

    fn kill(&mut self) -> io::Result<()> {
        self.0.start_kill()
    }

    fn line(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
        Box::pin(async move {
            let mut line = Vec::new();
            let Some(stdout) = self.0.stdout.as_mut() else {
                return Ok(line);
            };
            let mut byte = [0u8; 1];
            while line.len() < MAX_LINE && line.last() != Some(&b'\n') {
                match stdout.read(&mut byte).await? {
                    0 => break,
                    _ => line.push(byte[0]),
                }
            }
            Ok(line)
        })
    }

    fn pid(&self) -> Option<u32> {
        self.0.id()
    }
}

impl Exec for HostExec {
    fn output(&self, spec: ExecSpec, _: Limited) -> BoxFuture<'_, io::Result<ExecOutput>> {
        Box::pin(async move {
            let stdin = stdin_bytes(&spec)?;
            let mut cmd = command(&spec)?;
            cmd.stdout(Stdio::piped());
            let mut child = start(cmd, stdin)?;
            let mut stdout = Vec::new();
            if let Some(pipe) = child.stdout.take() {
                pipe.take(MAX_STDOUT as u64 + 1)
                    .read_to_end(&mut stdout)
                    .await?;
            }
            if stdout.len() > MAX_STDOUT {
                return Err(io::Error::from(io::ErrorKind::FileTooLarge));
            }
            Ok(ExecOutput {
                code: child.wait().await?.code(),
                stdout,
            })
        })
    }

    fn spawn(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
        let stdin = stdin_bytes(&spec)?;
        Ok(Box::new(HostChild(start(command(&spec)?, stdin)?)))
    }

    fn spawn_reporting(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
        let stdin = stdin_bytes(&spec)?;
        let mut cmd = command(&spec)?;
        cmd.stdout(Stdio::piped());
        Ok(Box::new(HostChild(start(cmd, stdin)?)))
    }

    fn spawn_reporting_from(
        &self,
        spec: ExecSpec,
        stdin: OwnedFd,
    ) -> io::Result<Box<dyn ExecChild>> {
        if spec.stdin.is_some() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut cmd = command(&spec)?;
        cmd.stdin(Stdio::from(stdin)).stdout(Stdio::piped());
        Ok(Box::new(HostChild(cmd.spawn()?)))
    }
}
