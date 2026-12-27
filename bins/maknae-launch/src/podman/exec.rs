//! The real `Exec`: each spec is spawned by `command_clean`, so the child gets exactly the
//! spec's environment.
use super::seam::{
    BoxFuture, Exec, ExecChild, ExecOutput, ExecSpec, Limited, Pipe, MAX_LINE, MAX_STDOUT,
    STDERR_TAIL,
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

    fn holds_at_3(&self, pid: u32, pipe: std::os::fd::BorrowedFd<'_>) -> io::Result<bool> {
        maknae_io::container::holds_at_3(pid, pipe)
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

    fn pipes(&mut self) -> Option<(Pipe, Pipe)> {
        self.0.stderr.as_ref()?;
        let stdout = self.0.stdout.take()?;
        let stderr = self.0.stderr.take()?;
        Some((Box::new(stdout), Box::new(stderr)))
    }
}

const DRAIN_CHUNK: usize = 8192;

/// Keeps the first `keep` bytes and reads on to the end; the count is everything read.
async fn head(
    mut pipe: impl tokio::io::AsyncRead + Unpin,
    keep: usize,
) -> io::Result<(Vec<u8>, usize)> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; DRAIN_CHUNK];
    let mut total = 0;
    loop {
        let n = pipe.read(&mut chunk).await?;
        if n == 0 {
            return Ok((kept, total));
        }
        total += n;
        let room = keep.saturating_sub(kept.len()).min(n);
        kept.extend_from_slice(&chunk[..room]);
    }
}

/// Both pipes read at once, each to its own end whatever the other does.
async fn both(
    out: impl tokio::io::AsyncRead + Unpin,
    err: impl tokio::io::AsyncRead + Unpin,
) -> io::Result<((Vec<u8>, usize), Vec<u8>)> {
    let (out, err) = tokio::join!(head(out, MAX_STDOUT), tail(err, STDERR_TAIL));
    Ok((out?, err?))
}

/// Reads to the end and keeps the last `keep` bytes.
async fn tail(mut pipe: impl tokio::io::AsyncRead + Unpin, keep: usize) -> io::Result<Vec<u8>> {
    let mut kept = Vec::with_capacity(keep + DRAIN_CHUNK);
    let mut chunk = [0u8; DRAIN_CHUNK];
    loop {
        let n = pipe.read(&mut chunk).await?;
        if n == 0 {
            return Ok(kept);
        }
        kept.extend_from_slice(&chunk[..n]);
        let over = kept.len().saturating_sub(keep);
        kept.drain(..over);
    }
}

/// Runs `spec`, with `pass` as its descriptor 3 when given; the descriptor is closed here
/// once the child has started.
async fn output_of(spec: ExecSpec, pass: Option<OwnedFd>) -> io::Result<ExecOutput> {
    let stdin = stdin_bytes(&spec)?;
    let mut cmd = command(&spec)?;
    if let Some(pass) = pass {
        maknae_io::program::pass_descriptor_3(cmd.as_std_mut(), pass);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = start(cmd, stdin)?;
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(io::ErrorKind::BrokenPipe.into());
    };
    let ((stdout, printed), stderr) = both(out, err).await?;
    let code = child.wait().await?.code();
    if printed > MAX_STDOUT {
        return Err(io::Error::from(io::ErrorKind::FileTooLarge));
    }
    Ok(ExecOutput {
        code,
        stdout,
        stderr,
    })
}

impl Exec for HostExec {
    fn output(&self, spec: ExecSpec, _: Limited) -> BoxFuture<'_, io::Result<ExecOutput>> {
        Box::pin(output_of(spec, None))
    }

    fn output_passing(
        &self,
        spec: ExecSpec,
        pass: OwnedFd,
        _: Limited,
    ) -> BoxFuture<'_, io::Result<ExecOutput>> {
        Box::pin(output_of(spec, Some(pass)))
    }

    fn spawn(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
        let stdin = stdin_bytes(&spec)?;
        let mut cmd = command(&spec)?;
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        Ok(Box::new(HostChild(start(cmd, stdin)?)))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::podman::seam::{output_within, Bounded};
    use maknae_io::program::Program;
    use std::time::Duration;

    fn shell(script: &str) -> ExecSpec {
        ExecSpec {
            program: Program::Env,
            args: vec!["/bin/sh".into(), "-c".into(), script.into()],
            env: Vec::new(),
            stdin: None,
            cgroup: None,
        }
    }

    #[tokio::test]
    async fn a_podman_step_that_floods_stderr_does_not_deadlock() {
        let flood =
            "head -c 4194304 /dev/zero >&2; printf 'Error: sentinel-831 last line' >&2; echo out";
        let out = output_within(&HostExec, shell(flood), Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(out.code, Some(0));
        assert_eq!(out.stdout, b"out\n");
        assert_eq!(out.stderr.len(), STDERR_TAIL);
        assert!(out.stderr.ends_with(b"Error: sentinel-831 last line"));
    }

    #[tokio::test]
    async fn a_value_the_stderr_cut_would_tear_is_screened_before_its_tail_is_reported() {
        use maknae_io::credential::{CredentialSlot, LaunchCredentials};
        use maknae_io::MaknaeSecretBytes;
        use maknae_proto::component::REPORT_TEXT_MAX;
        let mut credentials = LaunchCredentials::new([8; 16]);
        MaknaeSecretBytes::new(Zeroizing::new(b"sentinel-881-exec-value".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut credentials, CredentialSlot::env_var("T").unwrap())
            .unwrap();
        let filter = credentials.value_filter().unwrap();
        let script = format!(
            "head -c 200000 /dev/zero | tr '\\0' b >&2; printf sentinel-881-exec-value >&2; head -c {} /dev/zero | tr '\\0' y >&2",
            REPORT_TEXT_MAX - 4
        );
        let out = output_within(&HostExec, shell(&script), Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(out.stderr.len(), STDERR_TAIL);
        let said = maknae_proto::component::ReportText::from_tail(
            crate::podman::seam::screened(&filter, &out.stderr).as_bytes(),
        );
        assert_eq!(
            said.as_str(),
            format!("ted>{}", "y".repeat(REPORT_TEXT_MAX - 4))
        );
    }

    #[tokio::test]
    async fn stdout_past_its_cap_is_drained_then_refused() {
        let flood = "head -c 2097152 /dev/zero; printf 'sentinel-831-err' >&2; exit 3";
        let at = std::time::Instant::now();
        let refused = output_within(&HostExec, shell(flood), Duration::from_secs(30)).await;
        assert!(matches!(refused, Err(Bounded::TooLarge)), "{refused:?}");
        assert!(at.elapsed() < Duration::from_secs(30));
        let short = output_within(
            &HostExec,
            shell("printf ok; printf e >&2; exit 4"),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        assert_eq!(
            (short.code, short.stdout, short.stderr),
            (Some(4), b"ok".to_vec(), b"e".to_vec())
        );
    }

    struct Failing;

    impl tokio::io::AsyncRead for Failing {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::Error::other("sentinel-831-read")))
        }
    }

    #[tokio::test]
    async fn a_failed_read_on_one_pipe_still_drains_the_other_to_its_end() {
        use tokio::io::AsyncWriteExt;
        for stdout_fails in [true, false] {
            let (reader, mut writer) = tokio::io::duplex(1024);
            let writing = tokio::spawn(async move { writer.write_all(&vec![b'e'; 1 << 20]).await });
            let read = match stdout_fails {
                true => both(Failing, reader).await.map(drop),
                false => both(reader, Failing).await.map(drop),
            };
            assert_eq!(read.unwrap_err().to_string(), "sentinel-831-read");
            writing
                .await
                .unwrap()
                .expect("the other pipe was read to its end");
        }
    }

    #[tokio::test]
    async fn a_passing_run_gives_the_child_descriptor_3_and_keeps_no_copy() {
        use crate::podman::seam::output_passing_within;
        let (read, write) = maknae_io::placement::status_pipe().unwrap();
        let out = output_passing_within(
            &HostExec,
            shell("printf S >&3; printf ok"),
            write,
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        assert_eq!((out.code, out.stdout), (Some(0), b"ok".to_vec()));
        let mut read = std::fs::File::from(read);
        let mut held = Vec::new();
        std::io::Read::read_to_end(&mut read, &mut held).unwrap();
        assert_eq!(held, b"S");
        let plain = output_within(&HostExec, shell("printf x >&3"), Duration::from_secs(30))
            .await
            .unwrap();
        assert_ne!(plain.code, Some(0), "{plain:?}");
    }

    #[tokio::test]
    async fn a_spawned_child_gives_both_pipes_once() {
        let mut child = HostExec
            .spawn(shell(
                "printf sentinel-767-out; printf sentinel-767-err >&2",
            ))
            .unwrap();
        let (mut out, mut err) = child.pipes().unwrap();
        assert!(child.pipes().is_none());
        let (mut o, mut e) = (Vec::new(), Vec::new());
        out.read_to_end(&mut o).await.unwrap();
        err.read_to_end(&mut e).await.unwrap();
        assert_eq!(
            (o.as_slice(), e.as_slice()),
            (&b"sentinel-767-out"[..], &b"sentinel-767-err"[..])
        );
        assert_eq!(child.wait().await.unwrap(), Some(0));
        let mut reporting = HostExec.spawn_reporting(shell("echo ready")).unwrap();
        assert!(reporting.pipes().is_none());
        assert_eq!(reporting.line().await.unwrap(), b"ready\n");
    }
}
