//! What an accept error means for a listener: a connection's own failure is retried, exhausted
//! descriptors or buffers are waited out, and anything else ends the listener.
use std::io;
use std::time::Duration;

pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Debug, PartialEq, Eq)]
pub enum AcceptStep {
    Retry,
    BackOff,
    Fatal,
}

pub fn accept_step(e: &io::Error) -> AcceptStep {
    use rustix::io::Errno;
    let exhausted = [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM];
    if exhausted
        .iter()
        .any(|n| e.raw_os_error() == Some(n.raw_os_error()))
    {
        return AcceptStep::BackOff;
    }
    match e.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => AcceptStep::Retry,
        _ => AcceptStep::Fatal,
    }
}

/// One accept's result for the loop: the connection, nothing yet (after waiting out
/// [`ACCEPT_BACKOFF`] when the host is exhausted), or the error that ends the listener.
pub async fn accepted<T>(result: io::Result<T>) -> Result<Option<T>, io::Error> {
    match result {
        Ok(got) => Ok(Some(got)),
        Err(e) => match accept_step(&e) {
            AcceptStep::Retry => Ok(None),
            AcceptStep::BackOff => {
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                Ok(None)
            }
            AcceptStep::Fatal => Err(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::io::Errno;

    fn raw(e: Errno) -> io::Error {
        io::Error::from_raw_os_error(e.raw_os_error())
    }

    #[test]
    fn an_accept_error_retries_backs_off_or_ends_by_its_cause() {
        let cases = [
            (raw(Errno::CONNABORTED), AcceptStep::Retry),
            (raw(Errno::INTR), AcceptStep::Retry),
            (io::ErrorKind::Interrupted.into(), AcceptStep::Retry),
            (io::ErrorKind::ConnectionAborted.into(), AcceptStep::Retry),
            (raw(Errno::MFILE), AcceptStep::BackOff),
            (raw(Errno::NFILE), AcceptStep::BackOff),
            (raw(Errno::NOBUFS), AcceptStep::BackOff),
            (raw(Errno::NOMEM), AcceptStep::BackOff),
            (raw(Errno::BADF), AcceptStep::Fatal),
            (raw(Errno::INVAL), AcceptStep::Fatal),
            (io::Error::other("sentinel-874"), AcceptStep::Fatal),
        ];
        for (i, (e, want)) in cases.into_iter().enumerate() {
            assert_eq!(accept_step(&e), want, "case {i}");
        }
        assert_eq!(ACCEPT_BACKOFF, Duration::from_millis(100));
    }

    #[tokio::test(start_paused = true)]
    async fn an_exhausted_host_is_waited_out_and_only_a_fatal_error_ends_the_loop() {
        let start = tokio::time::Instant::now();
        assert_eq!(accepted(Ok(7)).await.unwrap(), Some(7));
        assert_eq!(
            accepted::<()>(Err(raw(Errno::CONNABORTED))).await.unwrap(),
            None
        );
        assert_eq!(start.elapsed(), Duration::ZERO, "a retry does not wait");
        for exhausted in [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM] {
            let before = tokio::time::Instant::now();
            assert_eq!(accepted::<()>(Err(raw(exhausted))).await.unwrap(), None);
            assert_eq!(before.elapsed(), ACCEPT_BACKOFF, "{exhausted:?}");
        }
        let fatal = accepted::<()>(Err(raw(Errno::BADF))).await.unwrap_err();
        assert_eq!(fatal.raw_os_error(), Some(Errno::BADF.raw_os_error()));
    }
}
