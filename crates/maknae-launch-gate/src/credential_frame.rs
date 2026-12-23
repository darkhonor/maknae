//! The credential frame on an async stream (#874): a big-endian `u32` length, then the frame
//! `LaunchCredentials::encode` builds, read into one zeroizing buffer sized from that length.
use maknae_io::credential::{LaunchCredentials, MAX_FRAME};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub async fn write_credentials<W: AsyncWrite + Unpin>(
    w: &mut W,
    credentials: &LaunchCredentials,
) -> io::Result<()> {
    let body = credentials.encode();
    let len = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_FRAME)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "credential frame over its cap")
        })?;
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + body.len()));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame).await
}

/// Core dumps are denied before the first byte is read.
pub async fn read_credentials<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<LaunchCredentials> {
    maknae_io::deny_core_dumps()?;
    let body = read_body(r).await?;
    LaunchCredentials::decode(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))
}

async fn read_body<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "credential frame over its cap",
        ));
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body).await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_io::credential::CredentialSlot;
    use maknae_io::MaknaeSecretBytes;

    const PULL: &[u8] = b"0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd08740001";

    fn sample() -> LaunchCredentials {
        let mut lc = LaunchCredentials::new([0x74; 16]);
        MaknaeSecretBytes::new(Zeroizing::new(b"sentinel-874-token".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut lc, CredentialSlot::env_var("GH_TOKEN").unwrap())
            .unwrap();
        MaknaeSecretBytes::new(Zeroizing::new(PULL.to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_as_pull_identity(&mut lc);
        lc
    }

    #[tokio::test]
    async fn credentials_roundtrip_async_and_the_buffer_is_zeroizing_and_bounded() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        write_credentials(&mut a, &sample()).await.unwrap();
        drop(a);
        let back = read_credentials(&mut b).await.unwrap();
        assert_eq!(back.invocation(), [0x74; 16]);
        assert_eq!(back.pull_identity(), Some(PULL));
        assert_eq!(back.slots().count(), 1);
        assert_eq!(*back.encode(), *sample().encode());

        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        write_credentials(&mut a, &sample()).await.unwrap();
        drop(a);
        let body: Zeroizing<Vec<u8>> = read_body(&mut b).await.unwrap();
        assert_eq!(body.capacity(), body.len());
        assert_eq!(*body, *sample().encode());

        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
            .await
            .unwrap();
        drop(a);
        let refused = read_credentials(&mut b).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        assert!(refused.to_string().contains("over its cap"), "{refused}");

        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(MAX_FRAME as u32).to_be_bytes())
            .await
            .unwrap();
        drop(a);
        let short = read_credentials(&mut b).await.unwrap_err();
        assert_eq!(short.kind(), io::ErrorKind::UnexpectedEof);

        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&3u32.to_be_bytes()).await.unwrap();
        a.write_all(b"MKL").await.unwrap();
        let bad = read_credentials(&mut b).await.unwrap_err();
        assert_eq!(bad.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_stream_that_ends_inside_the_length_prefix_is_refused() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 0]).await.unwrap();
        drop(a);
        let short = read_credentials(&mut b).await.unwrap_err();
        assert_eq!(short.kind(), io::ErrorKind::UnexpectedEof);
    }
}
