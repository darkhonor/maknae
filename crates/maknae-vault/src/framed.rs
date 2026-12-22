//! One length-prefixed frame read or written on a plane stream; the read buffer is zeroizing
//! from allocation (ADR-0026).
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len, Framed};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub async fn read_framed<T: Framed, R: AsyncRead + Unpin>(r: &mut R) -> io::Result<T> {
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    r.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(io::Error::other)
}

pub async fn write_framed<T: Framed, W: AsyncWrite + Unpin>(w: &mut W, v: &T) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    w.write_all(&frame).await?;
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::{EgressOrderReply, RevokeReply, EGRESS_ORDER_REPLY_MAX};

    #[tokio::test]
    async fn a_frame_written_is_the_frame_read_and_an_oversize_one_is_refused() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let sent = EgressOrderReply::Revoke(RevokeReply::AlreadyGone);
        write_framed(&mut a, &sent).await.unwrap();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_framed::<EgressOrderReply, _>(&mut b),
        );
        assert_eq!(read.await.expect("the frame was written").unwrap(), sent);

        let over = u32::try_from(EGRESS_ORDER_REPLY_MAX + 1)
            .unwrap()
            .to_be_bytes();
        a.write_all(&over).await.unwrap();
        assert!(read_framed::<EgressOrderReply, _>(&mut b).await.is_err());
        drop(a);
        assert!(read_framed::<EgressOrderReply, _>(&mut b).await.is_err());
    }
}
