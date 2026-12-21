//! Asynchronous `tokio`-based socket wrappers (opt-in via the `tokio` Cargo feature).
//!
//! All async stream and datagram operations are designed for **cancel-safety** (`tokio::select!`)
//! using persistent [`bytes::BytesMut`] read buffers and zero-copy [`bytes::Bytes`] frames,
//! without holding synchronous locks across `.await` points.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

pub mod datagram;
pub mod stream;

pub use datagram::{
    AsyncUdpClient, AsyncUdpServer, AsyncUnixClientBound, AsyncUnixClientUnbound, AsyncUnixServer,
};
pub use stream::{
    AsyncFrameReader, AsyncFrameWriter, AsyncTcpReadHalf, AsyncTcpStreamConn,
    AsyncTcpStreamListener, AsyncTcpWriteHalf, AsyncUnixReadHalf, AsyncUnixStreamConn,
    AsyncUnixStreamListener, AsyncUnixWriteHalf,
};

/// Biased cancellation combinator that polls `cancel` first and resolves to `Ok(None)`
/// as soon as `cancel` completes, without requiring `tokio/macros` or `tokio-util`.
pub(crate) async fn select_cancel<C, W, T, E>(
    cancel: C,
    work: W,
) -> std::result::Result<Option<T>, E>
where
    C: Future,
    W: Future<Output = std::result::Result<T, E>>,
{
    let mut cancel = pin!(cancel);
    let mut work = pin!(work);

    poll_fn(|cx| {
        if cancel.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(None));
        }
        match work.as_mut().poll(cx) {
            Poll::Ready(Ok(val)) => Poll::Ready(Ok(Some(val))),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}
