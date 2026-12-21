//! Asynchronous `postcard` and zero-copy `rkyv` example over Unix streams and UDP.
//!
//! Demonstrates:
//! - Sending and receiving typed `postcard` messages over [`AsyncUdpServer`] / [`AsyncUdpClient`].
//! - Sending `rkyv` frames over [`AsyncUnixStreamConn`] and borrowing `&Archived<T>` directly
//!   via [`AsyncUnixStreamConn::recv_rkyv_borrowed`] with an [`RkyvAlignedVec`] (zero-copy).
//! - Clean non-blocking socket cleanup via [`AsyncUnixStreamListener::close`].
//!
//! Run with:
//! ```bash
//! cargo run --example tokio_codecs --features "tokio postcard rkyv"
//! ```

use std::time::Duration;

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};
use sockwrap::codec::rkyv_codec::RkyvAlignedVec;
use sockwrap::{
    AsyncUdpClient, AsyncUdpServer, AsyncUnixStreamConn, AsyncUnixStreamListener,
    unique_tmp_socket_path,
};

#[derive(Debug, Serialize, Deserialize)]
struct UdpPing {
    seq: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct UdpPong {
    seq: u32,
    ok: bool,
}

#[derive(Debug, Archive, RkyvSerialize, RkyvDeserialize)]
struct Telemetry {
    node_id: u64,
    label: String,
}

#[tokio::main]
async fn main() -> sockwrap::Result<()> {
    // 1) Async UDP + postcard request/reply
    let udp_srv = AsyncUdpServer::bind("127.0.0.1:0").await?;
    let udp_addr = udp_srv.local_addr()?;

    let srv = udp_srv.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let (req, peer): (UdpPing, _) = srv.recv_postcard(&mut buf).await?;
        println!("[UDP Server] Received: {req:?} from {peer}");
        srv.reply_postcard(
            &UdpPong {
                seq: req.seq,
                ok: true,
            },
            peer,
        )
        .await?;
        Ok::<(), sockwrap::SockWrapError>(())
    });

    let udp_cli = AsyncUdpClient::bind_ephemeral().await?;
    let mut reply_buf = [0u8; 256];
    let (resp, _): (UdpPong, _) = udp_cli
        .request_reply_postcard(udp_addr, &UdpPing { seq: 42 }, &mut reply_buf, Duration::from_secs(1))
        .await?;
    println!("[UDP Client] Reply: {resp:?}");
    udp_task.await.unwrap()?;

    // 2) Async Unix Stream + zero-copy borrowed rkyv receive
    let uds_path = unique_tmp_socket_path("tokio_codecs_uds");
    let listener = AsyncUnixStreamListener::bind(&uds_path).await?;
    listener.set_mode(0o600).await?;

    let l = listener.clone();
    let uds_task = tokio::spawn(async move {
        let (conn, _) = l.accept().await?;
        let mut aligned = RkyvAlignedVec::new();
        let archived = conn.recv_rkyv_borrowed::<Telemetry>(&mut aligned).await?;
        println!(
            "[UDS Server] Zero-copy archived Telemetry: node_id={}, label={}",
            archived.node_id.to_native(),
            archived.label.as_str()
        );
        Ok::<(), sockwrap::SockWrapError>(())
    });

    let uds_cli = AsyncUnixStreamConn::connect(&uds_path).await?;
    uds_cli
        .send_rkyv(&Telemetry {
            node_id: 9001,
            label: "zero-copy-uds".into(),
        })
        .await?;
    uds_task.await.unwrap()?;

    listener.close().await?;
    Ok(())
}
