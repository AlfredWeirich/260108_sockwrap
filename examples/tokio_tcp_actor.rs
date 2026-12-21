//! Asynchronous framed TCP actor-style pipeline example (`tokio` feature).
//!
//! Demonstrates:
//! - Binding an [`AsyncTcpStreamListener`] on an ephemeral localhost port.
//! - Accepting connections with graceful shutdown via [`AsyncTcpStreamListener::accept_until`]
//!   and a `tokio::sync::watch` signal (same pattern used by `otp-actor`, no `tokio-util` needed).
//! - Splitting a connection into lock-free `(AsyncTcpReadHalf, AsyncTcpWriteHalf)` via `into_split()`.
//! - Pumping frames through a bounded `tokio::sync::mpsc::channel` for OOM-safe backpressure.
//!
//! Run with:
//! ```bash
//! cargo run --example tokio_tcp_actor --features tokio
//! ```

use std::time::Duration;

use bytes::Bytes;
use sockwrap::{AsyncTcpStreamConn, AsyncTcpStreamListener};
use tokio::sync::{mpsc, watch};

#[tokio::main]
async fn main() -> sockwrap::Result<()> {
    // 1) Shared graceful-shutdown signal (`watch::channel` requires zero extra crates)
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // 2) Bind an async framed TCP listener
    let listener = AsyncTcpStreamListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    println!("[Server] Listening on {addr}");

    // 3) Spawn an accept loop that exits cleanly when `shutdown_rx` becomes `true`
    let server_task = tokio::spawn(async move {
        while let Some((conn, peer)) = listener
            .accept_until(shutdown_rx.wait_for(|&s| s))
            .await?
        {
            println!("[Server] Accepted {peer}");
            let mut conn_shutdown = shutdown_rx.clone();

            // Split into lock-free reader & writer halves for an actor-style task pair
            let (mut reader, mut writer) = conn.into_split()?;
            let (tx, mut rx) = mpsc::channel::<Bytes>(64); // Bounded channel prevents OOM

            // Writer task: drains bounded outbound queue until closed or cancelled
            let writer_task = tokio::spawn(async move {
                while let Some(frame) = rx.recv().await {
                    if writer.send_frame(&frame).await.is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown().await;
            });

            // Reader task: cancel-safe `recv_frame_until` echoes frames into the bounded channel
            while let Some(frame) = reader
                .recv_frame_until(conn_shutdown.wait_for(|&s| s))
                .await?
            {
                println!("[Server] Echoing: {}", String::from_utf8_lossy(&frame));
                if tx.send(frame).await.is_err() {
                    break;
                }
            }

            drop(tx);
            let _ = writer_task.await;
        }
        println!("[Server] Shut down cleanly.");
        Ok::<(), sockwrap::SockWrapError>(())
    });

    // 4) Connect an async client and perform a timed request/reply exchange
    let client = AsyncTcpStreamConn::connect(addr).await?;
    client.set_nodelay(true).await?;

    for i in 1..=3 {
        let req = format!("async frame #{i}");
        let reply = client
            .request_reply(req.as_bytes(), Duration::from_secs(1))
            .await?;
        println!("[Client] Reply: {}", String::from_utf8_lossy(&reply));
    }

    // 5) Trigger graceful shutdown and wait for the server task to finish
    let _ = shutdown_tx.send(true);
    drop(client);
    server_task.await.unwrap()?;
    Ok(())
}
