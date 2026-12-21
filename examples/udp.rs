//! UDP datagram request/reply example.
//!
//! Demonstrates:
//! - Binding a [`UdpServer`] to an ephemeral localhost port (`127.0.0.1:0`).
//! - Running a background worker thread with a cloned `Arc`-backed server handle.
//! - Sending a request and receiving a reply within a timeout using [`UdpClient::request_reply`].
//!
//! Run with:
//! ```bash
//! cargo run --example udp
//! ```

use std::thread;
use std::time::Duration;

use sockwrap::{UdpClient, UdpServer};

fn main() -> std::io::Result<()> {
    // 1) Bind the UDP server
    //
    // Binding to port `0` asks the OS to assign an available ephemeral port on loopback.
    // Query `local_addr()` afterward to discover the assigned address for clients.
    let server = UdpServer::bind("127.0.0.1:0")?;
    let server_addr = server.local_addr()?;
    println!("UDP server listening on {server_addr}");

    // 2) Spawn a background worker thread
    //
    // Cloning `UdpServer` is cheap (internally `Arc`-backed) and shares the same socket
    // and receive lock across threads.
    let server_worker = server.clone();
    let handle = thread::spawn(move || {
        // Reusable receive buffer; datagrams larger than this buffer are truncated by the OS.
        let mut buf = [0u8; 1024];

        // Wait for one incoming datagram and echo an acknowledgement back to the sender.
        if let Ok((n, peer)) = server_worker.recv_from(&mut buf) {
            println!(
                "[Server] Received {} bytes from {peer}: {}",
                n,
                String::from_utf8_lossy(&buf[..n])
            );

            // Reply directly to the peer's source IP and port.
            let _ = server_worker.reply(b"udp-ack", peer);
        }
    });

    // 3) Create an ephemeral UDP client and perform a request/reply exchange
    //
    // `bind_ephemeral()` binds to `0.0.0.0:0` so the OS picks a free local port.
    let client = UdpClient::bind_ephemeral()?;
    let mut reply_buf = [0u8; 1024];

    // `request_reply()` serializes the send+recv sequence, temporarily sets the socket
    // read timeout to 1 second, and restores the previous base timeout afterward.
    let (n, from) = client.request_reply(
        server_addr,
        b"Hello UDP",
        &mut reply_buf,
        Duration::from_secs(1),
    )?;
    println!(
        "[Client] Got reply from {from}: {}",
        String::from_utf8_lossy(&reply_buf[..n])
    );

    // 4) Wait for the server thread to finish cleanly
    handle.join().unwrap();
    Ok(())
}
