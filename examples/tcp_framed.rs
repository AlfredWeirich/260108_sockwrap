//! Length-prefixed framed TCP stream example.
//!
//! Demonstrates:
//! - Binding a [`TcpStreamListener`] with a custom `max_frame_size` guard (1 MiB).
//! - Accepting a connection as a framed [`TcpStreamConn`].
//! - Exchanging discrete messages over a byte stream using `u32` big-endian length framing.
//! - Performing a timed [`TcpStreamConn::request_reply`] with `TCP_NODELAY` enabled.
//!
//! Run with:
//! ```bash
//! cargo run --example tcp_framed
//! ```

use std::thread;
use std::time::Duration;

use sockwrap::{TcpStreamConn, TcpStreamListener};

fn main() -> sockwrap::Result<()> {
    // 1) Bind a framed TCP listener on an ephemeral localhost port
    //
    // `with_max_frame_size()` sets an upper bound (here: 1 MiB) inherited by every
    // accepted connection to protect against oversized frames and OOM allocations.
    let listener = TcpStreamListener::bind("127.0.0.1:0")?.with_max_frame_size(1024 * 1024);
    let addr = listener.local_addr()?;
    println!("Framed TCP listener on {addr}");

    // 2) Spawn a server thread to accept one connection and handle a single frame
    let handle = thread::spawn(move || -> sockwrap::Result<()> {
        // `accept()` wraps the incoming `TcpStream` in a `TcpStreamConn` with framing enabled.
        let (conn, peer) = listener.accept()?;
        println!("[Server] Accepted connection from {peer}");

        // Read one complete length-prefixed frame (4-byte big-endian length + payload).
        let req = conn.recv_frame()?;
        println!("[Server] Frame: {}", String::from_utf8_lossy(&req));

        // Send a framed reply back to the client.
        conn.send_frame(b"framed-ack")?;
        Ok(())
    });

    // 3) Connect as a framed TCP client
    let client = TcpStreamConn::connect(addr)?;

    // Disable Nagle's algorithm (`TCP_NODELAY`) for lower latency on small RPC frames.
    client.set_nodelay(true)?;

    // Send a request frame and wait up to 1 second for the reply frame.
    // Internally, write and read locks prevent frame interleaving across cloned handles.
    let reply = client.request_reply(b"Hello framed TCP!", Duration::from_secs(1))?;
    println!("[Client] Reply: {}", String::from_utf8_lossy(&reply));

    // 4) Join the server thread and propagate any server-side error
    handle.join().unwrap()?;
    Ok(())
}
