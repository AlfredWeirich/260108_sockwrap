//! Typed RPC over framed TCP using the optional `postcard` codec.
//!
//! Demonstrates:
//! - Defining compact `serde`-serializable request and response structs.
//! - Receiving and replying with typed messages on the server via `recv_postcard` / `send_postcard`.
//! - Performing a typed, timed request/reply on the client via `request_reply_postcard`.
//!
//! Run with:
//! ```bash
//! cargo run --example codec_postcard --features postcard
//! ```

use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sockwrap::{TcpStreamConn, TcpStreamListener};

/// Request message encoded with `postcard` (compact binary `serde` format).
#[derive(Debug, Serialize, Deserialize)]
struct Ping {
    seq: u32,
    note: String,
}

/// Response message returned by the server.
#[derive(Debug, Serialize, Deserialize)]
struct Pong {
    seq: u32,
    ok: bool,
}

fn main() -> sockwrap::Result<()> {
    // 1) Bind a framed TCP listener on an ephemeral localhost port
    //
    // Length-prefixed framing ensures each `postcard` message arrives as a complete frame.
    let listener = TcpStreamListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    // 2) Spawn a server thread that decodes `Ping` and replies with `Pong`
    let handle = thread::spawn(move || -> sockwrap::Result<()> {
        let (conn, _) = listener.accept()?;

        // Read one frame and deserialize it directly into `Ping`.
        let req: Ping = conn.recv_postcard()?;
        println!("[Server] Received: {req:?}");

        // Serialize `Pong` with `postcard` and send it back as a single frame.
        conn.send_postcard(&Pong {
            seq: req.seq,
            ok: true,
        })?;
        Ok(())
    });

    // 3) Connect as a client and perform a typed request/reply exchange
    let client = TcpStreamConn::connect(addr)?;
    let resp: Pong = client.request_reply_postcard(
        &Ping {
            seq: 1,
            note: "postcard over framed tcp".into(),
        },
        Duration::from_secs(1),
    )?;
    println!("[Client] Reply: {resp:?}");

    // 4) Join the server thread and propagate any errors
    handle.join().unwrap()?;
    Ok(())
}
