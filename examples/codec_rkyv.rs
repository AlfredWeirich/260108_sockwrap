//! Typed RPC over framed TCP using the optional `rkyv` codec.
//!
//! Demonstrates:
//! - Deriving `rkyv::{Archive, Serialize, Deserialize}` on request/response structs.
//! - Sending and receiving validated `rkyv` messages over a framed TCP stream
//!   via `recv_rkyv`, `send_rkyv`, and `request_reply_rkyv`.
//! - Full `bytecheck` validation is performed automatically on every received message.
//!
//! Run with:
//! ```bash
//! cargo run --example codec_rkyv --features rkyv
//! ```

use std::thread;
use std::time::Duration;

use rkyv::{Archive, Deserialize, Serialize};
use sockwrap::{TcpStreamConn, TcpStreamListener};

/// Request message encoded with `rkyv`.
#[derive(Debug, Archive, Serialize, Deserialize)]
struct Ping {
    seq: u32,
    note: String,
}

/// Response message returned by the server.
#[derive(Debug, Archive, Serialize, Deserialize)]
struct Pong {
    seq: u32,
    ok: bool,
}

fn main() -> sockwrap::Result<()> {
    // 1) Bind a framed TCP listener on an ephemeral localhost port
    //
    // Length-prefixed framing delivers each archived `rkyv` payload as a single frame.
    let listener = TcpStreamListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    // 2) Spawn a server thread that validates & deserializes `Ping`, then replies with `Pong`
    let handle = thread::spawn(move || -> sockwrap::Result<()> {
        let (conn, _) = listener.accept()?;

        // `recv_rkyv()` copies the frame into an aligned buffer, runs `bytecheck`
        // validation, and deserializes `Ping` safely.
        let req: Ping = conn.recv_rkyv()?;
        println!("[Server] Received: {req:?}");

        // Serialize `Pong` into an aligned `rkyv` archive and send it as one frame.
        conn.send_rkyv(&Pong {
            seq: req.seq,
            ok: true,
        })?;
        Ok(())
    });

    // 3) Connect as a client and perform a typed `rkyv` request/reply exchange
    let client = TcpStreamConn::connect(addr)?;
    let resp: Pong = client.request_reply_rkyv(
        &Ping {
            seq: 7,
            note: "rkyv over framed tcp".into(),
        },
        Duration::from_secs(1),
    )?;
    println!("[Client] Reply: {resp:?}");

    // 4) Join the server thread and propagate any errors
    handle.join().unwrap()?;
    Ok(())
}
