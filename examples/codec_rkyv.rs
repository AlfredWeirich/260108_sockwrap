use std::thread;
use std::time::Duration;

use rkyv::{Archive, Deserialize, Serialize};
use sockwrap::{TcpStreamConn, TcpStreamListener};

#[derive(Debug, Archive, Serialize, Deserialize)]
struct Ping {
    seq: u32,
    note: String,
}

#[derive(Debug, Archive, Serialize, Deserialize)]
struct Pong {
    seq: u32,
    ok: bool,
}

fn main() -> sockwrap::Result<()> {
    let listener = TcpStreamListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = thread::spawn(move || -> sockwrap::Result<()> {
        let (conn, _) = listener.accept()?;
        let req: Ping = conn.recv_rkyv()?;
        println!("[Server] Received: {req:?}");
        conn.send_rkyv(&Pong {
            seq: req.seq,
            ok: true,
        })?;
        Ok(())
    });

    let client = TcpStreamConn::connect(addr)?;
    let resp: Pong = client.request_reply_rkyv(
        &Ping {
            seq: 7,
            note: "rkyv over framed tcp".into(),
        },
        Duration::from_secs(1),
    )?;
    println!("[Client] Reply: {resp:?}");

    handle.join().unwrap()?;
    Ok(())
}
