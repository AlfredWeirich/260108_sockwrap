use std::thread;
use std::time::Duration;

use sockwrap::{TcpStreamConn, TcpStreamListener};

fn main() -> sockwrap::Result<()> {
    let listener = TcpStreamListener::bind("127.0.0.1:0")?.with_max_frame_size(1024 * 1024);
    let addr = listener.local_addr()?;
    println!("Framed TCP listener on {addr}");

    let handle = thread::spawn(move || -> sockwrap::Result<()> {
        let (conn, peer) = listener.accept()?;
        println!("[Server] Accepted connection from {peer}");
        let req = conn.recv_frame()?;
        println!("[Server] Frame: {}", String::from_utf8_lossy(&req));
        conn.send_frame(b"framed-ack")?;
        Ok(())
    });

    let client = TcpStreamConn::connect(addr)?;
    client.set_nodelay(true)?;
    let reply = client.request_reply(b"Hello framed TCP!", Duration::from_secs(1))?;
    println!("[Client] Reply: {}", String::from_utf8_lossy(&reply));

    handle.join().unwrap()?;
    Ok(())
}
