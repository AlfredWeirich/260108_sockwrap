use std::thread;
use std::time::Duration;

use sockwrap::{UdpClient, UdpServer};

fn main() -> std::io::Result<()> {
    let server = UdpServer::bind("127.0.0.1:0")?;
    let server_addr = server.local_addr()?;
    println!("UDP server listening on {server_addr}");

    let server_worker = server.clone();
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 1024];
        if let Ok((n, peer)) = server_worker.recv_from(&mut buf) {
            println!(
                "[Server] Received {} bytes from {peer}: {}",
                n,
                String::from_utf8_lossy(&buf[..n])
            );
            let _ = server_worker.reply(b"udp-ack", peer);
        }
    });

    let client = UdpClient::bind_ephemeral()?;
    let mut reply_buf = [0u8; 1024];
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

    handle.join().unwrap();
    Ok(())
}
