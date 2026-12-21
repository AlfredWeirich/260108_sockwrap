//! Fire-and-forget Unix Domain datagram example with an unbound (anonymous) client.
//!
//! Demonstrates:
//! - Binding a [`Server`] at a unique temporary pathname with automatic RAII cleanup.
//! - Sending one-way log messages from [`ClientUnbound`] without creating a client socket file.
//! - Observing `server.reply(...)` returning `Ok(false)` for anonymous peers.
//!
//! Run with:
//! ```bash
//! cargo run --example unbound
//! ```

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

use sockwrap::{ClientUnbound, Server, unique_tmp_socket_path};

fn main() -> std::io::Result<()> {
    // Generate a unique, filesystem-based socket path under the system temp directory.
    //
    // The server will bind to this path so clients know where to send datagrams.
    // The path is unique per process (PID) and per call (monotonic counter).
    let server_path = unique_tmp_socket_path("logger");
    println!("socket path = {:?}", server_path);

    // Bind the server to the pathname socket.
    //
    // This creates a socket file at `server_path`. By default, the wrapper removes
    // the file when the last server handle drops (best-effort cleanup).
    let server = Server::bind(&server_path)?;

    // Set a read timeout so the server thread can periodically wake up and check the stop flag.
    //
    // Without this, `recv_from()` would block indefinitely and the thread could not
    // shut down gracefully (which can prevent predictable cleanup).
    server.set_read_timeout(Some(Duration::from_millis(200)))?;

    // Shared stop signal for graceful shutdown.
    //
    // The worker thread polls this flag; the main thread sets it to true when done.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = stop.clone();

    println!("--- Log Server listening at {:?} ---", server_path);

    // Clone the server handle for the worker thread.
    //
    // Internally this is an `Arc` to shared state, so cloning is cheap and safe.
    let server_worker = server.clone();
    let handle = thread::spawn(move || {
        // Reusable receive buffer for incoming datagrams.
        let mut buf = [0u8; 1024];

        // Main receive loop: keep receiving while stop flag is false.
        //
        // The read timeout ensures we periodically exit the blocking receive path,
        // enabling responsive shutdown.
        while !stop_worker.load(Ordering::Relaxed) {
            match server_worker.recv_from(&mut buf) {
                Ok((size, peer)) => {
                    // Datagram semantics: `size` corresponds to exactly one received datagram.
                    let msg = String::from_utf8_lossy(&buf[..size]);

                    // Determine a printable sender identity.
                    //
                    // With an unbound client, the peer address is anonymous (no pathname),
                    // so we label it accordingly.
                    let sender_name = peer
                        .as_pathname()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|| "Anonymous/Unbound".to_string());

                    println!("[Server] Received from {}: '{}'", sender_name, msg);

                    // Attempt to reply.
                    //
                    // This will return `Ok(false)` for unbound clients because they have
                    // no pathname to send a reply to (they are anonymous).
                    if let Ok(false) = server_worker.reply(b"Ack", &peer) {
                        println!("[Server] Could not reply (peer is anonymous)");
                    }
                }

                // Expected: timeout/would-block occurs regularly to allow stop checks.
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    // Timeout: allows stop flag polling; continue looping.
                }

                // Unexpected errors are logged; the loop continues.
                // (If you prefer, you could `break` here to stop on errors.)
                Err(e) => eprintln!("[Server] Error: {}", e),
            }
        }

        println!("[Server] Stopping server thread.");
        // When the thread returns, `server_worker` is dropped.
        // If this was the last handle, the wrapper's Drop will unlink the socket file.
    });

    // Small delay to reduce race conditions between server startup and first client sends.
    // In production, prefer an explicit readiness signal instead of sleeping.
    thread::sleep(Duration::from_millis(100));

    // Create an unbound (send-only) client.
    //
    // Unbound clients do NOT create a filesystem socket file and cannot receive replies.
    // This is ideal for fire-and-forget logging and telemetry.
    let client = ClientUnbound::new()?;

    // Send a few log messages to the server's known pathname.
    for i in 1..=3 {
        let msg = format!("Log entry #{}", i);
        println!("[Client] Sending: {}", msg);

        client.send_to(msg.as_bytes(), &server_path)?;

        thread::sleep(Duration::from_millis(50));
    }

    // Initiate a clean shutdown:
    // - set stop flag so the worker loop exits
    // - join the worker thread to ensure it drops its server handle
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();

    // After joining, only `server` (in main) may still hold a handle.
    // When `main` returns, `server` drops and the socket file is unlinked (best-effort),
    // unless `persist()` was called.
    println!("--- Done (clean shutdown) ---");
    Ok(())
}
