//! Unix Domain datagram request/reply example with a bound client.
//!
//! Demonstrates:
//! - Binding a [`Server`] to a unique temporary Unix domain socket path with RAII cleanup.
//! - Running a background worker thread with a read timeout for graceful shutdown.
//! - Creating a bound client via [`ClientBound::bind_tmp`] and calling [`ClientBound::request_reply`].
//!
//! Run with:
//! ```bash
//! cargo run --example bound
//! ```

use sockwrap::{ClientBound, Server, unique_tmp_socket_path};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

fn main() -> std::io::Result<()> {
    // 1) Server
    //
    // Bind a Unix Domain Datagram server to a unique temp pathname so running this
    // example never leaves stale files behind in `/tmp`.
    // For a long-lived service at a fixed path, call `server.persist()` to keep the
    // socket file on disk when the last handle drops.
    let server_path = unique_tmp_socket_path("bound_srv");
    let server = Server::bind(&server_path)?;
    println!("Server path: {}", server.path().display());

    // Set a read timeout so the worker thread does not block forever in `recv_from()`.
    //
    // This is critical for graceful shutdown: the thread wakes up periodically, checks the
    // stop flag, and can exit cleanly (ensuring destructors run predictably).
    server.set_read_timeout(Some(Duration::from_millis(200)))?;

    // Stop signal shared between threads.
    //
    // The worker thread polls this flag; the main thread sets it to true during shutdown.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = stop.clone();

    // 2) Worker thread
    //
    // Clone the server handle so the socket can be used in a background thread.
    // Internally this is an `Arc`, so cloning is cheap and shares the same socket state.
    let server_worker = server.clone();
    let handle = std::thread::spawn(move || {
        // Receive buffer for incoming datagrams.
        let mut buf = [0u8; 1024];

        // Main receive loop: keep receiving while `stop` is false.
        //
        // We rely on the read timeout (above) to periodically break out of a blocking receive
        // so we can observe the stop flag.
        while !stop_worker.load(Ordering::Relaxed) {
            match server_worker.recv_from(&mut buf) {
                Ok((size, addr)) => {
                    // Print the received message. Datagram boundaries are preserved, so `size`
                    // corresponds to exactly one received datagram.
                    println!(
                        "Worker received {} bytes: {}",
                        size,
                        String::from_utf8_lossy(&buf[..size])
                    );

                    // Attempt to reply to the sender.
                    //
                    // This only succeeds if the sender has a pathname (i.e., is a bound client).
                    // Unbound clients have an anonymous address and cannot be replied to.
                    let _ = server_worker.reply_if_pathname(b"ack", &addr);
                }

                // Expected case: timeout occurs regularly so we can re-check the stop flag.
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    // No datagram arrived within the timeout window.
                    // Loop continues, giving us a chance to observe stop_worker.
                }

                // Any other error is unexpected; exit the worker loop.
                Err(e) => {
                    eprintln!("Worker error: {e}");
                    break;
                }
            }
        }

        // When the thread exits, `server_worker` is dropped here.
        // If the server was not persisted and this was the last strong reference,
        // the socket file would be unlinked by the wrapper's Drop implementation.
    });

    // 3) Client
    //
    // Create a bound client at a unique temp pathname. A bound client has its own socket file,
    // allowing the server to reply to it by pathname (request/reply).
    let client = ClientBound::bind_tmp("cli")?;
    println!("Client path: {}", client.path().display());

    // Buffer to receive a reply datagram.
    let mut buf = [0u8; 1024];

    // Send a request datagram to the server and wait for a reply, up to 1 second.
    //
    // Internally, `request_reply`:
    // - serializes the send/recv sequence to avoid concurrent receives stealing replies
    // - temporarily sets the socket read timeout to `Duration::from_secs(1)`
    // - restores the previous base timeout afterward
    match client.request_reply(server.path(), b"Hello", &mut buf, Duration::from_secs(1)) {
        Ok((n, _)) => println!(
            "Client got reply: {:?}: {}",
            &buf[..n],
            String::from_utf8_lossy(&buf[..n])
        ),
        Err(e) => eprintln!("Failed or timed out: {}", e),
    }

    // Explicitly drop the client before process termination.
    //
    // This makes cleanup deterministic: the bound client socket file will be unlinked
    // immediately (best-effort) rather than relying on end-of-process teardown behavior.
    drop(client);

    // 4) Graceful shutdown
    //
    // Signal the worker thread to stop and then join it so the process does not exit
    // while the thread still owns resources.
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();

    Ok(())
}
