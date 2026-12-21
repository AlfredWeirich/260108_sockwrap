# sockwrap

An ergonomic, thread-safe Rust wrapper around standard-library **Unix Domain** and **IP**
sockets on Unix-like operating systems (Linux, macOS, BSD).

`sockwrap` supports both **datagram** sockets (`UnixDatagram`, `UdpSocket`) and
**length-prefixed framed stream** sockets (`UnixStream`, `TcpStream`), with opt-in binary
serialization via `postcard` and `rkyv`.

> **Async / Tokio Support:** Enable `--features tokio` for cancel-safe asynchronous framed TCP & Unix streams (`AsyncTcpStreamListener`, `AsyncTcpStreamConn`, `AsyncUnixStreamListener`, `AsyncUnixStreamConn`, lock-free `into_split()`, `*_until` graceful shutdown) and asynchronous UDP & Unix datagrams (`AsyncUdpServer`, `AsyncUdpClient`, `AsyncUnixServer`, `AsyncUnixClientBound`, `AsyncUnixClientUnbound`) with full `postcard`/`rkyv` codec support. Enable `--features tracing` for optional `tracing` span instrumentation.

## Features

- **Unix Domain Datagrams** (`UnixServer` / `Server`, `UnixClientBound` / `ClientBound`, `UnixClientUnbound` / `ClientUnbound`)
- **UDP Datagrams** (`UdpServer`, `UdpClient`) for IPv4 & IPv6
- **Framed Unix & TCP Streams** (`UnixStreamListener`, `UnixStreamConn`, `TcpStreamListener`, `TcpStreamConn`) with `u32` big-endian length-prefix framing and configurable `max_frame_size` (default: 4 MiB)
- **RAII Socket Cleanup:** bound Unix socket files are unlinked automatically on drop unless `persist()` is called
- **Safe Stale-Socket Removal:** `bind()` verifies `FileTypeExt::is_socket()` before removing an existing path, never deleting regular files
- **Thread-Safe Request/Reply & Timeout Hygiene:** serialized receives/writes and exact `Option<Duration>` timeout restoration without races or precision loss
- **Opt-in Serialization:**
  - `postcard` (`--features postcard`)
  - `rkyv` (`--features rkyv`, including validated zero-copy `access`)

## Installation

Core crate (minimal dependencies, raw byte API):

```toml
[dependencies]
sockwrap = "0.3"
```

With optional features (`postcard`, `rkyv`, `tokio`, `tracing`):

```toml
[dependencies]
sockwrap = { version = "0.3", features = ["postcard"] }
# or
sockwrap = { version = "0.3", features = ["rkyv"] }
# or async Tokio + codecs + tracing
sockwrap = { version = "0.3", features = ["tokio", "postcard", "rkyv", "tracing"] }
```

## Quick Examples

### Unix Domain Datagram Request/Reply

```rust
use std::time::Duration;
use sockwrap::{ClientBound, Server, unique_tmp_socket_path};

let server_path = unique_tmp_socket_path("srv");
let server = Server::bind(&server_path)?;
let client = ClientBound::bind_tmp("cli")?;

client.send_to(b"hello", server.path())?;

let mut buf = [0u8; 64];
let (n, peer) = server.recv_from(&mut buf)?;
server.reply(&buf[..n], &peer)?;
```

### Framed TCP Stream with `postcard`

```rust
use std::time::Duration;
use serde::{Deserialize, Serialize};
use sockwrap::{TcpStreamConn, TcpStreamListener};

#[derive(Serialize, Deserialize)]
struct Ping { seq: u32 }

#[derive(Serialize, Deserialize)]
struct Pong { seq: u32 }

let listener = TcpStreamListener::bind("127.0.0.1:0")?;
let addr = listener.local_addr()?;

let client = TcpStreamConn::connect(addr)?;
let (server, _) = listener.accept()?;

client.send_postcard(&Ping { seq: 1 })?;
let req: Ping = server.recv_postcard()?;
server.send_postcard(&Pong { seq: req.seq })?;
let resp: Pong = client.recv_postcard()?;
assert_eq!(resp.seq, 1);
```

More runnable examples are in [`examples/`](examples/):
- `cargo run --example bound`
- `cargo run --example unbound`
- `cargo run --example udp`
- `cargo run --example tcp_framed`
- `cargo run --example codec_postcard --features postcard`
- `cargo run --example codec_rkyv --features rkyv`
- `cargo run --example tokio_tcp_actor --features tokio`
- `cargo run --example tokio_codecs --features "tokio postcard rkyv"`
- `cargo run --example otp_actor_bridge --features "tokio postcard"`

## Testing & Documentation

Run the full check, clippy, unit-test, and doctest matrix:

```bash
./test_all.sh
```

Build API docs locally:

```bash
cargo doc --all-features --no-deps --open
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
