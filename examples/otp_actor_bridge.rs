//! Example: Integrating `sockwrap` (Tokio async framed streams + `postcard`) with `otp-actor`.
//!
//! Demonstrates an Erlang/OTP-style supervision architecture for framed network I/O:
//!
//! - **`Supervisor` hierarchy:** `root` -> `net-supervisor` -> `tcp-listener` (`Permanent`)
//!   and dynamically spawned per-connection `peer-N` actors (`Temporary`).
//! - **Lock-free split sockets:** Each `PeerSessionActor` calls
//!   [`AsyncTcpStreamConn::into_split`] in `on_start`, keeps the [`AsyncTcpWriteHalf`]
//!   exclusively inside `&mut self` (zero shared mutexes), and delegates the
//!   [`AsyncTcpReadHalf`] to an instance-scoped background reader via
//!   [`ActorContext::spawn_scoped`].
//! - **Zero-glue graceful shutdown:** `otp_actor::ActorScope::cancelled()` plugs directly
//!   into [`AsyncTcpStreamListener::accept_until`] and [`AsyncTcpReadHalf::recv_frame_until`].
//!   When `root.shutdown()` runs, both the listener and all active peer reader loops abort
//!   cleanly at frame boundaries without leaking tasks or sockets.
//! - **Backpressure & state isolation:** Inbound frames (`bytes::Bytes`) flow into the
//!   actor's bounded mailbox via `scope.cast(...)`, while typed `postcard` replies are
//!   written sequentially from `&mut self`.
//!
//! Run with:
//! ```bash
//! cargo run --example otp_actor_bridge --features "tokio postcard"
//! ```

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use otp_actor::{
    ActorContext, RestartType, ShutdownPolicy, StatefulActor, StatefulActorBuilder, Supervisor,
};
use serde::{Deserialize, Serialize};
use sockwrap::codec::postcard_codec;
use sockwrap::{
    AsyncTcpStreamConn, AsyncTcpStreamListener, AsyncTcpWriteHalf, SockWrapError,
};

// ============================================================================
// Wire Protocol (serialized with `postcard` inside `sockwrap` length-prefixed frames)
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
enum WireRequest {
    Echo(String),
    SessionStats,
}

#[derive(Debug, Serialize, Deserialize)]
enum WireResponse {
    Echoed {
        text: String,
        session_msg_count: u64,
    },
    Stats {
        peer: String,
        handled_requests: u64,
    },
}

// ============================================================================
// PeerSessionActor — owns one accepted TCP connection (`RestartType::Temporary`)
// ============================================================================

enum PeerMsg {
    InboundFrame(Bytes),
    Disconnected,
    ReadError(String),
}

struct PeerSessionActor {
    peer: SocketAddr,
    /// Initial unsplit connection handed in at spawn time and split inside `on_start`.
    initial_conn: Option<AsyncTcpStreamConn>,
    /// Lock-free write half owned exclusively by this actor (no mutex needed).
    writer: Option<AsyncTcpWriteHalf>,
    handled_requests: u64,
}

impl PeerSessionActor {
    fn new(peer: SocketAddr, conn: Option<AsyncTcpStreamConn>) -> Self {
        Self {
            peer,
            initial_conn: conn,
            writer: None,
            handled_requests: 0,
        }
    }
}

impl StatefulActor for PeerSessionActor {
    type Message = PeerMsg;
    type Response = ();
    type Error = String;

    async fn on_start(&mut self, ctx: &mut ActorContext<Self>) -> Result<(), Self::Error> {
        let conn = self
            .initial_conn
            .take()
            .ok_or_else(|| "missing initial TCP connection".to_string())?;

        // Split the connection once into lock-free read and write halves.
        let (mut reader, writer) = conn
            .into_split()
            .map_err(|e| format!("failed to split TCP connection: {e}"))?;
        self.writer = Some(writer);

        let peer = self.peer;
        let actor_name = ctx.name().to_string();

        // Spawn a reader task tied to this actor instance's lifecycle.
        // `scope.cancelled()` completes automatically when the actor stops or the
        // supervisor shuts down, cleanly waking `recv_frame_until`.
        ctx.spawn_scoped(move |mut scope| async move {
            loop {
                match reader.recv_frame_until(scope.cancelled()).await {
                    Ok(Some(frame)) => {
                        // Bounded mailbox backpressure: if the actor is busy, reading
                        // naturally slows down until mailbox capacity frees up.
                        if scope.cast(PeerMsg::InboundFrame(frame)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        println!("  [{actor_name}] Reader cancelled gracefully (peer {peer})");
                        break;
                    }
                    Err(SockWrapError::Io(ref e)) if e.kind() == ErrorKind::UnexpectedEof => {
                        let _ = scope.cast(PeerMsg::Disconnected).await;
                        break;
                    }
                    Err(err) => {
                        let _ = scope.cast(PeerMsg::ReadError(err.to_string())).await;
                        break;
                    }
                }
            }
        });

        println!("  [{}] Started session for {}", ctx.name(), self.peer);
        Ok(())
    }

    async fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self>,
    ) -> Result<Self::Response, Self::Error> {
        self.handle_cast(msg, ctx).await
    }

    async fn handle_cast(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), Self::Error> {
        match msg {
            PeerMsg::InboundFrame(frame) => {
                let req: WireRequest = postcard_codec::from_bytes(&frame)
                    .map_err(|e| format!("invalid postcard request from {}: {e}", self.peer))?;

                self.handled_requests += 1;

                let resp = match req {
                    WireRequest::Echo(text) => {
                        println!(
                            "  [{}] Echoing {:?} (req #{})",
                            ctx.name(),
                            text,
                            self.handled_requests
                        );
                        WireResponse::Echoed {
                            text,
                            session_msg_count: self.handled_requests,
                        }
                    }
                    WireRequest::SessionStats => WireResponse::Stats {
                        peer: self.peer.to_string(),
                        handled_requests: self.handled_requests,
                    },
                };

                let writer = self
                    .writer
                    .as_mut()
                    .ok_or_else(|| "write half not initialized".to_string())?;
                writer
                    .send_postcard(&resp)
                    .await
                    .map_err(|e| format!("failed to write response to {}: {e}", self.peer))?;
                Ok(())
            }
            PeerMsg::Disconnected => {
                println!(
                    "  [{}] Peer {} closed connection after {} request(s); stopping actor.",
                    ctx.name(),
                    self.peer,
                    self.handled_requests
                );
                ctx.stop();
                Ok(())
            }
            PeerMsg::ReadError(reason) => {
                eprintln!(
                    "  [{}] Read error on {}: {reason}; escalating to supervisor.",
                    ctx.name(),
                    self.peer
                );
                ctx.fail(reason);
                Ok(())
            }
        }
    }

    async fn on_stop(&mut self, ctx: &mut ActorContext<Self>) {
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.shutdown().await;
        }
        println!(
            "  [{}] Stopped cleanly (handled {} request(s)).",
            ctx.name(),
            self.handled_requests
        );
    }
}

// ============================================================================
// ListenerActor — accepts connections and spawns dynamic `PeerSessionActor`s
// ============================================================================

enum ListenerMsg {
    LocalAddr,
    AcceptedCount,
    Accepted {
        conn: AsyncTcpStreamConn,
        peer: SocketAddr,
    },
}

enum ListenerResp {
    LocalAddr(SocketAddr),
    AcceptedCount(u64),
    Ack,
}

struct ListenerActor {
    bind_addr: String,
    local_addr: Option<SocketAddr>,
    accepted_sessions: u64,
}

impl ListenerActor {
    fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            local_addr: None,
            accepted_sessions: 0,
        }
    }
}

impl StatefulActor for ListenerActor {
    type Message = ListenerMsg;
    type Response = ListenerResp;
    type Error = String;

    async fn on_start(&mut self, ctx: &mut ActorContext<Self>) -> Result<(), Self::Error> {
        let listener = AsyncTcpStreamListener::bind(&self.bind_addr)
            .await
            .map_err(|e| format!("failed to bind {}: {e}", self.bind_addr))?;

        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to read local_addr: {e}"))?;
        self.local_addr = Some(local_addr);

        let actor_name = ctx.name().to_string();

        // Spawn a scoped accept loop that terminates immediately on supervisor shutdown.
        ctx.spawn_scoped(move |mut scope| async move {
            loop {
                match listener.accept_until(scope.cancelled()).await {
                    Ok(Some((conn, peer))) => {
                        if scope.cast(ListenerMsg::Accepted { conn, peer }).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        println!("[{actor_name}] Accept loop cancelled cleanly.");
                        break;
                    }
                    Err(err) => {
                        eprintln!("[{actor_name}] Accept error: {err}");
                        break;
                    }
                }
            }
        });

        println!("[{}] Listening on {local_addr}", ctx.name());
        Ok(())
    }

    async fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self>,
    ) -> Result<Self::Response, Self::Error> {
        match msg {
            ListenerMsg::LocalAddr => {
                let addr = self
                    .local_addr
                    .ok_or_else(|| "listener not bound".to_string())?;
                Ok(ListenerResp::LocalAddr(addr))
            }
            ListenerMsg::AcceptedCount => Ok(ListenerResp::AcceptedCount(self.accepted_sessions)),
            ListenerMsg::Accepted { conn, peer } => {
                self.spawn_peer_session(conn, peer, ctx).await?;
                Ok(ListenerResp::Ack)
            }
        }
    }

    async fn handle_cast(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), Self::Error> {
        if let ListenerMsg::Accepted { conn, peer } = msg {
            self.spawn_peer_session(conn, peer, ctx).await?;
        }
        Ok(())
    }
}

impl ListenerActor {
    /// Dynamically register a `Temporary` `PeerSessionActor` under the shared supervisor.
    async fn spawn_peer_session(
        &mut self,
        conn: AsyncTcpStreamConn,
        peer: SocketAddr,
        ctx: &ActorContext<Self>,
    ) -> Result<(), String> {
        self.accepted_sessions += 1;
        let child_name = format!("peer-{}", self.accepted_sessions);

        // `StatefulActorBuilder::new` accepts an `Fn` factory; wrap the non-Clone
        // connection in a one-shot `Mutex<Option<_>>` (taken synchronously once, never
        // held across `.await`) because `RestartType::Temporary` never restarts.
        let conn_slot = Mutex::new(Some(conn));

        let _peer_client = StatefulActorBuilder::new(child_name.clone(), move |_instance_id| {
            let taken = conn_slot.lock().ok().and_then(|mut guard| guard.take());
            PeerSessionActor::new(peer, taken)
        })
        .channel_capacity(64)
        .restart_type(RestartType::Temporary)
        .shutdown_policy(ShutdownPolicy::Timeout(Duration::from_secs(2)))
        .spawn(ctx.supervisor())
        .await
        .map_err(|e| format!("failed to spawn {child_name}: {e}"))?;

        Ok(())
    }
}

// ============================================================================
// Main — boot supervision tree, run two concurrent `sockwrap` clients, shut down
// ============================================================================

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== sockwrap + otp-actor Integration Example ===\n");

    // 1. Build the supervision hierarchy: root -> net-supervisor -> tcp-listener.
    let root = Supervisor::new_root();
    let net_sup = Supervisor::spawn_child("net-supervisor", &root).await?;

    let listener_client = StatefulActorBuilder::new("tcp-listener", |_instance_id| {
        ListenerActor::new("127.0.0.1:0")
    })
    .restart_type(RestartType::Permanent)
    .shutdown_policy(ShutdownPolicy::Timeout(Duration::from_secs(2)))
    .spawn(&net_sup)
    .await?;

    // 2. Ask the supervised listener actor for its OS-assigned ephemeral address.
    let addr = match listener_client.call(ListenerMsg::LocalAddr).await? {
        ListenerResp::LocalAddr(addr) => addr,
        _ => unreachable!("LocalAddr always returns ListenerResp::LocalAddr"),
    };

    // 3. Connect two concurrent `sockwrap` clients using typed `postcard` framing.
    let client_a = AsyncTcpStreamConn::connect(addr).await?;
    let client_b = AsyncTcpStreamConn::connect(addr).await?;

    let resp_a1: WireResponse = client_a
        .request_reply_postcard(
            &WireRequest::Echo("hello from client A".into()),
            Duration::from_secs(1),
        )
        .await?;
    println!("[Client A] Reply 1: {resp_a1:?}");

    let resp_b1: WireResponse = client_b
        .request_reply_postcard(
            &WireRequest::Echo("hello from client B".into()),
            Duration::from_secs(1),
        )
        .await?;
    println!("[Client B] Reply 1: {resp_b1:?}");

    let stats_a: WireResponse = client_a
        .request_reply_postcard(&WireRequest::SessionStats, Duration::from_secs(1))
        .await?;
    println!("[Client A] Stats:   {stats_a:?}");

    // 4. Close Client A early — its `PeerSessionActor` observes EOF and stops cleanly.
    drop(client_a);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 5. Inspect accepted session count via the listener actor's data plane.
    if let ListenerResp::AcceptedCount(count) =
        listener_client.call(ListenerMsg::AcceptedCount).await?
    {
        println!("\n[Main] Total sessions accepted by tcp-listener: {count}");
    }

    // 6. Keep Client B open while shutting down the root supervisor:
    //    `root.shutdown()` cancels every `ActorScope`, waking both `accept_until`
    //    and Client B's active `recv_frame_until` cleanly.
    println!("[Main] Triggering cascading supervisor shutdown...");
    root.shutdown().await?;
    drop(client_b);

    println!("[Main] Shutdown complete.");
    Ok(())
}
