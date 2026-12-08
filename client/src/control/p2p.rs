//! P2P direct-channel data plane (#7 slice 2).
//!
//! After hole-punching, both sides hold a UDP socket connected to
//! the peer. The initiator wraps it in a KCP stream
//! (`connect_with_transport`), the responder accepts on a
//! `KcpListener` over its socket, and the two exchange a hello
//! frame naming the tunnel and visitor protocol. Application
//! connections then ride one multiplexed channel:
//!
//! ```text
//! frame = stream_id u32 BE | kind u8 | len u32 BE | payload[len]
//! kind: 0 hello (stream 0) | 1 open | 2 data | 3 shutdown-write
//!       4 close | 5 ping | 6 pong        (ping/pong on stream 0)
//! ```
//!
//! Only the initiator opens streams. A `data` frame is a chunk
//! of a TCP stream or exactly one UDP datagram, depending on the
//! visitor protocol — datagram boundaries are preserved by the
//! frame length. The framing carries no plaintext assumptions:
//! the encryption slice wraps the whole KCP byte stream, mux
//! frames inside it unchanged.
//!
//! WARNING: this slice's channel is **unencrypted** and the
//! responder's only authorization is the per-tunnel
//! `p2p = { service = true }` marking. The hello is a sanity
//! check, not authentication.

use anyhow::{anyhow, bail, Result};
use orbien_core::config::{P2pConfig, P2pVisitorConfig};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::time::{sleep, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

// Conservative per-packet MTU for KCP: 1200 bytes leaves room for
// outer UDP/IP headers on any typical path.
const KCP_MTU: u32 = 1200;
const MAX_FRAME_PAYLOAD: usize = 64 * 1024;
const TCP_CHUNK: usize = 32 * 1024;
const MAX_STREAMS: usize = 256;
const FRAME_QUEUE: usize = 64;
const STREAM_QUEUE: usize = 32;
const PING_INTERVAL: Duration = Duration::from_secs(5);
/// No frame (data or pong) for this long = channel dead (NAT
/// mapping gone, peer vanished): visitor re-negotiates.
const CHANNEL_SILENCE_LIMIT: Duration = Duration::from_secs(15);

const KIND_HELLO: u8 = 0;
const KIND_OPEN: u8 = 1;
const KIND_DATA: u8 = 2;
const KIND_SHUTDOWN_WRITE: u8 = 3;
const KIND_CLOSE: u8 = 4;
const KIND_PING: u8 = 5;
const KIND_PONG: u8 = 6;

fn kcp_config() -> kcp_tokio::KcpConfig {
    kcp_tokio::KcpConfig {
        mtu: KCP_MTU,
        keep_alive: Some(Duration::from_secs(5)),
        ..kcp_tokio::KcpConfig::default()
    }
}

// ───────────────────────────────────────────────────────────────────
// Framing
// ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct Frame {
    stream: u32,
    kind: u8,
    payload: Vec<u8>,
}

impl Frame {
    fn new(stream: u32, kind: u8, payload: Vec<u8>) -> Self {
        Self {
            stream,
            kind,
            payload,
        }
    }
    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(9 + self.payload.len());
        buf.extend_from_slice(&self.stream.to_be_bytes());
        buf.push(self.kind);
        buf.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame> {
    let mut header = [0u8; 9];
    reader.read_exact(&mut header).await?;
    let stream = u32::from_be_bytes(header[0..4].try_into().unwrap());
    let kind = header[4];
    let len = u32::from_be_bytes(header[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_PAYLOAD {
        bail!("P2P frame payload too large: {len}");
    }
    if kind > KIND_PONG {
        bail!("P2P frame kind unknown: {kind}");
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Frame {
        stream,
        kind,
        payload,
    })
}

fn hello_payload(protocol: &str, tunnel_name: &str) -> Vec<u8> {
    format!("orbien-p2p/1 {protocol} {tunnel_name}").into_bytes()
}

fn parse_hello(payload: &[u8]) -> Result<(String, String)> {
    let text = std::str::from_utf8(payload).map_err(|_| anyhow!("P2P hello is not UTF-8"))?;
    let mut parts = text.splitn(3, ' ');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("orbien-p2p/1"), Some(proto), Some(tunnel))
            if (proto == "tcp" || proto == "udp") && !tunnel.is_empty() =>
        {
            Ok((proto.to_string(), tunnel.to_string()))
        }
        _ => bail!("P2P hello malformed"),
    }
}

// ───────────────────────────────────────────────────────────────────
// Channel
// ───────────────────────────────────────────────────────────────────

type StreamMap = Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>;

/// One established direct channel. Cheap to clone; streams are
/// opened by the initiator side only.
#[derive(Clone)]
pub struct P2pChannel {
    frames: mpsc::Sender<Frame>,
    streams: StreamMap,
    next_id: Arc<AtomicU32>,
    alive: Arc<AtomicBool>,
    last_seen: Arc<Mutex<Instant>>,
}

impl P2pChannel {
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    async fn silence(&self) -> Duration {
        self.last_seen.lock().await.elapsed()
    }

    /// Open a stream to the responder's backend. `None` when the
    /// channel is dead or the stream cap is hit.
    pub async fn open_stream(&self) -> Option<MuxStream> {
        if !self.is_alive() {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        {
            let mut streams = self.streams.lock().await;
            if streams.len() >= MAX_STREAMS {
                return None;
            }
            streams.insert(id, tx);
        }
        if self
            .frames
            .send(Frame::new(id, KIND_OPEN, Vec::new()))
            .await
            .is_err()
        {
            self.streams.lock().await.remove(&id);
            return None;
        }
        Some(MuxStream {
            id,
            rx,
            channel: self.clone(),
        })
    }

    async fn send(&self, frame: Frame) -> bool {
        self.frames.send(frame).await.is_ok()
    }

    async fn forget_stream(&self, id: u32) {
        self.streams.lock().await.remove(&id);
    }
}

/// What a mux stream delivers to its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxEvent {
    Data(Vec<u8>),
    ShutdownWrite,
    Closed,
}

/// One application stream over a [`P2pChannel`] (initiator side).
pub struct MuxStream {
    id: u32,
    rx: mpsc::Receiver<Frame>,
    channel: P2pChannel,
}

impl MuxStream {
    pub fn id(&self) -> u32 {
        self.id
    }
    /// Send one chunk (TCP) / datagram (UDP). False = channel dead.
    pub async fn send(&self, payload: &[u8]) -> bool {
        // Frame payload cap: chunk oversized sends (TCP path
        // already chunks; a max-size UDP datagram fits whole).
        for chunk in payload.chunks(MAX_FRAME_PAYLOAD) {
            if !self
                .channel
                .send(Frame::new(self.id, KIND_DATA, chunk.to_vec()))
                .await
            {
                return false;
            }
        }
        true
    }
    pub async fn recv(&mut self) -> Option<MuxEvent> {
        loop {
            let frame = self.rx.recv().await?;
            match frame.kind {
                KIND_DATA => return Some(MuxEvent::Data(frame.payload)),
                KIND_SHUTDOWN_WRITE => return Some(MuxEvent::ShutdownWrite),
                KIND_CLOSE => return Some(MuxEvent::Closed),
                _ => continue,
            }
        }
    }
    pub async fn shutdown_write(&self) {
        let _ = self
            .channel
            .send(Frame::new(self.id, KIND_SHUTDOWN_WRITE, Vec::new()))
            .await;
    }
    pub async fn close(self) {
        let _ = self
            .channel
            .send(Frame::new(self.id, KIND_CLOSE, Vec::new()))
            .await;
        self.channel.forget_stream(self.id).await;
    }
}

/// Spawn reader/writer/ping tasks over an established stream
/// (hello already exchanged). `on_open` is responder-side: a new
/// stream id + its frame receiver, to be wired to the backend.
/// Initiator passes a handler that closes unexpected opens.
fn spawn_channel<S>(
    stream: S,
    cancel: CancellationToken,
    on_open: Arc<dyn Fn(u32, mpsc::Receiver<Frame>, P2pChannel) + Send + Sync>,
) -> P2pChannel
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Frame>(FRAME_QUEUE);
    let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
    let alive = Arc::new(AtomicBool::new(true));
    let last_seen = Arc::new(Mutex::new(Instant::now()));

    let channel = P2pChannel {
        frames: frame_tx,
        streams: Arc::clone(&streams),
        next_id: Arc::new(AtomicU32::new(1)),
        alive: Arc::clone(&alive),
        last_seen: Arc::clone(&last_seen),
    };

    // Writer: frames -> wire. Any write error kills the channel.
    {
        let alive = Arc::clone(&alive);
        let cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    frame = frame_rx.recv() => {
                        let Some(frame) = frame else { break };
                        if writer.write_all(&frame.encode()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            alive.store(false, Ordering::SeqCst);
            let _ = writer.shutdown().await;
        });
    }

    // Reader: wire -> per-stream queues. EOF/error kills the
    // channel and drops every stream sender, ending copy tasks.
    {
        let channel = channel.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    _ = cancel.cancelled() => break,
                    frame = read_frame(&mut reader) => match frame {
                        Ok(f) => f,
                        Err(_) => break,
                    },
                };
                *channel.last_seen.lock().await = Instant::now();
                match frame.kind {
                    KIND_PING => {
                        let _ = channel.send(Frame::new(0, KIND_PONG, Vec::new())).await;
                    }
                    KIND_PONG | KIND_HELLO => {}
                    KIND_OPEN => {
                        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
                        let accepted = {
                            let mut streams = channel.streams.lock().await;
                            if streams.len() >= MAX_STREAMS || streams.contains_key(&frame.stream) {
                                false
                            } else {
                                streams.insert(frame.stream, tx);
                                true
                            }
                        };
                        if accepted {
                            on_open(frame.stream, rx, channel.clone());
                        } else {
                            let _ = channel
                                .send(Frame::new(frame.stream, KIND_CLOSE, Vec::new()))
                                .await;
                        }
                    }
                    KIND_DATA | KIND_SHUTDOWN_WRITE | KIND_CLOSE => {
                        let tx = channel.streams.lock().await.get(&frame.stream).cloned();
                        if let Some(tx) = tx {
                            // Bounded queue: a stalled backend stalls
                            // the reader, which stalls KCP window —
                            // backpressure, at the cost of head-of-line
                            // blocking between streams.
                            // ponytail: per-stream flow control if a
                            // slow stream ever starves the others.
                            if tx.send(frame.clone()).await.is_err() {
                                channel.forget_stream(frame.stream).await;
                            }
                        }
                        if frame.kind == KIND_CLOSE {
                            channel.forget_stream(frame.stream).await;
                        }
                    }
                    _ => break, // read_frame already rejects unknown kinds
                }
            }
            channel.alive.store(false, Ordering::SeqCst);
            channel.streams.lock().await.clear();
        });
    }

    // Ping: keep NAT mapping + KCP warm, detect silence.
    {
        let channel = channel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = sleep(PING_INTERVAL) => {}
                }
                if !channel.is_alive() {
                    break;
                }
                if channel.silence().await > CHANNEL_SILENCE_LIMIT {
                    tracing::warn!("P2P channel silent too long; marking dead");
                    channel.alive.store(false, Ordering::SeqCst);
                    channel.streams.lock().await.clear();
                    break;
                }
                if !channel.send(Frame::new(0, KIND_PING, Vec::new())).await {
                    break;
                }
            }
        });
    }

    channel
}

/// Initiator: KCP-connect over the punched socket, exchange
/// hellos, return the channel. The hello write also kicks the
/// KCP handshake immediately (no probe byte into any backend:
/// the responder consumes the hello frame itself).
pub async fn connect_initiator(
    sock: UdpSocket,
    peer: SocketAddr,
    tunnel_name: &str,
    protocol: &str,
    deadline: Instant,
    cancel: CancellationToken,
) -> Result<P2pChannel> {
    use kcp_tokio::{KcpStream, UdpTransport};
    let mut stream =
        KcpStream::connect_with_transport(Arc::new(UdpTransport::new(sock)), peer, kcp_config())
            .await
            .map_err(|e| anyhow!("P2P KCP connect failed: {e}"))?;
    let hello = Frame::new(0, KIND_HELLO, hello_payload(protocol, tunnel_name));
    timeout_at(deadline, stream.write_all(&hello.encode()))
        .await
        .map_err(|_| anyhow!("P2P hello write timed out"))??;
    let ack = timeout_at(deadline, read_frame(&mut stream))
        .await
        .map_err(|_| anyhow!("P2P hello ack timed out"))??;
    if ack.kind != KIND_HELLO {
        bail!("P2P peer did not answer hello");
    }
    let (proto, tunnel) = parse_hello(&ack.payload)?;
    if proto != protocol || tunnel != tunnel_name {
        bail!("P2P hello mismatch: peer answered for {proto} tunnel {tunnel:?}");
    }
    Ok(spawn_channel(
        stream,
        cancel,
        Arc::new(|id, _rx, channel| {
            // Initiator never accepts opens.
            tokio::spawn(async move {
                let _ = channel.send(Frame::new(id, KIND_CLOSE, Vec::new())).await;
                channel.forget_stream(id).await;
            });
        }),
    ))
}

/// Responder: KCP-accept over the punched socket, verify the
/// hello names this tunnel and a compatible protocol, then
/// serve streams to the local backend until the channel dies or
/// `cancel` fires. `protocol` is the tunnel's configured
/// protocol; `service` its local backend `host:port`.
pub async fn serve_responder(
    sock: UdpSocket,
    tunnel_name: &str,
    protocol: &str,
    service: &str,
    deadline: Instant,
    cancel: CancellationToken,
) -> Result<()> {
    use kcp_tokio::{KcpListener, UdpTransport};
    let mut listener = KcpListener::with_transport(Arc::new(UdpTransport::new(sock)), kcp_config())
        .await
        .map_err(|e| anyhow!("P2P KCP listener failed: {e}"))?;
    let (mut stream, _peer) = timeout_at(deadline, listener.accept())
        .await
        .map_err(|_| anyhow!("P2P KCP accept timed out"))?
        .map_err(|e| anyhow!("P2P KCP accept failed: {e}"))?;
    let hello = timeout_at(deadline, read_frame(&mut stream))
        .await
        .map_err(|_| anyhow!("P2P hello read timed out"))??;
    if hello.kind != KIND_HELLO {
        bail!("P2P peer did not send hello");
    }
    let (visitor_proto, tunnel) = parse_hello(&hello.payload)?;
    if tunnel != tunnel_name {
        bail!("P2P hello names a different tunnel");
    }
    let want_udp = protocol == "udp";
    if (visitor_proto == "udp") != want_udp {
        bail!("P2P visitor protocol {visitor_proto} does not match tunnel protocol {protocol}");
    }
    let ack = Frame::new(0, KIND_HELLO, hello_payload(&visitor_proto, tunnel_name));
    timeout_at(deadline, stream.write_all(&ack.encode()))
        .await
        .map_err(|_| anyhow!("P2P hello ack write timed out"))??;

    let service = service.to_string();
    let tunnel_name = tunnel_name.to_string();
    let channel = spawn_channel(
        stream,
        cancel.clone(),
        Arc::new(move |id, rx, channel| {
            let service = service.clone();
            tokio::spawn(async move {
                let result = if want_udp {
                    serve_udp_stream(id, rx, &channel, &service).await
                } else {
                    serve_tcp_stream(id, rx, &channel, &service).await
                };
                if let Err(e) = result {
                    tracing::debug!(stream = id, error = %e, "P2P backend stream ended");
                }
                let _ = channel.send(Frame::new(id, KIND_CLOSE, Vec::new())).await;
                channel.forget_stream(id).await;
            });
        }),
    );
    tracing::info!(tunnel = %tunnel_name, "P2P direct channel established (responder)");

    // Hold the listener (its routing task) and serve until the
    // channel dies or the session ends.
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = sleep(Duration::from_millis(250)) => {
                if !channel.is_alive() {
                    break;
                }
            }
        }
    }
    drop(listener);
    Ok(())
}

/// Responder stream -> local TCP backend, both directions,
/// half-close preserved.
async fn serve_tcp_stream(
    id: u32,
    mut rx: mpsc::Receiver<Frame>,
    channel: &P2pChannel,
    service: &str,
) -> Result<()> {
    let backend = TcpStream::connect(service)
        .await
        .map_err(|e| anyhow!("dial local backend {service}: {e}"))?;
    orbien_core::net::enable_nodelay(&backend);
    let (mut backend_rx, mut backend_tx) = backend.into_split();
    let channel = channel.clone();
    let to_backend = async move {
        while let Some(frame) = rx.recv().await {
            match frame.kind {
                KIND_DATA => {
                    if backend_tx.write_all(&frame.payload).await.is_err() {
                        break;
                    }
                }
                KIND_SHUTDOWN_WRITE => {
                    let _ = backend_tx.shutdown().await;
                }
                KIND_CLOSE => break,
                _ => {}
            }
        }
        let _ = backend_tx.shutdown().await;
    };
    let from_backend = async move {
        let mut buf = vec![0u8; TCP_CHUNK];
        loop {
            match backend_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !channel
                        .send(Frame::new(id, KIND_DATA, buf[..n].to_vec()))
                        .await
                    {
                        break;
                    }
                }
            }
        }
        let _ = channel
            .send(Frame::new(id, KIND_SHUTDOWN_WRITE, Vec::new()))
            .await;
    };
    tokio::join!(to_backend, from_backend);
    Ok(())
}

/// Responder stream -> local UDP backend. One frame = one
/// datagram in both directions; nothing extra is ever written
/// to the backend (the hello was consumed by the channel).
async fn serve_udp_stream(
    id: u32,
    mut rx: mpsc::Receiver<Frame>,
    channel: &P2pChannel,
    service: &str,
) -> Result<()> {
    let backend_addr: SocketAddr = service
        .parse()
        .map_err(|e| anyhow!("invalid UDP service address {service:?}: {e}"))?;
    let bind = if backend_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = Arc::new(UdpSocket::bind(bind).await?);
    sock.connect(backend_addr).await?;
    let channel = channel.clone();
    let to_backend = {
        let sock = Arc::clone(&sock);
        async move {
            while let Some(frame) = rx.recv().await {
                match frame.kind {
                    KIND_DATA => {
                        if sock.send(&frame.payload).await.is_err() {
                            break;
                        }
                    }
                    KIND_CLOSE => break,
                    _ => {}
                }
            }
        }
    };
    let from_backend = async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = sock.recv(&mut buf).await {
            if !channel
                .send(Frame::new(id, KIND_DATA, buf[..n].to_vec()))
                .await
            {
                break;
            }
        }
    };
    tokio::select! {
        _ = to_backend => {}
        _ = from_backend => {}
    }
    Ok(())
}

// ───────────────────────────────────────────────────────────────────
// Visitor
// ───────────────────────────────────────────────────────────────────

/// Visitor negotiation state (#7). Reported in logs now;
/// dashboard reporting is a later slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pState {
    Negotiating,
    Direct,
    Relay,
    Failed,
}

/// Consecutive negotiation attempts before the visitor settles
/// into Relay/Failed for a cooldown, then tries again.
const MAX_NEGOTIATE_ATTEMPTS: u32 = 5;
const RELAY_COOLDOWN: Duration = Duration::from_secs(60);

/// Backoff before retry `attempt` (1-based failure count):
/// 1s, 2s, 4s, 8s, 16s, capped at 30s.
pub fn negotiate_backoff(failures: u32) -> Duration {
    let secs = 1u64.checked_shl(failures.saturating_sub(1)).unwrap_or(30);
    Duration::from_secs(secs.min(30))
}

/// How the visitor obtains a channel: the session layer runs
/// the broker exchange + punch + KCP hello for this visitor.
pub type NegotiateFn = Arc<
    dyn Fn(P2pVisitorConfig) -> Pin<Box<dyn Future<Output = Result<P2pChannel>> + Send>>
        + Send
        + Sync,
>;

struct VisitorShared {
    state: Mutex<P2pState>,
    channel: Mutex<Option<P2pChannel>>,
    changed: Notify,
    /// A negotiation has failed at least once: app connections
    /// stop waiting for direct and use relay immediately while
    /// retries continue in the background.
    ever_failed: AtomicBool,
}

impl VisitorShared {
    async fn set_state(&self, name: &str, state: P2pState) {
        let mut cur = self.state.lock().await;
        if *cur != state {
            tracing::info!(visitor = %name, state = ?state, "P2P visitor state");
            *cur = state;
        }
        drop(cur);
        self.changed.notify_waiters();
    }
    async fn live_channel(&self) -> Option<P2pChannel> {
        self.channel.lock().await.clone().filter(|c| c.is_alive())
    }
}

/// Run one visitor entry until `cancel`: local listener +
/// negotiation loop with bounded backoff and relay fallback.
pub async fn run_visitor(
    visitor: P2pVisitorConfig,
    global: P2pConfig,
    negotiate: NegotiateFn,
    cancel: CancellationToken,
) {
    let shared = Arc::new(VisitorShared {
        state: Mutex::new(P2pState::Negotiating),
        channel: Mutex::new(None),
        changed: Notify::new(),
        ever_failed: AtomicBool::new(false),
    });
    let relay_allowed =
        visitor.relay_allowed(global.allow_relay) && !visitor.relay_addr.trim().is_empty();

    // Negotiation loop.
    {
        let shared = Arc::clone(&shared);
        let visitor = visitor.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let mut failures = 0u32;
            loop {
                if cancel.is_cancelled() {
                    break;
                }
                if !global.enable_udp {
                    // Relay-only visitor (validated to have a
                    // relayAddr): never negotiate.
                    shared.set_state(&visitor.name, P2pState::Relay).await;
                    cancel.cancelled().await;
                    break;
                }
                shared.set_state(&visitor.name, P2pState::Negotiating).await;
                let attempt = tokio::select! {
                    _ = cancel.cancelled() => break,
                    r = negotiate(visitor.clone()) => r,
                };
                match attempt {
                    Ok(channel) => {
                        failures = 0;
                        *shared.channel.lock().await = Some(channel.clone());
                        shared.set_state(&visitor.name, P2pState::Direct).await;
                        // Wait for the channel to die (peer gone,
                        // NAT mapping changed, silence limit),
                        // then re-negotiate immediately.
                        loop {
                            tokio::select! {
                                _ = cancel.cancelled() => return,
                                _ = sleep(Duration::from_millis(250)) => {
                                    if !channel.is_alive() {
                                        break;
                                    }
                                }
                            }
                        }
                        *shared.channel.lock().await = None;
                        tracing::warn!(visitor = %visitor.name, "P2P direct channel lost; re-negotiating");
                    }
                    Err(e) => {
                        failures += 1;
                        shared.ever_failed.store(true, Ordering::SeqCst);
                        shared.changed.notify_waiters();
                        tracing::warn!(
                            visitor = %visitor.name,
                            attempt = failures,
                            error = %e,
                            "P2P negotiation failed"
                        );
                        if failures >= MAX_NEGOTIATE_ATTEMPTS {
                            shared
                                .set_state(
                                    &visitor.name,
                                    if relay_allowed {
                                        P2pState::Relay
                                    } else {
                                        P2pState::Failed
                                    },
                                )
                                .await;
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = sleep(RELAY_COOLDOWN) => {}
                            }
                            failures = 0;
                        } else {
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = sleep(negotiate_backoff(failures)) => {}
                            }
                        }
                    }
                }
            }
        });
    }

    if visitor.protocol.trim().eq_ignore_ascii_case("udp") {
        run_udp_visitor(&visitor, &global, &shared, relay_allowed, cancel).await;
    } else {
        run_tcp_visitor(&visitor, &global, &shared, relay_allowed, cancel).await;
    }
}

/// Wait briefly for a direct channel (negotiation in flight),
/// up to the configured budget.
async fn wait_channel(shared: &VisitorShared, budget: Duration) -> Option<P2pChannel> {
    let deadline = Instant::now() + budget;
    loop {
        if let Some(ch) = shared.live_channel().await {
            return Some(ch);
        }
        if shared.ever_failed.load(Ordering::SeqCst) || Instant::now() >= deadline {
            return None;
        }
        tokio::select! {
            _ = shared.changed.notified() => {}
            _ = sleep(Duration::from_millis(100)) => {}
        }
    }
}

async fn run_tcp_visitor(
    visitor: &P2pVisitorConfig,
    global: &P2pConfig,
    shared: &Arc<VisitorShared>,
    relay_allowed: bool,
    cancel: CancellationToken,
) {
    let bind = format!("{}:{}", visitor.bind_addr.trim(), visitor.bind_port);
    // Retry briefly: on reconnect the previous session's
    // listener may not have dropped yet.
    let listener = {
        let mut attempt = TcpListener::bind(&bind).await;
        for _ in 0..20 {
            if attempt.is_ok() || cancel.is_cancelled() {
                break;
            }
            sleep(Duration::from_millis(250)).await;
            attempt = TcpListener::bind(&bind).await;
        }
        match attempt {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(visitor = %visitor.name, %bind, error = %e, "P2P visitor bind failed; visitor disabled for this session");
                return;
            }
        }
    };
    tracing::info!(visitor = %visitor.name, %bind, tunnel = %visitor.tunnel_name, "P2P visitor listening (tcp)");
    loop {
        let (app, _peer) = tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(visitor = %visitor.name, error = %e, "P2P visitor accept failed");
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let shared = Arc::clone(shared);
        let visitor = visitor.clone();
        let budget = Duration::from_secs(global.timeout_secs as u64);
        tokio::spawn(async move {
            if let Some(channel) = wait_channel(&shared, budget).await {
                if let Some(stream) = channel.open_stream().await {
                    copy_tcp_app(app, stream).await;
                    return;
                }
            }
            if relay_allowed {
                relay_tcp_app(app, &visitor).await;
            } else {
                tracing::warn!(visitor = %visitor.name, "P2P direct unavailable and relay not allowed; closing connection");
                drop(app);
            }
        });
    }
}

async fn copy_tcp_app(app: TcpStream, mut stream: MuxStream) {
    orbien_core::net::enable_nodelay(&app);
    let (mut app_rx, mut app_tx) = app.into_split();
    let sender = stream.channel.clone();
    let id = stream.id;
    let to_peer = async move {
        let mut buf = vec![0u8; TCP_CHUNK];
        loop {
            match app_rx.read(&mut buf).await {
                Ok(0) => {
                    let _ = sender
                        .send(Frame::new(id, KIND_SHUTDOWN_WRITE, Vec::new()))
                        .await;
                    break;
                }
                Ok(n) => {
                    if !sender
                        .send(Frame::new(id, KIND_DATA, buf[..n].to_vec()))
                        .await
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };
    let from_peer = async move {
        while let Some(event) = stream.recv().await {
            match event {
                MuxEvent::Data(payload) => {
                    if app_tx.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                MuxEvent::ShutdownWrite => {
                    let _ = app_tx.shutdown().await;
                }
                MuxEvent::Closed => break,
            }
        }
        let _ = app_tx.shutdown().await;
        stream.close().await;
    };
    tokio::join!(to_peer, from_peer);
}

async fn relay_tcp_app(app: TcpStream, visitor: &P2pVisitorConfig) {
    match TcpStream::connect(visitor.relay_addr.trim()).await {
        Ok(relay) => {
            tracing::debug!(visitor = %visitor.name, relay = %visitor.relay_addr, "P2P visitor relaying via server");
            let (mut a_rx, mut a_tx) = app.into_split();
            let (mut r_rx, mut r_tx) = relay.into_split();
            tokio::join!(
                async move {
                    let _ = tokio::io::copy(&mut a_rx, &mut r_tx).await;
                    let _ = r_tx.shutdown().await;
                },
                async move {
                    let _ = tokio::io::copy(&mut r_rx, &mut a_tx).await;
                    let _ = a_tx.shutdown().await;
                },
            );
        }
        Err(e) => {
            tracing::warn!(visitor = %visitor.name, relay = %visitor.relay_addr, error = %e, "P2P relay connect failed");
        }
    }
}

async fn run_udp_visitor(
    visitor: &P2pVisitorConfig,
    global: &P2pConfig,
    shared: &Arc<VisitorShared>,
    relay_allowed: bool,
    cancel: CancellationToken,
) {
    let bind = format!("{}:{}", visitor.bind_addr.trim(), visitor.bind_port);
    let sock = {
        let mut attempt = UdpSocket::bind(&bind).await;
        for _ in 0..20 {
            if attempt.is_ok() || cancel.is_cancelled() {
                break;
            }
            sleep(Duration::from_millis(250)).await;
            attempt = UdpSocket::bind(&bind).await;
        }
        match attempt {
            Ok(s) => Arc::new(s),
            Err(e) => {
                tracing::error!(visitor = %visitor.name, %bind, error = %e, "P2P visitor bind failed; visitor disabled for this session");
                return;
            }
        }
    };
    tracing::info!(visitor = %visitor.name, %bind, tunnel = %visitor.tunnel_name, "P2P visitor listening (udp)");
    // source -> (stream id, channel, last activity)
    let mut streams: HashMap<SocketAddr, (u32, P2pChannel, Instant)> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let recv = tokio::select! {
            _ = cancel.cancelled() => break,
            r = sock.recv_from(&mut buf) => r,
        };
        let (n, src) = match recv {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(visitor = %visitor.name, error = %e, "P2P visitor recv failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Idle stream cleanup (60s), opportunistic.
        streams.retain(|_, (_, _, last)| last.elapsed() < Duration::from_secs(60));

        let existing = streams
            .get(&src)
            .filter(|(_, ch, _)| ch.is_alive())
            .map(|(id, ch, _)| (*id, ch.clone()));
        let (id, channel) = match existing {
            Some(v) => v,
            None => {
                let budget = Duration::from_secs(global.timeout_secs as u64);
                match wait_channel(shared, budget).await {
                    Some(channel) => match channel.open_stream().await {
                        Some(mut stream) => {
                            let id = stream.id();
                            // Reply path: frames -> datagrams to src.
                            let sock = Arc::clone(&sock);
                            tokio::spawn(async move {
                                while let Some(event) = stream.recv().await {
                                    match event {
                                        MuxEvent::Data(payload) => {
                                            let _ = sock.send_to(&payload, src).await;
                                        }
                                        MuxEvent::Closed => break,
                                        MuxEvent::ShutdownWrite => {}
                                    }
                                }
                            });
                            streams.insert(src, (id, channel.clone(), Instant::now()));
                            (id, channel)
                        }
                        None => continue,
                    },
                    None => {
                        if relay_allowed {
                            relay_udp_datagram(visitor, &sock, src, &buf[..n]).await;
                        } else {
                            tracing::warn!(visitor = %visitor.name, "P2P direct unavailable and relay not allowed; dropping datagram");
                        }
                        continue;
                    }
                }
            }
        };
        if let Some(entry) = streams.get_mut(&src) {
            entry.2 = Instant::now();
        }
        if !channel
            .send(Frame::new(id, KIND_DATA, buf[..n].to_vec()))
            .await
        {
            streams.remove(&src);
        }
    }
}

/// One-shot UDP relay for a datagram when direct is down: send
/// to the relay address and forward replies for a short window.
/// (A relayed UDP visitor is a fallback, not the fast path.)
async fn relay_udp_datagram(
    visitor: &P2pVisitorConfig,
    listen: &Arc<UdpSocket>,
    src: SocketAddr,
    payload: &[u8],
) {
    let relay_addr = visitor.relay_addr.trim().to_string();
    let listen = Arc::clone(listen);
    let payload = payload.to_vec();
    tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            return;
        };
        if sock.connect(&relay_addr).await.is_err() {
            return;
        }
        if sock.send(&payload).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; 65536];
        let deadline = Instant::now() + Duration::from_secs(30);
        while let Ok(Ok(n)) = timeout_at(deadline, sock.recv(&mut buf)).await {
            let _ = listen.send_to(&buf[..n], src).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_limits() {
        let frame = Frame::new(7, KIND_DATA, b"hello".to_vec());
        let bytes = frame.encode();
        assert_eq!(bytes.len(), 14);
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mut slice: &[u8] = &bytes;
            assert_eq!(read_frame(&mut slice).await.unwrap(), frame);
            // Oversized payload header is rejected before reading.
            let mut bad = Vec::new();
            bad.extend_from_slice(&1u32.to_be_bytes());
            bad.push(KIND_DATA);
            bad.extend_from_slice(&((MAX_FRAME_PAYLOAD + 1) as u32).to_be_bytes());
            let mut slice: &[u8] = &bad;
            assert!(read_frame(&mut slice).await.is_err());
            // Unknown kind rejected.
            let mut bad = Frame::new(1, 99, Vec::new()).encode();
            bad[4] = 99;
            let mut slice: &[u8] = &bad;
            assert!(read_frame(&mut slice).await.is_err());
        });
    }

    #[test]
    fn hello_parse() {
        assert_eq!(
            parse_hello(&hello_payload("udp", "dns")).unwrap(),
            ("udp".to_string(), "dns".to_string())
        );
        assert!(parse_hello(b"orbien-p2p/1 sctp dns").is_err());
        assert!(parse_hello(b"garbage").is_err());
        assert!(parse_hello(b"orbien-p2p/1 tcp ").is_err());
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(negotiate_backoff(1), Duration::from_secs(1));
        assert_eq!(negotiate_backoff(2), Duration::from_secs(2));
        assert_eq!(negotiate_backoff(3), Duration::from_secs(4));
        assert_eq!(negotiate_backoff(5), Duration::from_secs(16));
        assert_eq!(negotiate_backoff(20), Duration::from_secs(30));
    }

    /// Mux over an in-memory duplex: several streams, data
    /// intact per stream, closing one leaves the others.
    #[tokio::test]
    async fn mux_streams_are_independent() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let cancel = CancellationToken::new();
        // Responder side: echo each stream's data back.
        let _responder = spawn_channel(
            b,
            cancel.clone(),
            Arc::new(|id, mut rx, channel| {
                tokio::spawn(async move {
                    while let Some(frame) = rx.recv().await {
                        if frame.kind == KIND_DATA {
                            let _ = channel.send(Frame::new(id, KIND_DATA, frame.payload)).await;
                        } else if frame.kind == KIND_CLOSE {
                            break;
                        }
                    }
                });
            }),
        );
        let initiator = spawn_channel(
            a,
            cancel.clone(),
            Arc::new(|id, _rx, channel| {
                tokio::spawn(async move {
                    let _ = channel.send(Frame::new(id, KIND_CLOSE, Vec::new())).await;
                });
            }),
        );
        let mut streams = Vec::new();
        for i in 0..4u8 {
            let stream = initiator.open_stream().await.unwrap();
            streams.push((stream, i));
        }
        for (stream, i) in &streams {
            assert!(stream.send(&vec![*i; 100]).await);
        }
        // Close stream 0, others still echo.
        let (stream0, _) = streams.remove(0);
        stream0.close().await;
        for (stream, i) in &mut streams {
            let event = tokio::time::timeout(Duration::from_secs(2), stream.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(event, MuxEvent::Data(vec![*i; 100]));
        }
        cancel.cancel();
    }
}
