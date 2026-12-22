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
//!       4 close | 5 ping | 6 pong | 7 credit (ping/pong on stream 0)
//!
//! Data frames are credit-flow-controlled per stream (P3): the
//! receiver grants byte credit from a shared 16 MiB pool, the
//! sender waits for credit before queueing a data frame. A slow
//! consumer therefore stalls only its own sender, never the
//! channel reader, other streams, or ping/pong. Broker pairing
//! requires `p2p-v3` on both sides so a peer that does not speak
//! credit is never paired (it falls back to relay).
//! ```
//!
//! Only the initiator opens streams. A `data` frame is a chunk
//! of a TCP stream or exactly one UDP datagram, depending on the
//! visitor protocol — datagram boundaries are preserved by the
//! frame length.
//!
//! Before any mux frame, both sides run a Noise NNpsk0
//! handshake over the KCP stream (#7 slice 3): the shared
//! per-tunnel `secretKey` authenticates both peers and the
//! whole mux byte stream then travels as AEAD records
//! (`u16 BE len | ciphertext`). The hello frame is inside the
//! encryption — a sanity check on tunnel/protocol, not the
//! authentication. A wrong key, a tampered message, or a
//! plaintext slice-2 peer fails the handshake and the channel
//! is torn down before any application byte crosses; there is
//! no plaintext fallback.

use anyhow::{anyhow, bail, Result};
use orbien_core::config::{P2pConfig, P2pVisitorConfig};
use orbien_core::msg::{P2pStatusReport, P2pVisitorState};
use orbien_core::p2p::crypto::{
    P2pHandshake, P2pTransport, MAX_RECORD_LEN, MAX_RECORD_PLAINTEXT, RECORD_TAG_LEN,
};
use orbien_core::p2p::multipath::AnyTransport;
use orbien_core::transport::fec::{FecSettings, FecTransport};
use orbien_core::transport::obfs::ObfsSettings;
use orbien_core::transport::pacing::{DelayGradient, DrrScheduler, PacingMode, TokenBucket};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

// Conservative per-packet MTU for KCP: 1200 bytes leaves room for
// outer UDP/IP headers on any typical path.
const KCP_MTU: u32 = 1200;
const MAX_FRAME_PAYLOAD: usize = 64 * 1024;
const TCP_CHUNK: usize = 32 * 1024;
const MAX_STREAMS: usize = 256;
const FRAME_QUEUE: usize = 64;
// Per-stream inbound queue. Credit bounds in-flight data frames to
// half of this (see MIN_FRAME_CHARGE), leaving room for control.
const STREAM_QUEUE: usize = 32;
const STREAM_BURST: usize = STREAM_QUEUE;
// Credit is charged per data frame at max(payload, MIN_FRAME_CHARGE)
// so tiny frames cannot flood a stream queue: at the 512 KiB window
// cap at most 32 data frames per stream are ever in flight, half the
// 64-frame queue, leaving room for shutdown/close behind them.
const MIN_FRAME_CHARGE: usize = 16 * 1024;
// Shared credit pool for all inbound streams: total granted-but-not-
// yet-consumed charge never exceeds this, so queued payload stays
// bounded no matter how many streams are open. Excludes one frame
// being decoded and the separate bounded writer queue.
const QUEUED_PAYLOAD_BYTES: usize = MAX_STREAMS * MAX_FRAME_PAYLOAD; // 16 MiB
/// Per-stream credit window bounds. The fair-share target is
/// pool/streams clamped into [MIN, MAX]: one stream gets 512 KiB
/// (~59 Mbps at 69 ms RTT), 64 streams get 256 KiB each, 256 get
/// the 64 KiB floor (still one maximum-size datagram).
const CREDIT_WINDOW_MIN: usize = 64 * 1024;
const CREDIT_WINDOW_MAX: usize = 512 * 1024;

fn frame_charge(payload_len: usize) -> usize {
    payload_len.max(MIN_FRAME_CHARGE)
}

const PING_INTERVAL: Duration = Duration::from_secs(5);
/// With pacing on, ping/pong doubles as the delay-gradient
/// RTT sampler: 5s samples made the auto ramp take ~80s.
/// 250ms small frames are the bounded cost of a usable
/// controller; pacing off keeps the 5s heartbeat.
const PACING_PING_INTERVAL: Duration = Duration::from_millis(250);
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
const KIND_CREDIT: u8 = 7;
const KIND_CREDIT_REQ: u8 = 8;
const KIND_CREDIT_RETURN: u8 = 9;

fn kcp_config() -> kcp_tokio::KcpConfig {
    // The kcp-tokio defaults cap a channel at well under 1 MB/s
    // — measured 0.28 MB/s on loopback by
    // scripts/p2p-benchmark.sh (#7 slice 4), which would make
    // "direct" slower than relay on any real network. Raising
    // the window + fast nodelay alone did not move it; the
    // proven settings are the ones core's KCP transport already
    // uses (stream mode, congestion control off), so reuse them
    // and only keep the smaller MTU (NAT/PPPoE headroom), a
    // keep-alive inside the channel silence limit, and a much
    // smaller window than core's 2048 segments: with 2048 the
    // benchmark moved 12.6 MB in 0.37s then stalled ~64s on the
    // tail (burst overrun -> loss recovery at max RTO). A
    // 256-segment window (~300 KiB) still saturates a LAN RTT
    // and keeps bursts inside socket buffers. Memory stays
    // bounded by the window; responder channels cap at 8/client.
    let mut config = orbien_core::transport::default_kcp_config();
    config.mtu = KCP_MTU;
    config.snd_wnd = 256;
    config.rcv_wnd = 256;
    config.keep_alive = Some(Duration::from_secs(5));
    config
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
        let mut buf = Vec::new();
        self.encode_into(&mut buf);
        buf
    }
    fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.clear();
        buf.reserve(9 + self.payload.len());
        buf.extend_from_slice(&self.stream.to_be_bytes());
        buf.push(self.kind);
        buf.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.payload);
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
    if kind > KIND_CREDIT_RETURN {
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

async fn write_hello<S: AsyncWrite + Unpin>(stream: &mut S, frame: &Frame) -> std::io::Result<()> {
    stream.write_all(&frame.encode()).await?;
    stream.flush().await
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

fn hello_ack(hello: &Frame, tunnel_name: &str, protocol: &str) -> Result<Frame> {
    if hello.kind != KIND_HELLO {
        bail!("P2P peer did not send hello");
    }
    let (visitor_proto, tunnel) = parse_hello(&hello.payload)?;
    if tunnel != tunnel_name {
        bail!("P2P hello names a different tunnel");
    }
    if (visitor_proto == "udp") != (protocol == "udp") {
        bail!("P2P visitor protocol {visitor_proto} does not match tunnel protocol {protocol}");
    }
    Ok(Frame::new(
        0,
        KIND_HELLO,
        hello_payload(&visitor_proto, tunnel_name),
    ))
}

// ───────────────────────────────────────────────────────────────────
// Noise handshake + encrypted record layer (#7 slice 3)
// ───────────────────────────────────────────────────────────────────

/// Handshake messages are tiny (ephemeral key + tag); anything
/// larger is not a peer speaking this protocol.
const MAX_HANDSHAKE_MSG: usize = 1024;
/// Cap on buffered ciphertext waiting for a blocked socket, so
/// a stalled peer applies backpressure instead of growing
/// memory (the frame queue upstream is bounded too).
const MAX_WRITE_BUFFER: usize = 256 * 1024;

async fn write_handshake_msg<S: AsyncWrite + Unpin>(
    stream: &mut S,
    msg: &[u8],
    deadline: Instant,
) -> Result<()> {
    let mut framed = Vec::with_capacity(2 + msg.len());
    framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    framed.extend_from_slice(msg);
    timeout_at(deadline, stream.write_all(&framed))
        .await
        .map_err(|_| anyhow!("P2P handshake write timed out"))??;
    timeout_at(deadline, stream.flush())
        .await
        .map_err(|_| anyhow!("P2P handshake flush timed out"))??;
    Ok(())
}

async fn read_handshake_msg<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut header = [0u8; 2];
    timeout_at(deadline, stream.read_exact(&mut header))
        .await
        .map_err(|_| anyhow!("P2P handshake read timed out"))??;
    let len = u16::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_HANDSHAKE_MSG {
        bail!("P2P handshake message size invalid: {len}");
    }
    let mut msg = vec![0u8; len];
    timeout_at(deadline, stream.read_exact(&mut msg))
        .await
        .map_err(|_| anyhow!("P2P handshake read timed out"))??;
    Ok(msg)
}

/// Run the NNpsk0 handshake over the KCP stream. Fail-closed:
/// wrong key, tampering, or a plaintext peer all error here,
/// before the hello or any application byte is exchanged.
async fn noise_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    mut hs: P2pHandshake,
    initiator: bool,
    deadline: Instant,
) -> Result<P2pTransport> {
    if initiator {
        let m1 = hs.write_message()?;
        write_handshake_msg(stream, &m1, deadline).await?;
        let m2 = read_handshake_msg(stream, deadline).await?;
        hs.read_message(&m2)?;
    } else {
        let m1 = read_handshake_msg(stream, deadline).await?;
        hs.read_message(&m1)?;
        let m2 = hs.write_message()?;
        write_handshake_msg(stream, &m2, deadline).await?;
    }
    if !hs.is_finished() {
        bail!("P2P handshake did not finish");
    }
    hs.into_transport()
}

/// AEAD record layer over the KCP stream: the mux byte stream
/// travels as `u16 BE len | ciphertext` records, each one
/// Noise transport message. Implements AsyncRead/AsyncWrite so
/// `spawn_channel` runs unchanged on top.
struct NoiseStream<S> {
    inner: S,
    transport: StdMutex<P2pTransport>,
    /// Ciphertext read from the wire, awaiting a full record.
    in_buf: Vec<u8>,
    /// Decrypted plaintext awaiting the reader.
    plain_buf: Vec<u8>,
    plain_pos: usize,
    /// Framed ciphertext awaiting the socket.
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<S> NoiseStream<S> {
    fn new(inner: S, transport: P2pTransport) -> Self {
        Self {
            inner,
            transport: StdMutex::new(transport),
            in_buf: Vec::new(),
            plain_buf: Vec::new(),
            plain_pos: 0,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.plain_pos < self.plain_buf.len() {
                let n = (self.plain_buf.len() - self.plain_pos).min(buf.remaining());
                buf.put_slice(&self.plain_buf[self.plain_pos..self.plain_pos + n]);
                self.plain_pos += n;
                if self.plain_pos == self.plain_buf.len() {
                    self.plain_buf.clear();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            // A complete record buffered? Decrypt it.
            if self.in_buf.len() >= 2 {
                let len = u16::from_be_bytes([self.in_buf[0], self.in_buf[1]]) as usize;
                if !(RECORD_TAG_LEN..=MAX_RECORD_LEN).contains(&len) {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("P2P record size invalid: {len}"),
                    )));
                }
                if self.in_buf.len() >= 2 + len {
                    let record: Vec<u8> = self.in_buf.drain(..2 + len).skip(2).collect();
                    let mut plain = Vec::new();
                    let result = self
                        .transport
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .decrypt(&record, &mut plain);
                    if let Err(e) = result {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            e.to_string(),
                        )));
                    }
                    self.plain_buf = plain;
                    self.plain_pos = 0;
                    continue;
                }
            }
            // Need more ciphertext.
            let mut tmp = [0u8; MAX_RECORD_LEN + 2];
            let mut read_buf = tokio::io::ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        // EOF: clean only at a record boundary.
                        if self.in_buf.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "P2P channel closed mid-record",
                        )));
                    }
                    self.in_buf.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // Flush buffered ciphertext first; apply backpressure
        // rather than buffering without bound.
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                if self.out_buf.len() - self.out_pos > MAX_WRITE_BUFFER {
                    return Poll::Pending;
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(MAX_RECORD_PLAINTEXT)];
        let mut record = Vec::new();
        let result = self
            .transport
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .encrypt(chunk, &mut record);
        if let Err(e) = result {
            return Poll::Ready(Err(std::io::Error::other(e.to_string())));
        }
        self.out_buf
            .extend_from_slice(&(record.len() as u16).to_be_bytes());
        self.out_buf.extend_from_slice(&record);
        // The frame writer flushes before waiting for more work.
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while this.out_pos < this.out_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.out_buf[this.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "P2P channel write returned zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if this.out_pos > 0 {
                        let pos = this.out_pos;
                        this.out_buf.drain(..pos);
                        this.out_pos = 0;
                    }
                    return Poll::Pending;
                }
            }
        }
        this.out_buf.clear();
        this.out_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// ───────────────────────────────────────────────────────────────────
// Channel
// ───────────────────────────────────────────────────────────────────

// Dropping a queued item (including on stream teardown) returns its budget.
type QueuedFrame = (Frame, OwnedSemaphorePermit);
type StreamMap = Arc<Mutex<HashMap<u32, mpsc::Sender<QueuedFrame>>>>;

async fn enqueue_frame(
    tx: &mpsc::Sender<QueuedFrame>,
    budget: &Arc<Semaphore>,
    frame: Frame,
) -> bool {
    let charge = frame_charge(frame.payload.len()) as u32;
    let Ok(permit) = budget.clone().acquire_many_owned(charge).await else {
        return false;
    };
    tx.send((frame, permit)).await.is_ok()
}

/// Receiver-side credit accounting. `outstanding` per stream is
/// granted-but-not-yet-consumed charge; the sum over streams plus
/// `pool_free` always equals QUEUED_PAYLOAD_BYTES, so a peer that
/// respects credit can never make the reader block on a full
/// stream queue or the shared budget.
#[derive(Default, Clone, Copy)]
struct CreditAccount {
    outstanding: usize,
    /// Sender has asked for (or is actively using) a full window;
    /// idle streams only hold the minimum grant.
    demand: bool,
}

#[derive(Default)]
struct CreditManager {
    pool_free: usize,
    outstanding: HashMap<u32, CreditAccount>,
    /// CREDIT frames computed but not yet handed to the writer
    /// queue (try_send failed); flushed on the next grant round.
    pending: Vec<Frame>,
}

impl CreditManager {
    fn new() -> Self {
        Self {
            pool_free: QUEUED_PAYLOAD_BYTES,
            outstanding: HashMap::new(),
            pending: Vec::new(),
        }
    }

    /// Grant every stream up to its fair-share window target,
    /// bounded by the free pool. Returns CREDIT frames to send.
    fn redistribute(&mut self) -> Vec<Frame> {
        let mut frames = std::mem::take(&mut self.pending);
        let n = self.outstanding.len();
        if n == 0 {
            return frames;
        }
        let target = (QUEUED_PAYLOAD_BYTES / n).clamp(CREDIT_WINDOW_MIN, CREDIT_WINDOW_MAX);
        // Demand streams first (full fair-share window), then idle
        // streams up to the minimum grant only, so idle connections
        // cannot starve an active stream of pool credit.
        let mut ids: Vec<u32> = self.outstanding.keys().copied().collect();
        ids.sort_by_key(|id| !self.outstanding[id].demand);
        for id in ids {
            let account = self.outstanding.get_mut(&id).unwrap();
            let want = if account.demand {
                target
            } else {
                CREDIT_WINDOW_MIN
            };
            if account.outstanding >= want || self.pool_free == 0 {
                continue;
            }
            let grant = (want - account.outstanding).min(self.pool_free);
            account.outstanding += grant;
            self.pool_free -= grant;
            frames.push(Frame::new(
                id,
                KIND_CREDIT,
                (grant as u32).to_be_bytes().to_vec(),
            ));
        }
        frames
    }
}

type CreditMap = Arc<Mutex<HashMap<u32, Arc<Semaphore>>>>;

/// One established direct channel. Cheap to clone; streams are
/// opened by the initiator side only.
#[derive(Clone)]
pub struct P2pChannel {
    frames: mpsc::Sender<Frame>,
    streams: StreamMap,
    /// Sender-side credit balances, one semaphore per stream;
    /// CREDIT frames add permits, data frames acquire them.
    credits: CreditMap,
    /// Receiver-side credit pool accounting.
    credit_mgr: Arc<StdMutex<CreditManager>>,
    /// A pending-credit flusher task is running.
    credit_flushing: Arc<AtomicBool>,
    next_id: Arc<AtomicU32>,
    closed: CancellationToken,
    last_seen: Arc<Mutex<Instant>>,
    /// Outstanding pings by sequence number (payload of the
    /// ping frame, echoed in the pong) for exact RTT matching.
    /// Matching a pong to merely the most recent ping poisons
    /// the sample under queueing: at the 250ms pacing cadence
    /// with RTT above that, the measured "RTT" is just the
    /// phase since the last ping, the delay-gradient baseline
    /// collapses toward zero, and every later sample reads as
    /// queueing -- the rate halves to the floor and stays.
    ping_sent: Arc<StdMutex<HashMap<u64, Instant>>>,
    ping_seq: Arc<AtomicU64>,
    rtt_micros: Arc<AtomicU64>,
}

impl P2pChannel {
    pub fn is_alive(&self) -> bool {
        !self.closed.is_cancelled()
    }

    /// Last ping/pong round-trip in milliseconds (#7 slice 4),
    /// `None` until the first pong comes back.
    pub fn rtt_ms(&self) -> Option<f64> {
        match self.rtt_micros.load(Ordering::SeqCst) {
            0 => None,
            us => Some(us as f64 / 1000.0),
        }
    }

    async fn silence(&self) -> Duration {
        self.last_seen.lock().await.elapsed()
    }

    /// Register both credit directions for a new stream and grant
    /// the peer its initial window for sending to us.
    async fn register_stream(&self, id: u32) {
        self.credits
            .lock()
            .await
            .insert(id, Arc::new(Semaphore::new(0)));
        self.credit_mgr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outstanding
            .insert(id, CreditAccount::default());
        self.grant_credits();
    }

    /// Compute pending grants and hand them to the writer queue
    /// without blocking the caller (a consumer draining its
    /// stream must never stall on the writer). Frames that do
    /// not fit stay pending for the next round.
    fn grant_credits(&self) {
        let frames = self
            .credit_mgr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .redistribute();
        for frame in frames {
            self.queue_control(frame);
        }
    }

    /// Hand a control frame to the writer queue without blocking;
    /// if full it rides the pending-credit flusher.
    fn queue_control(&self, frame: Frame) {
        if self.frames.try_send(frame.clone()).is_ok() {
            return;
        }
        self.credit_mgr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .push(frame);
        self.flush_pending();
    }

    fn flush_pending(&self) {
        if self.credit_flushing.swap(true, Ordering::SeqCst) {
            return;
        }
        let channel = self.clone();
        tokio::spawn(async move {
            loop {
                let pending = std::mem::take(
                    &mut channel
                        .credit_mgr
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pending,
                );
                if pending.is_empty() {
                    channel.credit_flushing.store(false, Ordering::SeqCst);
                    let more = !channel
                        .credit_mgr
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pending
                        .is_empty();
                    if !more || channel.credit_flushing.swap(true, Ordering::SeqCst) {
                        break;
                    }
                    continue;
                }
                for frame in pending {
                    if channel
                        .closed
                        .run_until_cancelled(channel.frames.send(frame))
                        .await
                        .is_none()
                    {
                        channel.credit_flushing.store(false, Ordering::SeqCst);
                        return;
                    }
                }
            }
        });
    }

    /// Return this stream's unused sender credit to the peer pool
    /// (send side finished: shutdown, close, or stream dropped),
    /// so completed streams cannot starve active ones.
    fn return_credit(&self, id: u32, credit: &Arc<Semaphore>) {
        let available = credit.available_permits();
        if available == 0 {
            return;
        }
        if let Ok(permit) = credit.try_acquire_many(available as u32) {
            permit.forget();
            self.queue_control(Frame::new(
                id,
                KIND_CREDIT_RETURN,
                (available as u32).to_be_bytes().to_vec(),
            ));
        }
    }

    /// A queued data frame was dequeued by its consumer: return
    /// its charge to the pool and re-grant.
    fn credit_consumed(&self, id: u32, charge: usize) {
        {
            let mut mgr = self.credit_mgr.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(account) = mgr.outstanding.get_mut(&id) {
                account.demand = true;
                let returned = charge.min(account.outstanding);
                account.outstanding -= returned;
                mgr.pool_free += returned;
            }
        }
        self.grant_credits();
    }

    /// Receiver for this stream is gone: return its outstanding
    /// credit to the pool for the remaining streams.
    fn credit_unregister(&self, id: u32) {
        {
            let mut mgr = self.credit_mgr.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(account) = mgr.outstanding.remove(&id) {
                mgr.pool_free += account.outstanding;
            }
        }
        self.grant_credits();
    }

    /// Open a stream to the responder's backend. `None` when the
    /// channel is dead or the stream cap is hit.
    pub async fn open_stream(&self) -> Option<MuxStream> {
        if !self.is_alive() {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(STREAM_QUEUE + STREAM_BURST);
        {
            let mut streams = self.streams.lock().await;
            if streams.len() >= MAX_STREAMS {
                return None;
            }
            streams.insert(id, tx);
        }
        // OPEN first, then the initial CREDIT grant for the
        // reverse direction, so the peer's reader registers the
        // stream before it sees credit for it.
        if !self.send(Frame::new(id, KIND_OPEN, Vec::new())).await {
            self.forget_stream(id).await;
            return None;
        }
        self.register_stream(id).await;
        let credit = self.credits.lock().await.get(&id).cloned();
        Some(MuxStream {
            id,
            credit,
            rx: StreamReceiver {
                rx,
                id,
                channel: self.clone(),
            },
            channel: self.clone(),
        })
    }

    async fn send(&self, frame: Frame) -> bool {
        if matches!(frame.kind, KIND_SHUTDOWN_WRITE | KIND_CLOSE) {
            if let Some(credit) = self.credits.lock().await.get(&frame.stream).cloned() {
                self.return_credit(frame.stream, &credit);
            }
        }
        if frame.kind == KIND_DATA {
            // Wait for receiver credit before entering the shared
            // writer queue: a slow consumer stalls only this
            // stream's sender, never other streams or ping.
            let credit = self.credits.lock().await.get(&frame.stream).cloned();
            let Some(credit) = credit else {
                return false;
            };
            let charge = frame_charge(frame.payload.len()) as u32;
            if credit.available_permits() < charge as usize {
                // Ask the receiver for a full window; it grants
                // from the shared pool, ahead of idle streams.
                self.queue_control(Frame::new(frame.stream, KIND_CREDIT_REQ, Vec::new()));
            }
            let acquired = self
                .closed
                .run_until_cancelled(credit.acquire_many_owned(charge))
                .await;
            match acquired {
                Some(Ok(permit)) => permit.forget(),
                _ => return false,
            }
        }
        matches!(
            self.closed
                .run_until_cancelled(self.frames.send(frame))
                .await,
            Some(Ok(()))
        )
    }

    async fn forget_stream(&self, id: u32) {
        self.streams.lock().await.remove(&id);
        if let Some(credit) = self.credits.lock().await.remove(&id) {
            credit.close();
        }
    }
}

/// Per-stream inbound queue receiver. Dequeueing a data frame
/// returns its credit charge to the pool, whoever the consumer
/// is; dropping the receiver unregisters the stream.
pub(crate) struct StreamReceiver {
    rx: mpsc::Receiver<QueuedFrame>,
    id: u32,
    channel: P2pChannel,
}

impl StreamReceiver {
    async fn recv(&mut self) -> Option<QueuedFrame> {
        let (frame, permit) = self.rx.recv().await?;
        if frame.kind == KIND_DATA {
            self.channel
                .credit_consumed(self.id, frame_charge(frame.payload.len()));
        }
        Some((frame, permit))
    }
}

impl Drop for StreamReceiver {
    fn drop(&mut self) {
        self.channel.credit_unregister(self.id);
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
    rx: StreamReceiver,
    channel: P2pChannel,
    credit: Option<Arc<Semaphore>>,
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        if let Some(credit) = &self.credit {
            self.channel.return_credit(self.id, credit);
        }
    }
}

impl MuxStream {
    /// Take the inbound receiver out (responder-side wiring in
    /// tests); sender credit is returned as on drop.
    #[cfg(test)]
    fn into_receiver(self) -> StreamReceiver {
        let this = std::mem::ManuallyDrop::new(self);
        if let Some(credit) = &this.credit {
            this.channel.return_credit(this.id, credit);
        }
        // SAFETY: `this` is never dropped after moving rx out.
        unsafe { std::ptr::read(&this.rx) }
    }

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
            let (frame, _) = self.rx.recv().await?;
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

/// Writer-egress pacing settings from `[p2p]` config.
#[derive(Clone, Copy)]
pub struct PacingSettings {
    mode: PacingMode,
    queue_target: Duration,
    compete: bool,
}

/// FEC settings for one direct channel, present only when
/// the broker negotiated FEC (both peers enabled it).
pub fn fec_settings(cfg: &P2pConfig, negotiated: bool) -> Option<FecSettings> {
    (negotiated && cfg.fec.enabled).then(|| FecSettings {
        gen: cfg.fec.gen as usize,
        target: cfg.fec.target,
        max_overhead: cfg.fec.max_overhead,
        reorder: Duration::from_millis(cfg.fec.reorder_ms as u64),
    })
}

/// Obfs padding/jitter settings for one direct channel,
/// present only when the broker negotiated obfs (both
/// peers enabled it). `None` = plain datagrams,
/// byte-for-byte.
pub fn obfs_settings(cfg: &P2pConfig, negotiated: bool) -> Option<ObfsSettings> {
    (negotiated && cfg.obfs.enabled).then(|| ObfsSettings {
        buckets: cfg.obfs.pad_buckets.clone(),
        jitter: Duration::from_millis(cfg.obfs.jitter_ms as u64),
    })
}

/// KCP transport for the direct channel: plain (historical,
/// byte-for-byte) or FEC-wrapped when negotiated.
enum DirectTransport {
    Plain(AnyTransport),
    Fec(FecTransport<AnyTransport>),
}

impl DirectTransport {
    fn new(
        flows: Vec<(UdpSocket, SocketAddr)>,
        probe_interval: Duration,
        fec: Option<FecSettings>,
        obfs: Option<ObfsSettings>,
    ) -> Self {
        // Obfs is the bottom layer: FEC datagrams and
        // multipath probes are padded on the wire too.
        let inner = AnyTransport::from_flows(flows, probe_interval, obfs);
        match fec {
            Some(settings) => Self::Fec(FecTransport::new(inner, settings)),
            None => Self::Plain(inner),
        }
    }
}

impl kcp_tokio::Transport for DirectTransport {
    type Addr = SocketAddr;
    async fn send_to(&self, buf: &[u8], target: &SocketAddr) -> std::io::Result<usize> {
        match self {
            Self::Plain(t) => kcp_tokio::Transport::send_to(t, buf, target).await,
            Self::Fec(t) => kcp_tokio::Transport::send_to(t, buf, target).await,
        }
    }
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Self::Plain(t) => kcp_tokio::Transport::recv_from(t, buf).await,
            Self::Fec(t) => kcp_tokio::Transport::recv_from(t, buf).await,
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Plain(t) => kcp_tokio::Transport::local_addr(t),
            Self::Fec(t) => kcp_tokio::Transport::local_addr(t),
        }
    }
}

impl PacingSettings {
    pub fn off() -> Self {
        Self {
            mode: PacingMode::Off,
            queue_target: Duration::from_millis(30),
            compete: true,
        }
    }
    pub fn from_config(cfg: &P2pConfig) -> Self {
        Self {
            // Config validation already rejected bad values.
            mode: PacingMode::parse(&cfg.pacing).unwrap_or(PacingMode::Off),
            queue_target: Duration::from_millis(cfg.pacing_queue_target_ms as u64),
            compete: cfg.pacing_compete,
        }
    }
}

/// Paced writer loop: control frames jump the queue, data
/// frames go through per-stream DRR + token bucket. The delay
/// gradient adjusts the bucket rate on each new ping/pong RTT
/// sample (existing 5s heartbeat, no extra probes).
async fn write_frames_paced<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_rx: &mut mpsc::Receiver<Frame>,
    settings: PacingSettings,
    rtt_micros: &AtomicU64,
) -> std::io::Result<()> {
    let start = Instant::now();
    let mut gradient = DelayGradient::new(settings.mode, settings.queue_target, settings.compete);
    let mut bucket = TokenBucket::new(gradient.rate(), MAX_FRAME_PAYLOAD as u64, Duration::ZERO);
    let mut data: DrrScheduler<Frame> = DrrScheduler::new(TCP_CHUNK);
    let mut control: VecDeque<Frame> = VecDeque::new();
    let mut encoded = Vec::new();
    let mut last_rtt_us = 0u64;
    let mut sent_window_bytes = 0u64;
    let mut window_start = Instant::now();
    let mut rx_open = true;
    loop {
        // Drain everything available into the fair queues.
        if rx_open {
            loop {
                match frame_rx.try_recv() {
                    Ok(frame) if frame.kind == KIND_DATA => data.push(frame.stream, frame),
                    Ok(frame) => control.push_back(frame),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        rx_open = false;
                        break;
                    }
                }
            }
        }
        if control.is_empty() && data.is_empty() {
            if !rx_open {
                return Ok(());
            }
            match frame_rx.recv().await {
                Some(frame) if frame.kind == KIND_DATA => data.push(frame.stream, frame),
                Some(frame) => control.push_back(frame),
                None => return Ok(()),
            }
            continue;
        }
        // New RTT sample -> gradient step.
        let rtt_us = rtt_micros.load(Ordering::SeqCst);
        if rtt_us != 0 && rtt_us != last_rtt_us {
            last_rtt_us = rtt_us;
            let elapsed = window_start.elapsed().as_secs_f64().max(0.001);
            let measured = (sent_window_bytes as f64 / elapsed) as u64;
            sent_window_bytes = 0;
            window_start = Instant::now();
            let rate = gradient.on_rtt(Duration::from_micros(rtt_us), measured, start.elapsed());
            tracing::debug!(rtt_ms = rtt_us / 1000, measured_bps = measured, rate_bps = rate, "pacing gradient step");
            bucket.set_rate(rate, start.elapsed());
        }
        if let Some(frame) = control.pop_front() {
            frame.encode_into(&mut encoded);
            writer.write_all(&encoded).await?;
            if control.is_empty() && data.is_empty() {
                writer.flush().await?;
            }
            continue;
        }
        // Peek cost via a pop; if tokens are short, hold the
        // frame and sleep interruptibly so control frames and
        // cancellation are not stuck behind pacing.
        let (_, frame) = data.pop(|f| f.payload.len() + 9).unwrap();
        let cost = frame.payload.len() + 9;
        let wait = bucket.wait_for(cost, start.elapsed());
        if !wait.is_zero() {
            tokio::select! {
                _ = sleep(wait) => {}
                incoming = frame_rx.recv(), if rx_open => {
                    match incoming {
                        Some(f) if f.kind == KIND_DATA => data.push(f.stream, f),
                        Some(f) => control.push_back(f),
                        None => rx_open = false,
                    }
                    // Re-queue held frame at its stream head is
                    // not supported; send it after the wait
                    // regardless (bounded by one frame's wait).
                    sleep(wait).await;
                }
            }
        }
        bucket.consume(cost, start.elapsed());
        sent_window_bytes += cost as u64;
        frame.encode_into(&mut encoded);
        writer.write_all(&encoded).await?;
        if control.is_empty() && data.is_empty() && frame_rx.is_empty() {
            writer.flush().await?;
        }
    }
}

/// Spawn reader/writer/ping tasks over an established stream
/// (hello already exchanged). `on_open` is responder-side: a new
/// stream id + its frame receiver, to be wired to the backend.
/// Initiator passes a handler that closes unexpected opens.
#[cfg(test)]
fn spawn_channel<S>(
    stream: S,
    cancel: CancellationToken,
    on_open: Arc<dyn Fn(u32, StreamReceiver, P2pChannel) + Send + Sync>,
) -> P2pChannel
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    spawn_channel_paced(stream, cancel, on_open, PacingSettings::off())
}

fn spawn_channel_paced<S>(
    stream: S,
    cancel: CancellationToken,
    on_open: Arc<dyn Fn(u32, StreamReceiver, P2pChannel) + Send + Sync>,
    pacing: PacingSettings,
) -> P2pChannel
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Frame>(FRAME_QUEUE);
    let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
    // A transport failure must stop sibling tasks, not the parent session.
    let cancel = cancel.child_token();
    let last_seen = Arc::new(Mutex::new(Instant::now()));

    let channel = P2pChannel {
        frames: frame_tx,
        streams: Arc::clone(&streams),
        credits: Arc::new(Mutex::new(HashMap::new())),
        credit_mgr: Arc::new(StdMutex::new(CreditManager::new())),
        credit_flushing: Arc::new(AtomicBool::new(false)),
        next_id: Arc::new(AtomicU32::new(1)),
        closed: cancel.clone(),
        last_seen: Arc::clone(&last_seen),
        ping_sent: Arc::new(StdMutex::new(HashMap::new())),
        ping_seq: Arc::new(AtomicU64::new(0)),
        rtt_micros: Arc::new(AtomicU64::new(0)),
    };

    // Writer: frames -> wire. Any write error kills the channel.
    {
        let cancel = cancel.clone();
        let rtt_micros = Arc::clone(&channel.rtt_micros);
        tokio::spawn(async move {
            let write_frames = async {
                if pacing.mode.is_off() {
                    let mut encoded = Vec::new();
                    while let Some(frame) = frame_rx.recv().await {
                        frame.encode_into(&mut encoded);
                        writer.write_all(&encoded).await?;
                        // Flush the last buffered ciphertext before waiting for
                        // more work, rather than relying on the next heartbeat.
                        if frame_rx.is_empty() {
                            writer.flush().await?;
                        }
                    }
                    Ok::<_, std::io::Error>(())
                } else {
                    write_frames_paced(&mut writer, &mut frame_rx, pacing, &rtt_micros).await
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => {}
                result = write_frames => {
                    if let Err(e) = result {
                        tracing::warn!(error = %e, "P2P channel writer failed; closing channel");
                    }
                }
            }
            cancel.cancel();
            drop(frame_rx);
            // Allow KCP to drain, but never pin the transport indefinitely.
            let _ = tokio::time::timeout(CHANNEL_SILENCE_LIMIT, writer.shutdown()).await;
        });
    }

    // Reader: wire -> per-stream queues. EOF/error kills the
    // channel and drops every stream sender, ending copy tasks.
    {
        let channel = channel.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let budget = Arc::new(Semaphore::new(QUEUED_PAYLOAD_BYTES));
            loop {
                let frame = tokio::select! {
                    _ = cancel.cancelled() => break,
                    frame = read_frame(&mut reader) => match frame {
                        Ok(f) => f,
                        Err(e) => {
                            // EOF mid-frame vs clean close vs protocol
                            // violation: the reason distinguishes a
                            // vanished peer from a broken one.
                            tracing::warn!(error = %e, "P2P channel reader failed; closing channel");
                            break;
                        }
                    },
                };
                *channel.last_seen.lock().await = Instant::now();
                match frame.kind {
                    KIND_PING => {
                        // Echo the sequence payload so the peer
                        // can match this pong to its ping.
                        let _ = channel.send(Frame::new(0, KIND_PONG, frame.payload)).await;
                    }
                    KIND_PONG => {
                        let mut sent_map =
                            channel.ping_sent.lock().unwrap_or_else(|e| e.into_inner());
                        let sent = if frame.payload.len() == 8 {
                            let seq = u64::from_be_bytes(frame.payload[..8].try_into().unwrap());
                            sent_map.remove(&seq)
                        } else if sent_map.len() == 1 {
                            // Old peer, empty pong: unambiguous
                            // only with one ping outstanding.
                            let seq = *sent_map.keys().next().unwrap();
                            sent_map.remove(&seq)
                        } else {
                            None
                        };
                        if let Some(sent) = sent {
                            channel
                                .rtt_micros
                                .store(sent.elapsed().as_micros().max(1) as u64, Ordering::SeqCst);
                        }
                    }
                    KIND_HELLO => {}
                    KIND_CREDIT => {
                        let amount = if frame.payload.len() == 4 {
                            u32::from_be_bytes(frame.payload[..4].try_into().unwrap()) as usize
                        } else {
                            0
                        };
                        if amount == 0 || amount > QUEUED_PAYLOAD_BYTES {
                            tracing::warn!(
                                stream = frame.stream,
                                amount,
                                "P2P credit frame invalid; closing channel"
                            );
                            break;
                        }
                        if let Some(credit) =
                            channel.credits.lock().await.get(&frame.stream).cloned()
                        {
                            credit.add_permits(amount);
                        }
                    }
                    KIND_CREDIT_REQ => {
                        {
                            let mut mgr =
                                channel.credit_mgr.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(account) = mgr.outstanding.get_mut(&frame.stream) {
                                account.demand = true;
                            }
                        }
                        channel.grant_credits();
                    }
                    KIND_CREDIT_RETURN => {
                        let amount = if frame.payload.len() == 4 {
                            u32::from_be_bytes(frame.payload[..4].try_into().unwrap()) as usize
                        } else {
                            0
                        };
                        {
                            let mut mgr =
                                channel.credit_mgr.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(account) = mgr.outstanding.get_mut(&frame.stream) {
                                let returned = amount.min(account.outstanding);
                                account.outstanding -= returned;
                                account.demand = false;
                                mgr.pool_free += returned;
                            }
                        }
                        channel.grant_credits();
                    }
                    KIND_OPEN => {
                        let (tx, rx) = mpsc::channel(STREAM_QUEUE + STREAM_BURST);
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
                            channel.register_stream(frame.stream).await;
                            on_open(
                                frame.stream,
                                StreamReceiver {
                                    rx,
                                    id: frame.stream,
                                    channel: channel.clone(),
                                },
                                channel.clone(),
                            );
                        } else {
                            let _ = channel
                                .send(Frame::new(frame.stream, KIND_CLOSE, Vec::new()))
                                .await;
                        }
                    }
                    KIND_DATA | KIND_SHUTDOWN_WRITE | KIND_CLOSE => {
                        let id = frame.stream;
                        let closing = frame.kind == KIND_CLOSE;
                        let tx = channel.streams.lock().await.get(&id).cloned();
                        if let Some(tx) = tx {
                            // A credit-respecting peer can never fill this
                            // queue or the budget, so this await only
                            // blocks for a peer violating its window.
                            let send = enqueue_frame(&tx, &budget, frame);
                            let Some(sent) = cancel.run_until_cancelled(send).await else {
                                break;
                            };
                            if !sent {
                                channel.forget_stream(id).await;
                                continue;
                            }
                        }
                        if closing {
                            channel.forget_stream(id).await;
                        }
                    }
                    _ => break, // read_frame already rejects unknown kinds
                }
            }
            cancel.cancel();
            channel.streams.lock().await.clear();
        });
    }

    // Ping: keep NAT mapping + KCP warm, detect silence.
    {
        let channel = channel.clone();
        let ping_interval = if pacing.mode.is_off() {
            PING_INTERVAL
        } else {
            PACING_PING_INTERVAL
        };
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = sleep(ping_interval) => {}
                }
                if !channel.is_alive() {
                    break;
                }
                if channel.silence().await > CHANNEL_SILENCE_LIMIT {
                    tracing::warn!("P2P channel silent too long; marking dead");
                    cancel.cancel();
                    break;
                }
                // With pacing on, keep one ping outstanding:
                // samples then arrive at most once per RTT
                // epoch, and an old peer's empty pong stays
                // unambiguous. A ping unanswered for 2s is
                // presumed lost and a fresh one goes out.
                if !pacing.mode.is_off() {
                    let outstanding = channel
                        .ping_sent
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .values()
                        .any(|sent| sent.elapsed() < Duration::from_secs(2));
                    if outstanding {
                        continue;
                    }
                }
                let seq = channel.ping_seq.fetch_add(1, Ordering::SeqCst);
                {
                    let mut sent_map = channel.ping_sent.lock().unwrap_or_else(|e| e.into_inner());
                    sent_map.retain(|_, sent| sent.elapsed() < Duration::from_secs(15));
                    sent_map.insert(seq, Instant::now());
                }
                if !channel
                    .send(Frame::new(0, KIND_PING, seq.to_be_bytes().to_vec()))
                    .await
                {
                    break;
                }
            }
        });
    }

    channel
}

/// Initiator: KCP-connect over the punched socket, run the
/// Noise handshake (PSK = the tunnel's `secretKey`), exchange
/// hellos inside the encryption, return the channel. The
/// handshake write also kicks the KCP handshake immediately
/// (no probe byte into any backend: the responder consumes the
/// handshake and hello itself).
#[allow(clippy::too_many_arguments)]
pub async fn connect_initiator(
    flows: Vec<(UdpSocket, SocketAddr)>,
    tunnel_name: &str,
    protocol: &str,
    secret_key: &[u8; 32],
    deadline: Instant,
    cancel: CancellationToken,
    pacing: PacingSettings,
    probe_interval: Duration,
    fec: Option<FecSettings>,
    obfs: Option<ObfsSettings>,
) -> Result<P2pChannel> {
    use kcp_tokio::KcpStream;
    // flows[0] is the primary; one flow keeps the plain
    // UdpTransport path byte-for-byte (paths = 1 golden).
    let peer = flows[0].1;
    for (sock, _) in &flows {
        orbien_core::transport::tune_udp_socket_buffers(sock);
    }
    let mut stream = KcpStream::connect_with_transport(
        Arc::new(DirectTransport::new(flows, probe_interval, fec, obfs)),
        peer,
        kcp_config(),
    )
    .await
    .map_err(|e| anyhow!("P2P KCP connect failed: {e}"))?;
    let hs = P2pHandshake::initiator(secret_key, tunnel_name)?;
    let transport = noise_handshake(&mut stream, hs, true, deadline)
        .await
        .map_err(|e| {
            tracing::warn!(tunnel = %tunnel_name, error = %e, "P2P handshake failed (initiator)");
            e
        })?;
    let mut stream = NoiseStream::new(stream, transport);
    let hello = Frame::new(0, KIND_HELLO, hello_payload(protocol, tunnel_name));
    timeout_at(deadline, write_hello(&mut stream, &hello))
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
    Ok(spawn_channel_paced(
        stream,
        cancel,
        Arc::new(|id, _rx, channel| {
            // Initiator never accepts opens.
            tokio::spawn(async move {
                let _ = channel.send(Frame::new(id, KIND_CLOSE, Vec::new())).await;
                channel.forget_stream(id).await;
            });
        }),
        pacing,
    ))
}

/// Responder: KCP-accept over the punched socket, run the
/// Noise handshake (a peer without the tunnel's `secretKey`
/// never gets past this), verify the encrypted hello names
/// this tunnel and a compatible protocol, then serve streams
/// to the local backend until the channel dies or `cancel`
/// fires. `protocol` is the tunnel's configured protocol;
/// `service` its local backend `host:port`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_responder(
    flows: Vec<(UdpSocket, SocketAddr)>,
    tunnel_name: &str,
    protocol: &str,
    service: &str,
    secret_key: &[u8; 32],
    deadline: Instant,
    cancel: CancellationToken,
    pacing: PacingSettings,
    probe_interval: Duration,
    fec: Option<FecSettings>,
    obfs: Option<ObfsSettings>,
) -> Result<()> {
    use kcp_tokio::KcpListener;
    for (sock, _) in &flows {
        orbien_core::transport::tune_udp_socket_buffers(sock);
    }
    let mut listener = KcpListener::with_transport(
        Arc::new(DirectTransport::new(flows, probe_interval, fec, obfs)),
        kcp_config(),
    )
    .await
    .map_err(|e| anyhow!("P2P KCP listener failed: {e}"))?;
    let (mut stream, _peer) = timeout_at(deadline, listener.accept())
        .await
        .map_err(|_| anyhow!("P2P KCP accept timed out"))?
        .map_err(|e| anyhow!("P2P KCP accept failed: {e}"))?;
    let hs = P2pHandshake::responder(secret_key, tunnel_name)?;
    let transport = noise_handshake(&mut stream, hs, false, deadline)
        .await
        .map_err(|e| {
            tracing::warn!(tunnel = %tunnel_name, error = %e, "P2P handshake failed (responder); refusing channel");
            e
        })?;
    let mut stream = NoiseStream::new(stream, transport);
    let hello = timeout_at(deadline, read_frame(&mut stream))
        .await
        .map_err(|_| anyhow!("P2P hello read timed out"))??;
    let ack = hello_ack(&hello, tunnel_name, protocol)?;
    let want_udp = protocol == "udp";
    timeout_at(deadline, write_hello(&mut stream, &ack))
        .await
        .map_err(|_| anyhow!("P2P hello ack write timed out"))??;

    let service = service.to_string();
    let tunnel_name = tunnel_name.to_string();
    let channel = spawn_channel_paced(
        stream,
        cancel.clone(),
        Arc::new(move |id, rx, channel| {
            let service = service.clone();
            tokio::spawn(async move {
                let serve = async {
                    if want_udp {
                        serve_udp_stream(id, rx, &channel, &service).await
                    } else {
                        serve_tcp_stream(id, rx, &channel, &service).await
                    }
                };
                let Some(result) = channel.closed.run_until_cancelled(serve).await else {
                    return;
                };
                if let Err(e) = result {
                    tracing::debug!(stream = id, error = %e, "P2P backend stream ended");
                }
                let _ = channel.send(Frame::new(id, KIND_CLOSE, Vec::new())).await;
                channel.forget_stream(id).await;
            });
        }),
        pacing,
    );
    tracing::info!(tunnel = %tunnel_name, "P2P direct channel established (responder)");

    // Hold the listener (its routing task) and serve until the
    // channel dies or the session ends.
    channel.closed.cancelled().await;
    drop(listener);
    Ok(())
}

/// Responder stream -> local TCP backend, both directions,
/// half-close preserved.
async fn serve_tcp_stream(
    id: u32,
    mut rx: StreamReceiver,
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
        while let Some((frame, _)) = rx.recv().await {
            match frame.kind {
                KIND_DATA => {
                    if backend_tx.write_all(&frame.payload).await.is_err() {
                        break;
                    }
                }
                // Shut down this half below, but let from_backend drain its
                // reply. Waiting for CLOSE here deadlocks after both FINs.
                KIND_SHUTDOWN_WRITE | KIND_CLOSE => break,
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
    mut rx: StreamReceiver,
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
            while let Some((frame, _)) = rx.recv().await {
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

/// Visitor negotiation state (#7). Logged on change and
/// reported to the server / desktop (#7 slice 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pState {
    Negotiating,
    Direct,
    Relay,
    Failed,
}

impl P2pState {
    fn wire(self) -> P2pVisitorState {
        match self {
            Self::Negotiating => P2pVisitorState::Negotiating,
            Self::Direct => P2pVisitorState::Direct,
            Self::Relay => P2pVisitorState::Relay,
            Self::Failed => P2pVisitorState::Failed,
        }
    }
}

/// Sink for visitor status reports (#7 slice 4): the session
/// layer forwards them to the server (when it advertised
/// `p2p-status-v1`) and to the desktop's read-only listing.
/// Must not block — reports are droppable.
pub type OnP2pStatus = Arc<dyn Fn(P2pStatusReport) + Send + Sync>;

/// How often a Direct visitor re-reports, so the server-side
/// entry's age stays meaningful and RTT stays fresh.
const STATUS_REPORT_INTERVAL: Duration = Duration::from_secs(10);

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
    visitor: P2pVisitorConfig,
    on_status: OnP2pStatus,
    /// Last report sent (state + RTT bucket + when), for dedupe:
    /// state changes always report; an unchanged state re-reports
    /// only every [`STATUS_REPORT_INTERVAL`].
    last_report: StdMutex<Option<(P2pState, Option<i64>, Instant)>>,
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
        self.report(state, None);
    }

    /// Report the current state (+ RTT while Direct) unless an
    /// identical report went out within the report interval.
    fn report(&self, state: P2pState, rtt_ms: Option<f64>) {
        let bucket = rtt_ms.map(|r| (r * 10.0) as i64);
        {
            let mut last = self.last_report.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((s, b, at)) = *last {
                if s == state && b == bucket && at.elapsed() < STATUS_REPORT_INTERVAL {
                    return;
                }
            }
            *last = Some((state, bucket, Instant::now()));
        }
        (self.on_status)(P2pStatusReport {
            visitor_name: self.visitor.name.clone(),
            tunnel_name: self.visitor.tunnel_name.clone(),
            peer_session_id: self.visitor.peer_session_id.clone(),
            state: state.wire(),
            rtt_ms: if state == P2pState::Direct {
                rtt_ms
            } else {
                None
            },
        });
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
    on_status: OnP2pStatus,
    cancel: CancellationToken,
) {
    let shared = Arc::new(VisitorShared {
        state: Mutex::new(P2pState::Negotiating),
        channel: Mutex::new(None),
        changed: Notify::new(),
        visitor: visitor.clone(),
        on_status,
        last_report: StdMutex::new(None),
        ever_failed: AtomicBool::new(false),
    });
    // Initial report, so the dashboard shows the visitor from
    // the start instead of only after the first state change.
    shared.report(P2pState::Negotiating, None);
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
                                _ = channel.closed.cancelled() => break,
                                _ = sleep(Duration::from_millis(250)) => {
                                    shared.report(P2pState::Direct, channel.rtt_ms());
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
                    channel
                        .closed
                        .run_until_cancelled(copy_tcp_app(app, stream))
                        .await;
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

    /// Read the next non-CREDIT frame from a raw peer socket.
    async fn read_frame_skip_credit<R: AsyncRead + Unpin>(reader: &mut R) -> Frame {
        loop {
            let frame = read_frame(reader).await.unwrap();
            if !matches!(
                frame.kind,
                KIND_CREDIT | KIND_CREDIT_REQ | KIND_CREDIT_RETURN
            ) {
                return frame;
            }
        }
    }

    #[test]
    fn frame_roundtrip_and_limits() {
        let frame = Frame::new(7, KIND_DATA, b"hello".to_vec());
        let mut bytes = Frame::new(8, KIND_DATA, vec![1; 1024]).encode();
        let ptr = bytes.as_ptr();
        frame.encode_into(&mut bytes);
        assert_eq!(bytes.as_ptr(), ptr);
        assert_eq!(bytes, frame.encode());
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
    fn hello_requires_matching_protocol() {
        let hello = Frame::new(0, KIND_HELLO, hello_payload("tcp", "svc"));
        assert_eq!(hello_ack(&hello, "svc", "tcp").unwrap(), hello);
        assert_eq!(
            hello_ack(&hello, "svc", "udp").unwrap_err().to_string(),
            "P2P visitor protocol tcp does not match tunnel protocol udp"
        );
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(negotiate_backoff(1), Duration::from_secs(1));
        assert_eq!(negotiate_backoff(2), Duration::from_secs(2));
        assert_eq!(negotiate_backoff(3), Duration::from_secs(4));
        assert_eq!(negotiate_backoff(5), Duration::from_secs(16));
        assert_eq!(negotiate_backoff(20), Duration::from_secs(30));
    }

    async fn noise_pair(
        capacity: usize,
    ) -> (
        NoiseStream<tokio::io::DuplexStream>,
        NoiseStream<tokio::io::DuplexStream>,
    ) {
        let (a, b) = tokio::io::duplex(capacity);
        let key = [3u8; 32];
        let deadline = Instant::now() + Duration::from_secs(5);
        tokio::join!(
            async {
                let mut a = a;
                let hs = P2pHandshake::initiator(&key, "svc").unwrap();
                let t = noise_handshake(&mut a, hs, true, deadline).await.unwrap();
                NoiseStream::new(a, t)
            },
            async {
                let mut b = b;
                let hs = P2pHandshake::responder(&key, "svc").unwrap();
                let t = noise_handshake(&mut b, hs, false, deadline).await.unwrap();
                NoiseStream::new(b, t)
            },
        )
    }

    #[tokio::test]
    async fn encrypted_channel_flushes_last_frame_under_backpressure() {
        // The record cannot fit in the pipe. No further write or ping
        // should be needed to deliver its tail.
        let (a, mut b) = noise_pair(64).await;
        let cancel = CancellationToken::new();
        let channel = spawn_channel(a, cancel.clone(), Arc::new(|_, _, _| unreachable!()));
        let stream = channel.open_stream().await.unwrap();
        // Consume OPEN + initial CREDIT, then grant credit back so
        // the data frame may enter the writer queue.
        assert_eq!(read_frame(&mut b).await.unwrap().kind, KIND_OPEN);
        assert_eq!(read_frame(&mut b).await.unwrap().kind, KIND_CREDIT);
        let grant = Frame::new(
            stream.id(),
            KIND_CREDIT,
            (CREDIT_WINDOW_MIN as u32).to_be_bytes().to_vec(),
        );
        b.write_all(&grant.encode()).await.unwrap();
        b.flush().await.unwrap();
        let frame = Frame::new(stream.id(), KIND_DATA, vec![42; 1024]);
        assert!(channel.send(frame.clone()).await);
        let received = tokio::time::timeout(Duration::from_secs(1), read_frame_skip_credit(&mut b))
            .await
            .expect("last frame stalled before the next ping");
        assert_eq!(received, frame);
        cancel.cancel();
    }

    /// Handshake + record layer over an in-memory duplex:
    /// bytes roundtrip both ways, large writes chunk into
    /// records, and the wire never carries the plaintext.
    #[tokio::test]
    async fn noise_stream_encrypts_and_chunks() {
        let (mut a, mut b) = noise_pair(64 * 1024).await;
        // Larger than one record (16KiB) and one mux frame cap.
        let payload = vec![0x5Au8; 100_000];
        let writer = tokio::spawn(async move {
            a.write_all(&payload).await.unwrap();
            a.flush().await.unwrap();
            a
        });
        let mut got = vec![0u8; 100_000];
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(got, vec![0x5Au8; 100_000]);
        let mut a = writer.await.unwrap();
        b.write_all(b"reply").await.unwrap();
        b.flush().await.unwrap();
        let mut reply = [0u8; 5];
        a.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }

    /// A plaintext slice-2 hello fed to the responder handshake
    /// is rejected (no downgrade), as is a wrong key.
    #[tokio::test]
    async fn handshake_rejects_plaintext_and_wrong_key() {
        let deadline = Instant::now() + Duration::from_secs(5);
        // Plaintext peer: length-prefixed mux hello frame.
        let (mut a, mut b) = tokio::io::duplex(4096);
        let hello = Frame::new(0, KIND_HELLO, hello_payload("tcp", "svc")).encode();
        let mut framed = (hello.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&hello);
        a.write_all(&framed).await.unwrap();
        let hs = P2pHandshake::responder(&[3u8; 32], "svc").unwrap();
        let rejection = noise_handshake(&mut b, hs, false, deadline)
            .await
            .err()
            .expect("plaintext handshake accepted");
        assert_eq!(
            rejection.to_string(),
            "noise handshake failed (wrong secretKey or tampered peer)"
        );

        // Wrong key.
        let (mut a, mut b) = tokio::io::duplex(4096);
        let (ra, rb) = tokio::join!(
            async move {
                let hs = P2pHandshake::initiator(&[1u8; 32], "svc").unwrap();
                noise_handshake(&mut a, hs, true, deadline).await
            },
            async move {
                let hs = P2pHandshake::responder(&[2u8; 32], "svc").unwrap();
                noise_handshake(&mut b, hs, false, deadline).await
            },
        );
        assert!(ra.is_err());
        let wrong_key = rb.err().expect("wrong key accepted");
        assert_eq!(wrong_key.to_string(), rejection.to_string());
    }

    #[tokio::test]
    async fn shared_payload_budget_returns_on_dequeue_drop_and_cancel() {
        let unit = MIN_FRAME_CHARGE;
        let budget = Arc::new(Semaphore::new(10 * unit));
        let (a, mut rx_a) = mpsc::channel(1);
        let (b, rx_b) = mpsc::channel(1);
        let data = |id, n| Frame::new(id, KIND_DATA, vec![1; n * unit]);
        assert!(enqueue_frame(&a, &budget, data(1, 7)).await);
        assert_eq!(budget.available_permits(), 3 * unit);
        let send = enqueue_frame(&b, &budget, data(2, 4));
        tokio::pin!(send);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(send.as_mut(), cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(rx_a.recv().await.unwrap());
        assert!(send.await);
        assert_eq!(budget.available_permits(), 6 * unit);
        // b is full: cancelling while waiting for its slot must refund all units.
        {
            let blocked = enqueue_frame(&b, &budget, data(2, 6));
            tokio::pin!(blocked);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(blocked.as_mut(), cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(budget.available_permits(), 0);
        }
        assert_eq!(budget.available_permits(), 6 * unit);
        drop(rx_b);
        assert_eq!(budget.available_permits(), 10 * unit);
        assert!(enqueue_frame(&a, &budget, data(1, 0)).await);
        assert_eq!(budget.available_permits(), 9 * unit);
    }

    #[tokio::test]
    async fn mux_eof_stops_writer_without_cancelling_parent() {
        let (a, mut peer) = tokio::io::duplex(64);
        let parent = CancellationToken::new();
        let channel = spawn_channel(a, parent.clone(), Arc::new(|_, _, _| unreachable!()));
        let mut stream = channel.open_stream().await.unwrap();
        assert_eq!(read_frame_skip_credit(&mut peer).await.kind, KIND_OPEN);
        assert_eq!(read_frame(&mut peer).await.unwrap().kind, KIND_CREDIT);
        peer.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            channel.frames.closed().await;
            assert_eq!(stream.recv().await, None);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("EOF must release both transport halves and stream senders");
        assert!(!parent.is_cancelled());
        assert!(!channel.is_alive());
        assert!(!stream.send(b"late").await);
    }

    #[tokio::test]
    async fn tcp_half_close_keeps_reply_then_releases_stream() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service = backend.local_addr().unwrap().to_string();
        let (a, mut peer) = tokio::io::duplex(1024);
        let cancel = CancellationToken::new();
        let channel = spawn_channel(a, cancel.clone(), Arc::new(|_, _, _| unreachable!()));
        let stream = channel.open_stream().await.unwrap();
        let id = stream.id();
        let serve = serve_tcp_stream(id, stream.into_receiver(), &channel, &service);
        let exchange = async {
            let (mut socket, _) = backend.accept().await.unwrap();
            assert_eq!(read_frame_skip_credit(&mut peer).await.kind, KIND_OPEN);
            // Grant credit so the backend reply may be sent.
            let grant = Frame::new(
                id,
                KIND_CREDIT,
                (CREDIT_WINDOW_MIN as u32).to_be_bytes().to_vec(),
            );
            peer.write_all(&grant.encode()).await.unwrap();
            for frame in [
                Frame::new(id, KIND_DATA, b"request".to_vec()),
                Frame::new(id, KIND_SHUTDOWN_WRITE, vec![]),
            ] {
                peer.write_all(&frame.encode()).await.unwrap();
            }
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            socket.write_all(b"reply").await.unwrap();
            socket.shutdown().await.unwrap();
            let mut response = Vec::new();
            loop {
                let frame = read_frame_skip_credit(&mut peer).await;
                assert_eq!(frame.stream, id);
                if frame.kind == KIND_SHUTDOWN_WRITE {
                    break;
                }
                assert_eq!(frame.kind, KIND_DATA);
                response.extend(frame.payload);
            }
            assert_eq!(response, b"reply");
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            let (result, ()) = tokio::join!(serve, exchange);
            result.unwrap();
        })
        .await
        .expect("two half-closes must finish without a third close frame");
        cancel.cancel();
    }

    #[tokio::test]
    async fn mux_slow_burst_preserves_order_and_allows_fast_stream_and_ping() {
        let (a, mut peer) = tokio::io::duplex(4096);
        let cancel = CancellationToken::new();
        let channel = spawn_channel(a, cancel.clone(), Arc::new(|_, _, _| unreachable!()));
        let mut slow = channel.open_stream().await.unwrap();
        let mut fast = channel.open_stream().await.unwrap();
        for id in [slow.id(), fast.id()] {
            assert_eq!(read_frame_skip_credit(&mut peer).await.stream, id);
        }
        for i in 0..STREAM_QUEUE + 3 {
            let data = Frame::new(slow.id(), KIND_DATA, vec![i as u8]);
            peer.write_all(&data.encode()).await.unwrap();
        }
        for frame in [
            Frame::new(slow.id(), KIND_SHUTDOWN_WRITE, vec![]),
            Frame::new(slow.id(), KIND_CLOSE, vec![]),
            Frame::new(fast.id(), KIND_DATA, vec![99]),
            Frame::new(0, KIND_PING, vec![]),
        ] {
            peer.write_all(&frame.encode()).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(fast.recv().await, Some(MuxEvent::Data(vec![99])));
            assert_eq!(read_frame_skip_credit(&mut peer).await.kind, KIND_PONG);
            for i in 0..STREAM_QUEUE + 3 {
                assert_eq!(slow.recv().await, Some(MuxEvent::Data(vec![i as u8])));
            }
            assert_eq!(slow.recv().await, Some(MuxEvent::ShutdownWrite));
            assert_eq!(slow.recv().await, Some(MuxEvent::Closed));
            assert_eq!(slow.recv().await, None);
        })
        .await
        .expect("a short burst on one stream must not stall the other stream or ping");
        cancel.cancel();
    }

    #[tokio::test]
    async fn mux_cancel_releases_full_queues() {
        let (a, mut peer) = tokio::io::duplex(9);
        let cancel = CancellationToken::new();
        let channel = spawn_channel(a, cancel.clone(), Arc::new(|_, _, _| unreachable!()));
        let stream = channel.open_stream().await.unwrap();
        let id = read_frame_skip_credit(&mut peer).await.stream;
        tokio::time::timeout(Duration::from_secs(2), async {
            // Do not drain either direction. The last incoming frame blocks
            // on the stream queue; one outgoing frame is stuck in write_all.
            for _ in 0..=STREAM_QUEUE + STREAM_BURST {
                peer.write_all(&Frame::new(id, KIND_DATA, vec![1]).encode())
                    .await
                    .unwrap();
            }
            // No credit was ever granted for this stream, so the
            // sender blocks before the writer queue; cancel must
            // release it with a failure, not hang.
            let sender = tokio::spawn(async move { stream.send(&[2; 64]).await });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!sender.is_finished());
            cancel.cancel();
            assert!(!sender.await.unwrap());
            channel.frames.closed().await;
            assert!(channel.streams.lock().await.is_empty());
        })
        .await
        .expect("cancel must interrupt both blocked directions");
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
                    while let Some((frame, _)) = rx.recv().await {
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
            assert!(stream.send(&[*i; 100]).await);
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

    /// Sustained slow consumer: one stream's receiver never drains
    /// while its sender keeps writing megabytes. Other streams on
    /// the same channel must still round-trip (P3 defect 1).
    #[tokio::test]
    async fn mux_sustained_slow_consumer_does_not_block_fast_stream() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let cancel = CancellationToken::new();
        let _responder = spawn_channel(
            b,
            cancel.clone(),
            Arc::new(|id, mut rx, channel| {
                tokio::spawn(async move {
                    if id == 1 {
                        // Slow consumer: hold the receiver, never drain.
                        std::future::pending::<()>().await;
                        drop(rx);
                    } else {
                        while let Some((frame, _)) = rx.recv().await {
                            if frame.kind == KIND_DATA {
                                let _ =
                                    channel.send(Frame::new(id, KIND_DATA, frame.payload)).await;
                            }
                        }
                    }
                });
            }),
        );
        let initiator = spawn_channel(a, cancel.clone(), Arc::new(|_, _rx, _channel| {}));
        let slow = initiator.open_stream().await.unwrap();
        let mut fast = initiator.open_stream().await.unwrap();
        assert_eq!(slow.id(), 1);
        let flood = tokio::spawn(async move {
            for _ in 0..128 {
                if !slow.send(&vec![7u8; TCP_CHUNK]).await {
                    break;
                }
            }
            slow
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let roundtrip = async {
            assert!(fast.send(b"ping-fast").await);
            fast.recv().await
        };
        let event = tokio::time::timeout(Duration::from_secs(2), roundtrip)
            .await
            .expect("fast stream blocked behind sustained slow consumer")
            .expect("fast stream closed");
        assert_eq!(event, MuxEvent::Data(b"ping-fast".to_vec()));
        flood.abort();
        cancel.cancel();
    }

    /// Many streams moving large payloads concurrently must all
    /// complete (P3 defect 2: 64/256-stream timeouts).
    #[tokio::test]
    async fn mux_many_streams_large_payloads_complete() {
        for (streams, payload) in [(64usize, 256 * 1024usize), (256, 64 * 1024)] {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let cancel = CancellationToken::new();
            let _responder = spawn_channel(
                b,
                cancel.clone(),
                Arc::new(|id, mut rx, channel| {
                    tokio::spawn(async move {
                        while let Some((frame, _)) = rx.recv().await {
                            if frame.kind == KIND_DATA
                                && !channel.send(Frame::new(id, KIND_DATA, frame.payload)).await
                            {
                                break;
                            }
                        }
                    });
                }),
            );
            let initiator = spawn_channel(a, cancel.clone(), Arc::new(|_, _rx, _channel| {}));
            let mut tasks = Vec::new();
            for i in 0..streams {
                let mut stream = initiator.open_stream().await.unwrap();
                tasks.push(tokio::spawn(async move {
                    let chunk = vec![i as u8; TCP_CHUNK];
                    let sender = stream.channel.clone();
                    let id = stream.id;
                    let send = async move {
                        for _ in 0..payload / TCP_CHUNK {
                            assert!(sender.send(Frame::new(id, KIND_DATA, chunk.clone())).await);
                        }
                    };
                    let mut got = 0usize;
                    let recv = async {
                        while got < payload {
                            match stream.recv().await {
                                Some(MuxEvent::Data(data)) => {
                                    assert!(data.iter().all(|&b| b == i as u8));
                                    got += data.len();
                                }
                                other => panic!("stream {i} ended early: {other:?}"),
                            }
                        }
                    };
                    tokio::join!(send, recv);
                }));
            }
            tokio::time::timeout(Duration::from_secs(30), async {
                for task in tasks {
                    task.await.unwrap();
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{streams} streams x {payload}B timed out"));
            cancel.cancel();
        }
    }

    /// Pacing spreads a burst at the configured rate and does
    /// not delay control frames behind queued data.
    #[tokio::test]
    async fn mux_pacing_spreads_burst() {
        let (a, b) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let _responder = spawn_channel(
            b,
            cancel.clone(),
            Arc::new(|id, mut rx, channel| {
                tokio::spawn(async move {
                    while let Some((frame, _)) = rx.recv().await {
                        if frame.kind == KIND_DATA {
                            let _ = channel.send(Frame::new(id, KIND_DATA, frame.payload)).await;
                        }
                    }
                });
            }),
        );
        // 256 KiB/s: burst allowance is one 64 KiB frame, so
        // 256 KiB of data takes at least ~0.6s to egress.
        let initiator = spawn_channel_paced(
            a,
            cancel.clone(),
            Arc::new(|_, _rx, _channel| {}),
            PacingSettings {
                mode: PacingMode::Fixed(256 * 1024),
                queue_target: Duration::from_millis(30),
                compete: true,
            },
        );
        let mut stream = initiator.open_stream().await.unwrap();
        let started = Instant::now();
        let payload = vec![7u8; 256 * 1024];
        assert!(stream.send(&payload).await);
        let mut got = 0usize;
        while got < payload.len() {
            match tokio::time::timeout(Duration::from_secs(5), stream.recv()).await {
                Ok(Some(MuxEvent::Data(chunk))) => got += chunk.len(),
                other => panic!("echo failed: {other:?}"),
            }
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(500),
            "burst was not paced: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "pacing stalled: {elapsed:?}"
        );
        cancel.cancel();
    }
}
