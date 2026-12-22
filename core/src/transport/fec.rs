//! FEC under KCP for the P2P direct channel (tsubasa-borrow
//! P4) plus the P5 reorder window in front of KCP.
//!
//! Encoding choice: systematic Reed-Solomon over GF(256),
//! implemented here (~200 lines, table-driven) instead of
//! depending on `reed-solomon-erasure`: that crate is looking
//! for new maintainers, its last release (6.0.0) is from 2022,
//! and its fast path is bundled C SIMD — a poor fit for a
//! static musl, multi-arch build. Random linear network
//! coding was the alternative; at generation size 16 its
//! per-packet coefficient vector (16 B) plus Gaussian
//! elimination on every generation costs more than RS here,
//! and RS repair rows are deterministic, which makes HARQ
//! "fresh repair" trivial: row indices just keep counting.
//! At K=16 and ~1.2 KiB shards, table-driven GF multiply
//! encodes a repair shard in well under 10 µs (see the
//! `fec_codec_bench` test), far below the 119's budget.
//!
//! Wire format (all integers BE):
//! `magic "ORBFEC1" | kind u8 | gen u32 | idx u16 | k u8 |
//! shard_len u16 | payload`. Kinds: 1 source (idx = source
//! index, payload = the KCP datagram), 2 repair (idx = repair
//! row, payload = shard of `shard_len` bytes; each source
//! shard is `len u16 | datagram | zero pad`), 3 HARQ request
//! (idx = wanted repair count), 4 loss feedback (idx = loss
//! in per-mille). Packets without the magic pass through
//! untouched, so a peer that never negotiated FEC still works
//! if this side is misconfigured — the broker only sets
//! `fec` in `P2pReady` when both sides advertised
//! `p2p-fec-v1` (advertised only when `[p2p.fec] enabled`).
//!
//! The sender emits source packets immediately (systematic:
//! no added latency on a clean path), closes a generation at
//! `gen` packets or after a short flush timeout (thin
//! streams), then emits R repair packets. R adapts to the
//! receiver-reported loss rate: the smallest R whose
//! expected residual loss (binomial tail) meets the target,
//! capped by `max_overhead`. On a clean path R = 0 and the
//! only overhead is the 17-byte header (~1.4% at MTU 1200).
//! The receiver delivers in-order packets immediately, holds
//! out-of-order ones up to `reorder_ms` (P5), reconstructs
//! missing sources from repair shards, and HARQ-requests
//! fresh repair rows for generations it still cannot decode.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kcp_tokio::Transport;
use tokio::time::Instant;

pub const FEC_MAGIC: &[u8; 7] = b"ORBFEC1";
pub const FEC_HEADER_LEN: usize = 17;
const KIND_SOURCE: u8 = 1;
const KIND_REPAIR: u8 = 2;
const KIND_HARQ: u8 = 3;
const KIND_FEEDBACK: u8 = 4;
/// Sender keeps this many closed generations for HARQ.
const HARQ_RETAIN_GENS: usize = 32;
/// Receiver tracks at most this many open generations.
const MAX_OPEN_GENS: usize = 64;
/// Thin-stream generation flush delay.
const GEN_FLUSH: Duration = Duration::from_millis(10);

// ── GF(256), primitive polynomial x^8+x^4+x^3+x^2+1 ─────────

const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}
const GF_EXP: [u8; 512] = gf_tables().0;
const GF_LOG: [u8; 256] = gf_tables().1;

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}

/// Full multiply table for one coefficient: the encode/
/// decode inner loops are table lookups, not log/exp math.
fn gf_mul_table(c: u8) -> [u8; 256] {
    let mut t = [0u8; 256];
    for (i, v) in t.iter_mut().enumerate() {
        *v = gf_mul(c, i as u8);
    }
    t
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    GF_EXP[255 - GF_LOG[a as usize] as usize]
}

/// Cauchy coefficient for repair `row`, source `col` of a
/// generation of `k`: 1 / (x_row XOR y_col) with disjoint
/// x/y sets, so any k of the k+R shards decode.
#[inline]
fn coeff(k: usize, row: usize, col: usize) -> u8 {
    gf_inv(((k + row) as u8) ^ (col as u8))
}

/// Encode one repair shard. `sources` are equal-length shards
/// (`len u16 | datagram | pad`); output has the same length.
pub fn encode_repair(sources: &[Vec<u8>], row: usize) -> Vec<u8> {
    let k = sources.len();
    let shard_len = sources.first().map_or(0, |s| s.len());
    let mut out = vec![0u8; shard_len];
    for (col, src) in sources.iter().enumerate() {
        let c = coeff(k, row, col);
        if c == 1 {
            for (o, &b) in out.iter_mut().zip(src) {
                *o ^= b;
            }
        } else {
            let table = gf_mul_table(c);
            for (o, &b) in out.iter_mut().zip(src) {
                *o ^= table[b as usize];
            }
        }
    }
    out
}

/// One received shard: source index or repair row.
#[derive(Debug, Clone)]
pub enum Shard {
    Source(usize, Vec<u8>),
    Repair(usize, Vec<u8>),
}

/// Decode a generation from any `k` distinct shards.
/// `shard_len` is the padded shard length; source shards may
/// arrive shorter (unpadded on the wire) and are zero-padded
/// here after re-adding their length prefix. Returns the k
/// datagrams, or `None` if fewer than k usable shards.
pub fn decode_generation(k: usize, shard_len: usize, shards: &[Shard]) -> Option<Vec<Vec<u8>>> {
    if k == 0 || shard_len < 2 {
        return None;
    }
    // Build equations: coeff row (k bytes) + payload.
    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut seen_src = vec![false; k];
    let mut seen_rep: Vec<usize> = Vec::new();
    for shard in shards {
        match shard {
            Shard::Source(idx, data) if *idx < k && !seen_src[*idx] => {
                seen_src[*idx] = true;
                let mut payload = vec![0u8; shard_len];
                payload[..2].copy_from_slice(&(data.len() as u16).to_be_bytes());
                let n = data.len().min(shard_len - 2);
                payload[2..2 + n].copy_from_slice(&data[..n]);
                let mut c = vec![0u8; k];
                c[*idx] = 1;
                rows.push((c, payload));
            }
            Shard::Repair(row, data) if !seen_rep.contains(row) && k + row < 255 => {
                seen_rep.push(*row);
                let mut payload = vec![0u8; shard_len];
                let n = data.len().min(shard_len);
                payload[..n].copy_from_slice(&data[..n]);
                let c: Vec<u8> = (0..k).map(|col| coeff(k, *row, col)).collect();
                rows.push((c, payload));
            }
            _ => {}
        }
        if rows.len() == k {
            break;
        }
    }
    if rows.len() < k {
        return None;
    }
    // Gauss-Jordan over GF(256).
    for col in 0..k {
        let pivot = (col..k).find(|&r| rows[r].0[col] != 0)?;
        rows.swap(col, pivot);
        let inv = gf_inv(rows[col].0[col]);
        if inv != 1 {
            for v in rows[col].0.iter_mut() {
                *v = gf_mul(*v, inv);
            }
            for v in rows[col].1.iter_mut() {
                *v = gf_mul(*v, inv);
            }
        }
        for r in 0..k {
            if r != col && rows[r].0[col] != 0 {
                let factor = rows[r].0[col];
                let (pivot_row, target) = if r < col {
                    let (a, b) = rows.split_at_mut(col);
                    (&b[0], &mut a[r])
                } else {
                    let (a, b) = rows.split_at_mut(r);
                    (&a[col], &mut b[0])
                };
                let table = gf_mul_table(factor);
                for i in 0..k {
                    target.0[i] ^= table[pivot_row.0[i] as usize];
                }
                for i in 0..shard_len {
                    target.1[i] ^= table[pivot_row.1[i] as usize];
                }
            }
        }
    }
    let mut out = Vec::with_capacity(k);
    for (_, payload) in rows {
        let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if len > shard_len - 2 {
            return None;
        }
        out.push(payload[2..2 + len].to_vec());
    }
    Some(out)
}

/// Smallest repair count R for generation size `k` at loss
/// rate `loss` whose expected residual loss fraction
/// E[max(0, L-R)]/k (L ~ Binomial(k+R, loss)) is at most
/// `target`, capped at `floor(k * max_overhead)`. Clean
/// paths (loss ~ 0) get R = 0: header-only overhead.
pub fn repair_count(k: usize, loss: f64, target: f64, max_overhead: f64) -> usize {
    if k == 0 || loss <= 0.0 {
        return 0;
    }
    let cap = ((k as f64 * max_overhead).floor() as usize).min(254 - k);
    for r in 0..=cap {
        if residual_loss(k, r, loss) <= target {
            return r;
        }
    }
    cap
}

/// Expected residual loss fraction after FEC, as above.
pub fn residual_loss(k: usize, r: usize, loss: f64) -> f64 {
    let n = k + r;
    // Binomial pmf by recurrence.
    let mut pmf = (1.0 - loss).powi(n as i32);
    let mut expected_missing = 0.0;
    for l in 0..=n {
        if l > r {
            expected_missing += (l - r) as f64 * pmf;
        }
        if l < n {
            pmf *= (n - l) as f64 / (l + 1) as f64 * loss / (1.0 - loss);
        }
    }
    expected_missing / k as f64
}

// ── P5 reorder window ────────────────────────────────────────

/// In-order delivery with a bounded wait: packets arriving
/// in sequence pass immediately; out-of-order packets are
/// held until the gap fills or `window` elapses (then the
/// gap is skipped — KCP's ARQ owns the rest).
#[derive(Debug)]
pub struct ReorderBuffer {
    next: Option<u64>,
    held: BTreeMap<u64, Vec<u8>>,
    window: Duration,
    gap_since: Option<Instant>,
}

impl ReorderBuffer {
    pub fn new(window: Duration) -> Self {
        Self {
            next: None,
            held: BTreeMap::new(),
            window,
            gap_since: None,
        }
    }

    /// Insert one packet; returns packets now deliverable.
    pub fn push(&mut self, seq: u64, data: Vec<u8>, now: Instant) -> Vec<Vec<u8>> {
        let next = *self.next.get_or_insert(seq);
        if seq < next {
            // Late (FEC-recovered after the gap was skipped):
            // deliver now; KCP reorders segments itself, P5
            // is only an optimization. Duplicates are filtered
            // by the generation tracker before this point.
            return vec![data];
        }
        self.held.insert(seq, data);
        self.drain(now, false)
    }

    /// Release held packets whose gap has waited `window`.
    pub fn expire(&mut self, now: Instant) -> Vec<Vec<u8>> {
        self.drain(now, true)
    }

    /// Skip any gap before `seq`, releasing held packets
    /// below it in order. Called when a new generation
    /// starts: the previous generation's repair wave has
    /// already been sent, so waiting only adds latency;
    /// anything recovered later arrives via the late path.
    pub fn skip_before(&mut self, seq: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let keys: Vec<u64> = self.held.keys().copied().filter(|k| *k < seq).collect();
        for k in keys {
            out.push(self.held.remove(&k).unwrap());
        }
        if self.next.is_none_or(|n| n < seq) {
            self.next = Some(seq);
        }
        self.gap_since = None;
        out
    }

    pub fn has_gap(&self) -> bool {
        self.gap_since.is_some()
    }

    fn drain(&mut self, now: Instant, check_expiry: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(next) = self.next {
            if let Some(data) = self.held.remove(&next) {
                out.push(data);
                self.next = Some(next + 1);
                self.gap_since = None;
                continue;
            }
            if self.held.is_empty() {
                self.gap_since = None;
                break;
            }
            // Gap at `next`, later packets held.
            let since = *self.gap_since.get_or_insert(now);
            if check_expiry && now.duration_since(since) >= self.window {
                // Skip the gap.
                let first = *self.held.keys().next().unwrap();
                self.next = Some(first);
                self.gap_since = None;
                continue;
            }
            break;
        }
        out
    }
}

// ── Transport wrapper ────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct FecSettings {
    pub gen: usize,
    pub target: f64,
    pub max_overhead: f64,
    pub reorder: Duration,
}

impl Default for FecSettings {
    fn default() -> Self {
        Self {
            gen: 16,
            target: 0.001,
            max_overhead: 0.5,
            reorder: Duration::from_millis(40),
        }
    }
}

fn packet(kind: u8, gen: u32, idx: u16, k: u8, shard_len: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(FEC_HEADER_LEN + payload.len());
    p.extend_from_slice(FEC_MAGIC);
    p.push(kind);
    p.extend_from_slice(&gen.to_be_bytes());
    p.extend_from_slice(&idx.to_be_bytes());
    p.push(k);
    p.extend_from_slice(&shard_len.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

struct Parsed<'a> {
    kind: u8,
    gen: u32,
    idx: u16,
    k: u8,
    shard_len: u16,
    payload: &'a [u8],
}

fn parse(buf: &[u8]) -> Option<Parsed<'_>> {
    if buf.len() < FEC_HEADER_LEN || &buf[..7] != FEC_MAGIC {
        return None;
    }
    Some(Parsed {
        kind: buf[7],
        gen: u32::from_be_bytes(buf[8..12].try_into().ok()?),
        idx: u16::from_be_bytes(buf[12..14].try_into().ok()?),
        k: buf[14],
        shard_len: u16::from_be_bytes(buf[15..17].try_into().ok()?),
        payload: &buf[FEC_HEADER_LEN..],
    })
}

struct SendGen {
    id: u32,
    sources: Vec<Vec<u8>>,
    started: Instant,
    next_row: usize,
}

#[derive(Default)]
struct RecvGen {
    k: usize,
    shard_len: usize,
    shards: Vec<Shard>,
    have_src: Vec<bool>,
    decoded: bool,
    harq_sent: u32,
    last_harq: Option<Instant>,
}

struct State {
    settings: FecSettings,
    // sender
    send_gen: Option<SendGen>,
    next_gen: u32,
    retained: VecDeque<SendGen>,
    loss_est: f64,
    // receiver
    reorder: ReorderBuffer,
    ready: VecDeque<(Vec<u8>, SocketAddr)>,
    recv_gens: HashMap<u32, RecvGen>,
    highest_gen: Option<u32>,
    // loss measurement: source packets expected vs seen,
    // by generation span.
    seen_src: u64,
    feedback_counter: u32,
    peer: Option<SocketAddr>,
}

use std::collections::VecDeque;

pub struct FecTransport<T> {
    inner: Arc<T>,
    state: Arc<Mutex<State>>,
}

impl<T: Transport<Addr = SocketAddr> + Send + Sync + 'static> FecTransport<T> {
    pub fn new(inner: T, settings: FecSettings) -> Self {
        let state = Arc::new(Mutex::new(State {
            reorder: ReorderBuffer::new(settings.reorder),
            settings,
            send_gen: None,
            next_gen: 0,
            retained: VecDeque::new(),
            loss_est: 0.0,
            ready: VecDeque::new(),
            recv_gens: HashMap::new(),
            highest_gen: None,
            seen_src: 0,
            feedback_counter: 0,
            peer: None,
        }));
        let transport = Self {
            inner: Arc::new(inner),
            state,
        };
        // Thin-stream flush: close a generation that has been
        // open past GEN_FLUSH so its repair packets (if any)
        // are not delayed by a slow sender.
        let weak_inner = Arc::downgrade(&transport.inner);
        let weak_state = Arc::downgrade(&transport.state);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(GEN_FLUSH).await;
                let (Some(inner), Some(state)) = (weak_inner.upgrade(), weak_state.upgrade())
                else {
                    return;
                };
                let packets = {
                    let mut st = state.lock().unwrap();
                    let due = st
                        .send_gen
                        .as_ref()
                        .is_some_and(|g| g.started.elapsed() >= GEN_FLUSH && !g.sources.is_empty());
                    if due {
                        close_generation(&mut st)
                    } else {
                        Vec::new()
                    }
                };
                let peer = state.lock().unwrap().peer;
                if let Some(peer) = peer {
                    for p in packets {
                        let _ = inner.send_to(&p, &peer).await;
                    }
                }
            }
        });
        transport
    }
}

/// Close the open send generation: emit its repair packets
/// (count from the adaptive sizer) and retain it for HARQ.
fn close_generation(st: &mut State) -> Vec<Vec<u8>> {
    let Some(mut gen) = st.send_gen.take() else {
        return Vec::new();
    };
    let k = gen.sources.len();
    if k == 0 {
        return Vec::new();
    }
    let shard_len = gen.sources.iter().map(|s| s.len() + 2).max().unwrap_or(2);
    let shards: Vec<Vec<u8>> = gen
        .sources
        .iter()
        .map(|s| {
            let mut shard = vec![0u8; shard_len];
            shard[..2].copy_from_slice(&(s.len() as u16).to_be_bytes());
            shard[2..2 + s.len()].copy_from_slice(s);
            shard
        })
        .collect();
    let r = repair_count(k, st.loss_est, st.settings.target, st.settings.max_overhead);
    let mut out = Vec::with_capacity(r);
    for row in 0..r {
        out.push(packet(
            KIND_REPAIR,
            gen.id,
            row as u16,
            k as u8,
            shard_len as u16,
            &encode_repair(&shards, row),
        ));
    }
    gen.next_row = r;
    // Retain padded shards for HARQ fresh repair rows.
    gen.sources = shards;
    st.retained.push_back(gen);
    while st.retained.len() > HARQ_RETAIN_GENS {
        st.retained.pop_front();
    }
    out
}

impl<T: Transport<Addr = SocketAddr> + Send + Sync> Transport for FecTransport<T> {
    type Addr = SocketAddr;

    async fn send_to(&self, buf: &[u8], target: &SocketAddr) -> io::Result<usize> {
        let (source_packet, repair_packets) = {
            let mut st = self.state.lock().unwrap();
            st.peer = Some(*target);
            if st.send_gen.is_none() {
                st.send_gen = Some(SendGen {
                    id: st.next_gen,
                    sources: Vec::new(),
                    started: Instant::now(),
                    next_row: 0,
                });
                st.next_gen = st.next_gen.wrapping_add(1);
            }
            let gen_size = st.settings.gen;
            let gen = st.send_gen.as_mut().unwrap();
            let idx = gen.sources.len();
            let pkt = packet(KIND_SOURCE, gen.id, idx as u16, gen_size as u8, 0, buf);
            gen.sources.push(buf.to_vec());
            let full = gen.sources.len() >= gen_size;
            let repairs = if full {
                close_generation(&mut st)
            } else {
                Vec::new()
            };
            (pkt, repairs)
        };
        self.inner.send_to(&source_packet, target).await?;
        for p in &repair_packets {
            let _ = self.inner.send_to(p, target).await;
        }
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            // Deliver anything ready / reorder-expired first.
            {
                let mut st = self.state.lock().unwrap();
                let now = Instant::now();
                for data in st.reorder.expire(now) {
                    if let Some(peer) = st.peer {
                        st.ready.push_back((data, peer));
                    }
                }
                if let Some((data, peer)) = st.ready.pop_front() {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    return Ok((n, peer));
                }
            }
            let mut raw = vec![0u8; 2048];
            // Wake periodically while a reorder gap or an
            // incomplete generation is pending, so expiry and
            // HARQ run even if the peer goes quiet.
            let pending = {
                let st = self.state.lock().unwrap();
                st.reorder.has_gap() || st.recv_gens.values().any(|g| !g.decoded && g.k > 0)
            };
            let recv = self.inner.recv_from(&mut raw);
            let (n, from) = if pending {
                match tokio::time::timeout(Duration::from_millis(10), recv).await {
                    Ok(r) => r?,
                    Err(_) => {
                        self.maybe_harq().await;
                        continue;
                    }
                }
            } else {
                recv.await?
            };
            let Some(parsed) = parse(&raw[..n]) else {
                // Plain KCP packet: peer never negotiated FEC.
                let n = n.min(buf.len());
                buf[..n].copy_from_slice(&raw[..n]);
                return Ok((n, from));
            };
            self.handle(parsed, from).await;
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

impl<T: Transport<Addr = SocketAddr> + Send + Sync> FecTransport<T> {
    async fn handle(&self, p: Parsed<'_>, from: SocketAddr) {
        let mut to_send: Vec<Vec<u8>> = Vec::new();
        {
            let mut st = self.state.lock().unwrap();
            st.peer = Some(from);
            match p.kind {
                KIND_FEEDBACK => {
                    let sample = (p.idx as f64 / 1000.0).clamp(0.0, 1.0);
                    st.loss_est = if st.loss_est == 0.0 {
                        sample
                    } else {
                        0.7 * st.loss_est + 0.3 * sample
                    };
                }
                KIND_HARQ => {
                    // Fresh repair rows for a retained generation.
                    if let Some(gen) = st.retained.iter_mut().find(|g| g.id == p.gen) {
                        let k = gen.sources.len();
                        let shard_len = gen.sources.first().map_or(0, |s| s.len());
                        let want = (p.idx as usize).clamp(1, 16);
                        for _ in 0..want {
                            let row = gen.next_row;
                            if k + row >= 255 {
                                break;
                            }
                            gen.next_row += 1;
                            to_send.push(packet(
                                KIND_REPAIR,
                                gen.id,
                                row as u16,
                                k as u8,
                                shard_len as u16,
                                &encode_repair(&gen.sources, row),
                            ));
                        }
                    }
                }
                KIND_SOURCE | KIND_REPAIR => {
                    let gen_id = p.gen;
                    let is_new_highest = st.highest_gen.is_none_or(|h| gen_id > h);
                    if is_new_highest {
                        st.highest_gen = Some(gen_id);
                    }
                    if st.recv_gens.len() >= MAX_OPEN_GENS && !st.recv_gens.contains_key(&gen_id) {
                        // Evict the oldest generation.
                        if let Some(oldest) = st.recv_gens.keys().min().copied() {
                            st.recv_gens.remove(&oldest);
                        }
                    }
                    let gen_size = st.settings.gen as u64;
                    let mut deliver: Option<(u64, Vec<u8>)> = None;
                    {
                        let gen = st.recv_gens.entry(gen_id).or_default();
                        if p.kind == KIND_SOURCE {
                            let idx = p.idx as usize;
                            if gen.have_src.len() <= idx {
                                gen.have_src.resize(idx + 1, false);
                            }
                            if !gen.have_src[idx] {
                                gen.have_src[idx] = true;
                                gen.shards.push(Shard::Source(idx, p.payload.to_vec()));
                                deliver = Some((
                                    gen_id as u64 * gen_size + idx as u64,
                                    p.payload.to_vec(),
                                ));
                            }
                            if gen.k == 0 {
                                gen.k = p.k as usize;
                            }
                        } else {
                            gen.k = p.k as usize;
                            gen.shard_len = p.shard_len as usize;
                            gen.shards
                                .push(Shard::Repair(p.idx as usize, p.payload.to_vec()));
                        }
                    }
                    if deliver.is_some() {
                        st.seen_src += 1;
                    }
                    if let Some((seq, data)) = deliver {
                        let now = Instant::now();
                        if seq % gen_size == 0 && is_new_highest && gen_id > 0 {
                            for d in st.reorder.skip_before(seq) {
                                st.ready.push_back((d, from));
                            }
                        }
                        for d in st.reorder.push(seq, data, now) {
                            st.ready.push_back((d, from));
                        }
                    }
                    // Try to reconstruct missing sources.
                    let mut recovered: Vec<(u64, Vec<u8>)> = Vec::new();
                    {
                        let gen = st.recv_gens.get_mut(&gen_id).unwrap();
                        if !gen.decoded
                            && gen.k > 0
                            && gen.shard_len > 0
                            && gen.shards.len() >= gen.k
                        {
                            if let Some(datagrams) =
                                decode_generation(gen.k, gen.shard_len, &gen.shards)
                            {
                                gen.decoded = true;
                                let have = gen.have_src.clone();
                                for (idx, data) in datagrams.into_iter().enumerate().take(gen.k) {
                                    if !have.get(idx).copied().unwrap_or(false) {
                                        recovered
                                            .push((gen_id as u64 * gen_size + idx as u64, data));
                                    }
                                }
                            }
                        }
                    }
                    let now = Instant::now();
                    for (seq, data) in recovered {
                        for d in st.reorder.push(seq, data, now) {
                            st.ready.push_back((d, from));
                        }
                    }
                    // Periodic loss feedback to the sender:
                    // expected sources by generation span vs seen.
                    st.feedback_counter += 1;
                    if st.feedback_counter >= 64 {
                        st.feedback_counter = 0;
                        if let Some(highest) = st.highest_gen {
                            let expected = (highest as u64 + 1) * st.settings.gen as u64;
                            if expected > 0 {
                                let loss =
                                    1.0 - (st.seen_src.min(expected) as f64 / expected as f64);
                                to_send.push(packet(
                                    KIND_FEEDBACK,
                                    0,
                                    (loss * 1000.0) as u16,
                                    0,
                                    0,
                                    &[],
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        for pkt in to_send {
            let _ = self.inner.send_to(&pkt, &from).await;
        }
        self.maybe_harq().await;
    }

    /// HARQ: request fresh repair for incomplete generations
    /// older than the newest seen (their repair wave has had
    /// its chance), rate-limited per generation.
    async fn maybe_harq(&self) {
        let mut requests: Vec<Vec<u8>> = Vec::new();
        let peer = {
            let mut st = self.state.lock().unwrap();
            let Some(highest) = st.highest_gen else {
                return;
            };
            let now = Instant::now();
            for (id, gen) in st.recv_gens.iter_mut() {
                if gen.decoded || gen.k == 0 || *id >= highest {
                    continue;
                }
                let have = gen.shards.len();
                if have >= gen.k {
                    continue;
                }
                if gen.harq_sent >= 4 {
                    continue;
                }
                if gen
                    .last_harq
                    .is_some_and(|t| now.duration_since(t) < Duration::from_millis(50))
                {
                    continue;
                }
                gen.harq_sent += 1;
                gen.last_harq = Some(now);
                let need = (gen.k - have + 1) as u16;
                requests.push(packet(KIND_HARQ, *id, need, 0, 0, &[]));
            }
            st.peer
        };
        if let Some(peer) = peer {
            for pkt in requests {
                let _ = self.inner.send_to(&pkt, &peer).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources(k: usize, len: usize) -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| (0..len).map(|j| ((i * 37 + j * 11) % 251) as u8).collect())
            .collect()
    }

    fn padded(srcs: &[Vec<u8>]) -> (Vec<Vec<u8>>, usize) {
        let shard_len = srcs.iter().map(|s| s.len() + 2).max().unwrap();
        let shards = srcs
            .iter()
            .map(|s| {
                let mut shard = vec![0u8; shard_len];
                shard[..2].copy_from_slice(&(s.len() as u16).to_be_bytes());
                shard[2..2 + s.len()].copy_from_slice(s);
                shard
            })
            .collect();
        (shards, shard_len)
    }

    #[test]
    fn decode_any_k_of_k_plus_r() {
        let srcs = sources(16, 1200);
        let (shards, shard_len) = padded(&srcs);
        let repairs: Vec<Vec<u8>> = (0..8).map(|row| encode_repair(&shards, row)).collect();
        // Lose sources 0,3,7,15 and repairs 1,5: 12+6=18 >= 16.
        let mut got: Vec<Shard> = Vec::new();
        for (i, s) in srcs.iter().enumerate() {
            if ![0, 3, 7, 15].contains(&i) {
                got.push(Shard::Source(i, s.clone()));
            }
        }
        for (row, r) in repairs.iter().enumerate() {
            if row != 1 && row != 5 {
                got.push(Shard::Repair(row, r.clone()));
            }
        }
        assert_eq!(decode_generation(16, shard_len, &got).unwrap(), srcs);
        // Fewer than k shards: no decode.
        assert!(decode_generation(16, shard_len, &got[..15]).is_none());
        // HARQ fresh rows beyond the original R also decode.
        let fresh: Vec<Shard> = (8..24)
            .map(|row| Shard::Repair(row, encode_repair(&shards, row)))
            .collect();
        assert_eq!(decode_generation(16, shard_len, &fresh).unwrap(), srcs);
    }

    #[test]
    fn adaptive_sizing_meets_target() {
        // Clean path: no repair, header-only overhead < 2%.
        assert_eq!(repair_count(16, 0.0, 0.001, 0.5), 0);
        assert!((FEC_HEADER_LEN as f64 / 1200.0) < 0.02);
        for loss in [0.10, 0.20] {
            let r = repair_count(16, loss, 0.001, 0.5);
            let residual = residual_loss(16, r, loss);
            println!(
                "loss={loss} R={r} overhead={:.1}% residual={residual:.5}",
                r as f64 / 16.0 * 100.0
            );
            // 10% meets the 0.1% target; 20% hits the
            // max_overhead cap first (residual ~0.34%) —
            // the cap is the operator's bandwidth bound.
            assert!(
                residual <= 0.001 || r == 8,
                "loss {loss} R {r} residual {residual}"
            );
            assert!(r <= 8, "max_overhead cap");
        }
    }

    /// Deterministic loss simulation: xorshift PRNG, 2000
    /// generations at 10%/20% loss with adaptive R.
    #[test]
    fn loss_sim_residual() {
        for loss in [0.10f64, 0.20] {
            let r = repair_count(16, loss, 0.001, 0.5);
            let mut state = 0x9e3779b97f4a7c15u64;
            let mut next = move || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 11) as f64 / (1u64 << 53) as f64
            };
            let gens = 2000;
            let mut missing = 0usize;
            for _ in 0..gens {
                let lost = (0..16 + r).filter(|_| next() < loss).count();
                missing += lost.saturating_sub(r);
            }
            let residual = missing as f64 / (gens * 16) as f64;
            println!("sim loss={loss} R={r} residual={residual:.5}");
            // Within 3x of the 0.1% target (sampling noise).
            assert!(residual <= 0.003, "loss {loss} residual {residual}");
        }
    }

    #[test]
    fn reorder_holds_then_releases() {
        let t0 = Instant::now();
        let mut rb = ReorderBuffer::new(Duration::from_millis(40));
        assert_eq!(rb.push(0, vec![0], t0), vec![vec![0]]);
        assert!(rb.push(2, vec![2], t0).is_empty());
        assert_eq!(rb.push(1, vec![1], t0), vec![vec![1], vec![2]]);
        // Gap expiry skips.
        assert!(rb.push(4, vec![4], t0).is_empty());
        assert!(rb.expire(t0 + Duration::from_millis(39)).is_empty());
        assert_eq!(rb.expire(t0 + Duration::from_millis(41)), vec![vec![4]]);
        // Late recovered packet delivered immediately.
        assert_eq!(rb.push(3, vec![3], t0), vec![vec![3]]);
    }

    #[test]
    fn fec_codec_bench() {
        let srcs = sources(16, 1200);
        let (shards, shard_len) = padded(&srcs);
        let start = std::time::Instant::now();
        let iters = 500;
        for _ in 0..iters {
            std::hint::black_box(encode_repair(&shards, 3));
        }
        let enc = start.elapsed() / iters;
        let got: Vec<Shard> = (0..16)
            .map(|row| Shard::Repair(row, encode_repair(&shards, row)))
            .collect();
        let start = std::time::Instant::now();
        for _ in 0..iters {
            std::hint::black_box(decode_generation(16, shard_len, &got));
        }
        let dec = start.elapsed() / iters;
        println!("encode repair shard: {enc:?}, decode generation: {dec:?}");
        #[cfg(not(debug_assertions))]
        {
            assert!(enc < Duration::from_millis(1), "encode {enc:?}");
            assert!(dec < Duration::from_millis(5), "decode {dec:?}");
        }
    }
}

#[cfg(test)]
/// In-memory transport with deterministic loss, for the
/// FEC wrapper integration test (VM blocks real UDP).
struct LossyTransport {
    tx: tokio::sync::mpsc::Sender<(Vec<u8>, SocketAddr)>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    counter: std::sync::atomic::AtomicU64,
    drop_every: u64,
    addr: SocketAddr,
}

#[cfg(test)]
impl Transport for LossyTransport {
    type Addr = SocketAddr;
    async fn send_to(&self, buf: &[u8], target: &SocketAddr) -> io::Result<usize> {
        let n = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.drop_every > 0 && n % self.drop_every == self.drop_every - 1 {
            return Ok(buf.len()); // lost on the wire
        }
        let _ = self.tx.send((buf.to_vec(), *target)).await;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (data, from) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
}

#[tokio::test]
async fn fec_transport_recovers_loss() {
    let addr_a: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:40002".parse().unwrap();
    let (tx_ab, rx_ab) = tokio::sync::mpsc::channel(4096);
    let (tx_ba, rx_ba) = tokio::sync::mpsc::channel(4096);
    // Drop every 5th packet each way (~20% loss).
    let a = FecTransport::new(
        LossyTransport {
            tx: tx_ab,
            rx: tokio::sync::Mutex::new(rx_ba),
            counter: Default::default(),
            drop_every: 5,
            addr: addr_a,
        },
        FecSettings::default(),
    );
    let b = FecTransport::new(
        LossyTransport {
            tx: tx_ba,
            rx: tokio::sync::Mutex::new(rx_ab),
            counter: Default::default(),
            drop_every: 5,
            addr: addr_b,
        },
        FecSettings::default(),
    );
    // Seed A's loss estimate via a feedback packet from B
    // (200 per-mille = 20%) so repair sizing is active
    // from the first generation, as after warm-up.
    b.inner
        .send_to(&packet(KIND_FEEDBACK, 0, 200, 0, 0, &[]), &addr_a)
        .await
        .unwrap();
    // A must also recv (feedback + HARQ), as KCP does.
    let a = Arc::new(a);
    let drain = {
        let a = Arc::clone(&a);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                if a.recv_from(&mut buf).await.is_err() {
                    break;
                }
            }
        })
    };
    let total = 160usize;
    let sender = tokio::spawn(async move {
        for i in 0..total {
            a.send_to(format!("pkt-{i:04}").as_bytes(), &addr_b)
                .await
                .unwrap();
        }
        a
    });
    let mut received: Vec<String> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while received.len() < total {
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout_at(deadline, b.recv_from(&mut buf))
            .await
            .expect("timed out waiting for FEC recovery")
            .unwrap();
        received.push(String::from_utf8(buf[..n].to_vec()).unwrap());
    }
    sender.await.unwrap();
    drain.abort();
    let expected: Vec<String> = (0..total).map(|i| format!("pkt-{i:04}")).collect();
    assert_eq!(received, expected);
}
