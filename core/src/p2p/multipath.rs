//! Multipath datagram transport under KCP (tsubasa-borrow P3).
//!
//! Holds the punched flows (local socket x peer candidate) and
//! presents one [`Transport`] to KCP: sends leave on the
//! selector's active flow, receives merge every socket and
//! report the primary peer address as the source, so the KCP
//! session identity never changes when traffic moves paths.
//! Path probes are tiny datagrams intercepted here (never
//! handed to KCP): a probe from a known peer flow is acked on
//! the same flow, an ack feeds RTT/loss into the selector.
//! A peer that does not run multipath simply never acks; the
//! selector then never switches and the session stays on the
//! primary flow — graceful degradation, no negotiation round.
//!
//! Only constructed when `[p2p] paths > 1` and punching
//! produced more than one flow; single-path sessions keep the
//! plain `UdpTransport` byte-for-byte.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use kcp_tokio::{Transport, UdpTransport};
use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::paths::PathSelector;
use crate::transport::obfs::{pad_datagram, random_jitter, unpad_datagram, ObfsSettings};

const PROBE_MAGIC: &[u8; 7] = b"ORBPTH1";
const KIND_PROBE: u8 = 1;
const KIND_ACK: u8 = 2;
/// magic(7) + kind(1) + seq(8). Shorter than a KCP header
/// (24), so a probe reaching a non-multipath peer is dropped
/// by its KCP layer.
const PROBE_LEN: usize = 16;

fn probe_packet(kind: u8, seq: u64) -> [u8; PROBE_LEN] {
    let mut p = [0u8; PROBE_LEN];
    p[..7].copy_from_slice(PROBE_MAGIC);
    p[7] = kind;
    p[8..].copy_from_slice(&seq.to_be_bytes());
    p
}

fn parse_probe(buf: &[u8]) -> Option<(u8, u64)> {
    if buf.len() != PROBE_LEN || &buf[..7] != PROBE_MAGIC {
        return None;
    }
    let seq = u64::from_be_bytes(buf[8..].try_into().ok()?);
    matches!(buf[7], KIND_PROBE | KIND_ACK).then_some((buf[7], seq))
}

type RecvFut = std::pin::Pin<
    Box<dyn Future<Output = (usize, Vec<u8>, io::Result<(usize, SocketAddr)>)> + Send>,
>;

struct Flow {
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
}

struct Inner {
    /// Negotiated obfs padding/jitter (P6); `None` = plain
    /// datagrams. Applied here so path probes are padded
    /// too, not just KCP/FEC data.
    obfs: Option<ObfsSettings>,
    flows: Vec<Flow>,
    selector: Mutex<PathSelector>,
    outstanding: Mutex<HashMap<u64, (usize, Instant)>>,
    next_seq: Mutex<u64>,
}

pub struct MultipathTransport {
    inner: Arc<Inner>,
}

impl MultipathTransport {
    /// `flows` is non-empty; flow 0 is the primary (the one
    /// single-path mode would have used). Spawns the probe
    /// task, which stops when the transport is dropped.
    pub fn new(
        flows: Vec<(UdpSocket, SocketAddr)>,
        probe_interval: Duration,
        obfs: Option<ObfsSettings>,
    ) -> Self {
        assert!(!flows.is_empty());
        let inner = Arc::new(Inner {
            obfs,
            selector: Mutex::new(PathSelector::new(flows.len())),
            flows: flows
                .into_iter()
                .map(|(sock, peer)| Flow {
                    sock: Arc::new(sock),
                    peer,
                })
                .collect(),
            outstanding: Mutex::new(HashMap::new()),
            next_seq: Mutex::new(1),
        });
        if inner.flows.len() > 1 {
            tokio::spawn(probe_loop(Arc::downgrade(&inner), probe_interval));
        }
        Self { inner }
    }

    pub fn active_flow(&self) -> usize {
        self.inner.selector.lock().unwrap().active()
    }

    fn flow_index_of(&self, sock_idx: usize, from: SocketAddr) -> Option<usize> {
        // The source must be one of the verified peer
        // addresses, but not necessarily this socket's paired
        // peer: punch completion order is independent per
        // side, so pairing is arbitrary (cross-pairing).
        // NAT rebinding to an unverified address is still
        // rejected.
        self.inner
            .flows
            .iter()
            .any(|f| f.peer == from)
            .then_some(sock_idx)
    }
}

async fn probe_loop(weak: Weak<Inner>, interval: Duration) {
    let timeout = (interval * 2).max(Duration::from_secs(1));
    loop {
        tokio::time::sleep(interval).await;
        let Some(inner) = weak.upgrade() else { return };
        // Expire unacked probes as losses.
        let now = Instant::now();
        let expired: Vec<(usize, Instant)> = {
            let mut out = inner.outstanding.lock().unwrap();
            let keys: Vec<u64> = out
                .iter()
                .filter(|(_, (_, sent))| now.duration_since(*sent) > timeout)
                .map(|(seq, _)| *seq)
                .collect();
            keys.into_iter().filter_map(|k| out.remove(&k)).collect()
        };
        {
            let mut sel = inner.selector.lock().unwrap();
            for (flow, _) in expired {
                sel.record(flow, None);
            }
        }
        // Probe the active flow plus one rotating trial flow.
        let targets: Vec<usize> = {
            let mut sel = inner.selector.lock().unwrap();
            let mut v = vec![sel.active()];
            if let Some(trial) = sel.next_trial() {
                v.push(trial);
            }
            v
        };
        for flow in targets {
            let seq = {
                let mut n = inner.next_seq.lock().unwrap();
                let seq = *n;
                *n += 1;
                seq
            };
            inner
                .outstanding
                .lock()
                .unwrap()
                .insert(seq, (flow, Instant::now()));
            let f = &inner.flows[flow];
            let pkt = probe_packet(KIND_PROBE, seq);
            match &inner.obfs {
                Some(obfs) => {
                    let padded = pad_datagram(&pkt, obfs);
                    let delay = random_jitter(obfs.jitter);
                    if delay.is_zero() {
                        let _ = f.sock.send_to(&padded, f.peer).await;
                    } else {
                        let sock = Arc::clone(&f.sock);
                        let peer = f.peer;
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = sock.send_to(&padded, peer).await;
                        });
                    }
                }
                None => {
                    let _ = f.sock.send_to(&pkt, f.peer).await;
                }
            }
        }
    }
}

impl Transport for MultipathTransport {
    type Addr = SocketAddr;

    async fn send_to(&self, buf: &[u8], _target: &SocketAddr) -> io::Result<usize> {
        let active = self.inner.selector.lock().unwrap().active();
        let flow = &self.inner.flows[active];
        match &self.inner.obfs {
            None => flow.sock.send_to(buf, flow.peer).await,
            Some(obfs) => {
                let padded = pad_datagram(buf, obfs);
                let delay = random_jitter(obfs.jitter);
                if delay.is_zero() {
                    flow.sock.send_to(&padded, flow.peer).await?;
                } else {
                    // Spawned, not slept: sleeping here would
                    // serialize the KCP sender (see obfs docs).
                    let sock = Arc::clone(&flow.sock);
                    let peer = flow.peer;
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = sock.send_to(&padded, peer).await;
                    });
                }
                Ok(buf.len())
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let futs: Vec<RecvFut> = self
                .inner
                .flows
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let sock = Arc::clone(&f.sock);
                    Box::pin(async move {
                        let mut b = vec![0u8; 2048];
                        let r = sock.recv_from(&mut b).await;
                        (i, b, r)
                    }) as RecvFut
                })
                .collect();
            let ((idx, data, result), _, _) = futures::future::select_all(futs).await;
            let (n, from) = result?;
            let data: &[u8] = match &self.inner.obfs {
                Some(_) => match unpad_datagram(&data[..n]) {
                    Some(payload) => payload,
                    None => continue, // not a padded datagram: drop
                },
                None => &data[..n],
            };
            let n = data.len();
            if let Some((kind, seq)) = parse_probe(data) {
                if self.flow_index_of(idx, from).is_some() {
                    match kind {
                        KIND_PROBE => {
                            // Acks are padded but not jittered:
                            // delaying them would inflate the
                            // RTT the selector measures.
                            let f = &self.inner.flows[idx];
                            let pkt = probe_packet(KIND_ACK, seq);
                            // Ack the actual source: under
                            // cross-pairing it is not f.peer,
                            // and the prober matches the ack
                            // to the socket it sent from.
                            match &self.inner.obfs {
                                Some(obfs) => {
                                    let _ = f.sock.send_to(&pad_datagram(&pkt, obfs), from).await;
                                }
                                None => {
                                    let _ = f.sock.send_to(&pkt, from).await;
                                }
                            }
                        }
                        KIND_ACK => {
                            if let Some((flow, sent)) =
                                self.inner.outstanding.lock().unwrap().remove(&seq)
                            {
                                if flow == idx {
                                    let rtt = sent.elapsed();
                                    let before = self.active_flow();
                                    let after =
                                        self.inner.selector.lock().unwrap().record(flow, Some(rtt));
                                    if after != before {
                                        tracing::info!(
                                            from_flow = before,
                                            to_flow = after,
                                            "P2P multipath switched active flow"
                                        );
                                    }
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                continue; // probes never reach KCP
            }
            if self.flow_index_of(idx, from).is_none() {
                continue; // not our peer on this socket
            }
            let n = n.min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            // Normalize source: KCP sees one stable peer.
            return Ok((n, self.inner.flows[0].peer));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.flows[0].sock.local_addr()
    }
}

/// One transport type for KCP regardless of path count:
/// single flow delegates to the plain `UdpTransport`
/// (historical path), multiple flows use multipath.
pub enum AnyTransport {
    Single(UdpTransport),
    SingleObfs(crate::transport::obfs::ObfsTransport<UdpTransport>),
    Multi(MultipathTransport),
}

impl AnyTransport {
    pub fn from_flows(
        flows: Vec<(UdpSocket, SocketAddr)>,
        probe_interval: Duration,
        obfs: Option<ObfsSettings>,
    ) -> Self {
        if flows.len() == 1 {
            let (sock, _) = flows.into_iter().next().unwrap();
            match obfs {
                Some(settings) => Self::SingleObfs(crate::transport::obfs::ObfsTransport::new(
                    UdpTransport::new(sock),
                    settings,
                )),
                None => Self::Single(UdpTransport::new(sock)),
            }
        } else {
            Self::Multi(MultipathTransport::new(flows, probe_interval, obfs))
        }
    }
}

impl Transport for AnyTransport {
    type Addr = SocketAddr;
    async fn send_to(&self, buf: &[u8], target: &SocketAddr) -> io::Result<usize> {
        match self {
            Self::Single(t) => t.send_to(buf, target).await,
            Self::SingleObfs(t) => t.send_to(buf, target).await,
            Self::Multi(t) => t.send_to(buf, target).await,
        }
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Single(t) => t.recv_from(buf).await,
            Self::SingleObfs(t) => t.recv_from(buf).await,
            Self::Multi(t) => t.recv_from(buf).await,
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Single(t) => t.local_addr(),
            Self::SingleObfs(t) => t.local_addr(),
            Self::Multi(t) => t.local_addr(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_packet_roundtrip_and_kcp_safety() {
        let p = probe_packet(KIND_PROBE, 42);
        assert_eq!(p.len(), 16);
        assert!(p.len() < 24, "dropped by a non-multipath peer's KCP");
        assert_eq!(parse_probe(&p), Some((KIND_PROBE, 42)));
        assert_eq!(parse_probe(&[0u8; 16]), None);
        assert_eq!(parse_probe(&p[..15]), None);
    }

    /// Two loopback flow pairs: data sent on the active flow
    /// arrives, source is normalized to the primary peer, and
    /// probes get acked (selector records samples).
    #[tokio::test]
    async fn loopback_flows_carry_data_and_probes() {
        async fn pair() -> (UdpSocket, UdpSocket) {
            let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            a.connect(b.local_addr().unwrap()).await.unwrap();
            b.connect(a.local_addr().unwrap()).await.unwrap();
            (a, b)
        }
        let (a1, b1) = pair().await;
        let (a2, b2) = pair().await;
        let (pa1, pb1) = (a1.local_addr().unwrap(), b1.local_addr().unwrap());
        let (pa2, pb2) = (a2.local_addr().unwrap(), b2.local_addr().unwrap());
        let ta =
            MultipathTransport::new(vec![(a1, pb1), (a2, pb2)], Duration::from_millis(50), None);
        let tb =
            MultipathTransport::new(vec![(b1, pa1), (b2, pa2)], Duration::from_millis(50), None);

        ta.send_to(b"hello", &pb1).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), tb.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from, pa1, "source normalized to primary peer");

        // Probes are acked from within recv_from, which KCP
        // polls continuously in production; do the same here.
        let ta = Arc::new(ta);
        let tb = Arc::new(tb);
        for t in [Arc::clone(&ta), Arc::clone(&tb)] {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                loop {
                    if t.recv_from(&mut b).await.is_err() {
                        return;
                    }
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        let acked: u64 = (0..2)
            .map(|i| ta.inner.selector.lock().unwrap().stats(i).acked)
            .sum();
        assert!(acked > 0, "probe acks recorded");
    }

    /// Regression (cross-pairing, found in netns retest):
    /// flow completion order differs per side. Data and
    /// probe acks must be accepted on every flow regardless
    /// of order (punch now also pairs diagonally by socket
    /// index so peer sets are always complete).
    #[tokio::test]
    async fn cross_paired_flows_carry_data_and_probe_acks() {
        let bind = || async { UdpSocket::bind("127.0.0.1:0").await.unwrap() };
        let (a1, a2, b1, b2) = (bind().await, bind().await, bind().await, bind().await);
        let (pa1, pa2) = (a1.local_addr().unwrap(), a2.local_addr().unwrap());
        let (pb1, pb2) = (b1.local_addr().unwrap(), b2.local_addr().unwrap());
        // Completion order swapped: flow order differs per
        // side, so each socket's paired peer is the other
        // side's second flow.
        let ta =
            MultipathTransport::new(vec![(a1, pb2), (a2, pb1)], Duration::from_millis(50), None);
        let tb =
            MultipathTransport::new(vec![(b1, pa2), (b2, pa1)], Duration::from_millis(50), None);
        // Data A->B on active flow, B->A likewise.
        ta.send_to(b"ping-data", &pb2).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), tb.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ping-data");
        // Probes (incl. trial flow a2->b1) must be acked:
        // poll both recv loops like KCP does.
        let ta = Arc::new(ta);
        let tb = Arc::new(tb);
        for t in [Arc::clone(&ta), Arc::clone(&tb)] {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                loop {
                    if t.recv_from(&mut b).await.is_err() {
                        return;
                    }
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        for (name, t) in [("a", &ta), ("b", &tb)] {
            let acked: Vec<u64> = (0..2)
                .map(|i| t.inner.selector.lock().unwrap().stats(i).acked)
                .collect();
            assert!(
                acked.iter().all(|&n| n > 0),
                "{name} both flows acked under cross-pairing: {acked:?}"
            );
        }
    }

    /// With obfs negotiated on both ends, data and probes
    /// are padded on the wire and still delivered/acked.
    #[tokio::test]
    async fn loopback_flows_with_obfs_padding() {
        async fn pair() -> (UdpSocket, UdpSocket) {
            let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            a.connect(b.local_addr().unwrap()).await.unwrap();
            b.connect(a.local_addr().unwrap()).await.unwrap();
            (a, b)
        }
        let (a1, b1) = pair().await;
        let (a2, b2) = pair().await;
        let (pa1, pb1) = (a1.local_addr().unwrap(), b1.local_addr().unwrap());
        let (pa2, pb2) = (a2.local_addr().unwrap(), b2.local_addr().unwrap());
        let obfs = || Some(ObfsSettings::default());
        let ta = MultipathTransport::new(
            vec![(a1, pb1), (a2, pb2)],
            Duration::from_millis(50),
            obfs(),
        );
        let tb = MultipathTransport::new(
            vec![(b1, pa1), (b2, pa2)],
            Duration::from_millis(50),
            obfs(),
        );
        ta.send_to(b"hello", &pb1).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), tb.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from, pa1);
        // Padded probes ack through the same recv loop.
        let ta = Arc::new(ta);
        let tb = Arc::new(tb);
        for t in [Arc::clone(&ta), Arc::clone(&tb)] {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                loop {
                    if t.recv_from(&mut b).await.is_err() {
                        return;
                    }
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        let acked: u64 = (0..2)
            .map(|i| ta.inner.selector.lock().unwrap().stats(i).acked)
            .sum();
        assert!(acked > 0, "padded probe acks recorded");
    }
}
