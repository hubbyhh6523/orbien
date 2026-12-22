//! Datagram length padding + optional send jitter for the P2P
//! direct channel (tsubasa-borrow P6), clean-room mechanism
//! implementation: no upstream code was consulted.
//!
//! Wire format: `payload | random padding | orig_len u16 BE`.
//! There is deliberately no magic header — a fixed byte string
//! would itself be the fingerprint this layer exists to blur.
//! The padded length is chosen uniformly at random between
//! `payload + 2` and the smallest configured bucket that fits
//! (default buckets 256/512/900/1250), so an observer sees a
//! length inside a size class instead of the exact KCP/FEC
//! datagram length. A payload larger than the largest bucket
//! gets only the 2-byte trailer: it is already past every
//! bucket, and padding it further risks IP fragmentation.
//!
//! Honest limits: this blurs packet *lengths* (and, with
//! jitter, exact send timing) only. Payload bytes are
//! untouched, so fixed content features — the KCP header, the
//! FEC magic when FEC is on, the hole-punch probes sent before
//! this layer starts — remain visible, as do endpoints, flow
//! duration and total volume. It is not a DPI-resistance
//! guarantee and does not mimic any other protocol.
//!
//! Overhead: a 64-byte datagram pads to ~160 bytes on average
//! (~2.5x); a full 1200-byte KCP datagram to ~1226 (~2%).
//! Small-packet workloads (interactive SSH, game state) pay
//! proportionally the most bandwidth for the blur.
//!
//! Negotiation mirrors FEC: advertised (`p2p-obfs-v1`) only
//! when `[p2p.obfs] enabled`, broker sets `obfs` in
//! `P2pReady` only when both peers advertised it, otherwise
//! both sides send plain datagrams byte-for-byte. When
//! negotiated, an inbound datagram whose trailer does not
//! parse is dropped, never handed to KCP.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kcp_tokio::Transport;
use rand::RngExt;

/// Trailer: original payload length, u16 BE.
pub const OBFS_TRAILER_LEN: usize = 2;
/// Default pad buckets (upper bounds, bytes on the wire).
pub const DEFAULT_PAD_BUCKETS: &[u32] = &[256, 512, 900, 1250];

#[derive(Debug, Clone, PartialEq)]
pub struct ObfsSettings {
    /// Strictly increasing bucket upper bounds.
    pub buckets: Vec<u32>,
    /// Uniform random send delay in `0..=jitter`; zero = off.
    pub jitter: Duration,
}

impl Default for ObfsSettings {
    fn default() -> Self {
        Self {
            buckets: DEFAULT_PAD_BUCKETS.to_vec(),
            jitter: Duration::ZERO,
        }
    }
}

/// Padded target length for a payload of `payload_len`:
/// uniform in `payload + trailer ..= bucket`, where `bucket`
/// is the smallest bucket that fits; `payload + trailer`
/// when no bucket fits. `frac` in `[0, 1]` picks the point
/// in the range (split out for deterministic tests).
pub fn padded_len(payload_len: usize, buckets: &[u32], frac: f64) -> usize {
    let min = payload_len + OBFS_TRAILER_LEN;
    let Some(&bucket) = buckets.iter().find(|&&b| (b as usize) >= min) else {
        return min;
    };
    let span = bucket as usize - min;
    min + (frac.clamp(0.0, 1.0) * span as f64) as usize
}

/// Pad one datagram. Payload prefix is byte-identical; the
/// padding is random bytes; the trailer carries the original
/// length for [`unpad_datagram`].
pub fn pad_datagram(payload: &[u8], settings: &ObfsSettings) -> Vec<u8> {
    let mut rng = rand::rng();
    let target = padded_len(payload.len(), &settings.buckets, rng.random::<f64>());
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(payload);
    while out.len() + OBFS_TRAILER_LEN < target {
        let chunk = rng.random::<u64>().to_be_bytes();
        let take = (target - OBFS_TRAILER_LEN - out.len()).min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
    }
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    debug_assert_eq!(out.len(), target);
    out
}

/// Strip padding, returning the original payload. `None`
/// when the trailer does not parse (too short, or claims a
/// payload longer than the datagram) — the caller drops the
/// datagram instead of guessing.
pub fn unpad_datagram(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() < OBFS_TRAILER_LEN {
        return None;
    }
    let orig = u16::from_be_bytes(buf[buf.len() - 2..].try_into().ok()?) as usize;
    (orig + OBFS_TRAILER_LEN <= buf.len()).then(|| &buf[..orig])
}

/// One jitter sample: uniform in `0..=jitter`. `frac` in
/// `[0, 1]` picks the point (deterministic tests).
pub fn jitter_delay(jitter: Duration, frac: f64) -> Duration {
    jitter.mul_f64(frac.clamp(0.0, 1.0))
}

pub fn random_jitter(jitter: Duration) -> Duration {
    if jitter.is_zero() {
        Duration::ZERO
    } else {
        jitter_delay(jitter, rand::rng().random::<f64>())
    }
}

/// Padding/jitter wrapper around the bottom datagram
/// transport (single-path socket). Multipath applies the
/// same pad/unpad inside its own send/recv so its probes are
/// padded too; FEC sits above this layer, so FEC source and
/// repair datagrams are padded on the wire as well.
///
/// Jittered sends are spawned after their delay instead of
/// sleeping in `send_to`: sleeping would serialize the KCP
/// sender to one datagram per average delay. Spawned sends
/// can reorder datagrams — KCP tolerates that, and the FEC
/// reorder window absorbs most of it when FEC is also on.
pub struct ObfsTransport<T> {
    inner: Arc<T>,
    settings: ObfsSettings,
}

impl<T> ObfsTransport<T> {
    pub fn new(inner: T, settings: ObfsSettings) -> Self {
        Self {
            inner: Arc::new(inner),
            settings,
        }
    }
}

impl<T: Transport<Addr = SocketAddr> + Send + Sync + 'static> Transport for ObfsTransport<T> {
    type Addr = SocketAddr;

    async fn send_to(&self, buf: &[u8], target: &SocketAddr) -> io::Result<usize> {
        let padded = pad_datagram(buf, &self.settings);
        let delay = random_jitter(self.settings.jitter);
        if delay.is_zero() {
            self.inner.send_to(&padded, target).await?;
        } else {
            let inner = Arc::clone(&self.inner);
            let target = *target;
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = inner.send_to(&padded, &target).await;
            });
        }
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            // Padded datagrams exceed the KCP-sized caller
            // buffer; buckets are validated <= 1400 and the
            // largest unpadded payload is KCP MTU + FEC
            // header, so 2048 always fits a conforming peer.
            let mut raw = vec![0u8; 2048];
            let (n, from) = self.inner.recv_from(&mut raw).await?;
            let Some(payload) = unpad_datagram(&raw[..n]) else {
                continue; // not a padded datagram: drop
            };
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            return Ok((n, from));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn settings() -> ObfsSettings {
        ObfsSettings::default()
    }

    #[test]
    fn pad_unpad_roundtrip_all_size_classes() {
        for len in [
            0usize, 1, 16, 64, 253, 254, 255, 300, 509, 700, 897, 1000, 1200, 1217, 1248, 1300,
            2000,
        ] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            for _ in 0..20 {
                let padded = pad_datagram(&payload, &settings());
                assert_eq!(unpad_datagram(&padded), Some(&payload[..]), "len {len}");
                assert!(padded.len() >= len + OBFS_TRAILER_LEN);
            }
        }
    }

    #[test]
    fn padded_len_stays_within_bucket() {
        let buckets = DEFAULT_PAD_BUCKETS;
        // Small payload: first bucket is the ceiling.
        assert_eq!(padded_len(64, buckets, 0.0), 66);
        assert_eq!(padded_len(64, buckets, 1.0), 256);
        // Mid payload lands in its own bucket, never below.
        assert_eq!(padded_len(300, buckets, 0.0), 302);
        assert_eq!(padded_len(300, buckets, 1.0), 512);
        assert_eq!(padded_len(1000, buckets, 1.0), 1250);
        // Past the largest bucket: trailer only.
        assert_eq!(padded_len(1300, buckets, 1.0), 1302);
        // Exactly filling a bucket: no random span left.
        assert_eq!(padded_len(254, buckets, 1.0), 256);
    }

    #[test]
    fn bucket_distribution_and_overhead() {
        // 64-byte datagrams: lengths spread over (66, 256],
        // mean near the uniform midpoint 161 (~2.5x).
        let payload = [7u8; 64];
        let lens: Vec<usize> = (0..2000)
            .map(|_| pad_datagram(&payload, &settings()).len())
            .collect();
        assert!(lens.iter().all(|&l| (66..=256).contains(&l)));
        let distinct: std::collections::HashSet<_> = lens.iter().collect();
        assert!(
            distinct.len() > 100,
            "lengths actually vary: {}",
            distinct.len()
        );
        let mean = lens.iter().sum::<usize>() as f64 / lens.len() as f64;
        assert!((145.0..=177.0).contains(&mean), "mean {mean}");
        // Full-size KCP datagram: ~2% mean overhead.
        let payload = vec![7u8; 1200];
        let mean = (0..2000)
            .map(|_| pad_datagram(&payload, &settings()).len())
            .sum::<usize>() as f64
            / 2000.0;
        assert!((1215.0..=1240.0).contains(&mean), "mean {mean}");
    }

    #[test]
    fn unpad_rejects_garbage() {
        assert_eq!(unpad_datagram(&[]), None);
        assert_eq!(unpad_datagram(&[1]), None);
        // Trailer claims more payload than present.
        assert_eq!(unpad_datagram(&[1, 2, 0, 10]), None);
        assert_eq!(unpad_datagram(&[1, 2, 0, 2]), Some(&[1, 2][..]));
    }

    #[test]
    fn jitter_bounds() {
        let j = Duration::from_millis(10);
        assert_eq!(jitter_delay(j, 0.0), Duration::ZERO);
        assert_eq!(jitter_delay(j, 1.0), j);
        assert_eq!(jitter_delay(j, 0.5), Duration::from_millis(5));
        assert_eq!(jitter_delay(Duration::ZERO, 0.9), Duration::ZERO);
        for _ in 0..500 {
            assert!(random_jitter(j) <= j);
        }
    }

    /// In-memory transport capturing sent datagrams and
    /// replaying queued inbound ones.
    struct MockTransport {
        sent: Mutex<Vec<Vec<u8>>>,
        inbound: Mutex<std::collections::VecDeque<Vec<u8>>>,
    }

    impl Transport for MockTransport {
        type Addr = SocketAddr;
        async fn send_to(&self, buf: &[u8], _target: &SocketAddr) -> io::Result<usize> {
            self.sent.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let data = self
                .inbound
                .lock()
                .unwrap()
                .pop_front()
                .expect("test queues inbound first");
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, "127.0.0.1:9".parse().unwrap()))
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:1".parse().unwrap())
        }
    }

    #[tokio::test]
    async fn transport_pads_on_wire_and_unpads_inbound() {
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mock = MockTransport {
            sent: Mutex::new(Vec::new()),
            inbound: Mutex::new(
                [vec![0xff, 0xff, 0xff], pad_datagram(b"hello", &settings())]
                    .into_iter()
                    .collect(),
            ),
        };
        let t = ObfsTransport::new(mock, settings());
        // Send: wire bytes are padded, return is payload len.
        assert_eq!(t.send_to(b"hello", &peer).await.unwrap(), 5);
        let sent = t.inner.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert!((7..=256).contains(&sent[0].len()));
        assert_eq!(unpad_datagram(&sent[0]), Some(&b"hello"[..]));
        // Recv: garbage datagram dropped, padded one delivered.
        let mut buf = [0u8; 64];
        let (n, from) = t.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from, peer);
    }

    #[tokio::test]
    async fn jittered_send_is_delayed_not_blocking() {
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mock = MockTransport {
            sent: Mutex::new(Vec::new()),
            inbound: Mutex::new(Default::default()),
        };
        let t = ObfsTransport::new(
            mock,
            ObfsSettings {
                jitter: Duration::from_millis(50),
                ..settings()
            },
        );
        let start = std::time::Instant::now();
        t.send_to(b"x", &peer).await.unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(25),
            "send_to must not sleep"
        );
        // Eventually delivered (delay <= 50ms).
        for _ in 0..100 {
            if !t.inner.sent.lock().unwrap().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("jittered datagram never sent");
    }

    /// Two ObfsTransports over connected loopback sockets:
    /// padded datagrams arrive unpadded, both directions.
    #[tokio::test]
    async fn loopback_pair_roundtrip() {
        use kcp_tokio::UdpTransport;
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (pa, pb) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        a.connect(pb).await.unwrap();
        b.connect(pa).await.unwrap();
        let ta = ObfsTransport::new(UdpTransport::new(a), settings());
        let tb = ObfsTransport::new(
            UdpTransport::new(b),
            ObfsSettings {
                jitter: Duration::from_millis(2),
                ..settings()
            },
        );
        for payload in [&b"hi"[..], &vec![0xA5u8; 1200]] {
            ta.send_to(payload, &pb).await.unwrap();
            let mut buf = vec![0u8; 2048];
            let (n, from) = tokio::time::timeout(Duration::from_secs(2), tb.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], payload);
            assert_eq!(from, pa);
            tb.send_to(payload, &pa).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), ta.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], payload);
        }
    }
}
