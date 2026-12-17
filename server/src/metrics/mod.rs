mod counter;
mod date_counter;
mod hour_counter;
mod mem;
#[cfg(test)]
mod mem_test;
pub mod persist;
mod traits;

pub use mem::{
    ConnRecord, MemMetrics, ServerSnapshot, TrafficWindow, TunnelSnapshot, TunnelTrafficHistory,
};
pub(crate) use traits::MetricsReader;
pub use traits::ServerMetrics;

/// Clock used by the metrics registry (#5). Production code reads
/// wall-clock time; tests inject a fake clock
/// (`MemMetrics::new_with_clock`) so a day boundary can be crossed
/// without waiting for midnight.
#[derive(Clone)]
pub(crate) struct ClockFn(
    std::sync::Arc<dyn Fn() -> chrono::DateTime<chrono::Local> + Send + Sync>,
);

impl ClockFn {
    pub(crate) fn real() -> Self {
        Self(std::sync::Arc::new(chrono::Local::now))
    }

    #[cfg(test)]
    pub(crate) fn new(
        f: impl Fn() -> chrono::DateTime<chrono::Local> + Send + Sync + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(f))
    }

    pub(crate) fn now(&self) -> chrono::DateTime<chrono::Local> {
        (self.0)()
    }
}

impl std::fmt::Debug for ClockFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ClockFn").finish_non_exhaustive()
    }
}

pub const RESERVE_DAYS: usize = 7;
pub const RESERVE_HOURS: usize = 24;

/// A closed tunnel's statistics entry is kept this long after its
/// last close, then pruned on the next registration (#5). 24 h
/// matches the reconnect-history retention of #4, slice 2. The
/// 4096-entry cap (`MAX_TUNNEL_METRICS` in `mem.rs`) is the backstop
/// for tunnels that never close.
pub(crate) const CLOSED_TUNNEL_RETENTION_SECS: u64 = 24 * 3600;

use orbien_core::io::{ByteCounter, CountingStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

/// One direction of a live-counted connection (#5).
struct LiveDir {
    /// Attached when its stream is wrapped; `None` until then — the
    /// HTTP path wraps the visitor side before the data side exists.
    counter: Mutex<Option<Arc<ByteCounter>>>,
    /// Bytes already flushed into the registry.
    flushed: AtomicU64,
}

/// Live traffic accounting (#5).
///
/// Wraps both sides of a joined connection in counting streams and
/// flushes the byte deltas into the metrics registry once a second,
/// so bytes of a still-open connection are visible while it runs.
/// Dropping the guard aborts the flusher and flushes the remainder,
/// so an abnormal end still counts the bytes that moved.
///
/// The per-byte hot path is lock-free (`ByteCounter` atomics); the
/// registry is touched at most once a second per live connection,
/// plus once at close — a slow holder of the registry mutex can
/// delay accounting by at most the flush interval, never block the
/// data path (#5, problem 6).
pub(crate) struct LiveTraffic {
    metrics: Arc<MemMetrics>,
    name: String,
    tunnel_type: String,
    ingress: Arc<LiveDir>,
    egress: Arc<LiveDir>,
    flusher: JoinHandle<()>,
}

impl LiveTraffic {
    /// Start flushing for a connection of `name`/`tunnel_type`.
    /// Directions are attached with [`LiveTraffic::wrap_ingress`] /
    /// [`LiveTraffic::wrap_egress`] as their streams appear. Must be
    /// called inside a tokio runtime (it spawns the flusher task).
    pub(crate) fn new(metrics: &Arc<MemMetrics>, name: &str, tunnel_type: &str) -> Self {
        let ingress = Arc::new(LiveDir {
            counter: Mutex::new(None),
            flushed: AtomicU64::new(0),
        });
        let egress = Arc::new(LiveDir {
            counter: Mutex::new(None),
            flushed: AtomicU64::new(0),
        });
        let flusher = {
            let metrics = Arc::clone(metrics);
            let name = name.to_string();
            let tunnel_type = tunnel_type.to_string();
            let ingress = Arc::clone(&ingress);
            let egress = Arc::clone(&egress);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    flush_dir(&metrics, &name, &tunnel_type, &ingress, true);
                    flush_dir(&metrics, &name, &tunnel_type, &egress, false);
                }
            })
        };
        Self {
            metrics: Arc::clone(metrics),
            name: name.to_string(),
            tunnel_type: tunnel_type.to_string(),
            ingress,
            egress,
            flusher,
        }
    }

    /// Wrap the visitor side; bytes read from it count as traffic in.
    pub(crate) fn wrap_ingress<A>(&self, stream: A) -> CountingStream<A> {
        let counter = ByteCounter::new();
        *self.ingress.counter.lock().expect("live counter lock") = Some(Arc::clone(&counter));
        CountingStream::new(stream, counter)
    }

    /// Wrap the data side; bytes read from it count as traffic out.
    pub(crate) fn wrap_egress<B>(&self, stream: B) -> CountingStream<B> {
        let counter = ByteCounter::new();
        *self.egress.counter.lock().expect("live counter lock") = Some(Arc::clone(&counter));
        CountingStream::new(stream, counter)
    }
}

impl Drop for LiveTraffic {
    fn drop(&mut self) {
        self.flusher.abort();
        flush_dir(
            &self.metrics,
            &self.name,
            &self.tunnel_type,
            &self.ingress,
            true,
        );
        flush_dir(
            &self.metrics,
            &self.name,
            &self.tunnel_type,
            &self.egress,
            false,
        );
    }
}

/// Add the bytes that flowed since the last flush. The
/// compare-exchange loop makes the claim atomic: if a tick and the
/// final flush race, exactly one of them owns each delta.
fn flush_dir(
    metrics: &Arc<MemMetrics>,
    name: &str,
    tunnel_type: &str,
    dir: &Arc<LiveDir>,
    inbound: bool,
) {
    let Some(counter) = dir.counter.lock().expect("live counter lock").clone() else {
        return;
    };
    let total = counter.read();
    let mut old = dir.flushed.load(Ordering::Relaxed);
    loop {
        let delta = total.saturating_sub(old);
        if delta == 0 {
            return;
        }
        match dir
            .flushed
            .compare_exchange_weak(old, total, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => {
                if inbound {
                    metrics.add_traffic_in(name, tunnel_type, delta);
                } else {
                    metrics.add_traffic_out(name, tunnel_type, delta);
                }
                return;
            }
            Err(next) => old = next,
        }
    }
}

/// Joins an ingress stream with a data stream, records the traffic,
/// and aborts both sides once no bytes have flowed for `idle_timeout`.
/// `None` disables the idle watchdog; a `TimedOut` abort is counted as
/// an `idle_timeout` rejection.
///
/// Traffic is recorded *live* (#5): both sides are wrapped in
/// counting streams and the byte deltas are flushed into the metrics
/// registry once a second (see [`LiveTraffic`]), so a connection that
/// is still open already shows up in the counters, and a connection
/// that ends with an error still adds the bytes it moved. The old
/// code only added the totals when the join finished.
///
/// `remote` is the visitor address, listed in the live-connections
/// registry (#3, slice 3) while the join runs; `None` counts the
/// connection without listing it.
pub async fn join_and_record_idle<A, B>(
    metrics: &std::sync::Arc<MemMetrics>,
    name: &str,
    tunnel_type: &str,
    remote: Option<std::net::SocketAddr>,
    ingress: A,
    data: B,
    idle_timeout: Option<std::time::Duration>,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _guard = metrics.track_connection(name, tunnel_type, remote);
    let live = LiveTraffic::new(metrics, name, tunnel_type);
    let ingress = live.wrap_ingress(ingress);
    let data = live.wrap_egress(data);
    let (to_data, from_data, err) = match idle_timeout {
        Some(idle) => orbien_core::io::join_counted_idle(ingress, data, idle).await,
        None => orbien_core::io::join_counted(ingress, data).await,
    };
    // Dropping `live` aborts the flusher and flushes the remainder;
    // the byte totals below are only the return value, they are NOT
    // added to the registry again.
    drop(live);
    match err {
        None => Ok((to_data, from_data)),
        Some(e) if is_benign_close(&e) => Ok((to_data, from_data)),
        Some(e) => {
            if e.kind() == std::io::ErrorKind::TimedOut {
                metrics.inc_limit_reject("idle_timeout");
            }
            Err(e)
        }
    }
}

fn is_benign_close(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::UnexpectedEof
    )
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    /// Bytes of a still-open connection are visible in the counters
    /// before it closes (#5).
    #[tokio::test]
    async fn live_traffic_visible_while_connection_open() {
        let metrics = MemMetrics::new();
        metrics.new_tunnel("svc", "tcp", "u", "s1");
        let (mut visitor, ingress) = duplex(1 << 20);
        let (data, mut backend) = duplex(1 << 20);
        let m = Arc::clone(&metrics);
        let joined = tokio::spawn(async move {
            join_and_record_idle(&m, "svc", "tcp", None, ingress, data, None).await
        });
        visitor.write_all(&[7u8; 65536]).await.unwrap();
        let mut buf = vec![0u8; 65536];
        backend.read_exact(&mut buf).await.unwrap();
        // Within the 1 s flush interval the counters must move.
        let mut seen = 0u64;
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            seen = metrics
                .tunnel_snapshot("svc")
                .map(|t| t.total_traffic_in)
                .unwrap_or(0);
            if seen == 65536 {
                break;
            }
        }
        assert_eq!(seen, 65536);
        drop(visitor);
        drop(backend);
        let (to_data, _from_data) = joined.await.unwrap().unwrap();
        assert_eq!(to_data, 65536);
        // Final totals equal the payload exactly — no double count
        // between the periodic flushes and the final flush.
        let t = metrics.tunnel_snapshot("svc").unwrap();
        assert_eq!(t.total_traffic_in, 65536);
    }

    /// A stream that yields `budget` bytes, then fails every read
    /// with `ConnectionReset` — a connection that dies mid-stream.
    struct ErrAfter<R> {
        inner: R,
        budget: u64,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for ErrAfter<R> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let me = self.get_mut();
            if me.budget == 0 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "test reset",
                )));
            }
            let before = buf.filled().len();
            match Pin::new(&mut me.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len().saturating_sub(before) as u64;
                    me.budget = me.budget.saturating_sub(n);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl<R: AsyncWrite + Unpin> AsyncWrite for ErrAfter<R> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// A connection that ends with an error still adds the bytes it
    /// moved (#5): the final flush on drop covers them.
    #[tokio::test]
    async fn errored_connection_still_counts_bytes() {
        let metrics = MemMetrics::new();
        metrics.new_tunnel("svc", "tcp", "u", "s1");
        let (mut visitor, ingress) = duplex(1 << 20);
        let (data, mut backend) = duplex(1 << 20);
        // The data side dies with a reset after the 2048-byte reply
        // is read — the reset must come after the reply, or it races
        // the backend's write.
        let data = ErrAfter {
            inner: data,
            budget: 2048,
        };
        let m = Arc::clone(&metrics);
        let joined = tokio::spawn(async move {
            join_and_record_idle(&m, "svc", "tcp", None, ingress, data, None).await
        });
        visitor.write_all(&[9u8; 4096]).await.unwrap();
        let mut buf = vec![0u8; 4096];
        backend.read_exact(&mut buf).await.unwrap();
        // The backend answers, then the data side resets.
        backend.write_all(&[8u8; 2048]).await.unwrap();
        let mut rbuf = vec![0u8; 2048];
        visitor.read_exact(&mut rbuf).await.unwrap();
        drop(visitor);
        drop(backend);
        let (to_data, from_data) = joined.await.unwrap().unwrap();
        assert_eq!(to_data, 4096);
        assert_eq!(from_data, 2048);
        let t = metrics.tunnel_snapshot("svc").unwrap();
        assert_eq!(t.total_traffic_in, 4096);
        assert_eq!(t.total_traffic_out, 2048);
    }
}
