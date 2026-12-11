use super::stream::{boxed_stream, DynStream};
use anyhow::{anyhow, Result};
use futures::future::poll_fn;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

// yamux 0.14 gives every stream a 256 KiB receive window initially and
// auto-tunes it upward (doubling toward the bandwidth-delay product) —
// but only within the headroom of `max_connection_receive_window` above
// 256 KiB * max_num_streams. Setting the connection cap to exactly that
// minimum (the previous behaviour) leaves zero headroom, so no stream
// can ever grow past 256 KiB and single-stream throughput is hard-capped
// at window/RTT (~31 Mbps at 67 ms RTT, ~14 Mbps at 150 ms).
const YAMUX_DEFAULT_STREAM_WINDOW: usize = 256 * 1024;
/// Extra connection-level receive-window budget that streams may draw
/// from when auto-tuning beyond the 256 KiB default. 16 MiB lets four
/// concurrent bulk streams reach a 4 MiB window each (single-stream cap
/// ~500 Mbps at 67 ms RTT, vs ~31 Mbps before), or one stream reach
/// ~16 MiB. yamux only grows a window toward 2x the measured BDP and
/// buffers are allocated as data actually arrives, so this is a worst
/// case bound, not a preallocation: per-connection buffered data rises
/// from at most 64 MiB to at most 80 MiB (at the default 256 streams),
/// and only if a peer fills every window while the local reader stalls.
const YAMUX_AUTOTUNE_POOL: usize = 16 * 1024 * 1024;
// The pool alone must cover growing four streams to a 4 MiB window.
const _: () = assert!(YAMUX_AUTOTUNE_POOL >= 4 * (4 * 1024 * 1024 - YAMUX_DEFAULT_STREAM_WINDOW));
/// Default maximum concurrent yamux streams per physical connection.
/// Exposed as a named constant so operators know the baseline when tuning
/// `transport.max_yamux_streams` in the config file.
pub const MAX_NUM_STREAMS: usize = 256;

/// Connection-level receive window cap for `max_streams` streams: the
/// guaranteed 256 KiB per stream plus the shared auto-tune pool.
fn connection_receive_window(max_streams: usize) -> usize {
    YAMUX_DEFAULT_STREAM_WINDOW
        .saturating_mul(max_streams.max(1))
        .saturating_add(YAMUX_AUTOTUNE_POOL)
}

fn yamux_config(max_streams: usize) -> yamux::Config {
    let mut cfg = yamux::Config::default();
    let max_streams = max_streams.max(1);
    cfg.set_max_num_streams(max_streams);
    cfg.set_max_connection_receive_window(Some(connection_receive_window(max_streams)));
    cfg
}

fn box_yamux_stream(stream: yamux::Stream) -> DynStream {
    boxed_stream(stream.compat())
}

type OpenReply = oneshot::Sender<Result<DynStream>>;

pub struct YamuxClient {
    open_tx: mpsc::Sender<OpenReply>,
    /// Configured stream limit — kept for logging/metrics.
    max_streams: usize,
}

impl YamuxClient {
    /// Start a yamux client session over `io`.
    ///
    /// `max_streams` controls the per-connection concurrency limit
    /// (default: [`MAX_NUM_STREAMS`]).
    pub fn start(io: DynStream, max_streams: usize) -> Self {
        // Channel capacity = max_streams so that back-pressure is visible
        // rather than silently dropped.
        let cap = max_streams.max(1);
        let (open_tx, open_rx) = mpsc::channel::<OpenReply>(cap);
        tokio::spawn(drive_client(io, open_rx, max_streams));
        Self {
            open_tx,
            max_streams,
        }
    }

    pub async fn open_stream(&self) -> Result<DynStream> {
        let (tx, rx) = oneshot::channel();
        self.open_tx
            .send(tx)
            .await
            .map_err(|_| anyhow!("yamux client session closed"))?;
        rx.await
            .map_err(|_| anyhow!("yamux open_stream cancelled"))?
    }

    /// Configured maximum concurrent streams for this session.
    pub fn max_streams(&self) -> usize {
        self.max_streams
    }
}

async fn drive_client(io: DynStream, mut open_rx: mpsc::Receiver<OpenReply>, max_streams: usize) {
    let mut conn =
        yamux::Connection::new(io.compat(), yamux_config(max_streams), yamux::Mode::Client);
    let mut open_count: usize = 0;
    loop {
        tokio::select! {
            cmd = open_rx.recv() => {
                match cmd {
                    Some(reply) => {
                        open_count += 1;
                        if open_count >= max_streams {
                            tracing::warn!(
                                open_count,
                                max_streams,
                                "yamux stream limit approached — consider raising transport.max_yamux_streams"
                            );
                        }
                        let res = poll_fn(|cx| conn.poll_new_outbound(cx))
                            .await
                            .map(box_yamux_stream)
                            .map_err(|e| anyhow!("yamux open outbound: {e}"));
                        // Decrement after the stream is resolved (success or error).
                        open_count = open_count.saturating_sub(1);
                        let _ = reply.send(res);
                    }
                    None => {
                        let _ = poll_fn(|cx| conn.poll_close(cx)).await;
                        break;
                    }
                }
            }
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                match inbound {
                    Some(Ok(_stream)) => {
                        tracing::debug!("yamux client ignored unexpected inbound stream");
                    }
                    Some(Err(e)) => {
                        tracing::debug!(error = %e, "yamux client session error");
                        break;
                    }
                    None => break,
                }
            }
        }
    }
}

pub async fn serve_yamux_session(
    io: DynStream,
    max_streams: usize,
    mut on_stream: impl FnMut(DynStream),
) -> Result<()> {
    let mut conn =
        yamux::Connection::new(io.compat(), yamux_config(max_streams), yamux::Mode::Server);
    loop {
        match poll_fn(|cx| conn.poll_next_inbound(cx)).await {
            Some(Ok(stream)) => {
                on_stream(box_yamux_stream(stream));
            }
            Some(Err(e)) => {
                return Err(anyhow!("yamux server accept: {e}"));
            }
            None => return Ok(()),
        }
    }
}

#[allow(dead_code)]
pub fn keepalive_duration(secs: i64) -> Duration {
    Duration::from_secs(secs.max(1) as u64)
}

pub fn client_session(io: DynStream, max_streams: usize) -> YamuxClient {
    YamuxClient::start(io, max_streams)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_window_leaves_autotune_headroom() {
        // Guaranteed 256 KiB per stream plus the shared auto-tune pool:
        // without headroom above the minimum, yamux can never grow a
        // stream window past 256 KiB.
        assert_eq!(
            connection_receive_window(MAX_NUM_STREAMS),
            256 * 1024 * MAX_NUM_STREAMS + YAMUX_AUTOTUNE_POOL
        );
        // Degenerate stream counts still satisfy yamux's minimum.
        assert!(connection_receive_window(0) >= YAMUX_DEFAULT_STREAM_WINDOW);
        // Absurd stream counts saturate instead of overflowing.
        assert_eq!(connection_receive_window(usize::MAX), usize::MAX);
        // Building a config must not trip yamux's minimum-window assert.
        let _ = yamux_config(MAX_NUM_STREAMS);
        let _ = yamux_config(1);
    }
}
