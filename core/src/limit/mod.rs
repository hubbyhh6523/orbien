mod quantity;
mod stream;
mod token_bucket;

use std::sync::Arc;

pub use quantity::{mbps_to_bytes_per_sec, parse_bandwidth_mbps, BandwidthLimitSide};
pub use stream::{maybe_limit, LimitedStream};
pub use token_bucket::BandwidthLimiter;

pub fn limiter_if_side(
    bandwidth_mbps: f64,
    bandwidth_limit_side: &str,
    want: BandwidthLimitSide,
) -> anyhow::Result<Option<Arc<BandwidthLimiter>>> {
    let bytes = mbps_to_bytes_per_sec(bandwidth_mbps);
    if bytes == 0 {
        return Ok(None);
    }
    if BandwidthLimitSide::parse(bandwidth_limit_side) != want {
        return Ok(None);
    }
    Ok(Some(Arc::new(BandwidthLimiter::new(bytes))))
}

/// Effective server-side bandwidth cap (#5 slice 2): the minimum of
/// every set (> 0, finite) cap — the client's value when it asked for
/// a `server`-side limit, the operator's global cap, and the session
/// token's cap. A client-side value never limits on the server (the
/// client enforces it locally). 0 when nothing is set (unlimited).
pub fn effective_bandwidth_mbps(
    client_mbps: f64,
    client_side: BandwidthLimitSide,
    global_cap: f64,
    token_cap: f64,
) -> f64 {
    let mut effective = f64::INFINITY;
    if client_side == BandwidthLimitSide::Server && client_mbps > 0.0 && client_mbps.is_finite() {
        effective = effective.min(client_mbps);
    }
    if global_cap > 0.0 && global_cap.is_finite() {
        effective = effective.min(global_cap);
    }
    if token_cap > 0.0 && token_cap.is_finite() {
        effective = effective.min(token_cap);
    }
    if effective.is_finite() {
        effective
    } else {
        0.0
    }
}

/// Effective connection cap from several "0 = unset" caps (#5 slice 2):
/// the minimum of all set (> 0) values; 0 when none is set (unlimited).
/// The operator's cap wins over a client's request — the client can
/// only lower it, never raise it (same rule as #14's
/// `effective_udp_sessions`, generalized to any number of caps).
pub fn effective_conn_cap(caps: &[usize]) -> usize {
    caps.iter().copied().filter(|&c| c > 0).min().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_bandwidth_server_side_client_value_counts() {
        // Client asked for a server-side 100 Mbps limit, no operator caps.
        assert_eq!(
            effective_bandwidth_mbps(100.0, BandwidthLimitSide::Server, 0.0, 0.0),
            100.0
        );
    }

    #[test]
    fn effective_bandwidth_client_side_value_ignored() {
        // A client-side limit is enforced by the client only; the
        // server sees no limit from it.
        assert_eq!(
            effective_bandwidth_mbps(100.0, BandwidthLimitSide::Client, 0.0, 0.0),
            0.0
        );
    }

    #[test]
    fn effective_bandwidth_operator_caps_win() {
        // Global 8 Mbps beats a client server-side 100 Mbps; a
        // tighter per-token 4 Mbps beats both.
        assert_eq!(
            effective_bandwidth_mbps(100.0, BandwidthLimitSide::Server, 8.0, 0.0),
            8.0
        );
        assert_eq!(
            effective_bandwidth_mbps(100.0, BandwidthLimitSide::Server, 8.0, 4.0),
            4.0
        );
        assert_eq!(
            effective_bandwidth_mbps(0.0, BandwidthLimitSide::Client, 8.0, 0.0),
            8.0
        );
    }

    #[test]
    fn effective_bandwidth_ignores_bad_values() {
        // Negative / non-finite values are treated as unset, never as
        // a cap (the wire validator rejects them; config validation
        // rejects them too — this is the backstop).
        assert_eq!(
            effective_bandwidth_mbps(-1.0, BandwidthLimitSide::Server, 0.0, 0.0),
            0.0
        );
        assert_eq!(
            effective_bandwidth_mbps(f64::NAN, BandwidthLimitSide::Server, 8.0, 0.0),
            8.0
        );
        assert_eq!(
            effective_bandwidth_mbps(100.0, BandwidthLimitSide::Server, -5.0, f64::INFINITY),
            100.0
        );
    }

    #[test]
    fn effective_conn_cap_min_of_set_values() {
        assert_eq!(effective_conn_cap(&[]), 0);
        assert_eq!(effective_conn_cap(&[0, 0, 0]), 0);
        assert_eq!(effective_conn_cap(&[0, 256]), 256);
        assert_eq!(effective_conn_cap(&[10, 256]), 10);
        assert_eq!(effective_conn_cap(&[500, 256]), 256);
        assert_eq!(effective_conn_cap(&[10, 5, 256]), 5);
    }
}
