use super::Control;
use crate::metrics::ServerMetrics;
use crate::sanitize::sanitize_for_logging;
use crate::tunnel::{
    format_local_addr, HttpTunnel, HttpsTunnel, RegisteredTunnel, TcpMuxTunnel, TcpTunnel,
    UdpTunnel,
};
use anyhow::{anyhow, Result};
use orbien_core::limit::BandwidthLimiter;
use orbien_core::msg::{self, CloseTunnel, Message, NewTunnel, NewTunnelResp};
use std::sync::Arc;

impl Control {
    fn note_tunnel_registered(&self, name: &str, tunnel_type: &str) {
        self.metrics
            .new_tunnel(name, tunnel_type, &self.user, &self.session_id);
    }

    /// Per-token operator caps for this session (#5 slice 2):
    /// (bandwidth cap in Mbps, max connections per tunnel). 0 on both
    /// means no per-token cap.
    async fn token_limits(&self) -> (f64, usize) {
        let policy = self.access_policy().await;
        policy.token_limits(self.token_id())
    }

    /// Build the server-side bandwidth limiter for one tunnel (#5 slice 2).
    /// The effective rate is the minimum of every set cap — the
    /// client's `server`-side value, the global operator cap
    /// (`limits.maxBandwidthMbps`), and this session token's cap. A
    /// client-side value never limits on the server (the client
    /// enforces it locally); a client that asked for no limit is still
    /// capped by the operator. `None` when nothing limits the tunnel.
    async fn operator_limiter(&self, np: &NewTunnel) -> Result<Option<Arc<BandwidthLimiter>>> {
        use orbien_core::limit::{effective_bandwidth_mbps, BandwidthLimitSide};
        let (token_cap, _) = self.token_limits().await;
        let side = BandwidthLimitSide::parse(&np.bandwidth_limit_side);
        let global_cap = self.cfg.limits.max_bandwidth_mbps;
        let effective = effective_bandwidth_mbps(np.bandwidth, side, global_cap, token_cap);
        // A client-side limit is accepted as client-enforced only:
        // say so once per registration, so an operator reading the log
        // does not mistake it for a server-side control.
        if side == BandwidthLimitSide::Client && np.bandwidth > 0.0 && np.bandwidth.is_finite() {
            tracing::info!(
                tunnel = %np.tunnel_name,
                bandwidth_mbps = np.bandwidth,
                "client-side bandwidth limit is enforced by the client only; only a server-side limit is a security control"
            );
        }
        let limiter =
            orbien_core::limit::limiter_if_side(effective, "server", BandwidthLimitSide::Server)?;
        if let Some(ref l) = limiter {
            // The effective rate is the minimum of the set caps, so the
            // layer that set it is the smallest one; ties prefer the
            // most specific layer (token, then global, then client).
            let source = if token_cap > 0.0 && token_cap.is_finite() && token_cap <= effective {
                "token"
            } else if global_cap > 0.0 && global_cap.is_finite() && global_cap <= effective {
                "global"
            } else {
                "client"
            };
            tracing::info!(
                tunnel = %np.tunnel_name,
                bytes_per_sec = l.bytes_per_sec(),
                mode = "server",
                source = source,
                "bandwidth limit enabled"
            );
        }
        Ok(limiter)
    }

    /// Effective per-tunnel concurrent-connection cap (#5 slice 2): the
    /// minimum of every set (> 0) cap — the client's `maxConnections`,
    /// the session token's cap, and the operator's per-protocol cap.
    /// 0 everywhere = unlimited.
    async fn effective_tunnel_conn_cap(&self, client_max: usize, operator_cap: usize) -> usize {
        let (_, token_cap) = self.token_limits().await;
        orbien_core::limit::effective_conn_cap(&[client_max, token_cap, operator_cap])
    }

    pub(super) async fn handle_new_tunnel(self: &Arc<Self>, np: NewTunnel) -> Result<()> {
        let resp = match self.register_tunnel(&np).await {
            Ok(remote_addr) => {
                // #4: record the registered definition in the health
                // store. An unchanged re-registration keeps the stored
                // state; a changed service or health check resets it to
                // `unknown` — the old probe results describe a backend
                // that no longer exists.
                let service = format_local_addr(&np.local_ip, np.local_port);
                self.note_health_registered(&np.tunnel_name, &service, &np.health_check)
                    .await;
                NewTunnelResp {
                    tunnel_name: np.tunnel_name.clone(),
                    remote_addr,
                    error: String::new(),
                }
            }
            Err(e) => {
                // #11: rejected registrations are logged with the token id
                // and the reason; client-supplied text is sanitized first.
                let token_id = self.token_id();
                tracing::warn!(
                    token_id = %token_id.get(..16).unwrap_or(token_id),
                    tunnel = %sanitize_for_logging(&np.tunnel_name),
                    error = %sanitize_for_logging(&e.to_string()),
                    "tunnel registration rejected"
                );
                NewTunnelResp {
                    tunnel_name: np.tunnel_name.clone(),
                    remote_addr: String::new(),
                    error: e.to_string(),
                }
            }
        };

        let mut writer_lock = self.writer.lock().await;
        if let Some(w) = writer_lock.as_mut() {
            msg::write_msg(w, &Message::NewTunnelResp(resp))
                .await
                .map_err(|e| anyhow!("handle_new_tunnel: {e}"))?;
        } else {
            return Err(anyhow!("handle_new_tunnel: writer not initialised"));
        }
        Ok(())
    }

    async fn register_tunnel(self: &Arc<Self>, np: &NewTunnel) -> Result<String> {
        // #11: reject over-limit registrations before any listener or
        // route is created. A rejection lands in NewTunnelResp.error via
        // handle_new_tunnel; nothing is created on this path.
        let is_reregister = self.has_tunnel(&np.tunnel_name).await;
        let tunnels_in_session = self.tunnel_count().await;
        super::validate::validate_new_tunnel(np, tunnels_in_session, is_reregister)
            .map_err(|e| anyhow!("{e}"))?;
        // #11: enforce the session token's policy before any listener or
        // route is created. A rejection lands in NewTunnelResp.error via
        // handle_new_tunnel; nothing is created on this path.
        let remote_port = if (1..=65535).contains(&np.remote_port) {
            Some(np.remote_port as u16)
        } else {
            None
        };
        self.access_policy().await.authorize_proxy(
            self.token_id(),
            &np.tunnel_name,
            &np.protocol,
            remote_port,
        )?;
        match np.protocol.as_str() {
            "tcp" => self.register_tcp_tunnel(np).await,
            "tcpmux" => self.register_tcpmux_tunnel(np).await,
            "http" => self.register_http_tunnel(np).await,
            "https" => self.register_https_tunnel(np).await,
            "udp" => self.register_udp_tunnel(np).await,
            other => Err(anyhow!("unsupported tunnel protocol: {other}")),
        }
    }

    async fn register_tcp_tunnel(self: &Arc<Self>, np: &NewTunnel) -> Result<String> {
        if np.remote_port <= 0 || np.remote_port > 65535 {
            return Err(anyhow!("invalid remote_port"));
        }

        let limiter = self.operator_limiter(np).await?;

        let bind_addr = self.cfg.proxy_addr.clone();
        let remote_port = np.remote_port as u16;
        let name = np.tunnel_name.clone();
        let control = Arc::clone(self);
        // #5 slice 2: the operator's TCP cap wins; the client's
        // `maxConnections` can only lower it, never raise it (0 = no
        // request on either side).
        let max_connections = self
            .effective_tunnel_conn_cap(
                np.max_connections,
                self.cfg.limits.max_tcp_conns_per_tcp_tunnel,
            )
            .await;

        {
            // #11: the old listener must be released before the new one
            // can bind the same port, so TCP keeps the remove-first order
            // (unlike HTTP/HTTPS, whose registration is atomic). A failed
            // re-bind therefore still loses the old tunnel, as before.
            let mut tm = self.tunnels.lock().await;
            if let Some(old_ty) = tm.remove(&name).await {
                self.metrics.close_tunnel(&name, old_ty);
            }
        }

        let tunnel = TcpTunnel::start(
            name.clone(),
            bind_addr,
            remote_port,
            control,
            limiter,
            Arc::clone(&self.access),
            max_connections,
        )
        .await?;
        let remote_addr = format!(":{}", remote_port);

        let local_addr = format_local_addr(&np.local_ip, np.local_port);
        let mut tm = self.tunnels.lock().await;
        let _ = tm
            .insert(name.clone(), RegisteredTunnel::Tcp(tunnel), local_addr)
            .await;
        self.note_tunnel_registered(&name, "tcp");
        tracing::info!(tunnel = %np.tunnel_name, port = remote_port, "tcp tunnel registered");
        Ok(remote_addr)
    }

    async fn register_tcpmux_tunnel(self: &Arc<Self>, np: &NewTunnel) -> Result<String> {
        if np.remote_port <= 0 || np.remote_port > 65535 {
            return Err(anyhow!("invalid remote_port"));
        }

        let limiter = self.operator_limiter(np).await?;

        let name = np.tunnel_name.clone();
        // #5 slice 2: per-route cap, folded from the client request,
        // the token cap, and the mux operator cap (see TCP above).
        let max_connections = self
            .effective_tunnel_conn_cap(
                np.max_connections,
                self.cfg.limits.tcp_mux_max_conns_per_route,
            )
            .await;
        // #6 slice 2: no tm.remove here — TcpMux::register is atomic
        // (a name conflict adds no route), and TunnelManager::insert
        // below closes the old tunnel only after the new one succeeds,
        // so a failed registration keeps the previous tunnel of the
        // same name, like HTTP/HTTPS.
        let tunnel = TcpMuxTunnel::register(
            np,
            Arc::clone(self),
            Arc::clone(&self.tcp_mux),
            limiter,
            max_connections,
        )
        .await?;

        let remote_addr = format!(":{}", np.remote_port);
        let local_addr = format_local_addr(&np.local_ip, np.local_port);
        let mut tm = self.tunnels.lock().await;
        let _ = tm
            .insert(name.clone(), RegisteredTunnel::TcpMux(tunnel), local_addr)
            .await;
        self.note_tunnel_registered(&name, "tcpmux");
        tracing::info!(tunnel = %np.tunnel_name, port = np.remote_port, "tcpmux tunnel registered");
        Ok(remote_addr)
    }

    async fn register_http_tunnel(self: &Arc<Self>, np: &NewTunnel) -> Result<String> {
        let gw = self
            .http_gw
            .clone()
            .ok_or_else(|| anyhow!("http tunnel requires server httpGwPort > 0"))?;

        let limiter = self.operator_limiter(np).await?;

        let name = np.tunnel_name.clone();
        // #5 slice 2: per-route cap, folded from the client request,
        // the token cap, and the HTTP gateway operator cap (see TCP above).
        let max_connections = self
            .effective_tunnel_conn_cap(
                np.max_connections,
                self.cfg.limits.http_gw_max_conns_per_route,
            )
            .await;
        // #11: no tm.remove here: HttpTunnel::register is atomic (a
        // conflict adds no route), and TunnelManager::insert below closes
        // the old tunnel only after the new one succeeds, so a failed
        // registration keeps the previous tunnel of the same name.

        let tunnel = HttpTunnel::register(
            np,
            Arc::clone(self),
            Arc::clone(&gw),
            &self.cfg.root_domain,
            limiter,
            max_connections,
        )
        .await?;

        let remote_addr = tunnel
            .domains
            .iter()
            .map(|d| format!("{d}:{}", gw.listen_port))
            .collect::<Vec<_>>()
            .join(",");

        let local_addr = format_local_addr(&np.local_ip, np.local_port);
        let mut tm = self.tunnels.lock().await;
        let _ = tm
            .insert(name.clone(), RegisteredTunnel::Http(tunnel), local_addr)
            .await;
        self.note_tunnel_registered(&name, "http");
        Ok(remote_addr)
    }

    async fn register_https_tunnel(self: &Arc<Self>, np: &NewTunnel) -> Result<String> {
        let gw = self
            .https_gw
            .clone()
            .ok_or_else(|| anyhow!("https tunnel requires server httpsGwPort > 0"))?;

        let limiter = self.operator_limiter(np).await?;

        let name = np.tunnel_name.clone();
        // #5 slice 2: per-route cap, folded from the client request,
        // the token cap, and the HTTPS gateway operator cap (see TCP above).
        let max_connections = self
            .effective_tunnel_conn_cap(
                np.max_connections,
                self.cfg.limits.https_gw_max_conns_per_route,
            )
            .await;
        // #11: no tm.remove here, same as HTTP: HttpsTunnel::register is
        // atomic and insert below closes the old tunnel only on success.

        let tunnel = HttpsTunnel::register(
            np,
            Arc::clone(self),
            Arc::clone(&gw),
            &self.cfg.root_domain,
            limiter,
            max_connections,
        )
        .await?;

        let remote_addr = tunnel
            .domains
            .iter()
            .map(|d| format!("{d}:{}", gw.listen_port))
            .collect::<Vec<_>>()
            .join(",");

        let local_addr = format_local_addr(&np.local_ip, np.local_port);
        let mut tm = self.tunnels.lock().await;
        let _ = tm
            .insert(name.clone(), RegisteredTunnel::Https(tunnel), local_addr)
            .await;
        self.note_tunnel_registered(&name, "https");
        Ok(remote_addr)
    }

    async fn register_udp_tunnel(self: &Arc<Self>, np: &NewTunnel) -> Result<String> {
        if np.remote_port <= 0 || np.remote_port > 65535 {
            return Err(anyhow!("invalid remote_port"));
        }

        let limiter = self.operator_limiter(np).await?;

        let bind_addr = self.cfg.proxy_addr.clone();
        let remote_port = np.remote_port as u16;
        let name = np.tunnel_name.clone();
        let control = Arc::clone(self);
        let packet_size = self.cfg.udp_packet_size.max(512);
        // #14: the operator's cap wins; the client's `maxConnections`
        // can only lower it, never raise it (0 = no client request).
        let limits = orbien_core::udp::UdpForwardLimits {
            max_sessions: effective_udp_sessions(
                np.max_connections,
                self.cfg.limits.max_udp_visitors_per_tunnel,
            ),
            per_source_pps: self.cfg.limits.udp_packets_per_sec_per_source,
            per_tunnel_pps: self.cfg.limits.udp_packets_per_sec_per_tunnel,
        };

        {
            // #11: same as TCP above — the old socket must be released
            // before the new one can bind the same port.
            let mut tm = self.tunnels.lock().await;
            if let Some(old_ty) = tm.remove(&name).await {
                self.metrics.close_tunnel(&name, old_ty);
            }
        }

        let tunnel = UdpTunnel::start(
            name.clone(),
            bind_addr,
            remote_port,
            control,
            limiter,
            packet_size,
            limits,
            Arc::clone(&self.access),
        )
        .await?;
        let remote_addr = format!(":{}", remote_port);

        let local_addr = format_local_addr(&np.local_ip, np.local_port);
        let mut tm = self.tunnels.lock().await;
        let _ = tm
            .insert(name.clone(), RegisteredTunnel::Udp(tunnel), local_addr)
            .await;
        self.note_tunnel_registered(&name, "udp");
        tracing::info!(tunnel = %np.tunnel_name, port = remote_port, "udp tunnel registered");
        Ok(remote_addr)
    }

    pub(super) async fn handle_close_tunnel(&self, cp: CloseTunnel) -> Result<()> {
        let mut tm = self.tunnels.lock().await;
        if let Some(ty) = tm.remove(&cp.tunnel_name).await {
            self.metrics.close_tunnel(&cp.tunnel_name, ty);
            // #4: a closed tunnel stops being probed or gated.
            self.note_health_closed(&cp.tunnel_name).await;
        }
        Ok(())
    }
}

/// Effective UDP visitor cap (#14): the operator's cap wins; the
/// client's `maxConnections` can only lower it. A client request of 0
/// means "no request" (unlimited in the old sense) and yields the
/// operator cap.
fn effective_udp_sessions(client_max: usize, operator_cap: usize) -> usize {
    match client_max {
        0 => operator_cap,
        c => c.min(operator_cap),
    }
}

#[cfg(test)]
mod tests {
    use super::effective_udp_sessions;
    use orbien_core::limit::{effective_bandwidth_mbps, BandwidthLimitSide};

    #[test]
    fn effective_udp_sessions_client_can_only_lower() {
        assert_eq!(effective_udp_sessions(0, 1024), 1024);
        assert_eq!(effective_udp_sessions(100, 1024), 100);
        assert_eq!(effective_udp_sessions(5000, 1024), 1024);
        assert_eq!(effective_udp_sessions(1024, 1024), 1024);
    }

    #[test]
    fn udp_caps_unchanged_by_slice_2() {
        // #5 slice 2 refactored the other four register paths around
        // operator_limiter / effective_tunnel_conn_cap; UDP keeps #14's
        // own helpers and must not pick up the new ones: the session
        // cap still comes from effective_udp_sessions (operator cap
        // wins, client can only lower), and the bandwidth landing
        // point still limits a no-limit UDP tunnel to the global cap.
        assert_eq!(effective_udp_sessions(0, 1024), 1024);
        assert_eq!(effective_udp_sessions(100, 1024), 100);
        assert_eq!(
            effective_bandwidth_mbps(0.0, BandwidthLimitSide::Client, 8.0, 0.0),
            8.0
        );
    }
}
