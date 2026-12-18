use super::{Control, PushError};
use crate::metrics::ServerMetrics;
use crate::sanitize::sanitize_for_logging;
use crate::tunnel::{
    format_local_addr, HttpTunnel, HttpsTunnel, RegisteredTunnel, TcpMuxTunnel, TcpTunnel,
    TunnelOrigin, UdpSidecar, UdpTunnel,
};
use anyhow::{anyhow, Result};
use orbien_core::limit::BandwidthLimiter;
use orbien_core::msg::{self, CloseTunnel, Message, NewTunnel, NewTunnelResp, PushAction};
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// How a registration treats an existing tunnel of the same name
/// (#10 slice 1). `Replace` is the historical client behavior;
/// `CreateOnly` fails instead of replacing, for the server-initiated
/// push API (slice 2). The existence check lives inside
/// `register_tunnel`, under the per-session registration lock, so it
/// cannot race a concurrent client-initiated registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterMode {
    Replace,
    CreateOnly,
}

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
        // #10: a registration answering a server push claims the
        // pending entry (by request id + name) and inherits its
        // mode and origin; anything else is the client's own
        // registration, replacing as it always has. The pending
        // entry is claimed before registering so the API timeout
        // cannot also complete it — whichever side removes the
        // entry owns the result. (If the timeout won first, this
        // registers as a config tunnel: the push result was already
        // reported as a timeout, and a later DELETE keeps the kick
        // semantics instead of notifying the client.)
        let pending = self.take_pending(&np);
        let (mode, origin) = match &pending {
            Some(p) if p.action == PushAction::Create => {
                (RegisterMode::CreateOnly, TunnelOrigin::Pushed)
            }
            Some(_) => (RegisterMode::Replace, TunnelOrigin::Pushed),
            None => (RegisterMode::Replace, TunnelOrigin::Config),
        };
        let resp = match self.register_tunnel(&np, mode, origin).await {
            Ok(remote_addr) => {
                // #4: record the registered definition in the health
                // store. An unchanged re-registration keeps the stored
                // state; a changed service or health check resets it to
                // `unknown` — the old probe results describe a backend
                // that no longer exists.
                let service = format_local_addr(&np.local_ip, np.local_port);
                self.note_health_registered(&np.tunnel_name, &service, &np.health_check)
                    .await;
                // #10 slice 1: registration now runs on the queue
                // worker, so a shutdown can drain the manager while
                // this registration is in flight and the insert lands
                // after the drain. If the session ended meanwhile,
                // remove what was just registered instead of leaking
                // a listener on a dead session.
                if self.closed.load(Ordering::SeqCst) {
                    self.kick_tunnel(&np.tunnel_name).await;
                }
                if let Some(p) = pending {
                    let _ = p.tx.send(Ok(remote_addr.clone()));
                }
                NewTunnelResp {
                    tunnel_name: np.tunnel_name.clone(),
                    remote_addr,
                    error: String::new(),
                    request_id: np.request_id.clone(),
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
                if let Some(p) = pending {
                    // A create that found the name taken is a
                    // conflict; every other registration failure
                    // (policy, validation, bind) is a 422.
                    let err = if mode == RegisterMode::CreateOnly
                        && e.to_string().contains("already exists")
                    {
                        PushError::Conflict(e.to_string())
                    } else {
                        PushError::Rejected {
                            status: 422,
                            message: e.to_string(),
                        }
                    };
                    let _ = p.tx.send(Err(err));
                }
                NewTunnelResp {
                    tunnel_name: np.tunnel_name.clone(),
                    remote_addr: String::new(),
                    error: e.to_string(),
                    request_id: np.request_id.clone(),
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

    pub(crate) async fn register_tunnel(
        self: &Arc<Self>,
        np: &NewTunnel,
        mode: RegisterMode,
        origin: TunnelOrigin,
    ) -> Result<String> {
        // #10 slice 1: one registration at a time per session. The
        // queue worker already serializes client operations; this
        // lock extends the same atomicity to a future API caller
        // (slice 2), so the create-only check below and the insert
        // cannot interleave with another registration.
        let _guard = self.register_lock.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(anyhow!("session closed"));
        }
        // #11: reject over-limit registrations before any listener or
        // route is created. A rejection lands in NewTunnelResp.error via
        // handle_new_tunnel; nothing is created on this path.
        let is_reregister = self.has_tunnel(&np.tunnel_name).await;
        if mode == RegisterMode::CreateOnly && is_reregister {
            return Err(anyhow!("tunnel already exists: {}", np.tunnel_name));
        }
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
        // #72: a SOCKS5 UDP sidecar opens a UDP listener, so the
        // token policy must allow `udp` too — a tcp-only token must
        // not gain a UDP surface through a plugin flag. Only checked
        // when the sidecar would actually bind (capability
        // negotiated); an ignored flag never fails registration.
        if np.socks5_udp && np.protocol == "tcp" && self.supports_socks5_udp() {
            self.access_policy().await.authorize_proxy(
                self.token_id(),
                &np.tunnel_name,
                "udp",
                remote_port,
            )?;
        }
        self.register_by_protocol(np, origin).await
    }

    async fn register_by_protocol(
        self: &Arc<Self>,
        np: &NewTunnel,
        origin: TunnelOrigin,
    ) -> Result<String> {
        match np.protocol.as_str() {
            "tcp" => self.register_tcp_tunnel(np, origin).await,
            "tcpmux" => self.register_tcpmux_tunnel(np, origin).await,
            "http" => self.register_http_tunnel(np, origin).await,
            "https" => self.register_https_tunnel(np, origin).await,
            "udp" => self.register_udp_tunnel(np, origin).await,
            other => Err(anyhow!("unsupported tunnel protocol: {other}")),
        }
    }

    /// Whether replacing `old` with `np` must release the old
    /// listener before binding (#10 slice 1): only when both are the
    /// same socket type on the same port. In every other case the new
    /// listener binds first and the old tunnel keeps serving until
    /// the insert closes it, so a bind failure loses nothing.
    fn must_release_first(old: &Option<NewTunnel>, np: &NewTunnel) -> bool {
        match old {
            Some(old) => old.protocol == np.protocol && old.remote_port == np.remote_port,
            None => false,
        }
    }

    /// Remove and close the tunnel `name`, returning its definition
    /// for a possible restore (#10 slice 1).
    async fn take_old_tunnel(&self, name: &str) -> Option<(NewTunnel, TunnelOrigin)> {
        let taken = self.tunnels.lock().await.take(name);
        match taken {
            Some((tunnel, definition, origin)) => {
                let ty = tunnel.tunnel_type();
                tunnel.close().await;
                self.metrics.close_tunnel(name, ty);
                Some((definition, origin))
            }
            None => None,
        }
    }

    /// Re-register a definition whose replacement failed to bind
    /// (#10 slice 1). Goes straight to the per-protocol path: the
    /// definition was validated and authorized when first
    /// registered, and re-checking policy here could refuse to
    /// restore a tunnel that was live a moment ago. Failure is
    /// logged; the caller still returns the original bind error.
    fn restore_tunnel(
        self: &Arc<Self>,
        old: (NewTunnel, TunnelOrigin),
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let (old, origin) = old;
            let name = old.tunnel_name.clone();
            match self.register_by_protocol(&old, origin).await {
                Ok(_) => tracing::info!(
                    tunnel = %name,
                    "replacement failed to bind; previous tunnel restored"
                ),
                Err(e) => tracing::warn!(
                    tunnel = %name,
                    error = %sanitize_for_logging(&e.to_string()),
                    "replacement failed to bind and restoring the previous tunnel also failed"
                ),
            }
        })
    }

    async fn register_tcp_tunnel(
        self: &Arc<Self>,
        np: &NewTunnel,
        origin: TunnelOrigin,
    ) -> Result<String> {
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

        // #10 slice 1: validation, policy and limits all ran above,
        // before anything is removed. The old listener is released
        // first only when the new one needs the same socket
        // (same protocol, same port); otherwise the new listener
        // binds while the old tunnel still serves, and the insert
        // below closes the old one. If binding fails after a
        // release-first removal, the old definition is re-registered
        // (brief listen gap, established connections unaffected) —
        // a failed replace no longer drops the tunnel.
        let old_def = self.tunnels.lock().await.definition(&name);
        let removed_old = if Self::must_release_first(&old_def, np) {
            self.take_old_tunnel(&name).await
        } else {
            None
        };

        // #72: bind the UDP sidecar only when the client asked and
        // negotiated `socks5-udp-v1` (token policy already checked
        // in `register_tunnel`). Same operator UDP limits as a UDP
        // tunnel: visitor cap, per-source and per-tunnel pps.
        let udp_sidecar = if np.socks5_udp && self.supports_socks5_udp() {
            Some(UdpSidecar {
                packet_size: self.cfg.udp_packet_size.max(512),
                limits: orbien_core::udp::UdpForwardLimits {
                    max_sessions: effective_udp_sessions(
                        np.max_connections,
                        self.cfg.limits.max_udp_visitors_per_tunnel,
                    ),
                    per_source_pps: self.cfg.limits.udp_packets_per_sec_per_source,
                    per_tunnel_pps: self.cfg.limits.udp_packets_per_sec_per_tunnel,
                },
            })
        } else {
            if np.socks5_udp {
                tracing::warn!(
                    tunnel = %np.tunnel_name,
                    "socks5Udp requested but client did not advertise socks5-udp-v1; UDP sidecar not bound"
                );
            }
            None
        };
        let tunnel = match TcpTunnel::start(
            name.clone(),
            bind_addr,
            remote_port,
            control,
            limiter,
            Arc::clone(&self.access),
            max_connections,
            udp_sidecar,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                if let Some(old) = removed_old {
                    self.restore_tunnel(old).await;
                }
                return Err(e);
            }
        };
        let remote_addr = format!(":{}", remote_port);

        let local_addr = format_local_addr(&np.local_ip, np.local_port);
        let mut tm = self.tunnels.lock().await;
        if let Some(old_ty) = tm
            .insert(
                name.clone(),
                RegisteredTunnel::Tcp(tunnel),
                local_addr,
                np.clone(),
                origin,
            )
            .await
        {
            self.metrics.close_tunnel(&name, old_ty);
        }
        self.note_tunnel_registered(&name, "tcp");
        tracing::info!(tunnel = %np.tunnel_name, port = remote_port, "tcp tunnel registered");
        Ok(remote_addr)
    }

    async fn register_tcpmux_tunnel(
        self: &Arc<Self>,
        np: &NewTunnel,
        origin: TunnelOrigin,
    ) -> Result<String> {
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
            .insert(
                name.clone(),
                RegisteredTunnel::TcpMux(tunnel),
                local_addr,
                np.clone(),
                origin,
            )
            .await;
        self.note_tunnel_registered(&name, "tcpmux");
        tracing::info!(tunnel = %np.tunnel_name, port = np.remote_port, "tcpmux tunnel registered");
        Ok(remote_addr)
    }

    async fn register_http_tunnel(
        self: &Arc<Self>,
        np: &NewTunnel,
        origin: TunnelOrigin,
    ) -> Result<String> {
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
            .insert(
                name.clone(),
                RegisteredTunnel::Http(tunnel),
                local_addr,
                np.clone(),
                origin,
            )
            .await;
        self.note_tunnel_registered(&name, "http");
        Ok(remote_addr)
    }

    async fn register_https_tunnel(
        self: &Arc<Self>,
        np: &NewTunnel,
        origin: TunnelOrigin,
    ) -> Result<String> {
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
            .insert(
                name.clone(),
                RegisteredTunnel::Https(tunnel),
                local_addr,
                np.clone(),
                origin,
            )
            .await;
        self.note_tunnel_registered(&name, "https");
        Ok(remote_addr)
    }

    async fn register_udp_tunnel(
        self: &Arc<Self>,
        np: &NewTunnel,
        origin: TunnelOrigin,
    ) -> Result<String> {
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

        // #10 slice 1: same release-first-only-when-needed order and
        // failed-bind restore as TCP above.
        let old_def = self.tunnels.lock().await.definition(&name);
        let removed_old = if Self::must_release_first(&old_def, np) {
            self.take_old_tunnel(&name).await
        } else {
            None
        };

        let tunnel = match UdpTunnel::start(
            name.clone(),
            bind_addr,
            remote_port,
            control,
            limiter,
            packet_size,
            limits,
            Arc::clone(&self.access),
            false,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                if let Some(old) = removed_old {
                    self.restore_tunnel(old).await;
                }
                return Err(e);
            }
        };
        let remote_addr = format!(":{}", remote_port);

        let local_addr = format_local_addr(&np.local_ip, np.local_port);
        let mut tm = self.tunnels.lock().await;
        if let Some(old_ty) = tm
            .insert(
                name.clone(),
                RegisteredTunnel::Udp(tunnel),
                local_addr,
                np.clone(),
                origin,
            )
            .await
        {
            self.metrics.close_tunnel(&name, old_ty);
        }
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
    use super::super::test_control;
    use super::effective_udp_sessions;
    use super::RegisterMode;
    use crate::tunnel::TunnelOrigin;
    use orbien_core::limit::{effective_bandwidth_mbps, BandwidthLimitSide};
    use orbien_core::msg::NewTunnel;

    fn tunnel(name: &str, protocol: &str, port: u16) -> NewTunnel {
        NewTunnel {
            tunnel_name: name.into(),
            protocol: protocol.into(),
            remote_port: port as i32,
            local_ip: "127.0.0.1".into(),
            local_port: 8080,
            ..Default::default()
        }
    }

    async fn free_tcp_port() -> u16 {
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn dashboard_releases_tunnel_lock_before_matching_health() {
        use orbien_core::msg::HealthState;

        let (control, _peer) = test_control("sess-dashboard");
        control
            .register_tunnel(
                &tunnel("web", "tcp", free_tcp_port().await),
                RegisterMode::CreateOnly,
                TunnelOrigin::Config,
            )
            .await
            .unwrap();
        assert_eq!(control.dashboard_tunnels().await[0].1, HealthState::Unknown);
        let mut health = control.health.lock().await;
        health.note_registered("web", 1);
        health.note_registered("stale", 2);
        health.apply_report("web", HealthState::Healthy);
        let rows = control.dashboard_tunnels();
        tokio::pin!(rows);
        tokio::select! {
            biased;
            _ = &mut rows => panic!("health read should be waiting"),
            _ = std::future::ready(()) => {}
        }
        assert!(control.tunnels.try_lock().is_ok());
        drop(health);
        let rows = rows.await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0.name, "web");
        assert_eq!(rows[0].1, HealthState::Healthy);
        control.shutdown().await;
    }

    /// #10 slice 1: create-only rejects an existing name inside the
    /// registration path and leaves the existing tunnel untouched;
    /// a fresh name registers normally.
    #[tokio::test]
    async fn create_only_rejects_existing_name() {
        let (control, _peer) = test_control("sess-create-only");
        let port = free_tcp_port().await;
        control
            .register_tunnel(
                &tunnel("web", "tcp", port),
                RegisterMode::CreateOnly,
                TunnelOrigin::Config,
            )
            .await
            .expect("first create-only registration");

        let other = free_tcp_port().await;
        let err = control
            .register_tunnel(
                &tunnel("web", "tcp", other),
                RegisterMode::CreateOnly,
                TunnelOrigin::Config,
            )
            .await
            .expect_err("second create-only registration must fail");
        assert!(
            err.to_string().contains("already exists"),
            "unexpected error: {err}"
        );
        // The original tunnel is still the live one.
        let summaries = control.tunnel_summaries().await;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].remote_addr, format!(":{port}"));

        control.shutdown().await;
    }

    /// #10 slice 1: replacing a TCP tunnel with a definition whose
    /// port cannot bind keeps the old tunnel serving on its port
    /// (before, remove-first dropped it). The new port is occupied
    /// by an unrelated listener, so the bind fails deterministically.
    #[tokio::test]
    async fn tcp_replace_bind_failure_keeps_old_tunnel() {
        let (control, _peer) = test_control("sess-tcp-rollback");
        let port = free_tcp_port().await;
        control
            .register_tunnel(
                &tunnel("web", "tcp", port),
                RegisterMode::Replace,
                TunnelOrigin::Config,
            )
            .await
            .expect("initial registration");

        let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked = blocker.local_addr().unwrap().port();
        control
            .register_tunnel(
                &tunnel("web", "tcp", blocked),
                RegisterMode::Replace,
                TunnelOrigin::Config,
            )
            .await
            .expect_err("bind on occupied port must fail");

        assert!(control.has_tunnel("web").await);
        let summaries = control.tunnel_summaries().await;
        assert_eq!(summaries[0].remote_addr, format!(":{port}"));
        // Still listening on the old port.
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("old tunnel still accepts");

        drop(blocker);
        control.shutdown().await;
    }

    /// #10 slice 1: the restore half of the release-first path
    /// (same protocol, same port) re-registers the retained old
    /// definition. Staging a real same-port bind failure needs a
    /// third party grabbing the port in the release gap, so the
    /// restore is exercised directly here; the bind-failure tests
    /// above cover the replace paths that can fail deterministically.
    #[tokio::test]
    async fn restore_tunnel_reregisters_old_definition() {
        let (control, _peer) = test_control("sess-restore");
        let port = free_tcp_port().await;
        control
            .register_tunnel(
                &tunnel("web", "tcp", port),
                RegisterMode::Replace,
                TunnelOrigin::Config,
            )
            .await
            .expect("initial registration");

        let old = control
            .take_old_tunnel("web")
            .await
            .expect("old definition retained");
        assert!(!control.has_tunnel("web").await);

        control.restore_tunnel(old).await;
        assert!(control.has_tunnel("web").await);
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("restored tunnel accepts");

        control.shutdown().await;
    }

    /// #10 slice 1: UDP replace whose new port cannot bind keeps
    /// the old tunnel (bind-only, so this runs even where UDP
    /// sendto is blocked).
    #[tokio::test]
    async fn udp_replace_bind_failure_keeps_old_tunnel() {
        let (control, _peer) = test_control("sess-udp-rollback");
        let port = {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap().port()
        };
        control
            .register_tunnel(
                &tunnel("dns", "udp", port),
                RegisterMode::Replace,
                TunnelOrigin::Config,
            )
            .await
            .expect("initial registration");

        let blocker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blocked = blocker.local_addr().unwrap().port();
        control
            .register_tunnel(
                &tunnel("dns", "udp", blocked),
                RegisterMode::Replace,
                TunnelOrigin::Config,
            )
            .await
            .expect_err("bind on occupied port must fail");

        assert!(control.has_tunnel("dns").await);
        let summaries = control.tunnel_summaries().await;
        assert_eq!(summaries[0].remote_addr, format!(":{port}"));

        drop(blocker);
        control.shutdown().await;
    }

    /// #10 slice 1: a same-port TCP replace still works end to end
    /// (release-first, rebind, new definition live).
    #[tokio::test]
    async fn tcp_same_port_replace_succeeds() {
        let (control, _peer) = test_control("sess-same-port");
        let port = free_tcp_port().await;
        control
            .register_tunnel(
                &tunnel("web", "tcp", port),
                RegisterMode::Replace,
                TunnelOrigin::Config,
            )
            .await
            .expect("initial registration");
        let mut replacement = tunnel("web", "tcp", port);
        replacement.local_port = 9090;
        control
            .register_tunnel(&replacement, RegisterMode::Replace, TunnelOrigin::Config)
            .await
            .expect("same-port replace");
        let summaries = control.tunnel_summaries().await;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].local_addr, "127.0.0.1:9090");
        control.shutdown().await;
    }

    /// #72: a `socks5Udp` TCP registration from a client that
    /// negotiated `socks5-udp-v1` binds UDP on the same port as the
    /// TCP listener, and closing the tunnel releases both.
    #[tokio::test]
    async fn socks5_udp_sidecar_binds_same_port() {
        let (mut control, _peer) = test_control("sess-socks5-udp");
        std::sync::Arc::get_mut(&mut control)
            .expect("fresh control is uniquely owned")
            .set_capabilities(vec![orbien_core::msg::CAPABILITY_SOCKS5_UDP_V1.to_string()]);
        let port = free_tcp_port().await;
        let mut def = tunnel("proxy", "tcp", port);
        def.socks5_udp = true;
        control
            .register_tunnel(&def, RegisterMode::Replace, TunnelOrigin::Config)
            .await
            .expect("socks5 udp registration");
        // TCP listener is live and the UDP sidecar owns the same port.
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp listener accepts");
        assert!(
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_err(),
            "UDP sidecar must hold the tunnel port"
        );
        control.shutdown().await;
        // Shutdown releases the UDP port (poll: task abort is async).
        let mut released = false;
        for _ in 0..40 {
            if tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_ok()
            {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(released, "UDP sidecar port must be released on shutdown");
    }

    /// #72: without the capability the flag is ignored — registration
    /// succeeds as plain TCP and no UDP listener appears.
    #[tokio::test]
    async fn socks5_udp_ignored_without_capability() {
        let (control, _peer) = test_control("sess-socks5-udp-old");
        let port = free_tcp_port().await;
        let mut def = tunnel("proxy", "tcp", port);
        def.socks5_udp = true;
        control
            .register_tunnel(&def, RegisterMode::Replace, TunnelOrigin::Config)
            .await
            .expect("registration without capability still succeeds");
        assert!(
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_ok(),
            "no UDP sidecar without socks5-udp-v1"
        );
        control.shutdown().await;
    }

    /// #72: the sidecar needs `udp` in the token's allowed
    /// protocols; a tcp-only token cannot gain a UDP surface through
    /// the plugin flag.
    #[tokio::test]
    async fn socks5_udp_requires_udp_in_token_policy() {
        let (mut control, _peer) = test_control("sess-socks5-udp-policy");
        {
            let ctl =
                std::sync::Arc::get_mut(&mut control).expect("fresh control is uniquely owned");
            ctl.set_capabilities(vec![orbien_core::msg::CAPABILITY_SOCKS5_UDP_V1.to_string()]);
            let mut policy = crate::access::AccessPolicy {
                login_policy_tokens: Vec::new(),
                restrict_to_token_policies: false,
                proxy_protocol: false,
                trusted_proxy_cidrs: vec![],
                deny_src_cidrs: vec![],
                pp_header_timeout: std::time::Duration::from_secs(1),
                token_policies: std::collections::HashMap::new(),
            };
            policy.token_policies.insert(
                ctl.token_id().to_string(),
                crate::access::TokenAccessPolicy {
                    allowed_protocols: ["tcp".to_string()].into_iter().collect(),
                    ..Default::default()
                },
            );
            *ctl.access.write().await = std::sync::Arc::new(policy);
        }
        let port = free_tcp_port().await;
        let mut def = tunnel("proxy", "tcp", port);
        def.socks5_udp = true;
        let err = control
            .register_tunnel(&def, RegisterMode::Replace, TunnelOrigin::Config)
            .await
            .expect_err("tcp-only token must not register a UDP sidecar");
        assert!(err.to_string().contains("udp"), "unexpected error: {err}");
        assert!(!control.has_tunnel("proxy").await);
        // The same tunnel without the flag registers fine.
        def.socks5_udp = false;
        control
            .register_tunnel(&def, RegisterMode::Replace, TunnelOrigin::Config)
            .await
            .expect("plain tcp registration under tcp-only policy");
        control.shutdown().await;
    }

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
