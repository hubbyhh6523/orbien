use super::*;

impl Control {
    pub(super) async fn register_all_tunnels(&self) -> Result<()> {
        for p in &self.cfg.tunnels {
            let msg = new_tunnel_msg(p)?;
            let mut writer = self.writer.lock().await;
            msg::write_msg(&mut *writer, &msg).await?;
            match p.protocol.as_str() {
                "tcp" => tracing::info!(
                    name = %p.name, service = %p.service,
                    remote_port = p.remote_port, "sent NewTunnel"
                ),
                "udp" => tracing::info!(
                    name = %p.name, service = %p.service,
                    remote_port = p.remote_port, "sent NewTunnel udp"
                ),
                "tcpmux" => tracing::info!(
                    name = %p.name, service = %p.service,
                    remote_port = p.remote_port, "sent NewTunnel tcpmux"
                ),
                "http" => tracing::info!(
                    name = %p.name, service = %p.service,
                    domains = ?p.domains, "sent NewTunnel http"
                ),
                "https" => tracing::info!(
                    name = %p.name, service = %p.service,
                    domains = ?p.domains, "sent NewTunnel https"
                ),
                _ => {}
            }
        }
        Ok(())
    }

    /// Send a `NewTunnel` and wait for the server's `NewTunnelResp` (or a
    /// timeout). The waiter is registered before sending so a fast reply
    /// cannot be missed. A reply that arrives after the timeout finds no
    /// waiter and takes the login-time path in `reader_loop` — harmless.
    /// `waiter_key` is `name:<tunnel>` for `--watch` ops and
    /// `req:<request_id>` for server pushes (#10); `reader_loop`
    /// completes a waiter by request id when the response carries
    /// one, by name otherwise, so the two never cross-complete.
    pub(super) async fn send_new_tunnel_and_wait(
        &self,
        msg: &Message,
        waiter_key: &str,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.resp_waiters
            .lock()
            .await
            .insert(waiter_key.to_owned(), tx);
        let send_result = {
            let mut writer = self.writer.lock().await;
            msg::write_msg(&mut *writer, msg).await
        };
        if let Err(e) = send_result {
            self.resp_waiters.lock().await.remove(waiter_key);
            return Err(format!("failed to send NewTunnel: {e}"));
        }
        match tokio::time::timeout(WATCH_OP_RESP_TIMEOUT, rx).await {
            Ok(Ok(OpOutcome::Applied)) => Ok(()),
            Ok(Ok(OpOutcome::Failed(reason))) => Err(reason),
            Ok(Err(_)) => Err("server reply channel closed".into()),
            Err(_) => {
                self.resp_waiters.lock().await.remove(waiter_key);
                Err(format!(
                    "timed out after {WATCH_OP_RESP_TIMEOUT:?} waiting for the server's reply"
                ))
            }
        }
    }
}

/// Build the `NewTunnel` message for one tunnel config, with the same
/// validation `register_all_tunnels` applies at login. `--watch` adds and
/// modifies share it so a bad definition is caught before the running
/// tunnel is touched.
pub(super) fn new_tunnel_msg(p: &orbien_core::config::TunnelConfig) -> Result<Message> {
    let (local_ip, local_port) = p.service_host_port()?;
    if p.requires_local_service() && local_port == 0 {
        return Err(anyhow!(
            "tunnel `{}` requires service = \"host:port\" (local backend)",
            p.name
        ));
    }
    if p.remote_port == 0 && matches!(p.protocol.as_str(), "tcp" | "udp" | "tcpmux") {
        return Err(anyhow!(
            "tunnel `{}` type {} requires remotePort > 0",
            p.name,
            p.protocol
        ));
    }
    let mut msg = match p.protocol.as_str() {
        "tcp" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "tcp",
            p.remote_port as i32,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |_| {},
        )),
        "udp" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "udp",
            p.remote_port as i32,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |_| {},
        )),
        // #6 slice 2: a tcpmux tunnel registers like a TCP tunnel on
        // the shared port; the server routes visitors by the prefix
        // line instead of binding a dedicated listener.
        "tcpmux" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "tcpmux",
            p.remote_port as i32,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |_| {},
        )),
        "http" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "http",
            0,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |np| {
                np.domains = p.domains.clone();
                np.locations = p.locations.clone();
                np.basic_auth_user = p.basic_auth_user.clone();
                np.basic_auth_password = p.basic_auth_password.clone();
                np.host_header_rewrite = p.host_header_rewrite.clone();
                np.route_by_http_user = p.route_by_http_user.clone();
            },
        )),
        "https" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "https",
            0,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |np| {
                np.domains = p.domains.clone();
            },
        )),
        other => {
            return Err(anyhow!(
                "tunnel `{}` has unsupported protocol {other}",
                p.name
            ));
        }
    };
    // #4: the server hashes the probed definition (service + health
    // check) to tell an unchanged re-registration from a changed one.
    if let Message::NewTunnel(nt) = &mut msg {
        nt.health_check = p.health_check.clone();
        // #72: ask for the UDP sidecar only when this tunnel opted
        // in. Sent regardless of the server's capability: an old
        // server ignores the unknown field and never binds UDP, and
        // the plugin refuses ASSOCIATE until the capability was
        // advertised, so nothing black-holes.
        nt.socks5_udp = p.protocol == "tcp"
            && p.plugin.as_ref().is_some_and(|pl| {
                pl.plugin_type.trim().eq_ignore_ascii_case("socks5") && pl.udp_associate
            });
    }
    Ok(msg)
}

#[allow(clippy::too_many_arguments)]
fn new_tunnel_base(
    name: &str,
    protocol: &str,
    remote_port: i32,
    local_ip: &str,
    local_port: u16,
    transport: &orbien_core::config::TunnelTransportConfig,
    max_connections: usize,
    extra: impl FnOnce(&mut NewTunnel),
) -> NewTunnel {
    let mut nt = NewTunnel {
        tunnel_name: name.to_owned(),
        protocol: protocol.to_owned(),
        remote_port,
        local_ip: local_ip.to_owned(),
        local_port: local_port as i32,
        bandwidth: transport.bandwidth,
        bandwidth_limit_side: transport.bandwidth_limit_side.clone(),
        max_connections,
        ..Default::default()
    };
    extra(&mut nt);
    nt
}
