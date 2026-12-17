use super::*;

impl Control {
    // ── Server-pushed tunnels (#10) ─────────────────────────────────────
    //
    // The server asks this client to register/replace/remove a
    // tunnel. The client is the last line of defence: the opt-in,
    // the config-name ownership and the target allow-list are all
    // enforced here, whatever the API caller asked for. An accepted
    // create/replace answers with the normal `NewTunnel` carrying
    // the push's request id, so server-side policy checks run in
    // the usual registration path; a refused push answers with a
    // `NewTunnelResp` carrying the request id and a prefixed error
    // (`not_allowed: …` / `already_exists: …`) the API maps to an
    // HTTP status. Pushed tunnels live only in the tunnel table:
    // they end with the session and are never written to the config
    // file, so a reconnect (or a desktop save-restart) drops them
    // and the automation must push again.

    pub(super) async fn apply_push(self: Arc<Self>, push: PushTunnel) {
        let _guard = self.apply_lock.lock().await;
        let name = push.tunnel.tunnel_name.clone();
        if push.action == PushAction::Remove {
            // Fire-and-forget: the server already dropped its side.
            // Only a pushed entry is removed — a config tunnel of
            // the same name is the operator's, not the API's.
            if self.tunnels.origin_of(&name) == Some(TunnelOrigin::Pushed) {
                self.tunnels.remove(&name);
                self.stop_health_probe(&name);
                (self.on_remote_removed)(name.clone());
                tracing::info!(name = %sanitize_for_logging(&name), "push: tunnel removed");
            } else {
                tracing::debug!(
                    name = %sanitize_for_logging(&name),
                    "push: remove for a tunnel that is not pushed here; ignoring"
                );
            }
            return;
        }

        let existing = self.tunnels.origin_of(&name);
        let tunnel_cfg = match validate_push(
            self.cfg.allow_server_tunnels,
            push.action,
            &push.tunnel,
            existing,
        ) {
            Ok(cfg) => cfg,
            Err(reason) => {
                self.reject_push(&push, reason).await;
                return;
            }
        };
        // Early allow-list check on the resolved target, so a push
        // pointing outside the list fails at the API instead of at
        // the first visitor. The connect-time check in the tunnel
        // manager is the one that cannot be bypassed by DNS changes.
        match tokio::net::lookup_host(tunnel_cfg.service.trim()).await {
            Ok(addrs) => {
                if !addrs
                    .into_iter()
                    .any(|a| allow_list_allows(&self.push_allow_list, a))
                {
                    self.reject_push(
                        &push,
                        format!(
                            "not_allowed: target {} is outside the serverTunnelAllowList",
                            tunnel_cfg.service.trim()
                        ),
                    )
                    .await;
                    return;
                }
            }
            Err(e) => {
                self.reject_push(
                    &push,
                    format!(
                        "not_allowed: cannot resolve target {}: {e}",
                        tunnel_cfg.service.trim()
                    ),
                )
                .await;
                return;
            }
        }
        let entry = match self
            .tunnels
            .build_pushed_entry(&tunnel_cfg, Arc::clone(&self.push_allow_list))
        {
            Ok(e) => e,
            Err(e) => {
                self.reject_push(&push, format!("not_allowed: invalid tunnel: {e}"))
                    .await;
                return;
            }
        };
        // Snapshot a replaced pushed entry so a rejected
        // registration restores it (the server kept the old tunnel
        // on a failed replace, #10 slice 1).
        let replaced = self.tunnels.get(&name);
        self.tunnels.insert_keep_udp(entry).await;
        let mut nt = push.tunnel.clone();
        nt.request_id = push.request_id.clone();
        let msg = Message::NewTunnel(nt);
        match self
            .send_new_tunnel_and_wait(&msg, &format!("req:{}", push.request_id))
            .await
        {
            Ok(()) => {
                tracing::info!(
                    name = %sanitize_for_logging(&name),
                    action = ?push.action,
                    "push: tunnel registered"
                );
                if tunnel_cfg.health_check.is_some() {
                    self.start_health_probe(&tunnel_cfg);
                } else {
                    self.stop_health_probe(&name);
                }
            }
            Err(reason) => {
                tracing::error!(
                    name = %sanitize_for_logging(&name),
                    reason = %sanitize_for_logging(&reason),
                    "push: registration failed; rolling back local entry"
                );
                match replaced {
                    Some(old) => {
                        self.tunnels.insert_keep_udp(old).await;
                    }
                    None => {
                        self.tunnels.remove(&name);
                    }
                }
            }
        }
    }

    /// Answer a refused push with a `NewTunnelResp` carrying the
    /// request id, so the API caller gets the reason instead of a
    /// timeout. The reason never contains a secret: it is built
    /// from the tunnel name, protocol and target address only.
    async fn reject_push(&self, push: &PushTunnel, reason: String) {
        tracing::warn!(
            name = %sanitize_for_logging(&push.tunnel.tunnel_name),
            reason = %sanitize_for_logging(&reason),
            "push: rejected"
        );
        let resp = Message::NewTunnelResp(NewTunnelResp {
            tunnel_name: push.tunnel.tunnel_name.clone(),
            remote_addr: String::new(),
            error: reason,
            request_id: push.request_id.clone(),
        });
        let mut writer = self.writer.lock().await;
        if let Err(e) = msg::write_msg(&mut *writer, &resp).await {
            tracing::warn!(error = %e, "push: failed to send rejection");
        }
    }
}

/// Validate one pushed tunnel definition and build the local
/// `TunnelConfig` for it (#10). Pure over its inputs so the
/// rejection matrix is unit-testable without a session. Errors
/// carry the `not_allowed:` / `already_exists:` prefix the API
/// maps to 403 / 409. The plugin is always `None`: `NewTunnel`
/// has no plugin fields, so there is nothing a push could set —
/// this is a fixed rule, not a default.
fn validate_push(
    allow_server_tunnels: bool,
    action: PushAction,
    np: &NewTunnel,
    existing: Option<TunnelOrigin>,
) -> Result<TunnelConfig, String> {
    if !allow_server_tunnels {
        return Err("not_allowed: this client has not enabled allowServerTunnels".into());
    }
    match existing {
        Some(TunnelOrigin::Config) => {
            return Err(format!(
                "not_allowed: tunnel {} is defined in the client config file",
                np.tunnel_name
            ));
        }
        Some(TunnelOrigin::Pushed) if action == PushAction::Create => {
            return Err(format!("already_exists: tunnel {}", np.tunnel_name));
        }
        _ => {}
    }
    let protocol = np.protocol.trim().to_ascii_lowercase();
    if !matches!(
        protocol.as_str(),
        "tcp" | "udp" | "http" | "https" | "tcpmux"
    ) {
        return Err(format!(
            "not_allowed: unsupported tunnel protocol {:?}",
            np.protocol
        ));
    }
    if matches!(protocol.as_str(), "tcp" | "udp" | "tcpmux")
        && !(1..=65535).contains(&np.remote_port)
    {
        return Err(format!(
            "not_allowed: remotePort is required for {protocol}"
        ));
    }
    if matches!(protocol.as_str(), "http" | "https") && np.domains.is_empty() {
        return Err(format!("not_allowed: domains is required for {protocol}"));
    }
    if !(1..=65535).contains(&np.local_port) {
        return Err("not_allowed: localPort is required".into());
    }
    if !np.bandwidth.is_finite() || np.bandwidth < 0.0 {
        return Err("not_allowed: invalid bandwidth".into());
    }
    if protocol == "udp" {
        if np.health_check.is_some() {
            return Err("not_allowed: healthCheck is not supported for udp tunnels".into());
        }
        // The UDP forwarder dials a literal socket address; a
        // hostname target could never be dialled (same rule as a
        // config UDP tunnel's service).
        if np.local_ip.trim().parse::<std::net::IpAddr>().is_err() {
            return Err("not_allowed: udp target must be an IP address, not a hostname".into());
        }
    }
    let host = if np.local_ip.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        np.local_ip.trim().to_string()
    };
    let service = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", np.local_port)
    } else {
        format!("{host}:{}", np.local_port)
    };
    Ok(TunnelConfig {
        name: np.tunnel_name.clone(),
        protocol,
        service,
        remote_port: if (1..=65535).contains(&np.remote_port) {
            np.remote_port as u16
        } else {
            0
        },
        domains: np.domains.clone(),
        locations: np.locations.clone(),
        basic_auth_user: np.basic_auth_user.clone(),
        basic_auth_password: np.basic_auth_password.clone(),
        host_header_rewrite: np.host_header_rewrite.clone(),
        route_by_http_user: np.route_by_http_user.clone(),
        transport: TunnelTransportConfig {
            bandwidth: np.bandwidth,
            bandwidth_limit_side: if np.bandwidth_limit_side.trim().is_empty() {
                "client".into()
            } else {
                np.bandwidth_limit_side.clone()
            },
            proxy_protocol_version: String::new(),
        },
        plugin: None,
        max_connections: np.max_connections,
        health_check: np.health_check.clone(),
        // #7: a pushed tunnel is never a P2P service — the push
        // carries no marking, and the direct attach would bypass
        // the push allow-list.
        p2p: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #10: the push rejection matrix — opt-in off, config-owned
    /// name, create over a pushed name, bad protocol/ports, UDP
    /// hostname/health-check — and the accepted shape (plugin
    /// always `None`, service built from local ip/port).
    #[test]
    fn validate_push_rejection_matrix() {
        let np = |name: &str| NewTunnel {
            tunnel_name: name.into(),
            protocol: "tcp".into(),
            remote_port: 18080,
            local_ip: "127.0.0.1".into(),
            local_port: 8080,
            ..Default::default()
        };
        // Opt-in off (the default) refuses everything.
        let err = validate_push(false, PushAction::Create, &np("web"), None).unwrap_err();
        assert!(err.starts_with("not_allowed:"), "{err}");
        assert!(err.contains("allowServerTunnels"), "{err}");
        // A config-owned name can neither be created nor replaced.
        for action in [PushAction::Create, PushAction::Replace] {
            let err =
                validate_push(true, action, &np("web"), Some(TunnelOrigin::Config)).unwrap_err();
            assert!(err.starts_with("not_allowed:"), "{err}");
        }
        // Create over a pushed name conflicts; replace is fine.
        let err = validate_push(
            true,
            PushAction::Create,
            &np("web"),
            Some(TunnelOrigin::Pushed),
        )
        .unwrap_err();
        assert!(err.starts_with("already_exists:"), "{err}");
        let cfg = validate_push(
            true,
            PushAction::Replace,
            &np("web"),
            Some(TunnelOrigin::Pushed),
        )
        .unwrap();
        assert_eq!(cfg.service, "127.0.0.1:8080");
        assert!(cfg.plugin.is_none(), "a push must never carry a plugin");
        // Fresh create accepted; empty local ip means loopback.
        let mut fresh = np("api");
        fresh.local_ip = String::new();
        let cfg = validate_push(true, PushAction::Create, &fresh, None).unwrap();
        assert_eq!(cfg.service, "127.0.0.1:8080");
        // Bad shapes.
        let mut bad = np("x");
        bad.protocol = "socks5".into();
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.remote_port = 0;
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.local_port = 0;
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.protocol = "http".into();
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.protocol = "udp".into();
        bad.local_ip = "localhost".into();
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.protocol = "udp".into();
        bad.health_check = Some(Default::default());
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
    }
}
