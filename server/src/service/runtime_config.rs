use super::{AccessPolicy, ApiKeyStore, ReloadReport, Service};
use anyhow::Result;
use orbien_core::config::ServerConfig;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

/// Live stores and the last accepted file, distinct from Service's startup config.
pub(super) struct RuntimeConfig {
    // Only reload reads this baseline. Its guard also serializes reload writers.
    last_applied: Mutex<ServerConfig>,
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    api_keys: RwLock<Arc<ApiKeyStore>>,
}

impl RuntimeConfig {
    pub(super) fn new(cfg: &ServerConfig, policy: AccessPolicy) -> Self {
        Self {
            last_applied: Mutex::new(cfg.clone()),
            access: Arc::new(RwLock::new(Arc::new(policy))),
            api_keys: RwLock::new(Arc::new(ApiKeyStore::from_config(&cfg.dashboard.api_keys))),
        }
    }

    pub(super) fn shared_access(&self) -> Arc<RwLock<Arc<AccessPolicy>>> {
        Arc::clone(&self.access)
    }

    pub(super) async fn access_policy(&self) -> Arc<AccessPolicy> {
        Arc::clone(&*self.access.read().await)
    }

    pub(super) async fn api_key_store(&self) -> Arc<ApiKeyStore> {
        Arc::clone(&*self.api_keys.read().await)
    }

    pub(super) async fn reload(&self, new_cfg: &ServerConfig) -> Result<ReloadReport> {
        let mut old = self.last_applied.lock().await;
        let (mut new_policy, _) = Service::prepare_config(new_cfg)?;
        orbien_core::config::print_config_warnings(&new_cfg.risk_warnings());

        let mut changed: Vec<String> = Vec::new();
        let mut applied: Vec<String> = Vec::new();
        let mut requires_restart: Vec<String> = Vec::new();
        // #2: one bucket per top-level key, in a fixed order so the
        // response is stable. `applied` is only what the live swap
        // actually changes; everything else needs a restart to take
        // effect and must not be claimed as applied.
        if old.listen != new_cfg.listen {
            changed.push("listen".into());
            requires_restart.push("listen".into());
        }
        // #2: policy tokens are swapped with the access policy and affect
        // new logins immediately; the global login token and auth type
        // remain startup-only.
        let policies_changed = old.auth.token_policies != new_cfg.auth.token_policies;
        let secret_changed =
            old.auth.auth_type != new_cfg.auth.auth_type || old.auth.token != new_cfg.auth.token;
        if policies_changed || secret_changed {
            changed.push("auth".into());
            if secret_changed {
                requires_restart.push("auth".into());
            } else {
                applied.push("auth".into());
            }
        }
        // #2: the deny/PROXY settings live in the swapped `AccessPolicy`
        // too, but were never reported at all — a reload changing only
        // `denySrcCidrs` used to answer `changed: []`.
        if old.deny_src_cidrs != new_cfg.deny_src_cidrs
            || old.proxy_protocol != new_cfg.proxy_protocol
            || old.proxy_protocol_trusted_cidrs != new_cfg.proxy_protocol_trusted_cidrs
            || old.proxy_protocol_timeout_secs != new_cfg.proxy_protocol_timeout_secs
        {
            changed.push("accessPolicy".into());
            applied.push("accessPolicy".into());
        }
        if old.http_gw_port != new_cfg.http_gw_port
            || old.https_gw_port != new_cfg.https_gw_port
            || old.http_gw_enabled() != new_cfg.http_gw_enabled()
        {
            changed.push("gateway".into());
            requires_restart.push("gateway".into());
        }
        if old.root_domain != new_cfg.root_domain {
            changed.push("root_domain".into());
            requires_restart.push("root_domain".into());
        }
        if old.quic_port != new_cfg.quic_port || old.kcp_port != new_cfg.kcp_port {
            changed.push("transport_ports".into());
            requires_restart.push("transport_ports".into());
        }
        // #2: dashboard settings other than the API keys are not
        // live-swapped (compare with the keys blanked out so a
        // keys-only change does not also report `dashboard`).
        let mut old_dash = old.dashboard.clone();
        old_dash.api_keys.clear();
        let mut new_dash = new_cfg.dashboard.clone();
        new_dash.api_keys.clear();
        if old_dash != new_dash {
            changed.push("dashboard".into());
            requires_restart.push("dashboard".into());
        }
        if old.transport != new_cfg.transport {
            changed.push("transport".into());
            requires_restart.push("transport".into());
        }
        if old.limits != new_cfg.limits {
            changed.push("limits".into());
            requires_restart.push("limits".into());
        }
        // #70: the log file sink is installed once at startup from
        // the frozen config; a reload cannot move or resize it.
        if old.log != new_cfg.log {
            changed.push("log".into());
            requires_restart.push("log".into());
        }
        if old.proxy_addr != new_cfg.proxy_addr {
            changed.push("proxyAddr".into());
            requires_restart.push("proxyAddr".into());
        }
        if old.udp_packet_size != new_cfg.udp_packet_size {
            changed.push("udpPacketSize".into());
            requires_restart.push("udpPacketSize".into());
        }
        if old.single_client_per_user != new_cfg.single_client_per_user {
            changed.push("singleClientPerUser".into());
            requires_restart.push("singleClientPerUser".into());
        }
        if old.ctrl_heartbeat_interval_secs != new_cfg.ctrl_heartbeat_interval_secs {
            changed.push("ctrlHeartbeatIntervalSecs".into());
            requires_restart.push("ctrlHeartbeatIntervalSecs".into());
        }
        if old.ctrl_heartbeat_timeout_secs != new_cfg.ctrl_heartbeat_timeout_secs {
            changed.push("ctrlHeartbeatTimeoutSecs".into());
            requires_restart.push("ctrlHeartbeatTimeoutSecs".into());
        }
        if old.udp_work_read_secs != new_cfg.udp_work_read_secs {
            changed.push("udpWorkReadSecs".into());
            requires_restart.push("udpWorkReadSecs".into());
        }
        if old.work_conn_timeout_secs != new_cfg.work_conn_timeout_secs {
            changed.push("workConnTimeoutSecs".into());
            requires_restart.push("workConnTimeoutSecs".into());
        }

        new_policy.restrict_to_token_policies |=
            self.access.read().await.restrict_to_token_policies;
        *self.access.write().await = Arc::new(new_policy);
        // #3, slice 2: swap the API-key store with the same reload, so a
        // key added to or removed from the file takes effect immediately.
        // Validation already ran in `prepare_config`, so a bad key fails
        // the whole reload before either store is touched.
        let new_keys = Arc::new(ApiKeyStore::from_config(&new_cfg.dashboard.api_keys));
        if self.api_key_store().await.fingerprint() != new_keys.fingerprint() {
            changed.push("apiKeys".into());
            applied.push("apiKeys".into());
        }
        *self.api_keys.write().await = new_keys;
        // #2: the baseline moves only on success, so two reloads in a
        // row compare against the last applied config, not the startup
        // one — and a failed reload leaves it (and the live policy)
        // untouched.
        *old = new_cfg.clone();
        tracing::info!(changed = ?changed, "access policy reloaded");
        Ok(ReloadReport {
            changed,
            applied,
            requires_restart,
        })
    }
}
