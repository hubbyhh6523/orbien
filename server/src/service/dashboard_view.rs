use super::Service;
use crate::dashboard::model::{ClientInfo, TunnelInfo};
use crate::metrics::{MetricsReader, TunnelSnapshot};
use crate::tunnel::TunnelSummary;
use futures_util::{stream, StreamExt};
use std::collections::BTreeMap;

// Per snapshot, not per worker: bound outstanding lock waits and temporary
// results without spawning one task per client. Output is sorted below.
const SESSION_READ_LIMIT: usize = 8;

pub struct DashboardSnapshot {
    pub clients: Vec<crate::dashboard::model::ClientInfo>,
    pub tunnels: Vec<crate::dashboard::model::TunnelInfo>,
    pub tunnel_type_count: BTreeMap<String, usize>,
    pub active_connections: usize,
    pub total_client_counts: usize,
    /// #5: cumulative accepted connections since process start.
    pub connections_total: u64,
    pub total_traffic_in: u64,
    pub total_traffic_out: u64,
}

impl Service {
    pub async fn dashboard_snapshot(&self) -> DashboardSnapshot {
        orbien_core::timing::measure(
            "dashboard_total",
            self.build_dashboard(self.metrics.as_ref()),
        )
        .await
    }

    async fn build_dashboard(&self, metrics: &impl MetricsReader) -> DashboardSnapshot {
        // Freeze membership, not live metrics. Keep only shared references so
        // reading session details never holds either global table lock.
        let (controls, offline) =
            orbien_core::timing::measure("dashboard_members", self.sessions.snapshot()).await;
        // #4, slice 2: reconnect totals per client, for the badge.
        let reconnect_totals = self.reconnect_totals().await;
        let mut clients = Vec::with_capacity(controls.len() + offline.len());
        let mut tunnels = Vec::new();
        let mut tunnel_type_count: BTreeMap<String, usize> = BTreeMap::new();

        let mut online = stream::iter(controls)
            .map(|ctrl| async move {
                let rows = ctrl.dashboard_tunnels().await;
                (ctrl, rows)
            })
            .buffer_unordered(SESSION_READ_LIMIT);
        while let Some((ctrl, rows)) = online.next().await {
            let tunnel_count = rows.len();
            let mut active_connections = 0usize;
            for (s, health) in rows {
                *tunnel_type_count.entry(s.tunnel_type.clone()).or_default() += 1;
                let traffic = metrics.tunnel_snapshot(&s.name);
                let info = tunnel_info(
                    s,
                    &ctrl.session_id,
                    Presence::Online(health.as_str()),
                    traffic.as_ref(),
                );
                active_connections += info.active_connections;
                tunnels.push(info);
            }
            clients.push(ClientInfo {
                session_id: ctrl.session_id.clone(),
                user: ctrl.user.clone(),
                hostname: ctrl.hostname.clone(),
                os: ctrl.os.clone(),
                arch: ctrl.arch.clone(),
                client_ip: ctrl.client_ip.clone(),
                version: ctrl.version.clone(),
                tunnel_count,
                active_connections,
                connected_secs: ctrl.connected_at.elapsed().as_secs(),
                status: "online".into(),
                reconnect_count: reconnect_totals.get(&ctrl.session_id).copied().unwrap_or(0),
                p2p_visitors: ctrl.p2p_visitor_snapshot(),
            });
        }

        for rec in offline {
            clients.push(ClientInfo {
                session_id: rec.session_id.clone(),
                user: rec.user.clone(),
                hostname: rec.hostname.clone(),
                os: rec.os.clone(),
                arch: rec.arch.clone(),
                client_ip: rec.client_ip.clone(),
                version: rec.version.clone(),
                tunnel_count: rec.tunnel_count,
                active_connections: 0,
                connected_secs: rec.disconnected_at.elapsed().unwrap_or_default().as_secs(),
                status: "offline".into(),
                reconnect_count: reconnect_totals.get(&rec.session_id).copied().unwrap_or(0),
                // #7 slice 4: status dies with the session; an
                // offline client shows no zombie Direct.
                p2p_visitors: Vec::new(),
            });
            // #4: the tunnels this client had when it disconnected,
            // still listed but `offline` — same shape as online
            // tunnels, with no live traffic. They do not count toward
            // `tunnel_type_count`, which still counts online tunnels
            // only (Monitor's tunnelTotal is unchanged).
            for s in &rec.tunnels {
                let traffic = metrics.tunnel_snapshot(&s.name);
                tunnels.push(tunnel_info(
                    s.clone(),
                    &rec.session_id,
                    Presence::Offline,
                    traffic.as_ref(),
                ));
            }
        }

        clients.sort_by(|a, b| {
            let ao = a.status == "online";
            let bo = b.status == "online";
            bo.cmp(&ao).then_with(|| a.session_id.cmp(&b.session_id))
        });
        tunnels.sort_by(|a, b| a.name.cmp(&b.name).then(a.session_id.cmp(&b.session_id)));

        let server_stats = metrics.server_snapshot();
        let total_clients = clients.len();

        DashboardSnapshot {
            clients,
            tunnels,
            tunnel_type_count,
            active_connections: server_stats.active_connections,
            total_client_counts: total_clients,
            connections_total: server_stats.connections_total,
            total_traffic_in: server_stats.total_traffic_in,
            total_traffic_out: server_stats.total_traffic_out,
        }
    }
}

enum Presence<'a> {
    Online(&'a str),
    Offline,
}

fn tunnel_info(
    summary: TunnelSummary,
    session_id: &str,
    presence: Presence<'_>,
    traffic: Option<&TunnelSnapshot>,
) -> TunnelInfo {
    // Cumulative counters follow the tunnel name, even after disconnect.
    // Live fields must not leak into an offline row when that name is reused.
    let (status, health, live) = match presence {
        Presence::Online(health) => (summary.status, health, traffic),
        Presence::Offline => ("offline".into(), "offline", None),
    };
    TunnelInfo {
        name: summary.name,
        tunnel_type: summary.tunnel_type,
        remote_addr: summary.remote_addr,
        local_addr: summary.local_addr,
        session_id: session_id.into(),
        status,
        origin: summary.origin,
        health: health.into(),
        today_traffic_in: live.map_or(0, |t| t.today_traffic_in),
        today_traffic_out: live.map_or(0, |t| t.today_traffic_out),
        total_traffic_in: traffic.map_or(0, |t| t.total_traffic_in),
        total_traffic_out: traffic.map_or(0, |t| t.total_traffic_out),
        connections_total: traffic.map_or(0, |t| t.connections_total),
        active_connections: live.map_or(0, |t| t.active_connections),
        last_start_time: live.and_then(|t| format_tunnel_time(t.last_start_at)),
    }
}

fn format_tunnel_time(unix: Option<i64>) -> Option<String> {
    let ts = unix?;
    let dt = chrono::DateTime::from_timestamp(ts, 0)?;
    Some(
        dt.with_timezone(&chrono::Local)
            .format("%m-%d %H:%M:%S")
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dashboard_drains_multiple_windows_in_session_order() {
        let svc = Service::new(Default::default()).unwrap();
        let count = SESSION_READ_LIMIT * 2 + 1;
        let mut peers = Vec::new();
        for i in (0..count).rev() {
            let (ctrl, peer) = crate::control::test_control(&format!("client-{i:03}"));
            peers.push(peer);
            svc.sessions.install(ctrl).await;
        }
        let view = svc.dashboard_snapshot().await;
        assert_eq!(view.clients.len(), count);
        assert_eq!(view.total_client_counts, count);
        assert!(view.tunnels.is_empty());
        for (i, client) in view.clients.iter().enumerate() {
            assert_eq!(client.session_id, format!("client-{i:03}"));
            assert_eq!(client.tunnel_count, 0);
        }
    }

    fn summary() -> TunnelSummary {
        TunnelSummary {
            name: "demo".into(),
            tunnel_type: "tcp".into(),
            remote_addr: "remote".into(),
            local_addr: "local".into(),
            status: "running".into(),
            origin: "config".into(),
        }
    }

    #[test]
    fn offline_keeps_totals_but_not_live_fields_for_reused_name() {
        let counters = TunnelSnapshot {
            name: "demo".into(),
            tunnel_type: "tcp".into(),
            user: "user".into(),
            session_id: "new".into(),
            today_traffic_in: 11,
            today_traffic_out: 12,
            total_traffic_in: 101,
            total_traffic_out: 102,
            connections_total: 7,
            active_connections: 2,
            last_start_at: Some(1700000000),
            last_close_at: None,
        };
        let online = tunnel_info(
            summary(),
            "new",
            Presence::Online("healthy"),
            Some(&counters),
        );
        let offline = tunnel_info(summary(), "old", Presence::Offline, Some(&counters));
        for row in [&online, &offline] {
            assert_eq!(
                (
                    row.total_traffic_in,
                    row.total_traffic_out,
                    row.connections_total
                ),
                (101, 102, 7)
            );
        }
        assert_eq!(
            (
                online.today_traffic_in,
                online.today_traffic_out,
                online.active_connections
            ),
            (11, 12, 2)
        );
        assert_eq!(online.health, "healthy");
        assert!(online.last_start_time.is_some());
        assert_eq!(
            (
                offline.today_traffic_in,
                offline.today_traffic_out,
                offline.active_connections
            ),
            (0, 0, 0)
        );
        assert_eq!(offline.session_id, "old");
        assert_eq!(offline.health, "offline");
        assert_eq!(offline.status, "offline");
        assert!(offline.last_start_time.is_none());
    }

    #[test]
    fn missing_metrics_keep_online_metadata_and_zero_counters() {
        let row = tunnel_info(summary(), "new", Presence::Online("unknown"), None);
        assert_eq!(row.status, "running");
        assert_eq!(row.health, "unknown");
        assert_eq!(
            (
                row.total_traffic_in,
                row.total_traffic_out,
                row.connections_total,
                row.active_connections
            ),
            (0, 0, 0, 0)
        );
        assert!(row.last_start_time.is_none());
    }
}
