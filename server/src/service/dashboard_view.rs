use super::Service;
use std::collections::BTreeMap;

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
        use crate::dashboard::model::{ClientInfo, TunnelInfo};

        let controls = self.controls.lock().await;
        let offline = self.offline_clients.lock().await;
        // #4, slice 2: reconnect totals per client, for the badge.
        let reconnect_totals = self.reconnect_totals().await;
        let mut clients = Vec::with_capacity(controls.len() + offline.len());
        let mut tunnels = Vec::new();
        let mut tunnel_type_count: BTreeMap<String, usize> = BTreeMap::new();
        let mut online_ids = std::collections::HashSet::new();

        for ctrl in controls.values() {
            let tunnel_count = ctrl.tunnel_count().await;
            online_ids.insert(ctrl.session_id.clone());
            let mut active_connections = 0usize;
            let mut client_tunnels = Vec::new();
            // #4: the health states this client last reported, by
            // tunnel name. A tunnel with no entry never reported and
            // stays `unknown`.
            let health = ctrl.health_snapshot().await;
            let health_by_name: std::collections::HashMap<&str, &str> = health
                .iter()
                .map(|(name, state)| (name.as_str(), state.as_str()))
                .collect();
            for s in ctrl.tunnel_summaries().await {
                *tunnel_type_count.entry(s.tunnel_type.clone()).or_default() += 1;
                let traffic = self.metrics.tunnel_snapshot(&s.name);
                let tunnel_conns = traffic.as_ref().map(|t| t.active_connections).unwrap_or(0);
                active_connections += tunnel_conns;
                client_tunnels.push(TunnelInfo {
                    name: s.name.clone(),
                    tunnel_type: s.tunnel_type,
                    remote_addr: s.remote_addr,
                    local_addr: s.local_addr,
                    session_id: ctrl.session_id.clone(),
                    status: s.status,
                    origin: s.origin,
                    health: health_by_name
                        .get(s.name.as_str())
                        .copied()
                        .unwrap_or("unknown")
                        .to_string(),
                    today_traffic_in: traffic.as_ref().map(|t| t.today_traffic_in).unwrap_or(0),
                    today_traffic_out: traffic.as_ref().map(|t| t.today_traffic_out).unwrap_or(0),
                    total_traffic_in: traffic.as_ref().map(|t| t.total_traffic_in).unwrap_or(0),
                    total_traffic_out: traffic.as_ref().map(|t| t.total_traffic_out).unwrap_or(0),
                    connections_total: traffic.as_ref().map(|t| t.connections_total).unwrap_or(0),
                    active_connections: tunnel_conns,
                    last_start_time: traffic
                        .as_ref()
                        .and_then(|t| format_tunnel_time(t.last_start_at)),
                });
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
                reconnect_count: reconnect_totals
                    .get(&ctrl.session_id)
                    .copied()
                    .unwrap_or(0),
                p2p_visitors: ctrl.p2p_visitor_snapshot(),
            });
            tunnels.extend(client_tunnels);
        }

        for (id, rec) in offline.iter() {
            if online_ids.contains(id) {
                continue;
            }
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
                reconnect_count: reconnect_totals
                    .get(&rec.session_id)
                    .copied()
                    .unwrap_or(0),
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
                // #5: the metrics entry survives the disconnect, so
                // the cumulative totals are still shown; today's
                // traffic stays 0 here, as before (no live traffic).
                let traffic = self.metrics.tunnel_snapshot(&s.name);
                tunnels.push(TunnelInfo {
                    name: s.name.clone(),
                    tunnel_type: s.tunnel_type.clone(),
                    remote_addr: s.remote_addr.clone(),
                    local_addr: s.local_addr.clone(),
                    session_id: rec.session_id.clone(),
                    status: "offline".into(),
                    origin: s.origin.clone(),
                    health: "offline".into(),
                    today_traffic_in: 0,
                    today_traffic_out: 0,
                    total_traffic_in: traffic.as_ref().map(|t| t.total_traffic_in).unwrap_or(0),
                    total_traffic_out: traffic.as_ref().map(|t| t.total_traffic_out).unwrap_or(0),
                    connections_total: traffic.as_ref().map(|t| t.connections_total).unwrap_or(0),
                    active_connections: 0,
                    last_start_time: None,
                });
            }
        }

        clients.sort_by(|a, b| {
            let ao = a.status == "online";
            let bo = b.status == "online";
            bo.cmp(&ao).then_with(|| a.session_id.cmp(&b.session_id))
        });
        tunnels.sort_by(|a, b| a.name.cmp(&b.name).then(a.session_id.cmp(&b.session_id)));

        let server_stats = self.metrics.server_snapshot();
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

fn format_tunnel_time(unix: Option<i64>) -> Option<String> {
    let ts = unix?;
    let dt = chrono::DateTime::from_timestamp(ts, 0)?;
    Some(
        dt.with_timezone(&chrono::Local)
            .format("%m-%d %H:%M:%S")
            .to_string(),
    )
}
