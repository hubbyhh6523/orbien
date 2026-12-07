use super::{HttpTunnel, HttpsTunnel, TcpMuxTunnel, TcpTunnel, UdpTunnel};
use orbien_core::msg::NewTunnel;
use std::collections::HashMap;

pub enum RegisteredTunnel {
    Tcp(TcpTunnel),
    TcpMux(TcpMuxTunnel),
    Http(HttpTunnel),
    Https(HttpsTunnel),
    Udp(UdpTunnel),
}

impl RegisteredTunnel {
    pub fn tunnel_type(&self) -> &'static str {
        match self {
            Self::Tcp(_) => "tcp",
            Self::TcpMux(_) => "tcpmux",
            Self::Http(_) => "http",
            Self::Https(_) => "https",
            Self::Udp(_) => "udp",
        }
    }

    pub async fn close(&self) {
        match self {
            Self::Tcp(p) => p.close().await,
            Self::TcpMux(p) => p.close().await,
            Self::Http(p) => p.close().await,
            Self::Https(p) => p.close().await,
            Self::Udp(p) => p.close().await,
        }
    }
}

/// Where a registered tunnel came from (#10): the client's own
/// config file, or a server push through the dashboard API.
/// Deleting a pushed tunnel notifies the client to drop its entry;
/// deleting a config tunnel keeps the historical kick semantics
/// (server side only). Surfaced as `origin` in the dashboard API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelOrigin {
    Config,
    Pushed,
}

impl TunnelOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Pushed => "pushed",
        }
    }
}

struct TunnelEntry {
    tunnel: RegisteredTunnel,
    local_addr: String,
    origin: TunnelOrigin,
    /// The definition this tunnel was registered with (#10 slice 1):
    /// a failed TCP/UDP replace re-registers it to restore the old
    /// tunnel. Kept in memory only; never logged (it can carry a
    /// basic-auth password).
    definition: NewTunnel,
}

pub struct TunnelManager {
    tunnels: HashMap<String, TunnelEntry>,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self {
            tunnels: HashMap::new(),
        }
    }

    pub async fn insert(
        &mut self,
        name: String,
        tunnel: RegisteredTunnel,
        local_addr: String,
        definition: NewTunnel,
        origin: TunnelOrigin,
    ) -> Option<&'static str> {
        let entry = TunnelEntry {
            tunnel,
            local_addr,
            origin,
            definition,
        };
        if let Some(old) = self.tunnels.insert(name, entry) {
            let ty = old.tunnel.tunnel_type();
            old.tunnel.close().await;
            Some(ty)
        } else {
            None
        }
    }

    pub async fn remove(&mut self, name: &str) -> Option<&'static str> {
        if let Some(entry) = self.tunnels.remove(name) {
            let ty = entry.tunnel.tunnel_type();
            entry.tunnel.close().await;
            Some(ty)
        } else {
            None
        }
    }

    pub async fn close_all(&mut self) -> Vec<(String, &'static str)> {
        let mut closed = Vec::with_capacity(self.tunnels.len());
        for (name, entry) in self.tunnels.drain() {
            closed.push((name, entry.tunnel.tunnel_type()));
            entry.tunnel.close().await;
        }
        closed
    }

    pub fn summaries(&self) -> Vec<TunnelSummary> {
        self.tunnels
            .iter()
            .map(|(name, entry)| {
                let (tunnel_type, remote_addr, status) = match &entry.tunnel {
                    RegisteredTunnel::Tcp(t) => (
                        "tcp".into(),
                        format!(":{}", t.remote_port),
                        t.status().to_string(),
                    ),
                    // #6 slice 2: a tcpmux tunnel shares its port with
                    // other tcpmux tunnels; like http it has no listener
                    // of its own to fail, so it is "online" while
                    // registered.
                    RegisteredTunnel::TcpMux(t) => (
                        "tcpmux".into(),
                        format!(":{}", t.remote_port),
                        "online".into(),
                    ),
                    RegisteredTunnel::Http(h) => {
                        ("http".into(), h.domains.join(","), "online".into())
                    }
                    RegisteredTunnel::Https(h) => {
                        ("https".into(), h.domains.join(","), "online".into())
                    }
                    RegisteredTunnel::Udp(u) => {
                        ("udp".into(), format!(":{}", u.remote_port), "online".into())
                    }
                };
                TunnelSummary {
                    name: name.clone(),
                    tunnel_type,
                    remote_addr,
                    local_addr: entry.local_addr.clone(),
                    status,
                    origin: entry.origin.as_str().to_string(),
                }
            })
            .collect()
    }

    /// The definition `name` was registered with, if present (#10
    /// slice 1: decides whether a TCP/UDP replace must release the
    /// old listener before binding).
    pub fn definition(&self, name: &str) -> Option<NewTunnel> {
        self.tunnels.get(name).map(|e| e.definition.clone())
    }

    /// Remove `name` without closing it, handing the tunnel and its
    /// definition to the caller (#10 slice 1: the caller closes it,
    /// then re-registers the definition if the replacement fails).
    pub fn take(
        &mut self,
        name: &str,
    ) -> Option<(RegisteredTunnel, NewTunnel, TunnelOrigin)> {
        self.tunnels
            .remove(name)
            .map(|e| (e.tunnel, e.definition, e.origin))
    }

    /// Origin of the live tunnel `name`, if any (#10).
    pub fn origin(&self, name: &str) -> Option<TunnelOrigin> {
        self.tunnels.get(name).map(|e| e.origin)
    }

    pub fn len(&self) -> usize {
        self.tunnels.len()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.tunnels.contains_key(name)
    }
}

pub fn format_local_addr(ip: &str, port: i32) -> String {
    let ip = ip.trim();
    if ip.is_empty() && port <= 0 {
        return String::new();
    }
    if ip.is_empty() {
        return format!(":{port}");
    }
    if port <= 0 {
        return ip.to_string();
    }
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TunnelSummary {
    pub name: String,
    #[serde(rename = "type")]
    pub tunnel_type: String,
    #[serde(rename = "remoteAddr")]
    pub remote_addr: String,
    #[serde(rename = "localAddr")]
    pub local_addr: String,
    pub status: String,
    /// `config` or `pushed` (#10).
    pub origin: String,
}
