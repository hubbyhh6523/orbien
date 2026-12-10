mod socks5;
mod tls_term;

use anyhow::{bail, Result};
use async_trait::async_trait;
use orbien_core::config::PluginConfig;
use orbien_core::transport::DynStream;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct PluginContext {
    pub name: String,
    pub cert_common_name: String,
    /// Resolved IPs of the client's own server endpoint (#17): the SOCKS5
    /// plugin always refuses targets matching these.
    pub server_addrs: Vec<IpAddr>,
    /// Tunnel `maxConnections` (#17): the SOCKS5 session cap when > 0.
    pub max_connections: usize,
    /// Whether the server advertised `socks5-udp-v1` (#72). Shared
    /// with the tunnel manager, which sets it after login; plugins
    /// are built before login (and rebuilt by `--watch`), so the flag
    /// travels by reference instead of by value. Until it is set, the
    /// SOCKS5 plugin refuses UDP ASSOCIATE: an old server has no UDP
    /// listener on the tunnel port and datagrams would black-hole.
    pub socks5_udp_supported: Arc<AtomicBool>,
}

#[allow(dead_code)]
pub struct ConnectionInfo {
    pub stream: DynStream,
    pub src_addr: String,
    pub src_port: u16,
    pub dst_addr: String,
    pub dst_port: u16,
}

#[async_trait]
pub trait Plugin: Send + Sync {
    fn name(&self) -> &str;
    async fn handle(&self, conn: ConnectionInfo) -> Result<()>;

    /// Serve the SOCKS5 UDP sidecar data connection (#72): the stream
    /// carries `UdpPacket` frames, not visitor bytes. Only the SOCKS5
    /// plugin implements it; anything else refuses, so a stray UDP
    /// data connection can never reach a plugin that does not expect
    /// framed datagrams.
    async fn handle_udp(&self, _stream: DynStream) -> Result<()> {
        bail!(
            "plugin {} does not accept UDP data connections",
            self.name()
        )
    }
}

pub fn create(ctx: PluginContext, cfg: &PluginConfig) -> Result<Arc<dyn Plugin>> {
    match cfg.plugin_type.trim().to_ascii_lowercase().as_str() {
        "tls-term" => {
            let p = tls_term::TlsTermPlugin::new(ctx, cfg)?;
            Ok(Arc::new(p))
        }
        "socks5" => {
            let p = socks5::Socks5Plugin::new(ctx, cfg)?;
            Ok(Arc::new(p))
        }
        other => bail!("unknown client plugin type: {other}"),
    }
}
