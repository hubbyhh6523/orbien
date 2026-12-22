pub mod fec;
mod kcp;
pub mod obfs;
pub mod pacing;
mod quic;
mod stream;
mod tls;
mod websocket;
mod yamux_mux;

/// Validate QUIC crypto without creating an endpoint or a Tokio runtime.
pub fn check_quic_client_crypto(cfg: rustls::ClientConfig) -> anyhow::Result<()> {
    quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("QuicClientConfig: {e}"))
}
#[cfg(test)]
mod tofu_test;
#[cfg(test)]
mod yamux_mux_test;

pub use kcp::{
    accept_kcp, bind_kcp_listener, default_kcp_config, dial_kcp, tune_udp_socket_buffers,
};
pub use quic::{build_client_endpoint, build_server_endpoint, quic_bi, QuicBiStream, QuicSession};
pub use stream::{boxed_stream, AsyncStream, DynStream};
pub use tls::{
    check_and_enable_tls, client_crypto_from_tls_files, client_crypto_insecure, client_enable_tls,
    generate_self_signed_cert, install_ring_provider, is_empty_connection, load_pem_cert_key,
    new_client_tls_config, new_client_tls_config_tofu, new_server_tls_config, server_crypto,
    server_crypto_from_tls_files, ALPN_ORBIEN,
};
pub use websocket::{
    accept_websocket, accept_websocket_stream, dial_websocket, dial_websocket_over,
    is_websocket_http_request, maybe_upgrade_websocket, WsByteStream, ORBIEN_WEBSOCKET_PATH,
};
pub use yamux_mux::{client_session, serve_yamux_session, YamuxClient, MAX_NUM_STREAMS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Quic,
    Websocket,
    Kcp,
}

impl Protocol {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("tcp") {
            Some(Self::Tcp)
        } else if s.eq_ignore_ascii_case("quic") {
            Some(Self::Quic)
        } else if s.eq_ignore_ascii_case("websocket") || s.eq_ignore_ascii_case("ws") {
            Some(Self::Websocket)
        } else if s.eq_ignore_ascii_case("kcp") {
            Some(Self::Kcp)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Quic => "quic",
            Self::Websocket => "websocket",
            Self::Kcp => "kcp",
        }
    }

    pub fn supports_yamux(self) -> bool {
        matches!(self, Self::Tcp | Self::Websocket | Self::Kcp)
    }
}
