use std::time::Duration;
use tokio::net::TcpStream;

#[inline]
pub fn enable_nodelay(stream: &TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        tracing::trace!(error = %e, "tcp set_nodelay failed");
    }
}

/// TCP keepalive parameters for one physical client↔server
/// connection (#68). `idle` is how long the connection may sit
/// idle before the kernel starts probing; `interval` is the
/// probe spacing (`None` keeps the OS default spacing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpKeepaliveSettings {
    pub idle: Duration,
    pub interval: Option<Duration>,
}

/// Apply `settings` to `stream`; `None` disables keepalive
/// explicitly (`tcpKeepaliveIdle = 0`), so the off state does not
/// depend on the socket's inherited defaults. Failures are logged
/// at trace level like `enable_nodelay`: keepalive is a liveness
/// aid, never a reason to drop an otherwise working connection.
pub fn apply_tcp_keepalive(stream: &TcpStream, settings: Option<TcpKeepaliveSettings>) {
    let sock = socket2::SockRef::from(stream);
    let result = match settings {
        Some(s) => {
            let mut keepalive = socket2::TcpKeepalive::new().with_time(s.idle);
            if let Some(interval) = s.interval {
                keepalive = keepalive.with_interval(interval);
            }
            sock.set_keepalive(true)
                .and_then(|()| sock.set_tcp_keepalive(&keepalive))
        }
        None => sock.set_keepalive(false),
    };
    if let Err(e) = result {
        tracing::trace!(error = %e, "tcp keepalive setup failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn keepalive_option_follows_settings() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        apply_tcp_keepalive(
            &client,
            Some(TcpKeepaliveSettings {
                idle: Duration::from_secs(30),
                interval: Some(Duration::from_secs(10)),
            }),
        );
        assert!(
            socket2::SockRef::from(&client).keepalive().unwrap(),
            "SO_KEEPALIVE must be on after applying settings"
        );

        apply_tcp_keepalive(&client, None);
        assert!(
            !socket2::SockRef::from(&client).keepalive().unwrap(),
            "SO_KEEPALIVE must be off after disabling"
        );
        drop(server);
    }
}
