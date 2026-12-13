use super::stream::{boxed_stream, DynStream};
use crate::net::TcpKeepaliveSettings;
use anyhow::{Context, Result};
use bytes::BytesMut;
use futures_util::{Sink, Stream};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::http::{Response as HttpResponse, StatusCode};
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::{accept_hdr_async, client_async, WebSocketStream};

/// Default WebSocket upgrade path (`transport.wsPath`, #68). The
/// obscure spelling only cuts scanner noise — it is not a
/// security boundary; authentication is the login token + TLS.
/// Upstream's `/ws` default is deliberately not adopted.
pub const ORBIEN_WEBSOCKET_PATH: &str = "/~!orbien";

/// True when the peeked bytes start an HTTP request for exactly
/// `ws_path` (`GET <path> HTTP/...`). The trailing space makes
/// the match exact: `/~!orbienfoo` is not a WebSocket request for
/// the default path. A peek shorter than the full prefix cannot
/// be decided and returns false, same as before #68.
pub fn is_websocket_http_request(peeked: &[u8], ws_path: &str) -> bool {
    let prefix = format!("GET {ws_path} ");
    peeked.len() >= prefix.len() && peeked.starts_with(prefix.as_bytes())
}

// The upgrade callback's Err type is tungstenite's fixed
// `ErrorResponse` (an http::Response); it cannot be boxed.
#[allow(clippy::result_large_err)]
pub async fn accept_websocket(stream: TcpStream, ws_path: &str) -> Result<DynStream> {
    accept_websocket_stream(boxed_stream(stream), ws_path).await
}

/// Accept a WebSocket upgrade over any byte stream (e.g. an
/// already-TLS-wrapped connection: wss, TLS first then upgrade,
/// which is what HTTPS/PaaS ingresses speak).
pub async fn accept_websocket_stream(stream: DynStream, ws_path: &str) -> Result<DynStream> {
    // #68: re-check the path inside the upgrade itself, so the
    // routing decision does not rest on the peek alone. A wrong
    // path gets a plain 404 — the same answer any HTTP probe of
    // an unknown path would get.
    let expected = ws_path.to_string();
    let ws = accept_hdr_async(stream, move |req: &Request, resp: Response| {
        if req.uri().path() == expected {
            Ok(resp)
        } else {
            Err(HttpResponse::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Some("not found".to_string()))
                .expect("static 404 response"))
        }
    })
    .await
    .context("websocket server accept/upgrade")?;
    Ok(WsByteStream::new(ws).boxed())
}

pub async fn dial_websocket(
    endpoint: &str,
    ws_path: &str,
    keepalive: Option<TcpKeepaliveSettings>,
) -> Result<DynStream> {
    let stream = TcpStream::connect(endpoint)
        .await
        .with_context(|| format!("tcp dial for websocket {endpoint}"))?;
    crate::net::enable_nodelay(&stream);
    crate::net::apply_tcp_keepalive(&stream, keepalive);
    dial_websocket_over(boxed_stream(stream), endpoint, ws_path).await
}

/// WebSocket client upgrade over an existing byte stream (e.g.
/// TLS first for wss through an HTTPS ingress). `host` is sent
/// as the HTTP Host header / request authority.
pub async fn dial_websocket_over(
    stream: DynStream,
    host: &str,
    ws_path: &str,
) -> Result<DynStream> {
    let url = format!("ws://{host}{ws_path}");
    let (ws, _resp) = client_async(&url, stream)
        .await
        .with_context(|| format!("websocket client upgrade {url}"))?;
    Ok(WsByteStream::new(ws).boxed())
}

/// Server side, after TLS termination: if the peer now speaks a
/// WebSocket upgrade for `ws_path` (wss order), accept it;
/// otherwise return the stream with the peeked bytes restored.
/// Negotiation is by wire shape, so old clients (plain WS then
/// TLS, or raw TCP/TLS) are unaffected.
pub async fn maybe_upgrade_websocket(mut stream: DynStream, ws_path: &str) -> Result<DynStream> {
    use tokio::io::AsyncReadExt;
    let want = format!("GET {ws_path} ").len();
    let mut buf = vec![0u8; want];
    let mut n = 0;
    while n < want {
        match stream.read(&mut buf[n..]).await {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) => return Err(e).context("peek for websocket upgrade"),
        }
        if !is_websocket_http_request(&buf[..n], ws_path)
            && !format!("GET {ws_path} ").as_bytes().starts_with(&buf[..n])
        {
            break;
        }
    }
    buf.truncate(n);
    let prefixed = boxed_stream(PrefixedStream {
        prefix: std::io::Cursor::new(buf.clone()),
        inner: stream,
    });
    if is_websocket_http_request(&buf, ws_path) {
        accept_websocket_stream(prefixed, ws_path).await
    } else {
        Ok(prefixed)
    }
}

struct PrefixedStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: DynStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            return Pin::new(&mut self.prefix).poll_read(cx, buf);
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct WsByteStream<S> {
    inner: WebSocketStream<S>,
    read_buf: BytesMut,
}

impl<S> WsByteStream<S> {
    pub fn new(inner: WebSocketStream<S>) -> Self {
        Self {
            inner,
            read_buf: BytesMut::new(),
        }
    }

    pub fn boxed(self) -> DynStream
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        boxed_stream(self)
    }
}

impl<S> AsyncRead for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        loop {
            if !this.read_buf.is_empty() {
                let n = buf.remaining().min(this.read_buf.len());
                buf.put_slice(&this.read_buf[..n]);
                let _ = this.read_buf.split_to(n);
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    this.read_buf.extend_from_slice(&data);
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    this.read_buf.extend_from_slice(text.as_bytes());
                }
                Poll::Ready(Some(Ok(Message::Ping(_))))
                | Poll::Ready(Some(Ok(Message::Pong(_)))) => {
                    continue;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Frame(_)))) => continue,
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        let mut sink = Pin::new(&mut this.inner);

        match sink.as_mut().poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => return Poll::Pending,
        }

        if let Err(e) = sink
            .as_mut()
            .start_send(Message::Binary(bytes::Bytes::copy_from_slice(buf)))
        {
            return Poll::Ready(Err(std::io::Error::other(e)));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match Pin::new(&mut self.get_mut().inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match Pin::new(&mut self.get_mut().inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn routing_match_is_exact() {
        let p = ORBIEN_WEBSOCKET_PATH;
        assert!(is_websocket_http_request(b"GET /~!orbien HTTP/1.1\r\n", p));
        // Suffix after the path is a different path, not a match.
        assert!(!is_websocket_http_request(
            b"GET /~!orbienfoo HTTP/1.1\r\n",
            p
        ));
        assert!(!is_websocket_http_request(
            b"GET /~!orbien?x=1 HTTP/1.1\r\n",
            p
        ));
        assert!(!is_websocket_http_request(b"GET /ws HTTP/1.1\r\n", p));
        // Too short to decide.
        assert!(!is_websocket_http_request(b"GET /~!orb", p));
        // Custom path routes only itself.
        assert!(is_websocket_http_request(
            b"GET /cdn/tunnel HTTP/1.1\r\n",
            "/cdn/tunnel"
        ));
        assert!(!is_websocket_http_request(
            b"GET /~!orbien HTTP/1.1\r\n",
            "/cdn/tunnel"
        ));
    }

    #[tokio::test]
    async fn custom_path_dial_accept_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_websocket(stream, "/cdn/tunnel").await.unwrap();
            let mut buf = [0u8; 4];
            ws.read_exact(&mut buf).await.unwrap();
            ws.write_all(&buf).await.unwrap();
            ws.flush().await.unwrap();
        });
        let mut client = dial_websocket(&addr, "/cdn/tunnel", None).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_path_upgrade_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            accept_websocket(stream, "/cdn/tunnel").await
        });
        // Default path against a custom-path server must not upgrade.
        assert!(dial_websocket(&addr, ORBIEN_WEBSOCKET_PATH, None)
            .await
            .is_err());
        assert!(server.await.unwrap().is_err());
    }
    #[tokio::test]
    async fn wss_order_maybe_upgrade_roundtrip() {
        // TLS-first order simulated over a plain duplex: server
        // peeks and accepts the upgrade, bytes roundtrip.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut ws = maybe_upgrade_websocket(boxed_stream(server_io), "/~!orbien")
                .await
                .unwrap();
            let mut buf = [0u8; 4];
            ws.read_exact(&mut buf).await.unwrap();
            ws.write_all(&buf).await.unwrap();
            ws.flush().await.unwrap();
        });
        let mut client =
            dial_websocket_over(boxed_stream(client_io), "example.com:443", "/~!orbien")
                .await
                .unwrap();
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn maybe_upgrade_passes_non_ws_bytes_through() {
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut s = maybe_upgrade_websocket(boxed_stream(server_io), "/~!orbien")
                .await
                .unwrap();
            let mut buf = [0u8; 11];
            s.read_exact(&mut buf).await.unwrap();
            buf
        });
        client_io.write_all(b"hello-login").await.unwrap();
        client_io.flush().await.unwrap();
        assert_eq!(&server.await.unwrap(), b"hello-login");
    }
}
