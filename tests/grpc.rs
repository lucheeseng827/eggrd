//! C2: gRPC through the edge. A pool with `protocol = "http2"` speaks HTTP/2 to its targets (h2c
//! to `http://`, ALPN `h2` to `https://`): a unary and a server-streaming call pass end to end,
//! `te: trailers` reaches the server and its trailers come back, the stream's messages arrive as
//! they are sent, and a `type = "grpc"` health check takes a target that answers `NOT_SERVING` out
//! of rotation and puts it back on `SERVING`.
//!
//! The server and client here are hyper's HTTP/2 with gRPC's framing written out (a 5-byte prefix
//! per message, `application/grpc`, `grpc-status` in the trailers), which is all the edge sees of
//! gRPC: no protobuf codegen is needed to carry it.

mod common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, Request, Response};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};

use common::{Ca, Dir};
use edgeguard::config::{Config, HealthCheckCfg, UpstreamRoute, UpstreamTlsCfg};
use edgeguard::serve::{serve, ServeOpts};
use edgeguard::{build_router, build_state};

type GrpcBody = BoxBody<Bytes, Infallible>;

/// A gRPC server named `name`. `Unary` echoes its message as `<name>:<message>`; `Stream` sends
/// `1`, then waits for `go` before `2` and `3`; the health service answers `health`
/// (1 `SERVING`, 2 `NOT_SERVING`). Every call ends with `grpc-status: 0` and `x-served-by: <name>`
/// in its trailers, unless it came without `te: trailers`, which is refused as a real server
/// would.
#[derive(Clone)]
struct Server {
    name: &'static str,
    health: Arc<AtomicU8>,
    go: Arc<Notify>,
    /// The `te` of each call, as it arrived.
    te: Arc<Mutex<Vec<Option<String>>>>,
}

impl Server {
    fn new(name: &'static str) -> Server {
        Server {
            name,
            health: Arc::new(AtomicU8::new(1)),
            go: Arc::new(Notify::new()),
            te: Arc::default(),
        }
    }

    async fn call(self, req: Request<Incoming>) -> Result<Response<GrpcBody>, Infallible> {
        let te = req
            .headers()
            .get("te")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        self.te.lock().unwrap().push(te.clone());
        if te.as_deref() != Some("trailers") {
            return Ok(trailers_only(3, "te: trailers is required"));
        }
        let path = req.uri().path().to_string();
        let message = unframe(&req.into_body().collect().await.unwrap().to_bytes());
        let (mut tx, body) = http_body_util::channel::Channel::<Bytes, Infallible>::new(4);
        let name = self.name;
        let done = move || {
            let mut t = HeaderMap::new();
            t.insert("grpc-status", HeaderValue::from_static("0"));
            t.insert("x-served-by", HeaderValue::from_static(name));
            t
        };
        match path.as_str() {
            "/test.Echo/Unary" => {
                let mut echo = format!("{name}:").into_bytes();
                echo.extend_from_slice(&message);
                tokio::spawn(async move {
                    tx.send_data(frame(&echo)).await.unwrap();
                    tx.send_trailers(done()).await.unwrap();
                });
            }
            "/test.Echo/Stream" => {
                let go = Arc::clone(&self.go);
                tokio::spawn(async move {
                    tx.send_data(frame(b"1")).await.unwrap();
                    go.notified().await;
                    tx.send_data(frame(b"2")).await.unwrap();
                    tx.send_data(frame(b"3")).await.unwrap();
                    tx.send_trailers(done()).await.unwrap();
                });
            }
            "/grpc.health.v1.Health/Check" => {
                let status = self.health.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    tx.send_data(frame(&[0x08, status])).await.unwrap();
                    tx.send_trailers(done()).await.unwrap();
                });
            }
            _ => return Ok(trailers_only(12, "unknown method")),
        }
        Ok(grpc_response(body.boxed()))
    }
}

fn grpc_response(body: GrpcBody) -> Response<GrpcBody> {
    let mut resp = Response::new(body);
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/grpc"));
    resp
}

/// A call that fails at once: the status in the headers, no body.
fn trailers_only(code: u8, message: &'static str) -> Response<GrpcBody> {
    let mut resp = grpc_response(Full::new(Bytes::new()).boxed());
    resp.headers_mut()
        .insert("grpc-status", HeaderValue::from(u16::from(code)));
    resp.headers_mut()
        .insert("grpc-message", HeaderValue::from_static(message));
    resp
}

/// One gRPC message: not compressed, its length, then it.
fn frame(message: &[u8]) -> Bytes {
    let mut out = vec![0];
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    Bytes::from(out)
}

/// The messages in a gRPC body, concatenated.
fn unframe(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while body.len() >= 5 {
        let len = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
        out.extend_from_slice(&body[5..5 + len]);
        body = &body[5 + len..];
    }
    out
}

/// Serve `server` in HTTP/2 only, in the clear or over TLS with `tls`.
async fn listen(server: Server, tls: Option<rustls::ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls.map(|c| tokio_rustls::TlsAcceptor::from(Arc::new(c)));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tcp.set_nodelay(true).unwrap();
            let (server, acceptor) = (server.clone(), acceptor.clone());
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req| server.clone().call(req));
                let h2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                match acceptor {
                    Some(acceptor) => {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let _ = h2.serve_connection(TokioIo::new(tls), service).await;
                    }
                    None => {
                        let _ = h2.serve_connection(TokioIo::new(tcp), service).await;
                    }
                }
            });
        }
    });
    addr
}

/// A TLS server config for `leaf`, offering `alpn`.
fn server_tls(leaf: &common::Leaf, alpn: &[&[u8]]) -> rustls::ServerConfig {
    edgeguard::tls::init_crypto();
    let certs = rustls_pemfile::certs(&mut leaf.cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut leaf.key.as_bytes())
        .unwrap()
        .unwrap();
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(edgeguard::tls::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

fn cfg(targets: &[String], protocol: &str) -> Config {
    let mut cfg = Config::default();
    cfg.ratelimit.enabled = false;
    cfg.upstreams = vec![UpstreamRoute {
        path: "/".into(),
        name: "grpc".into(),
        targets: targets.iter().map(|t| t.as_str().into()).collect(),
        protocol: protocol.into(),
        ..Default::default()
    }];
    cfg
}

/// The edge on a listener that takes h2c, with the health checker running as `main` runs it.
async fn edge(cfg: Config) -> (SocketAddr, watch::Sender<bool>) {
    let state = build_state(Arc::new(cfg)).unwrap();
    let (stop, rx) = watch::channel(false);
    edgeguard::pool::spawn_health_checks(&state, rx.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(
        listener,
        None,
        build_router(state),
        ServeOpts::default(),
        rx,
    ));
    (addr, stop)
}

/// An h2c connection to the edge, as a gRPC client opens one.
async fn client(edge: SocketAddr) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
    let tcp = TcpStream::connect(edge).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(conn);
    send
}

/// Call `method` with `message`; the answer's head and body, to be read frame by frame.
async fn call(
    client: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    edge: SocketAddr,
    method: &str,
    message: &[u8],
) -> Response<Incoming> {
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{edge}{method}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(frame(message)))
        .unwrap();
    client.send_request(req).await.unwrap()
}

/// Read the rest of a gRPC answer: its messages, then its trailers.
async fn finish(body: &mut Incoming) -> (Vec<Vec<u8>>, HeaderMap) {
    let mut messages = Vec::new();
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("the answer stalled")
            .expect("the answer ended without trailers")
            .unwrap();
        match frame.into_data() {
            Ok(data) => messages.push(unframe(&data)),
            Err(frame) => return (messages, frame.into_trailers().unwrap()),
        }
    }
}

#[tokio::test]
async fn a_unary_call_passes_end_to_end_with_its_trailers() {
    let server = Server::new("a");
    let up = listen(server.clone(), None).await;
    let (edge, _stop) = edge(cfg(&[format!("http://{up}")], "http2")).await;
    let mut client = client(edge).await;

    let resp = call(&mut client, edge, "/test.Echo/Unary", b"hello").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/grpc");
    let mut body = resp.into_body();
    let (messages, trailers) = finish(&mut body).await;
    assert_eq!(messages, vec![b"a:hello".to_vec()]);
    assert_eq!(trailers["grpc-status"], "0");
    assert_eq!(trailers["x-served-by"], "a");
    assert_eq!(
        server.te.lock().unwrap().as_slice(),
        [Some("trailers".to_string())],
        "te: trailers is passed on"
    );
}

/// A call's head and its message are two writes, and so are an answer's and its trailers. Nagle's
/// algorithm held the second until the first was acknowledged, up to 40 ms later.
#[tokio::test]
async fn a_call_does_not_wait_for_its_head_to_be_acknowledged() {
    let up = listen(Server::new("a"), None).await;
    let (edge, _stop) = edge(cfg(&[format!("http://{up}")], "http2")).await;
    let mut client = client(edge).await;
    let mut calls = Vec::new();
    for _ in 0..40 {
        let sent = Instant::now();
        let resp = call(&mut client, edge, "/test.Echo/Unary", b"hello").await;
        finish(&mut resp.into_body()).await;
        calls.push(sent.elapsed());
    }
    // Some may be late on a busy machine; Nagle's algorithm delays nearly all.
    let held = calls.iter().filter(|c| c.as_millis() >= 30).count();
    assert!(held < 20, "{held} of 40 calls were held: {calls:?}");
}

#[tokio::test]
async fn a_server_streaming_call_delivers_each_message_as_it_is_sent() {
    let server = Server::new("a");
    let up = listen(server.clone(), None).await;
    let (edge, _stop) = edge(cfg(&[format!("http://{up}")], "http2")).await;
    let mut client = client(edge).await;

    let resp = call(&mut client, edge, "/test.Echo/Stream", b"").await;
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    // The server holds `2` and `3` until the client has `1`: an edge that waited for the whole
    // answer would wait for ever.
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("the first message was held back")
        .unwrap()
        .unwrap();
    assert_eq!(unframe(first.data_ref().unwrap()), b"1");
    server.go.notify_one();
    let (rest, trailers) = finish(&mut body).await;
    assert_eq!(rest.concat(), b"23");
    assert_eq!(trailers["grpc-status"], "0");
}

#[tokio::test]
async fn over_http1_the_server_refuses_the_call() {
    // The same server behind a pool left at HTTP/1.1: an HTTP/2-only server cannot read it. What
    // `protocol = "http2"` is for.
    let up = listen(Server::new("a"), None).await;
    let (edge, _stop) = edge(cfg(&[format!("http://{up}")], "http1")).await;
    let mut client = client(edge).await;
    let resp = call(&mut client, edge, "/test.Echo/Unary", b"hello").await;
    assert_eq!(resp.status(), 502);
}

#[tokio::test]
async fn an_https_target_is_spoken_to_in_h2_by_alpn() {
    let dir = Dir::new();
    let ca = Ca::new("grpc test CA");
    let leaf = ca.server(&["localhost"]);
    let server = Server::new("tls");
    let up = listen(server, Some(server_tls(&leaf, &[b"h2"]))).await;
    let mut cfg = cfg(&[format!("https://localhost:{}", up.port())], "http2");
    cfg.upstream_tls = UpstreamTlsCfg {
        ca_path: dir.write("ca.pem", &ca.pem),
        ..Default::default()
    };
    let (edge, _stop) = edge(cfg).await;
    let mut client = client(edge).await;
    let resp = call(&mut client, edge, "/test.Echo/Unary", b"over tls").await;
    assert_eq!(resp.status(), 200);
    let (messages, trailers) = finish(&mut resp.into_body()).await;
    assert_eq!(messages, vec![b"tls:over tls".to_vec()]);
    assert_eq!(trailers["grpc-status"], "0");
}

#[tokio::test]
async fn an_https_target_that_will_not_agree_to_h2_is_refused() {
    let dir = Dir::new();
    let ca = Ca::new("grpc test CA");
    let leaf = ca.server(&["localhost"]);
    // One offers HTTP/1.1 alone, and the handshake fails; the other takes no ALPN at all, and the
    // handshake ends without a protocol. Neither has said it speaks HTTP/2, so the edge sends no
    // HTTP/2 preface into it, though this one would in fact have answered.
    for alpn in [&[&b"http/1.1"[..]][..], &[]] {
        let up = listen(Server::new("tls"), Some(server_tls(&leaf, alpn))).await;
        let mut cfg = cfg(&[format!("https://localhost:{}", up.port())], "http2");
        cfg.upstream_tls = UpstreamTlsCfg {
            ca_path: dir.write("ca.pem", &ca.pem),
            ..Default::default()
        };
        let (edge, _stop) = edge(cfg).await;
        let mut client = client(edge).await;
        let resp = call(&mut client, edge, "/test.Echo/Unary", b"x").await;
        assert_eq!(resp.status(), 502, "ALPN {alpn:?}");
    }
}

#[tokio::test]
async fn a_grpc_health_check_takes_a_not_serving_target_out_and_back() {
    let a = Server::new("a");
    let b = Server::new("b");
    let (up_a, up_b) = (listen(a.clone(), None).await, listen(b, None).await);
    let mut cfg = cfg(
        &[format!("http://{up_a}"), format!("http://{up_b}")],
        "http2",
    );
    cfg.upstreams[0].health_check = HealthCheckCfg {
        kind: "grpc".into(),
        interval: "50ms".into(),
        timeout: "1s".into(),
        healthy_after: 1,
        unhealthy_after: 1,
        ..Default::default()
    };
    let (edge, _stop) = edge(cfg).await;
    let client = client(edge).await;

    // Priority: `a` takes every call while it is in rotation.
    let served_by = |mut client: hyper::client::conn::http2::SendRequest<Full<Bytes>>| async move {
        let resp = call(&mut client, edge, "/test.Echo/Unary", b"").await;
        let (_, trailers) = finish(&mut resp.into_body()).await;
        trailers["x-served-by"].to_str().unwrap().to_string()
    };
    let until = |want: &'static str,
                 client: hyper::client::conn::http2::SendRequest<Full<Bytes>>| {
        let served_by = &served_by;
        async move {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let got = served_by(client.clone()).await;
                if got == want {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "still served by {got}, not {want}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    assert_eq!(served_by(client.clone()).await, "a");

    a.health.store(2, Ordering::Relaxed); // NOT_SERVING
    until("b", client.clone()).await;
    a.health.store(1, Ordering::Relaxed); // SERVING
    until("a", client.clone()).await;

    // The checks themselves were gRPC calls with `te: trailers`.
    assert!(a
        .te
        .lock()
        .unwrap()
        .iter()
        .all(|te| te.as_deref() == Some("trailers")));
}

#[tokio::test]
async fn a_buffered_answer_keeps_its_trailers() {
    // DLP in `block` mode reads the whole answer before any of it goes out, so a gRPC answer is
    // buffered there: its status still follows it.
    let up = listen(Server::new("a"), None).await;
    let mut cfg = cfg(&[format!("http://{up}")], "http2");
    cfg.llm.dlp.mode = "block".into();
    let (edge, _stop) = edge(cfg).await;
    let mut client = client(edge).await;
    let resp = call(&mut client, edge, "/test.Echo/Unary", b"hello").await;
    assert_eq!(resp.status(), 200);
    let (messages, trailers) = finish(&mut resp.into_body()).await;
    assert_eq!(messages, vec![b"a:hello".to_vec()]);
    assert_eq!(trailers["grpc-status"], "0");
    assert_eq!(trailers["x-served-by"], "a");
}

#[tokio::test]
async fn dlp_never_rewrites_a_grpc_answer() {
    // Redaction rewrites text. A gRPC message is binary behind a length prefix: rewriting a byte
    // not valid UTF-8, or a match, changes its length and breaks every prefix after it, and the
    // tail held back for a match across frames would hold a whole message. So DLP leaves it be.
    let server = Server::new("a");
    let up = listen(server.clone(), None).await;
    let mut cfg = cfg(&[format!("http://{up}")], "http2");
    cfg.llm.dlp.mode = "redact".into();
    cfg.llm.dlp.stream_redact = true;
    let (edge, _stop) = edge(cfg).await;
    let mut client = client(edge).await;

    // 128 bytes: the prefix reads `00 00 00 00 80`; and an address redaction would catch.
    let mut message = vec![0x80, 0xff, 0x00, 0xc3];
    message.extend_from_slice(b" mail bob@example.com ");
    message.resize(128 - 2, 0xfe);
    let resp = call(&mut client, edge, "/test.Echo/Unary", &message).await;
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut raw = Vec::new();
    let trailers = loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("the answer stalled")
            .unwrap()
            .unwrap();
        match frame.into_data() {
            Ok(data) => raw.extend_from_slice(&data),
            Err(frame) => break frame.into_trailers().unwrap(),
        }
    };
    let mut echo = b"a:".to_vec();
    echo.extend_from_slice(&message);
    assert_eq!(raw, frame(&echo), "byte for byte");
    assert_eq!(trailers["grpc-status"], "0");

    // A short message is not held back for the bytes after it.
    let resp = call(&mut client, edge, "/test.Echo/Stream", b"").await;
    let mut body = resp.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("the first message was held back")
        .unwrap()
        .unwrap();
    assert_eq!(unframe(first.data_ref().unwrap()), b"1");
    server.go.notify_one();
    let (rest, _) = finish(&mut body).await;
    assert_eq!(rest.concat(), b"23");
}

#[tokio::test]
async fn an_answer_dlp_withholds_keeps_none_of_its_trailers() {
    let up = listen(Server::new("a"), None).await;
    let mut cfg = cfg(&[format!("http://{up}")], "http2");
    cfg.llm.dlp.mode = "block".into();
    // The answer is what is withheld here, not the request.
    cfg.llm.dlp.scan_request = false;
    let (edge, _stop) = edge(cfg).await;
    let mut client = client(edge).await;
    let resp = call(&mut client, edge, "/test.Echo/Unary", b"bob@example.com").await;
    assert_eq!(resp.status(), 403);
    let mut body = resp.into_body();
    let mut trailers = None;
    while let Some(frame) = body.frame().await {
        if let Ok(t) = frame.unwrap().into_trailers() {
            trailers = Some(t);
        }
    }
    assert_eq!(trailers, None, "x-served-by and grpc-status stay behind");
}

#[tokio::test]
async fn an_http1_client_gets_a_buffered_answers_trailers() {
    // Buffered (DLP `block`), to a client that speaks HTTP/1.1 to the edge: trailers need a
    // chunked body and a `Trailer` header naming them, or hyper drops them.
    let up = listen(Server::new("a"), None).await;
    let mut cfg = cfg(&[format!("http://{up}")], "http2");
    cfg.llm.dlp.mode = "block".into();
    let (edge, _stop) = edge(cfg).await;
    let tcp = TcpStream::connect(edge).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .method("POST")
        .uri("/test.Echo/Unary")
        .header("host", edge.to_string())
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(frame(b"hello")))
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["transfer-encoding"], "chunked");
    let named = resp.headers()["trailer"].to_str().unwrap().to_string();
    assert!(named.contains("grpc-status"), "{named}");
    let (messages, trailers) = finish(&mut resp.into_body()).await;
    assert_eq!(messages, vec![b"a:hello".to_vec()]);
    assert_eq!(trailers["grpc-status"], "0");
    assert_eq!(trailers["x-served-by"], "a");
}

#[tokio::test]
async fn a_websocket_on_an_http2_pool_still_upgrades_over_http1() {
    // axum's server speaks HTTP/1.1 and h2c both, as most do. HTTP/2 has no `Upgrade`, so the
    // handshake goes in HTTP/1.1 whatever the pool's protocol.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = axum::Router::new().fallback(|req: Request<axum::body::Body>| async move {
        let mut resp = Response::new(axum::body::Body::empty());
        if req.headers().contains_key("upgrade") {
            *resp.status_mut() = axum::http::StatusCode::SWITCHING_PROTOCOLS;
            resp.headers_mut()
                .insert("connection", HeaderValue::from_static("upgrade"));
            resp.headers_mut()
                .insert("upgrade", HeaderValue::from_static("echo"));
        }
        resp
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut cfg = cfg(&[format!("http://{up}")], "http2");
    cfg.validation.websocket_passthrough = true;
    let (edge, _stop) = edge(cfg).await;

    let mut tcp = TcpStream::connect(edge).await.unwrap();
    tcp.write_all(
        b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = vec![0; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut head))
        .await
        .unwrap()
        .unwrap();
    let head = String::from_utf8_lossy(&head[..n]);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
}
