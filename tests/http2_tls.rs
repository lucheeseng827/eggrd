//! C1: HTTP/2 over TLS. The listener offers `h2` then `http/1.1` in ALPN, and serves whichever the
//! client picks: an h2 client gets HTTP/2 end to end (its cookies joined for the HTTP/1.1
//! upstream, its `:authority` as the request's host), a WebSocket still upgrades over HTTP/1.1,
//! and `tls.http2 = false` keeps every client on HTTP/1.1.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, HeaderValue, Request, Response, StatusCode, Version};
use axum::routing::any;
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use common::{Ca, Dir};
use edgeguard::config::Config;
use edgeguard::serve::{serve, ServeOpts};
use edgeguard::{build_router, build_state};

type Seen = Arc<Mutex<Vec<Map<String, Value>>>>;

/// An upstream recording each request's headers; an upgrade request gets a `101`.
async fn recorder() -> (SocketAddr, Seen) {
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    let app = Router::new().fallback(any(move |req: Request<Body>| {
        let record = Arc::clone(&record);
        async move {
            let mut headers = Map::new();
            for name in req.headers().keys() {
                let values: Vec<Value> = req
                    .headers()
                    .get_all(name)
                    .iter()
                    .map(|v| json!(String::from_utf8_lossy(v.as_bytes())))
                    .collect();
                headers.insert(name.to_string(), Value::Array(values));
            }
            record.lock().unwrap().push(headers);
            let mut resp = Response::new(Body::from("app"));
            if req.headers().contains_key(header::UPGRADE) {
                *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                resp.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                resp.headers_mut()
                    .insert(header::UPGRADE, HeaderValue::from_static("echo"));
            }
            resp
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, seen)
}

struct Edge {
    addr: SocketAddr,
    ca: Ca,
    seen: Seen,
    _dir: Dir,
    _stop: watch::Sender<bool>,
}

/// The proxy on a TLS listener built as `main` builds it, with `tls.http2 = http2`.
async fn edge(http2: bool) -> Edge {
    edgeguard::tls::init_crypto();
    let dir = Dir::new();
    let ca = Ca::new("server CA");
    let (cert, key) = dir.pair("server", &ca.server(&["localhost"]));
    let (up, seen) = recorder().await;
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{up}");
    cfg.auth.mode = "none".into();
    cfg.ratelimit.enabled = false;
    cfg.validation.websocket_passthrough = true;
    cfg.tls.enabled = true;
    let store =
        edgeguard::certstore::CertStore::load(&cert, &key, edgeguard::certstore::CertSource::File)
            .unwrap();
    let tls = edgeguard::tls::server_config_with_alpn(store, None, http2).unwrap();
    let app = build_router(build_state(Arc::new(cfg)).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(serve(listener, Some(tls), app, ServeOpts::default(), rx));
    Edge {
        addr,
        ca,
        seen,
        _dir: dir,
        _stop: stop,
    }
}

/// A TLS connection to the edge offering `alpn`; the protocol it settled on.
async fn connect(
    edge: &Edge,
    alpn: &[&[u8]],
) -> (tokio_rustls::client::TlsStream<TcpStream>, Option<Vec<u8>>) {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut edge.ca.pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(edgeguard::tls::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TcpStream::connect(edge.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let protocol = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    (tls, protocol)
}

fn last(seen: &Seen) -> Map<String, Value> {
    seen.lock().unwrap().last().cloned().unwrap()
}

#[tokio::test]
async fn a_browser_like_client_gets_http2_with_its_cookies_joined() {
    let edge = edge(true).await;
    let (tls, protocol) = connect(&edge, &[b"h2", b"http/1.1"]).await;
    assert_eq!(protocol.as_deref(), Some(&b"h2"[..]), "h2 negotiated");

    let (mut send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tls),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    // Over HTTP/2 a client may send each cookie as its own field (RFC 9113 §8.2.3).
    let req = Request::get("https://localhost/page")
        .header("cookie", "session=abc")
        .header("cookie", "theme=dark")
        .body(Body::empty())
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.version(), Version::HTTP_2);
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "app");

    let h = last(&edge.seen);
    assert_eq!(
        h["cookie"],
        json!(["session=abc; theme=dark"]),
        "joined for HTTP/1.1"
    );
    assert_eq!(
        h["x-forwarded-host"],
        json!(["localhost"]),
        ":authority is the host"
    );
    assert_eq!(h["x-forwarded-proto"], json!(["https"]));
}

#[tokio::test]
async fn a_websocket_upgrades_over_an_http1_connection() {
    let edge = edge(true).await;
    // What a browser opens for a WebSocket when the server has no extended CONNECT.
    let (mut tls, protocol) = connect(&edge, &[b"http/1.1"]).await;
    assert_eq!(protocol.as_deref(), Some(&b"http/1.1"[..]));
    tls.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = [0u8; 12];
    tls.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 101");
}

#[tokio::test]
async fn with_http2_off_every_client_stays_on_http1() {
    let edge = edge(false).await;
    let (mut tls, protocol) = connect(&edge, &[b"h2", b"http/1.1"]).await;
    assert_eq!(protocol.as_deref(), Some(&b"http/1.1"[..]));
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    tls.read_to_end(&mut out).await.unwrap();
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&out)
    );
}

#[test]
fn the_listener_offers_h2_first_unless_told_not_to() {
    assert_eq!(
        edgeguard::tls::alpn_protocols(true),
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert_eq!(
        edgeguard::tls::alpn_protocols(false),
        [b"http/1.1".to_vec()]
    );
    assert!(Config::default().tls.http2, "on by default");
}
