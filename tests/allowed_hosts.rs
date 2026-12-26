//! `server.allowed_hosts`, through the real pipeline on a plain listener (HTTP/1.x and HTTP/2 with
//! prior knowledge): a name this edge does not serve is `421 Misdirected Request` before the WAF
//! or the upstream sees it, whichever protocol carries the name, and the ops endpoints are not
//! held to it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use axum::Router;
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use edgeguard::config::Config;
use edgeguard::serve::{serve, ServeOpts};
use edgeguard::{build_admin_router, build_public_router, build_router, build_state};

/// Counts the requests that reach it.
async fn upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let app = Router::new().fallback(move || {
        let hits = Arc::clone(&hits);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            "app"
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn config(hits: Arc<AtomicUsize>, extra: &str) -> Config {
    let up = upstream(hits).await;
    toml::from_str(&format!(
        r#"
[server]
upstream = "http://{up}"
allowed_hosts = ["app.example.com", "*.example.org", "203.0.113.9", "2001:db8::1"]
[auth]
mode = "none"
[ratelimit]
enabled = false
[waf]
mode = "report"
inspect_headers = true
# Matches every request the WAF reads, so its count is the requests past the host check.
[[waf.rules]]
id = "every-request"
target = "headers"
pattern = '(?mi)^host:'
{extra}
"#
    ))
    .unwrap()
}

async fn listen(router: Router) -> (SocketAddr, watch::Sender<bool>) {
    let opts = ServeOpts::from_cfg(&Config::default().server).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(serve(listener, None, router, opts, rx));
    (addr, stop)
}

/// One raw HTTP/1.x request, `head` being everything up to the blank line.
async fn h1(addr: SocketAddr, head: &str) -> u16 {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("{head}Connection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    text.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// One HTTP/2 prior-knowledge request: `uri`'s authority is `:authority`.
async fn h2(addr: SocketAddr, uri: &str) -> u16 {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let resp = send
        .send_request(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let _ = resp.into_body().collect().await;
    status
}

async fn metrics(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /__edgeguard/metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn only_the_listed_names_reach_the_app() {
    let hits = Arc::new(AtomicUsize::new(0));
    let cfg = config(Arc::clone(&hits), "").await;
    let (edge, _stop) = listen(build_router(build_state(Arc::new(cfg)).unwrap())).await;

    for host in [
        "app.example.com",
        "APP.example.com.:443",
        "a.example.org",
        "203.0.113.9:8080",
        "[2001:db8::1]",
    ] {
        let head = format!("GET / HTTP/1.1\r\nHost: {host}\r\n");
        assert_eq!(h1(edge, &head).await, 200, "{host}");
    }
    let served = hits.load(Ordering::SeqCst);
    assert_eq!(served, 5);

    for host in [
        "203.0.113.10",
        "evil.example",
        "example.org",
        "a.b.example.org",
        "app.example.com.evil",
        "app.example.com:notaport",
    ] {
        let head = format!("GET / HTTP/1.1\r\nHost: {host}\r\n");
        assert_eq!(h1(edge, &head).await, 421, "{host}");
    }
    // HTTP/1.0 may leave Host out; with a list there is no name to serve.
    assert_eq!(h1(edge, "GET / HTTP/1.0\r\n").await, 421);
    // An absolute-form target is the request's host: unlisted, with no Host, it is refused;
    // with a listed Host that disagrees, the hosts differ and it is refused as ambiguous.
    assert_eq!(
        h1(
            edge,
            "GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n"
        )
        .await,
        421
    );
    assert_eq!(
        h1(
            edge,
            "GET http://evil.example/ HTTP/1.1\r\nHost: app.example.com\r\n"
        )
        .await,
        400
    );
    // HTTP/2 sends no Host: its `:authority` is checked the same way.
    assert_eq!(h2(edge, "http://evil.example/").await, 421);
    assert_eq!(h2(edge, "http://app.example.com/").await, 200);

    assert_eq!(
        hits.load(Ordering::SeqCst),
        served + 1,
        "only the listed HTTP/2 request reached the app"
    );
    let text = metrics(edge).await;
    assert!(
        text.contains("edgeguard_requests_total{outcome=\"misdirected\"} 9"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "edgeguard_waf_hits_total{{rule=\"custom\"}} {}",
            served + 1
        )),
        "the WAF read only the listed requests: {text}"
    );
}

#[tokio::test]
async fn the_ops_endpoints_answer_any_host() {
    // Load balancer, kubelet and Docker probes send an IP, or nothing, as Host.
    let cfg = Arc::new(config(Arc::default(), "").await);
    let (single, _a) = listen(build_router(build_state(Arc::clone(&cfg)).unwrap())).await;
    let (admin, _b) = listen(build_admin_router(build_state(Arc::clone(&cfg)).unwrap())).await;
    let (public, _c) = listen(build_public_router(build_state(cfg).unwrap())).await;
    for (addr, want, listener) in [(single, 200, "single-port"), (admin, 200, "admin")] {
        for head in [
            "GET /__edgeguard/health HTTP/1.1\r\nHost: 10.0.0.7:8080\r\n",
            "GET /__edgeguard/ready HTTP/1.1\r\nHost: 10.0.0.7\r\n",
            "GET /__edgeguard/health HTTP/1.0\r\n",
        ] {
            assert_eq!(h1(addr, head).await, want, "{listener}: {head:?}");
        }
    }
    // A proxied request on the public listener is held to the list.
    assert_eq!(
        h1(public, "GET / HTTP/1.1\r\nHost: 10.0.0.7\r\n").await,
        421
    );
    assert_eq!(
        h1(public, "GET / HTTP/1.1\r\nHost: app.example.com\r\n").await,
        200
    );
}

#[test]
fn an_entry_that_is_not_a_host_stops_the_edge_from_starting() {
    let mut cfg = Config::default();
    cfg.server.allowed_hosts = vec!["https://app.example.com".into()];
    let err = build_state(Arc::new(cfg)).err().expect("refused");
    assert!(format!("{err:#}").contains("drop the scheme"), "{err:#}");
}
