//! E4 (experimental): an app that takes no inbound connections, published through a connector that
//! dials out to the edge over mTLS. Through the real pipeline: the edge's connect listener, a
//! connector (`edgeguard connect`'s code) and an app, all on loopback, with the app reachable only
//! by the connector. The connector's certificate is checked, and the tunnel comes back after the
//! connector is killed, and after the edge drops it.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::HeaderMap;
use axum::routing::any;
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use common::{uri, Ca, Dir, Leaf};
use edgeguard::config::{Config, ConnectCfg, ConnectorCfg, HealthCheckCfg, UpstreamRoute};
use edgeguard::connect::{Connector, ConnectorOpts, Listener, Settings};
use edgeguard::{build_router, build_runtime, build_state};

const ORDERS: &str = "spiffe://example.org/connector/orders";

/// An app that says who it is and what it got.
async fn app(name: &'static str) -> String {
    let app =
        Router::new().fallback(any(
            move |method: axum::http::Method,
                  uri: axum::http::Uri,
                  headers: HeaderMap,
                  body: Bytes| async move {
                let xff = headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                format!("{name} {method} {uri} xff={xff} len={}", body.len())
            },
        ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).tcp_nodelay(true).await.unwrap() });
    format!("http://{addr}")
}

struct Pki {
    dir: Dir,
    ca: String,
    edge_cert: String,
    edge_key: String,
}

impl Pki {
    fn new(ca: &Ca) -> Pki {
        let dir = Dir::new();
        let edge = ca.server(&["edge.test"]);
        Pki {
            ca: dir.write("ca.pem", &ca.pem),
            edge_cert: dir.write("edge.pem", &edge.cert),
            edge_key: dir.write("edge.key", &edge.key),
            dir,
        }
    }

    /// The options of a connector presenting `leaf` and trusting the CA at `ca`.
    fn connector(&self, edge: SocketAddr, leaf: &Leaf, ca: &str, upstream: &str) -> ConnectorOpts {
        let name = uuid::Uuid::new_v4().simple().to_string();
        ConnectorOpts {
            edge: edge.to_string(),
            server_name: Some("edge.test".into()),
            upstream: upstream.into(),
            cert_path: self.dir.write(&format!("{name}.pem"), &leaf.cert),
            key_path: self.dir.write(&format!("{name}.key"), &leaf.key),
            ca_path: ca.to_string(),
        }
    }
}

fn connect_cfg(pki: &Pki) -> ConnectCfg {
    ConnectCfg {
        enabled: true,
        listen: "127.0.0.1:0".into(),
        cert_path: pki.edge_cert.clone(),
        key_path: pki.edge_key.clone(),
        ca_path: pki.ca.clone(),
        connectors: vec![ConnectorCfg {
            name: "orders".into(),
            allowed: vec![ORDERS.into()],
        }],
    }
}

struct Edge {
    public: SocketAddr,
    connect: SocketAddr,
    state: edgeguard::proxy::AppState,
    listener: JoinHandle<()>,
    pki_listen: ConnectCfg,
}

async fn edge(cfg: Config, pki: &Pki) -> Edge {
    edge_with(cfg, pki, |_| {}).await
}

/// [`edge`], with the connect listener's settings changed by `tune` first.
async fn edge_with(mut cfg: Config, pki: &Pki, tune: impl FnOnce(&mut Settings)) -> Edge {
    cfg.ratelimit.enabled = false;
    cfg.connect = connect_cfg(pki);
    let state = build_state(Arc::new(cfg.clone())).unwrap();
    let mut settings = Settings::from_cfg(&cfg.connect).unwrap().unwrap();
    tune(&mut settings);
    let listener = Listener::bind(settings).await.unwrap();
    let connect = listener.local_addr().unwrap();
    let (_tx, rx) = watch::channel(false);
    std::mem::forget(_tx);
    let task = tokio::spawn(listener.run(Arc::clone(&state.connectors), rx));
    let router = build_router(state.clone());
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = tcp.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            tcp,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .tcp_nodelay(true)
        .await
        .unwrap()
    });
    Edge {
        public,
        connect,
        state,
        listener: task,
        pki_listen: ConnectCfg {
            listen: connect.to_string(),
            ..cfg.connect
        },
    }
}

/// A connector, running until the handle is aborted: a kill.
fn connector(opts: &ConnectorOpts) -> JoinHandle<()> {
    let connector = Connector::new(opts).unwrap();
    tokio::spawn(async move {
        let (_tx, rx) = watch::channel(false);
        connector.run(rx).await;
    })
}

impl Edge {
    async fn get(&self, path: &str) -> (u16, String) {
        let resp = reqwest::get(format!("http://{}{path}", self.public))
            .await
            .unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    }

    async fn ready(&self) -> u16 {
        reqwest::get(format!("http://{}/__edgeguard/ready", self.public))
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// Wait up to `secs` for `/ready` to answer `want`.
    async fn until_ready(&self, want: u16, secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while self.ready().await != want {
            assert!(Instant::now() < deadline, "/ready never answered {want}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn single(upstream: &str) -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = upstream.into();
    cfg
}

#[tokio::test]
async fn a_private_app_is_served_through_its_connector_and_again_after_a_kill() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let app = app("orders").await;
    let edge = edge(single("connector://orders"), &pki).await;
    // Nothing connected yet: not ready, and nothing to send to.
    assert_eq!(edge.ready().await, 503);
    assert_eq!(edge.get("/orders").await.0, 502);

    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 1);
    let opts = pki.connector(edge.connect, &leaf, &pki.ca, &app);
    let first = connector(&opts);
    edge.until_ready(200, 5).await;
    let (status, body) = edge.get("/orders?id=7").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, "orders GET /orders?id=7 xff=127.0.0.1 len=0");
    // A body streams through, both ways.
    let resp = edgeguard::tls::reqwest_client()
        .post(format!("http://{}/upload", edge.public))
        .body(vec![b'x'; 1 << 20])
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.text().await.unwrap(),
        "orders POST /upload xff=127.0.0.1 len=1048576"
    );
    // Many at once, over the one connection.
    let many: Vec<_> = (0..50)
        .map(|i| {
            let url = format!("http://{}/n/{i}", edge.public);
            tokio::spawn(async move { reqwest::get(url).await.unwrap().status().as_u16() })
        })
        .collect();
    for r in many {
        assert_eq!(r.await.unwrap(), 200);
    }

    // Killed: the edge notices the connection close, and stops sending.
    first.abort();
    edge.until_ready(503, 5).await;
    assert_eq!(edge.get("/orders").await.0, 502);

    // Started again: served again.
    let _second = connector(&opts);
    edge.until_ready(200, 5).await;
    assert_eq!(
        edge.get("/orders").await,
        (200, "orders GET /orders xff=127.0.0.1 len=0".into())
    );
}

#[tokio::test]
async fn the_connector_dials_again_when_the_edge_drops_it() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let app = app("orders").await;
    let edge = edge(single("connector://orders"), &pki).await;
    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 2);
    let _connector = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &app));
    edge.until_ready(200, 5).await;

    // The edge's listener goes, and its connections with it; then it comes back on the same port.
    edge.listener.abort();
    edge.until_ready(503, 5).await;
    let back = Listener::bind(Settings::from_cfg(&edge.pki_listen).unwrap().unwrap())
        .await
        .unwrap();
    let (_tx, rx) = watch::channel(false);
    tokio::spawn(back.run(Arc::clone(&edge.state.connectors), rx));
    // Within the connector's backoff (1 s, then 2 s while the port was closed).
    edge.until_ready(200, 10).await;
    assert_eq!(edge.get("/").await.0, 200);
}

/// A TCP relay to `to` whose open connections can be cut, as a network fault cuts them.
struct Relay {
    addr: SocketAddr,
    open: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Relay {
    async fn to(to: SocketAddr) -> Relay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let open = Arc::new(std::sync::Mutex::new(Vec::new()));
        let conns = Arc::clone(&open);
        tokio::spawn(async move {
            loop {
                let (mut from, _) = listener.accept().await.unwrap();
                let conn = tokio::spawn(async move {
                    let mut to = tokio::net::TcpStream::connect(to).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                });
                conns.lock().unwrap().push(conn.abort_handle());
            }
        });
        Relay { addr, open }
    }

    fn cut(&self) {
        for conn in self.open.lock().unwrap().drain(..) {
            conn.abort();
        }
    }
}

/// A request's head and its body are two writes, and so is each piece of a streamed answer. Nagle's
/// algorithm held the second until the first was acknowledged, up to 40 ms later.
#[tokio::test]
async fn nothing_waits_in_the_tunnel_for_what_went_before_it_to_be_acknowledged() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let edge = edge(streaming("connector://orders"), &pki).await;
    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 2);
    let _connector = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &slow_app().await));
    edge.until_ready(200, 5).await;

    let client = edgeguard::tls::reqwest_client();
    let url = |path: &str| format!("http://{}{path}", edge.public);
    let (mut posts, mut waits) = (Vec::new(), Vec::new());
    for _ in 0..40 {
        let sent = Instant::now();
        let post = client.post(url("/")).body("a body").send().await.unwrap();
        assert_eq!(post.text().await.unwrap(), "quick");
        posts.push(sent.elapsed());
    }
    for _ in 0..20 {
        let mut ticks = client.get(url("/ticks")).send().await.unwrap();
        let mut longest = Duration::ZERO;
        let mut last = Instant::now();
        while ticks.chunk().await.unwrap().is_some() {
            longest = longest.max(last.elapsed());
            last = Instant::now();
        }
        waits.push(longest);
    }
    // Some may be late on a busy machine. Nagle's algorithm delays half the requests or more, and
    // every answer.
    let held = |t: &[Duration]| t.iter().filter(|t| t.as_millis() >= 30).count();
    assert!(held(&posts) < 10, "requests with a body: {posts:?}");
    assert!(held(&waits) < 10, "longest waits in an answer: {waits:?}");
}

/// A resumed TLS session brings back the certificate of the handshake it resumes without checking
/// it again, so a connector whose certificate has expired since must not be able to resume.
#[tokio::test]
async fn a_connector_does_not_come_back_on_an_expired_certificate_by_resuming_its_session() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let app = app("orders").await;
    let edge = edge(single("connector://orders"), &pki).await;
    let relay = Relay::to(edge.connect).await;
    // Good for longer than the waits below add up to.
    let (leaf, gone) = ca.client_for_secs(vec![uri(ORDERS)], "orders", 11);
    let _connector = connector(&pki.connector(relay.addr, &leaf, &pki.ca, &app));
    edge.until_ready(200, 5).await;
    // One request, so the session tickets that follow the handshake have been read. And the link
    // drops once while the certificate is good: the connector is back within its backoff.
    assert_eq!(edge.get("/").await.0, 200);
    relay.cut();
    edge.until_ready(503, 2).await;
    edge.until_ready(200, 3).await;
    assert_eq!(edge.get("/").await.0, 200);

    // It drops again after the expiry: every dial for the next 4 s is refused.
    tokio::time::sleep_until(gone.into()).await;
    relay.cut();
    edge.until_ready(503, 2).await;
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        assert_eq!(edge.ready().await, 503, "an expired connector is back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// [`single`], passing answers on as they arrive.
fn streaming(upstream: &str) -> Config {
    let mut cfg = single(upstream);
    cfg.validation.stream_responses = true;
    cfg
}

/// An app whose answers take time: `/late` waits 8 s and then answers, `/slow` answers at once and
/// ends its body 8 s later, `/endless` never ends its body, `/ticks` sends 10 pieces 5 ms apart.
async fn slow_app() -> String {
    async fn body(chunks: Option<u32>, every: u64) -> axum::response::Response {
        let (mut tx, body) = http_body_util::channel::Channel::<Bytes>::new(1);
        tokio::spawn(async move {
            let mut sent = 0;
            while chunks.is_none_or(|n| sent < n) {
                if tx.send_data(Bytes::from_static(b"tick ")).await.is_err() {
                    return;
                }
                sent += 1;
                tokio::time::sleep(Duration::from_millis(every)).await;
            }
        });
        axum::response::Response::new(axum::body::Body::new(body))
    }
    let app = Router::new()
        .route(
            "/late",
            any(|| async {
                tokio::time::sleep(Duration::from_secs(8)).await;
                "late"
            }),
        )
        .route("/slow", any(|| body(Some(16), 500)))
        .route("/endless", any(|| body(None, 500)))
        .route("/ticks", any(|| body(Some(10), 5)))
        .fallback(any(|| async { "quick" }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).tcp_nodelay(true).await.unwrap() });
    format!("http://{addr}")
}

/// The handshake checks a certificate once, and a tunnel lasts for days. When the certificate
/// expires the edge stops using the tunnel, lets what is in flight finish, and closes it; the
/// connector is back when it has a certificate that is good.
#[tokio::test]
async fn a_tunnel_ends_when_its_certificate_expires_and_requests_in_flight_finish() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let app = slow_app().await;
    let edge = edge_with(streaming("connector://orders"), &pki, |s| {
        s.recheck_every = Duration::from_millis(200);
    })
    .await;
    let (leaf, gone) = ca.client_for_secs(vec![uri(ORDERS)], "orders", 6);
    let expiring = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &app));
    edge.until_ready(200, 5).await;
    // Checked again several times while it is good, and still up.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(edge.get("/").await, (200, "quick".into()));

    // Two in flight over the expiry: one still waiting for its answer, one part way through it.
    let (late, slow) = tokio::join!(
        async {
            let answer = edge.get("/late").await;
            assert!(Instant::now() > gone, "answered after the expiry");
            answer
        },
        async {
            let slow = tokio::spawn({
                let url = format!("http://{}/slow", edge.public);
                async move { reqwest::get(url).await.unwrap().text().await }
            });
            // Out of use at the next check after the expiry, with those two still going.
            tokio::time::sleep_until(gone.into()).await;
            edge.until_ready(503, 1).await;
            assert_eq!(edge.get("/").await.0, 502);
            assert!(!slow.is_finished(), "the tunnel is still draining");
            slow.await.unwrap()
        }
    );
    assert_eq!(late, (200, "late".into()));
    assert_eq!(slow.expect("the whole body"), "tick ".repeat(16));

    // The connector dials again, with a certificate the handshake refuses.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(edge.ready().await, 503);
    expiring.abort();
    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 9);
    let _renewed = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &app));
    edge.until_ready(200, 5).await;
    assert_eq!(edge.get("/").await, (200, "quick".into()));
}

/// A stream with no end does not hold an expired certificate's tunnel open: it is cut.
#[tokio::test]
async fn a_request_that_does_not_end_is_cut_from_an_expired_tunnel() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let app = slow_app().await;
    let edge = edge_with(streaming("connector://orders"), &pki, |s| {
        s.recheck_every = Duration::from_millis(200);
        s.expired_grace = Duration::from_secs(3);
    })
    .await;
    let (leaf, gone) = ca.client_for_secs(vec![uri(ORDERS)], "orders", 5);
    let _connector = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &app));
    edge.until_ready(200, 5).await;
    let endless = reqwest::get(format!("http://{}/endless", edge.public))
        .await
        .unwrap();
    assert_eq!(endless.status(), 200);
    let cut = tokio::time::timeout(Duration::from_secs(10), endless.bytes()).await;
    assert!(
        cut.expect("the stream was cut").is_err(),
        "cut, not ended as if it were whole"
    );
    // Without its grace it would have been cut at the first check after `gone`, or before that.
    assert!(
        Instant::now() > gone + Duration::from_secs(1),
        "cut before its grace was over"
    );
}

#[tokio::test]
async fn a_connector_the_ca_did_not_issue_or_no_connector_allows_is_refused() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let other = Ca::new("other-ca");
    let other_ca = pki.dir.write("other-ca.pem", &other.pem);
    let app = app("orders").await;
    let edge = edge(single("connector://orders"), &pki).await;

    let cases = [
        // Another CA's certificate, with orders's name: refused in the handshake.
        (
            other.client_with(vec![uri(ORDERS)], "orders", 3),
            pki.ca.clone(),
        ),
        // This CA's, but a name no connector allows.
        (
            ca.client_with(
                vec![uri("spiffe://example.org/connector/intruder")],
                "intruder",
                4,
            ),
            pki.ca.clone(),
        ),
        // The right certificate, but the connector does not trust the edge's CA: it refuses the edge.
        (
            ca.client_with(vec![uri(ORDERS)], "orders", 5),
            other_ca.clone(),
        ),
    ];
    for (leaf, trust) in cases {
        let c = connector(&pki.connector(edge.connect, &leaf, &trust, &app));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(edge.ready().await, 503);
        assert!(!edge.state.connectors.connected("orders"));
        c.abort();
    }

    // And the right one gets in.
    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 6);
    let _c = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &app));
    edge.until_ready(200, 5).await;
}

#[tokio::test]
async fn a_pool_falls_back_to_its_next_target_while_the_connector_is_away() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let (private, backup) = (app("private").await, app("backup").await);
    // The default eject_for (30 s): the connector is not waited out, it is taken back.
    let cfg = Config {
        upstreams: vec![UpstreamRoute {
            path: "/".into(),
            name: "app".into(),
            balance: "priority".into(),
            targets: vec!["connector://orders".into(), backup.as_str().into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let edge = edge(cfg, &pki).await;
    let (status, body) = edge.get("/x").await;
    assert_eq!(
        (status, body.split(' ').next()),
        (200, Some("backup")),
        "{body}"
    );

    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 7);
    let _c = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &private));
    until_connected(&edge).await;
    // The first request after it connects goes down the tunnel.
    let (status, body) = edge.get("/x").await;
    assert_eq!(
        (status, body.split(' ').next()),
        (200, Some("private")),
        "{body}"
    );
}

/// Every target out: the pool is not ready, so no request would come to find the connector back.
/// Readiness itself takes it back.
#[tokio::test]
async fn a_pool_with_every_target_out_is_ready_again_when_its_connector_connects() {
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let private = app("private").await;
    // Bound and not listening, for the whole test: connections are refused, and no other test's
    // server can be given the port.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let refused = format!("http://{}", closed.local_addr().unwrap());
    let cfg = Config {
        upstreams: vec![UpstreamRoute {
            path: "/".into(),
            name: "app".into(),
            balance: "priority".into(),
            targets: vec!["connector://orders".into(), refused.into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let edge = edge(cfg, &pki).await;
    assert_eq!(edge.get("/x").await.0, 502);
    assert_eq!(edge.ready().await, 503, "both targets ejected");

    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 8);
    let _c = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &private));
    until_connected(&edge).await;
    assert_eq!(edge.ready().await, 200);
    // Shown back in rotation too, and only the connector: the refused target stays out.
    let (_, upstreams) = edge.get("/__edgeguard/upstreams").await;
    let upstreams: serde_json::Value = serde_json::from_str(&upstreams).unwrap();
    let route = upstreams["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["route"] == "app")
        .unwrap();
    let targets = &route["targets"];
    assert_eq!(targets[0]["in_rotation"], true, "{upstreams}");
    assert_eq!(targets[1]["in_rotation"], false, "{upstreams}");
    let (status, body) = edge.get("/x").await;
    assert_eq!(
        (status, body.split(' ').next()),
        (200, Some("private")),
        "{body}"
    );
}

async fn until_connected(edge: &Edge) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !edge.state.connectors.connected("orders") {
        assert!(Instant::now() < deadline, "never connected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[test]
fn a_connector_target_needs_the_connector_and_no_health_check() {
    let pki = Pki::new(&Ca::new("connect-ca"));
    let refused = |cfg: Config, why: &str| {
        let err = build_runtime(Arc::new(cfg)).err().expect(why);
        assert!(format!("{err:#}").contains(why), "{err:#}");
    };
    // [connect] off.
    refused(single("connector://orders"), "[connect] is not enabled");
    // No connector of that name.
    let mut cfg = single("connector://reports");
    cfg.connect = connect_cfg(&pki);
    refused(cfg, "no connector named \"reports\"");
    // A connector name that is not one.
    let mut cfg = single("connector://Orders:8080");
    cfg.connect = connect_cfg(&pki);
    refused(cfg, "connector://<name>");
    // A health check would ask a path of something that has none.
    let cfg = Config {
        connect: connect_cfg(&pki),
        upstreams: vec![UpstreamRoute {
            path: "/".into(),
            targets: vec!["connector://orders".into(), "http://127.0.0.1:1".into()],
            health_check: HealthCheckCfg {
                path: "/healthz".into(),
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    };
    refused(cfg, "which 0.8 does not check");
    // And the good one builds.
    let mut cfg = single("connector://orders");
    cfg.connect = connect_cfg(&pki);
    assert!(build_runtime(Arc::new(cfg)).is_ok());
}

/// Anyone who reaches the connect port can start a TLS handshake and never finish it. Past
/// `MAX_HANDSHAKES` of those, a new connection is closed at once; a connector still gets in once
/// they time out.
#[tokio::test]
async fn handshakes_that_never_finish_are_bounded() {
    use tokio::io::AsyncReadExt;
    let ca = Ca::new("connect-ca");
    let pki = Pki::new(&ca);
    let edge = edge(single("connector://orders"), &pki).await;
    let mut idle = Vec::new();
    for _ in 0..edgeguard::connect::MAX_HANDSHAKES {
        idle.push(tokio::net::TcpStream::connect(edge.connect).await.unwrap());
    }
    // Let the listener take them all.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut extra = tokio::net::TcpStream::connect(edge.connect).await.unwrap();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut byte)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "the connection past the cap is closed at once, not held: {read:?}"
    );
    // One of the held ones is still open, waiting on its handshake.
    let held = tokio::time::timeout(Duration::from_millis(300), idle[0].read(&mut byte)).await;
    assert!(held.is_err(), "a held handshake is still waiting: {held:?}");
    drop(idle);
    // With them gone, a connector gets in.
    let app = app("orders").await;
    let leaf = ca.client_with(vec![uri(ORDERS)], "orders", 8);
    let _c = connector(&pki.connector(edge.connect, &leaf, &pki.ca, &app));
    edge.until_ready(200, 5).await;
}
