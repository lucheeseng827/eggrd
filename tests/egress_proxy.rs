//! Egress mode (`[egress]`, I1): `CONNECT` through the real listener (`serve::serve` with
//! `egress::router`), to a local origin named through a stub resolver, so nothing here needs DNS
//! or the internet. A listed name tunnels; the cloud metadata address, a private address, an
//! unlisted port, a name that resolves to a private address and an unlisted name are each refused
//! with their reason, at once. The public listener answers `CONNECT` as it did before.

mod egress_support;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use edgeguard::config::Config;
use edgeguard::serve::{serve, ServeOpts};
use edgeguard::{build_router, build_state};
use egress_support::{cidr, host, proxy_with, Proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// A TCP origin that echoes what it gets. Its port.
async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// The egress listener for `cfg` (enabled here), with `origin.test` at 127.0.0.1,
/// `private.test` at 10.0.0.5 and `mixed.test` at a public and a private address, all found by
/// their absolute names only (the shared stub, without its `*.` wildcard). `first.test.` is
/// 127.0.0.1 but `first.test` a private address (the absolute answer must win); `hosts.test`
/// exists only as given, at 127.0.0.1 (an `/etc/hosts` entry); `inside.test` only as given, at
/// 10.0.0.9 (a search domain's answer inside).
async fn proxy(f: impl FnOnce(&mut Config)) -> Proxy {
    let names: HashMap<String, Vec<SocketAddr>> = HashMap::from([
        ("origin.test.".into(), vec!["127.0.0.1:0".parse().unwrap()]),
        ("private.test.".into(), vec!["10.0.0.5:0".parse().unwrap()]),
        ("first.test.".into(), vec!["127.0.0.1:0".parse().unwrap()]),
        ("first.test".into(), vec!["10.0.0.8:0".parse().unwrap()]),
        ("hosts.test".into(), vec!["127.0.0.1:0".parse().unwrap()]),
        ("inside.test".into(), vec!["10.0.0.9:0".parse().unwrap()]),
        (
            "mixed.test.".into(),
            vec![
                "93.184.215.14:0".parse().unwrap(),
                "10.0.0.5:0".parse().unwrap(),
            ],
        ),
    ]);
    proxy_with(names, f).await
}

/// An answer's status line and headers, read up to the blank line; the stream is left at the
/// first byte after it.
struct Head {
    status: u16,
    headers: Vec<(String, String)>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_head(s: &mut TcpStream) -> Head {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut byte).await.unwrap();
        assert!(
            n == 1,
            "closed before the end of the head: {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.push(byte[0]);
    }
    let text = String::from_utf8(buf).unwrap();
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    Head { status, headers }
}

/// Send `CONNECT target`; the answer's head and the stream.
async fn connect(proxy: SocketAddr, target: &str) -> (Head, TcpStream) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = tokio::time::timeout(Duration::from_secs(5), read_head(&mut s))
        .await
        .expect("an answer within 5 s");
    (head, s)
}

async fn body(s: &mut TcpStream, head: &Head) -> String {
    let len: usize = head.header("content-length").unwrap().parse().unwrap();
    let mut b = vec![0u8; len];
    s.read_exact(&mut b).await.unwrap();
    String::from_utf8(b).unwrap()
}

#[tokio::test]
async fn a_listed_name_tunnels_to_the_address_it_was_checked_at() {
    let port = echo().await;
    let p = proxy(|c| {
        c.egress.allow = vec![
            host("origin.test", &[port]),
            // The stub puts origin.test on loopback: listed, so public_only lets it through.
            cidr("127.0.0.1/32", &[port]),
        ];
    })
    .await;
    let (head, mut s) = connect(p.addr, &format!("origin.test:{port}")).await;
    assert_eq!(head.status, 200);
    assert!(head.header("content-length").is_none() && head.header("transfer-encoding").is_none());
    s.write_all(b"ping through the tunnel").await.unwrap();
    let mut got = [0u8; 23];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping through the tunnel");
    // An IP literal a cidr entry lists tunnels too.
    let (head, mut s) = connect(p.addr, &format!("127.0.0.1:{port}")).await;
    assert_eq!(head.status, 200);
    s.write_all(b"x").await.unwrap();
    let mut got = [0u8; 1];
    s.read_exact(&mut got).await.unwrap();
    assert!(p
        .metrics
        .render()
        .contains("edgeguard_requests_total{outcome=\"ok\"} 2\n"));
    // Written absolute, or in another case, it is the same name, matched and resolved alike.
    for name in ["origin.test.", "Origin.TEST"] {
        let (head, _) = connect(p.addr, &format!("{name}:{port}")).await;
        assert_eq!(head.status, 200, "{name}");
    }
}

/// The egress series (I6): a tunnel is open in the gauge while it lasts, and once it closes it is
/// counted once, with its bytes; a refusal is counted with its reason; the gauge is back at 0.
#[tokio::test]
async fn a_tunnel_and_a_refusal_move_the_egress_series_and_the_gauge_returns_to_zero() {
    let port = echo().await;
    let p = proxy(|c| {
        c.egress.allow = vec![host("origin.test", &[port]), cidr("127.0.0.1/32", &[port])];
    })
    .await;
    let rendered = || p.metrics.render();
    assert!(rendered().contains("edgeguard_egress_tunnels_open 0\n"));
    let (head, mut s) = connect(p.addr, &format!("origin.test:{port}")).await;
    assert_eq!(head.status, 200);
    s.write_all(b"twelve bytes").await.unwrap();
    let mut got = [0u8; 12];
    s.read_exact(&mut got).await.unwrap();
    assert!(rendered().contains("edgeguard_egress_tunnels_open 1\n"));
    // Open, so not counted yet: a tunnel is counted when its record is written.
    assert!(
        rendered().contains("edgeguard_egress_requests_total{outcome=\"ok\",reason=\"none\"} 0\n")
    );
    drop(s);
    let (head, _) = connect(p.addr, "unlisted.test:443").await;
    assert_eq!(head.status, 403);
    let want = [
        "edgeguard_egress_tunnels_open 0\n".to_string(),
        "edgeguard_egress_requests_total{outcome=\"ok\",reason=\"none\"} 1\n".to_string(),
        "edgeguard_egress_requests_total{outcome=\"egress_denied\",reason=\"not-listed\"} 1\n"
            .to_string(),
        "edgeguard_egress_bytes_total{direction=\"up\"} 12\n".to_string(),
        "edgeguard_egress_bytes_total{direction=\"down\"} 12\n".to_string(),
        format!(
            "edgeguard_egress_destination_requests_total{{destination=\"origin.test:{port}\"}} 1\n"
        ),
    ];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = rendered();
        if want.iter().all(|w| text.contains(w.as_str())) {
            // The unlisted name took no destination series.
            assert!(!text.contains("unlisted.test"), "{text}");
            break;
        }
        assert!(Instant::now() < deadline, "want {want:?} in {text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A wildcard entry (`*` here) allows names a client makes up, so the list allowing one is not enough for a
/// destination series: names that resolve to nothing, to a private address, or that refuse the
/// connection take none, through `CONNECT` or absolute-form `http://`; the one reached does.
#[tokio::test]
async fn names_under_a_wildcard_that_are_not_reached_take_no_destination_series() {
    let port = echo().await;
    // A port nothing listens on.
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let p = proxy(|c| {
        c.egress.allow = vec![
            host("*", &[port, closed]),
            cidr("127.0.0.1/32", &[port, closed]),
        ];
    })
    .await;
    for (target, status) in [
        // No such name.
        (format!("made-up-1.test:{port}"), 502),
        // A private address.
        (format!("private.test:{port}"), 403),
        // Resolved and allowed, but the connection is refused.
        (format!("origin.test:{closed}"), 502),
    ] {
        let (head, _) = connect(p.addr, &target).await;
        assert_eq!(head.status, status, "{target}");
    }
    // Absolute-form `http://` to a name that does not exist.
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(
        format!(
            "GET http://made-up-2.test:{port}/ HTTP/1.1\r\nHost: made-up-2.test:{port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let head = tokio::time::timeout(Duration::from_secs(5), read_head(&mut s))
        .await
        .expect("an answer within 5 s");
    assert_eq!(head.status, 502);
    // The one reached takes its series.
    let (head, s) = connect(p.addr, &format!("origin.test:{port}")).await;
    assert_eq!(head.status, 200);
    drop(s);
    let reached = format!(
        "edgeguard_egress_destination_requests_total{{destination=\"origin.test:{port}\"}} 1\n"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = p.metrics.render();
        if text.contains(&reached) {
            for absent in [
                "made-up-1.test".to_string(),
                "made-up-2.test".to_string(),
                "private.test".to_string(),
                format!("origin.test:{closed}"),
            ] {
                assert!(!text.contains(&absent), "{absent} in {text}");
            }
            break;
        }
        assert!(Instant::now() < deadline, "want {reached} in {text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The destination series is keyed by the destination as the list matched it, not as spelt:
/// another case and a trailing dot are the same destination, and one series.
#[tokio::test]
async fn one_destination_spelt_two_ways_takes_one_series() {
    let port = echo().await;
    let p = proxy(|c| {
        c.egress.allow = vec![host("origin.test", &[port]), cidr("127.0.0.1/32", &[port])];
    })
    .await;
    for target in [
        format!("Origin.TEST.:{port}"),
        format!("origin.test:{port}"),
    ] {
        let (head, s) = connect(p.addr, &target).await;
        assert_eq!(head.status, 200, "{target}");
        drop(s);
    }
    let want = format!(
        "edgeguard_egress_destination_requests_total{{destination=\"origin.test:{port}\"}} 2\n"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = p.metrics.render();
        if text.contains(&want) {
            assert!(!text.contains("Origin.TEST"), "{text}");
            break;
        }
        assert!(Instant::now() < deadline, "want {want} in {text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn the_absolute_name_is_asked_first_and_the_name_as_given_only_when_it_finds_nothing() {
    let port = echo().await;
    let p = proxy(|c| {
        c.egress.allow = vec![
            host("first.test", &[port]),
            host("hosts.test", &[port]),
            host("inside.test", &[port]),
            cidr("127.0.0.1/32", &[port]),
        ];
    })
    .await;
    // Both lookups answer: the absolute one wins (its 127.0.0.1 is listed; the other is not).
    let (head, _) = connect(p.addr, &format!("first.test:{port}")).await;
    assert_eq!(head.status, 200);
    // Only the name as given answers, as an `/etc/hosts` entry does under glibc: it tunnels.
    let (head, mut s) = connect(p.addr, &format!("hosts.test:{port}")).await;
    assert_eq!(head.status, 200);
    s.write_all(b"hosts").await.unwrap();
    let mut got = [0u8; 5];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hosts");
    // The fallback's answer is checked like any other: a private address is refused.
    let (head, _) = connect(p.addr, &format!("inside.test:{port}")).await;
    assert_eq!(head.status, 403);
    assert_eq!(head.header("x-eggrd-egress"), Some("private-address"));
}

#[tokio::test]
async fn each_refusal_is_a_fast_403_with_its_reason() {
    let port = echo().await;
    let p = proxy(|c| {
        c.egress.allow = vec![
            host("origin.test", &[port]),
            host("private.test", &[443]),
            host("mixed.test", &[443]),
            host(".example.org", &[]),
            // Every address, on port 80: listed, but a /0 opens no private address.
            cidr("0.0.0.0/0", &[80]),
        ];
    })
    .await;
    for (target, reason) in [
        // Listed through the /0, private: the cloud metadata service and an internal host.
        ("169.254.169.254:80", "private-address"),
        ("10.0.0.5:80", "private-address"),
        // Not on a listed port.
        ("10.0.0.5:443", "port"),
        ("www.example.org:22", "port"),
        // Listed, but resolving to a private address, alone or beside a public one.
        ("private.test:443", "private-address"),
        ("mixed.test:443", "private-address"),
        // A name that is listed nowhere, and an address in no list (v6).
        ("unlisted.test:443", "not-listed"),
        ("[fd00::1]:443", "not-listed"),
        // origin.test is listed, but it is on loopback and no cidr entry lists that.
        (&format!("origin.test:{port}"), "private-address"),
    ] {
        let started = Instant::now();
        let (head, mut s) = connect(p.addr, target).await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{target}: a refusal is not a hang"
        );
        assert_eq!(head.status, 403, "{target}");
        assert_eq!(head.header("x-eggrd-egress"), Some(reason), "{target}");
        let body = body(&mut s, &head).await;
        assert!(
            body.lines().count() == 1 && body.contains(reason) && body.contains("refused"),
            "{target}: {body:?}"
        );
    }
    assert!(p
        .metrics
        .render()
        .contains("edgeguard_requests_total{outcome=\"egress_denied\"} 9\n"));
}

#[tokio::test]
async fn a_client_outside_sources_is_refused_and_a_bad_target_is_400() {
    let port = echo().await;
    let p = proxy(|c| {
        c.egress.sources = vec!["10.0.0.0/8".into()];
        c.egress.allow = vec![cidr("127.0.0.1/32", &[port])];
    })
    .await;
    let (head, _) = connect(p.addr, &format!("127.0.0.1:{port}")).await;
    assert_eq!(
        (head.status, head.header("x-eggrd-egress")),
        (403, Some("source"))
    );

    let p = proxy(|_| {}).await;
    for bad in ["example.com", "example.com:0", "bad_name.example:443"] {
        let (head, _) = connect(p.addr, bad).await;
        assert_eq!(head.status, 400, "{bad}");
    }
}

#[tokio::test]
async fn an_unreachable_destination_is_502_and_a_full_proxy_is_503() {
    let port = echo().await;
    // A port nothing listens on: listed, connected to, refused by the host.
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let p = proxy(|c| {
        c.egress.max_tunnels = 1;
        c.egress.allow = vec![
            cidr("127.0.0.1/32", &[port, closed]),
            host("nxdomain.test", &[443]),
        ];
    })
    .await;
    let (head, _) = connect(p.addr, &format!("127.0.0.1:{closed}")).await;
    assert_eq!(head.status, 502);
    assert!(head.header("x-eggrd-egress").is_none(), "not a refusal");
    let (head, _) = connect(p.addr, "nxdomain.test:443").await;
    assert_eq!(head.status, 502);

    let (head, _open) = connect(p.addr, &format!("127.0.0.1:{port}")).await;
    assert_eq!(head.status, 200);
    let (head, _) = connect(p.addr, &format!("127.0.0.1:{port}")).await;
    assert_eq!((head.status, head.header("retry-after")), (503, Some("1")));
}

#[tokio::test]
async fn other_requests_on_the_egress_listener_are_answered_there() {
    let p = proxy(|_| {}).await;
    let ask = |raw: &'static str| async move {
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        read_head(&mut s).await
    };
    // Absolute-form http:// is forwarded after the same checks (tests/egress_forward.rs): with no
    // list, nothing is listed.
    let head = ask("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    assert_eq!(
        (head.status, head.header("x-eggrd-egress")),
        (403, Some("not-listed"))
    );
    // https:// in absolute form is what a client sends as CONNECT.
    let head = ask("GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    assert_eq!(head.status, 400);
    let head = ask("GET / HTTP/1.1\r\nHost: proxy\r\n\r\n").await;
    assert_eq!((head.status, head.header("allow")), (405, Some("CONNECT")));
    let head = ask("GET /__edgeguard/health HTTP/1.1\r\nHost: proxy\r\n\r\n").await;
    assert_eq!(head.status, 200);
}

#[tokio::test]
async fn connect_on_the_public_listener_is_answered_as_before_egress_mode() {
    // The app upstream, which answers anything.
    let app = axum::Router::new().fallback(|| async { "app" });
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(upstream, app).await.unwrap() });
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://127.0.0.1:{port}");
    cfg.egress.enabled = true;
    cfg.egress.allow = vec![host("*", &[443])];
    let state = build_state(Arc::new(cfg)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = watch::channel(false);
    tokio::spawn(serve(
        listener,
        None,
        build_router(state),
        ServeOpts::default(),
        rx,
    ));
    // As in 0.7: the reverse proxy treats it as any other request for the app and answers `502`
    // (an authority-form target is not a request it can relay). It is never a tunnel, and egress
    // mode adds nothing to this port.
    let (head, mut s) = connect(addr, "example.com:443").await;
    assert_eq!(head.status, 502);
    assert!(head.header("x-eggrd-egress").is_none());
    assert_eq!(body(&mut s, &head).await, "Bad Gateway");
}
