//! Egress mode, absolute-form `http://` (I1 part B): through the real listener to a local origin
//! named through a stub resolver. A listed origin answers through the proxy with hop-by-hop
//! headers gone both ways and `Via` added; what `CONNECT` refuses is refused here with the same
//! reasons; `Host` never decides the destination; and each smuggling shape (risk 1) is refused
//! before anything is resolved or connected to.

mod egress_support;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use egress_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_listed_origin_answers_through_the_proxy_without_hop_by_hop_headers() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.allow = vec![
            host("origin.test", &[port]),
            // The stub puts origin.test on loopback: listed, so public_only lets it through.
            cidr("127.0.0.1/32", &[port]),
        ];
    })
    .await;
    let req = format!(
        "GET http://origin.test:{port}/hello?q=1 HTTP/1.1\r\nHost: origin.test:{port}\r\n\
         Proxy-Connection: keep-alive\r\nConnection: close, x-hop\r\nx-hop: 1\r\n\
         Keep-Alive: timeout=5\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nTE: trailers\r\n\
         Trailer: x-t\r\nUpgrade: websocket\r\nVia: 1.0 client-side\r\nx-e2e: yes\r\n\r\n"
    );
    let got = raw(p.addr, req.as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
    assert!(got.ends_with("hello from origin"), "{got}");
    // The response: the origin's hop-by-hop headers gone, its own kept, Via added.
    assert_eq!(header(&got, "x-origin"), Some("kept"));
    assert_eq!(header(&got, "x-origin-hop"), None, "{got}");
    assert_eq!(header(&got, "keep-alive"), None, "{got}");
    assert!(headers(&got, "via").contains(&"1.1 eggrd"), "{got}");

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    // Origin-form, HTTP/1.1, Host the URI's authority.
    assert_eq!((s.method.as_str(), s.uri.as_str()), ("GET", "/hello?q=1"));
    assert_eq!(s.version, "HTTP/1.1");
    assert_eq!(
        s.header("host"),
        Some(format!("origin.test:{port}").as_str())
    );
    assert_eq!(s.header("x-e2e"), Some("yes"));
    assert_eq!(s.all("via"), ["1.0 client-side", "1.1 eggrd"]);
    for gone in [
        "proxy-connection",
        "connection",
        "x-hop",
        "keep-alive",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "transfer-encoding",
    ] {
        assert_eq!(s.header(gone), None, "{gone} reached the origin");
    }
    assert!(p
        .metrics
        .render()
        .contains("edgeguard_requests_total{outcome=\"ok\"} 1\n"));
}

/// An entry with `connect_only = true` admits a tunnel, never a forwarded request: `403`
/// `method`, before anything is resolved or connected to.
#[tokio::test]
async fn a_connect_only_entry_refuses_plain_http() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        let mut name = host("origin.test", &[port]);
        name.connect_only = true;
        let mut lo = cidr("127.0.0.1/32", &[port]);
        lo.connect_only = true;
        c.egress.allow = vec![name, lo];
    })
    .await;
    let req = format!(
        "GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\n\
         Connection: close\r\n\r\n"
    );
    let got = raw(p.addr, req.as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [403], "{got}");
    assert_eq!(header(&got, "x-eggrd-egress"), Some("method"));
    assert!(seen.lock().unwrap().is_empty());
    let rendered = p.metrics.render();
    assert!(
        rendered.contains(
            "edgeguard_egress_requests_total{outcome=\"egress_denied\",reason=\"method\"} 1\n"
        ),
        "{rendered}"
    );
    // CONNECT to it is let through.
    let req = format!("CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n");
    let got = raw(p.addr, req.as_bytes(), Duration::from_millis(500)).await;
    assert_eq!(statuses(&got), [200], "{got}");
}

/// A name only the lookup as given finds (an `/etc/hosts` entry, which glibc does not search for
/// the absolute name) is forwarded: the absolute name is asked first, then the name as given.
#[tokio::test]
async fn a_name_found_only_as_given_is_forwarded() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.allow = vec![host("hosts.test", &[port]), cidr("127.0.0.1/32", &[port])];
    })
    .await;
    let req = format!(
        "GET http://hosts.test:{port}/etc HTTP/1.1\r\nHost: hosts.test:{port}\r\n\
         Connection: close\r\n\r\n"
    );
    let got = raw(p.addr, req.as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
    assert!(headers(&got, "via").contains(&"1.1 eggrd"), "{got}");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].uri, "/etc");
    assert_eq!(
        seen[0].header("host"),
        Some(format!("hosts.test:{port}").as_str())
    );
    assert_eq!(*p.asked.lock().unwrap(), ["hosts.test.", "hosts.test"]);
}

#[tokio::test]
async fn a_body_goes_up_with_its_length_or_chunked_and_framing_is_kept() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.allow = vec![host("origin.test", &[port])];
    })
    .await;
    let sized = format!(
        "POST http://origin.test:{port}/up HTTP/1.1\r\nHost: origin.test:{port}\r\n\
         Content-Length: 11\r\nConnection: close\r\n\r\nhello world"
    );
    assert_eq!(statuses(&raw(p.addr, sized.as_bytes(), WAIT).await), [200]);
    // A chunked body, and after it a second request on the same connection, to a name that is
    // not listed: the chunked framing decides where the first ends, and the second is decided
    // (and refused) on its own.
    let chunked = format!(
        "POST http://origin.test:{port}/up HTTP/1.1\r\nHost: origin.test:{port}\r\n\
         Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n\
         GET http://evil.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n"
    );
    let got = raw(p.addr, chunked.as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200, 403], "{got}");
    assert!(got.contains("x-eggrd-egress: not-listed"), "{got}");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    for s in &seen {
        assert_eq!(s.body, b"hello world");
        assert_eq!(
            s.header("host"),
            Some(format!("origin.test:{port}").as_str())
        );
    }
    assert_eq!(seen[0].header("content-length"), Some("11"));
    let asked = p.asked.lock().unwrap().clone();
    assert!(
        !asked.iter().any(|n| n.starts_with("evil.test")),
        "{asked:?}"
    );
}

#[tokio::test]
async fn what_connect_refuses_is_refused_here_with_the_same_reason() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.allow = vec![
            host("origin.test", &[port]),
            host("private.test", &[80]),
            host(".example.org", &[]),
            // Every address, on port 80: listed, but a /0 opens no private address.
            cidr("0.0.0.0/0", &[80]),
        ];
    })
    .await;
    for (url, reason) in [
        (
            "http://169.254.169.254/latest/meta-data/",
            "private-address",
        ),
        ("http://10.0.0.5/", "private-address"),
        ("http://10.0.0.5:8080/", "port"),
        ("http://www.example.org:22/", "port"),
        ("http://private.test/", "private-address"),
        ("http://unlisted.test/", "not-listed"),
        ("http://[fd00::1]/", "not-listed"),
        // Listed, but on loopback, and no cidr entry lists that.
        (&format!("http://origin.test:{port}/"), "private-address"),
    ] {
        let started = Instant::now();
        let got = raw(
            p.addr,
            format!("GET {url} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
            WAIT,
        )
        .await;
        assert!(started.elapsed() < Duration::from_secs(1), "{url}: a hang");
        assert_eq!(statuses(&got), [403], "{url}: {got}");
        assert_eq!(header(&got, "x-eggrd-egress"), Some(reason), "{url}");
        assert!(got.contains("refused"), "{url}: {got}");
    }
    assert!(seen.lock().unwrap().is_empty());
    assert!(p
        .metrics
        .render()
        .contains("edgeguard_requests_total{outcome=\"egress_denied\"} 8\n"));

    // A client outside `sources`.
    let p = proxy(|c| {
        c.egress.sources = vec!["10.0.0.0/8".into()];
        c.egress.allow = vec![cidr("127.0.0.1/32", &[port])];
    })
    .await;
    let got = raw(
        p.addr,
        format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(header(&got, "x-eggrd-egress"), Some("source"), "{got}");
}

#[tokio::test]
async fn host_never_decides_the_destination() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.allow = vec![host("origin.test", &[port])];
    })
    .await;
    // A listed URI with another Host: forwarded to the URI's authority, Host rewritten to it.
    let got = raw(
        p.addr,
        format!(
            "GET http://origin.test:{port}/ HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(statuses(&got), [200], "{got}");
    assert_eq!(
        seen.lock().unwrap()[0].header("host"),
        Some(format!("origin.test:{port}").as_str())
    );
    // An unlisted URI with a listed Host: refused for the URI.
    let got = raw(
        p.addr,
        format!(
            "GET http://evil.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(header(&got, "x-eggrd-egress"), Some("not-listed"), "{got}");
    // Origin-form with a listed Host is the listener's own request, never forwarded.
    let got = raw(
        p.addr,
        format!("GET / HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(statuses(&got), [405], "{got}");
    // Userinfo is refused, so `listed@unlisted` cannot be read either way.
    for url in [
        format!("http://origin.test:{port}@evil.test:{port}/"),
        format!("http://user:pass@origin.test:{port}/"),
    ] {
        let got = raw(
            p.addr,
            format!("GET {url} HTTP/1.1\r\nHost: origin.test\r\n\r\n").as_bytes(),
            WAIT,
        )
        .await;
        assert_eq!(statuses(&got), [400], "{url}: {got}");
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(*p.asked.lock().unwrap(), ["origin.test."]);
}

#[tokio::test]
async fn each_smuggling_shape_is_refused_before_anything_is_reached() {
    let (port, seen) = origin().await;
    let (trap_port, trapped) = trap().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.allow = vec![host("origin.test", &[port])];
    })
    .await;
    let listed = format!("http://origin.test:{port}/");
    // Each is followed by a request to an unlisted destination that a desynchronised parser
    // would take as the next one.
    let tail = format!(
        "GET http://evil.test:{trap_port}/ HTTP/1.1\r\nHost: evil.test:{trap_port}\r\nConnection: close\r\n\r\n"
    );
    let cases: Vec<(&str, String)> = vec![
        (
            "Content-Length then Transfer-Encoding",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "Transfer-Encoding then Content-Length",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "two equal Content-Lengths",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab{tail}"),
        ),
        (
            "two different Content-Lengths",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 2\r\nContent-Length: 60\r\n\r\nab{tail}"),
        ),
        (
            "a Content-Length list",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 2, 2\r\n\r\nab{tail}"),
        ),
        (
            "obs-fold",
            format!("GET {listed} HTTP/1.1\r\nHost: origin.test\r\nX-A: a\r\n b\r\n\r\n{tail}"),
        ),
        (
            "obs-fold on Transfer-Encoding",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nTransfer-Encoding:\r\n chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "a space before the colon",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "a coding after chunked",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "a coding before chunked",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "Transfer-Encoding twice",
            format!("POST {listed} HTTP/1.1\r\nHost: origin.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "Transfer-Encoding on HTTP/1.0",
            format!("POST {listed} HTTP/1.0\r\nHost: origin.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{tail}"),
        ),
        (
            "two Hosts",
            format!("GET {listed} HTTP/1.1\r\nHost: origin.test\r\nHost: evil.test\r\n\r\n{tail}"),
        ),
        (
            "a bare LF in the request line",
            format!("GET {listed} HTTP/1.1\nHost: origin.test\r\n\r\n{tail}"),
        ),
    ];
    for (name, req) in &cases {
        let asked_before = p.asked.lock().unwrap().len();
        // The proxy must close the connection: an answer that left it open, the tail unread,
        // would pass a read that merely timed out.
        let got = raw_closed(p.addr, req.as_bytes(), WAIT).await;
        let expected: &[u16] = match *name {
            // hyper normalises these (RFC 9112 §6.3): Transfer-Encoding wins, Content-Length is
            // dropped before the handler sees the request, and the connection is closed after
            // the answer, so the tail is never read. The listed origin gets the decoded body.
            "Content-Length then Transfer-Encoding" | "Transfer-Encoding then Content-Length" => {
                &[200]
            }
            // hyper keeps one of two equal Content-Lengths: the body is the two bytes either way,
            // and the tail is a request of its own, decided (and refused) on its own.
            "two equal Content-Lengths" => &[200, 403],
            // hyper reads a bare LF as a line end: one request, then the tail, refused.
            "a bare LF in the request line" => &[200, 403],
            // Everything else: 400, from hyper's parser or from `forward::framing_problem`, and
            // the connection closed with nothing more read.
            _ => &[400],
        };
        assert_eq!(statuses(&got), expected, "{name}: {got}");
        if expected == [400] {
            // Refused before anything was resolved.
            assert_eq!(
                p.asked.lock().unwrap().len(),
                asked_before,
                "{name}: a name was looked up"
            );
        }
    }
    assert_eq!(
        trapped.load(Ordering::SeqCst),
        0,
        "the unlisted destination was reached"
    );
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 4, "{seen:#?}");
    for s in &seen {
        // One framing, hyper's own, reaches the origin, never both; the body is what the client's
        // framing said.
        assert!(
            s.header("transfer-encoding").is_none() || s.header("content-length").is_none(),
            "{s:?}"
        );
        assert!(s.all("content-length").len() <= 1, "{s:?}");
        assert_eq!(
            s.header("host"),
            Some(format!("origin.test:{port}").as_str())
        );
    }
    let bodies: Vec<&[u8]> = seen.iter().map(|s| s.body.as_slice()).collect();
    assert_eq!(bodies, [&b""[..], b"", b"ab", b""]);
    let asked = p.asked.lock().unwrap().clone();
    assert!(asked.iter().all(|n| n == "origin.test."), "{asked:?}");
}

#[tokio::test]
async fn https_in_absolute_form_and_http2_are_not_forwarded() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.allow = vec![host("origin.test", &[port])];
    })
    .await;
    let got = raw(
        p.addr,
        format!("GET https://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
            .as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(statuses(&got), [400], "{got}");

    // HTTP/2 with prior knowledge: every request carries a scheme and an authority there.
    let stream = tokio::net::TcpStream::connect(p.addr).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let req = axum::http::Request::get(format!("http://origin.test:{port}/"))
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 400);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_origin_that_does_not_answer_is_a_504_within_idle_timeout() {
    let (port, trapped) = trap().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.idle_timeout = "300ms".into();
        c.egress.allow = vec![host("slow.test", &[port])];
    })
    .await;
    let started = Instant::now();
    let got = raw(
        p.addr,
        format!(
            "GET http://slow.test:{port}/ HTTP/1.1\r\nHost: slow.test\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
        WAIT,
    )
    .await;
    let took = started.elapsed();
    assert_eq!(statuses(&got), [504], "{got}");
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(3),
        "{took:?}"
    );
    assert_eq!(trapped.load(Ordering::SeqCst), 1);
}

/// `idle_timeout` counts from the last byte that moved: an upload that keeps coming for longer
/// than it, before the origin can answer (it answers once it has read the body), is forwarded,
/// not cut with a `504`.
#[tokio::test]
async fn an_upload_longer_than_idle_timeout_that_keeps_coming_is_forwarded() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.idle_timeout = "300ms".into();
        c.egress.allow = vec![host("origin.test", &[port])];
    })
    .await;
    // Eight bytes, 120 ms apart: about a second, over three idle_timeouts, never 300 ms idle.
    let chunks = 8;
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(
        format!(
            "POST http://origin.test:{port}/up HTTP/1.1\r\nHost: origin.test\r\n\
             Content-Length: {chunks}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let started = Instant::now();
    for _ in 0..chunks {
        tokio::time::sleep(Duration::from_millis(120)).await;
        if s.write_all(b"x").await.is_err() {
            break;
        }
    }
    assert!(started.elapsed() >= Duration::from_millis(900));
    let mut out = Vec::new();
    let _ = tokio::time::timeout(WAIT, s.read_to_end(&mut out)).await;
    let got = String::from_utf8_lossy(&out);
    assert_eq!(statuses(&got), [200], "{got}");
    assert_eq!(seen.lock().unwrap()[0].body, vec![b'x'; chunks]);
}

/// A client that stops reading a response is cut at `max_tunnel_life` all the same, and its
/// `max_tunnels` slot released: hyper stops polling the body of a client that does not read, so
/// the deadline is kept by a task of its own.
#[tokio::test]
async fn a_client_that_stops_reading_is_cut_at_max_tunnel_life_and_frees_its_slot() {
    let hose = firehose().await;
    let (port, _) = origin().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.max_tunnels = 1;
        c.egress.max_tunnel_life = "500ms".into();
        c.egress.allow = vec![host("hose.test", &[hose]), host("origin.test", &[port])];
    })
    .await;
    let mut stalled = TcpStream::connect(p.addr).await.unwrap();
    stalled
        .write_all(
            format!("GET http://hose.test:{hose}/ HTTP/1.1\r\nHost: hose.test\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    // The head, so the exchange is under way; then nothing more is read.
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(WAIT, stalled.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "{:?}", &buf[..n]);
    let other = format!(
        "GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n"
    );
    // While it holds the only slot, another exchange is turned away.
    let busy = raw(p.addr, other.as_bytes(), WAIT).await;
    assert_eq!(statuses(&busy), [503], "{busy}");
    // Past max_tunnel_life the stalled exchange is cut, and its slot is free again.
    tokio::time::sleep(Duration::from_millis(900)).await;
    let got = raw(p.addr, other.as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
    drop(stalled);
}

/// A port that is there but is not one (`:65536`, `:abc`, `:+80`) is `400` before anything is
/// resolved, never read as no port at all (`80`); a URL with no port, an IPv6 literal's
/// included, is port `80`.
#[tokio::test]
async fn a_port_that_is_not_one_is_400_and_no_port_is_80() {
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.allow = vec![host("origin.test", &[80]), cidr("::1/128", &[81])];
    })
    .await;
    for port in ["65536", "99999", "abc", "+80"] {
        let got = raw(
            p.addr,
            format!(
                "GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\n\
                 Connection: close\r\n\r\n"
            )
            .as_bytes(),
            WAIT,
        )
        .await;
        assert_eq!(statuses(&got), [400], "{port}: {got}");
    }
    assert!(p.asked.lock().unwrap().is_empty());
    // `[::1]` without a port is `[::1]:80`: listed on 81 only, so refused for its port.
    let got = raw(
        p.addr,
        b"GET http://[::1]/ HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(statuses(&got), [403], "{got}");
    assert_eq!(header(&got, "x-eggrd-egress"), Some("port"), "{got}");
    assert!(got.contains("[::1]:80"), "{got}");
}

/// `Expect: 100-continue`: the client gets one `100 Continue` (hyper's, once the head is on its
/// way to the origin; the origin's own is dropped by hyper's client), then the answer.
#[tokio::test]
async fn expect_100_continue_gets_one_100_then_the_answer() {
    let (port, seen) = origin().await;
    let p = proxy(|c| {
        c.egress.public_only = false;
        c.egress.allow = vec![host("origin.test", &[port])];
    })
    .await;
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(
        format!(
            "POST http://origin.test:{port}/up HTTP/1.1\r\nHost: origin.test\r\n\
             Expect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    // As a client that waits for the 100 before it sends the body.
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while !out.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(WAIT, s.read(&mut buf))
            .await
            .expect("no 100 Continue")
            .unwrap();
        assert!(n > 0, "closed before 100 Continue");
        out.extend_from_slice(&buf[..n]);
    }
    assert!(out.starts_with(b"HTTP/1.1 100"), "{out:?}");
    s.write_all(b"hello").await.unwrap();
    let _ = tokio::time::timeout(WAIT, s.read_to_end(&mut out)).await;
    let got = String::from_utf8_lossy(&out);
    assert_eq!(statuses(&got), [100, 200], "{got}");
    assert!(got.ends_with("hello from origin"), "{got}");
    assert_eq!(seen.lock().unwrap()[0].body, b"hello");
}
