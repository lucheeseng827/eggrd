//! Egress mode, answer parity with Squid (I2): what a client sees from eggrd's egress listener
//! where it has learnt what to expect from Squid. Each case below is the answer Squid gave,
//! recorded once, and what eggrd answers to the same bytes, with each difference and whether it
//! was changed or kept.
//!
//! # How Squid's answers were recorded
//!
//! Squid 6.13 (`docker.io/ubuntu/squid:6.6-24.04_beta`, image
//! `sha256:8fafd41d6ddceb295d26eea9938321d825ac5351c7e46cf6a8aa5d093b8ed1ce`), run once on
//! Podman on 2026-12-09, on an internal network with `traefik/whoami:v1.10.3` as the origin
//! (`listed.example`, `closed.example`, `auth.example`, `other.example` all its aliases, port
//! 8000; nothing on port 9). Its `squid.conf`:
//!
//! ```text
//! http_port 3128
//! auth_param basic program /usr/lib/squid/basic_ncsa_auth /tmp/passwd
//! auth_param basic realm eggrd-compat
//! acl listed dstdomain listed.example closed.example
//! acl authhost dstdomain auth.example
//! acl authed proxy_auth REQUIRED
//! http_access deny !listed !authhost
//! http_access allow authhost authed
//! http_access allow listed
//! http_access deny all
//! ```
//!
//! A Python script sent each request below as raw bytes on a new connection and printed the
//! answer's head byte for byte, then whether the connection closed. The same script was then run
//! against eggrd with the matching `[egress]` (two listeners: `auth = "none"` and `"basic"`).
//! Squid's error bodies are its HTML error pages (about 3 KB, cut here); eggrd's are one line of
//! text. Squid is not run in CI: the answers are kept here, and these tests hold eggrd to them.
//!
//! ```text
//! CONNECT listed.example:8000 HTTP/1.1
//!   HTTP/1.1 200 Connection established\r\n\r\n
//!   (the tunnel carries the request inside; closed when the origin closes)
//! CONNECT listed.example:8000 HTTP/1.0
//!   HTTP/1.1 200 Connection established\r\n\r\n
//!   (as above: closed when the origin closes)
//! CONNECT other.example:8000 HTTP/1.1                       (not listed)
//!   HTTP/1.1 403 Forbidden
//!   Server: squid/6.13 / Mime-Version: 1.0 / Date / Content-Type: text/html;charset=utf-8 /
//!   Content-Length: 3053 / X-Squid-Error: ERR_ACCESS_DENIED 0 / Vary: Accept-Language /
//!   Content-Language: en / Cache-Status: squid-rec / Via: 1.1 squid-rec (squid/6.13) /
//!   Connection: keep-alive                                   (kept open)
//! CONNECT other.example:8000 HTTP/1.0
//!   HTTP/1.1 403 Forbidden ... Connection: close             (closed)
//! CONNECT auth.example:8000 HTTP/1.1                        (no Proxy-Authorization)
//!   HTTP/1.1 407 Proxy Authentication Required
//!   ... X-Squid-Error: ERR_CACHE_ACCESS_DENIED 0 / Proxy-Authenticate: Basic
//!   realm="eggrd-compat" / ... Connection: keep-alive         (kept open)
//! GET http://auth.example:8000/ HTTP/1.1                    (no Proxy-Authorization)
//!   the same 407 and Proxy-Authenticate, kept open
//! CONNECT closed.example:9 HTTP/1.1                         (listed, nothing listening)
//!   HTTP/1.1 503 Service Unavailable ... X-Squid-Error: ERR_CONNECT_FAIL 111  (closed)
//! GET http://closed.example:9/ HTTP/1.1
//!   HTTP/1.1 503 Service Unavailable ... ERR_CONNECT_FAIL 111 ... Connection: keep-alive
//! GET http://listed.example:8000/ HTTP/1.1 with Proxy-Connection: keep-alive
//!   HTTP/1.1 200 OK, and the origin saw: Host, User-Agent, Cache-Control: max-age=259200,
//!   Connection: keep-alive, Via: 1.1 squid-rec (squid/6.13), X-Forwarded-For: <client>
//!   (no Proxy-Connection)
//! GET http://listed.example:8000/ HTTP/1.0 with Proxy-Connection: keep-alive
//!   HTTP/1.1 200 OK ... Connection: keep-alive (kept open); the origin saw HTTP/1.1, no
//!   Proxy-Connection, Via: 1.0 squid-rec (squid/6.13)
//! ```
//!
//! # What differed, and what was done
//!
//! - **`200` to `CONNECT`**: eggrd said `HTTP/1.1 200 OK` (hyper's canonical phrase). Changed to
//!   Squid's `200 Connection established`: the reason phrase is what some clients and scripts
//!   match on. eggrd still sends a `Date` header with it; Squid sends none. No client reads one.
//! - **HTTP/1.0 `CONNECT`**: Squid answers `HTTP/1.1`; eggrd answers `HTTP/1.0` (hyper's rule:
//!   a 1.0 client is answered in 1.0). Both are allowed (RFC 9110 §2.5); a 1.0 client reads
//!   either. Kept, and the connection closes when the tunnel ends, as Squid's does.
//! - **`403`**: the same status line. eggrd's body is a line of text and the reason is in
//!   `X-Eggrd-Egress` (kept); Squid's is HTML with `X-Squid-Error`. Both keep a 1.1 connection
//!   open and close a 1.0 one.
//! - **`407`**: the same status line and `Proxy-Authenticate: Basic realm=...`; both keep the
//!   connection open, so a client sends its credentials on it (curl does).
//! - **A destination that refuses the connection**: Squid says `503 Service Unavailable`
//!   (`ERR_CONNECT_FAIL`); eggrd says `502 Bad Gateway`. Kept: both are a failure every client
//!   reports as one, and `502` is what eggrd's reverse proxy, metrics and docs call it.
//! - **`Proxy-Connection`**: both drop it on a forwarded request. Squid adds
//!   `X-Forwarded-For` and `Cache-Control`; eggrd adds neither (it never tells the destination
//!   the client's address). Both send `Via`.
//! - **A forwarded HTTP/1.0 request**: Squid answers `HTTP/1.1` and keeps the connection (it
//!   honours `Proxy-Connection: keep-alive` from a 1.0 client); eggrd answers `HTTP/1.0` and
//!   closes. Kept: a 1.0 client reads to the close or the length either way.

mod egress_support;

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use edgeguard::config::Config;
use egress_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(5);

/// A connection to the proxy, read head by head.
struct Conn {
    s: TcpStream,
    /// Bytes read past the last head.
    rest: Vec<u8>,
}

impl Conn {
    async fn open(p: &Proxy) -> Conn {
        Conn {
            s: TcpStream::connect(p.addr).await.unwrap(),
            rest: Vec::new(),
        }
    }

    async fn send(&mut self, raw: &str) {
        self.s.write_all(raw.as_bytes()).await.unwrap();
    }

    /// The next answer's head, byte for byte, up to and including the blank line.
    async fn head(&mut self) -> String {
        tokio::time::timeout(WAIT, async {
            let mut buf = [0u8; 4096];
            loop {
                if let Some(end) = self.rest.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head: Vec<u8> = self.rest.drain(..end + 4).collect();
                    return String::from_utf8(head).unwrap();
                }
                let n = self.s.read(&mut buf).await.unwrap();
                assert!(n > 0, "closed before a head: {:?}", self.rest);
                self.rest.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("an answer within 5 s")
    }

    /// The body of an answer whose head is `head` (by its `Content-Length`).
    async fn body(&mut self, head: &str) -> String {
        let len: usize = header(head, "content-length")
            .expect("a Content-Length")
            .parse()
            .unwrap();
        while self.rest.len() < len {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(WAIT, self.s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "closed inside a body");
            self.rest.extend_from_slice(&buf[..n]);
        }
        String::from_utf8(self.rest.drain(..len).collect()).unwrap()
    }

    /// Everything until the proxy closes the connection; `None` if it is still open after `wait`.
    async fn read_until_closed(&mut self, wait: Duration) -> Option<String> {
        let mut out = std::mem::take(&mut self.rest);
        let closed = tokio::time::timeout(wait, async {
            let mut buf = [0u8; 4096];
            loop {
                match self.s.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await
        .is_ok();
        closed.then(|| String::from_utf8_lossy(&out).into_owned())
    }
}

/// The first line of a head.
fn status_line(head: &str) -> &str {
    head.split("\r\n").next().unwrap()
}

fn connect(target: &str, version: &str) -> String {
    match version {
        "1.0" => format!("CONNECT {target} HTTP/1.0\r\n\r\n"),
        _ => format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    }
}

/// `origin.test` listed on `port` (the stub puts it on loopback, which the `cidr` entry lists).
fn listed(c: &mut Config, port: u16) {
    c.egress.allow = vec![host("origin.test", &[port]), cidr("127.0.0.1/32", &[port])];
}

/// A port on loopback with nothing listening.
async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test]
async fn connect_is_answered_200_connection_established_with_no_body() {
    let (port, _) = origin().await;
    let p = proxy(|c| listed(c, port)).await;
    let mut c = Conn::open(&p).await;
    c.send(&connect(&format!("origin.test:{port}"), "1.1"))
        .await;
    let head = c.head().await;
    // Squid: `HTTP/1.1 200 Connection established\r\n\r\n`.
    assert_eq!(status_line(&head), "HTTP/1.1 200 Connection established");
    assert_eq!(header(&head, "content-length"), None, "{head}");
    assert_eq!(header(&head, "transfer-encoding"), None, "{head}");
    assert_eq!(header(&head, "x-eggrd-egress"), None, "{head}");
    // The tunnel carries a request inside, and closes when the origin closes.
    c.send(&format!(
        "GET /in HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n"
    ))
    .await;
    let inner = c
        .read_until_closed(WAIT)
        .await
        .expect("closed when the origin closed");
    assert!(inner.starts_with("HTTP/1.1 200 OK\r\n"), "{inner}");
    assert!(inner.ends_with("hello from origin"), "{inner}");
}

#[tokio::test]
async fn an_http_1_0_connect_is_answered_in_1_0_and_closes_when_the_tunnel_ends() {
    let (port, _) = origin().await;
    let p = proxy(|c| listed(c, port)).await;
    let mut c = Conn::open(&p).await;
    c.send(&connect(&format!("origin.test:{port}"), "1.0"))
        .await;
    let head = c.head().await;
    // Squid answers `HTTP/1.1 200 Connection established`; eggrd answers in the client's
    // version (RFC 9110 §2.5 allows either), with the same phrase.
    assert_eq!(status_line(&head), "HTTP/1.0 200 Connection established");
    assert_eq!(header(&head, "content-length"), None, "{head}");
    c.send(&format!(
        "GET /in HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n"
    ))
    .await;
    let inner = c
        .read_until_closed(WAIT)
        .await
        .expect("the client's connection closed with the tunnel, as Squid's does");
    assert!(inner.ends_with("hello from origin"), "{inner}");
}

#[tokio::test]
async fn a_refusal_is_403_forbidden_and_a_1_1_connection_stays_open() {
    let (port, _) = origin().await;
    let p = proxy(|c| listed(c, port)).await;
    let mut c = Conn::open(&p).await;
    c.send(&connect("other.test:443", "1.1")).await;
    let head = c.head().await;
    // Squid: `HTTP/1.1 403 Forbidden`, `Connection: keep-alive`, an HTML page.
    assert_eq!(status_line(&head), "HTTP/1.1 403 Forbidden");
    assert_eq!(header(&head, "x-eggrd-egress"), Some("not-listed"));
    let body = c.body(&head).await;
    assert!(body.contains("not-listed"), "{body}");
    // Kept open, as Squid keeps it: the next request on it is answered.
    c.send(&connect(&format!("origin.test:{port}"), "1.1"))
        .await;
    let next = c.head().await;
    assert_eq!(status_line(&next), "HTTP/1.1 200 Connection established");

    // The same refusal to an HTTP/1.0 client: answered in 1.0, then closed (Squid answers
    // `HTTP/1.1 403 Forbidden` with `Connection: close`, and closes).
    let mut c = Conn::open(&p).await;
    c.send(&connect("other.test:443", "1.0")).await;
    let head = c.head().await;
    assert_eq!(status_line(&head), "HTTP/1.0 403 Forbidden");
    assert_eq!(header(&head, "x-eggrd-egress"), Some("not-listed"));
    let rest = c
        .read_until_closed(WAIT)
        .await
        .expect("closed after a 1.0 refusal");
    assert!(rest.contains("not-listed"), "{rest}");
}

#[tokio::test]
async fn missing_credentials_are_407_with_a_basic_challenge_and_the_retry_goes_on_the_same_connection(
) {
    let (port, _) = origin().await;
    let p = proxy(|c| {
        listed(c, port);
        c.auth.users.insert("alice".into(), "s3cret-pass".into());
        c.egress.auth = "basic".into();
    })
    .await;
    let target = format!("origin.test:{port}");
    for first in [
        connect(&target, "1.1"),
        format!("GET http://{target}/x HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    ] {
        let mut c = Conn::open(&p).await;
        c.send(&first).await;
        let head = c.head().await;
        // Squid: `HTTP/1.1 407 Proxy Authentication Required`, `Proxy-Authenticate: Basic
        // realm="eggrd-compat"`, `Connection: keep-alive`.
        assert_eq!(
            status_line(&head),
            "HTTP/1.1 407 Proxy Authentication Required"
        );
        assert_eq!(
            header(&head, "proxy-authenticate"),
            Some("Basic realm=\"eggrd\"")
        );
        c.body(&head).await;
        // A client answers the challenge on the same connection, as curl does.
        c.send(&format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {}\r\n\r\n",
            B64.encode("alice:s3cret-pass")
        ))
        .await;
        let head = c.head().await;
        assert_eq!(status_line(&head), "HTTP/1.1 200 Connection established");
    }
}

#[tokio::test]
async fn a_destination_that_refuses_the_connection_is_502_bad_gateway() {
    let port = closed_port().await;
    let p = proxy(|c| listed(c, port)).await;
    let target = format!("origin.test:{port}");
    for first in [
        connect(&target, "1.1"),
        format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    ] {
        let mut c = Conn::open(&p).await;
        c.send(&first).await;
        let head = c.head().await;
        // Squid: `HTTP/1.1 503 Service Unavailable` (`ERR_CONNECT_FAIL 111`). eggrd keeps `502`,
        // which every client reports as the same failure.
        assert_eq!(status_line(&head), "HTTP/1.1 502 Bad Gateway");
        let body = c.body(&head).await;
        assert!(body.contains("could not be reached"), "{body}");
    }
}

#[tokio::test]
async fn proxy_connection_is_dropped_on_a_forwarded_request_in_1_1_and_1_0() {
    let (port, seen) = origin().await;
    let p = proxy(|c| listed(c, port)).await;
    let target = format!("origin.test:{port}");
    for version in ["1.1", "1.0"] {
        let mut c = Conn::open(&p).await;
        c.send(&format!(
            "GET http://{target}/v{version} HTTP/{version}\r\nHost: {target}\r\n\
             Proxy-Connection: keep-alive\r\nUser-Agent: compat\r\n\r\n"
        ))
        .await;
        let head = c.head().await;
        assert_eq!(status_line(&head), format!("HTTP/{version} 200 OK"));
        assert_eq!(header(&head, "proxy-connection"), None, "{head}");
        assert_eq!(c.body(&head).await, "hello from origin");
        if version == "1.0" {
            // Squid answers a 1.0 client in 1.1 and keeps the connection; eggrd answers in 1.0
            // and closes it, which a 1.0 client expects.
            assert!(
                c.read_until_closed(WAIT).await.is_some(),
                "a 1.0 exchange closes"
            );
        }
        let req = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(req.uri, format!("/v{version}"));
        // What Squid sends on too: no Proxy-Connection, a Via; the request goes up in 1.1.
        assert_eq!(req.header("proxy-connection"), None, "{req:?}");
        assert_eq!(req.header("via"), Some("1.1 eggrd"));
        assert_eq!(req.header("user-agent"), Some("compat"));
        assert_eq!(req.version, "HTTP/1.1");
        // Unlike Squid, the client's address is not passed on.
        assert_eq!(req.header("x-forwarded-for"), None, "{req:?}");
    }
}
