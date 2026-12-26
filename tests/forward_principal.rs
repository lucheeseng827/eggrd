//! B4: `auth.forward_principal` tells the app who called. The app sees the principal the access
//! log records, for every auth mode here (mTLS is in client_auth.rs), and never a copy a client
//! wrote: of the configured header, or of `X-EdgeGuard-Principal`, forwarding on or off.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, HeaderValue, Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use edgeguard::config::Config;
use edgeguard::{build_router, build_state};

/// Every request's headers, each name with its values in order.
type Seen = Arc<Mutex<Vec<Map<String, Value>>>>;

/// An upstream that records each request's headers; an upgrade request gets a `101`.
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

const SECRET: &str = "a-test-secret-of-sufficient-length";

fn cfg(up: SocketAddr, mode: &str, forward: &str) -> Config {
    let mut c = Config::default();
    c.server.upstream = format!("http://{up}");
    c.ratelimit.enabled = false;
    c.validation.websocket_passthrough = true;
    c.auth.mode = mode.into();
    c.auth.forward_principal = forward.into();
    c.auth.api_keys = vec!["key-alpha".into()];
    c.auth.users = BTreeMap::from([("admin".to_string(), "secret".to_string())]);
    c.auth.jwt.secret = SECRET.into();
    c
}

async fn edge(cfg: Config) -> SocketAddr {
    let app = build_router(build_state(Arc::new(cfg)).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    addr
}

/// A request with `headers` and two forged principal headers, `forged` copies of each of
/// `x-edgeguard-principal` and `x-user`. The status and what the app saw.
async fn send(
    edge: SocketAddr,
    seen: &Seen,
    headers: &[(&str, &str)],
) -> (u16, Map<String, Value>) {
    let mut req = edgeguard::tls::reqwest_client()
        .get(format!("http://{edge}/"))
        .header("x-edgeguard-principal", "admin")
        .header("x-edgeguard-principal", "root")
        .header("x-user", "admin");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let status = req.send().await.unwrap().status().as_u16();
    let app = seen.lock().unwrap().last().cloned().unwrap_or_default();
    (status, app)
}

fn jwt(sub: &str) -> String {
    encode(
        &Header::new(Algorithm::HS256),
        &json!({"sub": sub, "exp": 4_000_000_000u64}),
        &EncodingKey::from_secret(SECRET.as_bytes()),
    )
    .unwrap()
}

#[tokio::test]
async fn each_auth_mode_tells_the_app_its_principal_and_only_that() {
    let (up, seen) = recorder().await;

    let e = edge(cfg(up, "apikey", "X-EdgeGuard-Principal")).await;
    let (status, app) = send(e, &seen, &[("x-api-key", "key-alpha")]).await;
    assert_eq!(status, 200);
    let p = app["x-edgeguard-principal"].as_array().unwrap();
    assert_eq!(p.len(), 1, "one value, the edge's: {p:?}");
    let p = p[0].as_str().unwrap();
    assert!(
        p.starts_with("apikey:") && !p.contains("key-alpha"),
        "an id, never the key: {p}"
    );

    let e = edge(cfg(up, "basic", "X-EdgeGuard-Principal")).await;
    let basic = format!("Basic {}", base64_encode("admin:secret"));
    let (status, app) = send(e, &seen, &[("authorization", &basic)]).await;
    assert_eq!(status, 200);
    assert_eq!(app["x-edgeguard-principal"], json!(["admin"]));

    let e = edge(cfg(up, "jwt", "X-EdgeGuard-Principal")).await;
    let bearer = format!("Bearer {}", jwt("user-42"));
    let (status, app) = send(e, &seen, &[("authorization", &bearer)]).await;
    assert_eq!(status, 200);
    assert_eq!(app["x-edgeguard-principal"], json!(["user-42"]));
    // A subject a header cannot carry as is arrives percent-encoded, `%` included.
    let bearer = format!("Bearer {}", jwt("José 100%"));
    let (_, app) = send(e, &seen, &[("authorization", &bearer)]).await;
    assert_eq!(app["x-edgeguard-principal"], json!(["Jos%C3%A9%20100%25"]));
}

#[tokio::test]
async fn a_client_copy_never_reaches_the_app() {
    let (up, seen) = recorder().await;

    // Anonymous: nothing to tell, and the forged copies go.
    let e = edge(cfg(up, "none", "X-EdgeGuard-Principal")).await;
    let (status, app) = send(e, &seen, &[]).await;
    assert_eq!(status, 200);
    assert!(!app.contains_key("x-edgeguard-principal"), "{app:?}");

    // Anonymous with another name: that one goes too.
    let e = edge(cfg(up, "none", "X-User")).await;
    let (_, app) = send(e, &seen, &[]).await;
    assert!(!app.contains_key("x-user"), "{app:?}");

    // Forwarding off: the documented header is still dropped (another one passes as any would).
    let e = edge(cfg(up, "apikey", "")).await;
    let (_, app) = send(e, &seen, &[("x-api-key", "key-alpha")]).await;
    assert!(!app.contains_key("x-edgeguard-principal"), "{app:?}");
    assert_eq!(app["x-user"], json!(["admin"]));

    // Another name: it carries the principal, and X-EdgeGuard-Principal is still dropped.
    let e = edge(cfg(up, "basic", "X-User")).await;
    let basic = format!("Basic {}", base64_encode("admin:secret"));
    let (_, app) = send(e, &seen, &[("authorization", &basic)]).await;
    assert_eq!(app["x-user"], json!(["admin"]));
    assert!(!app.contains_key("x-edgeguard-principal"), "{app:?}");
}

#[tokio::test]
async fn a_websocket_handshake_carries_it_too() {
    let (up, seen) = recorder().await;
    let e = edge(cfg(up, "apikey", "X-EdgeGuard-Principal")).await;
    let mut s = TcpStream::connect(e).await.unwrap();
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: edge\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\
          X-API-Key: key-alpha\r\nX-EdgeGuard-Principal: admin\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = [0u8; 12];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 101");
    let app = seen.lock().unwrap().last().cloned().unwrap();
    let p = app["x-edgeguard-principal"].as_array().unwrap();
    assert_eq!(p.len(), 1);
    assert!(p[0].as_str().unwrap().starts_with("apikey:"), "{p:?}");
}

#[test]
fn a_header_the_edge_owns_or_no_header_at_all_is_refused() {
    for (name, why) in [
        ("Authorization", "sets, strips or authenticates by"),
        ("X-Forwarded-For", "sets, strips or authenticates by"),
        (
            "x-forwarded-client-cert",
            "sets, strips or authenticates by",
        ),
        ("not a header", "not a header name"),
    ] {
        let mut c = Config::default();
        c.auth.forward_principal = name.into();
        let err = build_state(Arc::new(c)).err().expect("refused");
        let text = format!("{err:#}");
        assert!(
            text.contains("auth.forward_principal") && text.contains(why),
            "{name}: {text}"
        );
    }
}

fn base64_encode(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}
