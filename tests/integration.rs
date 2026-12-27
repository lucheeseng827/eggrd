//! Integration tests: drive the real proxy pipeline (`build_state` + `build_router`, the
//! same entry points the binary uses) against an in-process stub upstream, and assert the
//! end-to-end request/response behavior.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Body,
    http::{header, HeaderValue, Request, Response, StatusCode},
    routing::any,
    Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::json;
use tokio::net::TcpListener;

use edgeguard::config::{
    AuthCfg, BudgetCfg, Config, CorsCfg, HeadersCfg, JwtCfg, KeyEntryCfg, LlmCfg, ModelPrice,
    PerKeyRateLimit, RateLimitCfg, RouteRateLimit, ServerCfg, UpstreamRoute, ValidationCfg, WafCfg,
    WafRule,
};
use edgeguard::{build_admin_router, build_public_router, build_router, build_state};

/// Stub upstream: 200 + a body, plus a `Set-Cookie` and the leaky headers EdgeGuard should
/// harden/strip on the way back out.
async fn spawn_upstream() -> SocketAddr {
    async fn handler() -> Response<Body> {
        let mut resp = Response::new(Body::from("hello from upstream"));
        let h = resp.headers_mut();
        h.insert(header::SET_COOKIE, HeaderValue::from_static("sid=abc123"));
        h.insert("server", HeaderValue::from_static("UpstreamServer/9.9"));
        h.insert("x-powered-by", HeaderValue::from_static("Express"));
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// An upstream that echoes back the request target it received, so a test can assert what the
/// proxy actually forwarded rather than what it logged.
async fn spawn_echo_target_upstream() -> SocketAddr {
    async fn handler(req: Request<Body>) -> Response<Body> {
        Response::new(Body::from(
            req.uri()
                .path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_default(),
        ))
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// Spawn EdgeGuard with `cfg`; return its bound address.
async fn spawn_proxy(cfg: Config) -> SocketAddr {
    let state = build_state(Arc::new(cfg)).unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

/// Spawn EdgeGuard with `cfg`, returning its address **and** a handle to the shared quota verdict,
/// so a test can flip `over_quota` and assert the proxy's hard-stop gate.
async fn spawn_proxy_with_quota(cfg: Config) -> (SocketAddr, Arc<edgeguard::cp::QuotaState>) {
    let state = build_state(Arc::new(cfg)).unwrap();
    let quota = state.quota.clone();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (addr, quota)
}

/// Stub upstream that sleeps `delay` before responding, to exercise the upstream timeout.
/// Plain upstream that **counts** the requests it receives.
///
/// The LLM gates got this treatment first; this is the same instrument for the gates in front of
/// an ordinary app. Every rejection the proxy makes is supposed to happen before the upstream is
/// touched — that is the point of a front door — but the tests only ever checked the status the
/// client got back, which is identical whether the gate ran first or last.
async fn spawn_counting_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = hits.clone();
    let app = Router::new().fallback(any(move || {
        let seen = seen.clone();
        async move {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            "upstream"
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, hits)
}

async fn spawn_slow_upstream(delay: Duration) -> SocketAddr {
    let app = Router::new().fallback(any(move || async move {
        tokio::time::sleep(delay).await;
        "slow"
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// An address that refuses connections, to simulate a down upstream.
///
/// This used to bind an ephemeral port and drop it, which is racy: the OS is free to hand that
/// just-freed port to the next listener, and with enough concurrent tests it does. The "dead"
/// upstream then answers `200` and `bad_gateway_when_upstream_down` fails claiming the proxy
/// returned the wrong status — pointing at the proxy when the fault is in the fixture.
///
/// Port 1 is privileged and unallocated, so nothing in the suite can take it and connections are
/// refused immediately rather than timing out.
async fn dead_addr() -> SocketAddr {
    "127.0.0.1:1".parse().unwrap()
}

/// Baseline config: Basic auth with one user, rate limiting off (so a shared limiter token
/// can't make assertions flaky — the 429 test turns it on explicitly).
fn base_cfg(upstream: String) -> Config {
    Config {
        server: ServerCfg {
            upstream,
            ..Default::default()
        },
        auth: AuthCfg {
            mode: "basic".into(),
            users: BTreeMap::from([("admin".to_string(), "secret".to_string())]),
            ..Default::default()
        },
        ratelimit: RateLimitCfg {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn basic(user: &str, pass: &str) -> String {
    format!("Basic {}", B64.encode(format!("{user}:{pass}")))
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

async fn send(addr: SocketAddr, method: &str, path: &str, auth: Option<&str>, body: Bytes) -> Resp {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    if let Some(a) = auth {
        builder = builder.header(header::AUTHORIZATION, a);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).to_string(),
    }
}

async fn get(addr: SocketAddr, auth: Option<&str>) -> Resp {
    send(addr, "GET", "/", auth, Bytes::new()).await
}

/// The opt-in managed-mode quota hard-stop: when the shared verdict flips to over-quota, the proxy
/// returns `429` (with a `Retry-After` hint) for the tenant's traffic, while the internal ops
/// endpoints keep serving; clearing the verdict restores service.
#[tokio::test]
async fn over_quota_hard_stops_with_429() {
    use std::sync::atomic::Ordering;

    let upstream = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{upstream}"));
    cfg.control_plane.enforce_quota = true;
    let (addr, quota) = spawn_proxy_with_quota(cfg).await;

    // Under quota -> authenticated request proxies normally.
    let ok = get(addr, Some(&basic("admin", "secret"))).await;
    assert_eq!(ok.status, StatusCode::OK);

    // Over quota -> hard stop, before auth even (the whole tenant is paused), with a reset hint.
    quota.over_quota.store(true, Ordering::Relaxed);
    quota.reset_epoch.store(4_000_000_000, Ordering::Relaxed);
    let blocked = get(addr, Some(&basic("admin", "secret"))).await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers.get(header::RETRY_AFTER).is_some());
    // Even an unauthenticated request is paused (the gate runs before auth).
    assert_eq!(get(addr, None).await.status, StatusCode::TOO_MANY_REQUESTS);

    // Ops endpoints are exempt — health checks must not flap when a tenant is over quota.
    let health = send(addr, "GET", "/__edgeguard/health", None, Bytes::new()).await;
    assert_eq!(health.status, StatusCode::OK);

    // Clearing the verdict (next successful poll) restores normal service.
    quota.over_quota.store(false, Ordering::Relaxed);
    let restored = get(addr, Some(&basic("admin", "secret"))).await;
    assert_eq!(restored.status, StatusCode::OK);
}

/// With `enforce_quota` off (the default), an over-quota verdict is ignored — metering without a cap.
#[tokio::test]
async fn quota_not_enforced_when_disabled() {
    use std::sync::atomic::Ordering;

    let upstream = spawn_upstream().await;
    let cfg = base_cfg(format!("http://{upstream}")); // enforce_quota defaults to false
    let (addr, quota) = spawn_proxy_with_quota(cfg).await;
    quota.over_quota.store(true, Ordering::Relaxed);
    // The gate is inert, so the request still proxies.
    assert_eq!(
        get(addr, Some(&basic("admin", "secret"))).await.status,
        StatusCode::OK
    );
}

/// Send a request with arbitrary headers (for the API-key / JWT / header-size tests).
async fn send_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> Resp {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let rheaders = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers: rheaders,
        body: String::from_utf8_lossy(&bytes).to_string(),
    }
}

/// Sign an HS256 JWT for the JWT-gate test.
fn sign_hs256(secret: &str, claims: serde_json::Value) -> String {
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

fn far_future() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600
}

#[tokio::test]
async fn api_key_gate_accepts_known_keys_only() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "apikey".into(),
        api_keys: vec!["sk_test_123".into()],
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // No key -> 401.
    assert_eq!(get(proxy, None).await.status, StatusCode::UNAUTHORIZED);
    // Custom header.
    assert_eq!(
        send_with_headers(
            proxy,
            "GET",
            "/",
            &[("x-api-key", "sk_test_123")],
            Bytes::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    // Authorization: Bearer.
    assert_eq!(
        send_with_headers(
            proxy,
            "GET",
            "/",
            &[("authorization", "Bearer sk_test_123")],
            Bytes::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    // Wrong key -> 401.
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-api-key", "wrong")], Bytes::new())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

/// `auth.jwt.require`: a verified token without the scope is refused `403`, says which scope it
/// needed (RFC 6750 `insufficient_scope`), and is counted as its own outcome; one with it passes.
#[tokio::test]
async fn jwt_required_scope_refuses_a_valid_token_without_it() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "jwt".into(),
        jwt: JwtCfg {
            algorithm: "HS256".into(),
            secret: "integration-secret".into(),
            issuer: "edgeguard-it".into(),
            require: [(
                "scope".to_string(),
                edgeguard::config::ClaimValues::One("api:write".into()),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        },
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;
    let call = |scope: &'static str| async move {
        let token = sign_hs256(
            "integration-secret",
            json!({ "sub": "alice", "iss": "edgeguard-it", "exp": far_future(), "scope": scope }),
        );
        send_with_headers(
            proxy,
            "GET",
            "/",
            &[("authorization", &format!("Bearer {token}"))],
            Bytes::new(),
        )
        .await
    };

    let read_only = call("api:read").await;
    assert_eq!(read_only.status, StatusCode::FORBIDDEN);
    assert_eq!(
        read_only.headers.get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer error=\"insufficient_scope\", scope=\"api:write\""
    );
    assert_eq!(call("api:read api:write").await.status, StatusCode::OK);
    // An invalid token is still a 401, not a 403: the claims of one are nobody's word.
    let forged = sign_hs256(
        "not-the-secret",
        json!({ "sub": "mallory", "iss": "edgeguard-it", "exp": far_future(), "scope": "api:write" }),
    );
    assert_eq!(
        send_with_headers(
            proxy,
            "GET",
            "/",
            &[("authorization", &format!("Bearer {forged}"))],
            Bytes::new()
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let m = scrape_until(
        proxy,
        "edgeguard_requests_total{outcome=\"insufficient_scope\"} 1\n",
    )
    .await;
    assert!(
        m.contains("edgeguard_requests_total{outcome=\"insufficient_scope\"} 1\n"),
        "{m}"
    );
}

#[tokio::test]
async fn jwt_gate_hs256_validates_bearer_tokens() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "jwt".into(),
        jwt: JwtCfg {
            algorithm: "HS256".into(),
            secret: "integration-secret".into(),
            issuer: "edgeguard-it".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // Missing token -> 401 with a Bearer challenge.
    let none = get(proxy, None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        none.headers.get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );

    // Valid token -> 200.
    let token = sign_hs256(
        "integration-secret",
        json!({ "sub": "alice", "iss": "edgeguard-it", "exp": far_future() }),
    );
    assert_eq!(
        send_with_headers(
            proxy,
            "GET",
            "/",
            &[("authorization", &format!("Bearer {token}"))],
            Bytes::new()
        )
        .await
        .status,
        StatusCode::OK
    );

    // Token signed with the wrong secret -> 401.
    let forged = sign_hs256(
        "not-the-secret",
        json!({ "sub": "mallory", "iss": "edgeguard-it", "exp": far_future() }),
    );
    assert_eq!(
        send_with_headers(
            proxy,
            "GET",
            "/",
            &[("authorization", &format!("Bearer {forged}"))],
            Bytes::new()
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn per_route_rate_limit_overrides_global() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "none".into(),
        ..Default::default()
    };
    // Generous global limit, strict override on /api/.
    cfg.ratelimit = RateLimitCfg {
        enabled: true,
        rate: "1000/min".into(),
        burst: 1000,
        routes: vec![RouteRateLimit {
            path: "/api/".into(),
            rate: "1/min".into(),
            burst: 1,
            ..Default::default()
        }],
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // /api/ is capped at a burst of 1.
    assert_eq!(
        send(proxy, "GET", "/api/x", None, Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(proxy, "GET", "/api/x", None, Bytes::new())
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // A non-/api/ path uses the generous global limit and still passes.
    assert_eq!(
        send(proxy, "GET", "/public", None, Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn per_key_rate_limit_is_keyed_by_principal() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "apikey".into(),
        api_keys: vec!["key-a".into(), "key-b".into()],
        ..Default::default()
    };
    cfg.ratelimit = RateLimitCfg {
        enabled: true,
        rate: "1000/min".into(), // generous per-IP so only the per-key cap trips
        burst: 1000,
        per_key: PerKeyRateLimit {
            enabled: true,
            rate: "1/min".into(),
            burst: 1,
        },
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // key-a: first request OK, second rejected by its own per-key bucket.
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-api-key", "key-a")], Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-api-key", "key-a")], Bytes::new())
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // key-b has an independent bucket and is unaffected.
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-api-key", "key-b")], Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn max_header_bytes_rejects_oversized_headers() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "none".into(),
        ..Default::default()
    };
    cfg.validation.max_header_bytes = "256B".into();
    let proxy = spawn_proxy(cfg).await;

    // A minimal request is comfortably under the cap.
    assert_eq!(get(proxy, None).await.status, StatusCode::OK);
    // A single oversized header trips the cap -> 431.
    let big = "a".repeat(400);
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-pad", big.as_str())], Bytes::new())
            .await
            .status,
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );
}

#[tokio::test]
async fn csp_report_only_header_and_report_uri() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.headers = HeadersCfg {
        csp: "default-src 'self'".into(),
        csp_report_only: true,
        csp_report_uri: "/__edgeguard/csp-report".into(),
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;
    let r = get(proxy, Some(&basic("admin", "secret"))).await;
    assert_eq!(r.status, StatusCode::OK);

    // Report-only: the enforcing header is absent, the report-only one present and carries the
    // appended report-uri directive.
    assert!(!r.headers.contains_key("content-security-policy"));
    let cspro = r
        .headers
        .get("content-security-policy-report-only")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cspro.contains("default-src 'self'"), "{cspro}");
    assert!(
        cspro.contains("report-uri /__edgeguard/csp-report"),
        "{cspro}"
    );
}

#[tokio::test]
async fn csp_report_sink_accepts_and_counts_reports() {
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;

    let report = r#"{"csp-report":{"violated-directive":"script-src","blocked-uri":"https://evil.example"}}"#;
    let r = send(
        proxy,
        "POST",
        "/__edgeguard/csp-report",
        None,
        Bytes::from_static(report.as_bytes()),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    // The metrics endpoint reflects the received report.
    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert_eq!(m.status, StatusCode::OK);
    assert!(
        m.body.contains("edgeguard_csp_reports_total 1"),
        "{}",
        m.body
    );
}

/// The sink is public, so one client cannot flood it: past its budget it answers 429. A body that
/// is not a CSP report is accepted (browsers ignore the status) but counted as dropped.
#[tokio::test]
async fn csp_report_sink_limits_a_flooding_client_and_drops_non_reports() {
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;
    let report = r#"{"csp-report":{"violated-directive":"script-src","blocked-uri":"https://evil.example"}}"#;

    let junk = send(
        proxy,
        "POST",
        "/__edgeguard/csp-report",
        None,
        Bytes::from_static(b"not a report"),
    )
    .await;
    assert_eq!(junk.status, StatusCode::NO_CONTENT);

    let mut accepted = 0;
    let mut limited = 0;
    let started = std::time::Instant::now();
    for _ in 0..100 {
        let r = send(
            proxy,
            "POST",
            "/__edgeguard/csp-report",
            None,
            Bytes::from_static(report.as_bytes()),
        )
        .await;
        match r.status {
            StatusCode::NO_CONTENT => accepted += 1,
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    // The junk body spent one of the burst; refill during the loop (PER_CLIENT_PER_MINUTE / 60 a
    // second) admits a few more, as many as the time the loop took allows — a slow runner must not
    // turn a correct limiter into a failure.
    let burst = edgeguard::csp_sink::PER_CLIENT_BURST as usize;
    let per_sec = f64::from(edgeguard::csp_sink::PER_CLIENT_PER_MINUTE) / 60.0;
    let refilled = (started.elapsed().as_secs_f64() * per_sec).ceil() as usize + 1;
    assert!(
        (burst - 1..=burst - 1 + refilled).contains(&accepted),
        "accepted {accepted}, refill allowance {refilled}"
    );
    assert_eq!(accepted + limited, 100);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body.contains(&format!(
            "edgeguard_csp_reports_dropped_total{{reason=\"rate_limited\"}} {limited}"
        )),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_csp_reports_dropped_total{reason=\"invalid\"} 1"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn metrics_endpoint_exposes_request_counters() {
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;

    // Drive one authorized request through the pipeline.
    assert_eq!(
        get(proxy, Some(&basic("admin", "secret"))).await.status,
        StatusCode::OK
    );

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert_eq!(m.status, StatusCode::OK);
    assert!(
        m.headers
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("version=0.0.4"),
        "wrong content-type"
    );
    assert!(
        m.body.contains("edgeguard_requests_total{outcome=\"ok\"}"),
        "{}",
        m.body
    );
    assert!(
        m.body.contains("edgeguard_request_duration_seconds_bucket"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn unauthorized_without_credentials() {
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;
    let r = get(proxy, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers.contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn ok_with_credentials_and_hardened_response() {
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;
    let r = get(proxy, Some(&basic("admin", "secret"))).await;

    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "hello from upstream");

    // injected security headers
    assert_eq!(r.headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(r.headers.get("x-frame-options").unwrap(), "DENY");
    assert!(r.headers.contains_key("content-security-policy"));
    assert!(r.headers.contains_key("strict-transport-security"));
    assert!(r.headers.contains_key("referrer-policy"));
    assert!(r.headers.contains_key("permissions-policy"));

    // leaky upstream headers stripped
    assert!(!r.headers.contains_key("server"));
    assert!(!r.headers.contains_key("x-powered-by"));

    // cookie hardened
    let cookie = r.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(cookie.contains("sid=abc123"), "{cookie}");
    assert!(cookie.contains("Secure"), "{cookie}");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite"), "{cookie}");
}

/// The static-host `_headers` generator (Phase 5) must emit exactly the response-hardening
/// headers the live proxy injects — both go through `proxy::security_headers`. This guards
/// against the generated edge config drifting from runtime behavior.
#[tokio::test]
async fn generated_headers_file_matches_proxy_injected_headers() {
    use edgeguard::generate::{generate, Target};

    // Parse the generated `_headers` body into name(lowercased) -> value. Header lines are
    // indented two spaces ("  Name: Value"); comment lines and the `/*` glob are skipped.
    let cfg = base_cfg(String::new());
    let generated = generate(&cfg, Target::Headers);
    let mut want: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for line in generated.lines() {
        if let Some(rest) = line.strip_prefix("  ") {
            if let Some((name, value)) = rest.split_once(": ") {
                want.insert(name.to_ascii_lowercase(), value.to_string());
            }
        }
    }
    assert!(
        !want.is_empty(),
        "generator produced no headers:\n{generated}"
    );

    // Compare against what the live proxy actually sets on a real response.
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;
    let r = get(proxy, Some(&basic("admin", "secret"))).await;
    assert_eq!(r.status, StatusCode::OK);
    for (name, value) in &want {
        let got = r
            .headers
            .get(name)
            .unwrap_or_else(|| panic!("proxy did not set generated header {name}"));
        assert_eq!(got.to_str().unwrap(), value, "value mismatch for {name}");
    }
}

#[tokio::test]
async fn too_many_requests_over_the_limit() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.ratelimit = RateLimitCfg {
        enabled: true,
        rate: "1/min".into(),
        burst: 1,
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;
    let auth = basic("admin", "secret");

    // burst of 1: the first request consumes the only cell, the second is rejected.
    assert_eq!(get(proxy, Some(&auth)).await.status, StatusCode::OK);
    assert_eq!(
        get(proxy, Some(&auth)).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn payload_too_large_over_body_limit() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.validation.max_body = "8B".into();
    let proxy = spawn_proxy(cfg).await;

    let r = send(
        proxy,
        "POST",
        "/",
        Some(&basic("admin", "secret")),
        Bytes::from_static(b"way more than eight bytes"),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn method_not_allowed_when_not_in_allowlist() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.validation.allow_methods = vec!["GET".into()];
    let proxy = spawn_proxy(cfg).await;

    let r = send(
        proxy,
        "DELETE",
        "/",
        Some(&basic("admin", "secret")),
        Bytes::new(),
    )
    .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn bad_gateway_when_upstream_down() {
    let proxy = spawn_proxy(base_cfg(format!("http://{}", dead_addr().await))).await;
    let r = get(proxy, Some(&basic("admin", "secret"))).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn gateway_timeout_when_upstream_stalls() {
    // Upstream sleeps far longer than the configured timeout -> 504, not a hang.
    let up = spawn_slow_upstream(Duration::from_secs(30)).await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.validation.upstream_timeout = "100ms".into();
    let proxy = spawn_proxy(cfg).await;
    let r = get(proxy, Some(&basic("admin", "secret"))).await;
    assert_eq!(r.status, StatusCode::GATEWAY_TIMEOUT);
}

#[tokio::test]
async fn health_is_always_ok() {
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;
    let r = send(proxy, "GET", "/__edgeguard/health", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "ok");
}

#[tokio::test]
async fn readiness_reflects_upstream_reachability() {
    // Up: probe succeeds -> 200.
    let up = spawn_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;
    let r = send(proxy, "GET", "/__edgeguard/ready", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::OK);

    // Down: probe fails -> 503.
    let proxy_down = spawn_proxy(base_cfg(format!("http://{}", dead_addr().await))).await;
    let r = send(proxy_down, "GET", "/__edgeguard/ready", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn readiness_fails_while_draining_and_health_stays_ok() {
    // A load balancer must stop sending new traffic the moment shutdown begins, while liveness
    // stays green so the platform does not kill the process mid-drain.
    let up = spawn_upstream().await;
    let state = build_state(Arc::new(base_cfg(format!("http://{up}")))).unwrap();
    let draining = state.draining.clone();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let r = send(proxy, "GET", "/__edgeguard/ready", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::OK);

    draining.store(true, std::sync::atomic::Ordering::Release);
    let r = send(proxy, "GET", "/__edgeguard/ready", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let r = send(proxy, "GET", "/__edgeguard/health", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::OK);
}

/// Baseline for the WAF tests: no auth (so an attack-shaped request reaches the WAF step),
/// rate limiting off, pointed at `up`.
fn waf_base(up: SocketAddr) -> Config {
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "none".into(),
        ..Default::default()
    };
    cfg
}

#[tokio::test]
async fn waf_off_by_default_allows_attack_shaped_requests() {
    let up = spawn_upstream().await;
    // No [waf] config at all -> mode defaults to "off".
    let proxy = spawn_proxy(waf_base(up)).await;

    // A blatant SQLi payload is forwarded untouched while the WAF is off.
    let r = send(
        proxy,
        "GET",
        "/items?q=1%20UNION%20SELECT%20pw%20FROM%20users",
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "hello from upstream");
}

#[tokio::test]
async fn waf_block_mode_rejects_sqli_with_403_and_counts_it() {
    let up = spawn_upstream().await;
    let mut cfg = waf_base(up);
    cfg.waf = WafCfg {
        mode: "block".into(),
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // A benign request still passes.
    assert_eq!(
        send(proxy, "GET", "/healthy", None, Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    // SQLi in the (percent-encoded) query string -> 403.
    let r = send(proxy, "GET", "/items?id=1%20OR%201%3D1", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // The block shows up in both the WAF metric and the request-outcome metric.
    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body.contains("edgeguard_waf_hits_total{rule=\"sqli\"} 1"),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_requests_total{outcome=\"forbidden\"} 1"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn waf_report_mode_forwards_but_counts_the_match() {
    let up = spawn_upstream().await;
    let mut cfg = waf_base(up);
    cfg.waf = WafCfg {
        mode: "report".into(),
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // XSS payload: report mode does NOT block — the request is forwarded (200) ...
    let r = send(
        proxy,
        "GET",
        "/p?c=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "hello from upstream");

    // ... but the match is counted, and nothing was recorded as forbidden.
    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body.contains("edgeguard_waf_hits_total{rule=\"xss\"} 1"),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_requests_total{outcome=\"forbidden\"} 0"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn waf_custom_deny_pattern_blocks() {
    let up = spawn_upstream().await;
    let mut cfg = waf_base(up);
    cfg.waf = WafCfg {
        mode: "block".into(),
        // Disable the built-ins to prove the custom rule is what fires.
        sqli: false,
        xss: false,
        path_traversal: false,
        rules: vec![WafRule {
            id: "no-wp".into(),
            pattern: r"(?i)/wp-(admin|login)".into(),
            target: "path".into(),
        }],
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    assert_eq!(
        send(proxy, "GET", "/app/home", None, Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(proxy, "GET", "/wp-admin/setup.php", None, Bytes::new())
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_waf_hits_total{rule=\"custom\"} 1"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn waf_inspect_body_blocks_payload_in_post_body() {
    let up = spawn_upstream().await;
    let mut cfg = waf_base(up);
    cfg.waf = WafCfg {
        mode: "block".into(),
        inspect_body: true,
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // A clean body passes; an XSS payload in the body is blocked once body inspection is on.
    assert_eq!(
        send(
            proxy,
            "POST",
            "/submit",
            None,
            Bytes::from_static(b"name=alice")
        )
        .await
        .status,
        StatusCode::OK
    );
    let r = send(
        proxy,
        "POST",
        "/submit",
        None,
        Bytes::from_static(b"bio=<script>steal(document.cookie)</script>"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

// --- Phase 4: distributed (shared-store) limiter ---

#[tokio::test]
async fn distributed_memory_store_enforces_ip_limit_through_pipeline() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "none".into(),
        ..Default::default()
    };
    cfg.ratelimit = RateLimitCfg {
        enabled: true,
        rate: "1/min".into(),
        burst: 1,
        store: "memory".into(), // shared-store path, in-process backend
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // burst of 1 via the shared store: first OK, second 429 — same semantics as the local limiter.
    assert_eq!(
        send(proxy, "GET", "/", None, Bytes::new()).await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(proxy, "GET", "/", None, Bytes::new()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // The rejection is recorded under the "ip" scope, just like the governor limiter.
    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_ratelimit_hits_total{scope=\"ip\"} 1"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn distributed_memory_store_enforces_per_key_limit_through_pipeline() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "apikey".into(),
        api_keys: vec!["key-a".into(), "key-b".into()],
        ..Default::default()
    };
    cfg.ratelimit = RateLimitCfg {
        enabled: true,
        rate: "1000/min".into(), // generous per-IP so only the per-key cap trips
        burst: 1000,
        per_key: PerKeyRateLimit {
            enabled: true,
            rate: "1/min".into(),
            burst: 1,
        },
        store: "memory".into(),
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // key-a: first OK, second rejected by its own shared-store per-key bucket.
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-api-key", "key-a")], Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-api-key", "key-a")], Bytes::new())
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // key-b has an independent bucket.
    assert_eq!(
        send_with_headers(proxy, "GET", "/", &[("x-api-key", "key-b")], Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn unknown_ratelimit_store_is_rejected_at_build() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.ratelimit = RateLimitCfg {
        enabled: true,
        store: "dynamodb".into(),
        ..Default::default()
    };
    // A typo'd store must fail fast rather than silently disable rate limiting.
    assert!(build_state(Arc::new(cfg)).is_err());
}

// --- Phase 4: public/private service split ---

/// Spawn the split topology: the public router (proxy + CSP sink) and the admin router
/// (health/ready/metrics) on two separate listeners sharing one `AppState`.
async fn spawn_split(cfg: Config) -> (SocketAddr, SocketAddr) {
    let state = build_state(Arc::new(cfg)).unwrap();
    let public = build_public_router(state.clone());
    let admin = build_admin_router(state);

    let pub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            pub_listener,
            public.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(admin_listener, admin).await.unwrap();
    });

    (pub_addr, admin_addr)
}

#[tokio::test]
async fn public_private_split_serves_internal_endpoints_only_on_admin() {
    let up = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth = AuthCfg {
        mode: "none".into(),
        ..Default::default()
    };
    let (public, admin) = spawn_split(cfg).await;

    // Public listener: the ops endpoints are NOT exposed ...
    assert_eq!(
        send(public, "GET", "/__edgeguard/metrics", None, Bytes::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(public, "GET", "/__edgeguard/health", None, Bytes::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // ... but the proxy works, and the browser-facing CSP sink stays public.
    assert_eq!(
        send(public, "GET", "/anything", None, Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(
            public,
            "POST",
            "/__edgeguard/csp-report",
            None,
            Bytes::from_static(b"{}")
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );

    // Admin listener: serves the ops endpoints ...
    assert_eq!(
        send(admin, "GET", "/__edgeguard/health", None, Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(admin, "GET", "/__edgeguard/metrics", None, Bytes::new())
            .await
            .status,
        StatusCode::OK
    );
    // ... and does NOT proxy arbitrary paths (no fallback).
    assert_eq!(
        send(admin, "GET", "/anything", None, Bytes::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

/// Raw-TCP `text/event-stream` upstream: writes one chunk immediately, waits `gap`, then writes
/// a second chunk and ends the chunked body. Lets a test observe whether the proxy forwards the
/// first event before the upstream has finished (streamed) or only after (buffered). Hand-rolled
/// over `TcpStream` so no stream/SSE helper crate is needed.
async fn spawn_sse_upstream(gap: Duration) -> SocketAddr {
    spawn_chunked_upstream(gap, "text/event-stream", b"data: one\n\n", b"data: two\n\n").await
}

/// Raw-TCP chunked upstream of any `content_type`: writes `first`, waits `gap`, writes `second`.
async fn spawn_chunked_upstream(
    gap: Duration,
    content_type: &'static str,
    first: &'static [u8],
    second: &'static [u8],
) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn write_chunk(sock: &mut tokio::net::TcpStream, data: &[u8]) {
        sock.write_all(format!("{:x}\r\n", data.len()).as_bytes())
            .await
            .unwrap();
        sock.write_all(data).await.unwrap();
        sock.write_all(b"\r\n").await.unwrap();
        sock.flush().await.unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                // Drain the request head (a GET fits in one read); we don't parse it.
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: {content_type}\r\n\
                     Transfer-Encoding: chunked\r\n\r\n"
                );
                // The proxy may hang up early (a capped stream); that is not this task's failure.
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                write_chunk(&mut sock, first).await;
                tokio::time::sleep(gap).await;
                write_chunk(&mut sock, second).await;
                sock.write_all(b"0\r\n\r\n").await.unwrap(); // terminating chunk
                sock.flush().await.unwrap();
            });
        }
    });
    addr
}

/// Read a response body frame-by-frame, returning (full text, time-to-first-byte, time-to-last)
/// measured from `start` — which must be taken *before* the request is sent, so a buffered proxy
/// (headers+body delivered together at the end) shows a late first byte rather than an instant one.
async fn read_streamed(
    resp: Response<hyper::body::Incoming>,
    start: std::time::Instant,
) -> (String, Duration, Duration) {
    let mut body = resp.into_body();
    let (mut first, mut last, mut text) = (None, Duration::ZERO, String::new());
    while let Some(frame) = body.frame().await {
        let frame = frame.unwrap();
        if let Some(data) = frame.data_ref() {
            if !data.is_empty() {
                let t = start.elapsed();
                first.get_or_insert(t);
                last = t;
                text.push_str(&String::from_utf8_lossy(data));
            }
        }
    }
    (text, first.unwrap_or(Duration::ZERO), last)
}

/// With `stream_passthrough` on, an SSE response is forwarded frame-by-frame: the first event
/// reaches the client well before the upstream sends the last one (time-to-first-byte preserved).
#[tokio::test]
async fn sse_passthrough_streams_frames_as_they_arrive() {
    let gap = Duration::from_millis(500);
    let up = spawn_sse_upstream(gap).await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.validation.stream_passthrough = true;
    let proxy = spawn_proxy(cfg).await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .uri(format!("http://{proxy}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let start = std::time::Instant::now();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (text, first, last) = read_streamed(resp, start).await;

    assert!(
        text.contains("one") && text.contains("two"),
        "got: {text:?}"
    );
    // The two events are separated by `gap`; streaming means we saw the first long before the last.
    assert!(first < gap, "first byte too late: {first:?}");
    assert!(last >= gap, "last byte too early: {last:?}");
    assert!(
        last - first >= gap / 2,
        "frames not separated (buffered?): first={first:?} last={last:?}"
    );
}

/// With passthrough off (default), the same SSE response is buffered: the client gets nothing
/// until the upstream has finished, so the first byte arrives no earlier than the inter-event gap.
#[tokio::test]
async fn buffered_response_withholds_body_until_complete() {
    let gap = Duration::from_millis(500);
    let up = spawn_sse_upstream(gap).await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    // stream_passthrough defaults to false.
    let proxy = spawn_proxy(cfg).await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .uri(format!("http://{proxy}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let start = std::time::Instant::now();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (text, first, _last) = read_streamed(resp, start).await;

    assert!(
        text.contains("one") && text.contains("two"),
        "got: {text:?}"
    );
    assert!(
        first >= gap,
        "body was not buffered — first byte at {first:?}, expected >= {gap:?}"
    );
}

/// CORS: a browser preflight (OPTIONS + Origin + Access-Control-Request-Method) is answered by
/// EdgeGuard directly, *before* auth (preflights carry no credentials), with the matching allow
/// headers — and the actual authenticated response is decorated with Access-Control-Allow-Origin
/// + Vary: Origin. A disallowed origin gets no CORS headers, so the browser blocks it.
#[tokio::test]
async fn cors_preflight_and_decoration() {
    let upstream = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{upstream}")); // basic auth admin/secret
    cfg.cors = CorsCfg {
        enabled: true,
        allow_origins: vec!["https://app.example.com".into()],
        allow_credentials: true,
        ..Default::default()
    };
    let addr = spawn_proxy(cfg).await;

    // Preflight from an allowed origin: 204, no auth required, ACAO echoes the origin, the
    // requested headers are reflected, and the credentials flag is set.
    let pre = send_with_headers(
        addr,
        "OPTIONS",
        "/api/thing",
        &[
            ("origin", "https://app.example.com"),
            ("access-control-request-method", "POST"),
            ("access-control-request-headers", "content-type"),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(pre.status, StatusCode::NO_CONTENT);
    let m = scrape_until(
        addr,
        "edgeguard_requests_total{outcome=\"cors_preflight\"} 1\n",
    )
    .await;
    assert!(
        m.contains("edgeguard_requests_total{outcome=\"cors_preflight\"} 1\n"),
        "{m}"
    );
    assert_eq!(
        pre.headers
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        pre.headers
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .unwrap(),
        "true"
    );
    assert_eq!(
        pre.headers
            .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
            .unwrap(),
        "content-type"
    );

    // Preflight from a disallowed origin: still 204, but no CORS headers (browser refuses it).
    let bad = send_with_headers(
        addr,
        "OPTIONS",
        "/api/thing",
        &[
            ("origin", "https://evil.example"),
            ("access-control-request-method", "POST"),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(bad.status, StatusCode::NO_CONTENT);
    assert!(bad
        .headers
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // Actual authenticated request: response is decorated with ACAO + Vary: Origin.
    let resp = send_with_headers(
        addr,
        "GET",
        "/",
        &[
            ("origin", "https://app.example.com"),
            ("authorization", &basic("admin", "secret")),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(
        resp.headers
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert!(resp
        .headers
        .get_all(header::VARY)
        .iter()
        .any(|v| v.to_str().unwrap().eq_ignore_ascii_case("origin")));
}

/// IP access control: `deny` drops a matching client with `403` before auth, and a non-empty
/// `allow` is a whitelist (a client outside it is rejected even with no auth gate).
#[tokio::test]
async fn ip_access_deny_and_allow() {
    let upstream = spawn_upstream().await;

    // Deny loopback -> 403 (the test client connects from 127.0.0.1 / ::1).
    let mut deny_cfg = base_cfg(format!("http://{upstream}"));
    deny_cfg.auth.mode = "none".into();
    deny_cfg.access.deny = vec!["127.0.0.1/32".into(), "::1/128".into()];
    let denied = spawn_proxy(deny_cfg).await;
    assert_eq!(get(denied, None).await.status, StatusCode::FORBIDDEN);
    // Counted as itself, not as `other` (0.7): a deny spike shows on the dashboards.
    let m = scrape_until(
        denied,
        "edgeguard_requests_total{outcome=\"ip_denied\"} 1\n",
    )
    .await;
    assert!(
        m.contains("edgeguard_requests_total{outcome=\"ip_denied\"} 1\n"),
        "{m}"
    );

    // Allowlist that excludes loopback -> 403 (whitelist semantics).
    let mut allow_other = base_cfg(format!("http://{upstream}"));
    allow_other.auth.mode = "none".into();
    allow_other.access.allow = vec!["10.0.0.0/8".into()];
    let blocked = spawn_proxy(allow_other).await;
    assert_eq!(get(blocked, None).await.status, StatusCode::FORBIDDEN);

    // Allowlist including loopback -> 200.
    let mut allow_lo = base_cfg(format!("http://{upstream}"));
    allow_lo.auth.mode = "none".into();
    allow_lo.access.allow = vec!["127.0.0.1/32".into(), "::1/128".into()];
    let ok = spawn_proxy(allow_lo).await;
    assert_eq!(get(ok, None).await.status, StatusCode::OK);
}

/// A minimal upstream that performs an HTTP `Upgrade` handshake: it answers `101` (echoing the
/// requested `Upgrade` token) and then echoes every byte on the upgraded connection. Lets the
/// WebSocket-passthrough test assert the proxy splices bytes both ways, without pulling in a full
/// WebSocket framing library — the proxy's job is protocol-agnostic byte tunneling after a `101`.
async fn spawn_ws_echo_upstream() -> SocketAddr {
    async fn handler(req: Request<Body>) -> Response<Body> {
        let proto = req.headers().get(header::UPGRADE).cloned();
        let on_upgrade = hyper::upgrade::on(req);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok(upgraded) = on_upgrade.await {
                let mut io = hyper_util::rt::TokioIo::new(upgraded);
                let mut buf = vec![0u8; 1024];
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if io.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        if let Some(p) = proto {
            resp.headers_mut().insert(header::UPGRADE, p);
        }
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// WebSocket / `Upgrade` passthrough: with `validation.websocket_passthrough` on, an upgrade
/// request is forwarded intact, the upstream's `101` reaches the client, and the connection
/// becomes a raw bidirectional tunnel (bytes written by the client are echoed back through the
/// proxy). Uses a raw TCP client so the test isn't tied to a WebSocket client library.
#[tokio::test]
async fn websocket_passthrough_tunnels_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = spawn_ws_echo_upstream().await;
    let mut cfg = base_cfg(format!("http://{upstream}"));
    cfg.auth.mode = "none".into();
    cfg.validation.websocket_passthrough = true;
    let addr = spawn_proxy(cfg).await;

    // Bound the whole exchange: if the proxy regresses and never returns 101 or stops echoing,
    // fail fast with a clear message instead of hanging until the test harness kills us.
    let exchange = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: edgeguard\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
            )
            .await
            .unwrap();

        // Read the response head (up to the blank line that ends the headers).
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.unwrap();
            assert_ne!(n, 0, "connection closed before the 101 head");
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&head);
        assert!(
            head.starts_with("HTTP/1.1 101"),
            "expected 101, got: {head}"
        );

        // The connection is now a raw tunnel — bytes are echoed by the upstream.
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    };
    tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .expect("websocket tunnel did not complete within 5s");
    let m = scrape_until(addr, "edgeguard_requests_total{outcome=\"ws_upgrade\"} 1\n").await;
    assert!(
        m.contains("edgeguard_requests_total{outcome=\"ws_upgrade\"} 1\n"),
        "{m}"
    );
}

/// Upstream that reflects the `X-Request-Id` it received into a response header, so the test can
/// assert EdgeGuard both forwards the id upstream and echoes it to the client.
async fn spawn_reflect_upstream() -> SocketAddr {
    async fn handler(req: Request<Body>) -> Response<Body> {
        let seen = req.headers().get("x-request-id").cloned();
        let mut resp = Response::new(Body::from("ok"));
        if let Some(v) = seen {
            resp.headers_mut().insert("x-saw-request-id", v);
        }
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// A request id is generated when absent, forwarded upstream, and echoed on the response; a
/// well-formed inbound id is reused verbatim end to end (for cross-service log correlation).
#[tokio::test]
async fn request_id_is_generated_echoed_and_forwarded() {
    let upstream = spawn_reflect_upstream().await;
    let mut cfg = base_cfg(format!("http://{upstream}"));
    cfg.auth.mode = "none".into();
    let addr = spawn_proxy(cfg).await;

    // No inbound id -> EdgeGuard generates one, echoes it, and the upstream saw the same value.
    let r = send_with_headers(addr, "GET", "/", &[], Bytes::new()).await;
    let echoed = r
        .headers
        .get("x-request-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!echoed.is_empty());
    assert_eq!(r.headers.get("x-saw-request-id").unwrap(), echoed.as_str());

    // Inbound id -> reused verbatim, client-echoed and upstream-forwarded.
    let r = send_with_headers(
        addr,
        "GET",
        "/",
        &[("x-request-id", "trace-abc-123")],
        Bytes::new(),
    )
    .await;
    assert_eq!(r.headers.get("x-request-id").unwrap(), "trace-abc-123");
    assert_eq!(r.headers.get("x-saw-request-id").unwrap(), "trace-abc-123");
}

/// A trivial upstream that always responds with a fixed label, to tell two upstreams apart.
async fn spawn_labeled_upstream(label: &'static str) -> SocketAddr {
    let app = Router::new().fallback(any(move || async move { label }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// `[[upstreams]]`: a path-prefix override routes matching requests to a second upstream, while
/// everything else falls back to the default upstream.
#[tokio::test]
async fn path_based_upstream_routing() {
    let default_up = spawn_labeled_upstream("default-upstream").await;
    let api_up = spawn_labeled_upstream("api-upstream").await;
    let admin_up = spawn_labeled_upstream("admin-upstream").await;
    let mut cfg = base_cfg(format!("http://{default_up}"));
    cfg.auth.mode = "none".into();
    // Overlapping prefixes, declared broad-first, to prove longest-prefix wins (not declaration
    // order).
    cfg.upstreams = vec![
        UpstreamRoute {
            path: "/api/".into(),
            target: format!("http://{api_up}"),
            ..Default::default()
        },
        UpstreamRoute {
            path: "/api/admin/".into(),
            target: format!("http://{admin_up}"),
            ..Default::default()
        },
    ];
    let addr = spawn_proxy(cfg).await;

    assert_eq!(get(addr, None).await.body, "default-upstream");
    assert_eq!(
        send(addr, "GET", "/api/users", None, Bytes::new())
            .await
            .body,
        "api-upstream"
    );
    // The deeper, more specific prefix wins over the broader `/api/` one.
    assert_eq!(
        send(addr, "GET", "/api/admin/users", None, Bytes::new())
            .await
            .body,
        "admin-upstream"
    );
    // A non-matching prefix still goes to the default.
    assert_eq!(
        send(addr, "GET", "/static/app.js", None, Bytes::new())
            .await
            .body,
        "default-upstream"
    );
}

/// An upstream returning a sizable, compressible body (above the compressor's small-response
/// floor) so the gzip path actually engages.
async fn spawn_big_upstream() -> SocketAddr {
    async fn handler() -> Response<Body> {
        Response::new(Body::from("compress me ".repeat(64)))
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// With `validation.compress_responses` on and a client that advertises `Accept-Encoding: gzip`,
/// a compressible response comes back gzip-encoded.
#[tokio::test]
async fn gzip_compression_when_enabled() {
    let upstream = spawn_big_upstream().await;
    let mut cfg = base_cfg(format!("http://{upstream}"));
    cfg.auth.mode = "none".into();
    cfg.validation.compress_responses = true;
    let addr = spawn_proxy(cfg).await;

    let r = send_with_headers(
        addr,
        "GET",
        "/",
        &[("accept-encoding", "gzip")],
        Bytes::new(),
    )
    .await;
    assert_eq!(
        r.headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
}

// ---- LLM token metering (gateway L0) -----------------------------------------------------

/// Config with `[llm]` metering on and a one-model price book (gpt-4o: $2.50/$10.00 per 1M).
/// Auth off so the test posts without credentials; `stream` toggles SSE passthrough.
fn llm_cfg(upstream: String, stream: bool) -> Config {
    let mut models = BTreeMap::new();
    models.insert(
        "gpt-4o".to_string(),
        ModelPrice {
            input_per_1m: 2.5,
            output_per_1m: 10.0,
            ..Default::default()
        },
    );
    Config {
        server: ServerCfg {
            upstream,
            ..Default::default()
        },
        auth: AuthCfg {
            mode: "none".into(),
            ..Default::default()
        },
        ratelimit: RateLimitCfg {
            enabled: false,
            ..Default::default()
        },
        validation: ValidationCfg {
            stream_passthrough: stream,
            ..Default::default()
        },
        llm: LlmCfg {
            enabled: true,
            api_style: "openai".into(),
            models,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Stub OpenAI-compatible upstream: a non-streaming chat completion carrying a `usage` object.
async fn spawn_llm_upstream() -> SocketAddr {
    async fn handler() -> Response<Body> {
        let body = json!({
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "choices": [{"message": {"role": "assistant", "content": "hi"}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 22, "total_tokens": 33}
        })
        .to_string();
        let mut resp = Response::new(Body::from(body));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// Stub OpenAI-compatible upstream that **counts** the requests it receives.
///
/// The gateway's whole economic argument is that budget, model-allowlist and DLP gates run
/// *before* the provider is called — a request that reaches the provider has already cost money,
/// whatever status the client eventually sees. Every denial test asserted the client's status and
/// the metric, and stated "never reaches the upstream" in a comment, but nothing observed the
/// upstream. A gate that denied *after* forwarding would have passed all of them.
///
/// Returns the address and the hit counter so a test can assert the count is exactly zero.
async fn spawn_counting_llm_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = hits.clone();
    let app = Router::new().fallback(any(move || {
        let seen = seen.clone();
        async move {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = json!({
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "choices": [{"message": {"role": "assistant", "content": "hi"}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 22, "total_tokens": 33}
            })
            .to_string();
            let mut resp = Response::new(Body::from(body));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, hits)
}

/// Stub OpenAI-compatible upstream: an SSE stream whose terminal frame carries `usage`.
async fn spawn_llm_sse_upstream() -> SocketAddr {
    async fn handler() -> Response<Body> {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n\
                   data: {\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":5,\"total_tokens\":12}}\n\n\
                   data: [DONE]\n\n";
        let mut resp = Response::new(Body::from(sse));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// Scrape `/__edgeguard/metrics`, retrying briefly until `needle` appears — for the streamed path,
/// where metering completes when the response body is dropped (just after the client reads it).
async fn scrape_until(proxy: SocketAddr, needle: &str) -> String {
    for _ in 0..40 {
        let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
        if m.body.contains(needle) {
            return m.body;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new())
        .await
        .body
}

#[tokio::test]
async fn llm_meters_non_streaming_tokens_and_cost() {
    let up = spawn_llm_upstream().await;
    let proxy = spawn_proxy(llm_cfg(format!("http://{up}"), false)).await;

    let body =
        Bytes::from_static(br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_tokens_total{direction=\"input\"} 11"),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_llm_tokens_total{direction=\"output\"} 22"),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_llm_requests_total{result=\"metered\"} 1"),
        "{}",
        m.body
    );
    // 11 in @ $2.50/M = 27 micro; 22 out @ $10/M = 220 micro; total 247.
    assert!(
        m.body.contains("edgeguard_llm_cost_microdollars_total 247"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn llm_meters_unpriced_model_tokens_without_cost() {
    let up = spawn_llm_upstream().await;
    let proxy = spawn_proxy(llm_cfg(format!("http://{up}"), false)).await;

    // A model absent from the price book: tokens still counted, no cost, bucketed `unpriced`.
    let body = Bytes::from_static(br#"{"model":"some-unlisted-model","messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_requests_total{result=\"unpriced\"} 1"),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_llm_tokens_total{direction=\"input\"} 11"),
        "{}",
        m.body
    );
    // No model priced → cost stays 0.
    assert!(
        m.body.contains("edgeguard_llm_cost_microdollars_total 0"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn llm_meters_streaming_terminal_usage() {
    let up = spawn_llm_sse_upstream().await;
    let proxy = spawn_proxy(llm_cfg(format!("http://{up}"), true)).await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","stream":true,"messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);

    // Metering finishes on body drop (just after the client reads the stream), so poll.
    let body = scrape_until(proxy, "edgeguard_llm_tokens_total{direction=\"input\"} 7").await;
    assert!(
        body.contains("edgeguard_llm_tokens_total{direction=\"output\"} 5"),
        "{}",
        body
    );
    assert!(
        body.contains("edgeguard_llm_requests_total{result=\"metered\"} 1"),
        "{}",
        body
    );
    // 7 in @ $2.50/M = 17 micro; 5 out @ $10/M = 50 micro; total 67.
    assert!(
        body.contains("edgeguard_llm_cost_microdollars_total 67"),
        "{}",
        body
    );
}

// ---- LLM hard budgets (gateway L1) -------------------------------------------------------

#[tokio::test]
async fn llm_budget_denies_when_reserve_exceeds_limit() {
    let up = spawn_llm_upstream().await;
    let mut cfg = llm_cfg(format!("http://{up}"), false);
    // A 5-token global budget. The reserve estimate (prompt + max_tokens=50) far exceeds it, so the
    // very first request is denied 429 and never reaches the upstream.
    cfg.llm.budgets = vec![BudgetCfg {
        name: "tight".into(),
        scope: "global".into(),
        unit: "tokens".into(),
        limit: 5.0,
        window: "1h".into(),
    }];
    let proxy = spawn_proxy(cfg).await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","max_tokens":50,"messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_requests_total{outcome=\"over_budget\"} 1"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn llm_budget_allows_within_limit_and_still_meters() {
    let up = spawn_llm_upstream().await;
    let mut cfg = llm_cfg(format!("http://{up}"), false);
    // A generous budget admits the request; metering still records the actual usage.
    cfg.llm.budgets = vec![BudgetCfg {
        name: "generous".into(),
        scope: "global".into(),
        unit: "tokens".into(),
        limit: 1_000_000.0,
        window: "1h".into(),
    }];
    let proxy = spawn_proxy(cfg).await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","max_tokens":10,"messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_requests_total{outcome=\"over_budget\"} 0"),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_llm_requests_total{result=\"metered\"} 1"),
        "{}",
        m.body
    );
}

// ---- LLM key vault + egress governance (gateway L2) --------------------------------------

/// Stub OpenAI-compatible upstream that echoes the `Authorization` it received in the JSON body, so
/// a test can assert which key actually reached the upstream.
async fn spawn_llm_echo_auth_upstream() -> SocketAddr {
    async fn handler(headers: axum::http::HeaderMap) -> Response<Body> {
        let seen = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<none>")
            .to_string();
        let body = json!({
            "seen_authorization": seen,
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        })
        .to_string();
        let mut resp = Response::new(Body::from(body));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// LLM config with the vault enabled (auth off — the vault is the credential gate) and one virtual
/// key mapped to a provider key, restricted to `allowed_models`.
fn vault_cfg(upstream: String, allowed_models: Vec<String>) -> Config {
    let mut cfg = llm_cfg(upstream, false);
    cfg.auth.mode = "none".into();
    cfg.llm.keys = vec![KeyEntryCfg {
        virtual_key: "sk-virt-team-a".into(),
        provider_key: "sk-real-PROVIDER".into(),
        allowed_models,
        label: "team-a".into(),
        ..Default::default()
    }];
    cfg
}

#[tokio::test]
async fn vault_swaps_virtual_key_for_provider_key_upstream() {
    let up = spawn_llm_echo_auth_upstream().await;
    let proxy = spawn_proxy(vault_cfg(format!("http://{up}"), vec![])).await;

    let r = send(
        proxy,
        "POST",
        "/v1/chat/completions",
        Some("Bearer sk-virt-team-a"),
        Bytes::from_static(br#"{"model":"gpt-4o","messages":[]}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // The upstream saw the *provider* key, never the client's virtual key.
    assert!(r.body.contains("sk-real-PROVIDER"), "{}", r.body);
    assert!(!r.body.contains("sk-virt-team-a"), "{}", r.body);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_keyvault_total{result=\"swapped\"} 1"),
        "{}",
        m.body
    );
}

/// A CI run's identity as the credential (gateway L2, dagron-ci plan 14.4): the proxy verifies
/// the run's OIDC token (`auth.mode = "jwt"`), and the vault entry its claims match has its
/// provider key injected — the job holds no key, and the token never reaches the provider.
fn workload_cfg(upstream: String) -> Config {
    let mut cfg = llm_cfg(upstream, false);
    cfg.auth = AuthCfg {
        mode: "jwt".into(),
        jwt: JwtCfg {
            algorithm: "HS256".into(),
            secret: "dagron-test-issuer".into(),
            issuer: "https://dagron.example.com".into(),
            audience: "eggrd".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.llm.keys = vec![KeyEntryCfg {
        claims: [
            (
                "trust".to_string(),
                vec!["agent".to_string(), "trusted".to_string()],
            ),
            ("repository".to_string(), vec!["acme/*".to_string()]),
        ]
        .into_iter()
        .collect(),
        provider_key: "sk-real-AGENTS".into(),
        allowed_models: vec!["gpt-4o".into()],
        label: "dagron-runs".into(),
        ..Default::default()
    }];
    cfg
}

fn run_token(trust: &str, repository: &str, run_id: &str) -> String {
    sign_hs256(
        "dagron-test-issuer",
        json!({
            "iss": "https://dagron.example.com", "aud": "eggrd", "exp": far_future(),
            "sub": format!("repo:{repository}:ref:refs/heads/main"),
            "trust": trust, "repository": repository, "run_id": run_id,
        }),
    )
}

#[tokio::test]
async fn a_run_s_oidc_token_chooses_the_provider_key_by_its_claims() {
    let up = spawn_llm_echo_auth_upstream().await;
    let proxy = spawn_proxy(workload_cfg(format!("http://{up}"))).await;
    let ask = |token: String, model: &'static str| async move {
        send(
            proxy,
            "POST",
            "/v1/chat/completions",
            Some(&format!("Bearer {token}")),
            Bytes::from(format!(r#"{{"model":"{model}","messages":[]}}"#)),
        )
        .await
    };

    let token = run_token("agent", "acme/widgets", "run-1");
    let r = ask(token.clone(), "gpt-4o").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Bearer sk-real-AGENTS"), "{}", r.body);
    assert!(
        !r.body.contains(&token),
        "the token never reaches the provider: {}",
        r.body
    );

    // Claims that match no entry are given no key; the entry's egress list still holds; a token
    // that does not verify is refused at the gate.
    assert_eq!(
        ask(run_token("untrusted", "acme/widgets", "run-1"), "gpt-4o")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ask(run_token("agent", "other/x", "run-1"), "gpt-4o")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(ask(token, "o1-preview").await.status, StatusCode::FORBIDDEN);
    let forged = sign_hs256(
        "someone-else",
        json!({ "iss": "https://dagron.example.com", "aud": "eggrd", "exp": far_future(), "trust": "agent", "repository": "acme/widgets" }),
    );
    assert_eq!(ask(forged, "gpt-4o").await.status, StatusCode::UNAUTHORIZED);
}

/// `claim:run_id` holds each run to its own budget: the run that spent its own is refused, and
/// another run of the same repository is not.
#[tokio::test]
async fn each_run_is_held_to_its_own_budget() {
    let up = spawn_llm_upstream().await;
    let mut cfg = workload_cfg(format!("http://{up}"));
    cfg.llm.budgets = vec![BudgetCfg {
        name: "per-run".into(),
        scope: "claim:run_id".into(),
        unit: "tokens".into(),
        limit: 50.0,
        window: "24h".into(),
    }];
    let proxy = spawn_proxy(cfg).await;
    let ask = |run_id: &'static str| async move {
        send(
            proxy,
            "POST",
            "/v1/chat/completions",
            Some(&format!(
                "Bearer {}",
                run_token("agent", "acme/widgets", run_id)
            )),
            Bytes::from_static(br#"{"model":"gpt-4o","max_tokens":10,"messages":[]}"#),
        )
        .await
        .status
    };
    // Each request is reconciled to the 33 tokens the upstream says it used.
    assert_eq!(ask("run-1").await, StatusCode::OK);
    assert_eq!(ask("run-1").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(ask("run-2").await, StatusCode::OK);
}

#[tokio::test]
async fn vault_rejects_unknown_virtual_key() {
    let up = spawn_llm_echo_auth_upstream().await;
    let proxy = spawn_proxy(vault_cfg(format!("http://{up}"), vec![])).await;

    let r = send(
        proxy,
        "POST",
        "/v1/chat/completions",
        Some("Bearer sk-not-in-vault"),
        Bytes::from_static(br#"{"model":"gpt-4o","messages":[]}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_keyvault_total{result=\"denied_key\"} 1"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn vault_enforces_model_egress_allowlist() {
    let up = spawn_llm_echo_auth_upstream().await;
    // Key may only reach gpt-4o-mini.
    let proxy = spawn_proxy(vault_cfg(
        format!("http://{up}"),
        vec!["gpt-4o-mini".into()],
    ))
    .await;

    // Requesting a model off the allowlist is denied 403 and never reaches the upstream.
    let r = send(
        proxy,
        "POST",
        "/v1/chat/completions",
        Some("Bearer sk-virt-team-a"),
        Bytes::from_static(br#"{"model":"gpt-4o","messages":[]}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // An allowed model goes through (and is key-swapped).
    let r = send(
        proxy,
        "POST",
        "/v1/chat/completions",
        Some("Bearer sk-virt-team-a"),
        Bytes::from_static(br#"{"model":"gpt-4o-mini","messages":[]}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("sk-real-PROVIDER"), "{}", r.body);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_keyvault_total{result=\"denied_model\"} 1"),
        "{}",
        m.body
    );
}
// ---- LLM edge DLP (gateway L3) -----------------------------------------------------------

/// Stub upstream that echoes the request body it received (so a test can assert inbound redaction),
/// and otherwise returns it verbatim with a usage object.
async fn spawn_echo_body_upstream() -> SocketAddr {
    async fn handler(body: Bytes) -> Response<Body> {
        let mut resp = Response::new(Body::from(body));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// Stub upstream that returns a fixed body containing an email (to exercise response DLP).
async fn spawn_leaky_upstream() -> SocketAddr {
    async fn handler() -> Response<Body> {
        let mut resp = Response::new(Body::from(
            r#"{"choices":[{"message":{"content":"reach me at leak@secret.com"}}]}"#,
        ));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// LLM config with DLP in `mode`, default detectors.
fn dlp_cfg(upstream: String, mode: &str) -> Config {
    let mut cfg = llm_cfg(upstream, false);
    cfg.auth.mode = "none".into();
    cfg.llm.dlp.mode = mode.into();
    cfg
}

/// With the `ner` feature: a name in the last message of a long chat request is redacted before it
/// leaves, the JSON stays JSON, and the NER runs are counted. Uses the stand-in model in
/// `edgeguard-ner/tests/fixtures` (`alice` is B-PER, `smith` I-PER).
#[cfg(feature = "ner")]
#[tokio::test]
async fn dlp_ner_redacts_a_name_past_the_first_window() {
    let up = spawn_echo_body_upstream().await;
    let mut cfg = dlp_cfg(format!("http://{up}"), "redact");
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/edgeguard-ner/tests/fixtures/");
    cfg.llm.dlp.ner.enabled = true;
    cfg.llm.dlp.ner.model_path = format!("{dir}tiny-ner.onnx");
    cfg.llm.dlp.ner.tokenizer_path = format!("{dir}tiny-tokenizer.json");
    cfg.llm.dlp.ner.labels = vec!["O".into(), "B-PER".into(), "I-PER".into()];
    cfg.llm.dlp.ner.max_seq_len = 32;
    let proxy = spawn_proxy(cfg).await;

    let system = "the ".repeat(150);
    let body = Bytes::from(format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"system","content":"{system}"}},{{"role":"user","content":"I am Alice Smith"}}]}}"#
    ));
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("I am [REDACTED:person]"), "{}", r.body);
    assert!(!r.body.to_ascii_lowercase().contains("alice"), "{}", r.body);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_dlp_findings_total{category=\"person\"} 1"),
        "{}",
        m.body
    );
    let ok_scans: u64 = m
        .body
        .lines()
        .find_map(|l| l.strip_prefix("edgeguard_llm_dlp_ner_scans_total{outcome=\"ok\"} "))
        .unwrap_or_else(|| panic!("no successful-scan sample:\n{}", m.body))
        .trim()
        .parse()
        .unwrap();
    assert!(ok_scans > 0, "{}", m.body);
}

/// A stream held whole is read by the model with the text its events join up to, in one run: a name
/// split over two events is found, and one free slot is enough.
#[cfg(feature = "ner")]
#[tokio::test]
async fn dlp_ner_reads_a_stream_and_its_text_in_one_run() {
    let first = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"I am Ali\"}}]}\n\n";
    let second = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ce Smith\"}}]}\n\n";
    let up = spawn_chunked_upstream(Duration::ZERO, "text/event-stream", first, second).await;
    let mut cfg = dlp_cfg(format!("http://{up}"), "block");
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/edgeguard-ner/tests/fixtures/");
    cfg.llm.dlp.scan_request = false;
    cfg.llm.dlp.ner.enabled = true;
    cfg.llm.dlp.ner.model_path = format!("{dir}tiny-ner.onnx");
    cfg.llm.dlp.ner.tokenizer_path = format!("{dir}tiny-tokenizer.json");
    cfg.llm.dlp.ner.labels = vec!["O".into(), "B-PER".into(), "I-PER".into()];
    cfg.llm.dlp.ner.max_seq_len = 32;
    cfg.llm.dlp.ner.max_concurrent = 1;
    let proxy = spawn_proxy(cfg).await;
    let body = Bytes::from_static(br#"{"model":"gpt-4o","messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    for line in [
        "edgeguard_llm_dlp_findings_total{category=\"person\"} 1",
        "edgeguard_llm_dlp_ner_scans_total{outcome=\"ok\"} 1",
    ] {
        assert!(m.body.lines().any(|l| l == line), "{line}: {}", m.body);
    }
}

#[tokio::test]
async fn dlp_blocks_inbound_request_with_secret() {
    let up = spawn_echo_body_upstream().await;
    let proxy = spawn_proxy(dlp_cfg(format!("http://{up}"), "block")).await;

    // A prompt carrying an email is blocked 403 before it reaches the upstream.
    let body = Bytes::from_static(
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"my email is alice@example.com"}]}"#,
    );
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_dlp_findings_total{category=\"email\"} 1"),
        "{}",
        m.body
    );
    assert!(
        m.body.contains("edgeguard_llm_dlp_blocked_total 1"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn dlp_redacts_inbound_request_before_upstream() {
    let up = spawn_echo_body_upstream().await;
    let proxy = spawn_proxy(dlp_cfg(format!("http://{up}"), "redact")).await;

    let body = Bytes::from_static(
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"email alice@example.com"}]}"#,
    );
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);
    // The upstream (echoed back) saw the redacted prompt — the real email never left the edge.
    assert!(r.body.contains("[REDACTED:email]"), "{}", r.body);
    assert!(!r.body.contains("alice@example.com"), "{}", r.body);
}

/// A card number that is a JSON number becomes a string, so what the upstream and the client get still
/// parses, a tool call's arguments too.
#[tokio::test]
async fn dlp_redaction_of_a_number_leaves_valid_json() {
    let up = spawn_echo_body_upstream().await;
    for (reversible, upstream_text) in [
        (false, "[REDACTED:credit_card]"),
        (true, "4111111111111111"),
    ] {
        let mut cfg = dlp_cfg(format!("http://{up}"), "redact");
        cfg.llm.dlp.reversible = reversible;
        let proxy = spawn_proxy(cfg).await;
        let body = Bytes::from_static(
            br#"{"model":"gpt-4o","card":4111111111111111,"arguments":"{\"card\":4111111111111111}"}"#,
        );
        let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
        assert_eq!(r.status, StatusCode::OK);
        let got: serde_json::Value = serde_json::from_str(&r.body).expect("still JSON");
        assert_eq!(got["card"], upstream_text);
        let args = got["arguments"].as_str().unwrap();
        let args: serde_json::Value = serde_json::from_str(args).expect("still JSON");
        assert_eq!(args["card"], upstream_text);
    }
}

#[tokio::test]
async fn dlp_redacts_outbound_response() {
    let up = spawn_leaky_upstream().await;
    let proxy = spawn_proxy(dlp_cfg(format!("http://{up}"), "redact")).await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);
    // The model leaked an email; DLP redacts it before the client sees the response.
    assert!(r.body.contains("[REDACTED:email]"), "{}", r.body);
    assert!(!r.body.contains("leak@secret.com"), "{}", r.body);
}

#[tokio::test]
async fn dlp_report_mode_passes_through_and_counts() {
    let up = spawn_echo_body_upstream().await;
    let proxy = spawn_proxy(dlp_cfg(format!("http://{up}"), "report")).await;

    let body = Bytes::from_static(
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"email alice@example.com"}]}"#,
    );
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    // Report mode never alters traffic: the email passes through unchanged…
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("alice@example.com"), "{}", r.body);

    // …but the finding is counted.
    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body.contains("edgeguard_llm_dlp_blocked_total 0"),
        "{}",
        m.body
    );
    assert!(
        m.body
            .contains("edgeguard_llm_dlp_findings_total{category=\"email\"}"),
        "{}",
        m.body
    );
}

/// Spy upstream: records the request body it received into `seen`, and returns a fixed completion
/// that references the first mask placeholder (`<edgeguard-email-0>`) so reversible unmask restores it.
async fn spawn_spy_upstream(seen: Arc<std::sync::Mutex<Vec<u8>>>) -> SocketAddr {
    let app = Router::new().fallback(any(move |body: Bytes| {
        let seen = seen.clone();
        async move {
            *seen.lock().unwrap() = body.to_vec();
            let mut resp = Response::new(Body::from(
                r#"{"choices":[{"message":{"content":"I emailed <edgeguard-email-0> for you"}}],"usage":{"prompt_tokens":5,"completion_tokens":6}}"#,
            ));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// SSE upstream that emits a mask placeholder **split across two frames**, to exercise the streaming
/// unmasker's carry buffer (a placeholder straddling a frame boundary must still be restored whole).
async fn spawn_sse_placeholder_upstream() -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn write_chunk(sock: &mut tokio::net::TcpStream, data: &[u8]) {
        sock.write_all(format!("{:x}\r\n", data.len()).as_bytes())
            .await
            .unwrap();
        sock.write_all(data).await.unwrap();
        sock.write_all(b"\r\n").await.unwrap();
        sock.flush().await.unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\n\
                      Content-Type: text/event-stream\r\n\
                      Transfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
                // Split "<edgeguard-email-0>" across the two frames, mid-token.
                write_chunk(&mut sock, b"data: contact <edgeguard-em").await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                write_chunk(&mut sock, b"ail-0> today\n\n").await;
                sock.write_all(b"0\r\n\r\n").await.unwrap();
                sock.flush().await.unwrap();
            });
        }
    });
    addr
}

/// SSE upstream that emits a mask placeholder followed by a multibyte UTF-8 character (an emoji)
/// whose own byte sequence is split mid-character across two frames — exercises the streaming
/// unmasker's UTF-8 boundary guard separately from the placeholder-boundary guard.
async fn spawn_sse_placeholder_then_multibyte_split_upstream() -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn write_chunk(sock: &mut tokio::net::TcpStream, data: &[u8]) {
        sock.write_all(format!("{:x}\r\n", data.len()).as_bytes())
            .await
            .unwrap();
        sock.write_all(data).await.unwrap();
        sock.write_all(b"\r\n").await.unwrap();
        sock.flush().await.unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\n\
                      Content-Type: text/event-stream\r\n\
                      Transfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
                // "🎉" is U+1F389, 4 UTF-8 bytes: F0 9F 8E 89. Split it mid-character: the first
                // frame ends with the placeholder plus the first 2 bytes of the emoji (not valid
                // UTF-8 on its own); the second frame carries the remaining 2 bytes.
                let mut frame1: Vec<u8> = b"data: contact <edgeguard-email-0> party ".to_vec();
                frame1.extend_from_slice(&[0xF0, 0x9F]);
                let mut frame2: Vec<u8> = vec![0x8E, 0x89];
                frame2.extend_from_slice(b" today\n\n");
                write_chunk(&mut sock, &frame1).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                write_chunk(&mut sock, &frame2).await;
                sock.write_all(b"0\r\n\r\n").await.unwrap();
                sock.flush().await.unwrap();
            });
        }
    });
    addr
}

/// Reversible masking (gateway L3): the provider only ever sees a placeholder, and the
/// client gets its own value restored on the response — the round-trip an irreversible tag can't do.
#[tokio::test]
async fn dlp_reversible_masks_at_provider_and_unmasks_to_client() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let up = spawn_spy_upstream(seen.clone()).await;
    let mut cfg = dlp_cfg(format!("http://{up}"), "redact");
    cfg.llm.dlp.reversible = true;
    let proxy = spawn_proxy(cfg).await;

    let body = Bytes::from_static(
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"email alice@example.com please"}]}"#,
    );
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);

    // The provider saw only the placeholder — never the real email.
    let seen_body = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
    assert!(
        seen_body.contains("<edgeguard-email-0>"),
        "provider should see the placeholder, saw: {seen_body}"
    );
    assert!(
        !seen_body.contains("alice@example.com"),
        "provider must not see PII, saw: {seen_body}"
    );

    // The client got its own value back (the response referenced the placeholder), not a tag.
    assert!(
        r.body.contains("alice@example.com"),
        "client should get its email restored: {}",
        r.body
    );
    assert!(
        !r.body.contains("<edgeguard-"),
        "placeholder leaked: {}",
        r.body
    );
    assert!(
        !r.body.contains("[REDACTED"),
        "irreversible tag: {}",
        r.body
    );
}

/// A streamed answer whose email is split over two deltas, in every way eggrd can handle a stream:
/// passed through event by event, or held whole.
#[tokio::test]
async fn dlp_catches_a_value_split_over_two_deltas() {
    let first = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"mail jane.d\"}}]}\n\n";
    let second =
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"oe@example.com now\"}}]}\n\ndata: [DONE]\n\n";
    let up = spawn_chunked_upstream(Duration::ZERO, "text/event-stream", first, second).await;
    for (mode, passthrough) in [
        ("redact", true),
        ("redact", false),
        ("block", true),
        ("block", false),
        ("report", true),
        ("report", false),
    ] {
        let mut cfg = dlp_cfg(format!("http://{up}"), mode);
        cfg.llm.dlp.stream_redact = true;
        cfg.validation.stream_passthrough = passthrough;
        let proxy = spawn_proxy(cfg).await;
        let body = Bytes::from_static(br#"{"model":"gpt-4o","stream":true,"messages":[]}"#);
        let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
        let case = format!("{mode}, passthrough {passthrough}: {}", r.body);
        match mode {
            "block" => assert_eq!(r.status, StatusCode::FORBIDDEN, "{case}"),
            "redact" => {
                assert!(r.body.contains("mail [REDACTED:email]"), "{case}");
                assert!(!r.body.contains("oe@example.com"), "{case}");
                assert!(r.body.ends_with("data: [DONE]\n\n"), "{case}");
            }
            _ => assert!(r.body.contains("oe@example.com now"), "{case}"),
        }
        let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
        assert!(
            m.body
                .contains("edgeguard_llm_dlp_findings_total{category=\"email\"} 1"),
            "{case}"
        );
    }
}

/// A stream held whole: a value split over its events and one whole in an event, after a letter, go
/// together, and a number outside the text leaves the event JSON.
#[tokio::test]
async fn dlp_redacts_all_it_found_in_a_stream_held_whole() {
    let first = b"data: {\"text\":\"done\"}\n\ndata: {\"text\":\"123-45-6789\"}\n\ndata: {\"text\":\" mail jane.d\"}\n\n";
    let second = b"data: {\"text\":\"oe@example.com now\"}\n\ndata: IC\n\ndata: 880101145678\n\ndata: [DONE]\n\n";
    let split = spawn_chunked_upstream(Duration::ZERO, "text/event-stream", first, second).await;
    let number = b"data: {\"at\": 4111111111111111, \"text\":\"hi\"}\n\n";
    let (a, b) = number.split_at(9);
    let number = spawn_chunked_upstream(Duration::ZERO, "text/event-stream", a, b).await;
    for up in [split, number] {
        let mut cfg = dlp_cfg(format!("http://{up}"), "redact");
        cfg.llm.dlp.national_ids = vec!["my_mykad".into()];
        let proxy = spawn_proxy(cfg).await;
        let body = Bytes::from_static(br#"{"model":"gpt-4o","messages":[]}"#);
        let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
        for value in ["123-45-6789", "oe@", "880101145678", "4111111111111111"] {
            assert!(!r.body.contains(value), "{value}: {}", r.body);
        }
        for event in r.body.lines().filter_map(|l| l.strip_prefix("data: {")) {
            let event = format!("{{{event}");
            assert!(
                serde_json::from_str::<serde_json::Value>(&event).is_ok(),
                "{event}"
            );
        }
    }
}

/// `logprobs` say the answer again a token at a time: a redacted answer goes out without them,
/// streamed or not, and an answer with nothing to redact keeps them.
#[tokio::test]
async fn dlp_redaction_leaves_out_logprobs() {
    let first = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"mail jane.d\"},\"logprobs\":{\"content\":[{\"token\":\"mail jane.d\"}]}}]}\n\n";
    let second = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"oe@example.com now\"},\"logprobs\":{\"content\":[{\"token\":\"oe@example.com now\"}]}}]}\n\ndata: [DONE]\n\n";
    let stream = spawn_chunked_upstream(Duration::ZERO, "text/event-stream", first, second).await;
    let whole = spawn_chunked_upstream(
        Duration::ZERO,
        "application/json",
        br#"{"choices":[{"message":{"content":"mail jane.doe@example.com now"}, "#,
        br#""logprobs":{"content":[{"token":"mail jane.d"},{"token":"oe@"},{"token":"example.com"}]}}]}"#,
    )
    .await;
    let clean =
        br#"{"choices":[{"message":{"content":"hi"}, "logprobs":{"content":[{"token":"hi"}]}}]}"#;
    let (a, b) = clean.split_at(20);
    let kept = spawn_chunked_upstream(Duration::ZERO, "application/json", a, b).await;
    for (up, passthrough) in [
        (stream, true),
        (stream, false),
        (whole, false),
        (kept, false),
    ] {
        let mut cfg = dlp_cfg(format!("http://{up}"), "redact");
        // An answer that is held whole does not need it.
        cfg.llm.dlp.stream_redact = passthrough;
        cfg.validation.stream_passthrough = passthrough;
        let proxy = spawn_proxy(cfg).await;
        let body = Bytes::from_static(br#"{"model":"gpt-4o","logprobs":true,"messages":[]}"#);
        let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
        if up == kept {
            assert_eq!(r.body.as_bytes(), clean);
            continue;
        }
        assert!(r.body.contains("mail [REDACTED:email]"), "{}", r.body);
        assert!(r.body.contains("\"logprobs\":null"), "{}", r.body);
        for part in ["jane.d", "oe@", "token"] {
            assert!(!r.body.contains(part), "{part}: {}", r.body);
        }
    }
}

/// Reversible unmasking works on the **streamed** path too, reassembling a placeholder split across
/// SSE frames before restoring the caller's value.
#[tokio::test]
async fn dlp_reversible_unmasks_streamed_response_split_across_frames() {
    let up = spawn_sse_placeholder_upstream().await;
    let mut cfg = dlp_cfg(format!("http://{up}"), "redact");
    cfg.llm.dlp.reversible = true;
    cfg.validation.stream_passthrough = true;
    let proxy = spawn_proxy(cfg).await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{proxy}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"email alice@example.com"}]}"#,
        )))
        .unwrap();
    let start = std::time::Instant::now();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (text, _first, _last) = read_streamed(resp, start).await;

    // The placeholder — split across two frames — is reassembled and unmasked to the caller's email.
    assert!(text.contains("alice@example.com"), "got: {text:?}");
    assert!(
        !text.contains("<edgeguard-"),
        "placeholder leaked in stream: {text:?}"
    );
}

/// A multibyte UTF-8 character (an emoji) split mid-byte-sequence across two SSE frames must not be
/// corrupted into U+FFFD replacement characters by the streaming unmasker.
#[tokio::test]
async fn dlp_reversible_unmask_stream_preserves_multibyte_char_split_across_frames() {
    let up = spawn_sse_placeholder_then_multibyte_split_upstream().await;
    let mut cfg = dlp_cfg(format!("http://{up}"), "redact");
    cfg.llm.dlp.reversible = true;
    cfg.validation.stream_passthrough = true;
    let proxy = spawn_proxy(cfg).await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{proxy}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"email alice@example.com"}]}"#,
        )))
        .unwrap();
    let start = std::time::Instant::now();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (text, _first, _last) = read_streamed(resp, start).await;

    assert!(text.contains("alice@example.com"), "got: {text:?}");
    assert!(
        text.contains('🎉'),
        "emoji split across frames corrupted, got: {text:?}"
    );
    assert!(
        !text.contains('\u{FFFD}'),
        "replacement char leaked, got: {text:?}"
    );
    assert!(
        !text.contains("<edgeguard-"),
        "placeholder leaked, got: {text:?}"
    );
}

#[tokio::test]
async fn vault_fails_closed_on_missing_model_when_allowlist_set() {
    let up = spawn_llm_echo_auth_upstream().await;
    // Key is restricted to gpt-4o-mini; a body without a "model" field must be denied.
    let proxy = spawn_proxy(vault_cfg(
        format!("http://{up}"),
        vec!["gpt-4o-mini".into()],
    ))
    .await;

    // Body has no "model" field — the vault can't verify the model, so it must fail closed.
    let r = send(
        proxy,
        "POST",
        "/v1/chat/completions",
        Some("Bearer sk-virt-team-a"),
        Bytes::from_static(br#"{"messages":[]}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let m = send(proxy, "GET", "/__edgeguard/metrics", None, Bytes::new()).await;
    assert!(
        m.body
            .contains("edgeguard_llm_keyvault_total{result=\"denied_model\"} 1"),
        "{}",
        m.body
    );
}

// --- L4 telemetry: gateway → OTLP receiver span emission (top-20 #13/#14) ------------------
//
// End-to-end proof that the gateway emits a correct OpenInference/OTLP-JSON span: the REAL proxy
// pipeline meters an OpenAI-shaped upstream response and POSTs a span to a stub OTLP receiver that
// stands in for evald's `/v1/traces`. We assert the exact attribute keys evald's normalizer reads,
// so the two products' bridge is verified over a real HTTP round-trip (evald's own ingest tests
// prove the same OTLP-JSON shape parses back into spans).

/// Stub OpenAI upstream: returns a chat-completion JSON with a `usage` object so the gateway meters
/// tokens + cost on the buffered path.
async fn spawn_openai_upstream() -> SocketAddr {
    async fn handler() -> Response<Body> {
        let body = json!({
            "id": "chatcmpl-x",
            "object": "chat.completion",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "hi there" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 5, "total_tokens": 16 }
        })
        .to_string();
        let mut resp = Response::new(Body::from(body));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// Stub OTLP/HTTP receiver (stands in for evald): captures every `POST /v1/traces` JSON body.
async fn spawn_otlp_receiver() -> (SocketAddr, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
    let captured: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = captured.clone();
    let app = Router::new().route(
        "/v1/traces",
        axum::routing::post(move |body: Bytes| {
            let sink = sink.clone();
            async move {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                    sink.lock().unwrap().push(v);
                }
                StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, captured)
}

/// Poll the receiver until a span export lands (emission is fire-and-forget), or time out.
async fn poll_for_export(
    captured: &Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    timeout: Duration,
) -> Option<serde_json::Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(first) = captured.lock().unwrap().first() {
            return Some(first.clone());
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn llm_span_is_emitted_to_the_otlp_endpoint_with_tokens_cost_and_content() {
    let upstream = spawn_openai_upstream().await;
    let (receiver, captured) = spawn_otlp_receiver().await;

    let mut cfg = base_cfg(format!("http://{upstream}"));
    cfg.llm = LlmCfg {
        enabled: true,
        models: BTreeMap::from([(
            "gpt-4o".to_string(),
            ModelPrice {
                input_per_1m: 2.5,
                output_per_1m: 10.0,
                ..Default::default()
            },
        )]),
        telemetry: edgeguard::config::TelemetryCfg {
            enabled: true,
            endpoint: format!("http://{receiver}/v1/traces"),
            capture_content: true,
            service_name: "checkout".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // Send an OpenAI chat request through the gateway, carrying an inbound W3C traceparent so we can
    // assert the emitted span stitches under it.
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let req_body = json!({
        "model": "gpt-4o",
        "messages": [{ "role": "user", "content": "hello?" }]
    })
    .to_string();
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{proxy}/v1/chat/completions"))
        .header(header::AUTHORIZATION, basic("admin", "secret"))
        .header("traceparent", traceparent)
        .body(Full::new(Bytes::from(req_body)))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let out = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&out).contains("hi there"));

    // The emit is fire-and-forget — poll the receiver for the span export.
    let export = poll_for_export(&captured, Duration::from_secs(5))
        .await
        .expect("gateway should emit an OTLP span to the endpoint");

    // Resource: service.name we configured. Look it up by key rather than assuming index 0, since
    // resource attribute ordering isn't a contract the exporter owes us.
    let resource_attrs = export["resourceSpans"][0]["resource"]["attributes"]
        .as_array()
        .unwrap();
    let service_name = resource_attrs
        .iter()
        .find(|a| a["key"] == "service.name")
        .map(|a| a["value"]["stringValue"].clone())
        .expect("service.name resource attribute");
    assert_eq!(service_name, "checkout");
    let span = &export["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    // Trace-context stitched under the inbound traceparent.
    assert_eq!(span["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(span["parentSpanId"], "00f067aa0ba902b7");
    assert_ne!(span["spanId"], "00f067aa0ba902b7"); // a fresh child span id was minted

    let attrs = span["attributes"].as_array().unwrap();
    let attr = |key: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == key)
            .map(|a| a["value"].clone())
    };
    // The OpenInference keys evald normalizes — model, tokens, cost.
    assert_eq!(
        attr("openinference.span.kind").unwrap()["stringValue"],
        "LLM"
    );
    assert_eq!(attr("llm.model_name").unwrap()["stringValue"], "gpt-4o");
    assert_eq!(attr("llm.token_count.prompt").unwrap()["intValue"], "11");
    assert_eq!(attr("llm.token_count.completion").unwrap()["intValue"], "5");
    assert_eq!(attr("llm.token_count.total").unwrap()["intValue"], "16");
    // 11 in @ $2.5/M + 5 out @ $10/M = 27.5 + 50 = 77.5 micro-USD, which the gateway meters in
    // *integer* micro-dollars (truncated to 77) → $0.000077. Correct-by-construction integer cost.
    let cost = attr("llm.cost.total").unwrap()["doubleValue"]
        .as_f64()
        .unwrap();
    assert!((cost - 0.000077).abs() < 1e-9, "cost was {cost}");
    // Content capture (redaction path is a no-op here — no DLP configured — so the bodies pass through).
    assert!(attr("input.value").unwrap()["stringValue"]
        .as_str()
        .unwrap()
        .contains("hello?"));
    assert!(attr("output.value").unwrap()["stringValue"]
        .as_str()
        .unwrap()
        .contains("hi there"));
}

// --- L4 alerting: budget-breach → Slack/webhook (top-20 #17) --------------------------------

#[tokio::test]
async fn budget_alert_posts_a_slack_message_once_per_crossing() {
    // Reuse the generic JSON capture receiver as the webhook endpoint.
    let (webhook, captured) = spawn_otlp_receiver().await;
    let alerts = edgeguard::alert::AlertRuntime::build(&edgeguard::config::AlertsCfg {
        enabled: true,
        webhook_url: format!("http://{webhook}/v1/traces"),
        budget_consumed_threshold: 0.9,
        ..Default::default()
    })
    .unwrap();

    // First crossing into the alert zone fires; staying over does not re-fire (no spam).
    alerts.fire_budget_alert("monthly", 0.95);
    alerts.fire_budget_alert("monthly", 0.97);

    let msg = poll_for_export(&captured, Duration::from_secs(5))
        .await
        .expect("a budget crossing should POST a webhook alert");
    let text = msg["text"].as_str().unwrap();
    assert!(text.contains("monthly"), "{text}");
    assert!(text.contains("95%"), "{text}");
    // Edge-triggered: exactly one delivery despite two over-threshold observations. Give a
    // hypothetical duplicate POST from the second (non-edge) crossing a real chance to land
    // before asserting, rather than checking immediately after the first delivery arrives.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(captured.lock().unwrap().len(), 1);
}

// ── "before the provider is called" ────────────────────────────────────────────────────────────
//
// The landing page's LLM panel reads: BUDGET RESERVE · TOKEN METER · DLP —
// FAIL-CLOSED, BEFORE THE PROVIDER IS CALLED. That is a claim about *ordering*, and ordering is
// the part that cannot be inferred from a status code: a gate that forwarded first and denied
// afterwards would return the same 402/403/429 to the client while the provider bill still
// arrived. Each of these asserts the upstream saw exactly zero requests.

/// Control. Without this, every assertion below could pass because the counter never increments
/// at all — a broken harness and a perfect gate look identical from the denial side.
#[tokio::test]
async fn counting_upstream_actually_counts() {
    let (up, hits) = spawn_counting_llm_upstream().await;
    let proxy = spawn_proxy(llm_cfg(format!("http://{up}"), false)).await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","max_tokens":10,"messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "an admitted request must reach the provider exactly once, or the counter proves nothing"
    );
}

#[tokio::test]
async fn over_budget_request_never_reaches_the_provider() {
    let (up, hits) = spawn_counting_llm_upstream().await;
    let mut cfg = llm_cfg(format!("http://{up}"), false);
    cfg.llm.budgets = vec![BudgetCfg {
        name: "tight".into(),
        scope: "global".into(),
        unit: "tokens".into(),
        limit: 5.0,
        window: "1h".into(),
    }];
    let proxy = spawn_proxy(cfg).await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","max_tokens":50,"messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the budget reserve must deny before forwarding — a forwarded request has already been paid for"
    );
}

#[tokio::test]
async fn dlp_blocked_request_never_reaches_the_provider() {
    let (up, hits) = spawn_counting_llm_upstream().await;
    let proxy = spawn_proxy(dlp_cfg(format!("http://{up}"), "block")).await;

    let body = Bytes::from_static(
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"my email is alice@example.com"}]}"#,
    );
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "DLP blocking is pointless if the secret was already sent to the provider"
    );
}

#[tokio::test]
async fn disallowed_model_never_reaches_the_provider() {
    let (up, hits) = spawn_counting_llm_upstream().await;
    let proxy = spawn_proxy(vault_cfg(
        format!("http://{up}"),
        vec!["gpt-4o-mini".into()],
    ))
    .await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","max_tokens":10,"messages":[]}"#);
    let r = send(
        proxy,
        "POST",
        "/v1/chat/completions",
        Some("Bearer sk-virt-team-a"),
        body,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "an off-allowlist model must be refused before the provider key is spent on it"
    );
}

/// The other half of the panel's claim: **fail-closed**. `fail_open` defaults to `false`, so a
/// budget store that cannot be reached must refuse the request rather than wave it through — an
/// outage that silently uncapped spend would be the worst possible failure for a spend cap.
///
/// The store here points at a closed port, which is the cheapest honest way to produce a real
/// store error without a Redis container.
#[tokio::test]
async fn budget_store_outage_fails_closed_and_never_reaches_the_provider() {
    let (up, hits) = spawn_counting_llm_upstream().await;
    let mut cfg = llm_cfg(format!("http://{up}"), false);
    cfg.llm.store = "redis".into();
    cfg.llm.redis_url = "redis://127.0.0.1:1".into(); // nothing listens here
    assert!(
        !cfg.llm.fail_open,
        "this test is only meaningful while fail-closed is the default"
    );
    cfg.llm.budgets = vec![BudgetCfg {
        name: "shared".into(),
        scope: "global".into(),
        unit: "tokens".into(),
        limit: 1_000_000.0,
        window: "1h".into(),
    }];
    let proxy = spawn_proxy(cfg).await;

    let body = Bytes::from_static(br#"{"model":"gpt-4o","max_tokens":10,"messages":[]}"#);
    let r = send(proxy, "POST", "/v1/chat/completions", None, body).await;
    assert_eq!(
        r.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "an unreachable budget store must fail closed, not admit"
    );
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "failing closed means the provider is not called either"
    );
}

// ── the same sweep, for the gates in front of an ordinary app ──────────────────────────────────
//
// Everything above covers the LLM path. These cover the rest of the front door. Each gate is
// supposed to reject before the upstream is touched; each existing test only checked the status
// the client received, which looks identical whether the gate ran before or after forwarding.

/// Control for this group, for the same reason as the LLM one: if the counter never incremented,
/// every assertion below would pass while proving nothing.
#[tokio::test]
async fn counting_upstream_counts_an_allowed_request() {
    let (up, hits) = spawn_counting_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;

    let r = get(proxy, Some(&basic("admin", "secret"))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unauthenticated_request_never_reaches_the_upstream() {
    let (up, hits) = spawn_counting_upstream().await;
    let proxy = spawn_proxy(base_cfg(format!("http://{up}"))).await;

    let r = get(proxy, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "auth that forwards before rejecting is not auth"
    );
}

#[tokio::test]
async fn waf_blocked_request_never_reaches_the_upstream() {
    let (up, hits) = spawn_counting_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.waf = WafCfg {
        mode: "block".into(),
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    let r = send(proxy, "GET", "/items?id=1%20OR%201%3D1", None, Bytes::new()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the payload the WAF blocked must not have been delivered anyway"
    );
}

#[tokio::test]
async fn ip_denied_request_never_reaches_the_upstream() {
    let (up, hits) = spawn_counting_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.access.deny = vec!["127.0.0.1/32".into(), "::1/128".into()];
    let proxy = spawn_proxy(cfg).await;

    let r = get(proxy, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn oversized_body_never_reaches_the_upstream() {
    let (up, hits) = spawn_counting_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.validation.max_body = "8B".into();
    let proxy = spawn_proxy(cfg).await;

    let r = send(
        proxy,
        "POST",
        "/",
        Some(&basic("admin", "secret")),
        Bytes::from_static(b"way more than eight bytes"),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a body cap that streams the oversized body upstream first protects nothing"
    );
}

#[tokio::test]
async fn rate_limited_request_never_reaches_the_upstream() {
    let (up, hits) = spawn_counting_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.ratelimit.enabled = true;
    cfg.ratelimit.rate = "1/min".into();
    cfg.ratelimit.burst = 1;
    let proxy = spawn_proxy(cfg).await;

    assert_eq!(get(proxy, None).await.status, StatusCode::OK);
    let blocked = get(proxy, None).await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly the one admitted request should have reached the upstream"
    );
}

/// Fail-closed for the *rate limiter's* shared store, the counterpart to the budget-store test.
/// `fail_open` defaults to false so a Redis outage cannot silently disable rate limiting.
#[tokio::test]
async fn limiter_store_outage_fails_closed_and_never_reaches_the_upstream() {
    let (up, hits) = spawn_counting_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.ratelimit.enabled = true;
    cfg.ratelimit.store = "redis".into();
    cfg.ratelimit.redis_url = "redis://127.0.0.1:1".into(); // nothing listens here
    assert!(
        !cfg.ratelimit.fail_open,
        "this test is only meaningful while fail-closed is the default"
    );
    let proxy = spawn_proxy(cfg).await;

    let r = get(proxy, None).await;
    assert_eq!(
        r.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "an unreachable limiter store must fail closed"
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// Access-log redaction must be **log-only**: the upstream still receives the exact target the
/// client sent, query string and all.
///
/// This is the regression that would matter most — redacting the forwarded URI would silently strip
/// query parameters from every proxied request, and would do it in a way that looks like an
/// application bug rather than a proxy one.
#[tokio::test]
async fn redacted_logging_does_not_change_what_is_forwarded() {
    let upstream = spawn_echo_target_upstream().await;
    let cfg = base_cfg(format!("http://{upstream}"));
    // The default log mode is `redact`; the test asserts forwarding is unaffected by it.
    assert_eq!(cfg.log.query, edgeguard::accesslog::QueryLogMode::Redact);
    let proxy = spawn_proxy(cfg).await;

    let target = "/items?api_key=supersecret123&page=2&token=eyJhbGciOiJIUzI1NiJ9.e30.sig";
    let resp = send(
        proxy,
        "GET",
        target,
        Some(&basic("admin", "secret")),
        Bytes::new(),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(
        resp.body, target,
        "the upstream must receive the client's target verbatim"
    );
}

/// Route-scoped features key off the **real** path, not the redacted one — a WAF or a per-route
/// limiter that saw `<redacted>` instead of the request would be blind exactly where it matters.
#[tokio::test]
async fn the_waf_still_inspects_the_real_query_string() {
    let upstream = spawn_upstream().await;
    let mut cfg = base_cfg(format!("http://{upstream}"));
    cfg.waf = WafCfg {
        mode: "block".into(),
        sqli: true,
        inspect_path: true,
        ..Default::default()
    };
    let proxy = spawn_proxy(cfg).await;

    // An SQLi payload in a parameter whose *name* is on the redaction list. If the WAF were handed
    // the logged form, this would sail through as `code=<redacted>`.
    let resp = send(
        proxy,
        "GET",
        "/search?code=1%20UNION%20SELECT%20password%20FROM%20users",
        Some(&basic("admin", "secret")),
        Bytes::new(),
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::FORBIDDEN,
        "the WAF must see the raw query, not the redacted one"
    );
}

/// The upstream-failure logs must not print what the access log just redacted.
///
/// Redacting the request line and then writing `?api_key=…` into a `warn!` when the upstream times
/// out leaks the same credential on the path an operator is most likely to be reading. The forwarded
/// URI still has to be verbatim, so the two forms are built separately — this proves forwarding is
/// unaffected and that an unreachable upstream still fails the way it did.
#[tokio::test]
async fn an_unreachable_upstream_still_fails_cleanly_with_a_credential_in_the_query() {
    // Port 1 with nothing on it: the connection fails, taking the `upstream unreachable` branch.
    let cfg = base_cfg("http://127.0.0.1:1".to_string());
    let proxy = spawn_proxy(cfg).await;
    let resp = send(
        proxy,
        "GET",
        "/items?api_key=supersecret123",
        Some(&basic("admin", "secret")),
        Bytes::new(),
    )
    .await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY);
}

/// Forwarding is unchanged by splitting the logged URI from the forwarded one.
#[tokio::test]
async fn the_forwarded_uri_is_still_verbatim_after_the_log_split() {
    let upstream = spawn_echo_target_upstream().await;
    let cfg = base_cfg(format!("http://{upstream}"));
    let proxy = spawn_proxy(cfg).await;
    let target = "/items?api_key=supersecret123&page=2";
    let resp = send(
        proxy,
        "GET",
        target,
        Some(&basic("admin", "secret")),
        Bytes::new(),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body, target);
}

/// GET `path` through `proxy` with a fresh hyper client, timing from just before the send.
async fn get_streamed(proxy: SocketAddr, path: &str) -> (String, Duration, Duration) {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .uri(format!("http://{proxy}{path}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let start = std::time::Instant::now();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    read_streamed(resp, start).await
}

/// With `stream_responses` on, a plain download streams like SSE: the first part reaches the
/// client before the upstream has written the second.
#[tokio::test]
async fn stream_responses_forwards_any_body_as_it_arrives() {
    let gap = Duration::from_millis(500);
    let up = spawn_chunked_upstream(
        gap,
        "application/octet-stream",
        b"part one\n",
        b"part two\n",
    )
    .await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.validation.stream_responses = true;
    let proxy = spawn_proxy(cfg).await;

    let (text, first, last) = get_streamed(proxy, "/file.bin").await;
    assert_eq!(text, "part one\npart two\n");
    assert!(first < gap, "first byte too late (buffered?): {first:?}");
    assert!(last >= gap, "last byte too early: {last:?}");
}

/// The switch is off by default: the same download is buffered, as before 0.6.
#[tokio::test]
async fn stream_responses_off_keeps_buffering_non_sse_bodies() {
    let gap = Duration::from_millis(500);
    let up = spawn_chunked_upstream(
        gap,
        "application/octet-stream",
        b"part one\n",
        b"part two\n",
    )
    .await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    let proxy = spawn_proxy(cfg).await;

    let (text, first, _) = get_streamed(proxy, "/file.bin").await;
    assert_eq!(text, "part one\npart two\n");
    assert!(
        first >= gap,
        "body was not buffered: first byte at {first:?}"
    );
}

/// On a streamed response `max_response_body` still holds, enforced as bytes flow: what fits is
/// delivered, then the connection is cut — the client sees an error, never the bytes past the cap.
#[tokio::test]
async fn streamed_response_is_cut_at_max_response_body() {
    let gap = Duration::from_millis(200);
    let up = spawn_chunked_upstream(
        gap,
        "application/octet-stream",
        b"part one\n",
        b"part two\n",
    )
    .await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.validation.stream_responses = true;
    cfg.validation.max_response_body = "12".into(); // the first part (9 B) fits, both (18 B) do not
    let proxy = spawn_proxy(cfg).await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .uri(format!("http://{proxy}/file.bin"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "headers were sent before the cap was hit"
    );
    let mut body = resp.into_body();
    let (mut text, mut errored) = (String::new(), false);
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => {
                if let Some(d) = f.data_ref() {
                    text.push_str(&String::from_utf8_lossy(d));
                }
            }
            Err(_) => {
                errored = true;
                break;
            }
        }
    }
    assert!(
        text.contains("one"),
        "the part under the cap is delivered: {text:?}"
    );
    assert!(!text.contains("two"), "nothing past the cap: {text:?}");
    assert!(errored, "a cut body must not look complete: {text:?}");
}

// --- Request streaming (validation.stream_requests) ---

/// A request body fed from a channel, so a test controls when each part is sent.
struct ChanBody(tokio::sync::mpsc::Receiver<Bytes>);

impl hyper::body::Body for ChanBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|o| o.map(|b| Ok(hyper::body::Frame::data(b))))
    }
}

/// An upstream that signals as soon as the first frame of a request body arrives, then reads the
/// rest and answers with the body length. Returns its address, the "first frame seen" receiver,
/// and a count of requests it received.
async fn spawn_body_watching_upstream() -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<()>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let (seen_tx, seen_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits2 = Arc::clone(&hits);
    let app = Router::new().fallback(any(move |req: Request<Body>| {
        let seen_tx = seen_tx.clone();
        let hits = Arc::clone(&hits2);
        async move {
            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut body = req.into_body();
            let mut total = 0usize;
            let mut signalled = false;
            while let Some(frame) = body.frame().await {
                let Ok(frame) = frame else {
                    return Response::new(Body::from("aborted"));
                };
                if let Some(d) = frame.data_ref() {
                    total += d.len();
                    if !signalled && !d.is_empty() {
                        let _ = seen_tx.send(());
                        signalled = true;
                    }
                }
            }
            Response::new(Body::from(format!("got {total} bytes")))
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, seen_rx, hits)
}

/// POST a two-part body through `proxy`: send `first`, then wait for `between` to resolve before
/// sending `second`. Returns the response (status, text).
async fn post_in_two_parts<F: std::future::Future<Output = ()>>(
    proxy: SocketAddr,
    first: &'static [u8],
    second: &'static [u8],
    between: F,
) -> (StatusCode, String) {
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(4);
    let client: Client<_, ChanBody> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{proxy}/upload"))
        .body(ChanBody(rx))
        .unwrap();
    let send = tokio::spawn(async move { client.request(req).await });
    tx.send(Bytes::from_static(first)).await.unwrap();
    between.await;
    let _ = tx.send(Bytes::from_static(second)).await;
    drop(tx);
    let resp = send.await.unwrap().unwrap();
    let status = resp.status();
    let text = resp.into_body().collect().await.map_or_else(
        |_| String::new(),
        |b| String::from_utf8_lossy(&b.to_bytes()).into_owned(),
    );
    (status, text)
}

/// With `stream_requests` on, the upstream sees the start of an upload while the client is still
/// sending the rest.
#[tokio::test]
async fn stream_requests_forwards_the_body_as_it_arrives() {
    let (up, mut seen, _) = spawn_body_watching_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.validation.stream_requests = true;
    let proxy = spawn_proxy(cfg).await;

    let (status, text) = post_in_two_parts(proxy, b"part one\n", b"part two\n", async {
        tokio::time::timeout(Duration::from_secs(5), seen.recv())
            .await
            .expect("the upstream saw nothing before the upload ended (buffered?)")
            .unwrap();
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(text, "got 18 bytes");
}

/// Off by default: the upstream sees nothing until the whole body has arrived.
#[tokio::test]
async fn stream_requests_off_keeps_buffering_the_body() {
    let (up, mut seen, _) = spawn_body_watching_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    let proxy = spawn_proxy(cfg).await;

    let (status, text) = post_in_two_parts(proxy, b"part one\n", b"part two\n", async {
        let early = tokio::time::timeout(Duration::from_millis(400), seen.recv()).await;
        assert!(
            early.is_err(),
            "the upstream saw the body before it was complete"
        );
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(text, "got 18 bytes");
}

/// A declared `Content-Length` over `max_body` is refused before anything reaches the upstream.
#[tokio::test]
async fn streamed_request_over_declared_length_is_refused_upfront() {
    let (up, _seen, hits) = spawn_body_watching_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.validation.stream_requests = true;
    cfg.validation.max_body = "8".into();
    let proxy = spawn_proxy(cfg).await;

    let r = send(
        proxy,
        "POST",
        "/upload",
        None,
        Bytes::from_static(b"far more than eight bytes"),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A chunked body (no length) that grows past `max_body` is cut, and the client gets 413 — not the
/// 502 a cut upload would otherwise read as.
#[tokio::test]
async fn streamed_request_that_outgrows_max_body_gets_413() {
    let (up, _seen, _) = spawn_body_watching_upstream().await;
    let mut cfg = base_cfg(format!("http://{up}"));
    cfg.auth.mode = "none".into();
    cfg.validation.stream_requests = true;
    cfg.validation.max_body = "12".into(); // the first part (9 B) fits, both (18 B) do not
    let proxy = spawn_proxy(cfg).await;

    let (status, _) = post_in_two_parts(proxy, b"part one\n", b"part two\n", async {
        tokio::time::sleep(Duration::from_millis(100)).await;
    })
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// A WAF rule that inspects the body still sees it with `stream_requests` on: that request is
/// buffered and blocked, as before.
#[tokio::test]
async fn a_body_inspecting_waf_rule_overrides_stream_requests() {
    let up = spawn_upstream().await;
    let mut cfg = waf_base(up);
    cfg.waf = WafCfg {
        mode: "block".into(),
        inspect_body: true,
        ..Default::default()
    };
    cfg.validation.stream_requests = true;
    let proxy = spawn_proxy(cfg).await;
    let r = send(
        proxy,
        "POST",
        "/submit",
        None,
        Bytes::from_static(b"bio=<script>steal(document.cookie)</script>"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

// --- Bounded-window inspection of streamed requests (validation.stream_inspect) ---

/// A blocking body-inspecting WAF, streaming on, and `/upload` inspected on an 8-byte window.
fn windowed_cfg(up: SocketAddr) -> Config {
    let mut cfg = waf_base(up);
    cfg.waf = WafCfg {
        mode: "block".into(),
        inspect_body: true,
        ..Default::default()
    };
    cfg.validation.stream_requests = true;
    cfg.validation.stream_inspect = vec![edgeguard::config::StreamInspectCfg {
        path: "/upload".into(),
        window: "8".into(),
        overlap: "4".into(),
    }];
    cfg
}

/// On an opted-in route a clean upload streams although the WAF reads bodies: the upstream sees
/// the window before the client has sent the rest, and gets the whole body.
#[tokio::test]
async fn stream_inspect_streams_a_clean_body_past_a_body_reading_waf() {
    let (up, mut seen, _) = spawn_body_watching_upstream().await;
    let proxy = spawn_proxy(windowed_cfg(up)).await;

    let (status, text) = post_in_two_parts(proxy, b"part one\n", b"part two\n", async {
        tokio::time::timeout(Duration::from_secs(5), seen.recv())
            .await
            .expect("the upstream saw nothing before the upload ended (buffered?)")
            .unwrap();
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(text, "got 18 bytes");
}

/// A match in the window is refused before anything reaches the upstream.
#[tokio::test]
async fn stream_inspect_blocks_a_match_in_the_window_before_the_upstream_sees_it() {
    let (up, _seen, hits) = spawn_body_watching_upstream().await;
    let proxy = spawn_proxy(windowed_cfg(up)).await;
    let r = send(
        proxy,
        "POST",
        "/upload",
        None,
        Bytes::from_static(b"<script>steal(document.cookie)</script> and then a long clean tail"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A match after the window cuts the upload and the client gets 403; the upstream has seen the
/// start of it — the documented cost of streaming.
#[tokio::test]
async fn stream_inspect_cuts_an_upload_on_a_match_in_the_tail() {
    let (up, mut seen, hits) = spawn_body_watching_upstream().await;
    let proxy = spawn_proxy(windowed_cfg(up)).await;

    let (status, _) = post_in_two_parts(
        proxy,
        b"clean start\n",
        b"<script>steal(document.cookie)</script>",
        async {
            tokio::time::timeout(Duration::from_secs(5), seen.recv())
                .await
                .expect("the window was not forwarded")
                .unwrap();
        },
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A route that did not opt in keeps buffering for the WAF, as before.
#[tokio::test]
async fn stream_inspect_leaves_other_routes_buffered() {
    let (up, mut seen, _) = spawn_body_watching_upstream().await;
    let mut cfg = windowed_cfg(up);
    cfg.validation.stream_inspect[0].path = "/elsewhere".into();
    let proxy = spawn_proxy(cfg).await;

    let (status, text) = post_in_two_parts(proxy, b"part one\n", b"part two\n", async {
        let early = tokio::time::timeout(Duration::from_millis(400), seen.recv()).await;
        assert!(
            early.is_err(),
            "the upstream saw the body before it was complete"
        );
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(text, "got 18 bytes");
}
