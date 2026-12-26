//! `server.ops_token`: with one set, the ops data endpoints (`/__edgeguard/metrics`, `/tls`,
//! `/upstreams`) want `Authorization: Bearer <token>`, on the single-port listener and on the admin
//! one, while health, readiness and the CSP report sink stay open. Through the real routers.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;

use edgeguard::config::Config;
use edgeguard::{build_admin_router, build_router, build_runtime, build_state};

const TOKEN: &str = "ops-0123456789abcdef";

async fn upstream() -> SocketAddr {
    let app = Router::new().fallback(|| async { "app" });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn config(up: SocketAddr, token: &str) -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{up}");
    cfg.server.ops_token = token.into();
    cfg.auth.mode = "apikey".into();
    cfg.auth.api_keys = vec!["client-key".into()];
    cfg.ratelimit.enabled = false;
    cfg
}

async fn listen(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    addr
}

/// The status of `method path` on `addr`, with `authorization` if given.
async fn status(addr: SocketAddr, method: &str, path: &str, authorization: Option<&str>) -> u16 {
    let client = edgeguard::tls::reqwest_client();
    let mut req = client.request(method.parse().unwrap(), format!("http://{addr}{path}"));
    if let Some(a) = authorization {
        req = req.header("Authorization", a);
    }
    if method == "POST" {
        req = req
            .header("Content-Type", "application/csp-report")
            .body(r#"{"csp-report":{"violated-directive":"script-src","blocked-uri":"inline"}}"#);
    }
    req.send().await.unwrap().status().as_u16()
}

const GUARDED: [&str; 3] = [
    "/__edgeguard/metrics",
    "/__edgeguard/tls",
    "/__edgeguard/upstreams",
];

#[tokio::test]
async fn the_ops_data_endpoints_want_the_token_and_the_rest_stays_open() {
    let edge = listen(build_router(
        build_state(Arc::new(config(upstream().await, TOKEN))).unwrap(),
    ))
    .await;
    let bearer = format!("Bearer {TOKEN}");
    for path in GUARDED {
        assert_eq!(
            status(edge, "GET", path, None).await,
            401,
            "{path}: no token"
        );
        assert_eq!(
            status(edge, "GET", path, Some("Bearer not-the-token")).await,
            401,
            "{path}: a wrong token"
        );
        assert_eq!(
            status(edge, "GET", path, Some(&format!("Basic {TOKEN}"))).await,
            401,
            "{path}: another scheme"
        );
        assert_ne!(
            status(edge, "GET", path, Some(&bearer)).await,
            401,
            "{path}: the token"
        );
    }
    assert_eq!(
        status(
            edge,
            "GET",
            "/__edgeguard/metrics",
            Some(&format!("bearer {TOKEN}"))
        )
        .await,
        200,
        "the scheme in any case"
    );

    // Probes and browsers need no token.
    assert_eq!(status(edge, "GET", "/__edgeguard/health", None).await, 200);
    assert_eq!(status(edge, "GET", "/__edgeguard/ready", None).await, 200);
    assert_eq!(
        status(edge, "POST", "/__edgeguard/csp-report", None).await,
        204
    );

    // The ops token is not a credential for the proxy.
    assert_eq!(status(edge, "GET", "/", Some(&bearer)).await, 401);
    let proxied = edgeguard::tls::reqwest_client()
        .get(format!("http://{edge}/"))
        .header("X-API-Key", "client-key")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(proxied, 200);
}

#[tokio::test]
async fn the_admin_listener_wants_it_too() {
    let state = build_state(Arc::new(config(upstream().await, TOKEN))).unwrap();
    let admin = listen(build_admin_router(state)).await;
    assert_eq!(
        status(admin, "GET", "/__edgeguard/metrics", None).await,
        401
    );
    assert_eq!(
        status(
            admin,
            "GET",
            "/__edgeguard/metrics",
            Some(&format!("Bearer {TOKEN}"))
        )
        .await,
        200
    );
    assert_eq!(status(admin, "GET", "/__edgeguard/health", None).await, 200);
}

#[tokio::test]
async fn with_no_token_nothing_changes_and_a_reload_that_sets_one_applies_at_once() {
    let up = upstream().await;
    let state = build_state(Arc::new(config(up, ""))).unwrap();
    let runtime = Arc::clone(&state.runtime);
    let edge = listen(build_router(state)).await;
    assert_eq!(status(edge, "GET", "/__edgeguard/metrics", None).await, 200);

    // What a hot reload does: a new runtime from the edited file.
    runtime.store(Arc::new(
        build_runtime(Arc::new(config(up, TOKEN))).unwrap(),
    ));
    assert_eq!(status(edge, "GET", "/__edgeguard/metrics", None).await, 401);
    assert_eq!(
        status(
            edge,
            "GET",
            "/__edgeguard/metrics",
            Some(&format!("Bearer {TOKEN}"))
        )
        .await,
        200
    );
}
