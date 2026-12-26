//! B3: every rate limit's `429` says when to come back. `Retry-After` is the whole seconds,
//! rounded up, until the limit would admit the request: for each limiter scope, on the local
//! limiter and the shared store, and for an LLM budget until its window turns over (a cost
//! budget's `402` included). Through the real pipeline.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;

use edgeguard::config::{BudgetCfg, Config, ModelPrice, PerKeyRateLimit, RouteRateLimit};
use edgeguard::{build_router, build_state};

async fn upstream() -> SocketAddr {
    let app = Router::new().fallback(|| async {
        (
            [("content-type", "application/json")],
            r#"{"id":"x","model":"gpt-5","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#,
        )
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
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

async fn base() -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{}", upstream().await);
    cfg.auth.mode = "none".into();
    cfg.ratelimit.enabled = true;
    cfg.ratelimit.rate = "1000/min".into();
    cfg.ratelimit.burst = 1000;
    cfg
}

/// The status and `Retry-After` of a request to `path`.
async fn hit(
    edge: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Option<u64>) {
    let mut req = edgeguard::tls::reqwest_client()
        .request(method.parse().unwrap(), format!("http://{edge}{path}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.body(body.to_string()).send().await.unwrap();
    let retry = resp.headers().get("retry-after").map(|v| {
        v.to_str()
            .unwrap()
            .parse::<u64>()
            .expect("Retry-After is whole seconds")
    });
    (resp.status().as_u16(), retry)
}

/// The second request inside a 1/min, burst-1 bucket waits a minute: `Retry-After: 60`, give or
/// take the moment between the two requests.
fn about_a_minute(retry: Option<u64>) -> bool {
    retry.is_some_and(|s| (59..=60).contains(&s))
}

#[tokio::test]
async fn the_per_ip_limit_says_when() {
    for store in ["local", "memory"] {
        let mut cfg = base().await;
        cfg.ratelimit.rate = "1/min".into();
        cfg.ratelimit.burst = 1;
        cfg.ratelimit.store = store.into();
        let edge = edge(cfg).await;
        assert_eq!(hit(edge, "GET", "/", &[], "").await, (200, None), "{store}");
        let (status, retry) = hit(edge, "GET", "/", &[], "").await;
        assert_eq!(status, 429, "{store}");
        assert!(about_a_minute(retry), "{store}: {retry:?}");
    }
}

#[tokio::test]
async fn a_route_limit_says_when_by_its_own_rate() {
    for store in ["local", "memory"] {
        let mut cfg = base().await;
        cfg.ratelimit.store = store.into();
        // 2/min: one every 30 s.
        cfg.ratelimit.routes = vec![RouteRateLimit {
            path: "/api/".into(),
            rate: "2/min".into(),
            burst: 1,
            ..Default::default()
        }];
        let edge = edge(cfg).await;
        assert_eq!(hit(edge, "GET", "/api/x", &[], "").await.0, 200, "{store}");
        let (status, retry) = hit(edge, "GET", "/api/x", &[], "").await;
        assert_eq!(status, 429, "{store}");
        assert!(
            retry.is_some_and(|s| (29..=30).contains(&s)),
            "{store}: {retry:?}"
        );
    }
}

#[tokio::test]
async fn the_per_key_limit_says_when() {
    for store in ["local", "memory"] {
        let mut cfg = base().await;
        cfg.ratelimit.store = store.into();
        cfg.auth.mode = "apikey".into();
        cfg.auth.api_keys = vec!["key-a".into()];
        cfg.ratelimit.per_key = PerKeyRateLimit {
            enabled: true,
            rate: "1/min".into(),
            burst: 1,
        };
        let edge = edge(cfg).await;
        let key = [("x-api-key", "key-a")];
        assert_eq!(hit(edge, "GET", "/", &key, "").await.0, 200, "{store}");
        let (status, retry) = hit(edge, "GET", "/", &key, "").await;
        assert_eq!(status, 429, "{store}");
        assert!(about_a_minute(retry), "{store}: {retry:?}");
    }
}

#[tokio::test]
async fn an_llm_budget_says_when_its_window_turns_over() {
    for (unit, limit, status) in [("tokens", 1.0, 429), ("usd", 0.000001, 402)] {
        let mut cfg = base().await;
        cfg.ratelimit.enabled = false;
        cfg.llm.enabled = true;
        let mut models = BTreeMap::new();
        models.insert(
            "gpt-5".to_string(),
            ModelPrice {
                input_per_1m: 3.0,
                output_per_1m: 15.0,
                ..Default::default()
            },
        );
        cfg.llm.models = models;
        // Smaller than any request's estimate: the first is refused.
        cfg.llm.budgets = vec![BudgetCfg {
            name: "tight".into(),
            scope: "global".into(),
            unit: unit.into(),
            limit,
            window: "1h".into(),
        }];
        let edge = edge(cfg).await;
        let (got, retry) = hit(
            edge,
            "POST",
            "/v1/chat/completions",
            &[("content-type", "application/json")],
            r#"{"model":"gpt-5","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}"#,
        )
        .await;
        assert_eq!(got, status, "{unit}");
        assert!(
            retry.is_some_and(|s| (1..=3600).contains(&s)),
            "{unit}: {retry:?}"
        );
    }
}
