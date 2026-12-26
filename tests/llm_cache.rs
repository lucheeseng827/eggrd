//! The exact-match LLM response cache (`[llm.cache]`) through the real pipeline: a repeat from the
//! same caller is answered without the upstream and spends nothing; another caller, an anonymous
//! request, a stream, an error answer and a client's `Cache-Control` are not served from it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use tokio::net::TcpListener;

use edgeguard::config::{ApiKey, BudgetCfg, Config, KeyEntryCfg, ModelPrice};
use edgeguard::{build_router, build_state};

const PATH: &str = "/v1/chat/completions";
const BODY: &str =
    r#"{"model":"gpt-4o","max_tokens":1,"messages":[{"role":"user","content":"hello"}]}"#;
/// The same request: other key order, other whitespace.
const SAME_BODY: &str = r#"{ "messages": [ { "content": "hello", "role": "user" } ], "max_tokens": 1, "model": "gpt-4o" }"#;

/// An upstream answering every request with a chat completion (11 in, 22 out), with `status`,
/// counting the requests it gets and numbering its answers so a cached one is recognisable.
async fn upstream(status: Arc<AtomicU16>) -> (SocketAddr, Arc<AtomicUsize>) {
    upstream_with(status, None).await
}

/// [`upstream`], with one more header on every answer.
async fn upstream_with(
    status: Arc<AtomicU16>,
    extra: Option<(&'static str, &'static str)>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let app = Router::new().fallback(any(move || {
        let seen = Arc::clone(&seen);
        let status = Arc::clone(&status);
        async move {
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            let body = format!(
                r#"{{"id":"chatcmpl-{n}","object":"chat.completion","choices":[{{"message":{{"role":"assistant","content":"hi"}}}}],"usage":{{"prompt_tokens":11,"completion_tokens":22,"total_tokens":33}}}}"#
            );
            let mut resp = Response::new(Body::from(body));
            *resp.status_mut() = StatusCode::from_u16(status.load(Ordering::SeqCst)).unwrap();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            if let Some((name, value)) = extra {
                resp.headers_mut()
                    .insert(name, HeaderValue::from_static(value));
            }
            resp
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, hits)
}

/// `[llm]` on with gpt-4o priced ($2.50/$10.00 per 1M), the cache on, two API keys.
fn cfg(upstream: SocketAddr) -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{upstream}");
    cfg.auth.mode = "apikey".into();
    cfg.auth.api_keys = vec![
        ApiKey::named("alice", "sk-alice-0123456789"),
        ApiKey::named("bob", "sk-bob-0123456789"),
    ];
    cfg.ratelimit.enabled = false;
    cfg.llm.enabled = true;
    let mut models = BTreeMap::new();
    models.insert(
        "gpt-4o".to_string(),
        ModelPrice {
            input_per_1m: 2.5,
            output_per_1m: 10.0,
            ..Default::default()
        },
    );
    cfg.llm.models = models;
    cfg.llm.cache.enabled = true;
    cfg
}

async fn spawn_edge(cfg: Config) -> SocketAddr {
    let app = build_router(build_state(Arc::new(cfg)).unwrap());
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

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Answer {
    fn cache(&self) -> Option<&str> {
        self.headers
            .get("x-edgeguard-cache")
            .and_then(|v| v.to_str().ok())
    }
}

async fn post(
    edge: SocketAddr,
    bearer: Option<&str>,
    extra: &[(&str, &str)],
    body: &str,
) -> Answer {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let mut req = Request::post(format!("http://{edge}{PATH}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let resp = client
        .request(req.body(Full::new(Bytes::from(body.to_string()))).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).to_string(),
    }
}

async fn metrics(edge: SocketAddr) -> String {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::get(format!("http://{edge}/__edgeguard/metrics"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).to_string()
}

fn ok() -> Arc<AtomicU16> {
    Arc::new(AtomicU16::new(200))
}

#[tokio::test]
async fn a_repeat_from_the_same_caller_is_answered_from_the_cache_and_spends_nothing() {
    let (up, hits) = upstream(ok()).await;
    let edge = spawn_edge(cfg(up)).await;

    let first = post(edge, Some("sk-alice-0123456789"), &[], BODY).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.cache(), Some("miss"));
    let again = post(edge, Some("sk-alice-0123456789"), &[], SAME_BODY).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.cache(), Some("hit"));
    assert_eq!(again.body, first.body, "the first answer, byte for byte");
    assert!(again.body.contains("chatcmpl-1"));
    assert_eq!(
        again.headers.get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert!(again.headers.contains_key(header::AGE));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the upstream was asked once"
    );

    let m = metrics(edge).await;
    for needle in [
        "edgeguard_llm_cache_requests_total{result=\"hit\"} 1",
        "edgeguard_llm_cache_requests_total{result=\"miss\"} 1",
        "edgeguard_llm_cache_saved_tokens_total 33",
        // 11 in at $2.50/M (27) + 22 out at $10/M (220).
        "edgeguard_llm_cache_saved_microdollars_total 247",
        "edgeguard_llm_cache_entries 1",
        // Metered once: the hit is not usage.
        "edgeguard_llm_tokens_total{direction=\"input\"} 11",
        "edgeguard_llm_cost_microdollars_total 247",
    ] {
        assert!(m.contains(needle), "{needle} not in:\n{m}");
    }
}

#[tokio::test]
async fn an_answer_never_crosses_callers_and_anonymous_requests_are_not_cached() {
    let (up, hits) = upstream(ok()).await;
    let edge = spawn_edge(cfg(up)).await;
    post(edge, Some("sk-alice-0123456789"), &[], BODY).await;
    let bob = post(edge, Some("sk-bob-0123456789"), &[], BODY).await;
    assert_eq!(bob.cache(), Some("miss"));
    assert!(bob.body.contains("chatcmpl-2"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // No caller to key on: neither read nor written.
    let (up, hits) = upstream(ok()).await;
    let mut open = cfg(up);
    open.auth.mode = "none".into();
    let edge = spawn_edge(open).await;
    for _ in 0..2 {
        let a = post(edge, None, &[], BODY).await;
        assert_eq!(a.status, StatusCode::OK);
        assert_eq!(a.cache(), None);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(metrics(edge)
        .await
        .contains("edgeguard_llm_cache_requests_total{result=\"bypass\"} 2"));
}

/// One principal (an API key in `X-API-Key`) reaching the upstream through two vault entries with
/// different provider credentials (the virtual key in `Authorization`): an answer made under one
/// provider account is never replayed for a request sent under the other.
#[tokio::test]
async fn an_answer_is_never_replayed_under_another_provider_credential() {
    let (up, hits) = upstream(ok()).await;
    let mut c = cfg(up);
    c.llm.keys = ["a", "b"]
        .iter()
        .map(|t| KeyEntryCfg {
            virtual_key: format!("sk-virt-{t}"),
            provider_key: format!("sk-real-provider-{t}"),
            label: t.to_string(),
            ..Default::default()
        })
        .collect();
    let edge = spawn_edge(c).await;
    let alice = [("x-api-key", "sk-alice-0123456789")];
    let first = post(edge, Some("sk-virt-a"), &alice, BODY).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.cache(), Some("miss"));
    let again = post(edge, Some("sk-virt-a"), &alice, BODY).await;
    assert_eq!(again.cache(), Some("hit"));
    let other = post(edge, Some("sk-virt-b"), &alice, BODY).await;
    assert_eq!(other.cache(), Some("miss"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_virtual_key_is_the_caller_when_there_is_no_principal() {
    let (up, hits) = upstream(ok()).await;
    let mut c = cfg(up);
    c.auth.mode = "none".into();
    c.llm.keys = ["team-a", "team-b"]
        .iter()
        .map(|t| KeyEntryCfg {
            virtual_key: format!("sk-virt-{t}"),
            provider_key: "sk-real-provider".into(),
            label: t.to_string(),
            ..Default::default()
        })
        .collect();
    let edge = spawn_edge(c).await;
    post(edge, Some("sk-virt-team-a"), &[], BODY).await;
    let a = post(edge, Some("sk-virt-team-a"), &[], BODY).await;
    assert_eq!(a.cache(), Some("hit"));
    let b = post(edge, Some("sk-virt-team-b"), &[], BODY).await;
    assert_eq!(b.cache(), Some("miss"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn streams_error_answers_and_cache_control_are_respected() {
    let status = ok();
    let (up, hits) = upstream(Arc::clone(&status)).await;
    let edge = spawn_edge(cfg(up)).await;
    let alice = Some("sk-alice-0123456789");

    // A request for a stream is not looked up or kept.
    let stream =
        r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hello"}]}"#;
    post(edge, alice, &[], stream).await;
    post(edge, alice, &[], stream).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // An error answer is not kept.
    status.store(500, Ordering::SeqCst);
    let failed = post(edge, alice, &[], BODY).await;
    assert_eq!(failed.status, StatusCode::INTERNAL_SERVER_ERROR);
    status.store(200, Ordering::SeqCst);
    let fresh = post(edge, alice, &[], BODY).await;
    assert_eq!(fresh.cache(), Some("miss"));
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // `no-cache`: not read, but the fresh answer is kept.
    let refreshed = post(edge, alice, &[("cache-control", "no-cache")], BODY).await;
    assert_eq!(refreshed.cache(), Some("miss"));
    assert_eq!(hits.load(Ordering::SeqCst), 5);
    let hit = post(edge, alice, &[], BODY).await;
    assert_eq!(hit.cache(), Some("hit"));
    assert!(
        hit.body.contains("chatcmpl-5"),
        "the refreshed answer: {}",
        hit.body
    );

    // `no-store`: neither read nor kept.
    let other = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"other"}]}"#;
    let ns = post(edge, alice, &[("cache-control", "no-store")], other).await;
    assert_eq!(ns.cache(), None);
    let after = post(edge, alice, &[], other).await;
    assert_eq!(after.cache(), Some("miss"), "no-store kept nothing");
    assert_eq!(hits.load(Ordering::SeqCst), 7);
}

/// The upstream's own headers can rule an answer out: `no-store` and `no-cache` (no
/// revalidation here), a `Vary` (the key holds no request headers), and a `Content-Encoding` (the
/// client's `Accept-Encoding` reaches the upstream as sent). Each repeat goes upstream again.
#[tokio::test]
async fn an_answer_the_upstreams_headers_rule_out_is_not_kept() {
    for extra in [
        ("cache-control", "no-store"),
        ("cache-control", "private, no-cache"),
        ("vary", "Accept-Language"),
        ("content-encoding", "gzip"),
    ] {
        let (up, hits) = upstream_with(ok(), Some(extra)).await;
        let edge = spawn_edge(cfg(up)).await;
        let first = post(edge, Some("sk-alice-0123456789"), &[], BODY).await;
        let second = post(edge, Some("sk-alice-0123456789"), &[], BODY).await;
        assert_eq!(first.status, StatusCode::OK, "{extra:?}");
        assert_eq!(first.cache(), Some("miss"), "{extra:?}");
        assert_eq!(second.cache(), Some("miss"), "{extra:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "{extra:?}");
        assert!(
            metrics(edge)
                .await
                .contains("edgeguard_llm_cache_entries 0"),
            "{extra:?}"
        );
    }
    // And `private` alone is kept: every entry is one caller's own.
    let (up, hits) = upstream_with(ok(), Some(("cache-control", "private"))).await;
    let edge = spawn_edge(cfg(up)).await;
    post(edge, Some("sk-alice-0123456789"), &[], BODY).await;
    let again = post(edge, Some("sk-alice-0123456789"), &[], BODY).await;
    assert_eq!(again.cache(), Some("hit"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_hit_is_served_when_the_budget_would_refuse_the_request() {
    let (up, hits) = upstream(ok()).await;
    let mut c = cfg(up);
    // Room for one request: its estimate (about 20 prompt + 1 completion) fits, its 33 tokens
    // are then spent, and a second estimate would go over.
    c.llm.budgets = vec![BudgetCfg {
        name: "alice-tokens".into(),
        scope: "key".into(),
        unit: "tokens".into(),
        limit: 40.0,
        window: "1h".into(),
    }];
    let edge = spawn_edge(c).await;
    let alice = Some("sk-alice-0123456789");
    assert_eq!(post(edge, alice, &[], BODY).await.status, StatusCode::OK);
    let hit = post(edge, alice, &[], BODY).await;
    assert_eq!(hit.status, StatusCode::OK);
    assert_eq!(hit.cache(), Some("hit"));
    // A new question goes to the budget, which is spent.
    let other = r#"{"model":"gpt-4o","max_tokens":1,"messages":[{"role":"user","content":"x"}]}"#;
    assert_eq!(
        post(edge, alice, &[], other).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_cache_that_cannot_work_is_refused_at_load() {
    let (up, _) = upstream(ok()).await;
    let mut c = cfg(up);
    c.llm.cache.ttl = "0".into();
    assert!(build_state(Arc::new(c)).is_err());
}
