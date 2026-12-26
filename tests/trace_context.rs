//! D3: a trace from an instrumented caller runs through the edge to the app as one trace. The
//! caller's sampled flag decides whether the edge records it (`tracing.follow_parent`), its
//! `tracestate` goes on with it, and each upstream attempt is a CLIENT span the app's own span
//! hangs under: a request that the first target refuses and the second answers has two. Through
//! the real pipeline, to a stub OTLP collector.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderValue, Response, StatusCode};
use axum::routing::{any, post};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use edgeguard::config::{Config, UpstreamRoute};
use edgeguard::{build_router, build_state};

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const CALLER: &str = "00f067aa0ba902b7";

/// Every request's headers, each name with its values in order.
type Seen = Arc<Mutex<Vec<Map<String, Value>>>>;

/// An app that records each request's headers, and answers an upgrade with a `101`.
async fn app() -> (String, Seen) {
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
    (format!("http://{addr}"), seen)
}

/// A port nothing listens on, held for the run so no other test's server is given it.
fn refused() -> String {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    std::mem::forget(socket);
    url
}

/// Every span the collector has been sent.
type Spans = Arc<Mutex<Vec<Value>>>;

async fn collector() -> (SocketAddr, Spans) {
    let spans: Spans = Arc::default();
    let into = Arc::clone(&spans);
    let app = Router::new().route(
        "/v1/traces",
        post(move |Json(body): Json<Value>| {
            let into = Arc::clone(&into);
            async move {
                for rs in body["resourceSpans"].as_array().unwrap() {
                    for ss in rs["scopeSpans"].as_array().unwrap() {
                        into.lock()
                            .unwrap()
                            .extend(ss["spans"].as_array().unwrap().iter().cloned());
                    }
                }
                StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, spans)
}

struct Edge {
    addr: SocketAddr,
    app: Seen,
    spans: Spans,
}

/// An edge in front of a pool whose first target refuses connections and whose second is the
/// app, tracing to a stub collector.
async fn edge(sample_rate: f64, follow_parent: bool) -> Edge {
    let (app_url, app) = app().await;
    let (sink, spans) = collector().await;
    let mut cfg = Config::default();
    cfg.ratelimit.enabled = false;
    cfg.validation.websocket_passthrough = true;
    cfg.upstreams = vec![UpstreamRoute {
        path: "/".into(),
        name: "app".into(),
        balance: "priority".into(),
        targets: vec![refused().as_str().into(), app_url.as_str().into()],
        ..Default::default()
    }];
    cfg.tracing.enabled = true;
    cfg.tracing.endpoint = format!("http://{sink}/v1/traces");
    cfg.tracing.batch = 1;
    cfg.tracing.interval_secs = 1;
    cfg.tracing.sample_rate = sample_rate;
    cfg.tracing.follow_parent = follow_parent;
    let state = build_state(Arc::new(cfg.clone())).unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    std::mem::forget(_tx);
    let shipper = edgeguard::telemetry::spawn_span_shipper(&cfg.tracing, rx)
        .unwrap()
        .unwrap();
    state.metrics.set_span_shipper(shipper);
    let router = build_router(state);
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
    Edge { addr, app, spans }
}

impl Edge {
    async fn get(&self, headers: &[(&str, &str)]) -> Map<String, Value> {
        let mut req =
            edgeguard::tls::reqwest_client().get(format!("http://{}/orders?id=7", self.addr));
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), 200);
        self.app.lock().unwrap().last().cloned().unwrap()
    }

    /// The spans of trace `trace`, once its SERVER span has arrived. That is recorded when the
    /// request is done, after its attempts' CLIENT spans, and the shipper sends in order: so they
    /// are all in by then.
    async fn spans_of(&self, trace: &str) -> Vec<Value> {
        for _ in 0..100 {
            let spans: Vec<Value> = self
                .spans
                .lock()
                .unwrap()
                .iter()
                .filter(|s| s["traceId"] == trace)
                .cloned()
                .collect();
            if spans.iter().any(|s| s["kind"] == 2) {
                return spans;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "no SERVER span of {trace}: {:?}",
            self.spans.lock().unwrap()
        );
    }

    /// Whether any span of trace `trace` arrived. Asked after another trace's spans arrived: the
    /// shipper sends in order, so this one's would have come first.
    fn any_of(&self, trace: &str) -> bool {
        self.spans
            .lock()
            .unwrap()
            .iter()
            .any(|s| s["traceId"] == trace)
    }
}

fn one(headers: &Map<String, Value>, name: &str) -> Option<String> {
    let values = headers.get(name)?.as_array().unwrap();
    assert_eq!(values.len(), 1, "{name}: {values:?}");
    Some(values[0].as_str().unwrap().to_owned())
}

fn attr<'a>(span: &'a Value, key: &str) -> Option<&'a Value> {
    span["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == key)
        .map(|a| &a["value"])
}

fn caller(flags: &str) -> String {
    format!("00-{TRACE}-{CALLER}-{flags}")
}

#[tokio::test]
async fn a_caller_s_trace_runs_through_the_edge_with_a_span_per_attempt() {
    let edge = edge(1.0, true).await;
    let app = edge
        .get(&[
            ("traceparent", &caller("01")),
            ("tracestate", "vendor=abc,other=1"),
        ])
        .await;

    // Three spans in the caller's trace: the edge's SERVER span under the caller's, and a CLIENT
    // span for each target tried, under that.
    let spans = edge.spans_of(TRACE).await;
    assert_eq!(spans.len(), 3, "{spans:#?}");
    let server = spans
        .iter()
        .find(|s| s["kind"] == 2)
        .expect("a SERVER span");
    assert_eq!(server["parentSpanId"], CALLER);
    let mut attempts: Vec<&Value> = spans.iter().filter(|s| s["kind"] == 3).collect();
    attempts.sort_by_key(|s| {
        attr(s, "http.request.resend_count").map_or(0, |v| {
            v["intValue"].as_str().unwrap().parse::<u32>().unwrap()
        })
    });
    assert_eq!(attempts.len(), 2);
    for attempt in &attempts {
        assert_eq!(attempt["parentSpanId"], server["spanId"]);
        assert_eq!(attempt["name"], "GET");
        let url = attr(attempt, "url.full").unwrap()["stringValue"]
            .as_str()
            .unwrap();
        assert!(url.ends_with("/orders?id=7"), "{url}");
    }
    let (refused, answered) = (attempts[0], attempts[1]);
    assert_eq!(
        attr(refused, "error.type").unwrap()["stringValue"],
        "connect_error"
    );
    assert_eq!(refused["status"]["code"], 2);
    assert!(attr(refused, "http.request.resend_count").is_none());
    assert_eq!(
        attr(answered, "http.response.status_code").unwrap()["intValue"],
        "200"
    );
    assert_eq!(
        attr(answered, "http.request.resend_count").unwrap()["intValue"],
        "1"
    );
    assert!(attr(answered, "error.type").is_none());

    // The app is told the attempt that reached it, sampled, and gets the caller's tracestate.
    let span_id = answered["spanId"].as_str().unwrap();
    assert_eq!(
        one(&app, "traceparent").unwrap(),
        format!("00-{TRACE}-{span_id}-01")
    );
    assert_eq!(one(&app, "tracestate").unwrap(), "vendor=abc,other=1");
}

#[tokio::test]
async fn the_caller_s_sampled_flag_decides_whatever_the_rate() {
    // Sampled by the caller, with the edge sampling nothing of its own: recorded.
    let edge_none = edge(0.0, true).await;
    let app = edge_none.get(&[("traceparent", &caller("01"))]).await;
    assert_eq!(edge_none.spans_of(TRACE).await.len(), 3);
    assert!(one(&app, "traceparent").unwrap().ends_with("-01"));
    assert_ne!(one(&app, "traceparent").unwrap(), caller("01"), "rewritten");

    // Not sampled by the caller, with the edge sampling everything: not recorded, and the app
    // gets the caller's headers as they came, so it does not record its half either.
    let edge_all = edge(1.0, true).await;
    let app = edge_all
        .get(&[("traceparent", &caller("00")), ("tracestate", "vendor=abc")])
        .await;
    assert_eq!(one(&app, "traceparent").unwrap(), caller("00"));
    assert_eq!(one(&app, "tracestate").unwrap(), "vendor=abc");
    // A trace the edge starts is recorded (the rate is 1); once its spans are in, none of the
    // unsampled one's came before them.
    let app = edge_all.get(&[]).await;
    let started = one(&app, "traceparent").unwrap();
    let started = started.split('-').nth(1).unwrap();
    edge_all.spans_of(started).await;
    assert!(!edge_all.any_of(TRACE), "the caller said not sampled");
}

#[tokio::test]
async fn without_follow_parent_the_rate_decides_as_before() {
    let edge = edge(0.0, false).await;
    let app = edge.get(&[("traceparent", &caller("01"))]).await;
    // Not recorded by the rate, so passed on untouched.
    assert_eq!(one(&app, "traceparent").unwrap(), caller("01"));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!edge.any_of(TRACE));
}

#[tokio::test]
async fn a_trace_the_edge_starts_drops_a_tracestate_it_is_not_about() {
    let edge = edge(1.0, true).await;
    for traceparent in [None, Some("00-not-a-trace-01")] {
        let mut headers = vec![("tracestate", "vendor=abc")];
        if let Some(tp) = traceparent {
            headers.push(("traceparent", tp));
        }
        let app = edge.get(&headers).await;
        let sent = one(&app, "traceparent").unwrap();
        let fields: Vec<&str> = sent.split('-').collect();
        assert_eq!((fields[0], fields[3]), ("00", "01"), "{sent}");
        assert_ne!(fields[1], TRACE);
        assert!(!app.contains_key("tracestate"), "{traceparent:?}: {app:?}");
        // A root: the edge's SERVER span has no parent.
        let spans = edge.spans_of(fields[1]).await;
        let server = spans.iter().find(|s| s["kind"] == 2).unwrap();
        assert!(server.get("parentSpanId").is_none(), "{server}");
    }
}

#[tokio::test]
async fn a_websocket_handshake_is_traced_like_any_request() {
    let edge = edge(1.0, true).await;
    let mut s = TcpStream::connect(edge.addr).await.unwrap();
    let handshake = format!(
        "GET /ws HTTP/1.1\r\nHost: edge\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\
         traceparent: {}\r\ntracestate: vendor=abc\r\n\r\n",
        caller("01")
    );
    s.write_all(handshake.as_bytes()).await.unwrap();
    let mut head = [0u8; 12];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 101");
    let app = edge.app.lock().unwrap().last().cloned().unwrap();
    let sent = one(&app, "traceparent").unwrap();
    assert!(
        sent.starts_with(&format!("00-{TRACE}-")) && sent.ends_with("-01"),
        "{sent}"
    );
    assert_ne!(sent, caller("01"));
    assert_eq!(one(&app, "tracestate").unwrap(), "vendor=abc");
    // The two attempts' CLIENT spans; the app was told the second.
    let spans = edge.spans_of(TRACE).await;
    let span_id = sent.split('-').nth(2).unwrap();
    assert!(
        spans
            .iter()
            .any(|s| s["kind"] == 3 && s["spanId"] == span_id),
        "{spans:#?}"
    );
}
