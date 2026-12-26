//! Absolute-form `http://` (`GET http://host[:port]/path HTTP/1.1`): steps 2–6 of
//! `docs/EGRESS-MODE.md` §3 as `CONNECT` takes them, then the request re-serialised by hyper onto
//! the checked connection, and the response streamed back.
//!
//! - **Parse.** `http://` only (an `https://` URL is sent as `CONNECT`), a host name or IP literal,
//!   the port `80` when none is given, never userinfo (`user:pass@` is refused, so it is neither
//!   forwarded nor logged). HTTP/1.x only: under HTTP/2 every request carries a scheme and an
//!   authority, so one meant for the proxy itself could not be told from one to forward.
//! - **Framing (risk 1, smuggling).** hyper's parser already refuses obs-fold, a space before a
//!   colon, a differing second `Content-Length`, a `Transfer-Encoding` whose last coding is not
//!   `chunked`, and `Transfer-Encoding` on HTTP/1.0. It normalises two more before the handler
//!   sees them: with both `Content-Length` and `Transfer-Encoding`, it reads the body as chunked,
//!   drops `Content-Length` and closes the connection after the answer (RFC 9112 §6.3); two equal
//!   `Content-Length`s are one. On top, [`framing_problem`] refuses what reaches it ambiguously:
//!   both headers (if a future hyper passes them), more than one `Content-Length` or one holding
//!   a list, any `Transfer-Encoding` other than exactly `chunked`, and more than one `Host`. A
//!   refusal is `400` with `Connection: close`, decided before any destination is looked at.
//!   `tests/egress_forward.rs` holds each shape and which of the two answers it.
//! - **Where.** The target URI's authority, never `Host`: a `Host` that differs is replaced with
//!   the URI's authority (RFC 9112 §3.2.2), so the origin is told the destination that was checked.
//! - **Headers.** Hop-by-hop headers go both ways (`proxy.rs`'s set: `Connection` and every header
//!   it names, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`,
//!   `Transfer-Encoding`, `Upgrade`; and `Proxy-Connection`); `Via: 1.1 eggrd` is added both ways.
//!   hyper frames the body again (`Content-Length` when the client sent one, chunked otherwise).
//! - **Connection.** One new connection per request, to an address step 5 checked; no pool, so a
//!   connection is never reused for a destination it was not checked for.
//! - **Through a parent** (`egress.parent`). The same, decided the same way, but the connection is
//!   to the parent and the request goes as absolute-form (`GET http://host[:port]/path`), with
//!   eggrd's `Proxy-Authorization` and never the client's: one client request is one request to
//!   the parent, on a connection of its own, framed by hyper (risk 1). A `407` from the parent is
//!   refused as `parent-refused`; anything else is the answer. A parent that takes the connection
//!   and then fails the exchange before any answer (the handshake, the send, a close) is `502`
//!   `parent-unreachable`, never retried: the parent may already have the request.
//! - **Timeouts.** `connect_timeout` for resolving and connecting. `idle_timeout` counts from the
//!   last byte that moved either way, as a tunnel's does: a request-body frame, the response
//!   head, a response-body frame. So an upload that keeps coming for longer than `idle_timeout`
//!   before the origin answers is not cut; an origin that sends no head for `idle_timeout` after
//!   the last of the request is `504`. The whole exchange within `max_tunnel_life`. Both are
//!   enforced by a watchdog task too, not only when hyper polls the response body: a client that
//!   stops reading stops that polling, and would otherwise hold its `max_tunnels` slot and the
//!   origin's connection until its own TCP connection died.
//! - **`Expect: 100-continue`.** Passed on to the origin (RFC 9110 §10.1.1: the proxy forwards
//!   the request head at once). hyper answers the client's `100 Continue` itself when the body is
//!   first read, which is when the head has gone to the origin, and hyper's client drops the
//!   origin's own `1xx`, so the client sees one `100` and the final answer.
//! - **Drain.** Counted for the listener's drain until its record is written. When the drain runs
//!   out (`egress::serve`), a request still deciding, connecting or waiting for the response head
//!   drops the upstream and is answered `503`, reason and `egress.end` `shutdown`; a response
//!   still streaming is ended by the watchdog, `egress.end: "shutdown"`.
//! - **Record.** As a tunnel's: `bytes_in` is the request body, `bytes_out` the response body,
//!   `egress.end` how the response body ended (or, for a `504`, which deadline passed);
//!   `latency_ms` is the time to the response head, `duration_ms` the whole exchange.

use std::error::Error as StdError;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::http::uri::Authority;
use axum::http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode, Uri, Version};
use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper_util::rt::TokioIo;
use tokio::task::AbortHandle;
use tokio::time::Instant as Deadline;
use tracing::debug;

use super::dest::{Refusal, Target};
use super::parent::{Parent, Stream};
use super::reach::{reach, Upstream};
use super::tunnel::{or_cut, End, Record, Slot};
use super::{text, Caller, Egress, Policy};
use crate::metrics::{Metrics, Outcome};

/// What eggrd adds to `Via`, both ways.
pub const VIA: &str = "1.1 eggrd";

/// The target of an absolute-form request: `http://`, a host name or IP literal, the port (`80`
/// when none is given, never `0`), no userinfo. The host as [`Target`], the port, and
/// `host:port` as the record shows it.
pub fn parse_target(uri: &Uri) -> Option<(Target, u16, String)> {
    if !uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("http"))
    {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let port = explicit_port(authority)?.unwrap_or(80);
    let target = Target::parse(authority.host())?;
    Some((target.clone(), port, format!("{target}:{port}")))
}

/// The port an authority names: `Some(None)` when it names none (`host`, `[::1]`), `Some(Some(p))`
/// for digits that make a port above `0`, and `None` for anything else after the colon (`:`,
/// `:0`, `:65536`, `:abc`, `:+80`), which must be refused rather than read as "no port".
/// `Authority::port` cannot tell those apart: it is `None` for a port it cannot parse.
fn explicit_port(authority: &Authority) -> Option<Option<u16>> {
    let s = authority.as_str();
    // After an IPv6 literal's `]`, so its own colons are not taken for the port's.
    let after_host = s.rfind(']').map_or(s, |i| &s[i + 1..]);
    let Some(colon) = after_host.rfind(':') else {
        return Some(None);
    };
    let digits = &after_host[colon + 1..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u16>().ok().filter(|p| *p != 0).map(Some)
}

/// Why a request's framing is refused (risk 1, smuggling), or `None` when it is unambiguous.
pub fn framing_problem(headers: &HeaderMap) -> Option<&'static str> {
    let te: Vec<&HeaderValue> = headers.get_all(header::TRANSFER_ENCODING).iter().collect();
    let cl: Vec<&HeaderValue> = headers.get_all(header::CONTENT_LENGTH).iter().collect();
    if !te.is_empty() && !cl.is_empty() {
        return Some(
            "eggrd egress: a request with both Content-Length and Transfer-Encoding is refused\n",
        );
    }
    if cl.len() > 1 || cl.iter().any(|v| v.as_bytes().contains(&b',')) {
        return Some("eggrd egress: a request with more than one Content-Length is refused\n");
    }
    if te.len() > 1
        || te
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"chunked"))
    {
        return Some("eggrd egress: Transfer-Encoding other than chunked is refused\n");
    }
    if headers.get_all(header::HOST).iter().count() > 1 {
        return Some("eggrd egress: a request with more than one Host is refused\n");
    }
    None
}

/// The record of a target [`parse_target`] refused: where it asked to go as
/// `tunnel::shown_authority` shows it, so a `user:password@` it carried is never logged.
fn unparsed(mut record: Record, uri: &Uri) -> Record {
    if let Some(authority) = uri.authority() {
        record.destination_of(authority);
    }
    record
}

/// A `400` that closes the connection: after a request whose framing is in doubt, nothing more
/// is read from it.
fn bad(record: Record, m: &Metrics, why: &'static str) -> Response<Body> {
    let mut resp = text(StatusCode::BAD_REQUEST, why);
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    record.answer(m, Outcome::BadRequest, resp)
}

/// Steps 2–6 and the exchange for one absolute-form request.
pub(crate) async fn forward(
    egress: &Egress,
    policy: &Arc<Policy>,
    caller: &Caller,
    req: Request<Body>,
    mut record: Record,
) -> Response<Body> {
    let metrics = Arc::clone(&egress.state.metrics);
    let m = &*metrics;
    // 2. Parse.
    if req.version() >= Version::HTTP_2 {
        return bad(
            record,
            m,
            "eggrd egress: forwarding takes an HTTP/1.1 absolute-form request; over HTTP/2 use CONNECT\n",
        );
    }
    let Some((target, port, shown)) = parse_target(req.uri()) else {
        return bad(
            unparsed(record, req.uri()),
            m,
            "eggrd egress: an http:// URL with a host name or IP literal, a port from 1 to 65535 or none, and no user:pass@\n",
        );
    };
    record.destination = Some(shown.clone());
    if let Some(why) = framing_problem(req.headers()) {
        return bad(record, m, why);
    }
    // The URI's authority, as the client wrote it (no userinfo: refused above), is the `Host`.
    let Some(host) = req
        .uri()
        .authority()
        .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
    else {
        return bad(
            record,
            m,
            "eggrd egress: the URL's authority is not a header value\n",
        );
    };
    // 3–6, as `CONNECT` takes them.
    let (mut record, slot, upstream) =
        match reach(egress, policy, caller, &target, port, &shown, record).await {
            Ok(reached) => reached,
            Err(answer) => return *answer,
        };
    let (upstream, parent): (Stream, Option<Arc<Parent>>) = match upstream {
        Upstream::Direct(tcp) => (Box::new(tcp), None),
        Upstream::Parent(stream, parent) => (stream, Some(parent)),
    };
    let limits = Limits {
        idle: policy.idle_timeout,
        life_at: policy.max_tunnel_life.map(|l| Deadline::now() + l),
    };
    let activity = Arc::new(Activity::new());

    // The request, re-serialised: origin-form to the origin, absolute-form to a parent; hop-by-hop
    // headers gone, `Host` and `Via` ours, and to a parent eggrd's `Proxy-Authorization`.
    let (mut parts, body) = req.into_parts();
    let path = match parts.uri.path_and_query().map(|p| p.as_str()) {
        Some(p) if p.parse::<Uri>().is_ok() && !p.is_empty() => p.to_string(),
        _ => "/".to_string(),
    };
    parts.uri = match &parent {
        None => path
            .parse::<Uri>()
            .unwrap_or_else(|_| Uri::from_static("/")),
        // The authority as the client wrote it (it is `Host`), so the parent decides by name.
        Some(_) => {
            let absolute = host
                .to_str()
                .ok()
                .and_then(|h| format!("http://{h}{path}").parse::<Uri>().ok());
            match absolute {
                Some(uri) => uri,
                None => {
                    return bad(
                        record,
                        m,
                        "eggrd egress: the URL is not one to forward to a parent\n",
                    )
                }
            }
        }
    };
    clean(&mut parts.headers);
    parts.headers.insert(header::HOST, host);
    if let Some(auth) = parent.as_ref().and_then(|p| p.authorization()) {
        parts
            .headers
            .insert(header::PROXY_AUTHORIZATION, auth.clone());
    }
    parts.version = Version::HTTP_11;
    parts.extensions = Default::default();
    let up = Arc::new(AtomicU64::new(0));
    let req = Request::from_parts(
        parts,
        Counted {
            inner: body,
            n: Arc::clone(&up),
            activity: Arc::clone(&activity),
        },
    );

    // A parent that took the connection and then failed it (the handshake, the send, a close
    // before any answer) is `parent-unreachable`, as one that could not be dialled is: the
    // operator's to fix. Not retried: the parent may have the request already.
    let failed = |record: Record, why: String| match &parent {
        Some(parent) => record.parent_unreachable(m, parent, &why),
        None => record.unreachable(m, &why),
    };
    let in_flight = &*egress.in_flight;
    let handshake = hyper::client::conn::http1::handshake(TokioIo::new(upstream));
    let (mut sender, conn) = match or_cut(in_flight, handshake).await {
        None => return record.shut_down(m, None),
        Some(Ok(pair)) => pair,
        Some(Err(e)) => return failed(record, format!("HTTP/1.1 handshake: {e}")),
    };
    let conn = tokio::spawn(async move {
        if let Err(e) = conn.await {
            debug!(error = %e, "egress: forwarded connection ended with an error");
        }
    })
    .abort_handle();
    // The response head, while the request body keeps moving or within `idle_timeout` of its
    // last frame, and within what is left of `max_tunnel_life`; or until the drain runs out, when
    // the upstream is dropped and the client told `503`.
    let resp = match or_cut(
        in_flight,
        head(sender.send_request(req), &limits, &activity),
    )
    .await
    {
        None => {
            conn.abort();
            return record.shut_down(m, Some((up.load(Ordering::Relaxed), 0)));
        }
        Some(Ok(Ok(resp))) => resp,
        Some(Ok(Err(e))) => {
            conn.abort();
            return failed(record, format!("forwarding the request: {e}"));
        }
        Some(Err(end)) => {
            conn.abort();
            let resp = text(
                StatusCode::GATEWAY_TIMEOUT,
                "eggrd egress: the destination did not answer in time\n",
            );
            record.answered(m, Outcome::UpstreamTimeout, resp.status());
            // What the client uploaded is in the record, and which deadline passed.
            record.finish(m, Some((up.load(Ordering::Relaxed), 0)), Some(end));
            return resp;
        }
    };
    activity.touch();
    // A `407` through a parent is the parent's own: it refused eggrd, and passing its challenge on
    // would ask the client for credentials meant for another proxy. Any other answer cannot be
    // told from the origin's, and is passed on.
    if parent.is_some() && resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        conn.abort();
        debug!(destination = %shown, "egress: the parent refused a forwarded request (407)");
        return record.refuse(m, Refusal::ParentRefused, &shown);
    }
    let (mut parts, body) = resp.into_parts();
    clean(&mut parts.headers);
    // The answer is in the proxy's own HTTP version, whatever the origin spoke (an HTTP/1.0
    // origin's status line is not passed on to an HTTP/1.1 client).
    parts.version = Version::HTTP_11;
    record.answered(m, Outcome::Ok, parts.status);
    // For Squid's line (`egress.log_format`), which names the response's type.
    record.content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // Answered: the destination takes a series. Through a parent, a `502` or `504` cannot be told
    // from the parent's own failure to reach a made-up name, so it takes none.
    record.reached = parent.is_none()
        || !matches!(
            parts.status,
            StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
        );
    let exchange = Arc::new(Exchange {
        limits,
        activity,
        up,
        down: AtomicU64::new(0),
        state: Mutex::new(State::Open(Box::new(Done {
            record,
            metrics,
            _slot: slot,
        }))),
        conn,
    });
    let watchdog = tokio::spawn(watchdog(Arc::clone(&exchange), in_flight.cut())).abort_handle();
    let body = Metered {
        inner: body,
        x: exchange,
        watchdog,
        over: false,
    };
    Response::from_parts(parts, Body::new(body))
}

/// Remove hop-by-hop headers (`proxy.rs`'s set, `Proxy-Connection`) and add `Via`.
fn clean(headers: &mut HeaderMap) {
    crate::proxy::strip_hop_by_hop(headers);
    headers.remove("proxy-connection");
    headers.append(header::VIA, HeaderValue::from_static(VIA));
}

/// When a byte last moved either way: microseconds after `base`, shared by the request body,
/// the wait for the response head, and the response body.
struct Activity {
    base: Deadline,
    micros: AtomicU64,
}

impl Activity {
    fn new() -> Activity {
        Activity {
            base: Deadline::now(),
            micros: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let now = self.base.elapsed().as_micros() as u64;
        self.micros.fetch_max(now, Ordering::Relaxed);
    }

    fn last(&self) -> Deadline {
        self.base + Duration::from_micros(self.micros.load(Ordering::Relaxed))
    }
}

/// `idle_timeout` and the instant `max_tunnel_life` ends, either of which may be off.
#[derive(Clone, Copy)]
struct Limits {
    idle: Option<Duration>,
    life_at: Option<Deadline>,
}

impl Limits {
    /// The next instant something may have expired, given the last activity; `None`: never.
    fn next(&self, last: Deadline) -> Option<Deadline> {
        match (self.idle.map(|i| last + i), self.life_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Which deadline has passed at `now`, `max_tunnel_life` first.
    fn expired(&self, last: Deadline, now: Deadline) -> Option<End> {
        if self.life_at.is_some_and(|at| at <= now) {
            Some(End::Life)
        } else if self.idle.is_some_and(|i| last + i <= now) {
            Some(End::Idle)
        } else {
            None
        }
    }
}

/// Wait for `sent` (the response head) until a deadline of `limits` passes; the idle one moves on
/// with every request-body frame, since an origin answers an upload once it has read it. `Err`
/// with the deadline that passed.
async fn head<F: Future>(sent: F, limits: &Limits, activity: &Activity) -> Result<F::Output, End> {
    tokio::pin!(sent);
    while let Some(at) = limits.next(activity.last()) {
        tokio::select! {
            biased;
            out = &mut sent => return Ok(out),
            () = tokio::time::sleep_until(at) => {
                if let Some(end) = limits.expired(activity.last(), Deadline::now()) {
                    return Err(end);
                }
            }
        }
    }
    Ok(sent.await)
}

/// The request body, its bytes counted (the record's `bytes_in`), each frame activity.
struct Counted {
    inner: Body,
    n: Arc<AtomicU64>,
    activity: Arc<Activity>,
}

impl HttpBody for Counted {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                self.n.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
            self.activity.touch();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// What is written when the exchange ends: the record, and the slot it held.
struct Done {
    record: Record,
    metrics: Arc<Metrics>,
    _slot: Slot,
}

enum State {
    Open(Box<Done>),
    Ended(End),
}

/// One forwarded exchange once its response head is in: shared by the response body and the
/// watchdog, so whichever ends it first writes the record, releases the slot and, unless it
/// ended cleanly, drops the origin's connection.
struct Exchange {
    limits: Limits,
    activity: Arc<Activity>,
    up: Arc<AtomicU64>,
    down: AtomicU64,
    state: Mutex<State>,
    /// The task driving the origin's connection.
    conn: AbortHandle,
}

impl Exchange {
    fn end(&self, end: End) {
        let done = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut *state, State::Ended(end)) {
                State::Open(done) => done,
                State::Ended(first) => {
                    *state = State::Ended(first);
                    return;
                }
            }
        };
        if end != End::Closed {
            self.conn.abort();
        }
        let bytes = (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        );
        done.record.finish(&done.metrics, Some(bytes), Some(end));
    }

    /// How it ended, once it has.
    fn ended(&self) -> Option<End> {
        match *self.state.lock().unwrap_or_else(PoisonError::into_inner) {
            State::Open(_) => None,
            State::Ended(end) => Some(end),
        }
    }

    /// The deadline that has passed, if one has.
    fn expired(&self) -> Option<End> {
        self.limits.expired(self.activity.last(), Deadline::now())
    }
}

/// Ends the exchange at its deadline, or when the listener's drain runs out (`cut`:
/// [`End::Shutdown`]), whether or not hyper is polling the response body: a client that stops
/// reading stops that polling, and with it the body's own checks.
async fn watchdog(x: Arc<Exchange>, cut: impl Future<Output = ()>) {
    let deadlines = async {
        while let Some(at) = x.limits.next(x.activity.last()) {
            tokio::time::sleep_until(at).await;
            if let Some(end) = x.expired() {
                return end;
            }
        }
        // No deadline at all: only the cut ends it from here.
        std::future::pending().await
    };
    let end = tokio::select! {
        biased;
        () = cut => End::Shutdown,
        end = deadlines => end,
    };
    x.end(end);
}

fn cut(end: End) -> Box<dyn StdError + Send + Sync> {
    match end {
        End::Life => "eggrd egress: max_tunnel_life reached".into(),
        End::Idle => "eggrd egress: idle_timeout reached".into(),
        _ => "eggrd egress: the exchange was cut".into(),
    }
}

/// The response body: streamed as it comes, its bytes counted, no frame passed on once a
/// deadline has passed. The record is written when it ends, is cut, or is dropped.
struct Metered {
    inner: Incoming,
    x: Arc<Exchange>,
    watchdog: AbortHandle,
    /// It has ended (an error or the end returned): nothing more is read.
    over: bool,
}

impl HttpBody for Metered {
    type Data = Bytes;
    type Error = Box<dyn StdError + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        if this.over {
            return Poll::Ready(None);
        }
        let x = &*this.x;
        // Cut by the watchdog (which also drops the origin's connection, waking this), or past a
        // deadline it has not acted on yet: checked before any frame, ready or not.
        if let Some(end) = x.ended().or_else(|| x.expired()) {
            x.end(end);
            this.over = true;
            return Poll::Ready(Some(Err(cut(end))));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    x.down.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                x.activity.touch();
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                x.end(End::Error);
                this.over = true;
                Poll::Ready(Some(Err(e.into())))
            }
            Poll::Ready(None) => {
                x.end(End::Closed);
                this.over = true;
                // The origin's connection dropped by a cut reads as an end: not a clean one.
                match x.ended() {
                    Some(End::Closed) | None => Poll::Ready(None),
                    Some(end) => Poll::Ready(Some(Err(cut(end)))),
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.over || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Metered {
    fn drop(&mut self) {
        self.watchdog.abort();
        // A body hyper never had to read (empty, or a `HEAD`'s) ended cleanly; any other was cut.
        let end = if self.inner.is_end_stream() {
            End::Closed
        } else {
            End::Error
        };
        self.x.end(end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(s: &str) -> Option<(Target, u16, String)> {
        s.parse::<Uri>().ok().and_then(|u| parse_target(&u))
    }

    #[test]
    fn an_absolute_form_target_is_http_a_host_and_a_port() {
        assert_eq!(
            target("http://Example.COM./a?b"),
            Some((
                Target::Name("example.com".into()),
                80,
                "example.com:80".into()
            ))
        );
        assert_eq!(
            target("HTTP://example.com:8080/").unwrap().2,
            "example.com:8080"
        );
        assert_eq!(
            target("http://[2001:db8::1]:81/").unwrap().2,
            "[2001:db8::1]:81"
        );
        assert_eq!(
            target("http://169.254.169.254/").unwrap().2,
            "169.254.169.254:80"
        );
        // No port, an IPv6 literal's included: 80.
        assert_eq!(target("http://[::1]/").unwrap().2, "[::1]:80");
        assert_eq!(
            target("http://[2001:db8::1]").unwrap().2,
            "[2001:db8::1]:80"
        );
        assert_eq!(target("http://example.com:065535/").unwrap().1, 65535);
        // A port that is there but not one is refused, never read as "no port" (`80`); `http::Uri`
        // takes each of these, so the refusal is `parse_target`'s.
        for bad in [
            "http://origin.test:65536/",
            "http://origin.test:99999999999/",
            "http://origin.test:abc/",
            "http://origin.test:+80/",
            "http://[::1]:65536/",
        ] {
            assert!(bad.parse::<Uri>().is_ok(), "{bad} no longer parses");
            assert!(target(bad).is_none(), "{bad}");
        }
        for bad in [
            "https://example.com/",
            "ftp://example.com/",
            "/path",
            "example.com:80",
            "http://example.com:0/",
            "http://example.com:/",
            "http://[2001:db8::1]:/",
            "http://user:pass@example.com/",
            "http://listed.test@evil.test/",
            "http://bad_name.example/",
            "http://2001:db8::1/",
        ] {
            assert!(target(bad).is_none(), "{bad}");
        }
    }

    /// A URL with `user:password@` is refused (`400`), and its record names where it asked to go
    /// as `host:port` only: neither `target` nor `egress.destination` carries the userinfo.
    #[test]
    fn a_refused_userinfo_is_not_in_the_record() {
        for (uri, destination) in [
            ("http://user:secret@origin.test/a?q", "origin.test"),
            ("http://secret@origin.test:8080/", "origin.test:8080"),
            ("http://origin.test:80@secret.test/", "secret.test"),
        ] {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            assert!(parse_target(req.uri()).is_none(), "{uri}");
            let record = Record::new(
                &req,
                "127.0.0.1".parse().unwrap(),
                std::time::Instant::now(),
            );
            let record = unparsed(record, req.uri()).into_access_record(None, None);
            let json = serde_json::to_string(&record).unwrap();
            assert!(
                !json.contains("user:") && !json.contains('@') && !json.contains(":secret"),
                "{json}"
            );
            assert!(
                json.contains(&format!("\"destination\":\"{destination}\"")),
                "{json}"
            );
        }
    }

    #[test]
    fn ambiguous_framing_is_named() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut m = HeaderMap::new();
            for (n, v) in pairs {
                m.append(*n, HeaderValue::from_static(v));
            }
            framing_problem(&m)
        };
        assert_eq!(h(&[("content-length", "5")]), None);
        assert_eq!(h(&[("transfer-encoding", "Chunked")]), None);
        assert_eq!(h(&[("host", "a")]), None);
        for (pairs, why) in [
            (
                &[("content-length", "5"), ("transfer-encoding", "chunked")][..],
                "both",
            ),
            (
                &[("content-length", "5"), ("content-length", "5")][..],
                "more than one Content-Length",
            ),
            (
                &[("content-length", "5, 5")][..],
                "more than one Content-Length",
            ),
            (
                &[("transfer-encoding", "gzip, chunked")][..],
                "other than chunked",
            ),
            (
                &[
                    ("transfer-encoding", "chunked"),
                    ("transfer-encoding", "chunked"),
                ][..],
                "other than chunked",
            ),
            (&[("host", "a"), ("host", "b")][..], "more than one Host"),
        ] {
            let got = h(pairs).unwrap_or_default();
            assert!(got.contains(why), "{pairs:?}: {got}");
        }
    }

    #[test]
    fn hop_by_hop_headers_go_and_via_is_added() {
        let mut m = HeaderMap::new();
        for (n, v) in [
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "1"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("proxy-authorization", "Basic Zm9vOmJhcg=="),
            ("te", "trailers"),
            ("trailer", "x-t"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("via", "1.0 other"),
            ("x-end-to-end", "kept"),
        ] {
            m.append(n, HeaderValue::from_static(v));
        }
        clean(&mut m);
        let mut names: Vec<&str> = m.keys().map(|k| k.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["via", "x-end-to-end"]);
        let via: Vec<&str> = m
            .get_all("via")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(via, ["1.0 other", "1.1 eggrd"]);
    }
}
