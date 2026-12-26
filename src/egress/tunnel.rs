//! `CONNECT`: steps 2 and 4–7 of `docs/EGRESS-MODE.md` §3, the splice, and the access record.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::uri::Authority;
use axum::http::{header, HeaderValue, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};
use tokio::time::Instant as Deadline;
use tracing::{debug, warn};

use super::dest::{Refusal, Target};
use super::parent::{Parent, Refused, Rewound, Stream};
use super::reach::{reach, Upstream};
use super::{refused, stopped, text, Caller, Egress, Policy, Stop};
use crate::metrics::{Metrics, Outcome};

/// Read buffer per direction.
const BUF: usize = 16 * 1024;

/// The authority of a `CONNECT`: `host:port`, the port required, no userinfo, no scheme or path.
/// The host as [`Target`], the port, and the authority as the record shows it.
pub fn parse_authority(uri: &Uri) -> Option<(Target, u16, String)> {
    if uri.scheme().is_some() || uri.path_and_query().is_some_and(|p| !p.as_str().is_empty()) {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let port = authority.port_u16().filter(|p| *p != 0)?;
    let target = Target::parse(authority.host())?;
    Some((target.clone(), port, format!("{target}:{port}")))
}

/// An authority as a record shows it: `host[:port]`, never a `user:password@` in front.
pub(crate) fn shown_authority(authority: &Authority) -> &str {
    let s = authority.as_str();
    s.rsplit_once('@').map_or(s, |(_, host_port)| host_port)
}

/// How a tunnel ended, as the access record's `egress.end` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Both sides closed.
    Closed,
    /// No bytes either way for `idle_timeout`.
    Idle,
    /// Open for `max_tunnel_life`.
    Life,
    /// A read or write failed (a reset).
    Error,
    /// The client's side never became a tunnel.
    NoUpgrade,
    /// Still in flight when the listener's drain ran out (`drain_timeout`), or started after it
    /// was over: a tunnel closed, a forwarded response cut, or a request answered `503` before it
    /// reached its destination.
    Shutdown,
}

impl End {
    pub fn label(self) -> &'static str {
        match self {
            End::Closed => "closed",
            End::Idle => "idle_timeout",
            End::Life => "max_tunnel_life",
            End::Error => "error",
            End::NoUpgrade => "no_upgrade",
            End::Shutdown => "shutdown",
        }
    }
}

/// How long [`InFlight::drain`] waits, once it has cut, for what it cut to write its records.
///
/// Everything counted ends at its next poll once cut: a tunnel's splice, a forwarded exchange's
/// watchdog, and every wait of a request still deciding (`reach`'s lookup and connect, the
/// parent's `CONNECT` answer, a forwarded request's response head) race the cut. So this only
/// covers the tasks being scheduled and each writing one record, which takes microseconds to a
/// few milliseconds even for thousands of tunnels on a loaded runtime. Two seconds is far above
/// that, and still a bound: a task that somehow does not end cannot hold shutdown up, and the
/// shipper is stopped after this either way.
pub const CUT_GRACE: Duration = Duration::from_secs(2);

/// The egress requests in flight, for the drain: every request on the listener counts from the
/// moment its handler starts until its record is written ([`Record::count_in`]), a `CONNECT`
/// still resolving or connecting or waiting on its parent's answer, an open tunnel (which has
/// left hyper, so the listener's own drain does not see it), and a forwarded exchange alike.
/// [`InFlight::drain`] waits for them, then cuts the rest.
#[derive(Debug)]
pub struct InFlight {
    count: AtomicUsize,
    /// Woken when `count` drops to zero.
    idle: Notify,
    /// Flipped once, when the drain runs out: every request still in flight ends.
    cut: watch::Sender<bool>,
}

impl Default for InFlight {
    fn default() -> Self {
        InFlight {
            count: AtomicUsize::new(0),
            idle: Notify::new(),
            cut: watch::channel(false).0,
        }
    }
}

impl InFlight {
    /// How many are in flight.
    pub fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// One more request, counted until the returned guard is dropped.
    pub(crate) fn enter(self: &Arc<Self>) -> Entered {
        self.count.fetch_add(1, Ordering::AcqRel);
        Entered(Arc::clone(self))
    }

    /// Whether the drain is over ([`InFlight::close`] has run).
    pub(crate) fn is_cut(&self) -> bool {
        *self.cut.borrow()
    }

    /// Resolves when the drain has run out and what is in flight must end; never before.
    pub(crate) fn cut(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.cut.subscribe();
        async move {
            if rx.wait_for(|cut| *cut).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// The drain is over: every tunnel open now closes, every request still deciding or waiting
    /// for its answer ends with a `503`, and one that starts from now on ends at once (its
    /// [`InFlight::cut`] sees the flag already set). A request still in flight when the listener
    /// stopped waiting for it must not outlive the drain.
    pub fn close(&self) {
        self.cut.send_replace(true);
    }

    /// Wait until nothing is in flight, or `deadline`. Then cut what is still in flight, wait up
    /// to [`CUT_GRACE`] for it to write its records, and return how many were cut (`0` when all
    /// ended in time). Either way the drain is over when it returns ([`InFlight::close`]).
    pub async fn drain(&self, deadline: Deadline) -> usize {
        if self.until_idle(deadline).await {
            self.close();
            return 0;
        }
        let cut = self.count();
        self.close();
        if !self.until_idle(Deadline::now() + CUT_GRACE).await {
            warn!(
                left = self.count(),
                "egress: requests cut at the drain's end had not written their records within \
                 the grace; their records may be lost"
            );
        }
        cut
    }

    /// Whether nothing is in flight by `deadline`.
    async fn until_idle(&self, deadline: Deadline) -> bool {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.count() == 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.count() == 0;
            }
        }
    }
}

/// `work`, unless the drain runs out first ([`InFlight::cut`]): then `None`, `work` dropped (and
/// with it a connection it was opening or holding). The cut is looked at first, so work started
/// once the drain is over never runs.
pub(crate) async fn or_cut<F: Future>(in_flight: &InFlight, work: F) -> Option<F::Output> {
    let cut = in_flight.cut();
    tokio::select! {
        biased;
        () = cut => None,
        out = work => Some(out),
    }
}

/// One request in [`InFlight`], until dropped.
pub(crate) struct Entered(Arc<InFlight>);

impl Drop for Entered {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// One open tunnel, counted against `max_tunnels` until dropped.
pub(crate) struct Slot(Arc<AtomicUsize>);

impl Slot {
    pub(crate) fn take(open: &Arc<AtomicUsize>, max: usize) -> Option<Slot> {
        // Never counted above `max`, even for a moment: a refused take changes nothing.
        let mut now = open.load(Ordering::Acquire);
        loop {
            if max != 0 && now >= max {
                return None;
            }
            match open.compare_exchange_weak(now, now + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Slot(Arc::clone(open))),
                Err(seen) => now = seen,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Steps 2–7 for one `CONNECT`; 3–6 are [`reach`].
pub(crate) async fn connect(
    egress: &Egress,
    policy: &Arc<Policy>,
    caller: &Caller,
    mut req: Request<Body>,
    mut record: Record,
) -> Response<Body> {
    let metrics = Arc::clone(&egress.state.metrics);
    let m = &*metrics;
    // 2. Parse.
    let Some((target, port, shown)) = parse_authority(req.uri()) else {
        return record.answer(
            m,
            Outcome::BadRequest,
            text(
                StatusCode::BAD_REQUEST,
                "CONNECT takes host:port: a host name or IP literal and a port, nothing else\n",
            ),
        );
    };
    record.destination = Some(shown.clone());
    // 3–6, as absolute-form `http://` takes them.
    let (mut record, slot, upstream) =
        match reach(egress, policy, caller, &target, port, &shown, record).await {
            Ok(reached) => reached,
            Err(answer) => return *answer,
        };
    let upstream: Stream = match upstream {
        Upstream::Direct(tcp) => Box::new(tcp),
        // Decided: the parent is asked for the authority as the client wrote it (checked above,
        // no userinfo), with eggrd's credentials, never the client's.
        Upstream::Parent(mut stream, parent) => {
            let authority = req.uri().authority().map_or("", |a| a.as_str()).to_string();
            let deadline = Deadline::now() + policy.connect_timeout;
            // The drain may run out while the parent thinks: the parent is dropped, the client
            // told `503`.
            let opened = or_cut(
                &egress.in_flight,
                parent.open(&mut stream, &authority, deadline),
            );
            match opened.await {
                None => return record.shut_down(m, None),
                Some(Ok(rest)) => Box::new(Rewound::new(rest, stream)),
                Some(Err(Refused::Status(status))) => {
                    debug!(parent = parent.shown(), status, destination = %shown, "egress: the parent refused a CONNECT");
                    return record.refuse(m, Refusal::ParentRefused, &shown);
                }
                Some(Err(Refused::Failed(why))) => {
                    return record.parent_unreachable(m, &parent, &why)
                }
            }
        }
    };
    // 7. Splice, once hyper hands over the client's connection after the `200`.
    let on_upgrade = hyper::upgrade::on(&mut req);
    // No `Content-Length`: a `2xx` to `CONNECT` must carry none (RFC 9110 §9.3.6), and hyper
    // refuses to send one. axum adds it for a body of known size, so this body's is unknown.
    let mut resp = Response::new(Body::new(NoBody));
    // Squid's status line, `200 Connection established`, rather than hyper's `200 OK`: what a
    // client that reads the reason phrase expects from a proxy (`tests/egress_compat.rs`).
    resp.extensions_mut()
        .insert(hyper::ext::ReasonPhrase::from_static(ESTABLISHED));
    record.answered(m, Outcome::Ok, StatusCode::OK);
    // Connected (or the parent connected): the destination takes a series.
    record.reached = true;
    let (idle, life) = (policy.idle_timeout, policy.max_tunnel_life);
    // Still counted for the drain, by the record, since the handler started.
    let cut = egress.in_flight.cut();
    tokio::spawn(async move {
        let _slot = slot;
        tokio::pin!(cut);
        // The cut first: a tunnel that opens once the drain is over closes at once.
        let upgraded = tokio::select! {
            biased;
            () = &mut cut => {
                record.finish(&metrics, Some((0, 0)), Some(End::Shutdown));
                return;
            }
            upgraded = on_upgrade => upgraded,
        };
        let (up, down, end) = match upgraded {
            Ok(upgraded) => splice_until(TokioIo::new(upgraded), upstream, idle, life, cut).await,
            Err(e) => {
                debug!(error = %e, "CONNECT: the client's side did not become a tunnel");
                (0, 0, End::NoUpgrade)
            }
        };
        record.finish(&metrics, Some((up, down)), Some(end));
    });
    resp
}

/// Step 5's lookup: every address of `name`, under `deadline`, or why there are none.
///
/// The absolute name (`name.`) is asked first, so a resolver's search domains (Kubernetes'
/// `ndots:5` among them) are not tried ahead of the name the list matched. glibc does not look
/// an absolute name up in `/etc/hosts`, so when that finds nothing the name is asked as given,
/// and an entry there (`hostAliases`, `--add-host`) still resolves. That second answer may come from
/// a search domain, which is safe for the same reason any answer is: the caller checks every address
/// under `public_only` (a private one is refused unless a `cidr` lists it) and connects only to the
/// addresses it checked. When the first lookup has no answer after half of the time left (no DNS
/// server may be there at all), the hosts file alone is read: a search domain never gets ahead of an
/// answer that is only slow.
pub(crate) async fn resolve(
    resolver: &dyn super::Resolver,
    name: &str,
    port: u16,
    deadline: Deadline,
) -> Result<Vec<SocketAddr>, String> {
    let found = |answer: std::io::Result<Vec<SocketAddr>>| match answer {
        Ok(addrs) if !addrs.is_empty() => Ok(addrs),
        Ok(_) => Err(format!("{name} has no addresses")),
        Err(e) => Err(format!("could not resolve {name}: {e}")),
    };
    let now = Deadline::now();
    let half = now + deadline.saturating_duration_since(now) / 2;
    let lookups = async {
        let fqdn = format!("{name}.");
        let mut absolute = resolver.lookup(&fqdn, port);
        let answer = match tokio::time::timeout_at(half, &mut absolute).await {
            Ok(answer) => answer,
            Err(_) => {
                let hosts = resolver.hosts(name, port).await;
                if !hosts.is_empty() {
                    return Ok(hosts);
                }
                absolute.await
            }
        };
        match found(answer) {
            Ok(addrs) => Ok(addrs),
            Err(why) => found(resolver.lookup(name, port).await).map_err(|_| why),
        }
    };
    tokio::time::timeout_at(deadline, lookups)
        .await
        .unwrap_or_else(|_| Err(format!("resolving {name} timed out")))
}

/// The reason phrase of a `200` to `CONNECT`, as Squid (and most forward proxies) send it.
pub(crate) const ESTABLISHED: &[u8] = b"Connection established";

/// The empty body of a `200` to `CONNECT`, of no stated size.
struct NoBody;

impl hyper::body::Body for NoBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

/// Connect to each address in turn until one answers, all under `deadline`.
pub(crate) async fn connect_any(
    addrs: &[SocketAddr],
    deadline: Deadline,
) -> Result<(TcpStream, SocketAddr), String> {
    let (stream, addr) = connect_each(addrs, deadline, TcpStream::connect).await?;
    let _ = stream.set_nodelay(true);
    Ok((stream, addr))
}

/// [`connect_any`] over any `connect`. Each address gets an equal share of the time left, so one
/// that never answers (a black-holed route) does not use up the time of the ones after it; an
/// address that fails at once leaves its share to the rest, and the last gets all that is left.
async fn connect_each<S, F, Fut>(
    addrs: &[SocketAddr],
    deadline: Deadline,
    mut connect: F,
) -> Result<(S, SocketAddr), String>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<S>>,
{
    let mut last = String::from("no address to connect to");
    for (i, addr) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Deadline::now());
        let share = left / (addrs.len() - i) as u32;
        match tokio::time::timeout(share, connect(*addr)).await {
            Ok(Ok(stream)) => return Ok((stream, *addr)),
            Ok(Err(e)) => last = format!("connecting to {addr}: {e}"),
            Err(_) => last = format!("connecting to {addr} timed out"),
        }
    }
    Err(last)
}

/// Copy both ways until both sides have closed, nothing has moved for `idle`, or `life` is up.
/// Bytes from the client (up) and to it (down). A side that closes has its peer's write half
/// shut down, and the other direction carries on. The two directions run at once: a write that
/// waits in one never holds up a read in the other.
pub async fn splice<C, U>(
    client: C,
    upstream: U,
    idle: Option<Duration>,
    life: Option<Duration>,
) -> (u64, u64, End)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    splice_until(client, upstream, idle, life, std::future::pending()).await
}

/// [`splice`], also ended ([`End::Shutdown`]) when `stop` resolves: the drain has run out.
pub async fn splice_until<C, U, S>(
    client: C,
    upstream: U,
    idle: Option<Duration>,
    life: Option<Duration>,
    stop: S,
) -> (u64, u64, End)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    S: Future<Output = ()>,
{
    let (c_r, c_w) = tokio::io::split(client);
    let (u_r, u_w) = tokio::io::split(upstream);
    let opened = Deadline::now();
    // When bytes last moved either way, in milliseconds since `opened`.
    let moved = AtomicU64::new(0);
    let (up, down) = (AtomicU64::new(0), AtomicU64::new(0));
    let copy = async {
        tokio::try_join!(
            copy_half(c_r, u_w, &up, &moved, opened),
            copy_half(u_r, c_w, &down, &moved, opened),
        )
    };
    // Far enough to stand for "never" without overflowing an `Instant`.
    let never = opened + Duration::from_secs(100 * 365 * 86_400);
    let life_at = life.map_or(never, |l| opened + l);
    let watch = async {
        loop {
            let idle_at = idle.map_or(never, |i| {
                opened + Duration::from_millis(moved.load(Ordering::Acquire)) + i
            });
            if life_at <= idle_at {
                tokio::time::sleep_until(life_at).await;
                break End::Life;
            }
            tokio::time::sleep_until(idle_at).await;
            // Idle only if nothing moved while asleep; otherwise wait out the new deadline.
            let last = opened + Duration::from_millis(moved.load(Ordering::Acquire));
            if idle.is_some_and(|i| Deadline::now() >= last + i) {
                break End::Idle;
            }
        }
    };
    let end = tokio::select! {
        copied = copy => match copied {
            Ok(_) => End::Closed,
            Err(e) => {
                debug!(error = %e, "tunnel closed by an error");
                End::Error
            }
        },
        end = watch => end,
        () = stop => End::Shutdown,
    };
    (
        up.load(Ordering::Acquire),
        down.load(Ordering::Acquire),
        end,
    )
}

/// One direction of [`splice`]: copy until `from` closes, then shut `to`'s write half. Counts the
/// bytes in `count` as each write takes them, and marks `moved` on every read and every write,
/// partial ones included, so a slow reader that is still taking bytes never idles out.
async fn copy_half<R, W>(
    mut from: R,
    mut to: W,
    count: &AtomicU64,
    moved: &AtomicU64,
    opened: Deadline,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mark = || {
        moved.fetch_max(opened.elapsed().as_millis() as u64, Ordering::AcqRel);
    };
    let mut buf = vec![0u8; BUF];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        mark();
        let mut sent = 0;
        while sent < n {
            let wrote = to.write(&buf[sent..n]).await?;
            if wrote == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            sent += wrote;
            count.fetch_add(wrote as u64, Ordering::AcqRel);
            mark();
        }
    }
}

/// The access record of one request on the egress listener, written once when it ends.
pub(crate) struct Record {
    started: Instant,
    request_id: String,
    method: String,
    target: String,
    client_ip: IpAddr,
    user_agent: Option<String>,
    /// `host:port` asked for.
    pub(crate) destination: Option<String>,
    /// The address connected to (or, refused as private, the one that was not public).
    pub(crate) address: Option<SocketAddr>,
    /// Why it was refused or stopped: a [`Refusal`]'s or a [`Stop`]'s reason, or `auth`.
    reason: Option<&'static str>,
    /// Who asked, once `Proxy-Authorization` checked out, as `log.principal` records it.
    pub(crate) principal: Option<String>,
    /// eggrd reached the destination: the tunnel opened, or the forwarded request was answered
    /// (through a parent, by something other than a `502` or `504`, which may be the parent's own
    /// failure to reach it). Only then does it get a destination series
    /// (`edgeguard_egress_destination_*`): the list allowing a name is not enough, as a wildcard or
    /// `cidr` entry allows names and addresses a client can make up, and those that resolve to
    /// nothing, are refused or cannot be connected to must not take the slots.
    pub(crate) reached: bool,
    /// The destination as the list matched it (`host:port`, the name lowercased and without a
    /// trailing dot, an IPv6 literal bracketed): its series' label, so `Example.COM.:443` and
    /// `example.com:443` count as one. `destination` keeps the spelling asked, for the log.
    pub(crate) series: Option<String>,
    outcome: Outcome,
    status: u16,
    latency: Duration,
    /// The request's place in the listener's [`InFlight`], held until the record is written (or
    /// the record is dropped unwritten, its request dropped with it).
    in_flight: Option<Entered>,
    /// `egress.log_format`, from the runtime the request loaded (JSON before it is known).
    pub(crate) log_format: crate::accesslog::EgressLogFormat,
    /// [`Record::address`] is `egress.parent`'s: Squid's line says `FIRSTUP_PARENT`.
    pub(crate) via_parent: bool,
    /// A forwarded response's `Content-Type`, for Squid's line.
    pub(crate) content_type: Option<String>,
}

impl Record {
    /// The request is a `CONNECT` (else a forwarded `http://` request or the listener's own).
    pub(crate) fn is_connect(&self) -> bool {
        self.method == "CONNECT"
    }

    pub(crate) fn new(req: &Request<Body>, client_ip: IpAddr, started: Instant) -> Record {
        let uri = req.uri();
        // No query: it can carry a credential, and a forward proxy's record does not need it.
        // No userinfo either: `http://user:secret@host/` must not put the secret in the log.
        let target = match (uri.authority(), uri.scheme_str()) {
            (Some(a), None) => shown_authority(a).to_string(),
            (Some(a), Some(s)) => format!("{s}://{}{}", shown_authority(a), uri.path()),
            (None, _) => uri.path().to_string(),
        };
        let user_agent = req
            .headers()
            .get(header::USER_AGENT)
            .map(|v| crate::accesslog::user_agent(v.as_bytes()));
        Record {
            started,
            request_id: uuid::Uuid::new_v4().to_string(),
            method: req.method().to_string(),
            target,
            client_ip,
            user_agent,
            destination: None,
            address: None,
            reason: None,
            principal: None,
            reached: false,
            series: None,
            outcome: Outcome::Ok,
            status: 0,
            latency: Duration::ZERO,
            in_flight: None,
            log_format: crate::accesslog::EgressLogFormat::Json,
            via_parent: false,
            content_type: None,
        }
    }

    /// Count the request in `in_flight` until this record is written, for the drain.
    pub(crate) fn count_in(&mut self, in_flight: &Arc<InFlight>) {
        self.in_flight = Some(in_flight.enter());
    }

    /// The drain ran out while the request was still deciding or waiting for its answer
    /// ([`InFlight::close`]): `503` with `Connection: close`, outcome `upstream_error` (the
    /// destination was not reached through eggrd), reason and `egress.end` both `shutdown`.
    /// `bytes`: what a forwarded request had already sent up, when it had.
    pub(crate) fn shut_down(
        mut self,
        metrics: &Metrics,
        bytes: Option<(u64, u64)>,
    ) -> Response<Body> {
        self.reason = Some(super::SHUTDOWN_REASON);
        let resp = super::shutting_down();
        self.answered(metrics, Outcome::UpstreamError, resp.status());
        self.finish(metrics, bytes, Some(End::Shutdown));
        resp
    }

    /// Where an absolute-form request asked to go: `host[:port]`, without a userinfo.
    pub(crate) fn destination_of(&mut self, authority: &Authority) {
        self.destination = Some(shown_authority(authority).to_string());
    }

    /// Count the answer. The record is written later, by [`Record::finish`].
    pub(crate) fn answered(&mut self, metrics: &Metrics, outcome: Outcome, status: StatusCode) {
        self.outcome = outcome;
        self.status = status.as_u16();
        self.latency = self.started.elapsed();
        metrics.record_request(outcome);
    }

    /// Answer `resp` now, and write the record.
    pub(crate) fn answer(
        mut self,
        metrics: &Metrics,
        outcome: Outcome,
        resp: Response<Body>,
    ) -> Response<Body> {
        self.answered(metrics, outcome, resp.status());
        self.finish(metrics, None, None);
        resp
    }

    /// A refusal: `403`, `egress_denied`, with its reason.
    pub(crate) fn refuse(
        mut self,
        metrics: &Metrics,
        refusal: Refusal,
        shown: &str,
    ) -> Response<Body> {
        self.reason = Some(refusal.reason());
        self.answer(metrics, Outcome::EgressDenied, refused(refusal, shown))
    }

    /// The edge is stopped (managed mode): the reverse proxy's answer and outcome, with the
    /// reason.
    pub(crate) fn stop(
        mut self,
        metrics: &Metrics,
        stop: Stop,
        retry_after: Option<HeaderValue>,
    ) -> Response<Body> {
        self.reason = Some(stop.reason());
        self.answer(metrics, stop.outcome(), stopped(stop, retry_after))
    }

    /// `Proxy-Authorization` missing or wrong: `407` with the challenge, `unauthorized`, reason
    /// `auth`. No principal: the name a refused caller gave is not who it is.
    pub(crate) fn challenge(mut self, metrics: &Metrics) -> Response<Body> {
        self.reason = Some(super::AUTH_REASON);
        self.answer(metrics, Outcome::Unauthorized, super::challenged())
    }

    /// Step 5 or 6 failed: `502`, `upstream_error`, as the reverse proxy counts it.
    pub(crate) fn unreachable(self, metrics: &Metrics, why: &str) -> Response<Body> {
        debug!(destination = ?self.destination, %why, "egress: destination unreachable");
        self.answer(
            metrics,
            Outcome::UpstreamError,
            text(
                StatusCode::BAD_GATEWAY,
                "eggrd egress: the destination could not be reached\n",
            ),
        )
    }

    /// The parent proxy could not be reached or did not answer: `502`, `upstream_error`, reason
    /// `parent-unreachable`. Logged as a warning, the parent's URL redacted: it is the operator's
    /// to fix, not the client's.
    pub(crate) fn parent_unreachable(
        mut self,
        metrics: &Metrics,
        parent: &Parent,
        why: &str,
    ) -> Response<Body> {
        // At `warn` once per 10 s at most: a parent that is down would otherwise log a warning per
        // request. The metric counts every one.
        if parent.warn_unreachable_now() {
            warn!(parent = parent.shown(), destination = ?self.destination, %why, "egress: the parent proxy could not be reached (repeats for 10s are logged at debug)");
        } else {
            tracing::debug!(parent = parent.shown(), destination = ?self.destination, %why, "egress: the parent proxy could not be reached");
        }
        self.reason = Some(super::parent::UNREACHABLE_REASON);
        self.answer(metrics, Outcome::UpstreamError, super::parent_unreachable())
    }

    /// Write the record: to stdout, and to `[log.ship]` when configured, and count it in the
    /// `edgeguard_egress_*` series, once, here, whatever the request turned out to be.
    /// Counted in flight until the line is written, so the drain waits for it.
    pub(crate) fn finish(mut self, metrics: &Metrics, bytes: Option<(u64, u64)>, end: Option<End>) {
        metrics.record_egress(
            self.outcome,
            self.reason,
            bytes,
            self.series.as_deref().filter(|_| self.reached),
        );
        let started = self.started;
        let in_flight = self.in_flight.take();
        let format = self.log_format;
        let via_parent = self.via_parent;
        let content_type = self.content_type.take();
        let record = self.into_access_record(bytes, end);
        crate::proxy::write_access_line_as(
            metrics,
            crate::proxy::AccessLine::new(started, record),
            format,
            Some(crate::accesslog::SquidHop {
                via_parent,
                content_type: content_type.as_deref(),
            }),
        );
        drop(in_flight);
    }

    pub(super) fn into_access_record(
        self,
        bytes: Option<(u64, u64)>,
        end: Option<End>,
    ) -> crate::logship::AccessRecord {
        crate::logship::AccessRecord {
            schema: crate::logship::ACCESS_RECORD_SCHEMA,
            ts: String::new(),
            request_id: self.request_id,
            method: self.method,
            target: self.target,
            client_ip: self.client_ip.to_string(),
            status: self.status,
            outcome: self.outcome.to_string(),
            latency_ms: self.latency.as_millis() as u64,
            duration_ms: 0,
            edge_id: String::new(),
            route: "egress".into(),
            principal: self.principal,
            user_agent: self.user_agent,
            upstream: None,
            upstream_ms: None,
            bytes_in: bytes.map(|(up, _)| up),
            bytes_out: bytes.map(|(_, down)| down),
            tls_version: None,
            tls_group: None,
            client_cert: None,
            egress: Some(crate::logship::EgressRecord {
                destination: self.destination,
                address: self.address.map(|a| a.to_string()),
                reason: self.reason.map(str::to_string),
                end: end.map(|e| e.label().to_string()),
            }),
            proxy: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn a_connect_target_is_host_and_port_and_nothing_else() {
        let ok = |s: &str| parse_authority(&s.parse::<Uri>().unwrap());
        assert_eq!(
            ok("example.com:443"),
            Some((
                Target::Name("example.com".into()),
                443,
                "example.com:443".into()
            ))
        );
        assert_eq!(
            ok("[2001:db8::1]:8443").map(|(_, p, s)| (p, s)),
            Some((8443, "[2001:db8::1]:8443".into()))
        );
        assert_eq!(ok("Example.COM.:443").unwrap().2, "example.com:443");
        for bad in [
            "example.com",
            "example.com:0",
            "user@example.com:443",
            "http://example.com:443/",
            "/path",
            "bad_name.example:443",
        ] {
            assert!(
                bad.parse::<Uri>()
                    .ok()
                    .and_then(|u| parse_authority(&u))
                    .is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_userinfo_never_reaches_the_record() {
        let record = |method: &str, uri: &str| {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let mut record = Record::new(&req, "127.0.0.1".parse().unwrap(), Instant::now());
            if let Some(authority) = req.uri().authority() {
                record.destination_of(authority);
            }
            serde_json::to_string(&record.into_access_record(None, None)).unwrap()
        };
        for (method, uri, shown) in [
            (
                "GET",
                "http://user:secret@example.com/a?b",
                "http://example.com/a",
            ),
            (
                "GET",
                "http://secret@example.com:8080/",
                "http://example.com:8080/",
            ),
            ("CONNECT", "user:secret@example.com:443", "example.com:443"),
            ("CONNECT", "secret@[2001:db8::1]:443", "[2001:db8::1]:443"),
        ] {
            let json = record(method, uri);
            assert!(
                !json.contains("secret") && !json.contains("user:"),
                "{json}"
            );
            assert!(json.contains(&format!("\"target\":\"{shown}\"")), "{json}");
        }
        let json = record("GET", "http://user:secret@example.com/");
        assert!(json.contains("\"destination\":\"example.com\""), "{json}");
    }

    #[tokio::test]
    async fn the_splice_counts_bytes_each_way_and_ends_when_both_sides_close() {
        let (client, mut client_peer) = duplex(64);
        let (upstream, mut upstream_peer) = duplex(64);
        let task = tokio::spawn(splice(client, upstream, None, None));
        client_peer.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        upstream_peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        upstream_peer.write_all(b"hi!").await.unwrap();
        let mut got = [0u8; 3];
        client_peer.read_exact(&mut got).await.unwrap();
        // The client closes; the upstream sees it and can still answer.
        client_peer.shutdown().await.unwrap();
        let mut rest = Vec::new();
        assert_eq!(upstream_peer.read_to_end(&mut rest).await.unwrap(), 0);
        upstream_peer.write_all(b"bye").await.unwrap();
        upstream_peer.shutdown().await.unwrap();
        let mut tail = Vec::new();
        client_peer.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"bye");
        assert_eq!(task.await.unwrap(), (5, 6, End::Closed));
    }

    #[tokio::test]
    async fn an_idle_tunnel_is_closed_and_a_busy_one_lives_until_its_limit() {
        let ms = Duration::from_millis;
        let (client, _c) = duplex(64);
        let (upstream, _u) = duplex(64);
        let started = Deadline::now();
        let end = splice(client, upstream, Some(ms(200)), None).await;
        assert_eq!(end, (0, 0, End::Idle));
        let took = started.elapsed();
        assert!(took >= ms(200) && took < ms(2_000), "{took:?}");

        let (client, mut c) = duplex(64);
        let (upstream, mut u) = duplex(1 << 20);
        let task = tokio::spawn(splice(client, upstream, Some(ms(400)), Some(ms(1_500))));
        let started = Deadline::now();
        // A byte every 50 ms keeps it from idling out; the life limit ends it.
        let feeder = tokio::spawn(async move {
            loop {
                if c.write_all(b".").await.is_err() {
                    break;
                }
                tokio::time::sleep(ms(50)).await;
            }
        });
        let drain = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = u.read_to_end(&mut sink).await;
        });
        let (up, _, end) = task.await.unwrap();
        assert_eq!(end, End::Life);
        let took = started.elapsed();
        assert!(took >= ms(1_500) && took < ms(5_000), "{took:?}");
        assert!(up >= 5, "{up}");
        feeder.abort();
        drain.abort();
    }

    /// More than every buffer on the way, both ways at once: the client sends while an origin
    /// echoes each chunk back as it reads it. A splice that waited on one direction's write
    /// before reading the other would wedge here until `idle_timeout`.
    #[tokio::test]
    async fn the_splice_carries_both_directions_at_once() {
        const N: usize = 1 << 20;
        let (client, client_peer) = duplex(1024);
        let (upstream, mut origin) = duplex(1024);
        let idle = Duration::from_secs(5);
        let task = tokio::spawn(splice(client, upstream, Some(idle), None));
        // An echo that reads a chunk, then writes it back before reading the next.
        let echo = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let n = origin.read(&mut buf).await.unwrap();
                if n == 0 {
                    origin.shutdown().await.unwrap();
                    return;
                }
                origin.write_all(&buf[..n]).await.unwrap();
            }
        });
        let started = Deadline::now();
        let (mut r, mut w) = tokio::io::split(client_peer);
        let send = tokio::spawn(async move {
            let data: Vec<u8> = (0..N).map(|i| (i % 251) as u8).collect();
            w.write_all(&data).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut back = Vec::with_capacity(N);
        r.read_to_end(&mut back).await.unwrap();
        send.await.unwrap();
        echo.await.unwrap();
        assert_eq!(back.len(), N);
        assert!(back.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        assert_eq!(task.await.unwrap(), (N as u64, N as u64, End::Closed));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(4), "{took:?}");
    }

    /// One read from the client that the upstream takes slowly, a few bytes at a time, for longer
    /// than `idle_timeout`: every partial write is progress, so the tunnel does not idle out.
    #[tokio::test]
    async fn a_slow_reader_still_taking_bytes_is_not_idle() {
        let ms = Duration::from_millis;
        let (client, mut client_peer) = duplex(4096);
        let (upstream, mut origin) = duplex(16);
        let task = tokio::spawn(splice(client, upstream, Some(ms(300)), None));
        client_peer.write_all(&[7u8; 1024]).await.unwrap();
        let mut got = 0;
        let mut buf = [0u8; 16];
        while got < 1024 {
            got += origin.read(&mut buf).await.unwrap();
            tokio::time::sleep(ms(20)).await;
        }
        client_peer.shutdown().await.unwrap();
        origin.shutdown().await.unwrap();
        assert_eq!(origin.read(&mut buf).await.unwrap(), 0);
        let mut rest = Vec::new();
        client_peer.read_to_end(&mut rest).await.unwrap();
        assert_eq!(task.await.unwrap(), (1024, 0, End::Closed));
    }

    #[tokio::test]
    async fn a_black_holed_address_leaves_time_for_the_next() {
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ];
        let started = Deadline::now();
        let deadline = started + Duration::from_secs(2);
        // The first never answers; the second answers at once.
        let first = addrs[0];
        let got = connect_each(&addrs, deadline, |a| async move {
            if a == first {
                std::future::pending::<std::io::Result<SocketAddr>>().await
            } else {
                Ok(a)
            }
        })
        .await
        .unwrap();
        assert_eq!(got.1, addrs[1]);
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_millis(1_900),
            "{took:?}"
        );
        // When every one fails, the error names the last.
        let err = connect_each(
            &addrs,
            Deadline::now() + Duration::from_millis(200),
            |_| async { Err::<(), _>(std::io::Error::other("refused")) },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("192.0.2.2:443") && err.contains("refused"),
            "{err}"
        );
    }

    /// No DNS server answers, and the hosts file has the name as given: it still resolves in time.
    #[tokio::test]
    async fn a_hosts_file_name_resolves_where_dns_does_not_answer() {
        struct HostsOnly;
        impl super::super::Resolver for HostsOnly {
            fn lookup<'a>(
                &'a self,
                host: &'a str,
                port: u16,
            ) -> super::super::BoxFuture<'a, std::io::Result<Vec<SocketAddr>>> {
                let _ = (host, port);
                Box::pin(std::future::pending())
            }

            fn hosts<'a>(
                &'a self,
                host: &'a str,
                port: u16,
            ) -> super::super::BoxFuture<'a, Vec<SocketAddr>> {
                let known = host == "meta.test";
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                Box::pin(async move { known.then_some(addr).into_iter().collect() })
            }
        }
        let deadline = Deadline::now() + Duration::from_millis(400);
        let addrs = resolve(&HostsOnly, "meta.test", 443, deadline).await;
        assert_eq!(addrs.unwrap(), ["127.0.0.1:443".parse().unwrap()]);
        let deadline = Deadline::now() + Duration::from_millis(100);
        let err = resolve(&HostsOnly, "gone.test", 443, deadline).await;
        assert_eq!(err.unwrap_err(), "resolving gone.test timed out");
    }

    /// The first DNS server is down, and the answer comes from the second, after half of the time.
    #[tokio::test]
    async fn a_slow_absolute_answer_is_still_the_one_taken() {
        struct Slow;
        impl super::super::Resolver for Slow {
            fn lookup<'a>(
                &'a self,
                host: &'a str,
                port: u16,
            ) -> super::super::BoxFuture<'a, std::io::Result<Vec<SocketAddr>>> {
                Box::pin(async move {
                    // A search domain has an answer for every name, and a fast one.
                    if host != "api.test." {
                        return Ok(vec![SocketAddr::from(([10, 0, 0, 1], port))]);
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
                })
            }
        }
        let deadline = Deadline::now() + Duration::from_millis(1000);
        let addrs = resolve(&Slow, "api.test", 443, deadline).await;
        assert_eq!(addrs.unwrap(), ["127.0.0.1:443".parse().unwrap()]);
    }

    /// The system resolver path for a name only `/etc/hosts` knows, which glibc does not search
    /// for the absolute name. Needs `meta.test` there: run in a container started with
    /// `--add-host meta.test:127.0.0.1`, with `cargo test -- --ignored an_etc_hosts_name`.
    #[tokio::test]
    #[ignore = "needs meta.test in /etc/hosts"]
    async fn an_etc_hosts_name_resolves_through_the_system_resolver() {
        let deadline = Deadline::now() + Duration::from_secs(5);
        let addrs = resolve(&super::super::SystemResolver, "meta.test", 443, deadline)
            .await
            .unwrap();
        assert!(
            addrs.contains(&"127.0.0.1:443".parse().unwrap()),
            "{addrs:?}"
        );
    }

    /// A `CONNECT` the listener stopped waiting for can register its tunnel after the drain has
    /// seen none open and returned: that tunnel sees the cut already set and closes at once, with
    /// `End::Shutdown`, rather than outliving the drain.
    #[tokio::test]
    async fn a_tunnel_that_registers_after_the_drain_is_cut_at_once() {
        let ms = Duration::from_millis;
        let tunnels = Arc::new(InFlight::default());
        // Before the drain, nothing is cut.
        assert!(tokio::time::timeout(ms(50), tunnels.cut()).await.is_err());
        // None open: the drain is over at once, and it still sets the cut.
        assert_eq!(tunnels.drain(Deadline::now() + ms(5_000)).await, 0);
        let entered = tunnels.enter();
        tokio::time::timeout(ms(100), tunnels.cut())
            .await
            .expect("a tunnel opened after the drain is cut at once");
        let (client, _c) = duplex(64);
        let (upstream, _u) = duplex(64);
        let started = Deadline::now();
        let (_, _, end) = tokio::time::timeout(
            ms(1_000),
            splice_until(client, upstream, None, None, tunnels.cut()),
        )
        .await
        .expect("the splice ends at once");
        assert_eq!(end, End::Shutdown);
        assert!(started.elapsed() < ms(500), "{:?}", started.elapsed());
        drop(entered);
        assert_eq!(tunnels.count(), 0);

        // `close` alone, as `egress::serve` calls it when none is open: the same.
        let tunnels = Arc::new(InFlight::default());
        tunnels.close();
        let _entered = tunnels.enter();
        tokio::time::timeout(ms(100), tunnels.cut())
            .await
            .expect("cut at once after close");
    }

    #[test]
    fn a_tunnel_slot_is_refused_at_the_limit_and_freed_when_dropped() {
        let open = Arc::new(AtomicUsize::new(0));
        let a = Slot::take(&open, 2).unwrap();
        let _b = Slot::take(&open, 2).unwrap();
        assert!(Slot::take(&open, 2).is_none());
        drop(a);
        assert!(Slot::take(&open, 2).is_some());
        assert!(Slot::take(&open, 0).is_some(), "0 is no limit");
    }
}
