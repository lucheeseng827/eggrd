//! Egress mode: a forward proxy for the traffic a workload sends out (experimental, 0.8).
//!
//! A workload sets `HTTPS_PROXY=http://<egress.listen>` and sends `CONNECT host:port`. Each
//! request goes through the steps of `docs/EGRESS-MODE.md` §3:
//!
//! 1. **Accept**: `main.rs` runs this listener through [`serve`], which is
//!    [`crate::serve::serve`], so the header-read timeout and PROXY protocol are the public
//!    listener's, and it stops accepting on shutdown with it. An open tunnel has left hyper, so
//!    [`serve`] counts every request itself until its record is written, waits for them within
//!    `drain_timeout`, and cuts the rest: tunnels close, requests still waiting are `503` (I4).
//! 2. **Parse**: `CONNECT` with an authority-form target, or absolute-form `http://`
//!    ([`forward`]); anything else is answered here. Steps 3–6 are one function for both
//!    (`reach.rs`), so the two cannot decide differently.
//! 3. **Who**: the client must be in `sources` (loopback only, without a list). Reason `source`.
//! 4. **Where**: the destination must be listed ([`dest::DestList`]). Reasons `not-listed`, `port`.
//! 5. **Resolve and check**: a name is resolved once; with `public_only`, every address must be
//!    public or listed by a `cidr` entry. Reason `private-address`. The addresses checked are the
//!    only ones connected to: a DNS answer cannot change between the check and the connect.
//! 6. **Connect**, under `connect_timeout`. Failure: `502`, outcome `upstream_error`.
//! 7. **Splice**: `200`, then bytes both ways under `idle_timeout` and `max_tunnel_life`.
//!
//! A refusal is `403` with `X-Eggrd-Egress: <reason>` and a one-line body, outcome
//! `egress_denied`. Every request writes one access-log record when it ends ([`tunnel`]).
//!
//! In managed mode the listener stops when the reverse proxy stops (the owner's decision,
//! 2026-12-08): with no control-plane policy yet under `boot_without_policy = "refuse"` (`503`,
//! `Retry-After: 5`, `no_policy`, before step 3), and under an enforced over-quota verdict (`429`,
//! the verdict's `Retry-After`, `over_quota`, right after `sources`). `X-Eggrd-Egress` says
//! `no-policy` or `over-quota`. Nothing is resolved or dialled; a tunnel already open is not cut,
//! as a request the reverse proxy is already serving is not.
//!
//! Absolute-form `http://` takes the same steps and is forwarded ([`forward`]).
//!
//! Who is asking (I3, [`who`]): with `auth = "basic"`, after `sources`, `Proxy-Authorization`
//! against `[auth]`'s users and keys; `407` with `Proxy-Authenticate` when missing or wrong. The
//! caller's `[[egress.principal]]` list, when it has one, replaces the default for step 4, and its
//! name is the record's `principal` (as `log.principal` says).
//!
//! A parent proxy (I4, [`parent`]): with `egress.parent`, every step above runs as it does
//! without one, and only then is the parent dialled instead of the destination. A reload applies
//! to new requests only: a tunnel keeps the runtime it was decided on.
//!
//! Migration from Squid (I5): `edgeguard egress import squid.conf` ([`squid_import`]), Squid's
//! native access line (`egress.log_format`, `crate::accesslog::squid_line`), and a proxy
//! auto-config file at `GET /proxy.pac` with `egress.pac` ([`pac`]).

pub mod dest;
pub mod forward;
pub mod pac;
pub mod parent;
mod reach;
pub mod squid_import;
pub mod tunnel;
pub mod who;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderValue, Method, Request, Response, StatusCode};
use axum::Router;

use crate::access::Cidr;
use crate::config::{parse_duration, Config};
use crate::metrics::Outcome;
use crate::proxy::AppState;

pub use dest::{DestList, Refusal, Target};

/// The response header that says why a request was refused.
pub const REASON_HEADER: &str = "x-eggrd-egress";

/// `[egress]`, compiled. Held on the runtime, so everything but `listen` reloads.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Where the listener binds. Read at startup only.
    pub listen: SocketAddr,
    pub connect_timeout: Duration,
    /// `None`: no idle limit.
    pub idle_timeout: Option<Duration>,
    /// `None`: no life limit.
    pub max_tunnel_life: Option<Duration>,
    /// `0`: no limit.
    pub max_tunnels: usize,
    pub public_only: bool,
    /// Empty: loopback clients only, `auth` or not.
    pub(crate) sources: Vec<Cidr>,
    /// `auth = "basic"`: `Proxy-Authorization` against `[auth]`'s users and keys.
    pub(crate) auth: Option<who::Basic>,
    /// The default list: for a caller without a list of its own.
    pub dest: DestList,
    /// `[[egress.principal]]`: a caller's own list, which replaces [`Policy::dest`] for it.
    pub(crate) principals: HashMap<String, DestList>,
    /// `egress.parent`: dialled instead of the destination, once eggrd has decided.
    pub parent: Option<Arc<parent::Parent>>,
    /// `egress.log_format`: the stdout line of this listener's records.
    pub log_format: crate::accesslog::EgressLogFormat,
    /// `egress.pac`: the proxy auto-config file, generated from the default list; `None` when
    /// off.
    pub pac: Option<Arc<str>>,
}

/// The checks [`Policy::build`] makes on the edge's own `[auth]`, on the config file and
/// environment alone (`local`, never a config with a pushed policy merged in): with
/// `egress.auth = "basic"`, every `apikey:` list must name a configured key
/// ([`who::check_key_lists`]).
///
/// A restart builds the file alone first, before the cached control-plane policy is applied, so
/// it refuses such a file even on a managed edge. A reload under a pushed `[auth]` builds only
/// the merged config, which skips the check; [`crate::policy::Policy::set_local`] runs this as
/// well, so a reload refuses the same files a restart would, and an edge never accepts a file it
/// would then not start on.
pub fn check_local_file(local: &Config) -> Result<()> {
    if local.egress.auth == "basic" && !local.auth.from_control_plane {
        who::check_key_lists(local)?;
    }
    Ok(())
}

impl Policy {
    /// Compile and check `[egress]`, whether or not it is enabled, so a mistake is found before
    /// the mode is turned on. `None` when it is off.
    pub fn build(cfg: &Config) -> Result<Option<Arc<Policy>>> {
        let e = &cfg.egress;
        let listen: SocketAddr = e
            .listen
            .trim()
            .parse()
            .with_context(|| format!("egress.listen = {:?}: not an address:port", e.listen))?;
        if e.enabled {
            if listen.port() == cfg.server.port {
                bail!(
                    "egress.listen = {:?}: the port is server.port's; egress mode needs a port of \
                     its own",
                    e.listen
                );
            }
            if cfg.server.admin_port != 0 && listen.port() == cfg.server.admin_port {
                bail!(
                    "egress.listen = {:?}: the port is server.admin_port's; egress mode needs a \
                     port of its own",
                    e.listen
                );
            }
            if cfg.tls.enabled
                && cfg.tls.redirect_port != 0
                && listen.port() == cfg.tls.redirect_port
            {
                bail!(
                    "egress.listen = {:?}: the port is tls.redirect_port's (the HTTP-to-HTTPS \
                     redirect); egress mode needs a port of its own",
                    e.listen
                );
            }
        }
        let duration = |key: &str, value: &str| -> Result<Duration> {
            parse_duration(value).with_context(|| format!("egress.{key} = {value:?}"))
        };
        let connect_timeout = duration("connect_timeout", &e.connect_timeout)?;
        if connect_timeout.is_zero() {
            bail!(
                "egress.connect_timeout = {:?}: must be above 0",
                e.connect_timeout
            );
        }
        let nonzero = |d: Duration| (!d.is_zero()).then_some(d);
        let idle_timeout = nonzero(duration("idle_timeout", &e.idle_timeout)?);
        let max_tunnel_life = nonzero(duration("max_tunnel_life", &e.max_tunnel_life)?);
        let sources = e
            .sources
            .iter()
            .map(|s| Cidr::parse(s).with_context(|| format!("egress.sources entry {s:?}")))
            .collect::<Result<Vec<_>>>()?;
        let dest = DestList::parse(&e.allow, &e.ports)?;
        let basic = match e.auth.as_str() {
            "none" => false,
            "basic" => true,
            other => bail!("egress.auth = {other:?}: expected \"none\" or \"basic\""),
        };
        if !basic && !e.principal.is_empty() {
            bail!(
                "egress.principal is set, but egress.auth = \"none\": without credentials no \
                 caller has a name to match; set egress.auth = \"basic\""
            );
        }
        if basic {
            who::check_credentials(cfg)?;
        }
        let mut principals = HashMap::new();
        let mut named = std::collections::HashSet::new();
        for p in &e.principal {
            let name = p.name.as_str();
            if name.trim().is_empty() {
                bail!("an egress.principal entry has no name");
            }
            // Compared with the caller's principal exactly as it signed in: a name with spaces
            // around it would match no one, and its caller would get the default list instead.
            if name.trim() != name {
                bail!(
                    "egress.principal {name:?} has spaces before or after it: the name is matched \
                     exactly, so it would apply to no one; remove them"
                );
            }
            let list = DestList::parse(&p.allow, &e.ports)
                .with_context(|| format!("egress.principal {name:?}"))?;
            if !named.insert(name) {
                bail!("egress.principal {name:?} is listed twice");
            }
            // `[egress]` is never pushed, so every list here is the edge's own, and binds only
            // to the edge's own credentials. With the control plane's `[auth]` in force its keys
            // and users are not those: a pushed key or Basic user named like a local one would
            // otherwise take that list without the local secret. The list then applies to no
            // one, and every pushed credential gets `allow` (owner's decision, 2026-12-09, for
            // keys and users alike).
            if cfg.auth.from_control_plane {
                continue;
            }
            principals.insert(name.to_string(), list);
        }
        // Fail closed: a local key's list that names no local key would leave that key on the
        // default list. `cfg` is the final config, environment keys included; a reload that
        // fails here keeps the running config. Not with the control plane's `[auth]`: its keys
        // replace the local ones and bind no local list by design (above), and refusing every
        // policy for it would also refuse the one that revokes a key. The local file is still
        // judged on its own while that `[auth]` is in force: see [`check_local_file`].
        if basic && !cfg.auth.from_control_plane {
            who::check_key_lists(cfg)?;
        }
        let parent_url = parent::Parent::parse(&e.parent)?;
        // Checked off as on, as every key above is: `pac = true` without `pac_proxy` is refused
        // while `enabled = false` too, so the mistake is found before the mode is turned on.
        let pac = match e.pac {
            true => Some(Arc::from(pac::build(
                &e.allow,
                &e.pac_proxy,
                &e.pac_otherwise,
            )?)),
            false => None,
        };
        if !e.enabled {
            return Ok(None);
        }
        let auth = match basic {
            true => Some(who::Basic::build(cfg)?),
            false => None,
        };
        refuse_own_way_out(cfg, listen)?;
        let parent = match parent_url {
            Some(url) => {
                let parent = parent::Parent::build(&url, &cfg.outbound)?;
                if parent.is(listen) {
                    bail!(
                        "egress.parent = {:?} is this listener (egress.listen = {:?}): every \
                         request would come back to it",
                        parent.shown(),
                        e.listen
                    );
                }
                Some(Arc::new(parent))
            }
            None => None,
        };
        Ok(Some(Arc::new(Policy {
            listen,
            connect_timeout,
            idle_timeout,
            max_tunnel_life,
            max_tunnels: e.max_tunnels,
            public_only: e.public_only,
            sources,
            auth,
            dest,
            principals,
            parent,
            log_format: e.log_format,
            pac,
        })))
    }

    /// Step 4's list for a caller: its `[[egress.principal]]` list, else the default.
    pub(crate) fn list_for(&self, principal: Option<&str>) -> &DestList {
        principal
            .and_then(|p| self.principals.get(p))
            .unwrap_or(&self.dest)
    }

    /// Step 3: whether `client` may use the proxy. An IPv4 client of a dual-stack `listen`
    /// (`[::]:3128`) arrives as `::ffff:a.b.c.d`, and is checked as the IPv4 address it is.
    /// Without `sources`, loopback only, with `auth` on or not: credentials never widen who may
    /// connect; other addresses are listed in `sources` (`0.0.0.0/0` and `::/0` for any).
    pub fn admits(&self, client: IpAddr) -> bool {
        let v4 = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4),
            IpAddr::V4(_) => None,
        };
        if self.sources.is_empty() {
            return client.is_loopback() || v4.is_some_and(|ip| ip.is_loopback());
        }
        self.sources
            .iter()
            .any(|c| c.contains(client) || v4.is_some_and(|ip| c.contains(ip)))
    }
}

/// Managed mode: the control-plane client must not go out through this listener. The listener
/// stops while no policy has arrived and under an over-quota verdict, and only that client
/// fetches the policy and the poll that clears the verdict, so the edge would never recover. Its
/// proxy (`control_plane.outbound.proxy`, else `outbound.proxy`) naming `listen`'s port on
/// `listen`'s address, or on loopback (or `localhost`) when `listen` is loopback or every
/// address, is refused. A proxy taken from the environment (`HTTPS_PROXY`) is not read here.
fn refuse_own_way_out(cfg: &Config, listen: SocketAddr) -> Result<()> {
    let cp = &cfg.control_plane;
    if !cp.enabled {
        return Ok(());
    }
    // As `outbound::Settings::of` picks it, from `[outbound]` itself rather than the copy
    // `Config::load` makes into the section, so a config built another way is checked too.
    let (raw, origin) = match cp.outbound.proxy.trim() {
        "" => (cfg.outbound.proxy.trim(), crate::outbound::Origin::Outbound),
        own => (own, crate::outbound::Origin::Section),
    };
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    // A proxy URL that does not parse is `[outbound]`'s error to give, in its own words.
    let Ok(url) = reqwest::Url::parse(raw) else {
        return Ok(());
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Ok(());
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::from([127, 0, 0, 1])
    } else {
        match host.parse() {
            Ok(ip) => ip,
            Err(_) => return Ok(()),
        }
    };
    let on = listen.ip();
    let own = port == listen.port()
        && (ip == on || (ip.is_loopback() && (on.is_loopback() || on.is_unspecified())));
    if own {
        bail!(
            "{} = {:?} is this edge's own egress listener (egress.listen = {:?}): in managed mode \
             that listener stops while no control-plane policy has arrived and while over quota, \
             and the control-plane client is what fetches the policy and polls the verdict, so \
             the edge could never recover. Set control_plane.outbound.proxy = \"none\", or the \
             estate's own proxy",
            origin.key("control_plane", "proxy"),
            crate::outbound::redact_proxy(raw),
            cfg.egress.listen
        );
    }
    Ok(())
}

/// A boxed future, for [`Resolver`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Every address a name resolves to. The proxy checks all of them and connects only to those.
/// Tests pass their own to name a local origin without DNS. A name is asked absolute first
/// (`example.com.`), then as given when that finds nothing (`tunnel::resolve` says why).
pub trait Resolver: Send + Sync {
    fn lookup<'a>(&'a self, host: &'a str, port: u16)
        -> BoxFuture<'a, io::Result<Vec<SocketAddr>>>;

    /// What the hosts file says of a name, no DNS server asked. Empty when it says nothing.
    fn hosts<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, Vec<SocketAddr>> {
        Box::pin(std::future::ready(Vec::new()))
    }
}

/// The system resolver (`getaddrinfo`), as the reverse proxy's `check` uses it.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        Box::pin(async move { Ok(tokio::net::lookup_host((host, port)).await?.collect()) })
    }

    fn hosts<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Vec<SocketAddr>> {
        Box::pin(async move {
            let file = tokio::fs::read_to_string("/etc/hosts").await;
            let file = file.unwrap_or_default();
            hosts_entries(&file, host)
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        })
    }
}

/// The addresses a hosts file has for `name`.
fn hosts_entries<'a>(file: &'a str, name: &'a str) -> impl Iterator<Item = std::net::IpAddr> + 'a {
    file.lines().filter_map(move |line| {
        let mut words = line.split('#').next()?.split_whitespace();
        let ip = words.next()?.parse().ok()?;
        words.any(|w| w.eq_ignore_ascii_case(name)).then_some(ip)
    })
}

/// What the egress listener's handler holds.
#[derive(Clone)]
pub struct Egress {
    pub(crate) state: AppState,
    pub(crate) resolver: Arc<dyn Resolver>,
    /// Tunnels open now, across reloads: what `max_tunnels` bounds.
    pub(crate) tunnels: Arc<AtomicUsize>,
    /// Every request from its handler's start until its record is written, open tunnels and
    /// forwarded exchanges included, for the drain.
    pub(crate) in_flight: Arc<tunnel::InFlight>,
}

/// The egress listener's service: every request goes to [`handle`]. Its tunnels are not waited
/// for on shutdown; [`serve`] waits for them.
pub fn router(state: AppState, resolver: Arc<dyn Resolver>) -> Router {
    router_with(state, resolver, Arc::default())
}

/// [`router`], its requests counted in `in_flight`. Its open tunnels are counted in the registry's
/// own count ([`crate::metrics::Metrics::egress_tunnels`]): `edgeguard_egress_tunnels_open` and
/// `max_tunnels` see one number, however many routers are built on one registry.
pub fn router_with(
    state: AppState,
    resolver: Arc<dyn Resolver>,
    in_flight: Arc<tunnel::InFlight>,
) -> Router {
    let tunnels = state.metrics.egress_tunnels();
    Router::new().fallback(handle).with_state(Egress {
        state,
        resolver,
        tunnels,
        in_flight,
    })
}

/// The egress listener: [`crate::serve::serve`] with [`router`], then the egress drain.
///
/// An upgraded tunnel has left hyper, so `serve::serve`'s drain does not see it, and
/// `serve::serve` stops waiting for a request at `drain_timeout` without stopping it. So every
/// request is also counted here ([`tunnel::InFlight`]) from its handler's start until its record
/// is written. Once `shutdown` flips, the listener accepts for `drain_delay` and waits for
/// in-flight requests as every listener does; then it waits for what is still counted until
/// `drain_timeout` after accepting stopped (the same bound as the requests', so the egress
/// listener never outlasts the public one). Then it cuts the rest: an open tunnel closes
/// (`end: "shutdown"`); a request still deciding or waiting (resolving, connecting, waiting on a
/// parent's `CONNECT` answer or a forwarded response head) drops its upstream and is answered
/// `503`, reason and `end` `shutdown`; a forwarded response still streaming ends, `end:
/// "shutdown"`. It waits up to [`tunnel::CUT_GRACE`] for those records, logs how many it cut, and
/// returns, so the shipper `main` stops after it has every record. A request that starts after
/// that ends at once, the same way.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: AppState,
    resolver: Arc<dyn Resolver>,
    opts: crate::serve::ServeOpts,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let in_flight = Arc::new(tunnel::InFlight::default());
    let app = router_with(state, resolver, Arc::clone(&in_flight));
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (delay, timeout) = (opts.drain_delay, opts.drain_timeout);
    let mut signal = shutdown.clone();
    let served = crate::serve::serve(listener, None, app, opts, shutdown);
    tokio::pin!(served);
    let mut signalled_at = None;
    // Biased, the signal first: `served` only ends after the signal, so the signal is always seen
    // (and timed) before `served` is, whichever wakes first.
    let served = loop {
        tokio::select! {
            biased;
            _ = signal.wait_for(|stop| *stop), if signalled_at.is_none() => {
                signalled_at = Some(tokio::time::Instant::now());
            }
            served = &mut served => break served,
        }
    };
    if let Err(e) = served {
        in_flight.close();
        return Err(e);
    }
    let deadline = signalled_at.unwrap_or_else(tokio::time::Instant::now) + delay + timeout;
    let waiting = in_flight.count();
    if waiting == 0 {
        // Still cut: a request whose head was still arriving may start after this, and it must
        // end at once rather than outlive the drain.
        in_flight.close();
        return Ok(());
    }
    tracing::info!(
        listen = %local,
        requests = waiting,
        "egress: waiting for open tunnels and requests in flight"
    );
    match in_flight.drain(deadline).await {
        0 => tracing::info!(listen = %local, "egress: tunnels and requests drained"),
        cut => tracing::warn!(
            listen = %local,
            cut,
            "egress: drain_timeout reached; cut the tunnels and requests still in flight"
        ),
    }
    Ok(())
}

/// Who is asking, and the edge's managed-mode stops as [`handle`] read them for this request.
pub(crate) struct Caller {
    /// The client's address (PROXY protocol's, when the listener takes it).
    pub(crate) ip: IpAddr,
    /// `control_plane.boot_without_policy = "refuse"` and no control-plane policy yet: the
    /// reverse proxy answers `503` (`no_policy`), and so does this listener.
    pub(crate) policy_pending: bool,
    /// `control_plane.enforce_quota`, from the runtime this request loaded: an over-quota verdict
    /// stops the reverse proxy (`429`, `over_quota`), and this listener with it.
    pub(crate) enforce_quota: bool,
    /// Its `Proxy-Authorization`, read only with `auth = "basic"`.
    pub(crate) credentials: who::Credentials,
    /// `log.principal`: how the record names the caller.
    pub(crate) principal_log: crate::accesslog::PrincipalLogMode,
}

/// One request on the egress listener.
pub async fn handle(
    State(egress): State<Egress>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response<Body> {
    let started = Instant::now();
    // Read before the runtime, as `proxy::handle` reads it (it says why): a request that sees no
    // policy pending is sure to load the policy's runtime, never the local-only one it replaced.
    let policy_pending = egress
        .state
        .policy_pending
        .load(std::sync::atomic::Ordering::Acquire);
    let rt = egress.state.runtime.load_full();
    let mut record = tunnel::Record::new(&req, client.ip(), started);
    // Counted for the drain until its record is written, whatever it turns out to be.
    record.count_in(&egress.in_flight);
    if egress.in_flight.is_cut() {
        // Started after the drain ran out (its head was still arriving then): nothing is decided
        // or dialled.
        return record.shut_down(&egress.state.metrics, None);
    }
    let Some(policy) = rt.egress.clone() else {
        // Turned off by a reload: the listener stays until a restart, and refuses everything.
        return record.answer(
            &egress.state.metrics,
            Outcome::NoPolicy,
            text(StatusCode::SERVICE_UNAVAILABLE, "egress mode is off\n"),
        );
    };
    record.log_format = policy.log_format;
    let caller = Caller {
        ip: client.ip(),
        policy_pending,
        enforce_quota: rt.cfg.control_plane.enforce_quota,
        credentials: match policy.auth {
            Some(_) => who::Credentials::from_headers(req.headers()),
            None => who::Credentials::Absent,
        },
        principal_log: rt.cfg.log.principal,
    };
    if req.method() == Method::CONNECT {
        return tunnel::connect(&egress, &policy, &caller, req, record).await;
    }
    // Not CONNECT: absolute-form `http://` is forwarded ([`forward`]); `https://` in absolute
    // form is what a client sends as CONNECT instead; origin-form is the listener's own.
    if req
        .uri()
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("http"))
    {
        return forward::forward(&egress, &policy, &caller, req, record).await;
    }
    let (outcome, resp) = match req.uri().scheme_str() {
        Some(_) => (
            Outcome::BadRequest,
            text(
                StatusCode::BAD_REQUEST,
                "an https:// URL goes through this proxy as CONNECT host:port\n",
            ),
        ),
        None if req.method() == Method::GET && req.uri().path() == "/__edgeguard/health" => {
            (Outcome::Ok, text(StatusCode::OK, "ok\n"))
        }
        // The PAC file (`egress.pac`): to the clients `sources` admits, without credentials (a
        // browser fetches it before it has any to give). It names the list, so no one else.
        None if policy.pac.is_some()
            && (req.method() == Method::GET || req.method() == Method::HEAD)
            && pac::PATHS.contains(&req.uri().path()) =>
        {
            // Managed mode before the first policy: the stop every other request gets, so the
            // file never publishes the local list a control plane has not yet replaced. Over quota
            // it is still served: it says nothing a client could not learn by asking.
            if caller.policy_pending {
                let retry = crate::cp::QuotaState::no_policy_retry_after();
                return record.stop(&egress.state.metrics, Stop::NoPolicy, Some(retry));
            }
            if !policy.admits(caller.ip) {
                return record.refuse(&egress.state.metrics, Refusal::Source, req.uri().path());
            }
            // hyper sends no body to a `HEAD`, and the length of this one.
            let body = policy.pac.as_deref().unwrap_or_default().to_string();
            let mut resp = Response::new(Body::from(body));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(pac::CONTENT_TYPE),
            );
            (Outcome::Ok, resp)
        }
        None => {
            let mut resp = text(
                StatusCode::METHOD_NOT_ALLOWED,
                "this is a forward proxy: send CONNECT host:port\n",
            );
            resp.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("CONNECT"));
            (Outcome::MethodNotAllowed, resp)
        }
    };
    record.answer(&egress.state.metrics, outcome, resp)
}

/// A plain-text answer.
pub(crate) fn text(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// Why the whole edge is stopped in managed mode, as the reverse proxy is stopped: the value of
/// `X-Eggrd-Egress` and of the access log's `egress.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// `boot_without_policy = "refuse"` and no control-plane policy yet: `503`, `no_policy`.
    NoPolicy,
    /// `enforce_quota` and an over-quota verdict from the control plane: `429`, `over_quota`.
    OverQuota,
}

impl Stop {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Stop::NoPolicy => "no-policy",
            Stop::OverQuota => "over-quota",
        }
    }

    pub(crate) fn outcome(self) -> Outcome {
        match self {
            Stop::NoPolicy => Outcome::NoPolicy,
            Stop::OverQuota => Outcome::OverQuota,
        }
    }
}

/// The edge is stopped (managed mode): the reverse proxy's status and `Retry-After`, the reason
/// in `X-Eggrd-Egress`, and a one-line body that says it.
pub(crate) fn stopped(stop: Stop, retry_after: Option<HeaderValue>) -> Response<Body> {
    let (status, body) = match stop {
        Stop::NoPolicy => (
            StatusCode::SERVICE_UNAVAILABLE,
            "eggrd egress: this edge has no policy from its control plane yet; try again\n",
        ),
        Stop::OverQuota => (
            StatusCode::TOO_MANY_REQUESTS,
            "eggrd egress: this edge is over its quota\n",
        ),
    };
    let mut resp = text(status, body);
    resp.headers_mut()
        .insert(REASON_HEADER, HeaderValue::from_static(stop.reason()));
    if let Some(v) = retry_after {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

/// The reason of a `407`, in `X-Eggrd-Egress` and the record.
pub const AUTH_REASON: &str = "auth";

/// `407`: `Proxy-Authorization` missing, unusable or wrong, with the challenge. One answer for
/// all three, so it does not say which names exist.
pub(crate) fn challenged() -> Response<Body> {
    let mut resp = text(
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        "eggrd egress: this proxy needs Proxy-Authorization: Basic (a user, or the user `key` \
         with an API key)\n",
    );
    resp.headers_mut().insert(
        header::PROXY_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"eggrd\""),
    );
    resp.headers_mut()
        .insert(REASON_HEADER, HeaderValue::from_static(AUTH_REASON));
    resp
}

/// Every hashing slot was taken: `503` with `Retry-After: 1`, as the reverse proxy's `auth_busy`.
pub(crate) fn auth_busy() -> Response<Body> {
    let mut resp = text(
        StatusCode::SERVICE_UNAVAILABLE,
        "eggrd egress: too many passwords being checked; try again\n",
    );
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

/// `502`: the parent proxy could not be reached, resolved, talked TLS to, or did not answer, with
/// reason `parent-unreachable`. Not a refusal: the destination was allowed.
pub(crate) fn parent_unreachable() -> Response<Body> {
    let mut resp = text(
        StatusCode::BAD_GATEWAY,
        "eggrd egress: the parent proxy could not be reached\n",
    );
    resp.headers_mut().insert(
        REASON_HEADER,
        HeaderValue::from_static(parent::UNREACHABLE_REASON),
    );
    resp
}

/// The reason of a request cut at the drain's end, in `X-Eggrd-Egress` and the record.
pub const SHUTDOWN_REASON: &str = "shutdown";

/// `503`: the listener's drain ran out before the request was answered. `Connection: close`, as
/// the listener is stopping; no `Retry-After`, since this edge will not take it again.
pub(crate) fn shutting_down() -> Response<Body> {
    let mut resp = text(
        StatusCode::SERVICE_UNAVAILABLE,
        "eggrd egress: this proxy is shutting down\n",
    );
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    resp.headers_mut()
        .insert(REASON_HEADER, HeaderValue::from_static(SHUTDOWN_REASON));
    resp
}

/// A refusal: `403`, the reason in `X-Eggrd-Egress`, and a one-line body that says it.
pub(crate) fn refused(refusal: Refusal, destination: &str) -> Response<Body> {
    let why = match refusal {
        Refusal::Source => "this client may not use the proxy",
        Refusal::NotListed => "the destination is not on the egress allow list",
        Refusal::Port => "the destination is listed, but not on this port",
        Refusal::PrivateAddress => "the destination resolves to an address that is not public",
        Refusal::ParentRefused => "the parent proxy refused the destination",
        Refusal::Method => {
            "the destination is listed for CONNECT only; send it as CONNECT host:port"
        }
    };
    let mut resp = Response::new(Body::from(format!(
        "eggrd egress refused {destination}: {why} ({})\n",
        refusal.reason()
    )));
    *resp.status_mut() = StatusCode::FORBIDDEN;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(REASON_HEADER, HeaderValue::from_static(refusal.reason()));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hosts_file_is_read_by_name_and_alias() {
        let file = "# names\n127.0.0.1\tlocalhost\n::1 localhost ip6-localhost # v6\n\n10.1.2.3 Meta.test meta # api.test\nbad api.test\n";
        let of =
            |name| -> Vec<String> { hosts_entries(file, name).map(|ip| ip.to_string()).collect() };
        assert_eq!(of("localhost"), ["127.0.0.1", "::1"]);
        assert_eq!(of("meta.test"), ["10.1.2.3"]);
        assert_eq!(of("meta"), ["10.1.2.3"]);
        assert!(of("api.test").is_empty() && of("10.1.2.3").is_empty());
    }
    use crate::config::EgressEntryCfg;

    fn cfg(f: impl FnOnce(&mut Config)) -> Config {
        let mut cfg = Config::default();
        cfg.egress.enabled = true;
        cfg.egress.listen = "127.0.0.1:3128".into();
        f(&mut cfg);
        cfg
    }

    fn err(cfg: Config) -> String {
        format!("{:#}", Policy::build(&cfg).unwrap_err())
    }

    #[test]
    fn every_reason_the_listener_gives_has_its_own_metric_label() {
        let reasons = [
            Refusal::Source.reason(),
            Refusal::NotListed.reason(),
            Refusal::Port.reason(),
            Refusal::PrivateAddress.reason(),
            Refusal::ParentRefused.reason(),
            Refusal::Method.reason(),
            Stop::NoPolicy.reason(),
            Stop::OverQuota.reason(),
            AUTH_REASON,
            SHUTDOWN_REASON,
            parent::UNREACHABLE_REASON,
        ];
        for r in reasons {
            assert!(
                crate::metrics::EGRESS_REASONS[1..crate::metrics::EGRESS_REASONS.len() - 1]
                    .contains(&r),
                "{r} is not in metrics::EGRESS_REASONS"
            );
        }
        // And nothing else: every label but `none` and `other` is one of them.
        assert_eq!(reasons.len(), crate::metrics::EGRESS_REASONS.len() - 2);
    }

    #[test]
    fn egress_mode_is_off_by_default_and_its_defaults_are_the_documented_ones() {
        let cfg = Config::default();
        assert!(!cfg.egress.enabled);
        assert!(Policy::build(&cfg).unwrap().is_none());
        let p = Policy::build(&cfg_on()).unwrap().unwrap();
        assert_eq!(p.listen, "127.0.0.1:3128".parse().unwrap());
        assert_eq!(p.connect_timeout, Duration::from_secs(10));
        assert_eq!(p.idle_timeout, Some(Duration::from_secs(300)));
        assert_eq!(p.max_tunnel_life, Some(Duration::from_secs(12 * 3600)));
        assert_eq!(p.max_tunnels, 4096);
        assert!(p.public_only);
        // With no list, nothing is listed: on but closed.
        assert_eq!(
            p.dest.check(&Target::Name("example.com".into()), 443),
            Err(Refusal::NotListed)
        );
    }

    fn cfg_on() -> Config {
        cfg(|_| {})
    }

    #[test]
    fn the_pac_keys_are_checked_while_the_mode_is_off_as_every_key_is() {
        let off = |f: fn(&mut Config)| {
            cfg(|c| {
                c.egress.enabled = false;
                f(c);
            })
        };
        let e = err(off(|c| c.egress.pac = true));
        assert!(e.contains("egress.pac_proxy"), "{e}");
        // As the parent is.
        let e = err(off(|c| c.egress.parent = "ftp://x:1".into()));
        assert!(e.contains("egress.parent"), "{e}");
        // Set right, off is off.
        let c = off(|c| {
            c.egress.pac = true;
            c.egress.pac_proxy = "eggrd.internal:3128".into();
        });
        assert!(Policy::build(&c).unwrap().is_none());
    }

    #[test]
    fn a_config_that_cannot_be_meant_is_refused_naming_the_key() {
        let e = err(cfg(|c| c.egress.listen = "0.0.0.0:8080".into()));
        assert!(e.contains("server.port"), "{e}");
        let e = err(cfg(|c| {
            c.server.admin_port = 9901;
            c.egress.listen = "127.0.0.1:9901".into();
        }));
        assert!(e.contains("server.admin_port"), "{e}");
        let redirect = |tls: bool| {
            Policy::build(&cfg(|c| {
                c.tls.enabled = tls;
                c.tls.redirect_port = 8081;
                c.egress.listen = "127.0.0.1:8081".into();
            }))
        };
        let e = format!("{:#}", redirect(true).unwrap_err());
        assert!(e.contains("tls.redirect_port"), "{e}");
        assert!(redirect(false).is_ok(), "no redirect listener without TLS");
        assert!(Policy::build(&cfg(|c| {
            c.tls.enabled = true;
            c.tls.redirect_port = 8081;
            c.egress.listen = "127.0.0.1:3128".into();
        }))
        .is_ok());
        let e = err(cfg(|c| c.egress.listen = "localhost".into()));
        assert!(e.contains("egress.listen"), "{e}");
        let e = err(cfg(|c| c.egress.idle_timeout = "5 minutes".into()));
        assert!(e.contains("egress.idle_timeout"), "{e}");
        let e = err(cfg(|c| c.egress.connect_timeout = "0".into()));
        assert!(e.contains("egress.connect_timeout"), "{e}");
        let e = err(cfg(|c| c.egress.sources = vec!["10.0.0.0/40".into()]));
        assert!(e.contains("egress.sources"), "{e}");
        let e = err(cfg(|c| {
            c.egress.allow = vec![EgressEntryCfg {
                cidr: "10.0.0.0/8".into(),
                ports: vec![0],
                ..Default::default()
            }]
        }));
        assert!(e.contains("port 0"), "{e}");
        let e = err(cfg(|c| {
            c.egress.allow = vec![EgressEntryCfg::default()];
        }));
        assert!(e.contains("empty host"), "{e}");
        let e = err(cfg(|c| {
            c.egress.allow = vec![EgressEntryCfg {
                cidr: "10.0.0.300".into(),
                ..Default::default()
            }]
        }));
        assert!(e.contains("cidr"), "{e}");
        // Checked while off too, so a mistake is found before the mode is turned on.
        let mut off = cfg(|c| c.egress.ports = vec![0]);
        off.egress.enabled = false;
        assert!(Policy::build(&off).is_err());
        // But the listener's port is only a conflict when there is a listener.
        let mut off = cfg(|c| c.egress.listen = "0.0.0.0:8080".into());
        off.egress.enabled = false;
        assert!(Policy::build(&off).unwrap().is_none());
        // `0` turns the two tunnel limits off.
        let p = Policy::build(&cfg(|c| {
            c.egress.idle_timeout = "0".into();
            c.egress.max_tunnel_life = "0".into();
        }))
        .unwrap()
        .unwrap();
        assert_eq!((p.idle_timeout, p.max_tunnel_life), (None, None));
    }

    #[test]
    fn without_sources_only_loopback_clients_are_admitted() {
        let p = Policy::build(&cfg_on()).unwrap().unwrap();
        for ok in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            assert!(p.admits(ok.parse().unwrap()), "{ok}");
        }
        for no in ["10.0.0.5", "203.0.113.9", "fd00::1"] {
            assert!(!p.admits(no.parse().unwrap()), "{no}");
        }
        let p = Policy::build(&cfg(|c| c.egress.sources = vec!["10.0.0.0/8".into()]))
            .unwrap()
            .unwrap();
        assert!(p.admits("10.0.0.5".parse().unwrap()));
        assert!(
            p.admits("::ffff:10.0.0.5".parse().unwrap()),
            "an IPv4 client of a dual-stack listen"
        );
        assert!(!p.admits("::ffff:192.0.2.1".parse().unwrap()));
        assert!(
            !p.admits("127.0.0.1".parse().unwrap()),
            "a list replaces loopback"
        );
    }

    #[test]
    fn auth_and_principal_lists_are_checked_and_least_privilege() {
        use crate::config::EgressPrincipalCfg;
        let principal = |name: &str, host: &str| EgressPrincipalCfg {
            name: name.into(),
            allow: vec![EgressEntryCfg {
                host: host.into(),
                ..Default::default()
            }],
        };
        let e = err(cfg(|c| c.egress.auth = "digest".into()));
        assert!(e.contains("egress.auth"), "{e}");
        // A list for a caller no credential can name is a mistake, not a silent no-op.
        let e = err(cfg(|c| {
            c.egress.principal = vec![principal("alice", "a.test")]
        }));
        assert!(e.contains("egress.auth"), "{e}");
        let basic = |c: &mut Config| c.egress.auth = "basic".into();
        let e = err(cfg(|c| {
            basic(c);
            c.egress.principal = vec![principal(" ", "a.test")];
        }));
        assert!(e.contains("no name"), "{e}");
        let e = err(cfg(|c| {
            basic(c);
            c.egress.principal = vec![principal("alice", "a.test"), principal("alice", "b.test")];
        }));
        assert!(e.contains("twice"), "{e}");
        let e = err(cfg(|c| {
            basic(c);
            c.egress.principal = vec![principal("alice", "")];
        }));
        assert!(e.contains("alice"), "{e}");

        let p = Policy::build(&cfg(|c| {
            basic(c);
            c.egress.allow = vec![EgressEntryCfg {
                host: "default.test".into(),
                ..Default::default()
            }];
            c.egress.principal = vec![principal("alice", "a.test")];
        }))
        .unwrap()
        .unwrap();
        let name = |h: &str| Target::Name(h.into());
        // Alice's list replaces the default; it does not add to it.
        assert!(p
            .list_for(Some("alice"))
            .check(&name("a.test"), 443)
            .is_ok());
        assert!(p
            .list_for(Some("alice"))
            .check(&name("default.test"), 443)
            .is_err());
        // Anyone else gets the default.
        assert!(p
            .list_for(Some("bob"))
            .check(&name("default.test"), 443)
            .is_ok());
        assert!(p.list_for(None).check(&name("a.test"), 443).is_err());
        // Auth never widens who may connect: with no sources, loopback only, as without it.
        assert!(!p.admits("203.0.113.9".parse().unwrap()));
        assert!(p.admits("127.0.0.1".parse().unwrap()));
        let p = Policy::build(&cfg(|c| {
            basic(c);
            c.egress.sources = vec!["10.0.0.0/8".into()];
        }))
        .unwrap()
        .unwrap();
        assert!(
            !p.admits("203.0.113.9".parse().unwrap()),
            "a list still holds"
        );
        // Every address only when sources says so.
        let p = Policy::build(&cfg(|c| {
            basic(c);
            c.egress.sources = vec!["0.0.0.0/0".into(), "::/0".into()];
        }))
        .unwrap()
        .unwrap();
        assert!(p.admits("203.0.113.9".parse().unwrap()));
        // A principal name is matched exactly: spaces around it are refused, not trimmed.
        for name in [" alice", "alice ", "alice\t"] {
            let e = err(cfg(|c| {
                basic(c);
                c.egress.principal = vec![principal(name, "a.test")];
            }));
            assert!(e.contains("spaces"), "{e}");
        }
        // The credentials [auth] gives the listener are checked when it asks for them.
        let e = err(cfg(|c| {
            basic(c);
            c.auth.api_keys = vec!["".into()];
        }));
        assert!(e.contains("auth.api_keys[0]"), "{e}");
        assert!(Policy::build(&cfg(|c| c.auth.api_keys = vec!["".into()])).is_ok());
    }

    #[test]
    fn a_key_list_that_names_no_configured_key_is_refused() {
        use crate::config::{ApiKey, EgressPrincipalCfg};
        let principal = |name: &str| EgressPrincipalCfg {
            name: name.into(),
            allow: vec![EgressEntryCfg {
                host: "a.test".into(),
                ..Default::default()
            }],
        };
        let keys = || {
            vec![
                ApiKey::named("ci-runner", "k-SECRET-1"),
                "k-SECRET-2".into(),
            ]
        };
        let id = ApiKey::bare("k-SECRET-2").derived_id();
        let with = |lists: Vec<EgressPrincipalCfg>| {
            cfg(|c| {
                c.egress.auth = "basic".into();
                c.auth.api_keys = keys();
                c.egress.principal = lists;
            })
        };
        // An id from before the change (or any key no longer configured): refused, with every
        // key's principal by index and never a key.
        let e = err(with(vec![
            principal("apikey:ci-runner"),
            principal("apikey:00000000deadbeef"),
        ]));
        assert!(
            e.contains("egress.principal \"apikey:00000000deadbeef\" names no configured API key"),
            "{e}"
        );
        assert!(
            e.contains(&format!(
                "the configured keys are auth.api_keys[0] = apikey:ci-runner, \
                 auth.api_keys[1] = apikey:{id}"
            )),
            "{e}"
        );
        // An old hex id is a reserved name, so the fix offered is to update the entry, not to
        // name a key with it.
        assert!(e.contains("Update the entry"), "{e}");
        assert!(!e.contains("Name the key \"00000000deadbeef\""), "{e}");
        assert!(!e.contains("SECRET"), "never a key: {e}");
        // A name no key has yet: naming the key after it is offered.
        let e = err(with(vec![principal("apikey:deploy")]));
        assert!(e.contains("Name the key \"deploy\""), "{e}");
        // No keys at all: said.
        let e = err(cfg(|c| {
            c.egress.auth = "basic".into();
            c.egress.principal = vec![principal("apikey:ci-runner")];
        }));
        assert!(e.contains("auth.api_keys has no keys"), "{e}");
        // A key's name, or a bare key's derived id: loads, and the list is that key's.
        let p = Policy::build(&with(vec![
            principal("apikey:ci-runner"),
            principal(&format!("apikey:{id}")),
        ]))
        .unwrap()
        .unwrap();
        assert!(p.principals.contains_key("apikey:ci-runner"));
        assert!(p.principals.contains_key(&format!("apikey:{id}")));
        // A user's list is not checked against auth.users here (a user not there signs in as
        // no one; `doctor` warns).
        assert!(Policy::build(&with(vec![principal("alice")])).is_ok());
    }

    #[test]
    fn a_pushed_key_named_like_a_local_one_does_not_take_its_list() {
        use crate::config::{ApiKey, EgressPrincipalCfg};
        let local = cfg(|c| {
            c.egress.auth = "basic".into();
            c.egress.allow = vec![EgressEntryCfg {
                host: "default.test".into(),
                ..Default::default()
            }];
            c.auth.api_keys = vec![ApiKey::named("ci-runner", "k-local")];
            c.egress.principal = vec![EgressPrincipalCfg {
                name: "apikey:ci-runner".into(),
                allow: vec![EgressEntryCfg {
                    host: "local-only.test".into(),
                    ..Default::default()
                }],
            }];
        });
        let name = |h: &str| Target::Name(h.into());
        // Locally, the key named ci-runner has its list.
        let p = Policy::build(&local).unwrap().unwrap();
        let list = p.list_for(Some("apikey:ci-runner"));
        assert!(list.check(&name("local-only.test"), 443).is_ok());
        assert!(list.check(&name("default.test"), 443).is_err());

        // The control plane pushes a key of its own under the same name: it signs in as
        // apikey:ci-runner, but gets the default list, not the local one.
        let merged = local
            .with_policy_from(
                "[auth]\nmode = \"apikey\"\n\
                 api_keys = [{ name = \"ci-runner\", key = \"k-pushed\" }]\n",
            )
            .unwrap();
        assert!(merged.auth.from_control_plane);
        let p = Policy::build(&merged).unwrap().unwrap();
        let list = p.list_for(Some("apikey:ci-runner"));
        assert!(list.check(&name("local-only.test"), 443).is_err());
        assert!(list.check(&name("default.test"), 443).is_ok());

        // A policy that names none of the local keys (or has none) is not refused for the
        // local list: refusing it would also refuse a policy that revokes a key.
        let merged = local.with_policy_from("[auth]\nmode = \"jwt\"\n").unwrap();
        assert!(Policy::build(&merged).is_ok());

        // Basic users alike: a local list for the user alice binds to no pushed user alice.
        let with_user_list = cfg(|c| {
            c.egress.auth = "basic".into();
            c.egress.allow = vec![EgressEntryCfg {
                host: "default.test".into(),
                ..Default::default()
            }];
            c.egress.principal = vec![EgressPrincipalCfg {
                name: "alice".into(),
                allow: vec![EgressEntryCfg {
                    host: "local-only.test".into(),
                    ..Default::default()
                }],
            }];
        });
        let p = Policy::build(&with_user_list).unwrap().unwrap();
        assert!(
            p.principals.contains_key("alice"),
            "locally, alice's list is hers"
        );
        let merged = with_user_list
            .with_policy_from("[auth]\nmode = \"jwt\"\n")
            .unwrap();
        let p = Policy::build(&merged).unwrap().unwrap();
        assert!(
            p.principals.is_empty(),
            "no pushed credential takes a local list"
        );
        let list = p.list_for(Some("alice"));
        assert!(list.check(&name("local-only.test"), 443).is_err());
        assert!(list.check(&name("default.test"), 443).is_ok());

        // A policy cannot say it is local.
        let merged = local
            .with_policy_from("[auth]\nfrom_control_plane = false\n")
            .unwrap();
        assert!(merged.auth.from_control_plane);
    }

    #[test]
    fn the_control_plane_client_may_not_go_out_through_this_listener() {
        let managed = |listen: &str, own: &str, defaults: &str| {
            cfg(|c| {
                c.egress.listen = listen.into();
                c.control_plane.enabled = true;
                c.control_plane.url = "https://cp.example.com".into();
                c.control_plane.outbound.proxy = own.into();
                c.outbound.proxy = defaults.into();
            })
        };
        for (listen, own, defaults, key) in [
            (
                "127.0.0.1:3128",
                "http://127.0.0.1:3128",
                "",
                "control_plane.proxy",
            ),
            (
                "127.0.0.1:3128",
                "",
                "http://localhost:3128",
                "inherited by control_plane",
            ),
            (
                "0.0.0.0:3128",
                "http://u:pw@127.0.0.1:3128",
                "",
                "control_plane.proxy",
            ),
            ("[::]:3128", "http://[::1]:3128", "", "control_plane.proxy"),
            (
                "10.0.0.7:3128",
                "",
                "http://10.0.0.7:3128",
                "outbound.proxy",
            ),
            (
                "127.0.0.1:80",
                "http://127.0.0.1",
                "",
                "control_plane.proxy",
            ),
        ] {
            let e = Policy::build(&managed(listen, own, defaults)).expect_err(listen);
            let e = format!("{e:#}");
            assert!(e.contains(key) && e.contains("egress.listen"), "{e}");
            assert!(!e.contains("pw"), "the proxy's password is not said: {e}");
        }
        // Another port, another address, the section's "none" or another proxy over an inherited
        // one, and standalone mode, are fine.
        for c in [
            managed("127.0.0.1:3128", "http://127.0.0.1:3129", ""),
            managed("10.0.0.7:3128", "http://10.0.0.8:3128", ""),
            managed("10.0.0.7:3128", "http://127.0.0.1:3128", ""),
            managed("127.0.0.1:3128", "none", "http://127.0.0.1:3128"),
            managed(
                "127.0.0.1:3128",
                "http://proxy.corp:3128",
                "http://127.0.0.1:3128",
            ),
            managed("127.0.0.1:3128", "", ""),
        ] {
            assert!(
                Policy::build(&c).is_ok(),
                "{:#}",
                Policy::build(&c).unwrap_err()
            );
        }
        let mut c = managed("127.0.0.1:3128", "http://127.0.0.1:3128", "");
        c.control_plane.enabled = false;
        assert!(Policy::build(&c).is_ok());
    }

    #[test]
    fn the_egress_keys_are_known_and_a_misspelt_one_is_reported() {
        let raw = "[egress]\nenabled = true\nlisten = \"127.0.0.1:3128\"\nconnect_timeout = \"5s\"\n\
                   idle_timeout = \"1m\"\nmax_tunnel_life = \"1h\"\nmax_tunnels = 10\n\
                   public_only = true\nsources = [\"10.0.0.0/8\"]\nports = [443]\n\
                   allow = [{ host = \".pypi.org\" }, { cidr = \"203.0.113.0/24\", ports = [8443] }]\n\
                   auth = \"basic\"\nparent = \"http://u:pw@proxy.corp:3128\"\n\
                   [[egress.principal]]\nname = \"agent-research\"\n\
                   allow = [{ host = \".wikipedia.org\" }]\n";
        assert!(crate::unknown_keys::unknown_keys(raw).is_empty());
        let keys: Vec<String> = crate::unknown_keys::unknown_keys(
            "[egress]\nauht = \"basic\"\n[[egress.principal]]\nnmae = \"a\"\n",
        )
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            keys,
            [
                "unknown key egress.auht (did you mean egress.auth?)",
                "unknown key egress.principal[0].nmae (did you mean egress.principal[0].name?)",
            ]
        );
        let keys: Vec<String> = crate::unknown_keys::unknown_keys(
            "[egress]\nlisen = \"127.0.0.1:3128\"\nallow = [{ hots = \"example.com\" }]\n\
             parnt = \"http://proxy.corp:3128\"\n",
        )
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            keys,
            [
                "unknown key egress.lisen (did you mean egress.listen?)",
                "unknown key egress.parnt (did you mean egress.parent?)",
                "unknown key egress.allow[0].hots (did you mean egress.allow[0].host?)",
            ]
        );
    }

    #[test]
    fn a_parent_is_checked_at_load_and_never_named_with_its_password() {
        let p = Policy::build(&cfg(|c| {
            c.egress.parent = "http://u:pw@proxy.corp:3128".into()
        }))
        .unwrap()
        .unwrap();
        let parent = p.parent.as_ref().unwrap();
        assert_eq!(parent.shown(), "http://***@proxy.corp:3128");
        assert!(!format!("{p:?}").contains("pw"));
        assert!(Policy::build(&cfg_on()).unwrap().unwrap().parent.is_none());
        for bad in [
            "socks5://u:hunter2@proxy.corp:1080",
            "http://u:hunter2@proxy.corp:3128/path",
            "proxy.corp:3128",
        ] {
            let e = err(cfg(|c| c.egress.parent = bad.into()));
            assert!(
                e.contains("egress.parent") && !e.contains("hunter2"),
                "{bad}: {e}"
            );
        }
        // Checked while off too.
        let mut off = cfg(|c| c.egress.parent = "ftp://proxy.corp".into());
        off.egress.enabled = false;
        assert!(Policy::build(&off).is_err());
        // Chained to itself, every request would loop.
        let e = err(cfg(|c| {
            c.egress.listen = "0.0.0.0:3128".into();
            c.egress.parent = "http://127.0.0.1:3128".into();
        }));
        assert!(
            e.contains("egress.parent") && e.contains("egress.listen"),
            "{e}"
        );
        // An https:// parent takes [outbound]'s trust: a CA file that is not there fails the load,
        // named where it is written.
        let e = err(cfg(|c| {
            c.egress.parent = "https://proxy.corp:3128".into();
            c.outbound.extra_ca_path = "/no/such/corp-ca.pem".into();
        }));
        assert!(
            e.contains("outbound.extra_ca_path (inherited by egress.parent)"),
            "{e}"
        );
    }
}
