//! Steps 3–6 of `docs/EGRESS-MODE.md` §3, the one decision `CONNECT` ([`super::tunnel`]) and
//! absolute-form `http://` ([`super::forward`]) both take: who may ask, where to, a slot under
//! `max_tunnels`, the name resolved once, every address checked, and a connection to a checked
//! address only, or to `egress.parent` once all of that has passed.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderValue, Response, StatusCode};
use tokio::net::TcpStream;
use tokio::time::Instant as Deadline;

use super::dest::{Refusal, Target};
use super::parent::{Parent, Stream};
use super::tunnel::{connect_any, or_cut, resolve, Record, Slot};
use super::who::Verdict;
use super::{auth_busy, text, Caller, Egress, Policy, Stop};
use crate::cp::QuotaState;
use crate::frontdoor::is_public_addr;
use crate::metrics::Outcome;

/// What [`reach`] hands back when the destination may be reached: the record (its `address` set
/// to the one connected to), the slot it holds until the exchange ends, and the connection.
pub(crate) type Reached = (Record, Slot, Upstream);

/// The connection [`reach`] opened.
pub(crate) enum Upstream {
    /// To a checked address of the destination.
    Direct(TcpStream),
    /// To `egress.parent`, TLS done when it is `https://`; nothing sent on it yet.
    Parent(Stream, Arc<Parent>),
}

/// Steps 3–6 for `target:port`, in this order: managed mode's `no-policy` stop,
/// [`Policy::admits`] (`source`), managed mode's `over-quota` stop, `Proxy-Authorization` with
/// `auth = "basic"` (`407`, or `503` when every hashing slot is taken), the caller's list:
/// [`super::DestList::check`] (`not-listed`, `port`; for a forwarded `http://` request
/// [`super::DestList::check_http`], also `method` for a `connect_only` entry), a [`Slot`] under `max_tunnels` (`503`), the
/// name resolved once by [`resolve`] (absolute first, then as given), every address public or listed when `public_only`
/// (`private-address`), and [`connect_any`] to the checked addresses and no other (`502`); or,
/// with `egress.parent`, the parent instead (`502`, `parent-unreachable`), every step before it
/// unchanged. With a parent and `public_only` off, a name is not resolved. Each wait (the
/// password check, the lookup, the connect or the parent's dial) races the drain's end: when
/// that comes first the answer is `503` with reason `shutdown` ([`Record::shut_down`]).
/// `shown` is `host:port` as the refusal and the record name it. A refusal or a failure is the
/// answer, its record written.
pub(crate) async fn reach(
    egress: &Egress,
    policy: &Policy,
    caller: &Caller,
    target: &Target,
    port: u16,
    shown: &str,
    mut record: Record,
) -> Result<Reached, Box<Response<Body>>> {
    let m = &*egress.state.metrics;
    // Managed mode, no policy yet: the reverse proxy's stop, before every other step, as there.
    if caller.policy_pending {
        let retry = QuotaState::no_policy_retry_after();
        return Err(Box::new(record.stop(m, Stop::NoPolicy, Some(retry))));
    }
    // 3. Who: the address (`sources`)...
    if !policy.admits(caller.ip) {
        return Err(Box::new(record.refuse(m, Refusal::Source, shown)));
    }
    // Managed mode, over quota: the reverse proxy's stop, after its address check, as there.
    if caller.enforce_quota && egress.state.quota.blocked() {
        let retry = egress.state.quota.retry_after();
        return Err(Box::new(record.stop(m, Stop::OverQuota, retry)));
    }
    // ...then the credentials (`auth = "basic"`), as the reverse proxy's auth follows its quota.
    // Every wait below races the drain's end (`or_cut`): a request still deciding then is
    // answered `503`, its record written, whatever it was opening dropped.
    let in_flight = &*egress.in_flight;
    let principal = match &policy.auth {
        None => None,
        Some(basic) => match or_cut(in_flight, basic.check(&caller.credentials)).await {
            None => return Err(Box::new(record.shut_down(m, None))),
            Some(Verdict::Allow(principal)) => Some(principal),
            Some(Verdict::Deny) => return Err(Box::new(record.challenge(m))),
            Some(Verdict::Busy) => {
                return Err(Box::new(record.answer(m, Outcome::AuthBusy, auth_busy())));
            }
        },
    };
    record.principal = principal
        .as_deref()
        .and_then(|p| caller.principal_log.apply(p));
    // 4. Where: the caller's own list, else the default. A forwarded `http://` request does not
    // count `connect_only` entries (`method`).
    let list = policy.list_for(principal.as_deref());
    let connect = record.is_connect();
    let listed = match connect {
        true => list.check(target, port),
        false => list.check_http(target, port),
    };
    if let Err(refusal) = listed {
        return Err(Box::new(record.refuse(m, refusal, shown)));
    }
    // The series' label is the destination as matched, not as spelt.
    record.series = Some(format!("{target}:{port}"));
    // A slot before resolving, so a flood past `max_tunnels` costs no lookups. Dropped on every
    // early return below.
    let Some(slot) = Slot::take(&egress.tunnels, policy.max_tunnels) else {
        let mut resp = text(
            StatusCode::SERVICE_UNAVAILABLE,
            "eggrd egress: too many tunnels open; try again\n",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return Err(Box::new(record.answer(m, Outcome::RateLimited, resp)));
    };
    // 5. Resolve once, and check every address. Resolving and connecting share one deadline.
    // With a parent and without `public_only`, nothing would use the answer: the parent resolves.
    let deadline = Deadline::now() + policy.connect_timeout;
    let mut addrs: Vec<SocketAddr> = match target {
        Target::Ip(ip) => vec![SocketAddr::new(*ip, port)],
        Target::Name(_) if policy.parent.is_some() && !policy.public_only => Vec::new(),
        // Absolute first, then as given ([`resolve`] says why).
        Target::Name(name) => {
            match or_cut(in_flight, resolve(&*egress.resolver, name, port, deadline)).await {
                None => return Err(Box::new(record.shut_down(m, None))),
                Some(Ok(addrs)) => addrs,
                Some(Err(why)) => return Err(Box::new(record.unreachable(m, &why))),
            }
        }
    };
    if policy.public_only {
        if let Some(bad) = addrs
            .iter()
            .find(|a| !is_public_addr(a.ip()) && !list.lists_addr(**a, connect))
        {
            // A name with one public and one private address is refused: which one a
            // connection lands on is not ours to choose.
            record.address = Some(*bad);
            return Err(Box::new(record.refuse(m, Refusal::PrivateAddress, shown)));
        }
    }
    // 6, through a parent: decided above, so the parent is dialled instead of the destination,
    // and told the name (`super::parent` says why). The record's address is the parent's.
    if let Some(parent) = &policy.parent {
        return match or_cut(in_flight, parent.dial(&*egress.resolver, deadline)).await {
            None => Err(Box::new(record.shut_down(m, None))),
            Some(Ok((stream, addr))) => {
                record.address = Some(addr);
                record.via_parent = true;
                Ok((record, slot, Upstream::Parent(stream, Arc::clone(parent))))
            }
            Some(Err(why)) => Err(Box::new(record.parent_unreachable(m, parent, &why))),
        };
    }
    // IPv4 first, as `frontdoor`'s resolver: plenty of networks have no IPv6 route out.
    addrs.sort_by_key(|a| !a.is_ipv4());
    // 6. Connect to the addresses checked above and no other.
    let (upstream, addr) = match or_cut(in_flight, connect_any(&addrs, deadline)).await {
        None => return Err(Box::new(record.shut_down(m, None))),
        Some(Ok(connected)) => connected,
        Some(Err(why)) => return Err(Box::new(record.unreachable(m, &why))),
    };
    record.address = Some(addr);
    Ok((record, slot, Upstream::Direct(upstream)))
}
