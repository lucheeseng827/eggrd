//! Managed-mode client: talk to a remote control plane.
//!
//! Off by default. When `[control_plane]` is configured, the edge:
//!   * **pulls its policy** (conditional `GET`, ETag/`304`) and hot-reloads it through the same
//!     `build_runtime` + arc-swap path a local file edit uses;
//!   * **reports usage** (requests + ingress/egress bytes) as periodic deltas;
//!   * **forwards CSP reports** it receives to the control plane.
//!
//! This is a generic "pull config / report usage to a URL" client — it carries no control-plane
//! logic; it just speaks the control plane's edge HTTP API with a per-tenant bearer token. Built
//! on the same `reqwest` + rustls stack as the JWKS fetcher (`auth.rs`).

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::config::ControlPlaneCfg;
use crate::metrics::Metrics;

/// A usage delta reported to the control plane (matches its `/v3/edge/{id}/usage` wire shape).
/// The LLM token fields (gateway L4) are only sent when the gateway is active; the control plane
/// treats them as `#[serde(default)]`, so an older control plane simply ignores them.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UsageDelta {
    pub requests: u64,
    pub ingress_bytes: u64,
    pub egress_bytes: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_micros: u64,
    /// Requests the edge denied since the last report (a subset of `requests`). Serialized only; an
    /// older control plane treats it as `#[serde(default)]` and ignores it.
    pub blocked: u64,
    /// Requests answered with a `5xx` since the last report (a subset of `requests`), what a
    /// control plane judges a canary policy on. Serialized only; an older control plane ignores it.
    pub status_5xx: u64,
    /// WAF matches by rule class since the last report. Serialized only; an older control plane
    /// treats them as `#[serde(default)]` and ignores them.
    pub waf_sqli: u64,
    pub waf_xss: u64,
    pub waf_path_traversal: u64,
    pub waf_custom: u64,
    /// `requests` by consumer, busiest first: the series of `edgeguard_consumer_requests_total`
    /// that had any (at most `metrics.consumer_series_max` principals, `_anon` and `_over_cap`).
    /// They add up to `requests`. Omitted when there are none, or per-consumer series are off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<crate::metrics::ConsumerUsage>,
}

/// The body of a usage report: the metered delta plus this edge's heartbeat.
///
/// One flat object, because the control plane parses the delta and the heartbeat from the SAME
/// body. That is deliberate on both sides — the heartbeat rides on a request the edge already
/// makes on a timer, so the fleet registry costs no extra endpoint, no extra interval and no extra
/// round trip.
///
/// Every heartbeat field is `#[serde(default)]` on the control plane, so an older control plane
/// ignores them and an older edge that sends none of them is simply absent from the fleet view.
#[derive(Debug, Serialize)]
struct UsageReport<'a> {
    #[serde(flatten)]
    delta: &'a UsageDelta,
    edge_id: &'a str,
    agent_version: &'a str,
    /// The ETag of the policy this edge currently has loaded, or `None` when it is running on local
    /// configuration. The control plane compares it against what it serves to detect drift, so
    /// "running local config" and "running a stale pull" must stay distinguishable — hence
    /// `Option`, not an empty string.
    policy_etag: Option<String>,
    /// Where that policy came from. An ETag alone cannot tell a policy the control plane has
    /// confirmed from the copy an edge restarted on while it could not reach the control plane.
    policy_source: PolicySource,
    uptime_secs: u64,
    /// Expiry of the TLS certificate this edge is serving right now, when it terminates TLS. The
    /// control plane counts edges about to serve an expired certificate from this, and advances its
    /// managed-certificate records when the edge renews one. Omitted (not `null`) when TLS is off,
    /// so an older control plane sees exactly the body it always did.
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_not_after: Option<i64>,
    /// `acme`, `self_signed` or `file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_source: Option<&'static str>,
    /// The domains ordered over ACME, so the control plane can match this certificate to the
    /// managed certificates the tenant owns. Empty (and omitted) for any other source.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    cert_domains: &'a [String],
}

/// The served certificate, as the usage report needs it.
struct TlsReport {
    store: Arc<crate::certstore::CertStore>,
    acme_domains: Vec<String>,
}

/// The subset of the control plane's `PolicyDocument` the edge needs.
#[derive(Debug, Deserialize)]
struct PolicyResp {
    etag: String,
    body: String,
}

/// The subset of the control plane's `QuotaStatus` the edge needs to enforce a hard stop.
#[derive(Debug, Deserialize)]
struct QuotaResp {
    over_quota: bool,
    #[serde(default)]
    reset_epoch: i64,
}

/// The control plane's answer to a lease request, flattened for the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseVerdict {
    /// The fleet has budget; the shared buckets are already debited. Report the outcome against
    /// `lease_id` when the order finishes.
    Granted { lease_id: String },
    /// A shared CA bucket is spent. Nothing was debited and the order must not be sent.
    Deferred {
        bucket: String,
        key: String,
        retry_at_unix: i64,
    },
    /// The control plane keeps no books for this CA (or is too old to know about leases). The local
    /// per-edge budget is the only guard, which is where things stood before leases existed.
    Unmanaged,
    /// The control plane answered and refused **this edge** (`401`/`403`): a revoked credential, a
    /// token for another app, or a client certificate the app requires and this edge lacks. Not an
    /// outage — the fleet's books are up — so the order must not be sent under the local budget,
    /// which cannot see the fleet's shared CA allowance.
    Refused { status: u16 },
}

/// The control plane's `POST /v3/edge/{id}/acme-lease` response.
///
/// Every field past `decision` is optional because the three decisions carry different payloads,
/// and an edge must not fail to parse a shape a newer control plane grew a field on.
#[derive(Debug, Deserialize)]
struct LeaseResp {
    decision: String,
    #[serde(default)]
    lease_id: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    retry_at_unix: Option<i64>,
}

/// Shared, hot-reload-surviving quota verdict the proxy enforces. The [`quota_loop`] writes it from
/// the control plane's verdict; the proxy reads it per request. It lives in `AppState` (not the
/// hot-swappable `Runtime`) so a policy reload never resets the enforcement state.
#[derive(Debug, Default)]
pub struct QuotaState {
    /// `true` while the edge is over its quota — the proxy returns `429`.
    pub over_quota: AtomicBool,
    /// Unix second the quota resets (period rollover); `0` = unknown. The `Retry-After` hint.
    pub reset_epoch: AtomicI64,
}

impl QuotaState {
    /// Whether the proxy should currently hard-stop the edge's traffic.
    pub fn blocked(&self) -> bool {
        self.over_quota.load(Ordering::Relaxed)
    }

    /// The reset-epoch hint last reported by the control plane (`0` if none yet).
    pub fn reset_epoch(&self) -> i64 {
        self.reset_epoch.load(Ordering::Relaxed)
    }

    /// The `Retry-After` an over-quota answer carries: the seconds until the reset the control
    /// plane last reported, at least `1` (a reset already past while the verdict still blocks
    /// means "after the next poll", not "at once"), or `None` when it reported none. The reverse
    /// proxy and the egress listener both answer with it.
    pub fn retry_after(&self) -> Option<axum::http::HeaderValue> {
        let reset = self.reset_epoch();
        if reset <= 0 {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Some(axum::http::HeaderValue::from(
            reset.saturating_sub(now).max(1),
        ))
    }

    /// The `Retry-After` a no-policy-yet answer carries (`boot_without_policy = "refuse"`, no
    /// control-plane policy applied): `5` seconds. The reverse proxy and the egress listener both
    /// answer with it.
    pub fn no_policy_retry_after() -> axum::http::HeaderValue {
        axum::http::HeaderValue::from_static("5")
    }

    fn apply(&self, over_quota: bool, reset_epoch: i64) {
        self.over_quota.store(over_quota, Ordering::Relaxed);
        self.reset_epoch.store(reset_epoch, Ordering::Relaxed);
    }
}

/// Outcome of a conditional policy pull.
pub enum PullResult {
    /// The edge's ETag still matched — nothing changed.
    NotModified,
    /// A new policy: its opaque TOML body and the new ETag.
    Policy { body: String, etag: String },
}

/// What a CRL pull found.
#[derive(Debug)]
pub enum CrlPull {
    /// The edge's ETag still matched.
    NotModified,
    /// The control plane's current set (possibly empty: every CRL was removed).
    Set(crate::pushed_crls::WireSet),
    /// `404`: a control plane from before CRLs were distributed. The edge keeps what it has.
    Unsupported,
}

/// Where the policy an edge is serving came from, as its usage report says (`policy_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// From the control plane: pulled in this run, or the cached copy once a pull has confirmed it.
    Pushed,
    /// The copy in `control_plane.cache_path`, applied at startup, that no pull has confirmed yet:
    /// the control plane has not answered since this edge started.
    Cache,
    /// No control-plane policy: the local config file alone (or, with `boot_without_policy =
    /// "refuse"`, nothing yet).
    Local,
}

/// The control-plane policy an edge has applied: its ETag, and whether it is only the cached copy.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LivePolicy {
    etag: String,
    source: PolicySource,
}

/// Outbound client to a control plane's per-tenant edge API.
pub struct CpClient {
    http: reqwest::Client,
    /// `{base}/v3/edge/{tenant}` prefix, already trimmed.
    edge_base: String,
    token: String,
    /// Stable identifier for this edge process, reported on every usage POST.
    edge_id: String,
    /// When this process started, for the reported uptime. Uptime is what distinguishes "quiet
    /// because idle" from "quiet because it keeps restarting" — a distinction `last_seen` alone
    /// cannot make, because a crash-looping edge reports just as recently as a healthy one.
    started_at: std::time::Instant,
    /// The policy currently applied, ETag and source together so a report never pairs one's ETag
    /// with another's source. Written at startup (the cache) and by [`poll_loop`], read by
    /// [`report_loop`] — the two run as independent tasks on different intervals, so this is the
    /// seam between them.
    policy: arc_swap::ArcSwapOption<LivePolicy>,
    /// The live certificate store, when this edge terminates TLS. Installed once at startup — the
    /// store is built after the client — and read on every report.
    tls: std::sync::OnceLock<TlsReport>,
    /// The client certificate presented to the control plane, if any. The TLS config holds the
    /// same store as its resolver, so a reload is what the next handshake presents.
    identity: Option<Arc<crate::certstore::CertStore>>,
    /// Where usage the control plane has not acknowledged is kept across a restart (with a
    /// `cache_path`).
    spool: Option<crate::usage_spool::UsageSpool>,
}

/// This edge's identity in the fleet view.
///
/// The hostname, because it is the name an operator already uses for the box and is stable across
/// restarts for a VM or a StatefulSet pod. For a rolling Deployment each replacement is a new name
/// and therefore a new row, with the old one ageing out — which is the honest answer: a rolled
/// Deployment genuinely is a different set of processes.
///
/// Falls back to the pid rather than to a random value: a random id would make every restart a
/// permanently distinct edge, and the fleet view would fill with ghosts.
fn default_edge_id() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        let h = h.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    format!("edge-{}", std::process::id())
}

impl CpClient {
    /// Build the client if managed mode is enabled and configured; otherwise `None`. Fails fast on
    /// an enabled-but-incomplete config so a misconfigured edge doesn't silently run unmanaged.
    pub fn from_cfg(cfg: &ControlPlaneCfg) -> Result<Option<Arc<CpClient>>> {
        if !cfg.enabled {
            return Ok(None);
        }
        anyhow::ensure!(
            !cfg.url.is_empty(),
            "control_plane.url is required when enabled"
        );
        anyhow::ensure!(
            !cfg.tenant_id.is_empty(),
            "control_plane.tenant_id is required when enabled"
        );
        anyhow::ensure!(
            !cfg.edge_token.is_empty(),
            "control_plane.edge_token (or EDGEGUARD_CP_EDGE_TOKEN) is required when enabled"
        );
        let (http, identity) = crate::outbound::builder(&cfg.outbound, "control_plane", &cfg.url)?;
        let http = http
            .timeout(Duration::from_secs(10))
            .build()
            .context("building control-plane HTTP client")?;
        let edge_base = format!(
            "{}/v3/edge/{}",
            cfg.url.trim_end_matches('/'),
            cfg.tenant_id
        );
        let edge_id = if cfg.edge_id.trim().is_empty() {
            default_edge_id()
        } else {
            cfg.edge_id.trim().to_string()
        };
        let settings = crate::outbound::Settings::of(&cfg.outbound, &cfg.url);
        info!(
            edge_id,
            trust = settings.trust.label(),
            client_cert = identity.is_some(),
            proxy = %crate::outbound::redact_proxy(settings.proxy.0),
            "control-plane managed mode enabled"
        );
        Ok(Some(Arc::new(CpClient {
            http,
            edge_base,
            token: cfg.edge_token.clone(),
            edge_id,
            started_at: std::time::Instant::now(),
            policy: arc_swap::ArcSwapOption::empty(),
            tls: std::sync::OnceLock::new(),
            identity,
            spool: crate::usage_spool::UsageSpool::from_cfg(cfg),
        })))
    }

    /// The client certificate this edge presents to the control plane
    /// (`control_plane.client_cert_path`), for the caller to watch and reload.
    pub fn identity(&self) -> Option<&Arc<crate::certstore::CertStore>> {
        self.identity.as_ref()
    }

    /// Conditional policy pull. `200` → `Policy`; `304` → `NotModified`; other statuses → `Err`.
    pub async fn pull_policy(&self, etag: Option<&str>) -> Result<PullResult> {
        let mut req = self
            .http
            .get(format!("{}/policy", self.edge_base))
            .bearer_auth(&self.token);
        if let Some(e) = etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, e);
        }
        let resp = req.send().await.context("pulling policy")?;
        match resp.status() {
            reqwest::StatusCode::NOT_MODIFIED => Ok(PullResult::NotModified),
            s if s.is_success() => {
                let doc: PolicyResp = resp.json().await.context("parsing policy document")?;
                Ok(PullResult::Policy {
                    body: doc.body,
                    etag: doc.etag,
                })
            }
            s => anyhow::bail!("control plane returned {s} for policy pull"),
        }
    }

    /// Conditional pull of the tenant's CRLs (`GET {edge_base}/crls`). Reads at most
    /// [`crate::pushed_crls::MAX_BODY`] bytes of the answer.
    pub async fn pull_crls(&self, etag: Option<&str>) -> Result<CrlPull> {
        let mut req = self
            .http
            .get(format!("{}/crls", self.edge_base))
            .bearer_auth(&self.token);
        if let Some(e) = etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, e);
        }
        let mut resp = req.send().await.context("pulling CRLs")?;
        match resp.status() {
            reqwest::StatusCode::NOT_MODIFIED => Ok(CrlPull::NotModified),
            reqwest::StatusCode::NOT_FOUND => Ok(CrlPull::Unsupported),
            s if s.is_success() => {
                let body = read_capped(&mut resp, crate::pushed_crls::MAX_BODY)
                    .await
                    .context("the CRL answer is larger than an edge reads, or was cut off")?;
                let set = serde_json::from_slice(&body).context("parsing the CRL set")?;
                Ok(CrlPull::Set(set))
            }
            s => anyhow::bail!("control plane returned {s} for the CRL pull"),
        }
    }

    /// Record the ETag of a policy pulled from the control plane and applied, so the next usage
    /// report carries it, as `pushed`.
    pub fn set_policy_etag(&self, etag: &str) {
        self.set_policy(etag, PolicySource::Pushed);
    }

    /// Record the ETag of the policy restored from `control_plane.cache_path` at startup, so the
    /// usage reports carry it, as `cache` until a pull confirms it.
    pub fn set_cached_policy_etag(&self, etag: &str) {
        self.set_policy(etag, PolicySource::Cache);
    }

    /// The control plane answered `304` for the ETag this edge holds: a cached copy is now
    /// confirmed. Returns whether it was the cached copy.
    pub fn confirm_policy(&self) -> bool {
        let Some(live) = self.policy.load_full() else {
            return false;
        };
        if live.source != PolicySource::Cache {
            return false;
        }
        self.set_policy(&live.etag, PolicySource::Pushed);
        true
    }

    /// Where the policy this edge serves came from, as the next usage report says.
    pub fn policy_source(&self) -> PolicySource {
        self.policy
            .load()
            .as_ref()
            .map_or(PolicySource::Local, |p| p.source)
    }

    fn set_policy(&self, etag: &str, source: PolicySource) {
        self.policy.store(Some(Arc::new(LivePolicy {
            etag: etag.to_string(),
            source,
        })));
    }

    /// Report the certificate this edge serves on every usage report from now on. `acme_domains`
    /// is `tls.acme.domains` when ACME is the source, and empty otherwise.
    pub fn set_cert_store(
        &self,
        store: Arc<crate::certstore::CertStore>,
        acme_domains: Vec<String>,
    ) -> bool {
        self.tls
            .set(TlsReport {
                store,
                acme_domains,
            })
            .is_ok()
    }

    /// Report a usage delta, with this edge's heartbeat on the same body.
    pub async fn report_usage(&self, delta: &UsageDelta) -> Result<()> {
        let tls = self.tls.get();
        let source = tls.map(|t| t.store.source());
        let live = self.policy.load_full();
        let report = UsageReport {
            delta,
            edge_id: &self.edge_id,
            agent_version: env!("CARGO_PKG_VERSION"),
            policy_etag: live.as_ref().map(|p| p.etag.clone()),
            policy_source: live.as_ref().map_or(PolicySource::Local, |p| p.source),
            uptime_secs: self.started_at.elapsed().as_secs(),
            cert_not_after: tls.map(|t| t.store.info().not_after),
            cert_source: source.map(crate::certstore::CertSource::label),
            cert_domains: match (tls, source) {
                (Some(t), Some(crate::certstore::CertSource::Acme)) => &t.acme_domains,
                _ => &[],
            },
        };
        self.http
            .post(format!("{}/usage", self.edge_base))
            .bearer_auth(&self.token)
            .json(&report)
            .send()
            .await
            .context("reporting usage")?
            .error_for_status()
            .context("control plane rejected usage report")?;
        Ok(())
    }

    /// Pull the tenant's current quota verdict (`over_quota` + `reset_epoch`). Any non-success
    /// status is an error so the caller keeps the last verdict rather than acting on a partial read.
    pub async fn pull_quota(&self) -> Result<(bool, i64)> {
        let resp = self
            .http
            .get(format!("{}/quota", self.edge_base))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("pulling quota")?
            .error_for_status()
            .context("control plane rejected quota poll")?;
        let q: QuotaResp = resp.json().await.context("parsing quota verdict")?;
        Ok((q.over_quota, q.reset_epoch))
    }

    /// Ask the control plane for permission to order a certificate for `domains`.
    ///
    /// This is the fleet-wide half of the ACME budget. The local ledger in
    /// [`crate::acme_budget`] can only account limits that are per-edge; the CA's
    /// per-registered-domain limit is shared across every edge under that domain, and only
    /// something all of them talk to can count it. That is the control plane.
    ///
    /// **The edge sends raw identifiers and nothing else.** It does not compute or send a bucket
    /// key: the control plane derives those, so that an edge cannot — by accident or otherwise —
    /// key itself into a private bucket and opt out of the shared limit.
    ///
    /// Any error here means the caller falls back to the local budget; see [`LeaseVerdict`].
    pub async fn acme_lease(
        &self,
        directory_url: &str,
        domains: &[String],
    ) -> Result<LeaseVerdict> {
        let mut resp = self
            .http
            .post(format!("{}/acme-lease", self.edge_base))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "directory_url": directory_url,
                "domains": domains,
                "edge_id": self.edge_id,
            }))
            .send()
            .await
            .context("requesting an ACME issuance lease")?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            // A control plane older than this feature. Not an error worth logging on every renewal
            // — it simply does not keep fleet books, which is the state everything was in before.
            return Ok(LeaseVerdict::Unmanaged);
        }
        // An answer about this edge, not about the control plane's health. Only these two: a `429`
        // (the plane's pre-auth throttle) or a `5xx` says nothing about whether this edge may order,
        // and stays an error, which falls back to the local budget.
        //
        // And only when the control plane says so. A WAF, an ingress auth layer or a captive portal
        // in front of the plane also says `401`/`403`, and an auth gateway even in the plane's own
        // `{"error": "..."}` shape (RFC 6750's); that is an outage between this edge and its
        // books, not a verdict, and failing closed on it would stop renewals across every edge
        // behind it. So a refusal needs the plane's denial marker, which no intermediary sets,
        // as well as its JSON error shape. A control plane too old to send the marker is treated
        // as unreachable, i.e. as before refusals were told apart: local budget.
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            let marked = resp
                .headers()
                .get(EDGE_DENIAL_HEADER)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"edge"));
            let json = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                // The media type alone, case-insensitively (RFC 9110 §8.3.1): `; charset=utf-8`
                // still matches, `application/jsonp` does not.
                .is_some_and(|ct| {
                    ct.split(';')
                        .next()
                        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
                });
            let from_plane = marked
                && json
                && read_capped(&mut resp, REFUSAL_BODY_MAX)
                    .await
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                    .is_some_and(|v| v.get("error").is_some_and(|e| e.is_string()));
            if from_plane {
                return Ok(LeaseVerdict::Refused {
                    status: status.as_u16(),
                });
            }
            anyhow::bail!(
                "the lease request got {status} without the control plane's denial marker \
                 ({EDGE_DENIAL_HEADER}: edge) and JSON error: a proxy or gateway in front of it, \
                 or a control plane too old to mark its refusals"
            );
        }
        let resp = resp
            .error_for_status()
            .context("control plane rejected the lease request")?;
        let body: LeaseResp = resp.json().await.context("parsing the lease decision")?;
        Ok(match body.decision.as_str() {
            "granted" => LeaseVerdict::Granted {
                lease_id: body.lease_id.unwrap_or_default(),
            },
            "deferred" => LeaseVerdict::Deferred {
                bucket: body.bucket.unwrap_or_else(|| "unknown".into()),
                key: body.key.unwrap_or_default(),
                retry_at_unix: body.retry_at_unix.unwrap_or(0),
            },
            // Including a decision word a newer control plane invented: an edge must not stop
            // issuing certificates because it did not recognise a string.
            _ => LeaseVerdict::Unmanaged,
        })
    }

    /// Tell the control plane how a leased order ended. Best-effort: the lease is already debited
    /// and is never refunded, so a lost report costs observability, not correctness. An unreported
    /// lease is closed as consumed by the control plane once it expires.
    pub async fn acme_lease_outcome(&self, lease_id: &str, outcome: &str) {
        if lease_id.is_empty() {
            return;
        }
        let res = self
            .http
            .post(format!("{}/acme-lease/{lease_id}/outcome", self.edge_base))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "outcome": outcome }))
            .send()
            .await;
        if let Err(e) = res {
            warn!(error = %crate::redact::display(&e), lease_id, "reporting the ACME lease outcome failed");
        }
    }

    /// Send one folded CSP report: the `report-uri` envelope the control plane already reads, plus
    /// `count`, the number of identical reports it stands for. A control plane that predates
    /// `count` ignores the field and counts the request once.
    pub async fn send_csp(&self, v: &crate::csp_sink::CspViolation, count: u64) -> Result<()> {
        let body = serde_json::json!({
            "csp-report": {
                "violated-directive": v.directive,
                "blocked-uri": v.blocked_uri,
                "document-uri": v.document_uri,
            },
            "count": count,
        });
        self.http
            .post(format!("{}/csp-report", self.edge_base))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

/// Send everything the CSP sink has folded since the last flush: one request per distinct
/// `(directive, blocked URI)`, at most [`crate::csp_sink::MAX_PENDING`]. Best-effort, like CSP
/// forwarding always was: a failed request is counted and logged once per flush, not retried — the
/// counts are a triage view, and requeueing them would turn a control-plane outage into a backlog.
/// Returns the number of requests attempted.
pub async fn flush_csp(
    client: &CpClient,
    sink: &crate::csp_sink::CspSink,
    metrics: &Metrics,
) -> usize {
    let batch = sink.take();
    let mut failed = 0usize;
    for (violation, count) in &batch {
        let ok = client.send_csp(violation, *count).await.is_ok();
        metrics.record_csp_forwarded(ok);
        if !ok {
            failed += 1;
        }
    }
    if failed > 0 {
        warn!(
            failed,
            sent = batch.len(),
            "forwarding folded CSP reports to the control plane failed"
        );
    }
    batch.len()
}

/// Background loop: flush the folded CSP reports every [`crate::csp_sink::FLUSH_INTERVAL`].
pub async fn csp_flush_loop(
    client: Arc<CpClient>,
    sink: Arc<crate::csp_sink::CspSink>,
    metrics: Arc<Metrics>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if sleep_or_shutdown(&mut shutdown, crate::csp_sink::FLUSH_INTERVAL).await {
            break;
        }
        flush_csp(&client, &sink, &metrics).await;
    }
}

/// Sleep for `dur`, returning early (`true`) if shutdown is signalled.
async fn sleep_or_shutdown(rx: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(dur) => *rx.borrow(),
        _ = rx.changed() => true,
    }
}

/// Background loop: pull the policy every `interval` and apply it through `policy`, which also
/// keeps its on-disk copy. `etag` is the policy already applied at startup (from
/// `control_plane.cache_path`), so the first pull is a cheap `304` when nothing changed while
/// the edge was down.
pub async fn poll_loop(
    client: Arc<CpClient>,
    policy: Arc<crate::policy::Policy>,
    interval: Duration,
    mut etag: Option<String>,
    mut shutdown: watch::Receiver<bool>,
) {
    info!(?interval, "control-plane policy poller started");
    loop {
        match client.pull_policy(etag.as_deref()).await {
            Ok(PullResult::NotModified) => {
                if client.confirm_policy() {
                    info!("the control plane confirmed the cached policy");
                }
            }
            Ok(PullResult::Policy { body, etag: new }) => {
                match policy.apply_pushed(crate::policy::Pushed {
                    etag: new.clone(),
                    body,
                }) {
                    Ok(()) => {
                        // Publish to the report loop BEFORE updating our own cursor, so the next
                        // usage report cannot claim an ETag this edge failed to apply. On the error
                        // branch below neither is touched — an edge that rejected a policy must
                        // keep reporting the one it is actually serving, or the drift figure would
                        // say the fleet is current when it is not.
                        client.set_policy_etag(&new);
                        etag = Some(new);
                        info!("applied policy from control plane");
                    }
                    Err(e) => warn!(
                        error = crate::redact::display(&e),
                        "rejected control-plane policy; keeping current"
                    ),
                }
            }
            Err(e) => warn!(
                error = crate::redact::display(&e),
                "policy pull failed; keeping current"
            ),
        }
        if sleep_or_shutdown(&mut shutdown, interval).await {
            break;
        }
    }
}

/// Background loop: pull the tenant's CRLs every `interval` and hand a new set to every
/// client-certificate verifier ([`crate::pushed_crls`]), keeping a copy in `cache` when there is
/// one. A set that does not parse is refused whole and the current one kept. A control plane
/// without the endpoint (`404`) is told about once, and the edge keeps whatever it has.
pub async fn crl_poll_loop(
    client: Arc<CpClient>,
    pushed: Arc<crate::pushed_crls::PushedCrls>,
    cache: Option<crate::pushed_crls::Cache>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    info!(?interval, "control-plane CRL poller started");
    let mut said_unsupported = false;
    // A set applied but not written to disk: retried every round, whatever the pull answers, so
    // a restart during an outage does not fall back to an older copy once the disk recovers.
    let mut unsaved = false;
    loop {
        let held = pushed.current();
        if unsaved {
            if let Some(cache) = &cache {
                if cache.save(&held).is_ok() {
                    info!(path = %cache.path(), "kept the control plane's CRLs on disk");
                    unsaved = false;
                }
            }
        }
        let etag = (!held.etag.is_empty()).then(|| held.etag.clone());
        match client.pull_crls(etag.as_deref()).await {
            Ok(CrlPull::NotModified) => {}
            Ok(CrlPull::Unsupported) => {
                if !said_unsupported {
                    info!("the control plane does not distribute CRLs (404); using crl_paths and any kept set");
                    said_unsupported = true;
                }
            }
            Ok(CrlPull::Set(wire)) => {
                said_unsupported = false;
                match crate::pushed_crls::PushedSet::parse(&wire.etag, &wire.crls) {
                    Ok(set) => {
                        if let Some(cache) = &cache {
                            unsaved = match cache.save(&set) {
                                Ok(()) => false,
                                Err(e) => {
                                    warn!(error = format!("{e:#}"), path = %cache.path(), "could not keep the control plane's CRLs on disk; retrying every poll");
                                    true
                                }
                            };
                        }
                        let names: Vec<String> = set.crls.iter().map(|c| c.name()).collect();
                        pushed.replace(set);
                        info!(crls = ?names, "applied CRLs from the control plane");
                    }
                    Err(e) => warn!(
                        error = format!("{e:#}"),
                        "refused the control plane's CRLs; keeping the current ones"
                    ),
                }
            }
            Err(e) => warn!(
                error = crate::redact::display(&e),
                "CRL pull failed; keeping the current ones"
            ),
        }
        if sleep_or_shutdown(&mut shutdown, interval).await {
            break;
        }
    }
}

/// The response header with which the control plane marks a `401`/`403` on its edge routes as its
/// own verdict on this edge's credentials (`ee/src/api.rs`, `EDGE_DENIAL_HEADER`). Without it, a
/// refusal is taken for an intermediary's and treated as an outage.
const EDGE_DENIAL_HEADER: &str = "x-edgeguard-denial";

/// The largest refusal body read from a `401`/`403` lease answer. The control plane's is a few
/// dozen bytes; anything larger is not its shape.
const REFUSAL_BODY_MAX: usize = 4096;

/// Read the rest of `resp`'s body, or `None` once it would exceed `max` bytes or the read fails.
/// Stops at the limit rather than buffering an unbounded answer from whatever is on the other end.
async fn read_capped(resp: &mut reqwest::Response, max: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if body.len() + chunk.len() > max {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

/// How long a stopping reporter waits for the answer to a report already on its way, before it
/// abandons the report and keeps its usage on disk instead. Well inside the 5 s `main` gives the
/// reporter at exit, so the spool is written in time even on a cut network.
const IN_FLIGHT_GRACE: Duration = Duration::from_secs(2);

/// Background loop: flush the usage accumulator to the control plane each period. On a failed
/// report the drained delta is added back so billable usage isn't lost, and, with a
/// `cache_path`, kept on disk too, so a restart during a partition does not lose it either: the
/// next run reads it back and reports it with its first delta. `shutdown` should flip once
/// nothing more is served (the edge flips it after the public listener drains): what is counted
/// after the last report is lost.
pub async fn report_loop(
    client: Arc<CpClient>,
    metrics: Arc<Metrics>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    info!(?interval, "control-plane usage reporter started");
    let spool = client.spool.as_ref();
    // Whether the spool holds usage that is also back in memory, waiting for a report to succeed.
    let mut spooled = false;
    if let Some(spool) = spool {
        if let Some(unsent) = spool.load() {
            info!(
                requests = unsent.requests,
                path = %spool.path(),
                "a previous run could not report this usage; it goes with the next report"
            );
            metrics.restore_usage(&unsent);
            spooled = true;
        }
    }
    let keep = |spooled: &mut bool, unsent: &crate::metrics::DrainedUsage| {
        if let Some(spool) = spool {
            match spool.save(unsent) {
                Ok(()) => *spooled = true,
                Err(e) => warn!(
                    error = format!("{e:#}"),
                    path = %spool.path(),
                    "could not keep the unsent usage on disk; a restart before the control plane \
                     answers would lose it"
                ),
            }
        }
    };
    loop {
        if sleep_or_shutdown(&mut shutdown, interval).await {
            break;
        }
        // Report even when idle. The usage report is also this edge's heartbeat — liveness, version,
        // policy ETag and the certificate it serves — so skipping it on a quiet interval made an
        // idle edge go "stale" in the fleet view after three minutes and hid its certificate from
        // the expiry check, exactly when nobody is looking at its traffic. The control plane does not
        // record an all-zero delta as usage, so an idle report costs one heartbeat upsert.
        let drained = metrics.drain_usage();
        let delta = UsageDelta::from(drained.clone());
        let report = client.report_usage(&delta);
        tokio::pin!(report);
        let mut stopping = false;
        let sent = tokio::select! {
            sent = &mut report => sent,
            // Stopped while a report is on its way. A healthy plane answers within milliseconds,
            // and may already have taken it: abandoning it then would send its usage again in the
            // last report. So wait for the answer, briefly. One still missing after that (a cut
            // network waits out the client's timeout, longer than the process is given to stop) is
            // abandoned and its usage put back, for the flush below to keep on disk before trying
            // once more. Still at least once: had the plane taken it, the spool reports it again.
            _ = shutdown.changed() => {
                stopping = true;
                match tokio::time::timeout(IN_FLIGHT_GRACE, &mut report).await {
                    Ok(sent) => sent,
                    Err(_) => {
                        metrics.restore_usage(&drained);
                        break;
                    }
                }
            }
        };
        match sent {
            Ok(()) => {
                // Removed only once the file is gone: a failed removal is tried again after the
                // next accepted report, instead of the file outliving the run and being reported
                // twice.
                if spooled {
                    spooled = spool.is_some_and(|s| !s.clear());
                }
            }
            Err(e) => {
                warn!(
                    error = crate::redact::display(&e),
                    "usage report failed; will retry next period"
                );
                if !drained.is_empty() {
                    metrics.restore_usage(&drained);
                    // Everything unsent: what earlier failures put back is in this delta too.
                    keep(&mut spooled, &drained);
                }
            }
        }
        if stopping {
            break;
        }
    }
    // Best-effort final flush on graceful shutdown so billable usage isn't lost. Kept on disk first:
    // on a cut network the flush can wait out the client's timeout, past the time the process is
    // given to stop.
    let drained = metrics.drain_usage();
    if !drained.is_empty() {
        keep(&mut spooled, &drained);
        match client.report_usage(&UsageDelta::from(drained)).await {
            Ok(()) => {
                if spooled {
                    if let Some(spool) = spool {
                        spool.clear();
                    }
                }
            }
            Err(e) => warn!(
                error = crate::redact::display(&e),
                kept = spooled,
                "final usage report on shutdown failed"
            ),
        }
    }
}

impl From<crate::metrics::DrainedUsage> for UsageDelta {
    fn from(u: crate::metrics::DrainedUsage) -> Self {
        UsageDelta {
            requests: u.requests,
            ingress_bytes: u.ingress_bytes,
            egress_bytes: u.egress_bytes,
            tokens_in: u.tokens_in,
            tokens_out: u.tokens_out,
            cost_micros: u.cost_micros,
            blocked: u.blocked,
            status_5xx: u.status_5xx,
            waf_sqli: u.waf_sqli,
            waf_xss: u.waf_xss,
            waf_path_traversal: u.waf_path_traversal,
            waf_custom: u.waf_custom,
            consumers: u.consumers,
        }
    }
}

/// Background loop: poll the control plane for the tenant's quota verdict and publish it to the
/// shared [`QuotaState`] the proxy enforces. A failed poll keeps the last verdict (fail-static), so
/// a control-plane blip neither suddenly blocks nor suddenly unblocks the edge.
pub async fn quota_loop(
    client: Arc<CpClient>,
    quota: Arc<QuotaState>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    info!(?interval, "control-plane quota poller started");
    loop {
        match client.pull_quota().await {
            Ok((over_quota, reset_epoch)) => {
                quota.apply(over_quota, reset_epoch);
            }
            Err(e) => warn!(
                error = crate::redact::display(&e),
                "quota poll failed; keeping last verdict"
            ),
        }
        if sleep_or_shutdown(&mut shutdown, interval).await {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ControlPlaneCfg;
    use std::net::SocketAddr;
    use std::sync::Mutex as StdMutex;

    use axum::{
        extract::State,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };

    const ETAG: &str = "\"abc123\"";

    #[derive(Clone, Default)]
    struct Stub {
        last_usage: Arc<StdMutex<Option<serde_json::Value>>>,
        /// The body of the last lease request, so a test can prove the edge asked at all — and
        /// that it sent raw identifiers rather than a key it computed itself.
        last_lease: Arc<StdMutex<Option<serde_json::Value>>>,
        /// Usage reports to refuse with a 500 before accepting, to exercise the retry path.
        fail_usage: Arc<std::sync::atomic::AtomicIsize>,
        /// Usage reports accepted so far.
        usage_count: Arc<std::sync::atomic::AtomicUsize>,
        /// Every accepted usage report, in order.
        all_usage: Arc<StdMutex<Vec<serde_json::Value>>>,
        /// Every CSP report request received, in order.
        csp: Arc<StdMutex<Vec<serde_json::Value>>>,
    }

    async fn csp(State(s): State<Stub>, Json(v): Json<serde_json::Value>) -> StatusCode {
        s.csp.lock().unwrap().push(v);
        StatusCode::ACCEPTED
    }

    /// A flood of identical reports reaches the control plane as ONE request carrying the count —
    /// and distinct reports as one request each — instead of one request per report.
    #[tokio::test]
    async fn folded_csp_reports_are_sent_once_per_pair_with_their_count() {
        let (addr, stub) = spawn_stub().await;
        let cp = client(addr);
        let sink = crate::csp_sink::CspSink::new();
        let metrics = Metrics::new();
        let r = |d: &str, b: &str| {
            crate::csp_sink::parse_report(
                format!(r#"{{"violated-directive":"{d}","blocked-uri":"{b}"}}"#).as_bytes(),
            )
            .unwrap()
        };
        for _ in 0..500 {
            sink.queue(r("script-src", "https://evil.example/x.js"));
        }
        sink.queue(r("img-src", "https://img.example/"));

        assert_eq!(flush_csp(&cp, &sink, &metrics).await, 2);
        let mut got = stub.csp.lock().unwrap().clone();
        got.sort_by_key(|v| v["count"].as_u64());
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0]["csp-report"]["violated-directive"], "img-src");
        assert_eq!(got[0]["count"], 1);
        assert_eq!(got[1]["csp-report"]["violated-directive"], "script-src");
        assert_eq!(got[1]["count"], 500);
        let text = metrics.render();
        assert!(
            text.contains(r#"edgeguard_csp_forward_requests_total{result="ok"} 2"#),
            "{text}"
        );

        // Nothing pending: a flush sends nothing.
        assert_eq!(flush_csp(&cp, &sink, &metrics).await, 0);
        assert_eq!(stub.csp.lock().unwrap().len(), 2);
    }

    async fn policy(headers: HeaderMap) -> axum::response::Response {
        // Conditional: a matching If-None-Match gets a 304.
        if headers
            .get(axum::http::header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            == Some(ETAG)
        {
            return StatusCode::NOT_MODIFIED.into_response();
        }
        (
            [(axum::http::header::ETAG, ETAG)],
            Json(serde_json::json!({
                "version": 1, "etag": ETAG, "format": "toml",
                "body": "[auth]\nmode = \"none\"\n", "updated_at": 0
            })),
        )
            .into_response()
    }

    async fn usage(State(s): State<Stub>, body: axum::body::Bytes) -> StatusCode {
        use std::sync::atomic::Ordering;
        if s.fail_usage.fetch_sub(1, Ordering::SeqCst) > 0 {
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
        let v: Option<serde_json::Value> = serde_json::from_slice(&body).ok();
        if let Some(v) = &v {
            s.all_usage.lock().unwrap().push(v.clone());
        }
        *s.last_usage.lock().unwrap() = v;
        s.usage_count.fetch_add(1, Ordering::SeqCst);
        StatusCode::ACCEPTED
    }

    /// Always defers, so a test can tell "the edge asked" from "the edge ordered anyway".
    async fn acme_lease(
        State(s): State<Stub>,
        body: axum::body::Bytes,
    ) -> axum::response::Response {
        *s.last_lease.lock().unwrap() = serde_json::from_slice(&body).ok();
        Json(serde_json::json!({
            "decision": "deferred",
            "ca": "letsencrypt",
            "bucket": "registered_domain",
            "key": "example.com",
            "retry_at_unix": 1_800_000_000_i64
        }))
        .into_response()
    }

    async fn quota() -> axum::response::Response {
        // A trimmed QuotaStatus: the edge only reads over_quota + reset_epoch.
        Json(serde_json::json!({
            "over_quota": true, "reset_epoch": 1_782_864_000_i64
        }))
        .into_response()
    }

    async fn spawn_stub() -> (SocketAddr, Stub) {
        let stub = Stub::default();
        let app = Router::new()
            .route("/v3/edge/t1/policy", get(policy))
            .route("/v3/edge/t1/usage", post(usage))
            .route("/v3/edge/t1/quota", get(quota))
            .route("/v3/edge/t1/acme-lease", post(acme_lease))
            .route("/v3/edge/t1/csp-report", post(csp))
            .with_state(stub.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, stub)
    }

    fn client(addr: SocketAddr) -> Arc<CpClient> {
        CpClient::from_cfg(&ControlPlaneCfg {
            enabled: true,
            url: format!("http://{addr}"),
            tenant_id: "t1".into(),
            edge_token: "tok".into(),
            ..Default::default()
        })
        .unwrap()
        .unwrap()
    }

    #[tokio::test]
    async fn crls_are_pulled_conditionally_applied_and_kept_and_a_404_is_not_an_error() {
        use crate::pushed_crls::{tests as t, Cache, PushedCrls};
        let ca = t::test_ca("fleet");
        let body = serde_json::json!({
            "etag": "\"c1\"",
            "crls": [{ "id": "fleet", "pem": t::crl_pem(&ca, 0, 7, &[3]) }]
        });
        let pulls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&pulls);
        let app = Router::new().route(
            "/v3/edge/t1/crls",
            get(move |h: HeaderMap| {
                let body = body.clone();
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if h.get(axum::http::header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        == Some("\"c1\"")
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    Json(body).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let cp = client(addr);
        match cp.pull_crls(None).await.unwrap() {
            CrlPull::Set(w) => {
                assert_eq!(w.etag, "\"c1\"");
                assert_eq!(w.crls.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            cp.pull_crls(Some("\"c1\"")).await.unwrap(),
            CrlPull::NotModified
        ));

        // The loop applies the set, keeps it on disk, and then pulls with its ETag.
        let dir = std::env::temp_dir().join(format!(
            "eg-cp-crls-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ControlPlaneCfg {
            enabled: true,
            url: format!("http://{addr}"),
            tenant_id: "t1".into(),
            cache_path: dir.join("policy.json").display().to_string(),
            ..Default::default()
        };
        let pushed = PushedCrls::new();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(crl_poll_loop(
            Arc::clone(&cp),
            Arc::clone(&pushed),
            Cache::from_cfg(&cfg),
            Duration::from_millis(30),
            rx,
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while pushed.current().crls.is_empty()
            || pulls.load(std::sync::atomic::Ordering::SeqCst) < 5
        {
            assert!(std::time::Instant::now() < deadline, "never applied");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        assert_eq!(pushed.current().crls[0].name(), "control-plane:fleet");
        let kept = Cache::from_cfg(&cfg).unwrap().load().unwrap().unwrap();
        assert_eq!(kept.etag, "\"c1\"");

        // A control plane without the endpoint.
        let (old, _) = spawn_stub().await;
        assert!(matches!(
            client(old).pull_crls(None).await.unwrap(),
            CrlPull::Unsupported
        ));
    }

    /// The poller keeps a set the plane sent until a later one is usable: an unreadable set is not
    /// applied, not kept on disk, and not acknowledged (the next pull still names the held ETag).
    /// A set it could not write is written once the disk takes it, though the plane answers 304.
    #[tokio::test]
    async fn the_crl_poller_keeps_the_last_usable_set_and_retries_writing_it() {
        use crate::pushed_crls::{tests as t, Cache, PushedCrls};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        let ca = t::test_ca("fleet");
        let good = serde_json::json!({
            "etag": "\"c1\"",
            "crls": [{ "id": "fleet", "pem": t::crl_pem(&ca, 0, 7, &[3]) }]
        });
        let bad = serde_json::json!({
            "etag": "\"c2\"",
            "crls": [{ "id": "fleet", "pem": t::unreadable_crl_pem(&ca) }]
        });
        let serve_bad = Arc::new(AtomicBool::new(false));
        let bad_served = Arc::new(AtomicUsize::new(0));
        let not_modified = Arc::new(AtomicUsize::new(0));
        let (sb, bs, nm) = (
            Arc::clone(&serve_bad),
            Arc::clone(&bad_served),
            Arc::clone(&not_modified),
        );
        let app = Router::new().route(
            "/v3/edge/t1/crls",
            get(move |h: HeaderMap| {
                let inm = h
                    .get(axum::http::header::IF_NONE_MATCH)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (good, bad) = (good.clone(), bad.clone());
                let (sb, bs, nm) = (Arc::clone(&sb), Arc::clone(&bs), Arc::clone(&nm));
                async move {
                    if sb.load(SeqCst) {
                        // Only an edge still holding c1 is sent the unreadable c2.
                        assert_eq!(
                            inm.as_deref(),
                            Some("\"c1\""),
                            "the refused set was acknowledged"
                        );
                        bs.fetch_add(1, SeqCst);
                        return Json(bad).into_response();
                    }
                    if inm.as_deref() == Some("\"c1\"") {
                        nm.fetch_add(1, SeqCst);
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    Json(good).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let dir = std::env::temp_dir().join(format!(
            "eg-cp-crls-keep-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ControlPlaneCfg {
            enabled: true,
            url: format!("http://{addr}"),
            tenant_id: "t1".into(),
            cache_path: dir.join("policy.json").display().to_string(),
            ..Default::default()
        };
        let cache = Cache::from_cfg(&cfg).unwrap();
        // A directory where the file goes: the first write fails.
        std::fs::create_dir_all(cache.path()).unwrap();

        let pushed = PushedCrls::new();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(crl_poll_loop(
            client(addr),
            Arc::clone(&pushed),
            Cache::from_cfg(&cfg),
            Duration::from_millis(30),
            rx,
        ));
        let wait = |what: &'static str, done: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !done() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let applied = Arc::clone(&pushed);
        let nm = Arc::clone(&not_modified);
        tokio::task::spawn_blocking(move || {
            wait("c1 was never applied", &|| {
                applied.current().etag == "\"c1\"" && nm.load(SeqCst) >= 2
            })
        })
        .await
        .unwrap();
        assert!(cache.load().is_err(), "nothing could be written yet");

        // The disk takes it again: the held set is written though the plane only says 304.
        std::fs::remove_dir(cache.path()).unwrap();
        let path = cache.path().to_string();
        tokio::task::spawn_blocking(move || {
            wait("the held set was never written", &|| {
                std::path::Path::new(&path).is_file()
            })
        })
        .await
        .unwrap();
        assert_eq!(cache.load().unwrap().unwrap().etag, "\"c1\"");
        let kept = std::fs::read(cache.path()).unwrap();

        // An unreadable set: refused each time, never applied, kept, or acknowledged.
        serve_bad.store(true, SeqCst);
        let bs = Arc::clone(&bad_served);
        tokio::task::spawn_blocking(move || {
            wait("c2 was not pulled again", &|| bs.load(SeqCst) >= 3)
        })
        .await
        .unwrap();
        stop.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        assert_eq!(pushed.current().etag, "\"c1\"");
        assert_eq!(pushed.current().crls[0].name(), "control-plane:fleet");
        assert_eq!(
            std::fs::read(cache.path()).unwrap(),
            kept,
            "the kept copy changed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A control plane whose lease endpoint answers `status`, for the refused-vs-outage tests.
    /// The body is the control plane's own error shape when `plane` is true, a proxy's HTML page
    /// otherwise.
    /// The control plane sets exactly this name (`ee/src/api.rs`, `EDGE_DENIAL_HEADER`, whose own
    /// test pins the same literal); renaming it on one side only would make every refusal look
    /// like an outage.
    #[test]
    fn the_denial_header_name_is_pinned() {
        assert_eq!(EDGE_DENIAL_HEADER, "x-edgeguard-denial");
    }

    /// The control plane's own refusal body, as `api.rs`'s `unauthorized()` sends it.
    ///
    /// Content type, body, and the denial marker it sets (`ee/src/api.rs`, `mark_edge_denial`).
    const PLANE: Answer = (
        "application/json",
        r#"{"error":"unauthorized"}"#,
        Some("edge"),
    );
    /// What a gateway, WAF or captive portal in front of the plane typically answers.
    const GATEWAY: Answer = (
        "text/html",
        "<html><body>Access denied by gateway</body></html>",
        None,
    );
    /// An auth gateway in front of the plane answering in the plane's own body shape (RFC 6750),
    /// or a control plane from before the denial marker: the shape alone, unmarked.
    const UNMARKED: Answer = ("application/json", PLANE.1, None);

    type Answer = (&'static str, &'static str, Option<&'static str>);

    async fn spawn_lease_status(
        status: StatusCode,
        (ct, body, marker): (&str, &str, Option<&str>),
    ) -> SocketAddr {
        let (ct, body) = (ct.to_owned(), body.to_owned());
        let marker = marker.map(str::to_owned);
        let app = Router::new().route(
            "/v3/edge/t1/acme-lease",
            post(move || async move {
                let mut resp =
                    (status, [(axum::http::header::CONTENT_TYPE, ct)], body).into_response();
                if let Some(m) = marker {
                    resp.headers_mut()
                        .insert(EDGE_DENIAL_HEADER, m.parse().unwrap());
                }
                resp
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
    }

    /// `401`/`403` is the control plane refusing **this edge**; anything else that is not an
    /// answer is the control plane being unavailable. Only the second may fall back to the local
    /// budget (see `acme::check_budget`).
    #[tokio::test]
    async fn a_lease_refusal_is_told_apart_from_an_outage() {
        let big = format!(r#"{{"error":"unauthorized","pad":"{}"}}"#, "x".repeat(8192));
        let marked = |ct, body| (ct, body, Some("edge"));
        for (status, answer, refused) in [
            (StatusCode::UNAUTHORIZED, PLANE, true),
            (StatusCode::FORBIDDEN, PLANE, true),
            // The marker's value compares case-insensitively, like the media type.
            (
                StatusCode::FORBIDDEN,
                (PLANE.0, PLANE.1, Some("Edge")),
                true,
            ),
            // The media type is case-insensitive and may carry parameters.
            (
                StatusCode::UNAUTHORIZED,
                marked("Application/JSON; charset=utf-8", PLANE.1),
                true,
            ),
            // The same codes from a gateway in front of the plane are an outage, not a verdict.
            (StatusCode::UNAUTHORIZED, GATEWAY, false),
            (StatusCode::FORBIDDEN, GATEWAY, false),
            // Even in the plane's own body shape: without the marker it is not the plane's.
            (StatusCode::UNAUTHORIZED, UNMARKED, false),
            (StatusCode::FORBIDDEN, UNMARKED, false),
            // A marker header with another value is not the marker.
            (
                StatusCode::UNAUTHORIZED,
                (PLANE.0, PLANE.1, Some("gateway")),
                false,
            ),
            // Marked, but not the plane's media type, only one that begins like it.
            (
                StatusCode::FORBIDDEN,
                marked("application/jsonp", PLANE.1),
                false,
            ),
            // Marked JSON, but not the plane's error shape.
            (
                StatusCode::FORBIDDEN,
                marked("application/json", r#"{"message":"no"}"#),
                false,
            ),
            // The right shape, but far larger than the plane ever sends: not read in full.
            (
                StatusCode::UNAUTHORIZED,
                marked("application/json", big.as_str()),
                false,
            ),
            (StatusCode::SERVICE_UNAVAILABLE, PLANE, false),
            (StatusCode::INTERNAL_SERVER_ERROR, PLANE, false),
            (StatusCode::BAD_GATEWAY, GATEWAY, false),
            (StatusCode::TOO_MANY_REQUESTS, PLANE, false),
        ] {
            let addr = spawn_lease_status(status, answer).await;
            let verdict = client(addr)
                .acme_lease("https://acme.example/dir", &["www.example.com".into()])
                .await;
            let (ct, marker) = (answer.0, answer.2);
            if refused {
                assert!(
                    matches!(verdict, Ok(LeaseVerdict::Refused { status: s }) if s == status.as_u16()),
                    "{status} ({ct}, {marker:?}): {verdict:?}"
                );
            } else {
                assert!(
                    verdict.is_err(),
                    "{status} ({ct}, {marker:?}) is an outage: {verdict:?}"
                );
            }
        }
    }

    /// A refused edge does not order a certificate on its own budget: the fleet's books are up and
    /// shut it out, and the local ledger cannot see the CA allowance the fleet shares.
    #[tokio::test]
    async fn a_refused_edge_defers_instead_of_ordering_on_its_local_budget() {
        use crate::acme::{DeferSource, Issuance};
        use crate::config::{AcmeCfg, TlsCfg};

        let addr = spawn_lease_status(StatusCode::UNAUTHORIZED, PLANE).await;
        let dir = std::env::temp_dir().join(format!("eg-lease-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let acme = AcmeCfg {
            enabled: true,
            accept_tos: true,
            domains: vec!["www.example.com".into()],
            budget_enabled: true,
            cache_dir: dir.to_string_lossy().into_owned(),
            ..AcmeCfg::default()
        };
        let tls = TlsCfg {
            enabled: true,
            cert_path: "/nonexistent/cert.pem".into(),
            key_path: "/nonexistent/key.pem".into(),
            acme: acme.clone(),
            ..TlsCfg::default()
        };
        match crate::acme::obtain_certificate(&acme, &tls, Some(&client(addr)))
            .await
            .expect("a deferral is not an error")
        {
            Issuance::Deferred {
                source,
                bucket,
                key,
                retry_at_unix,
            } => {
                assert_eq!(source, DeferSource::Refused);
                assert_eq!(source.label(), "refused");
                assert_eq!(bucket, "admission");
                assert_eq!(key, "HTTP 401");
                assert_eq!(
                    retry_at_unix, 0,
                    "no known time: the next renewal check asks"
                );
            }
            other => panic!("a refused edge ordered anyway: {other:?}"),
        }
        // The local ledger was not debited: nothing was ordered, so nothing is owed. The cache
        // directory was empty, so a debit is the only way a ledger file could appear in it.
        let written = std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
        assert_eq!(written, 0, "a refusal must not spend the local budget");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **A per-edge flag must not buy an exemption from a fleet-wide limit.**
    ///
    /// `tls.acme.budget_enabled` switches off this edge's own ledger. It must NOT also skip the
    /// control plane's lease: the CA's per-registered-domain allowance is shared with every other
    /// edge under that domain, so one box turning the flag off could otherwise spend the whole
    /// fleet's week. Reported by CodeRabbit on PR #1014.
    #[tokio::test]
    async fn budget_enabled_false_still_takes_the_fleet_lease() {
        use crate::acme::{DeferSource, Issuance};
        use crate::config::{AcmeCfg, TlsCfg};

        let (addr, stub) = spawn_stub().await;
        let acme = AcmeCfg {
            enabled: true,
            accept_tos: true,
            domains: vec!["www.example.com".into()],
            budget_enabled: false, // the local ledger is OFF
            cache_dir: std::env::temp_dir()
                .join(format!("eg-lease-{}", std::process::id()))
                .to_string_lossy()
                .into_owned(),
            ..AcmeCfg::default()
        };
        let tls = TlsCfg {
            enabled: true,
            cert_path: "/nonexistent/cert.pem".into(),
            key_path: "/nonexistent/key.pem".into(),
            acme: acme.clone(),
            ..TlsCfg::default()
        };

        let issuance = crate::acme::obtain_certificate(&acme, &tls, Some(&client(addr)))
            .await
            .expect("a deferral is not an error");

        match issuance {
            Issuance::Deferred { source, bucket, .. } => {
                assert_eq!(
                    source,
                    DeferSource::Fleet,
                    "the deferral must come from the fleet, not the local ledger"
                );
                assert_eq!(bucket, "registered_domain");
            }
            other => panic!("budget_enabled=false bypassed the fleet lease: {other:?}"),
        }

        // And it asked with raw identifiers — never a bucket key of its own devising, which would
        // let an edge key itself out of the shared bucket.
        let asked = stub
            .last_lease
            .lock()
            .unwrap()
            .clone()
            .expect("no lease request was sent");
        assert_eq!(asked["domains"][0], "www.example.com");
        assert!(
            asked.get("group_key").is_none() && asked.get("set_key").is_none(),
            "the edge must not send a computed bucket key: {asked}"
        );
    }

    #[test]
    fn disabled_or_incomplete_config() {
        // Disabled -> no client.
        assert!(CpClient::from_cfg(&ControlPlaneCfg::default())
            .unwrap()
            .is_none());
        // Enabled but missing a token -> hard error (don't silently run unmanaged).
        assert!(CpClient::from_cfg(&ControlPlaneCfg {
            enabled: true,
            url: "http://x".into(),
            tenant_id: "t1".into(),
            ..Default::default()
        })
        .is_err());
    }

    fn managed(url: &str) -> ControlPlaneCfg {
        ControlPlaneCfg {
            enabled: true,
            url: url.into(),
            tenant_id: "t1".into(),
            edge_token: "tok".into(),
            ..Default::default()
        }
    }

    #[test]
    fn private_tls_settings_are_refused_on_plain_http_and_must_load() {
        let mut cfg = managed("http://cp.internal");
        cfg.outbound.ca_path = "/etc/edgeguard/cp-ca.pem".into();
        let e = format!("{:#}", CpClient::from_cfg(&cfg).err().unwrap());
        assert!(e.contains("not https://"), "{e}");

        let mut cfg = managed("http://cp.internal");
        cfg.outbound.client_cert_path = "/etc/edgeguard/edge.pem".into();
        cfg.outbound.client_key_path = "/etc/edgeguard/edge.key".into();
        let e = format!("{:#}", CpClient::from_cfg(&cfg).err().unwrap());
        assert!(
            e.contains("not https://"),
            "a client certificate alone: {e}"
        );

        let mut cfg = managed("https://cp.internal");
        cfg.outbound.client_cert_path = "/etc/edgeguard/edge.pem".into();
        let e = format!("{:#}", CpClient::from_cfg(&cfg).err().unwrap());
        assert!(e.contains("set together"), "{e}");

        cfg.outbound.client_key_path = "/no/such/edge.key".into();
        let e = format!("{:#}", CpClient::from_cfg(&cfg).err().unwrap());
        assert!(e.contains("control_plane.client_cert_path"), "{e}");

        let mut cfg = managed("https://cp.internal");
        cfg.outbound.ca_path = "/no/such/ca.pem".into();
        let e = format!("{:#}", CpClient::from_cfg(&cfg).err().unwrap());
        assert!(e.contains("control_plane.ca_path"), "{e}");
    }

    #[tokio::test]
    async fn policy_pull_conditional() {
        let (addr, _) = spawn_stub().await;
        let c = client(addr);
        // First pull (no ETag) returns the policy + its ETag.
        match c.pull_policy(None).await.unwrap() {
            PullResult::Policy { body, etag } => {
                assert!(body.contains("mode = \"none\""));
                assert_eq!(etag, ETAG);
            }
            _ => panic!("expected a policy"),
        }
        // Re-pull with the ETag -> 304 NotModified.
        assert!(matches!(
            c.pull_policy(Some(ETAG)).await.unwrap(),
            PullResult::NotModified
        ));
    }

    #[test]
    fn the_report_body_carries_the_delta_and_the_heartbeat_in_one_flat_object() {
        // The control plane parses UsageDelta and EdgeHeartbeat from the SAME body, so the two must
        // serialize flat and side by side. A nested heartbeat would deserialize as an absent one on
        // the control plane and the edge would silently never appear in the fleet view.
        let delta = UsageDelta {
            requests: 7,
            egress_bytes: 11,
            ..Default::default()
        };
        let report = UsageReport {
            delta: &delta,
            edge_id: "edge-a",
            agent_version: "9.9.9",
            policy_etag: Some("\"v2\"".into()),
            policy_source: PolicySource::Cache,
            uptime_secs: 42,
            cert_not_after: None,
            cert_source: None,
            cert_domains: &[],
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(v["requests"], 7, "the delta must be flattened, not nested");
        assert_eq!(v["egress_bytes"], 11);
        assert_eq!(v["edge_id"], "edge-a");
        assert_eq!(v["agent_version"], "9.9.9");
        assert_eq!(v["policy_etag"], "\"v2\"");
        assert_eq!(v["policy_source"], "cache");
        assert_eq!(v["uptime_secs"], 42);
    }

    #[test]
    fn the_served_certificate_rides_on_the_report_and_is_absent_without_tls() {
        let delta = UsageDelta::default();
        let domains = vec!["shop.example.com".to_string()];
        let with = UsageReport {
            delta: &delta,
            edge_id: "edge-a",
            agent_version: "9.9.9",
            policy_etag: None,
            policy_source: PolicySource::Local,
            uptime_secs: 1,
            cert_not_after: Some(1_800_000_000),
            cert_source: Some("acme"),
            cert_domains: &domains,
        };
        let v = serde_json::to_value(&with).unwrap();
        assert_eq!(v["cert_not_after"], 1_800_000_000);
        assert_eq!(v["cert_source"], "acme");
        assert_eq!(v["cert_domains"][0], "shop.example.com");

        // No TLS: the keys are absent, so an older control plane sees the body it always did.
        let without = UsageReport {
            cert_not_after: None,
            cert_source: None,
            cert_domains: &[],
            ..with
        };
        let v = serde_json::to_value(&without).unwrap();
        for k in ["cert_not_after", "cert_source", "cert_domains"] {
            assert!(v.get(k).is_none(), "{k} must be omitted, got {v}");
        }
    }

    #[test]
    fn an_edge_that_has_applied_no_policy_reports_a_null_etag() {
        // Null and "" are not interchangeable here: the control plane treats a reported ETag as
        // "pulled, possibly behind" and its absence as "running local config". Sending an empty
        // string would make every locally-configured edge look drifted.
        let delta = UsageDelta::default();
        let report = UsageReport {
            delta: &delta,
            edge_id: "edge-a",
            agent_version: "9.9.9",
            policy_etag: None,
            policy_source: PolicySource::Local,
            uptime_secs: 1,
            cert_not_after: None,
            cert_source: None,
            cert_domains: &[],
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert!(v["policy_etag"].is_null());
        assert_eq!(v["policy_source"], "local");
    }

    #[test]
    fn the_cached_policy_is_reported_as_cache_until_a_pull_confirms_it() {
        let cfg = ControlPlaneCfg {
            enabled: true,
            url: "http://127.0.0.1:9".into(),
            tenant_id: "t1".into(),
            edge_token: "x".into(),
            ..Default::default()
        };
        let client = CpClient::from_cfg(&cfg).unwrap().unwrap();
        assert_eq!(client.policy_source(), PolicySource::Local);
        assert!(
            !client.confirm_policy(),
            "a 304 with nothing applied confirms nothing"
        );
        assert_eq!(client.policy_source(), PolicySource::Local);

        client.set_cached_policy_etag("\"v1\"");
        assert_eq!(client.policy_source(), PolicySource::Cache);
        assert!(client.confirm_policy());
        assert_eq!(client.policy_source(), PolicySource::Pushed);
        assert!(!client.confirm_policy(), "already confirmed");
        assert_eq!(client.policy.load().as_ref().unwrap().etag, "\"v1\"");

        // A cached copy replaced by a pull is pushed, under the new ETag.
        client.set_cached_policy_etag("\"v1\"");
        client.set_policy_etag("\"v2\"");
        assert_eq!(client.policy_source(), PolicySource::Pushed);
        assert_eq!(client.policy.load().as_ref().unwrap().etag, "\"v2\"");
    }

    #[test]
    fn an_auto_detected_edge_id_is_never_empty() {
        // An empty id makes the heartbeat unreportable on the control-plane side, so the edge would
        // vanish from the fleet view with nothing anywhere saying why.
        assert!(!default_edge_id().trim().is_empty());
    }

    /// The heartbeat carries the served certificate: expiry and source always, and the ACME
    /// domains only when ACME is the source (a self-signed or file certificate names no managed
    /// record, so it must not advance one).
    #[tokio::test]
    async fn usage_report_carries_the_served_certificate() {
        use crate::certstore::{CertSource, CertStore};
        let dir = std::env::temp_dir().join(format!("eg-cp-cert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem").to_string_lossy().into_owned();
        let key = dir.join("key.pem").to_string_lossy().into_owned();
        crate::selfsigned::write_to(&["localhost".to_string()], 30, &cert, &key).unwrap();
        let domains = vec!["example.com".to_string()];

        for (source, want_domains) in [
            (CertSource::Acme, serde_json::json!(["example.com"])),
            // Empty is left off the wire entirely.
            (CertSource::SelfSigned, serde_json::Value::Null),
        ] {
            let (addr, stub) = spawn_stub().await;
            let c = client(addr);
            let store = CertStore::load(&cert, &key, source).unwrap();
            assert!(c.set_cert_store(Arc::clone(&store), domains.clone()));
            assert!(
                !c.set_cert_store(Arc::clone(&store), domains.clone()),
                "set once"
            );
            c.report_usage(&UsageDelta::default()).await.unwrap();
            let got = stub.last_usage.lock().unwrap().clone().unwrap();
            assert_eq!(got["cert_not_after"], store.info().not_after);
            assert_eq!(got["cert_source"], source.label());
            assert_eq!(got["cert_domains"], want_domains, "{source:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed report puts the usage back for the next one, and an idle period still reports
    /// (the report is also the heartbeat).
    #[tokio::test]
    async fn report_loop_retries_failed_usage_and_heartbeats_when_idle() {
        use std::sync::atomic::Ordering;
        let (addr, stub) = spawn_stub().await;
        stub.fail_usage.store(1, Ordering::SeqCst);
        let metrics = Arc::new(Metrics::new());
        metrics.add_usage_bytes(100, 250);
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(report_loop(
            client(addr),
            Arc::clone(&metrics),
            Duration::from_millis(20),
            rx,
        ));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while stub.usage_count.load(Ordering::SeqCst) < 2 {
            assert!(tokio::time::Instant::now() < deadline, "no reports arrived");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tx.send(true).unwrap();
        task.await.unwrap();

        assert!(
            stub.fail_usage.load(Ordering::SeqCst) < 0,
            "the 500 was served"
        );
        let all = stub.all_usage.lock().unwrap().clone();
        // The first accepted report re-ships what the refused one carried.
        assert_eq!(all[0]["ingress_bytes"], 100, "{all:?}");
        assert_eq!(all[0]["egress_bytes"], 250, "{all:?}");
        // The next is an idle period: nothing to bill, but it still arrives as a heartbeat.
        assert_eq!(all[1]["ingress_bytes"], 0, "{all:?}");
        assert_eq!(all[1]["edge_id"], all[0]["edge_id"]);
    }

    /// On shutdown the loop flushes what accumulated since the last tick, so billable usage is not
    /// lost with the process.
    #[tokio::test]
    async fn report_loop_flushes_pending_usage_on_shutdown() {
        let (addr, stub) = spawn_stub().await;
        let metrics = Arc::new(Metrics::new());
        metrics.add_usage_bytes(100, 250);
        let (tx, rx) = watch::channel(false);
        // An interval long enough that only the shutdown flush can report.
        let task = tokio::spawn(report_loop(
            client(addr),
            Arc::clone(&metrics),
            Duration::from_secs(3600),
            rx,
        ));
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("report_loop did not stop")
            .unwrap();
        let all = stub.all_usage.lock().unwrap().clone();
        assert_eq!(all.len(), 1, "exactly the final flush: {all:?}");
        assert_eq!(all[0]["ingress_bytes"], 100);
        assert_eq!(all[0]["egress_bytes"], 250);
    }

    #[tokio::test]
    async fn usage_report_posts_delta() {
        let (addr, stub) = spawn_stub().await;
        let c = client(addr);
        c.report_usage(&UsageDelta {
            requests: 3,
            ingress_bytes: 100,
            egress_bytes: 250,
            tokens_in: 1_200,
            tokens_out: 800,
            cost_micros: 5_000,
            blocked: 1,
            status_5xx: 2,
            ..Default::default()
        })
        .await
        .unwrap();
        let got = stub.last_usage.lock().unwrap().clone().unwrap();
        assert_eq!(got["requests"], 3);
        assert_eq!(got["tokens_in"], 1_200);
        assert_eq!(got["cost_micros"], 5_000);
        assert_eq!(got["ingress_bytes"], 100);
        assert_eq!(got["egress_bytes"], 250);
        assert_eq!(got["blocked"], 1);
        assert_eq!(got["status_5xx"], 2);
    }

    #[tokio::test]
    async fn quota_pull_returns_verdict() {
        let (addr, _) = spawn_stub().await;
        let c = client(addr);
        let (over, reset) = c.pull_quota().await.unwrap();
        assert!(over);
        assert_eq!(reset, 1_782_864_000);
    }

    #[tokio::test]
    async fn quota_loop_publishes_to_shared_state() {
        let (addr, _) = spawn_stub().await;
        let c = client(addr);
        let state = Arc::new(QuotaState::default());
        assert!(!state.blocked(), "starts permissive");

        let (tx, rx) = watch::channel(false);
        let st = state.clone();
        let handle =
            tokio::spawn(async move { quota_loop(c, st, Duration::from_millis(50), rx).await });

        // Give the loop one poll, then assert the verdict landed, and shut it down.
        for _ in 0..50 {
            if state.blocked() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            state.blocked(),
            "verdict from the control plane should publish"
        );
        assert_eq!(state.reset_epoch(), 1_782_864_000);
        let _ = tx.send(true);
        let _ = handle.await;
    }
}
