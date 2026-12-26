//! DNS-01 record publishing for ACME (`tls.acme.challenge = "dns-01"`).
//!
//! The CA proves control of a name by looking up a TXT record at `_acme-challenge.<name>`. This
//! module puts that record in the zone before the challenge is answered and takes it out again
//! afterwards, through a provider's API. It is the only way to get a wildcard certificate, and the
//! way to certify hosts the CA cannot reach on :80.
//!
//! Providers:
//! * **Cloudflare** — `POST`/`DELETE /zones/{zone_id}/dns_records` with a scoped API token
//!   (`Zone.DNS:Edit` on that one zone). The token is read from an environment variable, never
//!   from the config file, and never appears in a log line or an error.
//! * **Route 53** — `ListResourceRecordSets` and `ChangeResourceRecordSets` on the hosted zone,
//!   signed with AWS Signature Version 4 ([`sigv4`]) with credentials found as the AWS SDKs find
//!   them ([`aws_credentials`]: the `AWS_*` keys, an EKS service account's role, or the container
//!   endpoint), then `GetChange` until Route 53 reports the change `INSYNC` on its authoritative
//!   servers. A wildcard and its base name (`*.example.com`, `example.com`) are proven at the same
//!   name with two values, and a Route 53 record set holds every value of a name, so each change
//!   reads the set first and writes it back with this value added or taken out: another edge's
//!   values stay.
//! * **challtestsrv** — Pebble's test DNS server, so DNS-01 issuance is proven in CI against a real
//!   (test) CA. Not for production.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::config::AcmeDnsCfg;

/// Cloudflare's API, when `api_base` is empty.
pub const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
/// Route 53's API, when `api_base` is empty. Global, signed for `us-east-1`.
pub const ROUTE53_API: &str = "https://route53.amazonaws.com";

/// The name the CA looks up for `domain`: `_acme-challenge.<domain>`. A wildcard is validated at its
/// base name (`*.example.com` → `_acme-challenge.example.com`), as RFC 8555 §8.4 specifies.
pub fn challenge_record_name(domain: &str) -> String {
    let base = domain.trim().trim_end_matches('.');
    let base = base.strip_prefix("*.").unwrap_or(base);
    format!("_acme-challenge.{}", base.to_ascii_lowercase())
}

/// A provider that can publish and remove TXT records.
pub enum DnsProvider {
    Cloudflare {
        http: reqwest::Client,
        base: String,
        zone_id: String,
        token: String,
    },
    ChallTestSrv {
        http: reqwest::Client,
        url: String,
    },
    /// Boxed: its credentials and lock make it several times the size of the others.
    Route53(Box<Route53>),
}

/// The Route 53 provider: its client, where it calls, and how it signs. A record set holds every
/// value of its name and is written whole, and other edges with the same domains may be writing
/// the same name: each change reads the set from Route 53 and writes it back with this edge's value
/// added or taken out, never the set as this edge last left it.
pub struct Route53 {
    http: reqwest::Client,
    base: reqwest::Url,
    zone_id: String,
    creds: aws_credentials::Provider,
    /// Held across each read and write, so this edge's own changes never interleave.
    lock: tokio::sync::Mutex<()>,
    /// How often, and for how long, `GetChange` is asked whether a change is `INSYNC`.
    sync_every: Duration,
    sync_for: Duration,
}

// Hand-written so the API token can never reach a log through `{:?}`.
impl std::fmt::Debug for DnsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsProvider::Cloudflare { base, zone_id, .. } => f
                .debug_struct("Cloudflare")
                .field("base", base)
                .field("zone_id", zone_id)
                .field("token", &"<redacted>")
                .finish(),
            DnsProvider::ChallTestSrv { url, .. } => {
                f.debug_struct("ChallTestSrv").field("url", url).finish()
            }
            DnsProvider::Route53(r) => f
                .debug_struct("Route53")
                .field("base", &r.base.as_str())
                .field("zone_id", &r.zone_id)
                .field("credentials", &"<redacted>")
                .finish(),
        }
    }
}

/// A record this order published, so it can be removed afterwards.
#[derive(Debug, Clone)]
pub struct TxtRecord {
    pub name: String,
    /// The value published.
    pub value: String,
    /// The provider's record id, where removal needs one (Cloudflare).
    pub id: Option<String>,
}

#[derive(Deserialize)]
struct CfResponse {
    success: bool,
    #[serde(default)]
    errors: Vec<CfError>,
    #[serde(default)]
    result: Option<CfRecord>,
}

#[derive(Deserialize)]
struct CfError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct CfRecord {
    id: String,
}

fn cf_errors(errors: &[CfError]) -> String {
    errors
        .iter()
        .map(|e| format!("{} ({})", e.message, e.code))
        .collect::<Vec<_>>()
        .join("; ")
}

impl DnsProvider {
    /// Build the provider `cfg` names. Fails, naming what is missing, when it cannot work: no
    /// provider, no zone, or the token's environment variable unset.
    pub fn from_cfg(cfg: &AcmeDnsCfg) -> Result<Self> {
        let api = cfg.api_url();
        let (http, _) = crate::outbound::builder(&cfg.outbound, "tls.acme.dns", api)?;
        let http = http
            .timeout(Duration::from_secs(30))
            .build()
            .context("building the DNS provider's HTTP client")?;
        match cfg.provider.as_str() {
            "cloudflare" => {
                anyhow::ensure!(
                    !cfg.zone_id.trim().is_empty(),
                    "tls.acme.dns.zone_id is required for the cloudflare provider"
                );
                let token = std::env::var(&cfg.api_token_env)
                    .ok()
                    .filter(|t| !t.trim().is_empty())
                    .with_context(|| {
                        format!(
                            "the cloudflare DNS provider needs an API token in ${} (Zone.DNS:Edit on the zone)",
                            cfg.api_token_env
                        )
                    })?;
                Ok(DnsProvider::Cloudflare {
                    http,
                    base: api.trim_end_matches('/').to_string(),
                    zone_id: cfg.zone_id.trim().to_string(),
                    token,
                })
            }
            "challtestsrv" => {
                anyhow::ensure!(
                    !cfg.url.trim().is_empty(),
                    "tls.acme.dns.url is required for the challtestsrv provider"
                );
                Ok(DnsProvider::ChallTestSrv {
                    http,
                    url: cfg.url.trim_end_matches('/').to_string(),
                })
            }
            "route53" => {
                let zone_id = cfg.zone_id.trim();
                let zone_id = zone_id.strip_prefix("/hostedzone/").unwrap_or(zone_id);
                anyhow::ensure!(
                    !zone_id.is_empty(),
                    "tls.acme.dns.zone_id is required for the route53 provider: the hosted zone ID"
                );
                anyhow::ensure!(
                    zone_id.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "tls.acme.dns.zone_id {zone_id:?} is not a Route 53 hosted zone ID \
                     (Z0123456789ABCDEFGHIJ)"
                );
                Ok(DnsProvider::Route53(Box::new(Route53::new(
                    http,
                    api,
                    zone_id,
                    aws_credentials::Source::from_env()?,
                )?)))
            }
            "" => bail!("tls.acme.challenge = \"dns-01\" needs tls.acme.dns.provider"),
            other => bail!(
                "unknown tls.acme.dns.provider {other:?} (expected \"cloudflare\", \"route53\" or \
                 \"challtestsrv\")"
            ),
        }
    }

    /// A Route 53 provider for `api`, signing with fixed keys rather than the environment's, for
    /// another module's tests: setting `AWS_*` there would race the tests that clear them.
    #[cfg(test)]
    pub(crate) fn route53_with_keys(api: &str, zone_id: &str) -> DnsProvider {
        let creds = aws_credentials::Source::Static(sigv4::Credentials {
            access_key_id: "AKIDSTANDIN".into(),
            secret_access_key: "stand-in-secret".into(),
            session_token: None,
        });
        let mut r = Route53::new(crate::tls::reqwest_client(), api, zone_id, creds).unwrap();
        r.sync_every = Duration::from_millis(10);
        DnsProvider::Route53(Box::new(r))
    }

    /// Where Route 53's credentials come from (`environment`, `web identity (IRSA)`, `container
    /// endpoint`), for the log; `None` for a provider with a token of its own.
    pub fn credentials_from(&self) -> Option<&'static str> {
        match self {
            DnsProvider::Route53(r) => Some(r.creds.source().label()),
            _ => None,
        }
    }

    /// Publish `value` as a TXT record at `name`.
    pub async fn publish(&self, name: &str, value: &str) -> Result<TxtRecord> {
        match self {
            DnsProvider::Cloudflare {
                http,
                base,
                zone_id,
                token,
            } => {
                let resp: CfResponse = http
                    .post(format!("{base}/zones/{zone_id}/dns_records"))
                    .bearer_auth(token)
                    .json(&serde_json::json!({
                        "type": "TXT",
                        "name": name,
                        "content": value,
                        "ttl": 60,
                    }))
                    .send()
                    .await
                    .context("calling the Cloudflare API")?
                    .json()
                    .await
                    .context("reading the Cloudflare API response")?;
                if !resp.success {
                    bail!(
                        "Cloudflare refused the TXT record for {name}: {}",
                        cf_errors(&resp.errors)
                    );
                }
                let id = resp.result.context("Cloudflare returned no record id")?.id;
                Ok(TxtRecord {
                    name: name.to_string(),
                    value: value.to_string(),
                    id: Some(id),
                })
            }
            DnsProvider::ChallTestSrv { http, url } => {
                http.post(format!("{url}/set-txt"))
                    .json(&serde_json::json!({ "host": format!("{name}."), "value": value }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .context("setting the TXT record on challtestsrv")?;
                Ok(TxtRecord {
                    name: name.to_string(),
                    value: value.to_string(),
                    id: None,
                })
            }
            DnsProvider::Route53(r) => r.publish(name, value).await,
        }
    }

    /// Remove a record [`publish`](Self::publish) created.
    pub async fn remove(&self, record: &TxtRecord) -> Result<()> {
        match self {
            DnsProvider::Cloudflare {
                http,
                base,
                zone_id,
                token,
            } => {
                let id = record.id.as_deref().context("no record id to delete")?;
                let resp: CfResponse = http
                    .delete(format!("{base}/zones/{zone_id}/dns_records/{id}"))
                    .bearer_auth(token)
                    .send()
                    .await
                    .context("calling the Cloudflare API")?
                    .json()
                    .await
                    .context("reading the Cloudflare API response")?;
                if !resp.success {
                    bail!(
                        "Cloudflare did not delete the TXT record for {}: {}",
                        record.name,
                        cf_errors(&resp.errors)
                    );
                }
                Ok(())
            }
            DnsProvider::ChallTestSrv { http, url } => {
                http.post(format!("{url}/clear-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name) }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .context("clearing the TXT record on challtestsrv")?;
                Ok(())
            }
            DnsProvider::Route53(r) => r.remove(record).await,
        }
    }
}

impl Route53 {
    /// A provider calling `api` for the hosted zone `zone_id`, signing with credentials from
    /// `creds`.
    fn new(
        http: reqwest::Client,
        api: &str,
        zone_id: &str,
        creds: aws_credentials::Source,
    ) -> Result<Route53> {
        Ok(Route53 {
            base: reqwest::Url::parse(api.trim_end_matches('/'))
                .with_context(|| format!("tls.acme.dns.api_base {api:?}"))?,
            zone_id: zone_id.to_string(),
            creds: aws_credentials::Provider::new(creds, http.clone())?,
            http,
            lock: tokio::sync::Mutex::default(),
            sync_every: Duration::from_secs(5),
            sync_for: Duration::from_secs(180),
        })
    }

    /// Add `value` to the record set at `name` as Route 53 holds it now, and wait until its
    /// authoritative servers have it. Route 53 has no conditional write, so another edge writing
    /// the same name between the read and the write can still drop this value: it is read back once
    /// the change is in sync, and merged in again, up to [`MERGE_ATTEMPTS`] times.
    async fn publish(&self, name: &str, value: &str) -> Result<TxtRecord> {
        let _turn = self.lock.lock().await;
        for attempt in 1..=MERGE_ATTEMPTS {
            let mut values = self.current(name).await?.map(|s| s.0).unwrap_or_default();
            if values.iter().any(|v| v == value) {
                break;
            }
            values.push(value.to_string());
            let change = self.change("UPSERT", name, &values, RECORD_TTL).await?;
            self.wait_in_sync(&change).await?;
            let held = self.current(name).await?.map(|s| s.0).unwrap_or_default();
            if held.iter().any(|v| v == value) {
                break;
            }
            anyhow::ensure!(
                attempt < MERGE_ATTEMPTS,
                "the TXT record set {name} lost this edge's value {MERGE_ATTEMPTS} times: \
                 something else keeps rewriting it"
            );
            tracing::warn!(
                record = name,
                attempt,
                "another writer replaced the TXT record set; merging this edge's value in again"
            );
        }
        Ok(TxtRecord {
            name: name.to_string(),
            value: value.to_string(),
            id: None,
        })
    }

    /// Take `record`'s value out of its record set as Route 53 holds it now: the rest written
    /// back, or the set deleted when it was the last value. Route 53 deletes a record set only when
    /// told its exact values and TTL, which the read gives. Not waited on: nothing depends on its
    /// being gone. A value already gone (another writer replaced the set) is nothing to do.
    async fn remove(&self, record: &TxtRecord) -> Result<()> {
        let _turn = self.lock.lock().await;
        let Some((values, ttl)) = self.current(&record.name).await? else {
            return Ok(());
        };
        if !values.contains(&record.value) {
            return Ok(());
        }
        let rest: Vec<String> = values
            .iter()
            .filter(|v| **v != record.value)
            .cloned()
            .collect();
        if rest.is_empty() {
            self.change("DELETE", &record.name, &values, ttl).await?;
        } else {
            self.change("UPSERT", &record.name, &rest, ttl).await?;
        }
        Ok(())
    }

    /// `ListResourceRecordSets` from `(name, TXT)`: the TXT record set at `name`, its values and
    /// TTL, or `None`. The listing starts at the name given and goes on to the next names, so the
    /// set returned is this one only when its name and type say so.
    async fn current(&self, name: &str) -> Result<Option<(Vec<String>, u64)>> {
        let fqdn = format!("{name}.");
        // Sorted by key and URI-encoded, as Signature Version 4 signs it.
        let query = format!("maxitems=1&name={}&type=TXT", uri_encode(&fqdn));
        let path = format!("/2013-04-01/hostedzone/{}/rrset", self.zone_id);
        let reply = self
            .call_query(reqwest::Method::GET, &path, &query, None)
            .await
            .with_context(|| format!("reading the TXT record set {name}"))?;
        let Some(set) = xml_text(&reply, "ResourceRecordSet") else {
            return Ok(None);
        };
        let same_name = xml_text(set, "Name").is_some_and(|n| n.eq_ignore_ascii_case(&fqdn));
        if !same_name || xml_text(set, "Type") != Some("TXT") {
            return Ok(None);
        }
        let values = xml_all(set, "Value")
            .into_iter()
            .map(|v| xml_unescape(v).trim_matches('"').to_string())
            .collect();
        let ttl = xml_text(set, "TTL")
            .and_then(|t| t.parse().ok())
            .unwrap_or(RECORD_TTL);
        Ok(Some((values, ttl)))
    }

    /// `ChangeResourceRecordSets`: `action` the TXT record set at `name` holding `values`. Returns
    /// the change's id.
    async fn change(
        &self,
        action: &str,
        name: &str,
        values: &[String],
        ttl: u64,
    ) -> Result<String> {
        let records: String = values
            .iter()
            .map(|v| {
                format!(
                    "<ResourceRecord><Value>\"{}\"</Value></ResourceRecord>",
                    xml_escape(v)
                )
            })
            .collect();
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">\
             <ChangeBatch><Comment>ACME DNS-01</Comment><Changes><Change>\
             <Action>{action}</Action><ResourceRecordSet><Name>{}.</Name><Type>TXT</Type>\
             <TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>\
             </Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
            xml_escape(name)
        );
        let path = format!("/2013-04-01/hostedzone/{}/rrset/", self.zone_id);
        let reply = self
            .call(reqwest::Method::POST, &path, Some(body))
            .await
            .with_context(|| format!("{action} of the TXT record set {name}"))?;
        let id = xml_text(&reply, "Id").context("Route 53 returned no change id")?;
        let id = id.strip_prefix("/change/").unwrap_or(id);
        anyhow::ensure!(
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()),
            "Route 53 returned a change id that is not one: {id:?}"
        );
        Ok(id.to_string())
    }

    /// `GetChange` until the change is `INSYNC`: on every Route 53 authoritative server.
    async fn wait_in_sync(&self, change: &str) -> Result<()> {
        let started = std::time::Instant::now();
        loop {
            let reply = self
                .call(
                    reqwest::Method::GET,
                    &format!("/2013-04-01/change/{change}"),
                    None,
                )
                .await
                .context("asking Route 53 whether the change is in sync")?;
            match xml_text(&reply, "Status") {
                Some("INSYNC") => return Ok(()),
                Some(_) if started.elapsed() < self.sync_for => {}
                status => bail!(
                    "Route 53 change {change} is still {} after {:?}",
                    status.unwrap_or("of unknown status"),
                    self.sync_for
                ),
            }
            tokio::time::sleep(self.sync_every).await;
        }
    }

    /// One signed request. Fails with Route 53's error code and message, never the credentials.
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<String>,
    ) -> Result<String> {
        self.call_query(method, path, "", body).await
    }

    /// [`Route53::call`] with a query string, already canonical (sorted, URI-encoded).
    async fn call_query(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &str,
        body: Option<String>,
    ) -> Result<String> {
        let mut url = self.base.clone();
        url.set_path(&format!("{}{path}", self.base.path().trim_end_matches('/')));
        url.set_query((!query.is_empty()).then_some(query));
        let host = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        let body = body.unwrap_or_default();
        let mut headers = vec![("host".to_string(), host)];
        if !body.is_empty() {
            headers.push(("content-type".to_string(), "text/xml".to_string()));
        }
        let creds = self.creds.get().await?;
        let signed = sigv4::sign(
            &creds,
            &sigv4::Request {
                method: method.as_str(),
                path: url.path(),
                query,
                headers: &headers,
                payload: body.as_bytes(),
            },
            "us-east-1",
            "route53",
            time::OffsetDateTime::now_utc(),
        );
        let mut req = self.http.request(method, url);
        for (name, value) in headers.iter().chain(&signed) {
            if name != "host" {
                req = req.header(name.as_str(), value.as_str());
            }
        }
        let resp = req
            .body(body)
            .send()
            .await
            .context("calling the Route 53 API")?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .context("reading the Route 53 API response")?;
        if !status.is_success() {
            let code = xml_text(&text, "Code").unwrap_or("");
            let messages = xml_all(&text, "Message").join("; ");
            let mut why = format!("{code}: {messages}");
            if why == ": " {
                why = status.to_string();
            }
            why.truncate(500);
            bail!(
                "Route 53 refused the request ({status}): {}",
                xml_unescape(&why)
            );
        }
        Ok(text)
    }
}

/// The TTL of the records this edge writes: short, since they live for one order.
const RECORD_TTL: u64 = 60;

/// How many times a value another writer dropped is merged in again before giving up.
const MERGE_ATTEMPTS: u32 = 3;

/// RFC 3986 percent-encoding, as Signature Version 4 wants a query value: everything but the
/// unreserved characters.
fn uri_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Escape text for an XML element.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The text of the first `<tag>` element: Route 53's replies are small and flat enough that this
/// is all the XML reading they need.
fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    xml_all(xml, tag).into_iter().next()
}

fn xml_all<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else {
            break;
        };
        out.push(after[..end].trim());
        rest = &after[end + close.len()..];
    }
    out
}

/// AWS Signature Version 4, for the one AWS API this edge calls (Route 53): a canonical request,
/// the string to sign, a key derived from the secret for the day, region and service, and the
/// `Authorization` header that carries the result.
pub mod sigv4 {
    use aws_lc_rs::{digest, hmac};

    /// An access key, its secret, and for temporary credentials their session token.
    #[derive(Clone)]
    pub struct Credentials {
        pub access_key_id: String,
        pub secret_access_key: String,
        pub session_token: Option<String>,
    }

    // Hand-written so the secret and the session token can never reach a log through `{:?}`.
    impl std::fmt::Debug for Credentials {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Credentials")
                .field("access_key_id", &self.access_key_id)
                .finish_non_exhaustive()
        }
    }

    /// What is signed of a request. `path` is already URI-encoded and `query` canonical (sorted,
    /// encoded); `headers` are the ones to sign, `host` among them, names in lowercase.
    pub struct Request<'a> {
        pub method: &'a str,
        pub path: &'a str,
        pub query: &'a str,
        pub headers: &'a [(String, String)],
        pub payload: &'a [u8],
    }

    /// The headers to add to `req`, signed for `region` and `service` at `now`: `x-amz-date`,
    /// `x-amz-security-token` with a session token, and `authorization`.
    pub fn sign(
        creds: &Credentials,
        req: &Request<'_>,
        region: &str,
        service: &str,
        now: time::OffsetDateTime,
    ) -> Vec<(String, String)> {
        let date = format!(
            "{:04}{:02}{:02}",
            now.year(),
            u8::from(now.month()),
            now.day()
        );
        let amz_date = format!(
            "{date}T{:02}{:02}{:02}Z",
            now.hour(),
            now.minute(),
            now.second()
        );
        let mut added = vec![("x-amz-date".to_string(), amz_date.clone())];
        if let Some(token) = &creds.session_token {
            added.push(("x-amz-security-token".to_string(), token.clone()));
        }
        let mut headers: Vec<(String, String)> = req
            .headers
            .iter()
            .chain(&added)
            .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        headers.sort();
        let canonical_headers: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
        let signed_headers = headers
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let canonical_request = format!(
            "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
            req.method,
            req.path,
            req.query,
            hex(digest::digest(&digest::SHA256, req.payload).as_ref())
        );
        let scope = format!("{date}/{region}/{service}/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex(digest::digest(&digest::SHA256, canonical_request.as_bytes()).as_ref())
        );
        let key = signing_key(&creds.secret_access_key, &date, region, service);
        let signature = hex(hmac::sign(&key, string_to_sign.as_bytes()).as_ref());
        added.push((
            "authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, \
                 Signature={signature}",
                creds.access_key_id
            ),
        ));
        added
    }

    fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> hmac::Key {
        let step = |key: &[u8], data: &str| {
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
        };
        let k_date = step(format!("AWS4{secret}").as_bytes(), date);
        let k_region = step(k_date.as_ref(), region);
        let k_service = step(k_region.as_ref(), service);
        let k_signing = step(k_service.as_ref(), "aws4_request");
        hmac::Key::new(hmac::HMAC_SHA256, k_signing.as_ref())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Where the Route 53 provider's credentials come from: the places the AWS SDKs look, in their
/// order, as far as an edge in a container needs them. The secret parts never reach a log, an error
/// or `Debug`.
///
/// 1. **The environment**: `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with
///    `AWS_SESSION_TOKEN` for temporary keys.
/// 2. **A web identity**: `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`, which EKS sets for a
///    service account with a role (IRSA). The token, re-read each time (the kubelet rotates it),
///    is exchanged at STS (`AssumeRoleWithWebIdentity`, unsigned) for temporary credentials:
///    regional with `AWS_STS_REGIONAL_ENDPOINTS=regional` and `AWS_REGION`, as EKS sets them;
///    `AWS_ENDPOINT_URL_STS` overrides.
/// 3. **The container endpoint**: `AWS_CONTAINER_CREDENTIALS_FULL_URI` (EKS Pod Identity) or
///    `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (ECS), with the token in
///    `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` or `AWS_CONTAINER_AUTHORIZATION_TOKEN`. Plain HTTP
///    only to the loopback or the link-local addresses the platforms use, so the token cannot be
///    sent elsewhere.
///
/// Temporary credentials are kept until five minutes before they expire. Not here: an EC2
/// instance profile (IMDS), `AWS_PROFILE` and the shared credentials file.
pub mod aws_credentials {
    use std::time::Duration;

    use anyhow::{bail, Context, Result};
    use serde::Deserialize;

    use super::sigv4::Credentials;

    /// What to ask for credentials, found by [`Source::from_env`].
    pub enum Source {
        Static(Credentials),
        WebIdentity {
            role_arn: String,
            token_file: String,
            session_name: String,
            sts: String,
        },
        Container {
            url: String,
            token: Option<ContainerToken>,
        },
    }

    /// The container endpoint's authorization token: a file (re-read each time) or a value.
    pub enum ContainerToken {
        File(String),
        Value(String),
    }

    impl std::fmt::Debug for Source {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Source::Static(c) => f
                    .debug_struct("Static")
                    .field("access_key_id", &c.access_key_id)
                    .finish_non_exhaustive(),
                Source::WebIdentity { role_arn, sts, .. } => f
                    .debug_struct("WebIdentity")
                    .field("role_arn", role_arn)
                    .field("sts", sts)
                    .finish_non_exhaustive(),
                Source::Container { url, .. } => f
                    .debug_struct("Container")
                    .field("url", url)
                    .finish_non_exhaustive(),
            }
        }
    }

    /// The hosts a plain-HTTP container endpoint may be, besides the loopback: ECS's and EKS Pod
    /// Identity's (IPv4 and IPv6).
    const CONTAINER_HOSTS: [&str; 3] = ["169.254.170.2", "169.254.170.23", "[fd00:ec2::23]"];

    impl Source {
        /// From this process's environment.
        pub fn from_env() -> Result<Source> {
            Source::from_lookup(|name| std::env::var(name).ok())
        }

        /// From the variables `var` returns: the environment, or a test's map.
        pub fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Source> {
            let var = |name: &str| var(name).filter(|v| !v.trim().is_empty());
            if let Some(access_key_id) = var("AWS_ACCESS_KEY_ID") {
                return Ok(Source::Static(Credentials {
                    access_key_id,
                    secret_access_key: var("AWS_SECRET_ACCESS_KEY").context(
                        "$AWS_ACCESS_KEY_ID is set but $AWS_SECRET_ACCESS_KEY is not: the route53 \
                         DNS provider needs both",
                    )?,
                    session_token: var("AWS_SESSION_TOKEN"),
                }));
            }
            if let (Some(role_arn), Some(token_file)) =
                (var("AWS_ROLE_ARN"), var("AWS_WEB_IDENTITY_TOKEN_FILE"))
            {
                std::fs::metadata(&token_file).with_context(|| {
                    format!(
                        "$AWS_WEB_IDENTITY_TOKEN_FILE is {token_file:?}, which cannot be read: the \
                         service account's projected token"
                    )
                })?;
                let regional = var("AWS_STS_REGIONAL_ENDPOINTS").as_deref() == Some("regional");
                let region = var("AWS_REGION").or_else(|| var("AWS_DEFAULT_REGION"));
                let sts = match (var("AWS_ENDPOINT_URL_STS"), region) {
                    (Some(url), _) => url,
                    (None, Some(region)) if regional => {
                        format!("https://sts.{region}.amazonaws.com")
                    }
                    _ => "https://sts.amazonaws.com".to_string(),
                };
                return Ok(Source::WebIdentity {
                    role_arn,
                    token_file,
                    session_name: var("AWS_ROLE_SESSION_NAME")
                        .unwrap_or_else(|| "eggrd-acme-dns01".to_string()),
                    sts,
                });
            }
            let url = var("AWS_CONTAINER_CREDENTIALS_FULL_URI").or_else(|| {
                var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
                    .map(|path| format!("http://169.254.170.2{path}"))
            });
            if let Some(url) = url {
                let parsed = reqwest::Url::parse(&url).with_context(|| {
                    format!("the container credentials endpoint {url:?} is not a URL")
                })?;
                let host = parsed.host_str().unwrap_or_default();
                let local = host == "localhost"
                    || host
                        .trim_matches(|c| c == '[' || c == ']')
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
                    || CONTAINER_HOSTS.contains(&host);
                anyhow::ensure!(
                    parsed.scheme() == "https" || (parsed.scheme() == "http" && local),
                    "the container credentials endpoint {url:?} is plain HTTP to a host that is \
                     not the loopback or the platform's own ({}): its token would cross the \
                     network in the clear",
                    CONTAINER_HOSTS.join(", ")
                );
                let token = var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
                    .map(ContainerToken::File)
                    .or_else(|| {
                        var("AWS_CONTAINER_AUTHORIZATION_TOKEN").map(ContainerToken::Value)
                    });
                return Ok(Source::Container { url, token });
            }
            bail!(
                "the route53 DNS provider found no AWS credentials: set $AWS_ACCESS_KEY_ID and \
                 $AWS_SECRET_ACCESS_KEY (and $AWS_SESSION_TOKEN with temporary ones), give the pod \
                 a service account with a role (IRSA: $AWS_ROLE_ARN and \
                 $AWS_WEB_IDENTITY_TOKEN_FILE) or an EKS Pod Identity association, or run it as \
                 an ECS task with a role. The role needs route53:ChangeResourceRecordSets and \
                 route53:ListResourceRecordSets on the hosted zone, and route53:GetChange"
            )
        }

        /// Where the credentials come from, for the log.
        pub fn label(&self) -> &'static str {
            match self {
                Source::Static(_) => "environment",
                Source::WebIdentity { .. } => "web identity (IRSA)",
                Source::Container { .. } => "container endpoint",
            }
        }
    }

    /// Credentials from a [`Source`], fetched when first needed and kept until five minutes
    /// before they expire.
    pub struct Provider {
        source: Source,
        /// The client STS is called with: `[tls.acme.dns]`'s, its proxy and CA included.
        http: reqwest::Client,
        /// The container endpoint's: on the pod's own network, never through a proxy.
        local: reqwest::Client,
        cached: tokio::sync::Mutex<Option<(Credentials, time::OffsetDateTime)>>,
    }

    /// How long before they expire temporary credentials are replaced.
    const REFRESH_BEFORE: time::Duration = time::Duration::minutes(5);

    impl Provider {
        pub fn new(source: Source, http: reqwest::Client) -> Result<Provider> {
            // No redirects: one to `http://` on the same host and port keeps the authorization
            // token, which would then cross the network in the clear. A redirect is an error.
            let local = crate::tls::reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .context("building the container credentials client")?;
            Ok(Provider {
                source,
                http,
                local,
                cached: tokio::sync::Mutex::default(),
            })
        }

        pub fn source(&self) -> &Source {
            &self.source
        }

        /// The credentials to sign with now.
        pub async fn get(&self) -> Result<Credentials> {
            if let Source::Static(c) = &self.source {
                return Ok(c.clone());
            }
            let mut cached = self.cached.lock().await;
            let now = time::OffsetDateTime::now_utc();
            if let Some((creds, expires)) = cached.as_ref() {
                if *expires - REFRESH_BEFORE > now {
                    return Ok(creds.clone());
                }
            }
            let (creds, expires) = match &self.source {
                Source::Static(_) => unreachable!("returned above"),
                Source::WebIdentity {
                    role_arn,
                    token_file,
                    session_name,
                    sts,
                } => self
                    .assume_role(role_arn, token_file, session_name, sts)
                    .await
                    .context("exchanging the web identity token at STS")?,
                Source::Container { url, token } => self
                    .container(url, token.as_ref())
                    .await
                    .context("asking the container credentials endpoint")?,
            };
            *cached = Some((creds.clone(), expires));
            Ok(creds)
        }

        async fn assume_role(
            &self,
            role_arn: &str,
            token_file: &str,
            session_name: &str,
            sts: &str,
        ) -> Result<(Credentials, time::OffsetDateTime)> {
            let token = std::fs::read_to_string(token_file)
                .with_context(|| format!("reading the web identity token {token_file:?}"))?;
            let resp = self
                .http
                .post(sts)
                .form(&[
                    ("Action", "AssumeRoleWithWebIdentity"),
                    ("Version", "2011-06-15"),
                    ("RoleArn", role_arn),
                    ("RoleSessionName", session_name),
                    ("WebIdentityToken", token.trim()),
                ])
                .send()
                .await
                .context("calling STS")?;
            let status = resp.status();
            let text = resp.text().await.context("reading the STS response")?;
            if !status.is_success() {
                let code = super::xml_text(&text, "Code").unwrap_or("");
                let mut message = super::xml_text(&text, "Message").unwrap_or("").to_string();
                message.truncate(300);
                bail!(
                    "STS refused AssumeRoleWithWebIdentity for {role_arn} ({status}): {code}: {}",
                    super::xml_unescape(&message)
                );
            }
            let field = |tag: &str| {
                super::xml_text(&text, tag)
                    .map(super::xml_unescape)
                    .with_context(|| format!("the STS response has no {tag}"))
            };
            let creds = Credentials {
                access_key_id: field("AccessKeyId")?,
                secret_access_key: field("SecretAccessKey")?,
                session_token: Some(field("SessionToken")?),
            };
            Ok((creds, expiry(super::xml_text(&text, "Expiration"))))
        }

        async fn container(
            &self,
            url: &str,
            token: Option<&ContainerToken>,
        ) -> Result<(Credentials, time::OffsetDateTime)> {
            #[derive(Deserialize)]
            #[serde(rename_all = "PascalCase")]
            struct Reply {
                access_key_id: String,
                secret_access_key: String,
                token: Option<String>,
                expiration: Option<String>,
            }
            let mut req = self.local.get(url);
            match token {
                Some(ContainerToken::File(path)) => {
                    let value = std::fs::read_to_string(path).with_context(|| {
                        format!("reading the container authorization token {path:?}")
                    })?;
                    req = req.header("authorization", value.trim());
                }
                Some(ContainerToken::Value(value)) => {
                    req = req.header("authorization", value.trim());
                }
                None => {}
            }
            let resp = req.send().await.context("calling the endpoint")?;
            let status = resp.status();
            anyhow::ensure!(status.is_success(), "the endpoint answered {status}");
            let reply: Reply = resp.json().await.context("reading the endpoint's answer")?;
            Ok((
                Credentials {
                    access_key_id: reply.access_key_id,
                    secret_access_key: reply.secret_access_key,
                    session_token: reply.token,
                },
                expiry(reply.expiration.as_deref()),
            ))
        }
    }

    /// When credentials expire: `2026-11-12T10:00:00Z`, fractions of a second allowed. Unreadable
    /// or absent: in 15 minutes, so they are asked for again soon rather than kept past their end.
    fn expiry(text: Option<&str>) -> time::OffsetDateTime {
        text.and_then(parse_utc)
            .unwrap_or_else(|| time::OffsetDateTime::now_utc() + time::Duration::minutes(15))
    }

    /// `YYYY-MM-DDTHH:MM:SS[.fff]Z`.
    pub(crate) fn parse_utc(text: &str) -> Option<time::OffsetDateTime> {
        let t = text.trim().strip_suffix('Z')?;
        let t = t.split('.').next()?;
        let (date, clock) = t.split_once('T')?;
        let mut d = date.split('-').map(str::parse::<u32>);
        let (year, month, day) = (d.next()?.ok()?, d.next()?.ok()?, d.next()?.ok()?);
        let mut c = clock.split(':').map(str::parse::<u8>);
        let (h, m, s) = (c.next()?.ok()?, c.next()?.ok()?, c.next()?.ok()?);
        let date = time::Date::from_calendar_date(
            i32::try_from(year).ok()?,
            u8::try_from(month).ok()?.try_into().ok()?,
            u8::try_from(day).ok()?,
        )
        .ok()?;
        Some(date.with_hms(h, m, s).ok()?.assume_utc())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use axum::{
        body::Bytes,
        extract::State,
        http::{HeaderMap, Method, Uri},
        routing::any,
        Json, Router,
    };

    /// Every request a stub received: (method, path, authorization header, JSON body).
    type Seen = Arc<Mutex<Vec<(String, String, String, serde_json::Value)>>>;

    async fn stub(reply: serde_json::Value) -> (SocketAddr, Seen) {
        let seen: Seen = Arc::default();
        let app = Router::new()
            .fallback(any(
                |State((seen, reply)): State<(Seen, serde_json::Value)>,
                 method: Method,
                 uri: Uri,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                    seen.lock().unwrap().push((
                        method.to_string(),
                        uri.path().to_string(),
                        auth,
                        json,
                    ));
                    Json(reply)
                },
            ))
            .with_state((Arc::clone(&seen), reply));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, seen)
    }

    fn cloudflare(addr: SocketAddr, env: &str) -> AcmeDnsCfg {
        AcmeDnsCfg {
            provider: "cloudflare".into(),
            zone_id: "zone123".into(),
            api_token_env: env.into(),
            api_base: format!("http://{addr}/client/v4"),
            ..AcmeDnsCfg::default()
        }
    }

    #[test]
    fn the_record_name_is_the_base_name_for_a_wildcard() {
        assert_eq!(
            challenge_record_name("Shop.Example.com."),
            "_acme-challenge.shop.example.com"
        );
        assert_eq!(
            challenge_record_name("*.example.com"),
            "_acme-challenge.example.com"
        );
    }

    #[tokio::test]
    async fn cloudflare_creates_then_deletes_the_record_with_the_token() {
        let (addr, seen) = stub(serde_json::json!({
            "success": true, "errors": [], "result": { "id": "rec-1" }
        }))
        .await;
        std::env::set_var("EG_TEST_CF_TOKEN_OK", "s3cret-token");
        let p = DnsProvider::from_cfg(&cloudflare(addr, "EG_TEST_CF_TOKEN_OK")).unwrap();
        assert!(
            !format!("{p:?}").contains("s3cret"),
            "token must not reach Debug"
        );

        let rec = p
            .publish("_acme-challenge.example.com", "abc123")
            .await
            .unwrap();
        assert_eq!(rec.id.as_deref(), Some("rec-1"));
        p.remove(&rec).await.unwrap();

        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        let (m, path, auth, body) = &seen[0];
        assert_eq!(m, "POST");
        assert_eq!(path, "/client/v4/zones/zone123/dns_records");
        assert_eq!(auth, "Bearer s3cret-token");
        assert_eq!(body["type"], "TXT");
        assert_eq!(body["name"], "_acme-challenge.example.com");
        assert_eq!(body["content"], "abc123");
        let (m, path, auth, _) = &seen[1];
        assert_eq!(m, "DELETE");
        assert_eq!(path, "/client/v4/zones/zone123/dns_records/rec-1");
        assert_eq!(auth, "Bearer s3cret-token");
    }

    #[tokio::test]
    async fn a_cloudflare_refusal_is_an_error_that_does_not_carry_the_token() {
        let (addr, _) = stub(serde_json::json!({
            "success": false, "errors": [{ "code": 9109, "message": "Invalid access token" }]
        }))
        .await;
        std::env::set_var("EG_TEST_CF_TOKEN_BAD", "do-not-leak-me");
        let p = DnsProvider::from_cfg(&cloudflare(addr, "EG_TEST_CF_TOKEN_BAD")).unwrap();
        let err = format!(
            "{:#}",
            p.publish("_acme-challenge.x.com", "v").await.unwrap_err()
        );
        assert!(err.contains("Invalid access token (9109)"), "{err}");
        assert!(!err.contains("do-not-leak-me"), "{err}");
    }

    #[test]
    fn missing_configuration_is_named_not_guessed() {
        let mut cfg = AcmeDnsCfg {
            provider: "cloudflare".into(),
            zone_id: "z".into(),
            api_token_env: "EG_TEST_CF_TOKEN_UNSET_NEVER".into(),
            ..AcmeDnsCfg::default()
        };
        let err = format!("{:#}", DnsProvider::from_cfg(&cfg).unwrap_err());
        assert!(err.contains("$EG_TEST_CF_TOKEN_UNSET_NEVER"), "{err}");
        cfg.zone_id.clear();
        assert!(format!("{:#}", DnsProvider::from_cfg(&cfg).unwrap_err()).contains("zone_id"));
        cfg.provider = "route53".into();
        assert!(format!("{:#}", DnsProvider::from_cfg(&cfg).unwrap_err()).contains("route53"));
        cfg.provider.clear();
        assert!(format!("{:#}", DnsProvider::from_cfg(&cfg).unwrap_err()).contains("provider"));
    }

    /// The provider's API client takes `[tls.acme.dns]`'s CA, certificate and proxy, checked
    /// against the URL that provider calls.
    #[test]
    fn the_api_client_takes_the_outbound_settings() {
        std::env::set_var("EG_TEST_CF_TOKEN_OUTBOUND", "t");
        let mut cfg = AcmeDnsCfg {
            provider: "cloudflare".into(),
            zone_id: "z".into(),
            api_token_env: "EG_TEST_CF_TOKEN_OUTBOUND".into(),
            ..AcmeDnsCfg::default()
        };
        cfg.outbound.ca_path = "/no/such/ca.pem".into();
        let err = format!("{:#}", DnsProvider::from_cfg(&cfg).unwrap_err());
        assert!(err.contains("tls.acme.dns.ca_path"), "{err}");
        cfg.outbound.ca_path.clear();
        cfg.outbound.proxy = "socks5://egress:1080".into();
        let err = format!("{:#}", DnsProvider::from_cfg(&cfg).unwrap_err());
        assert!(err.contains("tls.acme.dns.proxy"), "{err}");

        let mut cfg = AcmeDnsCfg {
            provider: "challtestsrv".into(),
            url: "http://localhost:8055".into(),
            ..AcmeDnsCfg::default()
        };
        cfg.outbound.ca_path = "/etc/eggrd/ca.pem".into();
        let err = format!("{:#}", DnsProvider::from_cfg(&cfg).unwrap_err());
        assert!(
            err.contains("not https://"),
            "its own url, not api_base: {err}"
        );
    }

    #[tokio::test]
    async fn challtestsrv_sets_and_clears_the_fully_qualified_name() {
        let (addr, seen) = stub(serde_json::json!({})).await;
        let p = DnsProvider::from_cfg(&AcmeDnsCfg {
            provider: "challtestsrv".into(),
            url: format!("http://{addr}"),
            ..AcmeDnsCfg::default()
        })
        .unwrap();
        let rec = p
            .publish("_acme-challenge.edgeguard.test", "v1")
            .await
            .unwrap();
        p.remove(&rec).await.unwrap();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].1, "/set-txt");
        assert_eq!(seen[0].3["host"], "_acme-challenge.edgeguard.test.");
        assert_eq!(seen[0].3["value"], "v1");
        assert_eq!(seen[1].1, "/clear-txt");
        assert_eq!(seen[1].3["host"], "_acme-challenge.edgeguard.test.");
    }

    fn creds(token: Option<&str>) -> sigv4::Credentials {
        sigv4::Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: token.map(str::to_string),
        }
    }

    fn at(year: i32, month: u8, day: u8, h: u8, m: u8, sec: u8) -> time::OffsetDateTime {
        time::Date::from_calendar_date(year, month.try_into().unwrap(), day)
            .unwrap()
            .with_hms(h, m, sec)
            .unwrap()
            .assume_utc()
    }

    fn authorization(signed: &[(String, String)]) -> &str {
        &signed.iter().find(|(n, _)| n == "authorization").unwrap().1
    }

    /// The worked example of AWS's Signature Version 4 documentation (IAM `ListUsers`), and the
    /// `get-vanilla` case of its test suite: the same credentials, date and scope.
    #[test]
    fn sigv4_matches_the_published_examples() {
        let headers = [
            (
                "content-type".to_string(),
                "application/x-www-form-urlencoded; charset=utf-8".to_string(),
            ),
            ("host".to_string(), "iam.amazonaws.com".to_string()),
        ];
        let signed = sigv4::sign(
            &creds(None),
            &sigv4::Request {
                method: "GET",
                path: "/",
                query: "Action=ListUsers&Version=2010-05-08",
                headers: &headers,
                payload: b"",
            },
            "us-east-1",
            "iam",
            at(2015, 8, 30, 12, 36, 0),
        );
        assert_eq!(
            authorization(&signed),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
        assert!(signed.contains(&("x-amz-date".into(), "20150830T123600Z".into())));

        let host = [("host".to_string(), "example.amazonaws.com".to_string())];
        let signed = sigv4::sign(
            &creds(None),
            &sigv4::Request {
                method: "GET",
                path: "/",
                query: "",
                headers: &host,
                payload: b"",
            },
            "us-east-1",
            "service",
            at(2015, 8, 30, 12, 36, 0),
        );
        assert_eq!(
            authorization(&signed),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        // A session token is sent and signed.
        let signed = sigv4::sign(
            &creds(Some("tok")),
            &sigv4::Request {
                method: "GET",
                path: "/",
                query: "",
                headers: &host,
                payload: b"",
            },
            "us-east-1",
            "service",
            at(2015, 8, 30, 12, 36, 0),
        );
        assert!(signed.contains(&("x-amz-security-token".into(), "tok".into())));
        assert!(
            authorization(&signed).contains("SignedHeaders=host;x-amz-date;x-amz-security-token,")
        );
    }

    /// A Route 53 stand-in: every request it got (method, path, headers, body), checked against
    /// a signature recomputed from what arrived; `ChangeResourceRecordSets` answers `PENDING`, and
    /// `GetChange` answers `INSYNC` from its `in_sync_after`-th call on.
    /// Each request: method, path, headers, body.
    type Requests = Arc<Mutex<Vec<(String, String, HeaderMap, String)>>>;

    /// Each record set the stand-in holds: its name (with the trailing dot), values and TTL.
    type RecordSets = Arc<Mutex<BTreeMap<String, (Vec<String>, u64)>>>;

    #[derive(Clone, Default)]
    struct FakeRoute53 {
        seen: Requests,
        bad_signatures: Arc<Mutex<u32>>,
        /// `GetChange` calls.
        gets: Arc<Mutex<u32>>,
        in_sync_after: u32,
        refuse: bool,
        /// The record sets, as `ChangeResourceRecordSets` leaves them; shared by two providers
        /// standing for two edges.
        sets: RecordSets,
        /// After the first UPSERT, another writer replaces the set with these values.
        clobber_once: Arc<Mutex<Option<Vec<String>>>>,
    }

    async fn fake_route53(fake: FakeRoute53) -> SocketAddr {
        let app = Router::new()
            .fallback(any(
                |State(fake): State<FakeRoute53>,
                 method: Method,
                 uri: Uri,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let body = String::from_utf8(body.to_vec()).unwrap();
                    // Recompute the signature from what arrived: the host, path and body that were
                    // signed are the ones sent.
                    let h = |n: &str| headers.get(n).map(|v| v.to_str().unwrap().to_string());
                    let date = h("x-amz-date").unwrap_or_default();
                    let n = |r: std::ops::Range<usize>| date[r].parse::<u8>().unwrap();
                    let now = at(date[0..4].parse().unwrap(), n(4..6), n(6..8), n(9..11), n(11..13), n(13..15));
                    let mut signed_headers = vec![("host".to_string(), h("host").unwrap())];
                    if let Some(ct) = h("content-type") {
                        signed_headers.push(("content-type".to_string(), ct));
                    }
                    let expect = sigv4::sign(
                        &creds(h("x-amz-security-token").as_deref()),
                        &sigv4::Request {
                            method: method.as_str(),
                            path: uri.path(),
                            query: uri.query().unwrap_or(""),
                            headers: &signed_headers,
                            payload: body.as_bytes(),
                        },
                        "us-east-1",
                        "route53",
                        now,
                    );
                    if h("authorization").as_deref() != Some(authorization(&expect)) {
                        *fake.bad_signatures.lock().unwrap() += 1;
                    }
                    fake.seen.lock().unwrap().push((
                        method.to_string(),
                        uri.path().to_string(),
                        headers,
                        body.clone(),
                    ));
                    if fake.refuse {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            "<ErrorResponse><Error><Type>Sender</Type><Code>InvalidChangeBatch</Code>\
                             <Message>Tried to create a record set &lt;x&gt; that exists</Message>\
                             </Error></ErrorResponse>"
                                .to_string(),
                        );
                    }
                    let ok = axum::http::StatusCode::OK;
                    // ListResourceRecordSets from (name, TXT): that set if it is held, else none
                    // (the real one goes on to the next name; the provider checks it).
                    if method == Method::GET && uri.path().ends_with("/rrset") {
                        let query = uri.query().unwrap_or("");
                        let name = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("name="))
                            .unwrap_or("")
                            .to_string();
                        let sets = fake.sets.lock().unwrap();
                        let listed = sets.get(&name).map_or(String::new(), |(values, ttl)| {
                            let records: String = values
                                .iter()
                                .map(|v| format!("<ResourceRecord><Value>\"{v}\"</Value></ResourceRecord>"))
                                .collect();
                            format!(
                                "<ResourceRecordSet><Name>{name}</Name><Type>TXT</Type><TTL>{ttl}</TTL>\
                                 <ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>"
                            )
                        });
                        return (
                            ok,
                            format!("<ListResourceRecordSetsResponse><ResourceRecordSets>{listed}</ResourceRecordSets>\
                                     <IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>"),
                        );
                    }
                    if method == Method::GET {
                        let mut gets = fake.gets.lock().unwrap();
                        *gets += 1;
                        let status = if *gets >= fake.in_sync_after { "INSYNC" } else { "PENDING" };
                        return (
                            ok,
                            format!("<GetChangeResponse><ChangeInfo><Id>/change/C2</Id><Status>{status}</Status></ChangeInfo></GetChangeResponse>"),
                        );
                    }
                    // ChangeResourceRecordSets, applied as Route 53 does: an UPSERT replaces the
                    // set, a DELETE must name its exact values and TTL.
                    let action = xml_text(&body, "Action").unwrap_or("").to_string();
                    let name = xml_text(&body, "Name").unwrap_or("").to_string();
                    let ttl: u64 = xml_text(&body, "TTL").and_then(|t| t.parse().ok()).unwrap_or(0);
                    let values: Vec<String> = xml_all(&body, "Value")
                        .into_iter()
                        .map(|v| v.trim_matches('"').to_string())
                        .collect();
                    {
                        let mut sets = fake.sets.lock().unwrap();
                        if action == "DELETE" {
                            if sets.get(&name) != Some(&(values.clone(), ttl)) {
                                return (
                                    axum::http::StatusCode::BAD_REQUEST,
                                    "<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>Tried to \
                                     delete resource record set but it was not found</Message></Error></ErrorResponse>"
                                        .to_string(),
                                );
                            }
                            sets.remove(&name);
                        } else {
                            sets.insert(name.clone(), (values, ttl));
                            if let Some(other) = fake.clobber_once.lock().unwrap().take() {
                                sets.insert(name, (other, ttl));
                            }
                        }
                    }
                    (
                        axum::http::StatusCode::OK,
                        "<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C2682N5HXP0BZ4</Id>\
                         <Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>"
                            .to_string(),
                    )
                },
            ))
            .with_state(fake);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    fn route53(addr: SocketAddr, token: Option<&str>) -> DnsProvider {
        let mut r = Route53::new(
            crate::tls::reqwest_client(),
            &format!("http://{addr}"),
            "Z0123456789ABC",
            aws_credentials::Source::Static(creds(token)),
        )
        .unwrap();
        r.sync_every = Duration::from_millis(10);
        r.sync_for = Duration::from_millis(500);
        DnsProvider::Route53(Box::new(r))
    }

    /// The values in a `ChangeResourceRecordSets` body, and its action.
    fn change_of(body: &str) -> (String, Vec<String>) {
        let action = xml_text(body, "Action").unwrap().to_string();
        let values = xml_all(body, "Value")
            .into_iter()
            .map(|v| v.trim_matches('"').to_string())
            .collect();
        (action, values)
    }

    #[tokio::test]
    async fn route53_keeps_every_value_of_a_name_and_waits_until_in_sync() {
        let fake = FakeRoute53 {
            in_sync_after: 3,
            ..Default::default()
        };
        let addr = fake_route53(fake.clone()).await;
        let p = route53(addr, Some("session-tok"));
        assert!(
            !format!("{p:?}").contains("EXAMPLEKEY"),
            "the secret must not reach Debug"
        );

        // A wildcard and its base name: two values at one name, both kept.
        let name = "_acme-challenge.example.com";
        let first = p.publish(name, "wild-value").await.unwrap();
        assert_eq!(*fake.gets.lock().unwrap(), 3, "asked until INSYNC");
        let second = p.publish(name, "apex-value").await.unwrap();
        // Out again: the rest written back, then the set deleted with its exact last values.
        p.remove(&first).await.unwrap();
        p.remove(&second).await.unwrap();

        let seen = fake.seen.lock().unwrap().clone();
        let changes: Vec<(String, Vec<String>)> = seen
            .iter()
            .filter(|(m, ..)| m == "POST")
            .map(|(_, path, headers, body)| {
                assert_eq!(path, "/2013-04-01/hostedzone/Z0123456789ABC/rrset/");
                assert_eq!(headers["content-type"], "text/xml");
                assert_eq!(headers["x-amz-security-token"], "session-tok");
                let auth = headers["authorization"].to_str().unwrap();
                assert!(
                    auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
                        && auth.contains("/us-east-1/route53/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, Signature="),
                    "{auth}"
                );
                assert!(body.contains("<Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>60</TTL>"), "{body}");
                change_of(body)
            })
            .collect();
        let v = |vs: &[&str]| vs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            changes,
            [
                ("UPSERT".to_string(), v(&["wild-value"])),
                ("UPSERT".to_string(), v(&["wild-value", "apex-value"])),
                ("UPSERT".to_string(), v(&["apex-value"])),
                ("DELETE".to_string(), v(&["apex-value"])),
            ]
        );
        // Every GET is a read of the set or a GetChange for the change just made.
        assert!(seen
            .iter()
            .filter(|(m, ..)| m == "GET")
            .all(|(_, path, ..)| {
                path == "/2013-04-01/change/C2682N5HXP0BZ4"
                    || path == "/2013-04-01/hostedzone/Z0123456789ABC/rrset"
            }));
        assert!(
            fake.sets.lock().unwrap().is_empty(),
            "deleted with its last value"
        );
        assert_eq!(
            *fake.bad_signatures.lock().unwrap(),
            0,
            "every request's signature checks out"
        );
    }

    #[tokio::test]
    async fn a_route53_refusal_or_a_change_that_never_syncs_is_an_error_without_the_secret() {
        let addr = fake_route53(FakeRoute53 {
            refuse: true,
            ..Default::default()
        })
        .await;
        let err = format!(
            "{:#}",
            route53(addr, None)
                .publish("_acme-challenge.x.com", "v")
                .await
                .unwrap_err()
        );
        assert!(
            err.contains("InvalidChangeBatch: Tried to create a record set <x> that exists"),
            "{err}"
        );
        assert!(!err.contains("EXAMPLEKEY"), "{err}");

        let addr = fake_route53(FakeRoute53 {
            in_sync_after: u32::MAX,
            ..Default::default()
        })
        .await;
        let err = format!(
            "{:#}",
            route53(addr, None)
                .publish("_acme-challenge.x.com", "v")
                .await
                .unwrap_err()
        );
        assert!(err.contains("is still PENDING after"), "{err}");
    }

    #[test]
    fn route53_needs_a_hosted_zone_and_credentials() {
        let cfg = |zone: &str| AcmeDnsCfg {
            provider: "route53".into(),
            zone_id: zone.into(),
            ..AcmeDnsCfg::default()
        };
        let err = |c: AcmeDnsCfg| format!("{:#}", DnsProvider::from_cfg(&c).unwrap_err());
        assert!(err(cfg("")).contains("zone_id is required for the route53 provider"));
        assert!(err(cfg("Z12/../x")).contains("is not a Route 53 hosted zone ID"));
        for var in AWS_VARS {
            std::env::remove_var(var);
        }
        let e = err(cfg("/hostedzone/Z0123456789ABC"));
        assert!(
            e.contains("$AWS_ACCESS_KEY_ID and $AWS_SECRET_ACCESS_KEY"),
            "{e}"
        );
        assert!(e.contains("route53:ChangeResourceRecordSets"), "{e}");
        // The API is Route 53's own unless api_base says otherwise.
        assert_eq!(cfg("Z1").api_url(), ROUTE53_API);
        assert_eq!(
            AcmeDnsCfg {
                provider: "cloudflare".into(),
                ..AcmeDnsCfg::default()
            }
            .api_url(),
            CLOUDFLARE_API
        );
    }

    /// Every variable the AWS credential chain reads.
    const AWS_VARS: [&str; 14] = [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_ROLE_ARN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_ROLE_SESSION_NAME",
        "AWS_STS_REGIONAL_ENDPOINTS",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_ENDPOINT_URL_STS",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    ];

    fn source(vars: &[(&str, &str)]) -> Result<aws_credentials::Source> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        aws_credentials::Source::from_lookup(|name| map.get(name).cloned())
    }

    fn temp_file(name: &str, contents: &str) -> String {
        let dir = std::env::temp_dir().join(format!(
            "eg-aws-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn credentials_are_looked_for_where_the_aws_sdks_look_in_their_order() {
        use aws_credentials::Source;
        let token = temp_file("token", "eyJ.web.identity");
        let irsa = [
            ("AWS_ROLE_ARN", "arn:aws:iam::111122223333:role/eggrd-dns"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", token.as_str()),
        ];
        // Keys in the environment come first.
        let mut both = irsa.to_vec();
        both.extend([
            ("AWS_ACCESS_KEY_ID", "AKID"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
        ]);
        assert_eq!(source(&both).unwrap().label(), "environment");
        let e = format!(
            "{:#}",
            source(&[("AWS_ACCESS_KEY_ID", "AKID")]).unwrap_err()
        );
        assert!(e.contains("$AWS_SECRET_ACCESS_KEY is not"), "{e}");

        // Then a web identity: STS global, regional as EKS sets it, or named.
        let Source::WebIdentity {
            sts, session_name, ..
        } = source(&irsa).unwrap()
        else {
            panic!("web identity")
        };
        assert_eq!(sts, "https://sts.amazonaws.com");
        assert_eq!(session_name, "eggrd-acme-dns01");
        let mut eks = irsa.to_vec();
        eks.extend([
            ("AWS_STS_REGIONAL_ENDPOINTS", "regional"),
            ("AWS_REGION", "eu-west-1"),
        ]);
        let Source::WebIdentity { sts, .. } = source(&eks).unwrap() else {
            panic!("web identity")
        };
        assert_eq!(sts, "https://sts.eu-west-1.amazonaws.com");
        eks.push(("AWS_ENDPOINT_URL_STS", "https://sts.internal"));
        let Source::WebIdentity { sts, .. } = source(&eks).unwrap() else {
            panic!("web identity")
        };
        assert_eq!(sts, "https://sts.internal");
        let gone = [
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/r"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/no/such/token"),
        ];
        assert!(format!("{:#}", source(&gone).unwrap_err()).contains("cannot be read"));

        // Then the container endpoint: EKS Pod Identity's full URI, or ECS's relative one.
        let Source::Container { url, token } = source(&[
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "http://169.254.170.23/v1/credentials",
            ),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
            ),
        ])
        .unwrap() else {
            panic!("container")
        };
        assert_eq!(url, "http://169.254.170.23/v1/credentials");
        assert!(matches!(
            token,
            Some(aws_credentials::ContainerToken::File(_))
        ));
        let Source::Container { url, token } = source(&[(
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "/v2/credentials/abc",
        )])
        .unwrap() else {
            panic!("container")
        };
        assert_eq!(url, "http://169.254.170.2/v2/credentials/abc");
        assert!(token.is_none());
        for ok in [
            "http://127.0.0.1:9000/creds",
            "http://[fd00:ec2::23]/v1",
            "https://creds.internal/x",
        ] {
            assert!(
                source(&[("AWS_CONTAINER_CREDENTIALS_FULL_URI", ok)]).is_ok(),
                "{ok}"
            );
        }
        // Plain HTTP anywhere else would send the token in the clear.
        let e = format!(
            "{:#}",
            source(&[(
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "http://creds.example.com/x"
            )])
            .unwrap_err()
        );
        assert!(e.contains("in the clear"), "{e}");

        // None: every way to give it some is named.
        let e = format!("{:#}", source(&[]).unwrap_err());
        for needle in [
            "$AWS_ACCESS_KEY_ID",
            "IRSA",
            "Pod Identity",
            "ECS",
            "route53:ListResourceRecordSets",
            "route53:GetChange",
        ] {
            assert!(e.contains(needle), "{needle}: {e}");
        }
    }

    #[test]
    fn expiry_times_parse_with_or_without_fractions() {
        let t = aws_credentials::parse_utc("2026-11-12T10:20:30Z").unwrap();
        assert_eq!(t, at(2026, 11, 12, 10, 20, 30));
        assert_eq!(
            aws_credentials::parse_utc("2026-11-12T10:20:30.123Z"),
            Some(t)
        );
        for bad in [
            "",
            "2026-11-12 10:20:30",
            "2026-13-12T10:20:30Z",
            "tomorrow",
        ] {
            assert_eq!(aws_credentials::parse_utc(bad), None, "{bad}");
        }
    }

    /// An STS stand-in: each `AssumeRoleWithWebIdentity` form it got, answered with the documented
    /// example key and a session token numbered by call, expiring `valid_for` seconds from now.
    #[derive(Clone, Default)]
    struct FakeSts {
        calls: Arc<Mutex<Vec<HashMap<String, String>>>>,
        valid_for: i64,
        refuse: bool,
    }

    async fn fake_sts(fake: FakeSts) -> SocketAddr {
        let app = Router::new()
            .fallback(any(
                |State(fake): State<FakeSts>,
                 axum::extract::Form(form): axum::extract::Form<HashMap<String, String>>| async move {
                    let n = {
                        let mut calls = fake.calls.lock().unwrap();
                        calls.push(form);
                        calls.len()
                    };
                    if fake.refuse {
                        return (
                            axum::http::StatusCode::FORBIDDEN,
                            "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>\
                             <Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message>\
                             </Error></ErrorResponse>"
                                .to_string(),
                        );
                    }
                    let expires = time::OffsetDateTime::now_utc()
                        + time::Duration::seconds(fake.valid_for);
                    let expiration = format!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                        expires.year(),
                        u8::from(expires.month()),
                        expires.day(),
                        expires.hour(),
                        expires.minute(),
                        expires.second()
                    );
                    (
                        axum::http::StatusCode::OK,
                        format!(
                            "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>\
                             <Credentials><AccessKeyId>AKIDEXAMPLE</AccessKeyId>\
                             <SecretAccessKey>wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY</SecretAccessKey>\
                             <SessionToken>sts-session-{n}</SessionToken>\
                             <Expiration>{expiration}</Expiration></Credentials>\
                             </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
                        ),
                    )
                },
            ))
            .with_state(fake);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    fn route53_with(addr: SocketAddr, source: aws_credentials::Source) -> DnsProvider {
        let mut r = Route53::new(
            crate::tls::reqwest_client(),
            &format!("http://{addr}"),
            "Z0123456789ABC",
            source,
        )
        .unwrap();
        r.sync_every = Duration::from_millis(10);
        r.sync_for = Duration::from_millis(500);
        DnsProvider::Route53(Box::new(r))
    }

    #[tokio::test]
    async fn an_eks_service_account_signs_with_the_role_sts_gives_it_and_keeps_it() {
        let token = temp_file("token", "eyJ.first");
        let sts = FakeSts {
            valid_for: 3600,
            ..Default::default()
        };
        let sts_addr = fake_sts(sts.clone()).await;
        let route53 = FakeRoute53 {
            in_sync_after: 1,
            ..Default::default()
        };
        let r53_addr = fake_route53(route53.clone()).await;
        let sts_url = format!("http://{sts_addr}/");
        let p = route53_with(
            r53_addr,
            source(&[
                ("AWS_ROLE_ARN", "arn:aws:iam::111122223333:role/eggrd-dns"),
                ("AWS_WEB_IDENTITY_TOKEN_FILE", token.as_str()),
                ("AWS_ENDPOINT_URL_STS", sts_url.as_str()),
            ])
            .unwrap(),
        );
        let rec = p
            .publish("_acme-challenge.example.com", "v1")
            .await
            .unwrap();
        p.remove(&rec).await.unwrap();

        // One exchange for the order: the role, the token, the session name.
        let calls = sts.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "kept, not asked for again");
        assert_eq!(calls[0]["Action"], "AssumeRoleWithWebIdentity");
        assert_eq!(
            calls[0]["RoleArn"],
            "arn:aws:iam::111122223333:role/eggrd-dns"
        );
        assert_eq!(calls[0]["WebIdentityToken"], "eyJ.first");
        assert_eq!(calls[0]["RoleSessionName"], "eggrd-acme-dns01");
        // Every Route 53 request signed with STS's key and session token.
        let seen = route53.seen.lock().unwrap().clone();
        assert!(seen.len() >= 3, "{}", seen.len());
        assert!(seen
            .iter()
            .all(|(_, _, h, _)| h["x-amz-security-token"] == "sts-session-1"));
        assert_eq!(*route53.bad_signatures.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn credentials_near_their_end_are_replaced_with_the_token_read_again() {
        let token = temp_file("token", "eyJ.first");
        let sts = FakeSts {
            valid_for: 120, // inside the five minutes: replaced on every use
            ..Default::default()
        };
        let sts_addr = fake_sts(sts.clone()).await;
        let sts_url = format!("http://{sts_addr}/");
        let provider = aws_credentials::Provider::new(
            source(&[
                ("AWS_ROLE_ARN", "arn:aws:iam::1:role/r"),
                ("AWS_WEB_IDENTITY_TOKEN_FILE", token.as_str()),
                ("AWS_ENDPOINT_URL_STS", sts_url.as_str()),
            ])
            .unwrap(),
            crate::tls::reqwest_client(),
        )
        .unwrap();
        let session = |c: sigv4::Credentials| c.session_token.unwrap();
        let first = provider.get().await.unwrap();
        let shown = format!("{first:?}");
        assert!(
            !shown.contains("EXAMPLEKEY") && !shown.contains("sts-session"),
            "{shown}"
        );
        assert_eq!(session(first), "sts-session-1");
        // The kubelet rotated the token.
        std::fs::write(&token, "eyJ.second\n").unwrap();
        assert_eq!(session(provider.get().await.unwrap()), "sts-session-2");
        let calls = sts.calls.lock().unwrap().clone();
        assert_eq!(calls[1]["WebIdentityToken"], "eyJ.second");
    }

    #[tokio::test]
    async fn an_sts_refusal_names_the_role_and_not_the_token() {
        let token = temp_file("token", "eyJ.do-not-leak");
        let sts_addr = fake_sts(FakeSts {
            refuse: true,
            ..Default::default()
        })
        .await;
        let sts_url = format!("http://{sts_addr}/");
        let provider = aws_credentials::Provider::new(
            source(&[
                ("AWS_ROLE_ARN", "arn:aws:iam::1:role/r"),
                ("AWS_WEB_IDENTITY_TOKEN_FILE", token.as_str()),
                ("AWS_ENDPOINT_URL_STS", sts_url.as_str()),
            ])
            .unwrap(),
            crate::tls::reqwest_client(),
        )
        .unwrap();
        let e = format!("{:#}", provider.get().await.unwrap_err());
        assert!(
            e.contains("arn:aws:iam::1:role/r")
                && e.contains(
                    "AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity"
                ),
            "{e}"
        );
        assert!(!e.contains("do-not-leak"), "{e}");
    }

    /// A redirect from the container endpoint is refused, not followed: one to `http://` on the
    /// same host and port would carry the authorization token in the clear.
    #[tokio::test]
    async fn the_container_endpoint_is_not_followed_through_a_redirect() {
        let followed: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = Arc::clone(&followed);
        let app = Router::new()
            .route(
                "/v1/credentials",
                any(|| async {
                    (
                        axum::http::StatusCode::TEMPORARY_REDIRECT,
                        [("location", "/elsewhere")],
                    )
                }),
            )
            .fallback(any(move |headers: HeaderMap| {
                let log = Arc::clone(&log);
                async move {
                    log.lock().unwrap().push(
                        headers
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default(),
                    );
                    Json(serde_json::json!({
                        "AccessKeyId": "AKIDEXAMPLE",
                        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                    }))
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let url = format!("http://{addr}/v1/credentials");
        let provider = aws_credentials::Provider::new(
            source(&[
                ("AWS_CONTAINER_CREDENTIALS_FULL_URI", url.as_str()),
                ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "pod-identity-token"),
            ])
            .unwrap(),
            crate::tls::reqwest_client(),
        )
        .unwrap();
        let e = format!("{:#}", provider.get().await.unwrap_err());
        assert!(e.contains("307"), "{e}");
        assert!(
            followed.lock().unwrap().is_empty(),
            "the redirect was followed"
        );
    }

    #[tokio::test]
    async fn the_container_endpoint_is_asked_once_with_its_token() {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = Arc::clone(&seen);
        let app = Router::new().fallback(any(move |headers: HeaderMap| {
            let log = Arc::clone(&log);
            async move {
                log.lock().unwrap().push(
                    headers
                        .get("authorization")
                        .map(|v| v.to_str().unwrap().to_string())
                        .unwrap_or_default(),
                );
                Json(serde_json::json!({
                    "AccessKeyId": "AKIDEXAMPLE",
                    "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                    "Token": "pod-identity-session",
                    "Expiration": "2099-01-01T00:00:00Z",
                }))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let creds_addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let token = temp_file("pod-identity-token", "eks-pod-identity-jwt\n");

        let route53 = FakeRoute53 {
            in_sync_after: 1,
            ..Default::default()
        };
        let r53_addr = fake_route53(route53.clone()).await;
        let creds_url = format!("http://{creds_addr}/v1/credentials");
        let p = route53_with(
            r53_addr,
            source(&[
                ("AWS_CONTAINER_CREDENTIALS_FULL_URI", creds_url.as_str()),
                ("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", token.as_str()),
            ])
            .unwrap(),
        );
        let rec = p
            .publish("_acme-challenge.example.com", "v1")
            .await
            .unwrap();
        p.remove(&rec).await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            ["eks-pod-identity-jwt"],
            "asked once, with the token"
        );
        assert!(route53
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|(_, _, h, _)| h["x-amz-security-token"] == "pod-identity-session"));
        assert_eq!(*route53.bad_signatures.lock().unwrap(), 0);
    }

    /// Two edges ordering the same names at once (a wildcard and its base name each): each reads
    /// the set before writing it, so neither drops the other's value, and each takes out only its
    /// own. A value another writer drops anyway is read back missing and merged in again.
    #[tokio::test]
    async fn two_edges_writing_one_name_keep_each_others_values() {
        let fake = FakeRoute53 {
            in_sync_after: 1,
            ..Default::default()
        };
        let addr = fake_route53(fake.clone()).await;
        let (a, b) = (route53(addr, None), route53(addr, None));
        let name = "_acme-challenge.example.com";
        let held = || {
            fake.sets
                .lock()
                .unwrap()
                .get("_acme-challenge.example.com.")
                .map(|(v, _)| v.clone())
        };
        let ra = a.publish(name, "from-a").await.unwrap();
        let rb = b.publish(name, "from-b").await.unwrap();
        assert_eq!(
            held(),
            Some(vec!["from-a".to_string(), "from-b".to_string()])
        );
        a.remove(&ra).await.unwrap();
        assert_eq!(
            held(),
            Some(vec!["from-b".to_string()]),
            "only its own taken out"
        );
        // Removing a value already gone is nothing to do, not a failed DELETE.
        a.remove(&ra).await.unwrap();
        b.remove(&rb).await.unwrap();
        assert_eq!(held(), None, "deleted with its exact last values");

        // A value left by an order that never cleaned up stays; this edge's comes and goes.
        fake.sets.lock().unwrap().insert(
            "_acme-challenge.example.com.".into(),
            (vec!["left-over".into()], 300),
        );
        let r = a.publish(name, "fresh").await.unwrap();
        assert_eq!(
            held(),
            Some(vec!["left-over".to_string(), "fresh".to_string()])
        );
        a.remove(&r).await.unwrap();
        assert_eq!(held(), Some(vec!["left-over".to_string()]));
        fake.sets.lock().unwrap().clear();

        // Rewritten by another writer with a TTL of its own: the DELETE names that TTL, as Route
        // 53 requires, not the one this edge writes.
        let r = a.publish(name, "fresh").await.unwrap();
        fake.sets.lock().unwrap().insert(
            "_acme-challenge.example.com.".into(),
            (vec!["fresh".into()], 300),
        );
        a.remove(&r).await.unwrap();
        assert_eq!(held(), None);

        // Another writer replaces the set right after this edge's UPSERT: read back, merged again.
        *fake.clobber_once.lock().unwrap() = Some(vec!["from-c".into()]);
        a.publish(name, "from-a").await.unwrap();
        assert_eq!(
            held(),
            Some(vec!["from-c".to_string(), "from-a".to_string()])
        );
        assert_eq!(*fake.bad_signatures.lock().unwrap(), 0);
    }

    #[test]
    fn query_values_are_uri_encoded_as_sigv4_signs_them() {
        assert_eq!(
            uri_encode("_acme-challenge.example.com."),
            "_acme-challenge.example.com."
        );
        assert_eq!(uri_encode("a b/c*"), "a%20b%2Fc%2A");
    }
}
