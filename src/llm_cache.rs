//! Exact-match LLM response cache (`[llm.cache]`, gateway L5's in-binary half).
//!
//! A completed, buffered `200` answer to an LLM request is kept in memory and given again to the
//! same caller for the same request, without asking the upstream. "The same request" is the same
//! method, path and query, and the same JSON body up to key order and whitespace: the body is
//! parsed and written back out with its keys sorted, so `{"a":1,"b":2}` and `{ "b": 2, "a": 1 }`
//! are one request. "The same caller" is the authenticated principal, or else the virtual key
//! presented to `[[llm.keys]]`: an answer never crosses callers, and a request with neither is not
//! cached at all.
//!
//! What is never cached: a streamed request (`"stream": true`) or a streamed answer, an answer
//! other than `200`, one over `max_entry_bytes`, and anything while reversible DLP masking is on
//! (its placeholders belong to the request that made them). A client may also opt out with
//! `Cache-Control: no-store` (neither read nor written) or `no-cache` (not read, but the fresh
//! answer is written).
//!
//! The store is this process's memory: bounded by `max_entries` and `max_bytes`, least recently
//! used first out, with every entry expiring `ttl` after it was written. Each replica keeps its
//! own, and a reload (a new policy) starts an empty one.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use hyper::header::HeaderValue;

use crate::config::LlmCacheCfg;

/// The key of one cached answer: SHA-256 over the caller, the method, the path and query, and the
/// canonical body. Neither the caller's credential nor the prompt is kept.
pub type Key = [u8; 32];

/// What a hit saved: the usage the upstream reported when the answer was first served, and its
/// cost when the model is priced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Saved {
    pub tokens: u64,
    pub cost_micros: Option<u64>,
}

/// A cached answer, as handed back on a hit.
#[derive(Debug, Clone)]
pub struct Hit {
    pub body: Bytes,
    pub content_type: Option<HeaderValue>,
    /// Seconds since the answer was written, for the `Age` header.
    pub age: u64,
    pub saved: Saved,
}

struct Entry {
    body: Bytes,
    content_type: Option<HeaderValue>,
    stored: Instant,
    /// Position in `Inner::order`: the larger, the more recently used.
    used: u64,
    /// Its place in `Inner::written`, `(stored, the tick it was put at)`.
    written: (Instant, u64),
    saved: Saved,
}

impl Entry {
    fn size(&self) -> usize {
        self.body.len() + self.content_type.as_ref().map_or(0, HeaderValue::len)
    }
}

#[derive(Default)]
struct Inner {
    map: HashMap<Key, Entry>,
    /// Use order: `used` tick -> key, oldest first.
    order: BTreeMap<u64, Key>,
    /// Write order, oldest first: with one `ttl` for every entry, also expiry order.
    written: BTreeMap<(Instant, u64), Key>,
    tick: u64,
    bytes: usize,
}

impl Inner {
    fn remove(&mut self, key: &Key) {
        if let Some(e) = self.map.remove(key) {
            self.order.remove(&e.used);
            self.written.remove(&e.written);
            self.bytes -= e.size();
        }
    }

    /// Drop every entry written `ttl` or more ago, so an expired answer does not stay in memory
    /// until its key is asked for again. Oldest first, stopping at the first one still fresh.
    fn purge_expired(&mut self, ttl: Duration) {
        while let Some((&(stored, _), &key)) = self.written.first_key_value() {
            if stored.elapsed() < ttl {
                break;
            }
            self.remove(&key);
        }
    }

    fn touch(&mut self, key: &Key) {
        self.tick += 1;
        let tick = self.tick;
        if let Some(e) = self.map.get_mut(key) {
            self.order.remove(&e.used);
            e.used = tick;
            self.order.insert(tick, *key);
        }
    }

    fn evict_oldest(&mut self) {
        if let Some((_, key)) = self.order.first_key_value().map(|(t, k)| (*t, *k)) {
            self.remove(&key);
        }
    }
}

/// The cache. Built only when `[llm.cache] enabled = true`.
pub struct LlmCache {
    ttl: Duration,
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    inner: Mutex<Inner>,
}

/// The largest `max_bytes` a configuration may ask for (1 GiB): the cache is memory, and a pushed
/// policy must not be able to make an edge hold more than this.
pub const MAX_BYTES_CEILING: usize = 1 << 30;

impl LlmCache {
    /// `None` when the cache is off. Refuses a configuration that cannot work: a zero or
    /// unparseable `ttl`, a zero bound, `max_entry_bytes` over `max_bytes`, or `max_bytes` over
    /// [`MAX_BYTES_CEILING`].
    pub fn build(cfg: &LlmCacheCfg) -> Result<Option<LlmCache>> {
        if !cfg.enabled {
            return Ok(None);
        }
        let ttl = crate::config::parse_duration(&cfg.ttl).context("llm.cache.ttl")?;
        if ttl.is_zero() {
            bail!("llm.cache.ttl must be more than 0 (turn the cache off with enabled = false)");
        }
        if cfg.max_entries == 0 || cfg.max_bytes == 0 || cfg.max_entry_bytes == 0 {
            bail!("llm.cache.max_entries, max_bytes and max_entry_bytes must each be more than 0");
        }
        if cfg.max_bytes > MAX_BYTES_CEILING {
            bail!(
                "llm.cache.max_bytes is {}; at most {MAX_BYTES_CEILING} (1 GiB) is allowed",
                cfg.max_bytes
            );
        }
        if cfg.max_entry_bytes > cfg.max_bytes {
            bail!(
                "llm.cache.max_entry_bytes ({}) is more than max_bytes ({})",
                cfg.max_entry_bytes,
                cfg.max_bytes
            );
        }
        Ok(Some(LlmCache {
            ttl,
            max_entries: cfg.max_entries,
            max_bytes: cfg.max_bytes,
            max_entry_bytes: cfg.max_entry_bytes,
            inner: Mutex::new(Inner::default()),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves the map consistent (every mutation is a few
        // infallible steps), so a poisoned lock is taken over rather than spread.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The answer kept for `key`, if one is and it has not expired. An expired one is dropped.
    pub fn get(&self, key: &Key) -> Option<Hit> {
        let mut inner = self.lock();
        inner.purge_expired(self.ttl);
        let age = inner.map.get(key)?.stored.elapsed();
        if age >= self.ttl {
            inner.remove(key);
            return None;
        }
        inner.touch(key);
        let e = inner.map.get(key)?;
        Some(Hit {
            body: e.body.clone(),
            content_type: e.content_type.clone(),
            age: age.as_secs(),
            saved: e.saved,
        })
    }

    /// Keep an answer. One over `max_entry_bytes` is not kept (and replaces nothing); otherwise the
    /// least recently used entries go until the new one fits both bounds. `false` when not kept.
    pub fn put(
        &self,
        key: Key,
        body: Bytes,
        content_type: Option<HeaderValue>,
        saved: Saved,
    ) -> bool {
        let stored = Instant::now();
        let mut entry = Entry {
            body,
            content_type,
            stored,
            used: 0,
            written: (stored, 0),
            saved,
        };
        let size = entry.size();
        if size > self.max_entry_bytes {
            return false;
        }
        let mut inner = self.lock();
        inner.purge_expired(self.ttl);
        inner.remove(&key);
        while !inner.map.is_empty()
            && (inner.map.len() >= self.max_entries || inner.bytes + size > self.max_bytes)
        {
            inner.evict_oldest();
        }
        inner.tick += 1;
        entry.used = inner.tick;
        let tick = inner.tick;
        entry.written = (stored, tick);
        inner.order.insert(tick, key);
        inner.written.insert((stored, tick), key);
        inner.bytes += size;
        inner.map.insert(key, entry);
        true
    }

    /// Entries held and their bytes, for the gauges. Expired entries go first, so a replica that
    /// takes no requests still lets them go at each `/metrics` scrape.
    pub fn size(&self) -> (usize, usize) {
        let mut inner = self.lock();
        inner.purge_expired(self.ttl);
        (inner.map.len(), inner.bytes)
    }
}

/// Who a request is from, for the key: the authenticated principal, or else the virtual key the
/// request presented to the vault. `None` when there is neither, and the request is not cached.
///
/// `provider_key`, the upstream credential the vault chose for this request, is bound in too (as
/// its SHA-256, so the key never holds it): one caller whose requests reach the upstream under two
/// provider accounts (two vault entries chosen by different JWT claims, say) gets each account's
/// own answers, never one made under the other.
pub fn caller(
    principal: Option<&str>,
    virtual_key: Option<&str>,
    provider_key: Option<&str>,
) -> Option<String> {
    let who = match (principal, virtual_key) {
        (Some(p), _) => format!("principal\0{p}"),
        (None, Some(k)) => format!("virtual-key\0{k}"),
        (None, None) => return None,
    };
    Some(match provider_key {
        Some(pk) => {
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, pk.as_bytes());
            let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            format!("{who}\0provider\0{hex}")
        }
        None => who,
    })
}

/// The key for a request, or `None` when it is not one to cache: a body that is not a JSON object,
/// or one asking for a stream (`"stream": true`).
pub fn key(caller: &str, method: &str, path_and_query: &str, body: &[u8]) -> Option<Key> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    if object.get("stream").and_then(serde_json::Value::as_bool) == Some(true) {
        return None;
    }
    let canonical = canonical_json(&value);
    let mut h = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for part in [
        b"eggrd-llm-cache/v1".as_slice(),
        caller.as_bytes(),
        method.as_bytes(),
        path_and_query.as_bytes(),
        canonical.as_bytes(),
    ] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finish().as_ref());
    Some(out)
}

/// `value` written with every object's keys sorted and no whitespace, whatever order serde_json
/// keeps maps in.
fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// What the client's `Cache-Control` allows: `(read, write)`. `no-store` forbids both, `no-cache`
/// only the read.
pub fn client_allows(headers: &hyper::HeaderMap) -> (bool, bool) {
    let mut read = true;
    let mut write = true;
    for v in headers.get_all(hyper::header::CACHE_CONTROL) {
        let Ok(v) = v.to_str() else { continue };
        for d in v.split(',') {
            let d = d.trim();
            if d.eq_ignore_ascii_case("no-store") {
                read = false;
                write = false;
            } else if d.eq_ignore_ascii_case("no-cache") {
                read = false;
            }
        }
    }
    (read, write)
}

/// Whether the upstream's answer may be kept, from its headers. Not when it says `no-store`, or
/// `no-cache` (the cache cannot revalidate, so it would replay an answer that must be checked
/// first); not when it has a `Vary` (the key holds no request headers, so an answer chosen by one,
/// such as `Accept-Language`, would be replayed for another value); not when it has a
/// `Content-Encoding` other than `identity` (the client's `Accept-Encoding` goes upstream as sent,
/// so a gzip answer kept for one request could reach a client that never asked for gzip).
/// `private` is kept: every entry is one caller's own.
pub fn upstream_allows(headers: &hyper::HeaderMap) -> bool {
    use hyper::header::{CACHE_CONTROL, CONTENT_ENCODING, VARY};
    if headers.contains_key(VARY) {
        return false;
    }
    for v in headers.get_all(CONTENT_ENCODING) {
        let identity = v.to_str().is_ok_and(|v| {
            v.split(',')
                .all(|c| c.trim().is_empty() || c.trim().eq_ignore_ascii_case("identity"))
        });
        if !identity {
            return false;
        }
    }
    for v in headers.get_all(CACHE_CONTROL) {
        let Ok(v) = v.to_str() else { return false };
        for d in v.split(',') {
            // `no-cache="Set-Cookie"` names fields; refused all the same, as a cache that keeps
            // no headers cannot honour it by dropping them.
            let name = d.split('=').next().unwrap_or("").trim();
            if name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache") {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upstreams_headers_can_rule_an_answer_out() {
        use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_ENCODING, VARY};
        let with = |pairs: &[(hyper::header::HeaderName, &'static str)]| {
            let mut h = hyper::HeaderMap::new();
            for (k, v) in pairs {
                h.append(k.clone(), HeaderValue::from_static(v));
            }
            upstream_allows(&h)
        };
        assert!(with(&[]));
        assert!(with(&[(CACHE_CONTROL, "private, max-age=60")]));
        assert!(with(&[(CONTENT_ENCODING, "identity")]));
        assert!(!with(&[(CACHE_CONTROL, "no-store")]));
        assert!(!with(&[(CACHE_CONTROL, "max-age=0, No-Cache")]));
        assert!(!with(&[(CACHE_CONTROL, "no-cache=\"Set-Cookie\"")]));
        assert!(!with(&[
            (CACHE_CONTROL, "public"),
            (CACHE_CONTROL, "no-store")
        ]));
        assert!(!with(&[(VARY, "Accept-Language")]));
        assert!(!with(&[(CONTENT_ENCODING, "gzip")]));
        assert!(!with(&[(CONTENT_ENCODING, "identity, br")]));
    }

    fn cfg() -> LlmCacheCfg {
        LlmCacheCfg {
            enabled: true,
            ..LlmCacheCfg::default()
        }
    }

    fn cache(f: impl FnOnce(&mut LlmCacheCfg)) -> LlmCache {
        let mut c = cfg();
        f(&mut c);
        LlmCache::build(&c).unwrap().unwrap()
    }

    fn k(n: u8) -> Key {
        [n; 32]
    }

    #[test]
    fn off_builds_nothing_and_bad_bounds_are_refused() {
        assert!(LlmCache::build(&LlmCacheCfg::default()).unwrap().is_none());
        for bad in [
            |c: &mut LlmCacheCfg| c.ttl = "0".into(),
            |c: &mut LlmCacheCfg| c.ttl = "soon".into(),
            |c: &mut LlmCacheCfg| c.max_entries = 0,
            |c: &mut LlmCacheCfg| c.max_bytes = 0,
            |c: &mut LlmCacheCfg| c.max_entry_bytes = 0,
            |c: &mut LlmCacheCfg| c.max_bytes = MAX_BYTES_CEILING + 1,
            |c: &mut LlmCacheCfg| {
                c.max_bytes = 10;
                c.max_entry_bytes = 11
            },
        ] {
            let mut c = cfg();
            bad(&mut c);
            assert!(LlmCache::build(&c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn the_key_ignores_key_order_and_whitespace_but_not_caller_path_or_content() {
        let a = br#"{"model":"m","messages":[{"role":"user","content":"hi"}],"temperature":0}"#;
        let b = br#"{ "temperature": 0, "messages": [ { "content": "hi", "role": "user" } ], "model": "m" }"#;
        let ka = key("principal\0alice", "POST", "/v1/chat/completions", a).unwrap();
        assert_eq!(
            ka,
            key("principal\0alice", "POST", "/v1/chat/completions", b).unwrap()
        );
        assert_ne!(
            ka,
            key("principal\0bob", "POST", "/v1/chat/completions", a).unwrap()
        );
        assert_ne!(
            ka,
            key("principal\0alice", "POST", "/v1/completions", a).unwrap()
        );
        assert_ne!(
            ka,
            key("principal\0alice", "POST", "/v1/chat/completions?x=1", a).unwrap()
        );
        let c = br#"{"model":"m","messages":[{"role":"user","content":"hi!"}],"temperature":0}"#;
        assert_ne!(
            ka,
            key("principal\0alice", "POST", "/v1/chat/completions", c).unwrap()
        );
        // Array order is meaning: two messages swapped are another conversation.
        let d1 = br#"{"messages":[{"c":"1"},{"c":"2"}]}"#;
        let d2 = br#"{"messages":[{"c":"2"},{"c":"1"}]}"#;
        assert_ne!(key("p", "POST", "/", d1), key("p", "POST", "/", d2));
        // Length-prefixed parts: moving a byte from one part to the next is another key.
        assert_ne!(key("ab", "POST", "/", a), key("a", "bPOST", "/", a));
    }

    #[test]
    fn streams_and_non_objects_have_no_key() {
        assert!(key("p", "POST", "/", br#"{"model":"m","stream":true}"#).is_none());
        assert!(key("p", "POST", "/", br#"{"model":"m","stream":false}"#).is_some());
        assert!(key("p", "POST", "/", b"[1,2]").is_none());
        assert!(key("p", "POST", "/", b"not json").is_none());
        assert!(key("p", "POST", "/", b"").is_none());
    }

    #[test]
    fn caller_is_the_principal_then_the_virtual_key_then_nobody() {
        assert_eq!(
            caller(Some("apikey:a"), Some("vk"), None).as_deref(),
            Some("principal\0apikey:a")
        );
        assert_eq!(
            caller(None, Some("vk"), None).as_deref(),
            Some("virtual-key\0vk")
        );
        assert_eq!(caller(None, None, None), None);
        assert_eq!(caller(None, None, Some("sk-provider")), None);
        // A principal can never collide with a virtual key that spells the same.
        assert_ne!(caller(Some("x"), None, None), caller(None, Some("x"), None));
    }

    #[test]
    fn the_provider_credential_is_part_of_the_caller_and_never_held_in_clear() {
        let a = caller(Some("jwt:svc"), None, Some("sk-provider-account-a")).unwrap();
        let b = caller(Some("jwt:svc"), None, Some("sk-provider-account-b")).unwrap();
        assert_ne!(a, b);
        assert_ne!(Some(a.clone()), caller(Some("jwt:svc"), None, None));
        assert!(!a.contains("sk-provider"), "{a:?}");
        assert_eq!(
            Some(a),
            caller(Some("jwt:svc"), None, Some("sk-provider-account-a"))
        );
    }

    #[test]
    fn expired_entries_leave_memory_without_their_key_being_asked_for() {
        let c = cache(|c| c.ttl = "50ms".into());
        let one = key("p", "POST", "/", br#"{"a":1}"#).unwrap();
        assert!(c.put(one, Bytes::from_static(b"one"), None, Saved::default()));
        assert_eq!(c.size().0, 1);
        std::thread::sleep(Duration::from_millis(80));
        // Asked for nothing: a scrape (`size`) alone lets the expired entry go.
        assert_eq!(c.size(), (0, 0));
        // And a put of another key purges too.
        assert!(c.put(one, Bytes::from_static(b"one"), None, Saved::default()));
        std::thread::sleep(Duration::from_millis(80));
        let two = key("p", "POST", "/", br#"{"a":2}"#).unwrap();
        assert!(c.put(two, Bytes::from_static(b"two"), None, Saved::default()));
        assert_eq!(c.size().0, 1);
        assert!(c.get(&two).is_some());
    }

    #[test]
    fn a_hit_returns_what_was_put_and_counts_its_age() {
        let c = cache(|_| {});
        assert!(c.get(&k(1)).is_none());
        let saved = Saved {
            tokens: 30,
            cost_micros: Some(45),
        };
        assert!(c.put(
            k(1),
            Bytes::from_static(b"{\"ok\":1}"),
            Some(HeaderValue::from_static("application/json")),
            saved
        ));
        let hit = c.get(&k(1)).unwrap();
        assert_eq!(&hit.body[..], b"{\"ok\":1}");
        assert_eq!(hit.content_type.unwrap(), "application/json");
        assert_eq!(hit.saved, saved);
        assert_eq!(hit.age, 0);
        assert_eq!(c.size(), (1, 8 + "application/json".len()));
    }

    #[test]
    fn an_entry_expires_after_ttl() {
        let c = cache(|c| c.ttl = "1s".into());
        c.put(k(1), Bytes::from_static(b"x"), None, Saved::default());
        assert!(c.get(&k(1)).is_some());
        // Backdate the entry rather than sleep.
        c.lock().map.get_mut(&k(1)).unwrap().stored = Instant::now() - Duration::from_secs(2);
        assert!(c.get(&k(1)).is_none());
        assert_eq!(c.size(), (0, 0), "an expired entry is dropped on read");
    }

    #[test]
    fn the_least_recently_used_goes_first_by_count_and_by_bytes() {
        let c = cache(|c| c.max_entries = 2);
        c.put(k(1), Bytes::from_static(b"a"), None, Saved::default());
        c.put(k(2), Bytes::from_static(b"b"), None, Saved::default());
        assert!(c.get(&k(1)).is_some(), "1 is now the most recent");
        c.put(k(3), Bytes::from_static(b"c"), None, Saved::default());
        assert!(c.get(&k(2)).is_none(), "2 was the least recently used");
        assert!(c.get(&k(1)).is_some() && c.get(&k(3)).is_some());

        let c = cache(|c| {
            c.max_bytes = 10;
            c.max_entry_bytes = 10
        });
        c.put(k(1), Bytes::from(vec![0; 4]), None, Saved::default());
        c.put(k(2), Bytes::from(vec![0; 4]), None, Saved::default());
        c.put(k(3), Bytes::from(vec![0; 4]), None, Saved::default());
        assert!(c.get(&k(1)).is_none());
        assert_eq!(c.size(), (2, 8));
        // Too big for one entry: not kept, and nothing is evicted for it.
        assert!(!c.put(k(4), Bytes::from(vec![0; 11]), None, Saved::default()));
        assert_eq!(c.size(), (2, 8));
        // Replacing a key frees its old bytes first.
        c.put(k(2), Bytes::from(vec![0; 6]), None, Saved::default());
        assert_eq!(c.size(), (2, 10));
    }

    #[test]
    fn cache_control_no_store_and_no_cache() {
        let mut h = hyper::HeaderMap::new();
        assert_eq!(client_allows(&h), (true, true));
        h.insert(
            hyper::header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=0, No-Cache"),
        );
        assert_eq!(client_allows(&h), (false, true));
        h.insert(
            hyper::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        assert_eq!(client_allows(&h), (false, false));
    }
}
