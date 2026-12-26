//! Step 3's second half (I3): `Proxy-Authorization: Basic`, with `egress.auth = "basic"`.
//!
//! - A user and password are checked against `[auth]`'s users (`auth.users`) as the reverse
//!   proxy checks `Authorization: Basic` ([`crate::auth::check_user`]): a hash through
//!   [`PasswordChecks`] (its memory of passwords that checked out, its in-flight sharing and its
//!   bounded slots: a flood of wrong passwords gets `503`, as `auth_busy`), a name that is not a
//!   user against the stand-in, a plaintext value in constant time.
//! - The user `key` takes an API key (`auth.api_keys`) as its password, compared in constant time
//!   against every key ([`crate::auth::match_api_key`]); its principal is `apikey:<name>` for a
//!   named key, `apikey:<id>` for a bare one, as on the reverse proxy. `key` is never looked up as
//!   a user.
//! - Missing, malformed, sent twice, or wrong: `407` with `Proxy-Authenticate: Basic
//!   realm="eggrd"`.
//!
//! The header is hop-by-hop: a forwarded `http://` request goes out without it
//! (`proxy::strip_hop_by_hop`), and a `CONNECT` forwards no header at all.

use std::collections::BTreeMap;

use anyhow::Result;
use axum::http::{header, HeaderMap};
use base64::{engine::general_purpose::STANDARD as B64, Engine};

use crate::config::{ApiKey, Config};
use crate::password::{Check, PasswordChecks};

/// The realm of the `Proxy-Authenticate` challenge (`challenged` in `mod.rs` writes it).
pub const REALM: &str = "eggrd";

/// The user whose password is an API key.
pub const KEY_USER: &str = "key";

/// What a request's `Proxy-Authorization` holds. Not `Debug`: it carries a password.
pub(crate) enum Credentials {
    Absent,
    /// Sent more than once, not `Basic`, or not `user:password` in base64.
    Unusable,
    Basic {
        user: String,
        pass: String,
    },
}

impl Credentials {
    /// Read from the request's headers.
    pub(crate) fn from_headers(headers: &HeaderMap) -> Credentials {
        let mut all = headers.get_all(header::PROXY_AUTHORIZATION).iter();
        let Some(value) = all.next() else {
            return Credentials::Absent;
        };
        // Two values: which one a parent or the origin would read is not ours to guess.
        if all.next().is_some() {
            return Credentials::Unusable;
        }
        let basic = || {
            let value = value.to_str().ok()?.trim();
            let (scheme, b64) = value.split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("basic") {
                return None;
            }
            let decoded = String::from_utf8(B64.decode(b64.trim()).ok()?).ok()?;
            let (user, pass) = decoded.split_once(':')?;
            Some(Credentials::Basic {
                user: user.to_string(),
                pass: pass.to_string(),
            })
        };
        basic().unwrap_or(Credentials::Unusable)
    }
}

/// With `egress.auth = "basic"`, at load: the users and keys `[auth]` gives the egress listener
/// must each name one caller, exactly.
///
/// - An API key that is empty or only spaces is refused: the user `key` with an empty password
///   would sign in.
/// - A key's name that is not a valid name, or that two keys share, is refused
///   ([`crate::auth::check_api_key_names`]).
/// - A user named `apikey:...` is refused: it would share a key's principal, and so its
///   `[[egress.principal]]` list and its access-log identity.
/// - A user name with spaces before or after it is refused: a principal list is matched exactly
///   on the name the caller signs in with.
pub(crate) fn check_credentials(cfg: &Config) -> Result<()> {
    for (i, key) in cfg.auth.api_keys.iter().enumerate() {
        anyhow::ensure!(
            !key.key.trim().is_empty(),
            "auth.api_keys[{i}] is empty: with egress.auth = \"basic\" the user `key` with an \
             empty password would sign in; remove it"
        );
    }
    crate::auth::check_api_key_names(&cfg.auth.api_keys)?;
    for user in cfg.auth.users.keys() {
        anyhow::ensure!(
            !user.starts_with("apikey:"),
            "auth.users has a user named {user:?}: with egress.auth = \"basic\" it would share \
             an API key's principal (apikey:<name>, or a bare key's apikey:<id>), and so its \
             egress.principal list; rename it"
        );
        anyhow::ensure!(
            user.trim() == user,
            "auth.users has a user named {user:?}, with spaces before or after it: with \
             egress.auth = \"basic\" an egress.principal list is matched on the name exactly; \
             remove them"
        );
    }
    Ok(())
}

/// With `egress.auth = "basic"`, at load, on the final key set (the file's, or the environment's
/// that replace them): an `[[egress.principal]]` entry named `apikey:<x>` must be a configured
/// key's principal, `x` its name or, for an unnamed key, its derived id. Otherwise it is refused,
/// failing closed: the list would apply to no one, and the key it was written for would get
/// `egress.allow` instead, perhaps more than its own list. A bare key's id moved once (from a
/// `DefaultHasher` value to a SHA-256 prefix), so a list named by an old id is this case.
///
/// Run on the edge's own `[auth]` only (`Policy::build` skips it when the control plane's is in
/// force: its keys never bind a local list, so they get `egress.allow` by design). The file is
/// then still checked on its own on a reload ([`super::check_local_file`]), as a restart does.
///
/// The error lists each configured key's principal by its index, never the key. A user's entry
/// (a name not starting `apikey:`) is not checked here: a name not in `auth.users` signs in as no
/// one, so its list widens nothing, and `edgeguard egress import` writes entries for Squid's
/// users before their passwords are added; `doctor` warns of those.
pub(crate) fn check_key_lists(cfg: &Config) -> Result<()> {
    let keys = &cfg.auth.api_keys;
    let principals: Vec<String> = keys.iter().map(ApiKey::principal).collect();
    for p in &cfg.egress.principal {
        let Some(x) = p.name.strip_prefix("apikey:") else {
            continue;
        };
        if principals.contains(&p.name) {
            continue;
        }
        let configured = if principals.is_empty() {
            "auth.api_keys has no keys".to_string()
        } else {
            let each: Vec<String> = principals
                .iter()
                .enumerate()
                .map(|(i, k)| format!("auth.api_keys[{i}] = {k}"))
                .collect();
            format!("the configured keys are {}", each.join(", "))
        };
        // Suggest naming the key after the entry only when that is a name a key may take: an id
        // written for an earlier version (16 lowercase hex digits) is reserved for derived ids.
        let fix = if crate::config::check_api_key_name(x).is_ok() {
            format!(
                "Name the key {x:?} ({{ name = {x:?}, key = \"...\" }} in auth.api_keys, or \
                 {x}=<key> in EDGEGUARD_NAMED_API_KEYS) or update the entry to the key's \
                 principal above."
            )
        } else {
            "Update the entry to the key's principal above, or give the key a name \
             ({ name = \"...\", key = \"...\" } in auth.api_keys) and use apikey:<that name>."
                .to_string()
        };
        anyhow::bail!(
            "egress.principal {:?} names no configured API key: no auth.api_keys entry has \
             {x:?} as its name or, unnamed, as its id, so this list would apply to no one and \
             the key it was written for would get egress.allow instead. {configured}. {fix} An \
             unnamed key's id is now the first 8 bytes of its SHA-256, so an id written for an \
             earlier version names no key.",
            p.name
        );
    }
    Ok(())
}

/// What checking the credentials came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Who it is: the user, or a key's `apikey:<name>` (`apikey:<id>` for a bare key).
    Allow(String),
    /// `407`.
    Deny,
    /// Every hashing slot was taken: `503`, `auth_busy`.
    Busy,
}

/// `egress.auth = "basic"`, compiled: `[auth]`'s users and keys as this runtime has them.
#[derive(Clone)]
pub(crate) struct Basic {
    users: BTreeMap<String, String>,
    keys: Vec<ApiKey>,
    checks: PasswordChecks,
    stand_in: Option<String>,
}

impl std::fmt::Debug for Basic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the users' hashes or the keys.
        f.debug_struct("Basic")
            .field("users", &self.users.len())
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl Basic {
    /// From `cfg`'s `[auth]`, with hashing slots of its own (`auth.max_concurrent_hashes` of
    /// them), never the reverse proxy's: a flood of guesses on the egress listener fills these
    /// and is answered `503` here, and the public listener's Basic sign-ins never see it. The
    /// memory of passwords that checked out is the process's, shared as before.
    pub(crate) fn build(cfg: &Config) -> Result<Basic> {
        Ok(Basic {
            users: cfg.auth.users.clone(),
            keys: cfg.auth.api_keys.clone(),
            checks: PasswordChecks::new(cfg.auth.max_concurrent_hashes)?,
            stand_in: crate::auth::stand_in(&cfg.auth.users),
        })
    }

    pub(crate) async fn check(&self, credentials: &Credentials) -> Verdict {
        let Credentials::Basic { user, pass } = credentials else {
            return Verdict::Deny;
        };
        if user == KEY_USER {
            return match crate::auth::match_api_key(&self.keys, pass) {
                Some(principal) => Verdict::Allow(principal),
                None => Verdict::Deny,
            };
        }
        match crate::auth::check_user(
            &self.users,
            &self.checks,
            self.stand_in.as_deref(),
            user,
            pass,
        )
        .await
        {
            Check::Valid => Verdict::Allow(user.clone()),
            Check::Invalid => Verdict::Deny,
            Check::Busy => Verdict::Busy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn creds(values: &[&str]) -> Credentials {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(
                header::PROXY_AUTHORIZATION,
                HeaderValue::from_str(v).unwrap(),
            );
        }
        Credentials::from_headers(&h)
    }

    fn basic(user: &str, pass: &str) -> String {
        format!("Basic {}", B64.encode(format!("{user}:{pass}")))
    }

    #[test]
    fn proxy_authorization_is_read_as_basic_once() {
        assert!(matches!(creds(&[]), Credentials::Absent));
        assert!(matches!(
            creds(&[&basic("alice", "pw:with:colons")]),
            Credentials::Basic { user, pass } if user == "alice" && pass == "pw:with:colons"
        ));
        let lower = basic("alice", "pw").replacen("Basic", "basic", 1);
        assert!(matches!(creds(&[&lower]), Credentials::Basic { .. }));
        for bad in [
            "Bearer abc".to_string(),
            "Basic !!!".to_string(),
            format!("Basic {}", B64.encode("no-colon")),
            "Basic".to_string(),
        ] {
            assert!(matches!(creds(&[&bad]), Credentials::Unusable), "{bad}");
        }
        let twice = basic("alice", "pw");
        assert!(matches!(creds(&[&twice, &twice]), Credentials::Unusable));
    }

    #[tokio::test]
    async fn users_keys_and_the_key_user() {
        let mut cfg = Config::default();
        cfg.auth.users.insert("alice".into(), "pw".into());
        cfg.auth.users.insert(KEY_USER.into(), "not-a-key".into());
        cfg.auth.api_keys = vec!["k-123".into()];
        let b = Basic::build(&cfg).unwrap();
        let check = |u: &str, p: &str| {
            let c = Credentials::Basic {
                user: u.into(),
                pass: p.into(),
            };
            let b = &b;
            async move { b.check(&c).await }
        };
        assert_eq!(check("alice", "pw").await, Verdict::Allow("alice".into()));
        assert_eq!(check("alice", "nope").await, Verdict::Deny);
        assert_eq!(check("bob", "pw").await, Verdict::Deny);
        let key = check(KEY_USER, "k-123").await;
        assert!(
            matches!(&key, Verdict::Allow(p) if p.starts_with("apikey:")),
            "{key:?}"
        );
        assert_eq!(
            check(KEY_USER, "not-a-key").await,
            Verdict::Deny,
            "`key` is never looked up as a user"
        );
        assert_eq!(check("alice", "k-123").await, Verdict::Deny);
        assert_eq!(b.check(&Credentials::Absent).await, Verdict::Deny);

        // A named key signs in as `apikey:<name>`.
        cfg.auth
            .api_keys
            .push(ApiKey::named("ci-runner", "k-named"));
        let b = Basic::build(&cfg).unwrap();
        let c = Credentials::Basic {
            user: KEY_USER.into(),
            pass: "k-named".into(),
        };
        assert_eq!(b.check(&c).await, Verdict::Allow("apikey:ci-runner".into()));
        assert_eq!(b.check(&Credentials::Unusable).await, Verdict::Deny);
        assert!(!format!("{b:?}").contains("pw"));
    }

    #[test]
    fn credentials_that_would_name_the_wrong_caller_are_refused_at_load() {
        let refused = |f: &dyn Fn(&mut Config)| {
            let mut cfg = Config::default();
            cfg.egress.auth = "basic".into();
            f(&mut cfg);
            format!("{:#}", check_credentials(&cfg).unwrap_err())
        };
        let e = refused(&|c| c.auth.api_keys = vec!["k-1".into(), "".into()]);
        assert!(e.contains("auth.api_keys[1]"), "{e}");
        let e = refused(&|c| {
            c.auth.api_keys = vec![ApiKey::named("ci", "k-1"), ApiKey::named("ci", "k-2")];
        });
        assert!(e.contains("both apikey:ci"), "{e}");
        let e = refused(&|c| c.auth.api_keys = vec![ApiKey::named("c i", "k-1")]);
        assert!(e.contains("auth.api_keys[0]'s name"), "{e}");
        let e = refused(&|c| c.auth.api_keys = vec!["  ".into()]);
        assert!(e.contains("auth.api_keys[0]"), "{e}");
        let e = refused(&|c| {
            c.auth.users.insert("apikey:0123abcd".into(), "pw".into());
        });
        assert!(e.contains("apikey:0123abcd"), "{e}");
        for name in [" alice", "alice ", "\talice"] {
            let e = refused(&|c| {
                c.auth.users.insert(name.into(), "pw".into());
            });
            assert!(e.contains("spaces"), "{e}");
        }
        let mut cfg = Config::default();
        cfg.auth.users.insert("alice".into(), "pw".into());
        cfg.auth.api_keys = vec!["k-1".into()];
        check_credentials(&cfg).unwrap();
    }

    /// A flood of guesses while every hashing slot is taken: each one is `503` (`auth_busy`) at
    /// once, through the real listener, and not one more hash runs. Deterministic: the slots are
    /// held by the test, not by a race against a hash.
    #[tokio::test]
    async fn a_flood_while_every_slot_is_taken_is_503_and_hashes_nothing() {
        use std::net::SocketAddr;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut cfg = Config::default();
        cfg.egress.enabled = true;
        cfg.egress.auth = "basic".into();
        cfg.auth.max_concurrent_hashes = 2;
        cfg.auth
            .users
            .insert("alice".into(), crate::hash_password("right").unwrap());
        cfg.egress.allow = vec![crate::config::EgressEntryCfg {
            host: "origin.test".into(),
            ..Default::default()
        }];
        let state = crate::build_state(Arc::new(cfg)).unwrap();
        let rt = state.runtime.load_full();
        let checker = rt.egress.as_ref().unwrap().auth.as_ref().unwrap();
        let held = checker.checks.take_every_slot();
        let app = super::super::router(state.clone(), Arc::new(super::super::SystemResolver));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap()
        });
        let ask = |pass: String| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\
                 Proxy-Authorization: {}\r\n\r\n",
                basic("alice", &pass)
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            let mut buf = [0u8; 1024];
            while !out.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0, "closed before an answer");
                out.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&out).into_owned()
        };
        let flood: Vec<_> = (0..64)
            .map(|i| tokio::spawn(ask(format!("guess-{i}"))))
            .collect();
        for task in flood {
            let got = task.await.unwrap();
            assert!(got.starts_with("HTTP/1.1 503"), "{got}");
            assert!(
                got.to_ascii_lowercase().contains("retry-after: 1\r\n"),
                "{got}"
            );
        }
        assert_eq!(
            checker.checks.hashed(),
            0,
            "no hash ran while the slots were held"
        );
        let metrics = state.metrics.render();
        assert!(
            metrics.contains("edgeguard_requests_total{outcome=\"auth_busy\"} 64\n"),
            "{metrics}"
        );
        // Slots back: a wrong password is hashed and answered 407.
        drop(held);
        let got = ask("still-wrong".into()).await;
        assert!(got.starts_with("HTTP/1.1 407"), "{got}");
        assert_eq!(checker.checks.hashed(), 1);
    }
}
