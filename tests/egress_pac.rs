//! The proxy auto-config file (`egress.pac`, I5) through the real listener: served at
//! `/proxy.pac` and `/wpad.dat` in origin form to a client `sources` admits, refused to one it
//! does not, `405` as before when off, and refused at load without the proxy to advertise.

mod egress_support;

use std::collections::HashMap;
use std::time::Duration;

use edgeguard::config::Config;
use edgeguard::egress::Policy;
use egress_support::{header, host, proxy_with, raw, statuses};

const WAIT: Duration = Duration::from_secs(5);

fn on(cfg: &mut Config) {
    cfg.egress.pac = true;
    cfg.egress.pac_proxy = "eggrd.internal:3128".into();
    cfg.egress.allow = vec![host("example.com", &[]), host(".pypi.org", &[])];
}

#[tokio::test]
async fn the_pac_file_is_served_from_the_default_list() {
    let p = proxy_with(HashMap::new(), on).await;
    for path in ["/proxy.pac", "/wpad.dat"] {
        let out = raw(
            p.addr,
            format!(
                "GET {path} HTTP/1.1\r\nHost: eggrd.internal:3128\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
            WAIT,
        )
        .await;
        assert_eq!(statuses(&out), [200], "{out}");
        assert_eq!(
            header(&out, "content-type"),
            Some("application/x-ns-proxy-autoconfig")
        );
        assert!(out.contains("function FindProxyForURL(url, host)"), "{out}");
        assert!(out.contains("var proxy = \"PROXY eggrd.internal:3128\";"));
        assert!(out.contains("if (h == \"example.com\") return proxy;"));
        assert!(out.contains("if (under(h, \"pypi.org\")) return proxy;"));
        assert!(out.contains("return \"DIRECT\";"));
    }
    // HEAD: the length, no body.
    let out = raw(
        p.addr,
        b"HEAD /proxy.pac HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(statuses(&out), [200], "{out}");
    assert!(!out.contains("FindProxyForURL"), "{out}");
    // Another path is still 405.
    let out = raw(
        p.addr,
        b"GET /other.pac HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(statuses(&out), [405], "{out}");
}

#[tokio::test]
async fn a_client_sources_does_not_admit_is_refused_the_list() {
    let p = proxy_with(HashMap::new(), |cfg| {
        on(cfg);
        cfg.egress.sources = vec!["10.0.0.0/8".into()];
    })
    .await;
    let out = raw(
        p.addr,
        b"GET /proxy.pac HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(statuses(&out), [403], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("source"));
    assert!(!out.contains("example.com"), "{out}");
}

#[tokio::test]
async fn before_managed_modes_first_policy_it_is_the_no_policy_stop() {
    let p = proxy_with(HashMap::new(), on).await;
    p.state
        .policy_pending
        .store(true, std::sync::atomic::Ordering::Release);
    let get = b"GET /proxy.pac HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let out = raw(p.addr, get, WAIT).await;
    assert_eq!(statuses(&out), [503], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("no-policy"));
    assert!(!out.contains("example.com"), "{out}");
    // Once the policy is in, it is served again.
    p.state
        .policy_pending
        .store(false, std::sync::atomic::Ordering::Release);
    let out = raw(p.addr, get, WAIT).await;
    assert_eq!(statuses(&out), [200], "{out}");
}

#[tokio::test]
async fn off_it_is_not_served() {
    let p = proxy_with(HashMap::new(), |cfg| {
        cfg.egress.allow = vec![host("example.com", &[])];
    })
    .await;
    let out = raw(
        p.addr,
        b"GET /proxy.pac HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(statuses(&out), [405], "{out}");
}

#[test]
fn pac_without_the_proxy_to_advertise_does_not_load() {
    let mut cfg = Config::default();
    cfg.egress.enabled = true;
    cfg.egress.pac = true;
    let err = format!("{:#}", Policy::build(&cfg).unwrap_err());
    assert!(err.contains("egress.pac_proxy"), "{err}");
    cfg.egress.pac_proxy = "eggrd:3128".into();
    cfg.egress.pac_otherwise = "SOMEWHERE".into();
    let err = format!("{:#}", Policy::build(&cfg).unwrap_err());
    assert!(err.contains("egress.pac_otherwise"), "{err}");
    // A config file says it the same way.
    let cfg: Config = toml::from_str(
        "[egress]\nenabled = true\npac = true\npac_proxy = \"proxy.corp:3128\"\n\
         pac_otherwise = \"PROXY corp:8080; DIRECT\"\nlog_format = \"both\"\n",
    )
    .unwrap();
    let policy = Policy::build(&cfg).unwrap().unwrap();
    assert!(policy
        .pac
        .as_deref()
        .unwrap()
        .contains("return \"PROXY corp:8080; DIRECT\";"));
    assert_eq!(
        policy.log_format,
        edgeguard::accesslog::EgressLogFormat::Both
    );
}
