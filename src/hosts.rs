//! `server.allowed_hosts`: the names this edge serves.
//!
//! `Host` is the client's choice. An app that builds a link from it (a password-reset email, a
//! redirect) sends people wherever the client said, and a scanner that addresses the edge by its
//! IP reaches the app as if it were a customer. With a list, a request for any other name is
//! answered `421 Misdirected Request` before the WAF, authentication or a rate limiter spends
//! anything on it.
//!
//! The name checked is the request's effective host (`proxy::effective_host`): an HTTP/2
//! `:authority` or an HTTP/1.1 absolute-form target, else `Host`, the same value the upstream gets
//! as `X-Forwarded-Host`. Matching drops the port and one trailing dot and ignores case. An entry
//! is a name (`app.example.com`), a wildcard covering exactly one more label (`*.example.com`
//! matches `a.example.com`, not `example.com` or `a.b.example.com`), or an IP literal, which is
//! the only way an address is served.

use std::net::IpAddr;

use anyhow::{bail, Result};

/// The parsed list. Empty: every name is served, as before the setting existed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedHosts {
    names: Vec<String>,
    /// For `*.example.com`, `.example.com`.
    wildcard_suffixes: Vec<String>,
    ips: Vec<IpAddr>,
}

impl AllowedHosts {
    /// Parse `server.allowed_hosts`. An entry with a scheme, a path or a port, a bare `*`, a `*`
    /// anywhere but a leading `*.` label, or anything that is not a host name or an IP literal is
    /// refused, naming the entry.
    pub fn parse(entries: &[String]) -> Result<AllowedHosts> {
        let mut hosts = AllowedHosts::default();
        for raw in entries {
            let entry = raw.trim();
            let refuse = |why: &str| -> Result<AllowedHosts> {
                bail!("server.allowed_hosts entry {raw:?}: {why}")
            };
            if entry.is_empty() {
                return refuse("empty");
            }
            if entry.contains("://") {
                return refuse("a host name, not a URL: drop the scheme");
            }
            if entry.contains('/') {
                return refuse("a host name, not a URL: drop the path");
            }
            if entry == "*" || entry == "*." {
                return refuse("every name is what an empty list means; list the names served");
            }
            if let Some(ip) = parse_ip(entry) {
                hosts.ips.push(ip);
                continue;
            }
            if entry.contains(':') {
                return refuse(
                    "a port is not part of the name; every port is checked the same way",
                );
            }
            match NamePattern::parse(entry) {
                Ok(NamePattern::OneLabel(suffix)) => hosts.wildcard_suffixes.push(suffix),
                Ok(NamePattern::Exact(name)) => hosts.names.push(name),
                // `parse` writes no other form.
                Ok(NamePattern::Domain(_)) => return refuse("not a host name"),
                Err(why) => return refuse(why),
            }
        }
        Ok(hosts)
    }

    /// No list: every name is served.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.wildcard_suffixes.is_empty() && self.ips.is_empty()
    }

    /// Whether a request whose effective host is `host` (as sent: port and all) is served. With
    /// an empty list, always; otherwise a request with no host, or one that is not a valid
    /// authority, is not.
    pub fn allows(&self, host: Option<&str>) -> bool {
        if self.is_empty() {
            return true;
        }
        host.and_then(bare_host)
            .is_some_and(|h| self.allows_bare(&h))
    }

    /// [`AllowedHosts::allows`] for a host already without its port.
    pub fn allows_bare(&self, bare: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        let bare = bare.strip_suffix('.').unwrap_or(bare);
        if let Some(ip) = parse_ip(bare) {
            return self.ips.contains(&ip);
        }
        self.matches_name(&bare.to_ascii_lowercase())
    }

    /// Whether every name a configured `name` stands for is served: for `doctor`, about the
    /// certificate's names. A wildcard name (`*.example.com`) is covered only by the same
    /// wildcard; a list of names cannot serve every name under it.
    pub fn covers(&self, name: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        let name = name.trim();
        match name.strip_prefix("*.") {
            Some(rest) => {
                let suffix = format!(".{}", rest.strip_suffix('.').unwrap_or(rest));
                self.wildcard_suffixes
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(&suffix))
            }
            None => self.allows_bare(name),
        }
    }
}

impl NameMatch for AllowedHosts {
    /// The names and wildcards only: an address is matched by [`AllowedHosts::allows_bare`].
    fn matches_name(&self, bare: &str) -> bool {
        self.names.iter().any(|n| n == bare)
            || self
                .wildcard_suffixes
                .iter()
                .any(|suffix| one_label_under(suffix, bare))
    }
}

/// What decides whether a host name is matched: `server.allowed_hosts` ([`AllowedHosts`]) and
/// each name entry of `[egress] allow` ([`NamePattern`]), so the two cannot drift apart.
pub trait NameMatch {
    /// Whether `bare` is matched. `bare` is a host name without its port, lowercased and
    /// without a trailing dot.
    fn matches_name(&self, bare: &str) -> bool;
}

/// One host-name entry, as `server.allowed_hosts` and `[egress] allow` write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamePattern {
    /// `app.example.com`: exactly this name. Holds it lowercased.
    Exact(String),
    /// `*.example.com`: exactly one more label. Holds `.example.com`.
    OneLabel(String),
    /// `.example.com` (egress only): the name and every name under it, at any depth. Holds
    /// `.example.com`.
    Domain(String),
}

impl NamePattern {
    /// A name or a `*.` wildcard, as `server.allowed_hosts` reads one (one trailing dot dropped,
    /// case ignored). The `.domain` form is the caller's to recognise. The error says what is
    /// wrong, without the entry, for the caller to name it.
    pub fn parse(entry: &str) -> std::result::Result<NamePattern, &'static str> {
        let (wildcard, name) = match entry.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, entry),
        };
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.contains('*') {
            return Err("a `*` is only allowed as the whole first label, as in *.example.com");
        }
        if !is_host_name(name) {
            return Err("not a host name");
        }
        let name = name.to_ascii_lowercase();
        Ok(if wildcard {
            NamePattern::OneLabel(format!(".{name}"))
        } else {
            NamePattern::Exact(name)
        })
    }
}

impl NameMatch for NamePattern {
    fn matches_name(&self, bare: &str) -> bool {
        match self {
            NamePattern::Exact(name) => name == bare,
            NamePattern::OneLabel(suffix) => one_label_under(suffix, bare),
            NamePattern::Domain(suffix) => {
                bare == &suffix[1..]
                    || bare
                        .strip_suffix(suffix.as_str())
                        .is_some_and(|under| !under.is_empty())
            }
        }
    }
}

/// `bare` is one label followed by `suffix` (`.example.com`).
fn one_label_under(suffix: &str, bare: &str) -> bool {
    bare.strip_suffix(suffix)
        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

/// `host` without its port, lowercased and without one trailing dot; `None` when it is not a
/// valid authority (an IPv6 literal must be bracketed).
pub(crate) fn bare_host(host: &str) -> Option<String> {
    let host = host.trim();
    let (name, port) = match host.strip_prefix('[') {
        Some(rest) => {
            let close = rest.find(']')?;
            let after = &rest[close + 1..];
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':')?),
            };
            (&host[..close + 2], port)
        }
        None => match host.rsplit_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (host, None),
        },
    };
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    if name.starts_with('[') {
        return parse_ip(name).map(|_| name.to_ascii_lowercase());
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    is_host_name(name).then(|| name.to_ascii_lowercase())
}

/// An IPv4 address, or an IPv6 one with or without brackets.
pub(crate) fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s);
    s.parse().ok()
}

/// Letters, digits, hyphens and dots, with no empty label and no label starting or ending with a
/// hyphen: what a `Host` may name.
pub(crate) fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> AllowedHosts {
        AllowedHosts::parse(&entries.iter().map(|e| e.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn a_listed_name_is_served_in_any_case_with_any_port_and_a_trailing_dot() {
        let hosts = list(&["app.example.com"]);
        for host in [
            "app.example.com",
            "APP.example.com.:443",
            "app.example.com:8443",
            "App.Example.Com.",
        ] {
            assert!(hosts.allows(Some(host)), "{host}");
        }
        for host in [
            "example.com",
            "www.app.example.com",
            "app.example.com.evil",
            "app.example.com:",
            "app.example.com:44a",
            "app.example.com..",
            "203.0.113.9",
            "",
        ] {
            assert!(!hosts.allows(Some(host)), "{host}");
        }
        assert!(
            !hosts.allows(None),
            "a request with no host names nothing served"
        );
    }

    #[test]
    fn a_wildcard_covers_exactly_one_more_label() {
        let hosts = list(&["*.example.com"]);
        assert!(hosts.allows(Some("a.example.com")));
        assert!(hosts.allows(Some("A-1.Example.com:443")));
        assert!(!hosts.allows(Some("example.com")), "not the apex");
        assert!(!hosts.allows(Some("a.b.example.com")), "one label only");
        assert!(!hosts.allows(Some(".example.com")));
        assert!(!hosts.allows(Some("aexample.com")));
    }

    #[test]
    fn an_address_is_served_only_when_listed() {
        let hosts = list(&[
            "app.example.com",
            "203.0.113.9",
            "2001:db8::1",
            "[2001:db8::2]",
        ]);
        assert!(hosts.allows(Some("203.0.113.9")));
        assert!(hosts.allows(Some("203.0.113.9:8080")));
        assert!(hosts.allows(Some("[2001:db8::1]")));
        assert!(hosts.allows(Some("[2001:DB8::2]:443")));
        assert!(!hosts.allows(Some("203.0.113.10")));
        assert!(
            !hosts.allows(Some("2001:db8::1")),
            "an IPv6 Host must be bracketed"
        );
        assert!(!hosts.allows(Some("[2001:db8::1")));
    }

    #[test]
    fn an_empty_list_serves_everything() {
        let hosts = AllowedHosts::default();
        assert!(hosts.allows(Some("203.0.113.9")));
        assert!(hosts.allows(None));
        assert!(hosts.covers("*.example.com"));
    }

    #[test]
    fn an_entry_that_is_not_a_host_is_refused_by_name() {
        for (entry, why) in [
            ("https://app.example.com", "scheme"),
            ("app.example.com/x", "path"),
            ("app.example.com:443", "port"),
            ("*", "empty list"),
            ("a.*.example.com", "first label"),
            ("*example.com", "first label"),
            ("app_example.com", "not a host name"),
            ("", "empty"),
            ("-app.example.com", "not a host name"),
        ] {
            let err = AllowedHosts::parse(&[entry.to_string()])
                .unwrap_err()
                .to_string();
            assert!(err.contains(why), "{entry}: {err}");
            assert!(
                err.contains(&format!("{entry:?}")),
                "names the entry: {err}"
            );
        }
        assert!(AllowedHosts::parse(&["App.Example.COM.".into()]).is_ok());
    }

    #[test]
    fn a_certificate_name_is_covered_only_by_what_serves_all_of_it() {
        let hosts = list(&["app.example.com", "*.api.example.com"]);
        assert!(hosts.covers("app.example.com"));
        assert!(hosts.covers("eu.api.example.com"));
        assert!(hosts.covers("*.api.example.com"));
        assert!(
            !hosts.covers("*.example.com"),
            "a name list is not every name under it"
        );
        assert!(!hosts.covers("www.example.com"));
    }
}
