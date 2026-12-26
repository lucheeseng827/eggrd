//! Where a workload may connect out to: `[egress] allow` and `ports`, compiled.
//!
//! A host entry is matched by `hosts.rs`'s matcher ([`NamePattern`], the one
//! `server.allowed_hosts` uses), extended with the `.domain` form and `*`. A `cidr` entry is
//! `access.rs`'s CIDR, matched against an IP literal target (step 4) and against every address a
//! name resolves to (step 5, where it exempts the address from `public_only`). Each entry admits
//! its own `ports`, else the default `ports`.

use std::net::{IpAddr, SocketAddr};

use anyhow::{bail, Result};

use crate::access::Cidr;
use crate::config::EgressEntryCfg;
use crate::hosts::{is_host_name, parse_ip, NameMatch, NamePattern};

/// Why a request was refused: the value of `X-Eggrd-Egress` and of the access log's
/// `egress.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The client is not in `sources` (loopback only, without a list).
    Source,
    /// No entry lists the destination.
    NotListed,
    /// An entry lists the destination, but not on this port.
    Port,
    /// The destination resolves to an address that is not public and no `cidr` entry lists.
    PrivateAddress,
    /// The parent proxy (`egress.parent`) refused it: its answer to `CONNECT` was not a `2xx`, or
    /// it answered a forwarded request `407`.
    ParentRefused,
    /// A forwarded `http://` request to a destination only `connect_only` entries list on that
    /// port: a tunnel may reach it, plain HTTP may not.
    Method,
}

impl Refusal {
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Source => "source",
            Refusal::NotListed => "not-listed",
            Refusal::Port => "port",
            Refusal::PrivateAddress => "private-address",
            Refusal::ParentRefused => "parent-refused",
            Refusal::Method => "method",
        }
    }
}

/// A destination a client asked for: a host name (lowercased, without a trailing dot) or an IP
/// literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Name(String),
    Ip(IpAddr),
}

impl Target {
    /// The host of an authority (`example.com`, `203.0.113.9`, `[2001:db8::1]`), or `None` when
    /// it is neither a host name nor an IP literal. An IPv6 literal must be bracketed.
    pub fn parse(host: &str) -> Option<Target> {
        if host.starts_with('[') {
            return match parse_ip(host) {
                Some(ip @ IpAddr::V6(_)) => Some(Target::Ip(ip)),
                _ => None,
            };
        }
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return Some(Target::Ip(IpAddr::V4(ip)));
        }
        let name = host.strip_suffix('.').unwrap_or(host);
        is_host_name(name).then(|| Target::Name(name.to_ascii_lowercase()))
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Name(name) => f.write_str(name),
            Target::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Target::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

#[derive(Debug, Clone)]
enum Dest {
    /// `*`: any name (never an IP literal).
    AnyName,
    Name(NamePattern),
    Cidr(Cidr),
}

#[derive(Debug, Clone)]
struct Entry {
    dest: Dest,
    /// Empty: the list's default ports.
    ports: Vec<u16>,
    /// `connect_only`: not for a forwarded `http://` request.
    connect_only: bool,
}

/// The compiled list.
#[derive(Debug, Clone, Default)]
pub struct DestList {
    entries: Vec<Entry>,
    default_ports: Vec<u16>,
}

impl DestList {
    /// Compile `allow` and the default `ports`, refusing what cannot be meant: an entry with both
    /// or neither of `host` and `cidr`, an empty host, a host with a scheme, path or port, an
    /// address written as a host, a `cidr` that does not parse, or a port `0`.
    pub fn parse(allow: &[EgressEntryCfg], default_ports: &[u16]) -> Result<DestList> {
        if default_ports.contains(&0) {
            bail!("egress.ports: port 0 is not a port");
        }
        let mut entries = Vec::with_capacity(allow.len());
        for (i, e) in allow.iter().enumerate() {
            let at = format!("egress.allow[{i}]");
            if e.ports.contains(&0) {
                bail!("{at}: port 0 is not a port");
            }
            if e.ports.is_empty() && default_ports.is_empty() {
                bail!("{at}: no ports, and egress.ports is empty");
            }
            let host = e.host.trim();
            let cidr = e.cidr.trim();
            let dest = match (host.is_empty(), cidr.is_empty()) {
                (false, false) => bail!("{at}: either host or cidr, not both"),
                (true, true) => bail!("{at}: an empty host (set host or cidr)"),
                (true, false) => Dest::Cidr(
                    Cidr::parse(cidr)
                        .map_err(|err| anyhow::anyhow!("{at}: cidr {cidr:?}: {err}"))?,
                ),
                (false, true) => parse_host(host)
                    .map_err(|why| anyhow::anyhow!("{at}: host {:?}: {why}", e.host))?,
            };
            entries.push(Entry {
                dest,
                ports: e.ports.clone(),
                connect_only: e.connect_only,
            });
        }
        Ok(DestList {
            entries,
            default_ports: default_ports.to_vec(),
        })
    }

    fn ports<'a>(&'a self, entry: &'a Entry) -> &'a [u16] {
        if entry.ports.is_empty() {
            &self.default_ports
        } else {
            &entry.ports
        }
    }

    /// Step 4 for a `CONNECT`: whether `target:port` is listed. `NotListed` when no entry names
    /// the target, `Port` when one does but not on this port.
    pub fn check(&self, target: &Target, port: u16) -> Result<(), Refusal> {
        self.check_as(target, port, true)
    }

    /// Step 4 for a forwarded `http://` request: as [`DestList::check`], but a `connect_only`
    /// entry does not count; `Method` when only such entries list `target:port`.
    pub fn check_http(&self, target: &Target, port: u16) -> Result<(), Refusal> {
        self.check_as(target, port, false)
    }

    fn check_as(&self, target: &Target, port: u16, connect: bool) -> Result<(), Refusal> {
        let mut named = false;
        let mut connect_only = false;
        for entry in &self.entries {
            let hit = match (&entry.dest, target) {
                (Dest::AnyName, Target::Name(_)) => true,
                (Dest::Name(p), Target::Name(name)) => p.matches_name(name),
                (Dest::Cidr(c), Target::Ip(ip)) => c.contains(*ip),
                _ => false,
            };
            if hit {
                if self.ports(entry).contains(&port) {
                    if connect || !entry.connect_only {
                        return Ok(());
                    }
                    connect_only = true;
                }
                named = true;
            }
        }
        Err(if connect_only {
            Refusal::Method
        } else if named {
            Refusal::Port
        } else {
            Refusal::NotListed
        })
    }

    /// Step 5: whether a `cidr` entry other than a `/0` lists `addr` on its port, which exempts
    /// it from `public_only`. A `/0` lists every address but opens none of the private ones: to
    /// reach an internal range, name it. For a forwarded `http://` request (`connect` false), a
    /// `connect_only` entry does not count.
    pub fn lists_addr(&self, addr: SocketAddr, connect: bool) -> bool {
        self.entries.iter().any(|entry| match &entry.dest {
            Dest::Cidr(c) => {
                (connect || !entry.connect_only)
                    && !c.is_everything()
                    && c.contains(addr.ip())
                    && self.ports(entry).contains(&addr.port())
            }
            _ => false,
        })
    }

    /// For `doctor`: the entries that open everything (`*`, a `/0`), as written.
    pub fn everything(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter_map(|e| match &e.dest {
                Dest::AnyName => Some("*".to_string()),
                Dest::Cidr(c) if c.is_everything() => Some(cidr_text(c)),
                _ => None,
            })
            .collect()
    }

    /// For `doctor`: the `cidr` entries that list addresses that are not public, as written.
    pub fn private_ranges(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter_map(|e| match &e.dest {
                Dest::Cidr(c) if !c.is_everything() && !cidr_is_public(c) => Some(cidr_text(c)),
                _ => None,
            })
            .collect()
    }
}

/// A host entry: `*`, `.example.com`, or what `server.allowed_hosts` accepts as a name.
fn parse_host(host: &str) -> std::result::Result<Dest, &'static str> {
    if host == "*" {
        return Ok(Dest::AnyName);
    }
    if host.contains("://") {
        return Err("a host name, not a URL: drop the scheme");
    }
    if host.contains('/') {
        return Err("a host name, not a URL: drop the path");
    }
    if parse_ip(host).is_some() {
        return Err("an address: list it as cidr");
    }
    if host.contains(':') {
        return Err("a port is not part of the name: set ports");
    }
    if let Some(domain) = host.strip_prefix('.') {
        if domain.starts_with('.') || domain.starts_with("*.") {
            return Err("not a host name");
        }
        return match NamePattern::parse(domain)? {
            NamePattern::Exact(name) => Ok(Dest::Name(NamePattern::Domain(format!(".{name}")))),
            _ => Err("not a host name"),
        };
    }
    NamePattern::parse(host).map(Dest::Name)
}

fn cidr_text(c: &Cidr) -> String {
    match *c {
        Cidr::V4 { base, prefix } => format!("{}/{prefix}", std::net::Ipv4Addr::from(base)),
        Cidr::V6 { base, prefix } => format!("{}/{prefix}", std::net::Ipv6Addr::from(base)),
    }
}

/// The ranges `frontdoor::is_public_addr` refuses, as CIDRs: what `public_only` keeps closed.
/// IPv4-mapped, NAT64 and 6to4 ranges are here whole, since they can carry a private IPv4.
pub(crate) const NOT_PUBLIC: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/127",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Whether no address of the range is one `public_only` refuses.
fn cidr_is_public(c: &Cidr) -> bool {
    !NOT_PUBLIC
        .iter()
        .any(|r| Cidr::parse(r).is_ok_and(|r| r.overlaps(c)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::AllowedHosts;
    use proptest::prelude::*;

    fn host(h: &str) -> EgressEntryCfg {
        EgressEntryCfg {
            host: h.into(),
            ..Default::default()
        }
    }

    fn cidr(c: &str, ports: &[u16]) -> EgressEntryCfg {
        EgressEntryCfg {
            cidr: c.into(),
            ports: ports.to_vec(),
            ..Default::default()
        }
    }

    fn list(entries: &[EgressEntryCfg]) -> DestList {
        DestList::parse(entries, &[443, 80]).unwrap()
    }

    fn name(n: &str) -> Target {
        Target::parse(n).unwrap()
    }

    #[test]
    fn names_wildcards_and_domains_are_matched_as_written() {
        let l = list(&[
            host("example.com"),
            host("*.api.example.com"),
            host(".pypi.org"),
        ]);
        assert_eq!(l.check(&name("example.com"), 443), Ok(()));
        assert_eq!(l.check(&name("Example.COM."), 80), Ok(()));
        assert_eq!(
            l.check(&name("www.example.com"), 443),
            Err(Refusal::NotListed)
        );
        assert_eq!(l.check(&name("eu.api.example.com"), 443), Ok(()));
        assert_eq!(
            l.check(&name("a.eu.api.example.com"), 443),
            Err(Refusal::NotListed)
        );
        assert_eq!(
            l.check(&name("api.example.com"), 443),
            Err(Refusal::NotListed)
        );
        // The domain form: the name itself and every depth under it.
        assert_eq!(l.check(&name("pypi.org"), 443), Ok(()));
        assert_eq!(l.check(&name("files.pypi.org"), 443), Ok(()));
        assert_eq!(l.check(&name("a.b.files.pypi.org"), 443), Ok(()));
        assert_eq!(l.check(&name("notpypi.org"), 443), Err(Refusal::NotListed));
        assert_eq!(
            l.check(&name("pypi.org.evil"), 443),
            Err(Refusal::NotListed)
        );
        // A name is never matched by an address entry, nor an address by a name entry.
        let l = list(&[cidr("203.0.113.0/24", &[]), host("*")]);
        assert_eq!(l.check(&name("anything.example"), 443), Ok(()));
        assert_eq!(
            l.check(&Target::Ip("198.51.100.1".parse().unwrap()), 443),
            Err(Refusal::NotListed),
            "`*` is any name, not any address"
        );
        assert_eq!(
            l.check(&Target::Ip("203.0.113.7".parse().unwrap()), 443),
            Ok(())
        );
    }

    #[test]
    fn a_listed_destination_on_another_port_is_refused_for_the_port() {
        let l = DestList::parse(
            &[
                host("example.com"),
                EgressEntryCfg {
                    host: "git.example.com".into(),
                    ports: vec![22],
                    ..Default::default()
                },
                cidr("203.0.113.0/24", &[8443]),
            ],
            &[443],
        )
        .unwrap();
        assert_eq!(l.check(&name("example.com"), 443), Ok(()));
        assert_eq!(l.check(&name("example.com"), 80), Err(Refusal::Port));
        assert_eq!(l.check(&name("git.example.com"), 22), Ok(()));
        assert_eq!(l.check(&name("git.example.com"), 443), Err(Refusal::Port));
        let ip = Target::Ip("203.0.113.9".parse().unwrap());
        assert_eq!(l.check(&ip, 8443), Ok(()));
        assert_eq!(l.check(&ip, 443), Err(Refusal::Port));
    }

    #[test]
    fn a_cidr_entry_exempts_its_addresses_from_public_only_but_a_slash_zero_does_not() {
        let l = list(&[
            cidr("10.1.0.0/16", &[443]),
            cidr("0.0.0.0/0", &[]),
            cidr("::/0", &[]),
        ]);
        assert!(l.lists_addr("10.1.2.3:443".parse().unwrap(), true));
        assert!(
            !l.lists_addr("10.1.2.3:80".parse().unwrap(), true),
            "its own ports"
        );
        assert!(!l.lists_addr("10.2.0.1:443".parse().unwrap(), true));
        assert!(!l.lists_addr("169.254.169.254:80".parse().unwrap(), true));
        assert!(!l.lists_addr("[fd00::1]:443".parse().unwrap(), true));
        assert_eq!(l.everything(), ["0.0.0.0/0", "::/0"]);
        assert_eq!(l.private_ranges(), ["10.1.0.0/16"]);
    }

    #[test]
    fn a_connect_only_entry_admits_a_tunnel_and_refuses_plain_http() {
        let only = |mut e: EgressEntryCfg| {
            e.connect_only = true;
            e
        };
        let l = list(&[
            only(host(".example.com")),
            host("www.example.com"),
            only(cidr("10.1.0.0/16", &[443])),
        ]);
        let api = name("api.example.com");
        assert_eq!(l.check(&api, 443), Ok(()));
        assert_eq!(l.check_http(&api, 443), Err(Refusal::Method));
        // Off its ports it is `port`, as for a tunnel; off the list `not-listed`.
        assert_eq!(l.check_http(&api, 22), Err(Refusal::Port));
        assert_eq!(
            l.check_http(&name("other.example"), 443),
            Err(Refusal::NotListed)
        );
        // Another entry that is not CONNECT-only lists it: plain HTTP passes.
        assert_eq!(l.check_http(&name("www.example.com"), 443), Ok(()));
        // Its addresses are exempt from public_only for a tunnel only.
        assert!(l.lists_addr("10.1.2.3:443".parse().unwrap(), true));
        assert!(!l.lists_addr("10.1.2.3:443".parse().unwrap(), false));
        assert_eq!(Refusal::Method.reason(), "method");
    }

    #[test]
    fn an_entry_that_cannot_be_meant_is_refused_naming_it() {
        for (entry, why) in [
            (host(""), "empty host"),
            (host("https://example.com"), "scheme"),
            (host("example.com/x"), "path"),
            (host("example.com:443"), "set ports"),
            (host("203.0.113.9"), "list it as cidr"),
            (host("[2001:db8::1]"), "list it as cidr"),
            (host("a.*.example.com"), "first label"),
            (host("..example.com"), "not a host name"),
            (host(".*.example.com"), "not a host name"),
            (host("bad_name.example"), "not a host name"),
            (cidr("10.0.0.0/33", &[]), "cidr"),
            (cidr("not-an-ip", &[]), "cidr"),
            (
                EgressEntryCfg {
                    host: "example.com".into(),
                    cidr: "10.0.0.0/8".into(),
                    ports: vec![],
                    connect_only: false,
                },
                "not both",
            ),
            (
                EgressEntryCfg {
                    host: "example.com".into(),
                    ports: vec![443, 0],
                    ..Default::default()
                },
                "port 0",
            ),
        ] {
            let err = DestList::parse(std::slice::from_ref(&entry), &[443])
                .unwrap_err()
                .to_string();
            assert!(err.contains(why), "{entry:?}: {err}");
            assert!(err.contains("egress.allow[0]"), "names the entry: {err}");
        }
        let err = DestList::parse(&[], &[443, 0]).unwrap_err().to_string();
        assert!(err.contains("egress.ports"), "{err}");
        let err = DestList::parse(&[host("example.com")], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("no ports"), "{err}");
    }

    #[test]
    fn a_target_is_a_name_or_an_ip_literal() {
        assert_eq!(
            Target::parse("Example.com."),
            Some(Target::Name("example.com".into()))
        );
        assert_eq!(
            Target::parse("[2001:db8::1]"),
            Some(Target::Ip("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(Target::parse("2001:db8::1"), None, "bracketed only");
        assert_eq!(Target::parse("[10.0.0.1]"), None);
        assert_eq!(Target::parse("a_b.example"), None);
        assert_eq!(Target::parse(""), None);
        assert_eq!(name("[2001:db8::1]").to_string(), "[2001:db8::1]");
    }

    /// A label as a generator writes one: mostly valid, sometimes not.
    fn label() -> impl Strategy<Value = String> {
        prop_oneof![
            8 => "[a-c][a-c0-9-]{0,3}[a-c0-9]",
            4 => "[a-cA-C]",
            1 => "-[a-c]",
            1 => "[a-c]_",
            1 => Just(String::new()),
        ]
    }

    fn dotted(min: usize, max: usize) -> impl Strategy<Value = String> {
        prop::collection::vec(label(), min..=max).prop_map(|labels| labels.join("."))
    }

    proptest! {
        /// A host entry that `server.allowed_hosts` accepts matches exactly the names B6 serves.
        #[test]
        fn a_name_is_matched_as_allowed_hosts_matches_it(
            wildcard in any::<bool>(),
            trailing_dot in any::<bool>(),
            pattern in dotted(1, 3),
            prefix in dotted(0, 2),
            use_pattern in any::<bool>(),
            other in dotted(1, 4),
        ) {
            let entry = format!(
                "{}{pattern}{}",
                if wildcard { "*." } else { "" },
                if trailing_dot { "." } else { "" }
            );
            // A leading `.` is the egress-only domain form, tested below.
            if entry.starts_with('.') {
                return Ok(());
            }
            let b6 = AllowedHosts::parse(std::slice::from_ref(&entry));
            let egress = DestList::parse(&[host(&entry)], &[443]);
            prop_assert_eq!(b6.is_ok(), egress.is_ok(), "{}", entry);
            let (Ok(b6), Ok(egress)) = (b6, egress) else { return Ok(()) };
            // Names near the pattern as well as unrelated ones.
            let candidate = if use_pattern && !prefix.is_empty() {
                format!("{prefix}.{pattern}")
            } else if use_pattern {
                pattern.clone()
            } else {
                other
            };
            if let Some(Target::Name(bare)) = Target::parse(&candidate) {
                prop_assert_eq!(
                    egress.check(&Target::Name(bare.clone()), 443).is_ok(),
                    b6.allows_bare(&candidate),
                    "{} vs {}", entry, candidate
                );
                prop_assert_eq!(b6.matches_name(&bare), b6.allows_bare(&candidate));
            }
        }

        /// `.domain` matches what `domain` or a `*.` wildcard at some depth would: the name
        /// itself, or any name ending in `.domain`.
        #[test]
        fn a_domain_entry_matches_the_name_and_everything_under_it(
            pattern in dotted(1, 3),
            prefix in dotted(0, 3),
        ) {
            let Ok(l) = DestList::parse(&[host(&format!(".{pattern}"))], &[443]) else {
                return Ok(());
            };
            let candidate = if prefix.is_empty() { pattern.clone() } else { format!("{prefix}.{pattern}") };
            if let Some(t @ Target::Name(_)) = Target::parse(&candidate) {
                prop_assert!(l.check(&t, 443).is_ok(), "{} under .{}", candidate, pattern);
            }
        }
    }
}
