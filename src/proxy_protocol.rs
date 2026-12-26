//! The PROXY protocol (v1 and v2), as an L4 load balancer sends it: one header, at the very start
//! of the connection, naming the client the balancer accepted the connection from.
//!
//! A balancer that passes TCP through (AWS NLB, a GCP TCP proxy, HAProxy, F5) cannot add
//! `X-Forwarded-For`, so without this the edge sees every connection as coming from the balancer.
//! [`ProxyProtocol::accept`] reads the header before anything else — before the TLS handshake on
//! a TLS listener, since the header is outside TLS — and hands back the client's address and the
//! bytes it read past the header, for the caller to replay.
//!
//! The header is believed only from `trusted` peers. From anyone else a connection that starts
//! with one is refused: it is a client choosing its own address. One that does not is served as
//! it is, so health checks and other direct callers keep working. Only the bytes needed to tell
//! are read, and a connection without a header gets them back untouched.
//!
//! A v2 header may carry TLVs after the addresses. Two are read, and attached to each of the
//! connection's requests as a [`ProxyTlvs`] extension and the access line's `proxy` field:
//! `PP2_TYPE_SSL` (a TLS-terminating balancer saying how the client connected, and whether its
//! certificate verified) and AWS's VPC endpoint id (`PP2_TYPE_AWS`, subtype
//! `PP2_SUBTYPE_AWS_VPCE_ID`: the PrivateLink endpoint the connection came through). The rest are
//! skipped.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::access::Cidr;

/// The v2 signature.
const V2_SIG: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// What a v1 header starts with.
const V1_START: &[u8] = b"PROXY ";
/// A v1 header is at most this long, CRLF included (the spec's 107).
const V1_MAX: usize = 107;
/// A v2 header past this is refused rather than buffered. The addresses take at most 216 bytes;
/// the rest is TLVs, which balancers keep small (AWS adds a VPC endpoint id).
const V2_MAX: usize = 4096;

/// What became of a connection's first bytes: `edgeguard_proxy_protocol_total{result}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A trusted peer's header named the client: its address is the connection's.
    Proxied,
    /// A trusted peer's header named no client (v2 `LOCAL`, v1 `UNKNOWN`): the balancer's own
    /// health check. The peer's address stands.
    Local,
    /// A trusted peer sent no header: its address stands. A balancer that should be sending one
    /// is not. Never on a listener where the header is optional (the admin listener).
    Missing,
    /// An untrusted peer sent no header: an ordinary direct connection. Where the header is
    /// optional, any peer that sends none.
    Direct,
    /// An untrusted peer sent a header: refused, it would be choosing its own address.
    Untrusted,
    /// A header that does not parse: refused.
    Invalid,
    /// Nothing decisive arrived within the listener's header read timeout: closed.
    Timeout,
}

impl Outcome {
    pub const ALL: [Outcome; 7] = [
        Outcome::Proxied,
        Outcome::Local,
        Outcome::Missing,
        Outcome::Direct,
        Outcome::Untrusted,
        Outcome::Invalid,
        Outcome::Timeout,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Outcome::Proxied => "proxied",
            Outcome::Local => "local",
            Outcome::Missing => "missing",
            Outcome::Direct => "direct",
            Outcome::Untrusted => "untrusted",
            Outcome::Invalid => "invalid",
            Outcome::Timeout => "timeout",
        }
    }

    /// Whether the connection is served.
    pub fn serves(self) -> bool {
        matches!(
            self,
            Outcome::Proxied | Outcome::Local | Outcome::Missing | Outcome::Direct
        )
    }
}

/// `server.proxy_protocol`, compiled.
#[derive(Debug, Clone)]
pub struct ProxyProtocol {
    trusted: Vec<Cidr>,
    /// Whether a trusted peer is expected to send a header, so one without is `missing`. Off on
    /// the admin listener, where the balancer's health checks bring one and every other probe or
    /// scrape comes straight, from addresses that may be trusted too.
    expect_header: bool,
}

/// A connection after its header: the client address to serve it as, and the bytes read past the
/// header, to be replayed before the rest of the stream.
#[derive(Debug)]
pub struct Accepted {
    pub outcome: Outcome,
    pub client: SocketAddr,
    pub rest: Vec<u8>,
    /// What the header's TLVs said, when it named a client and said anything this edge reads.
    /// Only the public listener passes it on to requests; the redirect and admin listeners
    /// read the client's address alone.
    pub tlvs: Option<std::sync::Arc<ProxyTlvs>>,
}

/// What a trusted balancer's PROXY v2 TLVs said about the client's connection to it. Attached to
/// every request on the connection as an extension, and logged as the access line's `proxy`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyTlvs {
    /// `PP2_TYPE_SSL` (`0x20`): how the client connected to the balancer, which terminated TLS.
    pub ssl: Option<ProxySsl>,
    /// `PP2_TYPE_AWS` (`0xEA`) with `PP2_SUBTYPE_AWS_VPCE_ID` (`0x01`): the VPC endpoint the
    /// connection reached an NLB through, e.g. `vpce-0123456789abcdef0`.
    pub aws_vpce_id: Option<String>,
}

impl ProxyTlvs {
    fn is_empty(&self) -> bool {
        self.ssl.is_none() && self.aws_vpce_id.is_none()
    }
}

/// `PP2_TYPE_SSL`'s value: its `client` flags, its `verify` result, and the sub-TLVs a balancer
/// sends with them (each `None` when not sent).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxySsl {
    /// `PP2_CLIENT_SSL`: the client connected over TLS.
    pub tls: bool,
    /// `PP2_CLIENT_CERT_CONN` or `PP2_CLIENT_CERT_SESS`: it presented a certificate, on this
    /// connection or the TLS session it resumed.
    pub client_cert: bool,
    /// The balancer verified that certificate: one was presented and `verify` is `0`.
    pub verified: bool,
    /// `PP2_SUBTYPE_SSL_VERSION`, e.g. `TLSv1.3`.
    pub version: Option<String>,
    /// `PP2_SUBTYPE_SSL_CN`: the client certificate's subject common name.
    pub cn: Option<String>,
    /// `PP2_SUBTYPE_SSL_CIPHER`, e.g. `TLS_AES_128_GCM_SHA256`.
    pub cipher: Option<String>,
    /// `PP2_SUBTYPE_SSL_SIG_ALG`: the certificate's signature algorithm.
    pub sig_alg: Option<String>,
    /// `PP2_SUBTYPE_SSL_KEY_ALG`: the certificate's key algorithm.
    pub key_alg: Option<String>,
}

impl ProxyProtocol {
    /// `None` when off. Fails on no trusted addresses, or a `/0` among them.
    pub fn from_cfg(on: bool, trusted: &[String]) -> Result<Option<ProxyProtocol>> {
        if !on {
            return Ok(None);
        }
        anyhow::ensure!(
            !trusted.is_empty(),
            "server.proxy_protocol_trusted is required with server.proxy_protocol: without it a \
             PROXY header would be believed from anyone, and any client could choose its address"
        );
        let cidrs = trusted
            .iter()
            .map(|t| Cidr::parse(t).context("server.proxy_protocol_trusted"))
            .collect::<Result<Vec<_>>>()?;
        if let Some((text, _)) = trusted.iter().zip(&cidrs).find(|(_, c)| c.is_everything()) {
            anyhow::bail!(
                "server.proxy_protocol_trusted contains {text:?}, every address: any client could \
                 choose its own address. List the load balancer's addresses."
            );
        }
        Ok(Some(ProxyProtocol {
            trusted: cidrs,
            expect_header: true,
        }))
    }

    /// The same trust, for a listener where a header is welcome but not expected: a trusted peer
    /// that sends none is counted as `direct`, not `missing`. The admin listener reads headers
    /// this way, so a balancer's health check there (an NLB's carries a v2 `LOCAL` header) is
    /// answered, while kubelet probes and Prometheus scrapes from the same subnets are ordinary
    /// direct connections and do not fire `EdgeGuardProxyProtocolMissing`.
    pub fn header_optional(&self) -> ProxyProtocol {
        ProxyProtocol {
            expect_header: false,
            ..self.clone()
        }
    }

    pub fn trusts(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.trusted.iter().any(|c| c.contains(peer))
    }

    /// Read just enough of `io` to tell whether it starts with a PROXY header, and the header if
    /// it does. Never fails on what the peer sends: a refused or unreadable connection is an
    /// [`Outcome`] that does not serve. An I/O error is passed up, saying whether the peer had
    /// sent anything before it (a reset straight after connecting has sent nothing).
    pub async fn accept<I: AsyncRead + Unpin>(
        &self,
        io: &mut I,
        peer: SocketAddr,
    ) -> Result<Accepted, ReadFailed> {
        let trusted = self.trusts(peer.ip());
        let (header, rest) = read_header(io).await?;
        let refuse = |outcome| Accepted {
            outcome,
            client: peer,
            rest: Vec::new(),
            tlvs: None,
        };
        Ok(match header {
            Header::None => Accepted {
                outcome: if trusted && self.expect_header {
                    Outcome::Missing
                } else {
                    Outcome::Direct
                },
                client: peer,
                rest,
                tlvs: None,
            },
            _ if !trusted => refuse(Outcome::Untrusted),
            Header::Invalid(_) => refuse(Outcome::Invalid),
            Header::Local => Accepted {
                outcome: Outcome::Local,
                client: peer,
                rest,
                tlvs: None,
            },
            Header::Proxy(client, tlvs) => Accepted {
                outcome: Outcome::Proxied,
                client,
                rest,
                tlvs: (!tlvs.is_empty()).then(|| std::sync::Arc::new(tlvs)),
            },
        })
    }
}

/// A read error before a connection's first bytes decided whether it starts with a header.
#[derive(Debug)]
pub struct ReadFailed {
    pub error: io::Error,
    /// Nothing had been read from the peer: it reset (or failed) before sending a byte.
    pub nothing_read: bool,
}

impl std::fmt::Display for ReadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for ReadFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// What a connection started with.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Header {
    /// No PROXY header: the bytes are the protocol itself (HTTP, a TLS ClientHello).
    None,
    /// A header naming no client.
    Local,
    /// A header naming this client, with what its TLVs said (always empty from v1).
    Proxy(SocketAddr, ProxyTlvs),
    /// A header, or the start of one, that does not parse.
    Invalid(&'static str),
}

/// Read from `io` until its first bytes decide [`Header`]. Returns it with the bytes read past
/// the header (everything read, when there is none). A peer that closes partway through a header
/// gave an invalid one; one that closes before deciding anything gave none. A read error says
/// whether anything had been read before it.
pub(crate) async fn read_header<I: AsyncRead + Unpin>(
    io: &mut I,
) -> Result<(Header, Vec<u8>), ReadFailed> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    loop {
        match parse(&buf) {
            Parse::Done(header, used) => {
                let rest = buf.split_off(used);
                return Ok((header, rest));
            }
            Parse::NotProxy => return Ok((Header::None, buf)),
            Parse::Need => {}
        }
        let n = io.read(&mut chunk).await.map_err(|error| ReadFailed {
            error,
            nothing_read: buf.is_empty(),
        })?;
        if n == 0 {
            // Closed before the header was complete; if nothing at all came, there was none.
            let header = if buf.is_empty() {
                Header::None
            } else {
                Header::Invalid("the connection closed inside the header")
            };
            return Ok((header, Vec::new()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

enum Parse {
    /// A complete header, and how many bytes it took.
    Done(Header, usize),
    /// These bytes are not the start of a header.
    NotProxy,
    /// Not decided yet.
    Need,
}

fn parse(buf: &[u8]) -> Parse {
    if buf.is_empty() {
        return Parse::Need;
    }
    let v2 = buf.len().min(V2_SIG.len());
    if buf[..v2] == V2_SIG[..v2] {
        return if buf.len() < 16 {
            Parse::Need
        } else {
            parse_v2(buf)
        };
    }
    let v1 = buf.len().min(V1_START.len());
    if buf[..v1] == V1_START[..v1] {
        return if buf.len() < V1_START.len() {
            Parse::Need
        } else {
            parse_v1(buf)
        };
    }
    Parse::NotProxy
}

/// `PROXY TCP4 <src> <dst> <sport> <dport>\r\n`, `TCP6` likewise, or `PROXY UNKNOWN …\r\n`.
fn parse_v1(buf: &[u8]) -> Parse {
    let Some(end) = buf.windows(2).position(|w| w == b"\r\n") else {
        return if buf.len() >= V1_MAX {
            Parse::Done(
                Header::Invalid("a v1 header without CRLF in 107 bytes"),
                buf.len(),
            )
        } else {
            Parse::Need
        };
    };
    let used = end + 2;
    if used > V1_MAX {
        return Parse::Done(Header::Invalid("a v1 header over 107 bytes"), used);
    }
    let Ok(line) = std::str::from_utf8(&buf[V1_START.len()..end]) else {
        return Parse::Done(Header::Invalid("a v1 header that is not ASCII"), used);
    };
    let fields: Vec<&str> = line.split(' ').collect();
    let header = match fields.as_slice() {
        ["UNKNOWN", ..] => Header::Local,
        [proto @ ("TCP4" | "TCP6"), src, _dst, sport, _dport] => {
            match (src.parse::<IpAddr>(), sport.parse::<u16>()) {
                (Ok(ip), Ok(port)) if ip.is_ipv4() == (*proto == "TCP4") => {
                    Header::Proxy(SocketAddr::new(ip, port), ProxyTlvs::default())
                }
                _ => Header::Invalid("a v1 header with a bad address or port"),
            }
        }
        _ => Header::Invalid("a v1 header that is not TCP4, TCP6 or UNKNOWN"),
    };
    Parse::Done(header, used)
}

/// The 16-byte v2 preamble — signature, version and command, family and transport, length — then
/// the addresses and any TLVs, of which [`parse_tlvs`] reads those this edge uses.
fn parse_v2(buf: &[u8]) -> Parse {
    let len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let used = 16 + len;
    if used > V2_MAX {
        return Parse::Done(Header::Invalid("a v2 header over 4096 bytes"), buf.len());
    }
    if buf.len() < used {
        return Parse::Need;
    }
    let (version, command) = (buf[12] >> 4, buf[12] & 0x0f);
    if version != 2 {
        return Parse::Done(Header::Invalid("a v2 signature with another version"), used);
    }
    let addrs = &buf[16..used];
    let header = match (command, buf[13] >> 4) {
        // LOCAL: the balancer speaking for itself, a health check. Addresses are to be ignored.
        (0, _) => Header::Local,
        // PROXY over AF_INET: src, dst, sport, dport.
        (1, 1) if addrs.len() >= 12 => {
            let ip = Ipv4Addr::new(addrs[0], addrs[1], addrs[2], addrs[3]);
            let client = SocketAddr::new(IpAddr::V4(ip), u16::from_be_bytes([addrs[8], addrs[9]]));
            match parse_tlvs(&addrs[12..]) {
                Ok(tlvs) => Header::Proxy(client, tlvs),
                Err(why) => Header::Invalid(why),
            }
        }
        // AF_INET6.
        (1, 2) if addrs.len() >= 36 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&addrs[..16]);
            let client = SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                u16::from_be_bytes([addrs[32], addrs[33]]),
            );
            match parse_tlvs(&addrs[36..]) {
                Ok(tlvs) => Header::Proxy(client, tlvs),
                Err(why) => Header::Invalid(why),
            }
        }
        // AF_UNSPEC or AF_UNIX: no address this edge could use; the connection's own stands.
        (1, 0 | 3) => Header::Local,
        (1, 1 | 2) => Header::Invalid("a v2 header too short for its addresses"),
        _ => Header::Invalid("a v2 header with an unknown command or family"),
    };
    Parse::Done(header, used)
}

/// The longest text value kept from a TLV (a common name, a cipher, a VPC endpoint id); longer
/// ones are cut, so a balancer cannot grow every access record.
const MAX_TLV_TEXT: usize = 256;
/// `PP2_TYPE_SSL`.
const PP2_TYPE_SSL: u8 = 0x20;
/// `PP2_TYPE_AWS`, and its VPC endpoint id subtype.
const PP2_TYPE_AWS: u8 = 0xea;
const PP2_SUBTYPE_AWS_VPCE_ID: u8 = 0x01;

/// Split `buf` into TLVs: a type byte, a 2-byte length, then that many bytes. One that runs past
/// the end is an error: the header is not what its sender meant.
fn tlvs(mut buf: &[u8]) -> Result<Vec<(u8, &[u8])>, &'static str> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let [kind, l0, l1, rest @ ..] = buf else {
            return Err("a v2 TLV cut short");
        };
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let value = rest
            .get(..len)
            .ok_or("a v2 TLV that runs past the header")?;
        out.push((*kind, value));
        buf = &rest[len..];
    }
    Ok(out)
}

/// The TLVs after a v2 header's addresses: `PP2_TYPE_SSL` and AWS's VPC endpoint id are read,
/// the first of each counting; any other is skipped. A text value is cut to `MAX_TLV_TEXT`
/// bytes: each is copied into every access record of the connection, and a TLV may be 64 KiB.
fn parse_tlvs(buf: &[u8]) -> Result<ProxyTlvs, &'static str> {
    let text = |v: &[u8]| String::from_utf8_lossy(&v[..v.len().min(MAX_TLV_TEXT)]).into_owned();
    let mut out = ProxyTlvs::default();
    for (kind, value) in tlvs(buf)? {
        match kind {
            PP2_TYPE_SSL if out.ssl.is_none() => {
                let [client, v0, v1, v2, v3, subs @ ..] = value else {
                    return Err("a v2 SSL TLV shorter than its flags");
                };
                let verify = u32::from_be_bytes([*v0, *v1, *v2, *v3]);
                let client_cert = client & 0x06 != 0;
                let mut ssl = ProxySsl {
                    tls: client & 0x01 != 0,
                    client_cert,
                    verified: client_cert && verify == 0,
                    ..ProxySsl::default()
                };
                for (sub, v) in tlvs(subs).map_err(|_| "a v2 SSL sub-TLV that runs past it")? {
                    let slot = match sub {
                        0x21 => &mut ssl.version,
                        0x22 => &mut ssl.cn,
                        0x23 => &mut ssl.cipher,
                        0x24 => &mut ssl.sig_alg,
                        0x25 => &mut ssl.key_alg,
                        _ => continue,
                    };
                    slot.get_or_insert_with(|| text(v));
                }
                out.ssl = Some(ssl);
            }
            PP2_TYPE_AWS if out.aws_vpce_id.is_none() => {
                if let [PP2_SUBTYPE_AWS_VPCE_ID, id @ ..] = value {
                    out.aws_vpce_id = Some(text(id));
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(bytes: &[u8]) -> (Header, Vec<u8>) {
        let mut io = bytes;
        read_header(&mut io).await.unwrap()
    }

    fn v2(command: u8, family: u8, addrs: &[u8]) -> Vec<u8> {
        let mut h = V2_SIG.to_vec();
        h.push(0x20 | command);
        h.push(family << 4 | 1);
        h.extend_from_slice(&(addrs.len() as u16).to_be_bytes());
        h.extend_from_slice(addrs);
        h
    }

    fn inet(src: [u8; 4], sport: u16) -> Vec<u8> {
        let mut a = src.to_vec();
        a.extend_from_slice(&[10, 0, 0, 1]);
        a.extend_from_slice(&sport.to_be_bytes());
        a.extend_from_slice(&443u16.to_be_bytes());
        a
    }

    #[tokio::test]
    async fn requests_and_handshakes_are_not_headers_and_lose_nothing() {
        for start in [
            &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..],
            b"POST /orders HTTP/1.1\r\n",
            b"PUT /x HTTP/1.1\r\n",
            b"PATCH /x HTTP/1.1\r\n",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",
        ] {
            let (header, rest) = read(start).await;
            assert_eq!(header, Header::None, "{start:?}");
            assert!(
                start.starts_with(&rest) && !rest.is_empty(),
                "{start:?}: {rest:?}"
            );
        }
        assert_eq!(read(b"").await, (Header::None, Vec::new()));
    }

    #[tokio::test]
    async fn v1_headers() {
        let (h, rest) =
            read(b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nGET / HTTP/1.1\r\n").await;
        assert_eq!(
            h,
            Header::Proxy("203.0.113.7:51234".parse().unwrap(), ProxyTlvs::default())
        );
        assert_eq!(rest, b"GET / HTTP/1.1\r\n", "what follows is replayed");
        let (h, _) = read(b"PROXY TCP6 2001:db8::7 2001:db8::1 51234 443\r\n").await;
        assert_eq!(
            h,
            Header::Proxy("[2001:db8::7]:51234".parse().unwrap(), ProxyTlvs::default())
        );
        assert_eq!(read(b"PROXY UNKNOWN\r\n").await.0, Header::Local);
        for bad in [
            &b"PROXY TCP4 2001:db8::7 10.0.0.1 1 2\r\n"[..],
            b"PROXY TCP4 203.0.113.7 10.0.0.1 99999 443\r\n",
            b"PROXY UDP4 203.0.113.7 10.0.0.1 1 2\r\n",
            b"PROXY TCP4 203.0.113.7\r\n",
        ] {
            assert!(matches!(read(bad).await.0, Header::Invalid(_)), "{bad:?}");
        }
        let long = [b"PROXY ".as_slice(), &[b'1'; 120]].concat();
        assert!(matches!(read(&long).await.0, Header::Invalid(_)));
        assert!(
            matches!(read(b"PROXY TCP4 1.2").await.0, Header::Invalid(_)),
            "closed inside it"
        );
    }

    #[tokio::test]
    async fn v2_headers() {
        let mut bytes = v2(1, 1, &inet([203, 0, 113, 7], 51234));
        bytes.extend_from_slice(b"\x16\x03\x01");
        let (h, rest) = read(&bytes).await;
        assert_eq!(
            h,
            Header::Proxy("203.0.113.7:51234".parse().unwrap(), ProxyTlvs::default())
        );
        assert_eq!(rest, b"\x16\x03\x01");

        let mut six = [0u8; 36];
        six[..16].copy_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        six[32..34].copy_from_slice(&4321u16.to_be_bytes());
        assert_eq!(
            read(&v2(1, 2, &six)).await.0,
            Header::Proxy("[2001:db8::7]:4321".parse().unwrap(), ProxyTlvs::default())
        );
        // An AWS TLV of another subtype than the VPC endpoint id (here `v`, 0x76) says nothing.
        let mut tlv = inet([198, 51, 100, 9], 80);
        tlv.extend_from_slice(&[0xea, 0x00, 0x04, b'v', b'p', b'c', b'e']);
        assert_eq!(
            read(&v2(1, 1, &tlv)).await.0,
            Header::Proxy("198.51.100.9:80".parse().unwrap(), ProxyTlvs::default())
        );
        assert_eq!(
            read(&v2(0, 1, &inet([1, 2, 3, 4], 5))).await.0,
            Header::Local,
            "LOCAL"
        );
        assert_eq!(read(&v2(1, 0, &[])).await.0, Header::Local, "AF_UNSPEC");

        let mut wrong_version = v2(1, 1, &inet([1, 2, 3, 4], 5));
        wrong_version[12] = 0x11;
        assert!(matches!(read(&wrong_version).await.0, Header::Invalid(_)));
        assert!(
            matches!(read(&v2(1, 1, &[1, 2, 3])).await.0, Header::Invalid(_)),
            "short"
        );
        let mut huge = V2_SIG.to_vec();
        huge.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);
        assert!(
            matches!(read(&huge).await.0, Header::Invalid(_)),
            "oversized"
        );
        assert!(
            matches!(read(&V2_SIG[..8]).await.0, Header::Invalid(_)),
            "closed inside it"
        );
    }

    #[test]
    fn settings_that_would_trust_anyone_are_refused() {
        assert!(ProxyProtocol::from_cfg(false, &[]).unwrap().is_none());
        let err = |t: &[&str]| {
            let t: Vec<String> = t.iter().map(|s| s.to_string()).collect();
            format!("{:#}", ProxyProtocol::from_cfg(true, &t).unwrap_err())
        };
        assert!(err(&[]).contains("proxy_protocol_trusted is required"));
        assert!(err(&["0.0.0.0/0"]).contains("every address"));
        assert!(err(&["nonsense"]).contains("proxy_protocol_trusted"));
        let pp = ProxyProtocol::from_cfg(true, &["10.0.0.0/16".into()])
            .unwrap()
            .unwrap();
        assert!(pp.trusts("10.0.3.4".parse().unwrap()));
        assert!(pp.trusts("::ffff:10.0.3.4".parse().unwrap()));
        assert!(!pp.trusts("10.1.0.1".parse().unwrap()));
    }

    /// Yields its bytes, then a connection reset.
    struct ResetAfter(Vec<u8>);

    impl AsyncRead for ResetAfter {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.0.is_empty() {
                return std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            buf.put_slice(&std::mem::take(&mut this.0));
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_read_error_says_whether_anything_came_first() {
        let err = read_header(&mut ResetAfter(Vec::new())).await.unwrap_err();
        assert!(err.nothing_read, "reset straight after connecting");
        assert_eq!(err.error.kind(), io::ErrorKind::ConnectionReset);
        let err = read_header(&mut ResetAfter(V2_SIG[..6].to_vec()))
            .await
            .unwrap_err();
        assert!(!err.nothing_read, "reset inside a header");
    }

    #[tokio::test]
    async fn where_the_header_is_optional_a_trusted_peer_without_one_is_direct() {
        let pp = ProxyProtocol::from_cfg(true, &["10.0.0.0/16".into()])
            .unwrap()
            .unwrap();
        let admin = pp.header_optional();
        let trusted: SocketAddr = "10.0.3.4:5000".parse().unwrap();
        let other: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let outcome = |pp: &ProxyProtocol, peer, bytes: &'static [u8]| {
            let pp = pp.clone();
            async move {
                let mut io = bytes;
                pp.accept(&mut io, peer).await.unwrap().outcome
            }
        };
        let get = b"GET /__edgeguard/ready HTTP/1.1\r\n";
        assert_eq!(outcome(&pp, trusted, get).await, Outcome::Missing);
        assert_eq!(outcome(&admin, trusted, get).await, Outcome::Direct);
        // Everything else is as strict as the public listener.
        assert_eq!(
            outcome(&admin, trusted, b"PROXY UNKNOWN\r\nGET / HTTP/1.1\r\n").await,
            Outcome::Local
        );
        assert_eq!(
            outcome(&admin, other, b"PROXY UNKNOWN\r\nGET / HTTP/1.1\r\n").await,
            Outcome::Untrusted
        );
        assert_eq!(outcome(&admin, other, get).await, Outcome::Direct);
        assert_eq!(
            outcome(&admin, trusted, b"PROXY HTTP/1.1\r\n").await,
            Outcome::Invalid
        );
    }

    /// An AWS NLB's header for a connection through a PrivateLink endpoint, byte for byte as AWS
    /// documents it: v2 `PROXY` over TCP/IPv4, the client 10.10.1.77:49152 and the NLB's
    /// listener 10.0.4.20:443, then the `0xEA` TLV whose value is subtype `0x01` and the endpoint
    /// id. Built from AWS's description of the layout, not captured from a live NLB.
    const NLB_VPCE: &[u8] = &[
        // Signature.
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
        // v2 PROXY; AF_INET, STREAM; 12 bytes of addresses + 3 + 23 of TLV = 38.
        0x21, 0x11, 0x00, 0x26, // 10.10.1.77 -> 10.0.4.20, 49152 -> 443.
        0x0a, 0x0a, 0x01, 0x4d, 0x0a, 0x00, 0x04, 0x14, 0xc0, 0x00, 0x01, 0xbb,
        // PP2_TYPE_AWS, length 23, PP2_SUBTYPE_AWS_VPCE_ID, "vpce-08d2bf15fac5001c9".
        0xea, 0x00, 0x17, 0x01, b'v', b'p', b'c', b'e', b'-', b'0', b'8', b'd', b'2', b'b', b'f',
        b'1', b'5', b'f', b'a', b'c', b'5', b'0', b'0', b'1', b'c', b'9',
    ];

    #[tokio::test]
    async fn an_nlb_header_names_its_vpc_endpoint() {
        let mut bytes = NLB_VPCE.to_vec();
        bytes.extend_from_slice(b"GET / HTTP/1.1\r\n");
        let (h, rest) = read(&bytes).await;
        assert_eq!(
            h,
            Header::Proxy(
                "10.10.1.77:49152".parse().unwrap(),
                ProxyTlvs {
                    ssl: None,
                    aws_vpce_id: Some("vpce-08d2bf15fac5001c9".into()),
                }
            )
        );
        assert_eq!(rest, b"GET / HTTP/1.1\r\n");

        let pp = ProxyProtocol::from_cfg(true, &["10.0.0.0/8".into()])
            .unwrap()
            .unwrap();
        let mut io = NLB_VPCE;
        let accepted = pp
            .accept(&mut io, "10.0.4.9:3000".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(accepted.outcome, Outcome::Proxied);
        assert_eq!(
            accepted
                .tlvs
                .as_deref()
                .and_then(|t| t.aws_vpce_id.as_deref()),
            Some("vpce-08d2bf15fac5001c9")
        );
    }

    /// One TLV.
    fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
        let mut t = vec![kind];
        t.extend_from_slice(&(value.len() as u16).to_be_bytes());
        t.extend_from_slice(value);
        t
    }

    /// `PP2_TYPE_SSL` as HAProxy's `send-proxy-v2-ssl-cn` sends it: the flags, `verify`, then the
    /// version and common name sub-TLVs.
    fn ssl(client: u8, verify: u32, subs: &[(u8, &str)]) -> Vec<u8> {
        let mut v = vec![client];
        v.extend_from_slice(&verify.to_be_bytes());
        for (sub, text) in subs {
            v.extend(tlv(*sub, text.as_bytes()));
        }
        tlv(0x20, &v)
    }

    #[tokio::test]
    async fn an_ssl_tlv_says_how_the_client_connected() {
        let header = |tlvs: &[u8]| {
            let mut a = inet([203, 0, 113, 7], 51234);
            a.extend_from_slice(tlvs);
            v2(1, 1, &a)
        };
        let tlvs_of = |h: Header| match h {
            Header::Proxy(_, tlvs) => tlvs,
            other => panic!("{other:?}"),
        };
        // TLS with a client certificate the balancer verified, among other TLVs (ALPN, a NOOP
        // pad, a CRC32C) that are skipped.
        let mut t = tlv(0x01, b"h2");
        t.extend(tlv(0x04, &[0; 3]));
        t.extend(ssl(
            0x01 | 0x02,
            0,
            &[
                (0x21, "TLSv1.3"),
                (0x22, "client-7"),
                (0x23, "TLS_AES_128_GCM_SHA256"),
                (0x24, "ECDSA-SHA256"),
                (0x25, "EC256"),
                (0x2f, "unknown"),
            ],
        ));
        t.extend(tlv(0x03, &[0; 4]));
        let got = tlvs_of(read(&header(&t)).await.0);
        assert_eq!(
            got.ssl,
            Some(ProxySsl {
                tls: true,
                client_cert: true,
                verified: true,
                version: Some("TLSv1.3".into()),
                cn: Some("client-7".into()),
                cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                sig_alg: Some("ECDSA-SHA256".into()),
                key_alg: Some("EC256".into()),
            })
        );
        assert_eq!(got.aws_vpce_id, None);

        // A certificate that failed verification, on a resumed session.
        let got = tlvs_of(read(&header(&ssl(0x01 | 0x04, 1, &[]))).await.0)
            .ssl
            .unwrap();
        assert!(got.tls && got.client_cert && !got.verified);
        // No certificate: `verify` is 0, but nothing was verified.
        let got = tlvs_of(read(&header(&ssl(0x01, 0, &[]))).await.0)
            .ssl
            .unwrap();
        assert!(got.tls && !got.client_cert && !got.verified);
        // The first of each TLV counts.
        let mut twice = ssl(0x01, 0, &[(0x21, "TLSv1.3")]);
        twice.extend(ssl(0x00, 0, &[(0x21, "TLSv1.2")]));
        let got = tlvs_of(read(&header(&twice)).await.0).ssl.unwrap();
        assert_eq!(got.version.as_deref(), Some("TLSv1.3"));
        // An AWS TLV of another subtype names no endpoint.
        let got = tlvs_of(read(&header(&tlv(0xea, &[0x02, 1, 2]))).await.0);
        assert_eq!(got, ProxyTlvs::default());
        // A long name is cut, so it cannot grow every record of the connection.
        let long = "c".repeat(4000);
        let got = tlvs_of(read(&header(&ssl(0x01, 0, &[(0x22, &long)]))).await.0)
            .ssl
            .unwrap();
        assert_eq!(got.cn.as_deref(), Some(&long[..MAX_TLV_TEXT]));
    }

    #[tokio::test]
    async fn a_tlv_that_runs_past_the_header_makes_it_invalid() {
        let header = |tlvs: &[u8]| {
            let mut a = inet([203, 0, 113, 7], 51234);
            a.extend_from_slice(tlvs);
            v2(1, 1, &a)
        };
        let invalid = |h: Header| matches!(h, Header::Invalid(_));
        // A TLV claiming 9 bytes with 2 left.
        assert!(invalid(
            read(&header(&[0xea, 0x00, 0x09, 0x01, b'v'])).await.0
        ));
        // A TLV header cut short.
        assert!(invalid(read(&header(&[0x20, 0x00])).await.0));
        // An SSL TLV too short for its flags, and one whose sub-TLV runs past it.
        assert!(invalid(read(&header(&tlv(0x20, &[0x01, 0, 0]))).await.0));
        assert!(invalid(
            read(&header(&tlv(
                0x20,
                &[0x01, 0, 0, 0, 0, 0x22, 0x00, 0x09, b'x']
            )))
            .await
            .0
        ));
        // Over IPv6 too.
        let mut a = vec![0x20; 16];
        a.extend_from_slice(&[0; 16]);
        a.extend_from_slice(&[0, 80, 0, 80]);
        a.extend_from_slice(&[0xea, 0x00, 0x09]);
        assert!(invalid(read(&v2(1, 2, &a)).await.0));
        // From a peer it does not trust, TLVs or not, the header is refused before they matter.
        let pp = ProxyProtocol::from_cfg(true, &["10.0.0.0/8".into()])
            .unwrap()
            .unwrap();
        let mut io = NLB_VPCE;
        let accepted = pp
            .accept(&mut io, "192.0.2.1:3000".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            (accepted.outcome, accepted.tlvs),
            (Outcome::Untrusted, None)
        );
    }
}
