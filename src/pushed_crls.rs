//! CRLs a control plane hands its edges (managed mode): `GET /v3/edge/{tenant}/crls`.
//!
//! A fleet's client CA revokes a certificate once, and the control plane carries the new CRL to
//! every edge, instead of each edge's `crl_paths` file being replaced by hand. Only CRLs travel
//! this way, never CAs. A CRL can only take trust away, while a CA bundle could let a control
//! plane vouch for any certificate, so the CAs stay in each edge's own `ca_path` (as `upstream_tls`
//! stays edge-local). A pushed CRL is used like one in `crl_paths`: rustls checks its signature
//! against the issuer from `ca_path` (or the chain the client sends), so one that a CA did not sign
//! refuses that CA's clients rather than admitting anyone.
//!
//! The set is held once per process ([`PushedCrls::global`]) and read by every client-certificate
//! verifier when it is built ([`crate::client_auth`]): the listener's `[tls.client_auth]` and the
//! load balancer header's `[trusted_client_cert_header]`. A new set makes each verifier rebuild.
//! With `control_plane.cache_path`, the last set is kept beside the policy cache, as
//! `<cache_path>.crls`, and read back at startup, so a restart during an outage does not drop a
//! revocation.

use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use rustls::pki_types::CertificateRevocationListDer;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::certstore::CrlInfo;
use crate::config::ControlPlaneCfg;

/// The most CRLs a set may hold. A fleet has a handful of client CAs; this bounds what a
/// misbehaving control plane can make every edge hold and rebuild from.
pub const MAX_CRLS: usize = 64;

/// The largest response body read from the CRL endpoint. A CRL for a CA that revokes tens of
/// thousands of certificates is a few megabytes.
pub const MAX_BODY: usize = 16 * 1024 * 1024;

/// One CRL as the control plane sends it, and as the cache keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireCrl {
    /// The control plane's name for it: the `crl` label is `control-plane:<id>`.
    pub id: String,
    /// One CRL, PEM.
    pub pem: String,
}

/// The CRL endpoint's answer.
#[derive(Debug, Clone, Deserialize)]
pub struct WireSet {
    pub etag: String,
    pub crls: Vec<WireCrl>,
}

/// One pushed CRL, parsed.
#[derive(Debug, Clone)]
pub struct PushedCrl {
    pub id: String,
    pub pem: String,
    pub der: CertificateRevocationListDer<'static>,
    pub info: CrlInfo,
}

impl PushedCrl {
    /// The `crl` label, and the name in `GET /__edgeguard/tls`.
    pub fn name(&self) -> String {
        format!("control-plane:{}", self.id)
    }
}

/// A set of pushed CRLs and the ETag the control plane served it with.
#[derive(Debug, Clone, Default)]
pub struct PushedSet {
    pub etag: String,
    pub crls: Vec<PushedCrl>,
}

impl PushedSet {
    /// Parse what the control plane sent. Refuses the whole set on any bad entry, so an edge
    /// never applies part of one: a duplicate or malformed id, a PEM that is not exactly one CRL,
    /// or a CRL whose dates do not read.
    pub fn parse(etag: &str, wire: &[WireCrl]) -> Result<PushedSet> {
        anyhow::ensure!(
            wire.len() <= MAX_CRLS,
            "{} CRLs, more than the {MAX_CRLS} an edge takes",
            wire.len()
        );
        let mut crls: Vec<PushedCrl> = Vec::with_capacity(wire.len());
        for w in wire {
            anyhow::ensure!(valid_id(&w.id), "CRL id {:?} is not a valid name", w.id);
            anyhow::ensure!(
                !crls.iter().any(|c| c.id == w.id),
                "CRL id {:?} appears twice",
                w.id
            );
            let mut parsed = rustls_pemfile::crls(&mut w.pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("CRL {:?}: not PEM", w.id))?;
            anyhow::ensure!(
                parsed.len() == 1,
                "CRL {:?}: holds {} CRLs, not one",
                w.id,
                parsed.len()
            );
            let der = parsed.remove(0);
            let info = CrlInfo::from_der(&der).with_context(|| format!("CRL {:?}", w.id))?;
            // The verifier reads every entry and critical extension when it is built, and refuses
            // the whole set on one it cannot: refused here instead, so a set no verifier would take
            // is never held, kept on disk, or acknowledged by its ETag.
            webpki::OwnedCertRevocationList::from_der(&der).map_err(|e| {
                anyhow::anyhow!(
                    "CRL {:?}: not one the certificate verifier can use: {e:?}",
                    w.id
                )
            })?;
            crls.push(PushedCrl {
                id: w.id.clone(),
                pem: w.pem.clone(),
                der,
                info,
            });
        }
        Ok(PushedSet {
            etag: etag.to_string(),
            crls,
        })
    }

    fn wire(&self) -> Vec<WireCrl> {
        self.crls
            .iter()
            .map(|c| WireCrl {
                id: c.id.clone(),
                pem: c.pem.clone(),
            })
            .collect()
    }
}

/// A CRL id: 1 to 128 of `A-Z a-z 0-9 . _ -`. It ends up in a metric label and a log line.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The pushed set, and a signal for the verifiers built from it.
pub struct PushedCrls {
    set: ArcSwap<PushedSet>,
    changed: watch::Sender<u64>,
}

impl PushedCrls {
    pub fn new() -> Arc<PushedCrls> {
        Arc::new(PushedCrls {
            set: ArcSwap::from_pointee(PushedSet::default()),
            changed: watch::channel(0).0,
        })
    }

    /// The process's set. There is one control plane per process, so one set.
    pub fn global() -> Arc<PushedCrls> {
        static GLOBAL: OnceLock<Arc<PushedCrls>> = OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(PushedCrls::new))
    }

    pub fn current(&self) -> Arc<PushedSet> {
        self.set.load_full()
    }

    /// Replace the set. Every verifier watching it rebuilds.
    pub fn replace(&self, set: PushedSet) {
        self.set.store(Arc::new(set));
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Changes after this call.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

/// The on-disk copy of the last set, beside the policy cache.
pub struct Cache {
    path: String,
    control_plane: String,
    tenant_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile {
    version: u32,
    control_plane: String,
    tenant_id: String,
    etag: String,
    saved_at: u64,
    crls: Vec<WireCrl>,
}

const CACHE_VERSION: u32 = 1;

impl Cache {
    /// `<cache_path>.crls`, in managed mode with a `cache_path`.
    pub fn from_cfg(cp: &ControlPlaneCfg) -> Option<Cache> {
        (cp.enabled && !cp.cache_path.is_empty()).then(|| Cache {
            path: format!("{}.crls", cp.cache_path),
            control_plane: cp.url.trim_end_matches('/').to_string(),
            tenant_id: cp.tenant_id.clone(),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn save(&self, set: &PushedSet) -> Result<()> {
        let saved_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let file = CacheFile {
            version: CACHE_VERSION,
            control_plane: self.control_plane.clone(),
            tenant_id: self.tenant_id.clone(),
            etag: set.etag.clone(),
            saved_at,
            crls: set.wire(),
        };
        let json = serde_json::to_string(&file).context("serializing the CRL cache")?;
        crate::selfsigned::replace_private(&self.path, &json)
    }

    /// The cached set; `None` when there is no file. A file written for another control plane or
    /// tenant is refused, as the policy cache's is.
    pub fn load(&self) -> Result<Option<PushedSet>> {
        if !Path::new(&self.path).exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&self.path)
            .with_context(|| format!("reading {}", self.path))?;
        let file: CacheFile = serde_json::from_str(&raw).context("not a CRL cache file")?;
        anyhow::ensure!(
            file.version == CACHE_VERSION,
            "written in format version {}, this build reads {CACHE_VERSION}",
            file.version
        );
        anyhow::ensure!(
            file.control_plane == self.control_plane && file.tenant_id == self.tenant_id,
            "written for {} tenant {}, not this edge's {} tenant {}",
            file.control_plane,
            file.tenant_id,
            self.control_plane,
            self.tenant_id
        );
        PushedSet::parse(&file.etag, &file.crls).map(Some)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A real CRL (rcgen), issued by a throwaway CA, with the given `thisUpdate`/`nextUpdate`
    /// offsets in days from now, revoking `revoked` serials.
    pub(crate) fn crl_pem(ca: &TestCa, this_days: i64, next_days: i64, revoked: &[u64]) -> String {
        crl_pem_scoped(ca, this_days, next_days, revoked, None)
    }

    /// As [`crl_pem`], with an issuing distribution point naming `idp_uri` when given.
    pub(crate) fn crl_pem_scoped(
        ca: &TestCa,
        this_days: i64,
        next_days: i64,
        revoked: &[u64],
        idp_uri: Option<&str>,
    ) -> String {
        let now = time::OffsetDateTime::now_utc();
        let params = rcgen::CertificateRevocationListParams {
            this_update: now + time::Duration::days(this_days),
            next_update: now + time::Duration::days(next_days),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: idp_uri.map(|u| rcgen::CrlIssuingDistributionPoint {
                distribution_point: rcgen::CrlDistributionPoint {
                    uris: vec![u.to_string()],
                },
                scope: None,
            }),
            revoked_certs: revoked
                .iter()
                .map(|s| rcgen::RevokedCertParams {
                    serial_number: rcgen::SerialNumber::from(*s),
                    revocation_time: now,
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        params
            .signed_by(&rcgen::Issuer::from_params(&ca.params, &ca.key))
            .unwrap()
            .pem()
            .unwrap()
    }

    /// A throwaway CA that may sign CRLs.
    pub(crate) struct TestCa {
        pub params: rcgen::CertificateParams,
        pub key: rcgen::KeyPair,
        pub cert: rcgen::Certificate,
    }

    pub(crate) fn test_ca(name: &str) -> TestCa {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        TestCa { params, key, cert }
    }

    /// A CRL whose dates read but whose entries the verifier cannot parse is refused with the
    /// whole set, so it is never held, cached, or acknowledged by its ETag.
    /// A CRL from `ca` whose dates read but whose one revoked entry does not: its serial INTEGER
    /// is made an OCTET STRING, which the verifier's parser refuses.
    pub(crate) fn unreadable_crl_pem(ca: &TestCa) -> String {
        use base64::Engine;
        let good = crl_pem(ca, 0, 7, &[0x7ead_beef_7ead_beef]);
        let mut der = rustls_pemfile::crls(&mut good.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec();
        let serial = [0x02, 0x08, 0x7e, 0xad, 0xbe, 0xef, 0x7e, 0xad, 0xbe, 0xef];
        let at = der.windows(serial.len()).position(|w| w == serial).unwrap();
        der[at] = 0x04;
        assert!(CrlInfo::from_der(&der).is_ok(), "the dates still read");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        format!("-----BEGIN X509 CRL-----\n{b64}\n-----END X509 CRL-----\n")
    }

    #[test]
    fn a_crl_the_verifier_cannot_read_is_refused_though_its_dates_read() {
        let ca = test_ca("fleet");
        let good = crl_pem(&ca, 0, 7, &[0x7ead_beef_7ead_beef]);
        let bad = unreadable_crl_pem(&ca);
        let err = PushedSet::parse(
            "\"e\"",
            &[
                WireCrl {
                    id: "ok".into(),
                    pem: good,
                },
                WireCrl {
                    id: "bad".into(),
                    pem: bad,
                },
            ],
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("\"bad\""), "{err:#}");
    }

    #[test]
    fn a_set_parses_and_names_its_crls() {
        let ca = test_ca("fleet");
        let pem = crl_pem(&ca, 0, 7, &[42]);
        let set = PushedSet::parse(
            "\"e1\"",
            &[WireCrl {
                id: "fleet-ca".into(),
                pem,
            }],
        )
        .unwrap();
        assert_eq!(set.etag, "\"e1\"");
        assert_eq!(set.crls.len(), 1);
        assert_eq!(set.crls[0].name(), "control-plane:fleet-ca");
        assert!(set.crls[0].info.next_update.is_some());
    }

    #[test]
    fn a_bad_entry_refuses_the_whole_set() {
        let ca = test_ca("fleet");
        let good = WireCrl {
            id: "a".into(),
            pem: crl_pem(&ca, 0, 7, &[]),
        };
        let dup = WireCrl {
            id: "a".into(),
            pem: good.pem.clone(),
        };
        assert!(PushedSet::parse("e", &[good.clone(), dup])
            .unwrap_err()
            .to_string()
            .contains("twice"));
        let two = WireCrl {
            id: "b".into(),
            pem: format!("{}{}", good.pem, good.pem),
        };
        assert!(PushedSet::parse("e", &[good.clone(), two]).is_err());
        let junk = WireCrl {
            id: "c".into(),
            pem: "not a crl".into(),
        };
        assert!(PushedSet::parse("e", &[good.clone(), junk]).is_err());
        for bad in ["", "a b", "a/b", "x\"}", &"x".repeat(129)] {
            let w = WireCrl {
                id: bad.to_string(),
                pem: good.pem.clone(),
            };
            assert!(PushedSet::parse("e", &[w]).is_err(), "{bad:?}");
        }
        let many: Vec<WireCrl> = (0..=MAX_CRLS)
            .map(|i| WireCrl {
                id: format!("c{i}"),
                pem: good.pem.clone(),
            })
            .collect();
        assert!(PushedSet::parse("e", &many).is_err());
    }

    #[test]
    fn the_cache_round_trips_and_refuses_another_tenant() {
        let dir = std::env::temp_dir().join(format!(
            "eg-crls-unit-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ControlPlaneCfg {
            enabled: true,
            url: "https://cp.example/".into(),
            tenant_id: "t1".into(),
            cache_path: dir.join("policy.json").display().to_string(),
            ..Default::default()
        };
        let cache = Cache::from_cfg(&cfg).unwrap();
        assert!(cache.path().ends_with("policy.json.crls"));
        assert!(cache.load().unwrap().is_none());
        let ca = test_ca("fleet");
        let set = PushedSet::parse(
            "e9",
            &[WireCrl {
                id: "fleet".into(),
                pem: crl_pem(&ca, 0, 7, &[1]),
            }],
        )
        .unwrap();
        cache.save(&set).unwrap();
        let back = cache.load().unwrap().unwrap();
        assert_eq!(back.etag, "e9");
        assert_eq!(back.crls[0].der, set.crls[0].der);

        let other = Cache::from_cfg(&ControlPlaneCfg {
            tenant_id: "t2".into(),
            ..cfg.clone()
        })
        .unwrap();
        assert!(other.load().is_err());
        assert!(Cache::from_cfg(&ControlPlaneCfg {
            enabled: false,
            ..cfg
        })
        .is_none());
    }
}
