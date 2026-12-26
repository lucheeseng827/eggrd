//! Managed mode: usage the control plane has not acknowledged, kept on disk so a restart does not
//! lose it.
//!
//! A failed usage report puts its delta back in memory for the next one. That held across a long
//! partition, but not across a restart during one: everything served since the partition began
//! was lost. Now the unsent delta is also written beside `control_plane.cache_path`, read back at
//! startup, and removed once a report is accepted.
//!
//! The spool is one record, not a queue: each failed report carries everything still unsent (the
//! last failure's delta, put back, plus what accrued since), so the newest write supersedes the
//! last. Its size is bounded by the delta's shape (per-consumer entries are capped by
//! `metrics.consumer_series_max`), however long the partition lasts, and nothing has to be dropped.
//!
//! Delivery is at least once. A crash after the control plane accepted a report and before the
//! file is removed sends that spooled usage again after the restart.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::ControlPlaneCfg;
use crate::metrics::DrainedUsage;

/// Bumped on any change a reader must understand.
const SPOOL_VERSION: u32 = 1;

/// Where unsent usage is kept, and for which control plane and tenant.
#[derive(Debug, Clone)]
pub struct UsageSpool {
    path: String,
    /// The usage belongs to this control plane's tenant. A spool left by another configuration (a
    /// volume reused across tenants, a moved edge) is not this edge's to report.
    control_plane: String,
    tenant_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SpoolFile {
    version: u32,
    control_plane: String,
    tenant_id: String,
    saved_at: u64,
    usage: DrainedUsage,
}

impl UsageSpool {
    /// The spool for this config: `<cache_path>.usage`, in managed mode with a `cache_path`.
    pub fn from_cfg(cfg: &ControlPlaneCfg) -> Option<UsageSpool> {
        (cfg.enabled && !cfg.cache_path.trim().is_empty()).then(|| UsageSpool {
            path: Self::path_for(&cfg.cache_path),
            control_plane: cfg.url.trim_end_matches('/').to_string(),
            tenant_id: cfg.tenant_id.clone(),
        })
    }

    /// The spool file kept beside the policy cache at `cache_path`.
    pub fn path_for(cache_path: &str) -> String {
        format!("{}.usage", cache_path.trim())
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Keep `unsent` as everything not yet reported, replacing what was there. Written `0600`
    /// (consumer names can be principals) and atomically, so a crash mid-write leaves the last one.
    pub fn save(&self, unsent: &DrainedUsage) -> Result<()> {
        let file = SpoolFile {
            version: SPOOL_VERSION,
            control_plane: self.control_plane.clone(),
            tenant_id: self.tenant_id.clone(),
            saved_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            usage: unsent.clone(),
        };
        let json = serde_json::to_string(&file).context("serializing the usage spool")?;
        crate::selfsigned::replace_private(&self.path, &json)
    }

    /// What a previous run left unsent; `None` when there is nothing to report. A file that does
    /// not load, or was written for another control plane or tenant, is logged and left alone:
    /// the next save replaces it.
    pub fn load(&self) -> Option<DrainedUsage> {
        match self.read() {
            Ok(found) => found.filter(|u| !u.is_empty()),
            Err(e) => {
                warn!(
                    error = format!("{e:#}"),
                    path = %self.path,
                    "ignoring the usage spool; its usage will not be reported"
                );
                None
            }
        }
    }

    fn read(&self) -> Result<Option<DrainedUsage>> {
        if !Path::new(&self.path).exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&self.path)
            .with_context(|| format!("reading {}", self.path))?;
        let file: SpoolFile = serde_json::from_str(&raw).context("not a usage spool file")?;
        anyhow::ensure!(
            file.version == SPOOL_VERSION,
            "written in format version {}, this build reads {SPOOL_VERSION}",
            file.version
        );
        anyhow::ensure!(
            file.control_plane == self.control_plane && file.tenant_id == self.tenant_id,
            "written for control plane {:?} tenant {:?}, this edge reports to {:?} tenant {:?}",
            file.control_plane,
            file.tenant_id,
            self.control_plane,
            self.tenant_id
        );
        Ok(Some(file.usage))
    }

    /// Everything is reported: remove the file. Whether it is gone; a failure is logged, and the
    /// caller tries again after its next accepted report (a restart before then would report the
    /// usage in it again).
    pub fn clear(&self) -> bool {
        match std::fs::remove_file(&self.path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                warn!(
                    error = %e,
                    path = %self.path,
                    "could not remove the usage spool; trying again after the next report"
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::ConsumerUsage;

    fn cfg(dir: &Path, tenant: &str) -> ControlPlaneCfg {
        ControlPlaneCfg {
            enabled: true,
            url: "https://cp.example/".into(),
            tenant_id: tenant.into(),
            edge_token: "x".into(),
            cache_path: dir.join("policy.json").to_string_lossy().into_owned(),
            ..Default::default()
        }
    }

    fn scratch() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "eg-usage-spool-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn usage() -> DrainedUsage {
        DrainedUsage {
            requests: 5,
            ingress_bytes: 100,
            blocked: 2,
            consumers: vec![
                ConsumerUsage {
                    consumer: "apikey:1a2b".into(),
                    requests: 3,
                },
                ConsumerUsage {
                    consumer: "_anon".into(),
                    requests: 2,
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn unsent_usage_is_kept_beside_the_cache_read_back_and_cleared() {
        let dir = scratch();
        let spool = UsageSpool::from_cfg(&cfg(&dir, "t1")).unwrap();
        assert!(spool.path().ends_with("policy.json.usage"));
        assert_eq!(spool.load(), None, "nothing kept yet");

        spool.save(&usage()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(spool.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "consumer names can be principals");
        }
        assert_eq!(spool.load(), Some(usage()));
        assert_eq!(spool.load(), Some(usage()), "reading does not consume it");

        spool.clear();
        assert_eq!(spool.load(), None);
        spool.clear();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn another_tenants_spool_or_a_broken_one_is_not_reported() {
        let dir = scratch();
        UsageSpool::from_cfg(&cfg(&dir, "t1"))
            .unwrap()
            .save(&usage())
            .unwrap();
        let other = UsageSpool::from_cfg(&cfg(&dir, "t2")).unwrap();
        assert_eq!(other.load(), None);

        std::fs::write(other.path(), "not json").unwrap();
        assert_eq!(other.load(), None);
        // The next save replaces it.
        other.save(&usage()).unwrap();
        assert_eq!(other.load(), Some(usage()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_spool_that_could_not_be_removed_says_so() {
        // The report loop keeps trying after its next accepted report rather than leaving the file
        // to be reported again after a restart.
        let dir = scratch();
        let spool = UsageSpool::from_cfg(&cfg(&dir, "t1")).unwrap();
        std::fs::create_dir_all(Path::new(spool.path()).join("blocked")).unwrap();
        assert!(!spool.clear(), "a directory in its place is not removed");
        std::fs::remove_dir_all(spool.path()).unwrap();
        assert!(spool.clear(), "nothing there is nothing to remove");
        spool.save(&usage()).unwrap();
        assert!(spool.clear());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn there_is_no_spool_without_managed_mode_or_a_cache_path() {
        let dir = scratch();
        let mut c = cfg(&dir, "t1");
        c.cache_path = String::new();
        assert!(UsageSpool::from_cfg(&c).is_none());
        let mut c = cfg(&dir, "t1");
        c.enabled = false;
        assert!(UsageSpool::from_cfg(&c).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
