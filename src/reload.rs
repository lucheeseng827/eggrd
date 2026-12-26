//! Config hot-reload.
//!
//! Watches the config file and, on change, rebuilds the [`Runtime`] and atomically swaps it
//! into the live [`ArcSwap`]. Because only the policy snapshot is replaced — never the
//! listener or the connection pool — in-flight requests finish under the policy they started
//! with and no connections are dropped. A reload that fails to parse/validate is logged and
//! the previous runtime is kept, so a typo can never take the proxy down.
//!
//! A change is noticed by what the file is, not by which name an event carries. The kubelet
//! updates a ConfigMap volume by re-pointing a `..data` symlink, so no event names the config
//! file; editors and `mv`-based saves rename over it. Any change in the file's directory is a
//! cue to look, and the file is reloaded when where its path leads or what it holds differs
//! from the last look.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use notify::{Event, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::config::Config;
use crate::policy::Policy;

/// Watch `path` and hot-reload on every change. Runs until the channel closes; spawn it as a
/// background task. `path` is the config file the binary was started with. In managed mode the
/// file is only the bottom layer: `policy` rebuilds with the control-plane policy on top, so an
/// edit to the file never drops what the control plane pushed.
///
/// `loaded` is the file as startup read it ([`Snapshot::of`], taken before `Config::load`): when
/// the watcher starts and the file differs from it, it was edited in between, and is reloaded at
/// once rather than taken for the starting point.
pub async fn watch(path: PathBuf, policy: Arc<Policy>, loaded: Snapshot) -> Result<()> {
    let reloading = path.clone();
    watch_file(path, loaded.0, move || match reload(&reloading, &policy) {
        Ok(()) => info!(path = %reloading.display(), "config reloaded"),
        Err(e) => error!(
            error = crate::redact::display(&e),
            "config reload failed; keeping previous config"
        ),
    })
    .await
}

/// Call `on_change` each time the file at `path` leads somewhere else or holds something else
/// than at the last look, the first look being `loaded`. Runs until the watcher stops.
async fn watch_file(path: PathBuf, loaded: Seen, mut on_change: impl FnMut()) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<()>(8);

    // notify invokes this closure from its own (non-async) thread on each FS event. Any change in
    // the directory is a cue (reads are not: a reload reads the file); `try_send` so a burst
    // can't block the watcher thread (we coalesce below anyway).
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| match res {
        Ok(event) if crate::certstore::triggers_reload(&event.kind) => {
            let _ = tx.try_send(());
        }
        Ok(_) => {}
        Err(e) => warn!(error = %e, "config watcher error"),
    })
    .context("creating config watcher")?;

    // Watch the *parent directory*, not the file: editors and `mv`-based atomic writes replace
    // the file via rename, which would drop a watch placed on the inode itself, and the kubelet's
    // `..data` swap happens beside the file, not to it.
    let watch_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    watcher
        .watch(&watch_dir, RecursiveMode::NonRecursive)
        .with_context(|| format!("watching {}", watch_dir.display()))?;

    if mounted_on_its_own(&path) {
        warn!(
            path = %path.display(),
            "the config file is mounted on its own (a single-file bind mount, or a Kubernetes \
             subPath): an edit outside the container is not seen here, so it is not hot-reloaded. \
             Mount its directory instead, or restart to apply a change"
        );
    }
    info!(path = %path.display(), "config hot-reload enabled");

    // Watching from here on: anything that changed since startup read the file was missed.
    let mut seen = Seen::of(&path);
    if seen != loaded {
        on_change();
    }
    while rx.recv().await.is_some() {
        // Coalesce the burst of events most editors (and the kubelet) emit per update.
        tokio::time::sleep(Duration::from_millis(200)).await;
        while rx.try_recv().is_ok() {}

        // Another file in the directory, or a write that changed nothing: nothing to reload. A
        // file that does not load is looked at once per change, not on every later event.
        let now = Seen::of(&path);
        if now != seen {
            seen = now;
            on_change();
        }
    }
    drop(watcher);
    Ok(())
}

/// The config file as startup read it: take it before `Config::load` and hand it to [`watch`].
/// Taken before, not after, so an edit in between shows as a difference (and a reload) rather
/// than becoming the baseline.
pub struct Snapshot(Seen);

impl Snapshot {
    pub fn of(path: &Path) -> Snapshot {
        Snapshot(Seen::of(path))
    }
}

/// What a reload would read: where the config path leads (through any symlinks) and a digest of
/// what it holds. `None` for what cannot be read at the moment.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    target: Option<PathBuf>,
    digest: Option<Vec<u8>>,
}

impl Seen {
    fn of(path: &Path) -> Seen {
        Seen {
            target: std::fs::canonicalize(path).ok(),
            digest: std::fs::read(path).ok().map(|bytes| {
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes)
                    .as_ref()
                    .to_vec()
            }),
        }
    }
}

/// Whether the config file is a mount point of its own: a Docker `-v file:file` bind mount or a
/// Kubernetes `subPath` mount. Such a mount pins the inode it was made with, and a change made
/// outside the container lands on another inode, or reaches this one through a directory this
/// edge does not watch. Linux only (it reads the mount table); elsewhere, `false`.
fn mounted_on_its_own(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(real) = std::fs::canonicalize(path) else {
            return false;
        };
        std::fs::read_to_string("/proc/self/mountinfo")
            .is_ok_and(|table| is_mount_point(&table, &real))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

/// Whether `/proc/self/mountinfo` (`table`) lists `path` as a mount point: its fifth field, with
/// the kernel's octal escapes for space, tab, newline and backslash.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_mount_point(table: &str, path: &Path) -> bool {
    table
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .any(|point| Path::new(&unescape_mount_field(point)) == path)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unescape_mount_field(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Reload the config file and rebuild the runtime on it. Pure enough to unit-test: `policy` holds
/// the same `ArcSwap` the request path reads from.
fn reload(path: &Path, policy: &Policy) -> Result<()> {
    let cfg = Config::load(path.to_str()).context("reloading config")?;
    for key in &cfg.unknown_keys {
        warn!("{key}: it is ignored, so its setting keeps the default");
    }
    // Only the file sets `[server]` (a pushed policy keeps the local one), so a reload is the one
    // way a running edge comes to believe every peer.
    let trusts_any_peer =
        crate::proxy::Forwarders::from_cfg(&cfg.server).is_ok_and(|f| f.trusts_any_peer());
    policy.set_local(cfg).context("rebuilding runtime")?;
    if trusts_any_peer {
        warn!("{}", crate::proxy::Forwarders::TRUSTS_ANY_PEER);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "eg-reload-{name}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Watch `path`, counting the reloads it would make.
    async fn counting(path: PathBuf) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let reloads = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reloads);
        let baseline = Seen::of(&path);
        let task = tokio::spawn(async move {
            let _ = watch_file(path, baseline, move || {
                count.fetch_add(1, Ordering::SeqCst);
            })
            .await;
        });
        // Let the watcher start before anything changes.
        tokio::time::sleep(Duration::from_millis(300)).await;
        (reloads, task)
    }

    /// Wait for `reloads` to reach `want`, then a little longer to see it stays there.
    async fn settles_at(reloads: &AtomicUsize, want: usize, what: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while reloads.load(Ordering::SeqCst) < want && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(reloads.load(Ordering::SeqCst), want, "{what}");
    }

    /// The kubelet's layout for a ConfigMap volume: the file is a symlink through `..data`, which
    /// points at a timestamped directory, and an update re-points `..data` by renaming a new
    /// symlink over it. No event names the config file.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_configmap_update_reloads_once_and_another_file_reloads_nothing() {
        let dir = scratch("kubelet");
        let version = |n: u32, body: &str| {
            let v = dir.join(format!("..2026_11_06_09_00_0{n}.000000001"));
            std::fs::create_dir_all(&v).unwrap();
            std::fs::write(v.join("edgeguard.toml"), body).unwrap();
            v
        };
        let first = version(1, "[ratelimit]\nenabled = false\n");
        std::os::unix::fs::symlink(first.file_name().unwrap(), dir.join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/edgeguard.toml", dir.join("edgeguard.toml")).unwrap();
        let (reloads, task) = counting(dir.join("edgeguard.toml")).await;

        std::fs::write(dir.join("notes.txt"), "unrelated").unwrap();
        std::fs::write(dir.join("other.toml"), "[server]\n").unwrap();
        settles_at(&reloads, 0, "another file in the directory").await;

        // The kubelet's swap: a new version, a `..data_tmp` link to it renamed over `..data`,
        // then the old version removed.
        let second = version(2, "[ratelimit]\nenabled = true\n");
        std::os::unix::fs::symlink(second.file_name().unwrap(), dir.join("..data_tmp")).unwrap();
        std::fs::rename(dir.join("..data_tmp"), dir.join("..data")).unwrap();
        std::fs::remove_dir_all(&first).unwrap();
        settles_at(&reloads, 1, "one ConfigMap update").await;

        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A plain file still reloads on an in-place write and on an editor's save by rename, and a
    /// write that leaves it as it was reloads nothing.
    #[tokio::test]
    async fn a_plain_file_reloads_on_a_write_or_a_save_by_rename() {
        let dir = scratch("plain");
        let path = dir.join("edgeguard.toml");
        std::fs::write(&path, "[ratelimit]\nenabled = false\n").unwrap();
        let (reloads, task) = counting(path.clone()).await;

        std::fs::write(&path, "[ratelimit]\nenabled = true\n").unwrap();
        settles_at(&reloads, 1, "an in-place write").await;

        std::fs::write(
            dir.join(".edgeguard.toml.swp"),
            "[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        std::fs::rename(dir.join(".edgeguard.toml.swp"), &path).unwrap();
        settles_at(&reloads, 2, "a save by rename").await;

        std::fs::write(&path, "[ratelimit]\nenabled = false\n").unwrap();
        settles_at(&reloads, 2, "a write that changed nothing").await;

        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An edit between startup reading the file and the watcher starting is not lost: the
    /// watcher compares with what startup read and reloads once.
    #[tokio::test]
    async fn an_edit_made_before_the_watcher_starts_is_reloaded() {
        let dir = scratch("early");
        let path = dir.join("edgeguard.toml");
        std::fs::write(&path, "[ratelimit]\nenabled = false\n").unwrap();
        let loaded = Snapshot::of(&path);
        std::fs::write(&path, "[ratelimit]\nenabled = true\n").unwrap();
        let reloads = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reloads);
        let task = tokio::spawn(async move {
            let _ = watch_file(path, loaded.0, move || {
                count.fetch_add(1, Ordering::SeqCst);
            })
            .await;
        });
        settles_at(&reloads, 1, "the edit made before watching").await;
        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mount_point_is_read_from_the_mount_table() {
        let table = "\
23 28 0:22 / /proc rw,relatime - proc proc rw
812 790 0:53 /edgeguard.toml /etc/edgeguard/edgeguard.toml ro,relatime - ext4 /dev/sda1 rw
813 790 0:53 /my\\040config.toml /etc/my\\040edge/config.toml ro - ext4 /dev/sda1 rw
";
        assert!(is_mount_point(
            table,
            Path::new("/etc/edgeguard/edgeguard.toml")
        ));
        assert!(is_mount_point(table, Path::new("/etc/my edge/config.toml")));
        assert!(!is_mount_point(table, Path::new("/etc/edgeguard")));
        assert!(!is_mount_point(
            table,
            Path::new("/etc/edgeguard/other.toml")
        ));
        assert!(!is_mount_point("", Path::new("/proc")));
    }

    #[test]
    fn a_file_in_a_directory_is_not_mounted_on_its_own() {
        let dir = scratch("own-mount");
        let path = dir.join("edgeguard.toml");
        std::fs::write(&path, "").unwrap();
        assert!(!mounted_on_its_own(&path));
        assert!(!mounted_on_its_own(&dir.join("absent.toml")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_swaps_in_new_policy_and_rejects_bad_config() {
        let dir = std::env::temp_dir().join(format!("edgeguard-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("edgeguard.toml");

        // Initial config: rate limiting disabled.
        std::fs::write(&path, "[ratelimit]\nenabled = false\n").unwrap();
        let local = Arc::new(Config::load(path.to_str()).unwrap());
        let initial = crate::build_runtime(Arc::clone(&local)).unwrap();
        assert!(initial.ip_limiter.is_none());
        let swap = Arc::new(arc_swap::ArcSwap::from_pointee(initial));
        let policy = Policy::new(local, Arc::clone(&swap), Arc::default()).unwrap();

        // A good reload turns rate limiting on — the swap reflects it.
        std::fs::write(
            &path,
            "[ratelimit]\nenabled = true\nrate = \"10/sec\"\nburst = 5\n",
        )
        .unwrap();
        reload(&path, &policy).unwrap();
        assert!(swap.load().ip_limiter.is_some());

        // A broken reload (invalid rate) is an error and must NOT clobber the live policy.
        let mut f = std::fs::File::create(&path).unwrap();
        write!(
            f,
            "[ratelimit]\nenabled = true\nrate = \"0/sec\"\nburst = 5\n"
        )
        .unwrap();
        drop(f);
        assert!(reload(&path, &policy).is_err());
        assert!(swap.load().ip_limiter.is_some()); // previous (working) policy retained

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reload_whose_key_list_names_no_key_keeps_the_running_config() {
        let dir = scratch("orphan-key-list");
        let path = dir.join("edgeguard.toml");
        let with = |ratelimit: &str, list: &str| {
            format!(
                "{ratelimit}\n[auth]\napi_keys = [{{ name = \"ci-runner\", key = \"k-1\" }}]\n\
                 [egress]\nauth = \"basic\"\n[[egress.principal]]\nname = \"{list}\"\n\
                 allow = [{{ host = \"a.test\" }}]\n"
            )
        };
        std::fs::write(
            &path,
            with("[ratelimit]\nenabled = false", "apikey:ci-runner"),
        )
        .unwrap();
        let local = Arc::new(Config::load(path.to_str()).unwrap());
        let swap = Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::build_runtime(Arc::clone(&local)).unwrap(),
        ));
        let policy = Policy::new(local, Arc::clone(&swap), Arc::default()).unwrap();

        // The list now names an id no key has (as after the bare-key id change), and the same
        // edit turns rate limiting on: refused whole, the running config kept.
        std::fs::write(
            &path,
            with(
                "[ratelimit]\nenabled = true\nrate = \"10/sec\"\nburst = 5",
                "apikey:00000000deadbeef",
            ),
        )
        .unwrap();
        let e = format!("{:#}", reload(&path, &policy).unwrap_err());
        assert!(e.contains("names no configured API key"), "{e}");
        assert!(e.contains("auth.api_keys[0] = apikey:ci-runner"), "{e}");
        assert!(
            swap.load().ip_limiter.is_none(),
            "the running config is kept"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn under_a_pushed_auth_a_reload_refuses_the_file_a_restart_would() {
        let dir = scratch("orphan-key-list-pushed");
        let path = dir.join("edgeguard.toml");
        let with = |list: &str| {
            format!(
                "[auth]\napi_keys = [{{ name = \"ci-runner\", key = \"k-1\" }}]\n\
                 [egress]\nauth = \"basic\"\n[[egress.principal]]\nname = \"{list}\"\n\
                 allow = [{{ host = \"a.test\" }}]\n"
            )
        };
        std::fs::write(&path, with("apikey:ci-runner")).unwrap();
        let local = Arc::new(Config::load(path.to_str()).unwrap());
        let swap = Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::build_runtime(Arc::clone(&local)).unwrap(),
        ));
        let policy = Policy::new(local, Arc::clone(&swap), Arc::default()).unwrap();
        // The control plane's `[auth]` replaces the file's: its keys bind no local list.
        policy
            .apply_pushed(crate::policy::Pushed {
                etag: "\"p1\"".into(),
                body: "[auth]\nmode = \"apikey\"\n\
                       api_keys = [{ name = \"ops\", key = \"k-pushed\" }]\n"
                    .into(),
            })
            .unwrap();
        let running = || swap.load().cfg.egress.principal[0].name.clone();
        assert!(swap.load().cfg.auth.from_control_plane);

        // A file that still checks out on its own reloads as before.
        std::fs::write(&path, with("apikey:ci-runner").replace("a.test", "b.test")).unwrap();
        reload(&path, &policy).unwrap();
        assert_eq!(swap.load().cfg.egress.principal[0].allow[0].host, "b.test");

        // A list that names no key of the file's own: the merged config alone would take it (the
        // pushed `[auth]` skips the check), but a restart builds the file on its own first and
        // refuses it, so the reload refuses it too and the running config is kept.
        std::fs::write(&path, with("apikey:00000000deadbeef")).unwrap();
        let e = format!("{:#}", reload(&path, &policy).unwrap_err());
        assert!(e.contains("names no configured API key"), "{e}");
        assert!(e.contains("as a restart loads it"), "{e}");
        assert_eq!(running(), "apikey:ci-runner", "the running config is kept");
        assert!(
            swap.load().cfg.auth.from_control_plane,
            "and its pushed auth"
        );

        // The same file, at a restart: `build_state` on the file alone refuses it.
        let restart = Config::load(path.to_str()).unwrap();
        let e = match crate::build_state(Arc::new(restart)) {
            Ok(_) => panic!("a restart on this file must be refused"),
            Err(e) => format!("{e:#}"),
        };
        assert!(e.contains("names no configured API key"), "{e}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
