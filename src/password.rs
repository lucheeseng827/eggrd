//! Checking an HTTP Basic password without stalling the edge.
//!
//! An argon2 hash is slow on purpose: about 20 ms and 19 MiB with the parameters `edgeguard
//! --hash` uses, so guessing passwords from a stolen hash is slow too. Checked inline on a
//! request, that cost lands on the async worker every other connection on it is waiting for, and
//! every request pays it again. [`PasswordChecks`] instead:
//!
//! - **remembers a password that checked out**, for [`REMEMBER_FOR`], by an HMAC of the user, the
//!   stored hash and the password under a key made at startup. A client's next requests cost a
//!   lookup, the password itself is not kept, and a new hash for the user (a password change on
//!   reload) does not match what was remembered for the old one. A wrong password is never
//!   remembered. The memory is the process's, not one runtime's, so a reload or a pushed policy
//!   does not send every signed-in client back to a hash at the same moment;
//! - **checks the same credentials once at a time**: requests that carry them while they are being
//!   checked wait for that check rather than starting their own, so a browser opening a page with
//!   dozens of requests at once costs one hash;
//! - **hashes on the blocking pool, a bounded number at a time**. A request that needs one more
//!   while all are taken gets [`Check::Busy`] (a `503` with `Retry-After`) at once, not a place in
//!   a queue: that bounds what a stream of wrong passwords costs in memory and CPU, and none of it
//!   is spent on the workers.
//!
//! A user that does not exist is checked against a stand-in with the same parameters as a real
//! user's hash ([`stand_in_for`]), so how long a refusal takes does not tell which names exist.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use argon2::password_hash::{Output, SaltString};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::sync::{watch, Semaphore};

/// How long a password that checked out is believed without hashing it again.
pub const REMEMBER_FOR: Duration = Duration::from_secs(5 * 60);

/// How many verified credentials are remembered at most. Past it, the one closest to expiry goes.
const MAX_REMEMBERED: usize = 1024;

/// Hashes running at once when `auth.max_concurrent_hashes` is 0: the CPUs, at most this many.
const AUTO_MAX_HASHES: usize = 4;

/// The most `auth.max_concurrent_hashes` may ask for: some 19 GiB of hashing at once.
const MAX_HASHES: usize = 1024;

/// What checking a password came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Valid,
    Invalid,
    /// Every hashing slot was taken: the password was not checked.
    Busy,
}

/// A credential's digest: what the cache and the in-flight checks are keyed by.
type Tag = [u8; 32];

/// The Basic-auth password checks of one runtime (one config); see the module docs. The reverse
/// proxy's Basic auth and the egress listener's `Proxy-Authorization` each have their own, so a
/// flood on one never takes the other's slots.
#[derive(Clone)]
pub struct PasswordChecks {
    inner: Arc<Inner>,
}

struct Inner {
    memory: Arc<Memory>,
    /// Checks being hashed now, which a request for the same credentials waits on.
    pending: Mutex<HashMap<Tag, watch::Receiver<Option<bool>>>>,
    slots: Arc<Semaphore>,
    /// Hashes run, for tests to tell a remembered answer from a computed one.
    hashed: AtomicU64,
}

/// The credentials that checked out, and the key their tags are made with.
struct Memory {
    key: hmac::Key,
    /// Each credential's tag, and when it stops counting.
    remembered: Mutex<HashMap<Tag, Instant>>,
    remember_for: Duration,
}

/// The process's [`Memory`], shared by every runtime it builds: a reload rebuilds the checks (their
/// slots follow `auth.max_concurrent_hashes`) but keeps who has signed in. Sharing is safe because
/// a tag binds the stored hash: a changed password matches nothing remembered for the old one, and
/// a user that is gone is never looked up.
fn shared_memory() -> Result<Arc<Memory>> {
    static SHARED: OnceLock<Option<Arc<Memory>>> = OnceLock::new();
    SHARED
        .get_or_init(|| Memory::new(REMEMBER_FOR).ok().map(Arc::new))
        .clone()
        .ok_or_else(|| anyhow!("no randomness for the Basic-auth password cache's key"))
}

impl PasswordChecks {
    /// `max_concurrent` hashes at most at once; 0 is the CPUs this process may use, at most
    /// [`AUTO_MAX_HASHES`].
    pub fn new(max_concurrent: usize) -> Result<PasswordChecks> {
        PasswordChecks::with(max_concurrent, shared_memory()?)
    }

    /// With a memory of its own, `remember_for` long: for tests, which the process's would mix.
    #[cfg(test)]
    fn with_memory(max_concurrent: usize, remember_for: Duration) -> Result<PasswordChecks> {
        PasswordChecks::with(max_concurrent, Arc::new(Memory::new(remember_for)?))
    }

    fn with(max_concurrent: usize, memory: Arc<Memory>) -> Result<PasswordChecks> {
        let slots = match max_concurrent {
            0 => std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(AUTO_MAX_HASHES),
            n => {
                anyhow::ensure!(
                    n <= MAX_HASHES,
                    "auth.max_concurrent_hashes = {n} is more than {MAX_HASHES}: each hash holds \
                     about 19 MiB while it runs"
                );
                n
            }
        };
        Ok(PasswordChecks {
            inner: Arc::new(Inner {
                memory,
                pending: Mutex::new(HashMap::new()),
                slots: Arc::new(Semaphore::new(slots)),
                hashed: AtomicU64::new(0),
            }),
        })
    }

    /// Whether `password` matches `stored`, an argon2 PHC string, for `user`.
    pub async fn check(&self, user: &str, stored: &str, password: &str) -> Check {
        let inner = &self.inner;
        let tag = inner.memory.tag(user, stored, password);
        if inner.memory.recalls(&tag) {
            return Check::Valid;
        }
        let (mut answer, start) = {
            let mut pending = lock(&inner.pending);
            match pending.get(&tag) {
                Some(answer) => (answer.clone(), None),
                None => {
                    let Ok(slot) = Arc::clone(&inner.slots).try_acquire_owned() else {
                        return Check::Busy;
                    };
                    let (tx, answer) = watch::channel(None);
                    pending.insert(tag, answer.clone());
                    (answer, Some((slot, tx)))
                }
            }
        };
        if let Some((slot, tx)) = start {
            let settled = Settled {
                inner: Arc::clone(inner),
                tag,
            };
            let (stored, password) = (stored.to_owned(), password.to_owned());
            // Detached: a client that hangs up does not stop the hash, and the slot is held until
            // the hash is done, so the bound holds for work no one is waiting for any more. The
            // slot goes back, and the check off the in-flight list, before the answer: whoever
            // the answer wakes finds the slot free, and its next request is checked afresh rather
            // than handed this answer again.
            tokio::task::spawn_blocking(move || {
                let valid = verify(&stored, &password);
                settled.inner.hashed.fetch_add(1, Ordering::Relaxed);
                if valid {
                    settled.inner.memory.remember(tag);
                }
                drop(slot);
                drop(settled);
                let _ = tx.send(Some(valid));
            });
        }
        let valid = answer.wait_for(Option::is_some).await.map(|valid| *valid);
        match valid {
            Ok(Some(true)) => Check::Valid,
            Ok(_) => Check::Invalid,
            // The hash panicked before it answered: say so the way a full house is said.
            Err(_) => Check::Busy,
        }
    }

    /// How many hashes these checks have run.
    pub fn hashed(&self) -> u64 {
        self.inner.hashed.load(Ordering::Relaxed)
    }

    /// Hold every hashing slot until the permit is dropped, as a flood of checks would.
    #[cfg(test)]
    pub(crate) fn take_every_slot(&self) -> tokio::sync::OwnedSemaphorePermit {
        let slots = self.inner.slots.available_permits() as u32;
        Arc::clone(&self.inner.slots)
            .try_acquire_many_owned(slots)
            .expect("no check is running")
    }
}

impl Memory {
    fn new(remember_for: Duration) -> Result<Memory> {
        Ok(Memory {
            key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .map_err(|_| anyhow!("no randomness for the Basic-auth password cache's key"))?,
            remembered: Mutex::new(HashMap::new()),
            remember_for,
        })
    }

    fn tag(&self, user: &str, stored: &str, password: &str) -> Tag {
        let mut mac = hmac::Context::with_key(&self.key);
        // Length-prefixed, so no two different triples run together into the same bytes.
        for part in [user, stored, password] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        let mut tag = [0u8; 32];
        tag.copy_from_slice(mac.sign().as_ref());
        tag
    }

    fn recalls(&self, tag: &Tag) -> bool {
        let mut remembered = lock(&self.remembered);
        match remembered.get(tag) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                remembered.remove(tag);
                false
            }
            None => false,
        }
    }

    fn remember(&self, tag: Tag) {
        let now = Instant::now();
        let mut remembered = lock(&self.remembered);
        if remembered.len() >= MAX_REMEMBERED && !remembered.contains_key(&tag) {
            remembered.retain(|_, until| *until > now);
            if remembered.len() >= MAX_REMEMBERED {
                let soonest = remembered.iter().min_by_key(|(_, until)| **until);
                if let Some(soonest) = soonest.map(|(tag, _)| *tag) {
                    remembered.remove(&soonest);
                }
            }
        }
        remembered.insert(tag, now + self.remember_for);
    }
}

/// Takes a finished (or panicked) check off the in-flight list, so the next request for the same
/// credentials starts its own.
struct Settled {
    inner: Arc<Inner>,
    tag: Tag,
}

impl Drop for Settled {
    fn drop(&mut self) {
        lock(&self.inner.pending).remove(&self.tag);
    }
}

/// A lock that a panic elsewhere does not poison for good: what is behind it is a cache.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The hash itself: whether `password` matches the PHC string `stored`, with its own parameters.
pub fn verify(stored: &str, password: &str) -> bool {
    match PasswordHash::new(stored) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// A PHC string with `stored`'s algorithm, version and parameters, and a random salt and output,
/// which no password matches: checking a user that does not exist against it costs what checking
/// one that does costs. `None` when `stored` does not parse.
pub fn stand_in_for(stored: &str) -> Option<String> {
    let real = PasswordHash::new(stored).ok()?;
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt).ok()?;
    let salt = SaltString::encode_b64(&salt).ok()?;
    let mut output = vec![0u8; real.hash?.len()];
    rng.fill(&mut output).ok()?;
    let stand_in = PasswordHash {
        salt: Some(salt.as_salt()),
        hash: Some(Output::new(&output).ok()?),
        ..real
    };
    Some(stand_in.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::hash_password;

    #[tokio::test]
    async fn a_password_that_checked_out_is_not_hashed_again() {
        let stored = hash_password("hunter2").unwrap();
        let checks = PasswordChecks::new(1).unwrap();
        assert_eq!(
            checks.check("admin", &stored, "hunter2").await,
            Check::Valid
        );
        assert_eq!(
            checks.check("admin", &stored, "hunter2").await,
            Check::Valid
        );
        assert_eq!(
            checks.hashed(),
            1,
            "the second request is answered from memory"
        );
    }

    #[tokio::test]
    async fn a_wrong_password_is_hashed_every_time_and_never_remembered() {
        let stored = hash_password("hunter2").unwrap();
        let checks = PasswordChecks::with_memory(1, REMEMBER_FOR).unwrap();
        assert_eq!(checks.check("admin", &stored, "nope").await, Check::Invalid);
        assert_eq!(checks.check("admin", &stored, "nope").await, Check::Invalid);
        assert_eq!(checks.hashed(), 2);
        assert!(lock(&checks.inner.memory.remembered).is_empty());
    }

    #[tokio::test]
    async fn what_was_remembered_is_for_that_user_hash_and_password_only() {
        let stored = hash_password("hunter2").unwrap();
        let checks = PasswordChecks::new(1).unwrap();
        assert_eq!(
            checks.check("admin", &stored, "hunter2").await,
            Check::Valid
        );
        // The same password under a new hash (changed on reload) is checked again: here a hash of
        // another password, so the old one no longer gets in.
        let changed = hash_password("correct horse").unwrap();
        assert_eq!(
            checks.check("admin", &changed, "hunter2").await,
            Check::Invalid
        );
        assert_eq!(
            checks.check("admin", &changed, "correct horse").await,
            Check::Valid
        );
        // Another user name with the first hash is not the remembered credential either.
        assert_eq!(checks.check("root", &stored, "hunter2").await, Check::Valid);
        assert_eq!(checks.hashed(), 4);
    }

    #[tokio::test]
    async fn a_reload_keeps_what_was_remembered() {
        let stored = hash_password("hunter2").unwrap();
        let before = PasswordChecks::new(1).unwrap();
        assert_eq!(
            before.check("admin", &stored, "hunter2").await,
            Check::Valid
        );
        // The checks a reload builds, with other slots: the same memory, no hash.
        let after = PasswordChecks::new(3).unwrap();
        assert_eq!(after.check("admin", &stored, "hunter2").await, Check::Valid);
        assert_eq!((before.hashed(), after.hashed()), (1, 0));
        // A password changed on that reload is checked again.
        let changed = hash_password("hunter2").unwrap();
        assert_eq!(
            after.check("admin", &changed, "hunter2").await,
            Check::Valid
        );
        assert_eq!(after.hashed(), 1);
    }

    #[tokio::test]
    async fn a_remembered_password_is_hashed_again_once_it_expires() {
        let stored = hash_password("hunter2").unwrap();
        let checks = PasswordChecks::with_memory(1, Duration::from_millis(50)).unwrap();
        assert_eq!(
            checks.check("admin", &stored, "hunter2").await,
            Check::Valid
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            checks.check("admin", &stored, "hunter2").await,
            Check::Valid
        );
        assert_eq!(checks.hashed(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_same_credentials_at_once_cost_one_hash_and_take_one_slot() {
        let stored = Arc::new(hash_password("hunter2").unwrap());
        let checks = Arc::new(PasswordChecks::new(1).unwrap());
        let burst: Vec<_> = (0..20)
            .map(|_| {
                let (checks, stored) = (Arc::clone(&checks), Arc::clone(&stored));
                tokio::spawn(async move { checks.check("admin", &stored, "hunter2").await })
            })
            .collect();
        for request in burst {
            assert_eq!(request.await.unwrap(), Check::Valid, "none is turned away");
        }
        assert_eq!(checks.hashed(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_past_the_slots_is_busy_at_once() {
        let stored = Arc::new(hash_password("hunter2").unwrap());
        let checks = Arc::new(PasswordChecks::new(1).unwrap());
        let first = {
            let (checks, stored) = (Arc::clone(&checks), Arc::clone(&stored));
            tokio::spawn(async move { checks.check("admin", &stored, "guess-1").await })
        };
        // Wait until the first holds the only slot.
        while checks.inner.slots.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        let started = Instant::now();
        assert_eq!(checks.check("admin", &stored, "guess-2").await, Check::Busy);
        assert!(started.elapsed() < Duration::from_millis(50), "not queued");
        assert_eq!(first.await.unwrap(), Check::Invalid);
        // The slot is back once the hash is done.
        assert_eq!(
            checks.check("admin", &stored, "guess-2").await,
            Check::Invalid
        );
        assert_eq!(checks.hashed(), 2, "the busy one was never hashed");
    }

    #[test]
    fn zero_slots_means_the_cpus_at_most_four() {
        let checks = PasswordChecks::new(0).unwrap();
        let slots = checks.inner.slots.available_permits();
        assert!((1..=AUTO_MAX_HASHES).contains(&slots), "{slots}");
        assert_eq!(
            PasswordChecks::new(7)
                .unwrap()
                .inner
                .slots
                .available_permits(),
            7
        );
    }

    #[test]
    fn more_slots_than_memory_could_hold_is_refused_not_a_panic() {
        assert!(PasswordChecks::new(MAX_HASHES).is_ok());
        let err = PasswordChecks::new(usize::MAX).err().unwrap().to_string();
        assert!(err.contains("auth.max_concurrent_hashes"), "{err}");
    }

    #[test]
    fn the_memory_is_bounded() {
        let checks = PasswordChecks::with_memory(1, REMEMBER_FOR).unwrap();
        for i in 0..MAX_REMEMBERED + 10 {
            checks
                .inner
                .memory
                .remember(checks.inner.memory.tag("u", "h", &i.to_string()));
        }
        assert_eq!(lock(&checks.inner.memory.remembered).len(), MAX_REMEMBERED);
        // Room is made before the newest goes in, so it is always kept.
        assert!(checks.inner.memory.recalls(&checks.inner.memory.tag(
            "u",
            "h",
            &(MAX_REMEMBERED + 9).to_string()
        )));
    }

    #[test]
    fn an_expired_entry_makes_room_before_a_live_one_is_dropped() {
        let checks = PasswordChecks::with_memory(1, Duration::from_millis(200)).unwrap();
        let inner = &checks.inner.memory;
        for i in 0..MAX_REMEMBERED {
            inner.remember(inner.tag("u", "h", &i.to_string()));
        }
        std::thread::sleep(Duration::from_millis(250));
        // All of those have expired: the next one clears them out rather than evicting.
        inner.remember(inner.tag("u", "h", "live"));
        assert_eq!(lock(&inner.remembered).len(), 1);
        assert!(inner.recalls(&inner.tag("u", "h", "live")));
    }

    #[test]
    fn the_stand_in_has_the_real_hash_s_parameters_and_matches_nothing() {
        let stored = hash_password("hunter2").unwrap();
        let stand_in = stand_in_for(&stored).unwrap();
        let (real, fake) = (
            PasswordHash::new(&stored).unwrap(),
            PasswordHash::new(&stand_in).unwrap(),
        );
        assert_eq!(real.algorithm, fake.algorithm);
        assert_eq!(real.version, fake.version);
        assert_eq!(real.params, fake.params);
        assert_eq!(real.hash.unwrap().len(), fake.hash.unwrap().len());
        assert_ne!(real.salt, fake.salt);
        assert!(!verify(&stand_in, "hunter2"));
        assert!(!verify(&stand_in, ""));
        assert_eq!(stand_in_for("plaintext"), None);
    }
}
