//! Server-wide logon policy: signing, encryption, the per-connection session limit and
//! per-session tree limit, the failed-logon throttle, and SessionId
//! allocation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Most user names and addresses the failed-logon throttle tracks at once.
/// A new entry past this drops the oldest one that is not locked out; while
/// every entry is locked out, new failures go uncounted.
const THROTTLE_CAPACITY: usize = 4096;

/// A source address is locked out after this many times
/// `max_logon_failures` failed logons, so clients behind one address do not
/// lock each other out at the per-user limit.
const ADDRESS_FAILURE_FACTOR: u32 = 10;

/// Logon settings chosen on the builder.
#[derive(Debug, Clone, Copy)]
pub struct AuthSettings {
    /// Set Session.SigningRequired on every authenticated session
    /// (RequireMessageSigning in MS-SMB2 3.3.1.5).
    pub require_signing: bool,
    /// Encrypt every authenticated SMB 3.x session that can encrypt
    /// (EncryptData in MS-SMB2 3.3.1.5).
    pub encrypt_data: bool,
    /// Refuse sessions and trees that must be encrypted to clients that
    /// cannot encrypt, and on SMB 3.0 and 3.0.2 refuse their unencrypted
    /// requests (RejectUnencryptedAccess in MS-SMB2 3.3.1.5).
    pub reject_unencrypted_access: bool,
    pub max_sessions_per_connection: usize,
    pub max_trees_per_session: usize,
    /// Failed logons before a user name is locked out and a connection is
    /// closed. A source address is locked out after ten times as many. 0
    /// turns the throttle off.
    pub max_logon_failures: u32,
    pub lockout: Duration,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            require_signing: false,
            encrypt_data: false,
            reject_unencrypted_access: true,
            max_sessions_per_connection: 64,
            max_trees_per_session: 128,
            max_logon_failures: 10,
            lockout: Duration::from_secs(60),
        }
    }
}

pub struct AuthPolicy {
    pub settings: AuthSettings,
    failures: Mutex<HashMap<ThrottleKey, Failures>>,
    next_session_id: AtomicU64,
}

/// What the failed-logon throttle counts against.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ThrottleKey {
    /// A user name, compared without case.
    User(String),
    /// A client address.
    Addr(IpAddr),
}

#[derive(Debug, Clone, Copy)]
struct Failures {
    count: u32,
    last: Instant,
}

impl Failures {
    /// True while the count has reached `limit` and the last failure is
    /// under `lockout` old.
    fn locked_out(&self, limit: u32, lockout: Duration, now: Instant) -> bool {
        self.count >= limit && now.duration_since(self.last) < lockout
    }
}

impl AuthPolicy {
    pub fn new(settings: AuthSettings) -> Self {
        // A reconnect can carry a PreviousSessionId from an earlier boot.
        let mut epoch = 0;
        while epoch == 0 {
            epoch = getrandom::u32().expect("the OS random number generator works");
        }
        Self {
            settings,
            failures: Mutex::new(HashMap::new()),
            next_session_id: AtomicU64::new((u64::from(epoch) << 32) | 1),
        }
    }

    /// A SessionId no other session on this server has had.
    pub fn alloc_session_id(&self) -> u64 {
        loop {
            let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            if id >> 32 == 0 {
                // Skip epoch zero after a full wrap without rewinding other allocators.
                self.next_session_id
                    .fetch_max((1 << 32) | 1, Ordering::Relaxed);
            } else if id as u32 != 0 && id != u64::MAX {
                return id;
            }
        }
    }

    /// True while `user` has failed `max_logon_failures` times, or `addr`
    /// ten times as often, each within `lockout` of the previous one, and
    /// the last failure is under `lockout` old. An empty `user` is not
    /// checked.
    pub fn is_locked_out(&self, user: &str, addr: Option<IpAddr>) -> bool {
        self.is_locked_out_at(user, addr, Instant::now())
    }

    /// [`AuthPolicy::is_locked_out`] at `now`.
    fn is_locked_out_at(&self, user: &str, addr: Option<IpAddr>, now: Instant) -> bool {
        let max = self.settings.max_logon_failures;
        if max == 0 {
            return false;
        }
        let failures = self.lock_failures();
        let locked = |key: ThrottleKey| {
            failures
                .get(&key)
                .is_some_and(|f| f.locked_out(self.limit(&key), self.settings.lockout, now))
        };
        (!user.is_empty() && locked(user_key(user)))
            || addr.is_some_and(|addr| locked(addr_key(addr)))
    }

    /// Failures that lock `key` out.
    fn limit(&self, key: &ThrottleKey) -> u32 {
        let max = self.settings.max_logon_failures;
        match key {
            ThrottleKey::User(_) => max,
            ThrottleKey::Addr(_) => max.saturating_mul(ADDRESS_FAILURE_FACTOR),
        }
    }

    /// Counts a failed logon for `user`, unless it is empty, and for `addr`.
    /// Names that are not configured count the same, so a lockout says
    /// nothing about which names exist.
    pub fn record_failure(&self, user: &str, addr: Option<IpAddr>) {
        self.record_failure_at(user, addr, Instant::now());
    }

    /// [`AuthPolicy::record_failure`] at `now`.
    fn record_failure_at(&self, user: &str, addr: Option<IpAddr>, now: Instant) {
        if self.settings.max_logon_failures == 0 {
            return;
        }
        if !user.is_empty() {
            self.count_failure(user_key(user), now);
        }
        if let Some(addr) = addr {
            self.count_failure(addr_key(addr), now);
        }
    }

    fn count_failure(&self, key: ThrottleKey, now: Instant) {
        let lockout = self.settings.lockout;
        let mut failures = self.lock_failures();
        if !failures.contains_key(&key) && failures.len() >= THROTTLE_CAPACITY {
            failures.retain(|_, f| now.duration_since(f.last) < lockout);
            if failures.len() >= THROTTLE_CAPACITY {
                let Some(oldest) = failures
                    .iter()
                    .filter(|(k, f)| !f.locked_out(self.limit(k), lockout, now))
                    .min_by_key(|(_, f)| f.last)
                    .map(|(k, _)| k.clone())
                else {
                    return;
                };
                failures.remove(&oldest);
            }
        }
        let entry = failures.entry(key).or_insert(Failures {
            count: 0,
            last: now,
        });
        if now.duration_since(entry.last) >= lockout {
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        entry.last = now;
    }

    /// Forgets the failures of `user` after a successful logon. Failures
    /// of the client's address stay counted.
    pub fn record_success(&self, user: &str) {
        self.lock_failures().remove(&user_key(user));
    }

    /// True once a connection has seen enough failed logons to be closed.
    pub fn connection_exhausted(&self, failures: u32) -> bool {
        let max = self.settings.max_logon_failures;
        max != 0 && failures >= max
    }

    fn lock_failures(&self) -> std::sync::MutexGuard<'_, HashMap<ThrottleKey, Failures>> {
        self.failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock_failures().len()
    }
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self::new(AuthSettings::default())
    }
}

impl crate::server::ServerState {
    /// The same state with the builder's logon settings.
    pub(crate) fn with_auth(mut self, settings: AuthSettings) -> Self {
        self.auth.settings = settings;
        self
    }
}

fn user_key(user: &str) -> ThrottleKey {
    ThrottleKey::User(user.to_uppercase())
}

fn addr_key(addr: IpAddr) -> ThrottleKey {
    ThrottleKey::Addr(addr.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(max: u32, lockout: Duration) -> AuthPolicy {
        AuthPolicy::new(AuthSettings {
            max_logon_failures: max,
            lockout,
            ..AuthSettings::default()
        })
    }

    #[test]
    fn session_ids_do_not_collide_across_restarts() {
        let old = AuthPolicy::default().alloc_session_id();
        let policy = AuthPolicy::default();
        let first = policy.alloc_session_id();
        assert_ne!(old, first);
        assert_ne!(old >> 32, first >> 32);
        for id in [old, first] {
            assert!(!matches!(id, 0 | 1 | u64::MAX));
            assert_ne!(id >> 32, 0);
            assert_eq!(id as u32, 1);
        }
        assert_eq!(policy.alloc_session_id(), first + 1);
        assert_eq!(policy.alloc_session_id(), first + 2);

        let last = (7_u64 << 32) | u64::from(u32::MAX);
        policy.next_session_id.store(last, Ordering::Relaxed);
        assert_eq!(policy.alloc_session_id(), last);
        assert_eq!(policy.alloc_session_id(), (8_u64 << 32) | 1);

        policy
            .next_session_id
            .store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(policy.alloc_session_id(), u64::MAX - 1);
        let wrapped = policy.alloc_session_id();
        assert!(!matches!(wrapped, 0 | 1 | u64::MAX));
        assert_ne!(wrapped >> 32, 0);
        assert_eq!(wrapped as u32, 1);
        assert_eq!(policy.alloc_session_id(), wrapped + 1);
    }

    #[test]
    fn locks_after_max_failures_ignoring_case() {
        let p = policy(3, Duration::from_secs(60));
        for _ in 0..2 {
            p.record_failure("alice", None);
        }
        assert!(!p.is_locked_out("alice", None));
        p.record_failure("ALICE", None);
        assert!(p.is_locked_out("Alice", None));
        assert!(!p.is_locked_out("bob", None));
        p.record_success("alice");
        assert!(!p.is_locked_out("alice", None));
    }

    #[test]
    fn lockout_expires() {
        let lockout = Duration::from_secs(60);
        let start = Instant::now();
        let p = policy(1, lockout);
        p.record_failure_at("alice", None, start);
        assert!(p.is_locked_out("alice", None));
        assert!(p.is_locked_out_at("alice", None, start + lockout - Duration::from_millis(1)));
        assert!(!p.is_locked_out_at("alice", None, start + lockout));
        // The old count does not carry over into a new window.
        let p = policy(2, lockout);
        p.record_failure_at("alice", None, start);
        p.record_failure_at("alice", None, start + lockout);
        assert!(!p.is_locked_out_at("alice", None, start + lockout));
    }

    #[test]
    fn zero_turns_the_throttle_off() {
        let p = policy(0, Duration::from_secs(60));
        for _ in 0..100 {
            p.record_failure("alice", None);
        }
        assert!(!p.is_locked_out("alice", None));
        assert!(!p.connection_exhausted(u32::MAX));
        assert_eq!(p.tracked(), 0);
    }

    #[test]
    fn tracked_names_are_bounded() {
        let p = policy(3, Duration::from_secs(60));
        for i in 0..THROTTLE_CAPACITY + 10 {
            p.record_failure(&format!("user{i}"), None);
            assert!(p.tracked() <= THROTTLE_CAPACITY);
        }
        assert_eq!(p.tracked(), THROTTLE_CAPACITY);
    }

    #[test]
    fn lockouts_survive_a_full_table() {
        // The oldest entry that is not locked out makes room.
        let p = policy(2, Duration::from_secs(60));
        for _ in 0..2 {
            p.record_failure("victim", None);
        }
        for i in 1..THROTTLE_CAPACITY {
            p.record_failure(&format!("user{i}"), None);
        }
        p.record_failure("late", None);
        assert_eq!(p.tracked(), THROTTLE_CAPACITY);
        assert!(p.is_locked_out("victim", None));
        p.record_failure("late", None);
        assert!(p.is_locked_out("late", None));

        // With every entry locked out, a new failure goes uncounted.
        let p = policy(1, Duration::from_secs(60));
        for i in 0..THROTTLE_CAPACITY {
            p.record_failure(&format!("user{i}"), None);
        }
        for _ in 0..2 {
            p.record_failure("late", None);
        }
        assert_eq!(p.tracked(), THROTTLE_CAPACITY);
        assert!(!p.is_locked_out("late", None));
        assert!(p.is_locked_out("user0", None));
        assert!(p.is_locked_out(&format!("user{}", THROTTLE_CAPACITY - 1), None));
    }

    #[test]
    fn addresses_lock_after_ten_times_the_user_limit() {
        let p = policy(2, Duration::from_secs(60));
        let addr: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        for i in 0..19 {
            p.record_failure(&format!("user{i}"), Some(addr));
        }
        assert!(!p.is_locked_out("", Some(addr)));
        p.record_success("user0");
        p.record_failure("user19", Some(mapped));
        assert!(p.is_locked_out("", Some(addr)));
        assert!(p.is_locked_out("bob", Some(mapped)));
        assert!(!p.is_locked_out("bob", None));
        // An empty name counts only against the address.
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        p.record_failure("", Some(other));
        assert!(!p.is_locked_out("bob", Some(other)));
        assert_eq!(p.tracked(), 21);
    }
}
