//! In-memory thread-safe follow graph with dynamic Jetstream synchronization.
//!
//! Maintains active follow sets for protected users to enforce the
//! **Non-Followed Cost Control Gate** (<1µs latency, $0 classification cost).
//!
//! # Reverse Index & Jetstream Deletion Semantics
//! In the AT Protocol sync firehose (Jetstream), [`CommitOperation::Delete`]
//! commits for `app.bsky.graph.follow` contain only the `rkey` and `did`; the
//! record payload (`subject` DID) is completely omitted.
//!
//! To correctly handle unfollow events in real-time without making costly remote
//! network requests to an AppView or PDS, [`FollowGraph`] maintains an internal
//! reverse index mapping `(protected_did, rkey) -> followed_did`.

use parking_lot::RwLock;
use skybase::ingest::{CommitOperation, JetstreamCommit};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Default TTL for caching accounts discovered as blocked via a subscribed block list
/// (`blockingByList` from `app.bsky.graph.getRelationships`).
///
/// Kept short enough that unsubscribing from a third-party block list or removing an entry
/// from a moderation list takes effect promptly without subscribing to global listitem traffic.
pub const DEFAULT_LIST_BLOCK_CACHE_TTL: Duration = Duration::from_secs(300);

/// Maximum cached list-block entries retained per protected user to bound memory usage.
const MAX_LIST_BLOCK_CACHE_ENTRIES_PER_USER: usize = 4096;

/// Synchronization event result emitted when processing `app.bsky.graph.block` Jetstream commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockSyncEvent {
    /// A protected user created or updated a direct block record.
    BlockAdded {
        /// Protected user DID.
        protected_did: String,
        /// Record key (`rkey`) of the block record.
        rkey: String,
        /// Blocked account DID.
        blocked_did: String,
    },
    /// A protected user removed a direct block record via a delete commit.
    BlockRemoved {
        /// Protected user DID.
        protected_did: String,
        /// Record key (`rkey`) of the deleted block record.
        rkey: String,
        /// Unblocked account DID that was removed.
        blocked_did: String,
    },
    /// Commit was ignored (unrelated collection, untracked DID, or missing payload/rkey).
    Ignored,
}

/// Synchronization event result emitted when processing Jetstream commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowSyncEvent {
    /// Follow was added for a protected user.
    FollowAdded {
        /// Protected user DID.
        protected_did: String,
        /// Record key (`rkey`) of the follow.
        rkey: String,
        /// Followed account DID.
        followed_did: String,
    },
    /// Follow was removed for a protected user via an unfollow delete commit.
    FollowRemoved {
        /// Protected user DID.
        protected_did: String,
        /// Record key (`rkey`) of the follow.
        rkey: String,
        /// Followed account DID that was removed.
        followed_did: String,
    },
    /// An account began following a protected user (incoming follow).
    FollowerAdded {
        /// Protected user DID being followed.
        protected_did: String,
        /// DID of the account that follows the protected user.
        follower_did: String,
        /// Record key (`rkey`) of the follow record authored by the follower.
        rkey: String,
    },
    /// An account stopped following a protected user (incoming unfollow).
    FollowerRemoved {
        /// Protected user DID that was being followed.
        protected_did: String,
        /// DID of the account that stopped following the protected user.
        follower_did: String,
        /// Record key (`rkey`) of the follow record authored by the follower.
        rkey: String,
    },
    /// Commit was ignored (unrelated collection, untracked DID, or missing payload).
    Ignored,
}

/// Deterministic ordering key for synthetic hydration rkeys.
///
/// Ranks `hydrate_<n>` by ascending numeric index (so `hydrate_0` before `hydrate_10`),
/// then all other synthetic keys (e.g. `seed_*`) lexicographically. Keeps synthetic
/// fallback selection stable across restarts and repeated commits.
fn synthetic_key_rank(key: &str) -> (u8, u64, String) {
    if let Some(rest) = key.strip_prefix("hydrate_in_") {
        (0, rest.parse::<u64>().unwrap_or(u64::MAX), String::new())
    } else if let Some(rest) = key.strip_prefix("hydrate_") {
        (1, rest.parse::<u64>().unwrap_or(u64::MAX), String::new())
    } else {
        (2, 0, key.to_string())
    }
}

/// Removes `inner_key` from `guard`'s `index`, then prunes the resolved value from the
/// paired active set if no remaining rkey still references it.
///
/// The two indexes have **opposite** set orientations, which this helper encodes via
/// `forward`:
/// - forward (`rkey_to_followed`/`follows`): the set is keyed by `outer_key` and stores
///   the resolved value.
/// - incoming (`incoming_rkey_index`/`followers`): the set is keyed by the resolved value
///   and stores `outer_key`.
fn remove_index_entry(
    guard: &mut FollowGraphInner,
    forward: bool,
    inner_key: &str,
    outer_key: &str,
) -> Option<String> {
    let (value, still_referenced) = {
        let index = if forward {
            &mut guard.rkey_to_followed
        } else {
            &mut guard.incoming_rkey_index
        };
        let value = index.get_mut(outer_key)?.remove(inner_key)?;
        let still_referenced = index
            .get(outer_key)
            .is_some_and(|m| m.values().any(|v| v == &value));
        if index.get(outer_key).is_some_and(HashMap::is_empty) {
            index.remove(outer_key);
        }
        (value, still_referenced)
    };
    if !still_referenced {
        if forward {
            if let Some(set) = guard.follows.get_mut(outer_key) {
                set.remove(&value);
                if set.is_empty() {
                    guard.follows.remove(outer_key);
                }
            }
        } else if let Some(set) = guard.followers.get_mut(&value) {
            set.remove(outer_key);
            if set.is_empty() {
                guard.followers.remove(&value);
            }
        }
    }
    Some(value)
}

/// Deterministically selects and removes the lowest-ranked synthetic rkey in `guard`'s
/// reverse index, pruning the paired set if the value is no longer referenced. Shared by
/// the forward and incoming synthetic fallbacks (set orientation per `forward`, see
/// [`remove_index_entry`]).
fn remove_synthetic_entry(
    guard: &mut FollowGraphInner,
    forward: bool,
    outer_key: &str,
    is_synthetic: impl Fn(&str) -> bool,
) -> Option<String> {
    let (value, still_referenced) = {
        let index = if forward {
            &mut guard.rkey_to_followed
        } else {
            &mut guard.incoming_rkey_index
        };
        let map = index.get_mut(outer_key)?;
        let synthetic_key = map
            .keys()
            .filter(|k| is_synthetic(k))
            .min_by_key(|k| synthetic_key_rank(k))
            .cloned()?;
        let value = map.remove(&synthetic_key)?;
        let still_referenced = map.values().any(|v| v == &value);
        if map.is_empty() {
            index.remove(outer_key);
        }
        (value, still_referenced)
    };
    if !still_referenced {
        if forward {
            if let Some(set) = guard.follows.get_mut(outer_key) {
                set.remove(&value);
                if set.is_empty() {
                    guard.follows.remove(outer_key);
                }
            }
        } else if let Some(set) = guard.followers.get_mut(&value) {
            set.remove(outer_key);
            if set.is_empty() {
                guard.followers.remove(&value);
            }
        }
    }
    Some(value)
}

/// Internal state holding the follow sets and reverse indexes.
#[derive(Debug, Default)]
struct FollowGraphInner {
    /// Maps `protected_did` -> Set of `followed_did`s.
    /// Used for O(1) sub-microsecond containment checks.
    follows: HashMap<String, HashSet<String>>,

    /// Reverse index mapping: `protected_did` -> (`rkey` -> `followed_did`).
    /// Enables O(1) removal of follows when processing `CommitOperation::Delete`.
    rkey_to_followed: HashMap<String, HashMap<String, String>>,

    /// Maps `protected_did` -> Set of `follower_did`s (accounts following the protected user).
    /// Used for O(1) sub-microsecond containment checks of incoming followers.
    followers: HashMap<String, HashSet<String>>,

    /// Reverse index mapping: `follower_did` -> (`rkey` -> `protected_did`).
    ///
    /// An incoming `Delete` follow commit carries only the follower `did` and `rkey`
    /// (the followed `subject` is omitted), so this index resolves the protected user
    /// and enables O(1) removal of an incoming follower without network calls.
    incoming_rkey_index: HashMap<String, HashMap<String, String>>,

    /// Maps `protected_did` -> Set of directly blocked `subject_did`s (`app.bsky.graph.block`).
    /// Used for O(1) sub-microsecond containment checks.
    blocks: HashMap<String, HashSet<String>>,

    /// Reverse index mapping: `protected_did` -> (`rkey` -> `blocked_did`).
    /// Enables O(1) removal of direct blocks when processing `CommitOperation::Delete`.
    rkey_to_blocked: HashMap<String, HashMap<String, String>>,

    /// TTL-bounded cache mapping `protected_did` -> (`blocked_did` -> `cached_at`) for accounts
    /// blocked via a subscribed block list (`blockingByList`) or without a tracked block `rkey`.
    list_blocks: HashMap<String, HashMap<String, Instant>>,
}

/// Thread-safe in-memory follow graph tracking accounts followed by protected users.
///
/// Enables sub-microsecond (<1µs) lookup to immediately bypass interactions from
/// accounts the protected user follows, eliminating unnecessary classification API calls.
#[derive(Debug, Default)]
pub struct FollowGraph {
    inner: RwLock<FollowGraphInner>,
}

impl FollowGraph {
    /// Creates an empty [`FollowGraph`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sub-microsecond query checking if `protected_did` follows `candidate_did`.
    ///
    /// Acquires a shared read lock from [`parking_lot::RwLock`]. Executes in ~50–80ns
    /// with zero heap allocations.
    ///
    /// # Arguments
    /// * `protected_did` - DID of the protected user.
    /// * `candidate_did` - DID of the interaction author.
    #[must_use]
    pub fn is_following(&self, protected_did: &str, candidate_did: &str) -> bool {
        let guard = self.inner.read();
        guard
            .follows
            .get(protected_did)
            .is_some_and(|set| set.contains(candidate_did))
    }

    /// Sub-microsecond query checking if `candidate_did` follows `protected_did`.
    ///
    /// This is the inverse direction of [`FollowGraph::is_following`]: it answers
    /// "does this candidate follow the protected user?" rather than "does the
    /// protected user follow this candidate?". Acquires a shared read lock from
    /// [`parking_lot::RwLock`] with zero heap allocations.
    ///
    /// # Arguments
    /// * `protected_did` - DID of the protected user.
    /// * `candidate_did` - DID of the interaction author.
    #[must_use]
    pub fn is_followed_by(&self, protected_did: &str, candidate_did: &str) -> bool {
        let guard = self.inner.read();
        guard
            .followers
            .get(protected_did)
            .is_some_and(|set| set.contains(candidate_did))
    }

    /// Inserts an incoming follower relationship with the follower's record key.
    ///
    /// Updates both the incoming follower set and the reverse `(follower_did, rkey)` index.
    ///
    /// # Arguments
    /// * `protected_did` - DID of the protected user being followed.
    /// * `follower_did` - DID of the account following the protected user.
    /// * `rkey` - Record key (`rkey`) of the incoming follow record.
    pub fn add_follower(
        &self,
        protected_did: impl Into<String>,
        follower_did: impl Into<String>,
        rkey: impl Into<String>,
    ) {
        let p_did = protected_did.into();
        let f_did = follower_did.into();
        let rk = rkey.into();

        let mut guard = self.inner.write();
        let old_p_did = guard
            .incoming_rkey_index
            .entry(f_did.clone())
            .or_default()
            .insert(rk, p_did.clone());
        if let Some(prev_p_did) = old_p_did {
            if prev_p_did != p_did {
                let still_referenced = guard
                    .incoming_rkey_index
                    .get(&f_did)
                    .is_some_and(|m| m.values().any(|v| v == &prev_p_did));
                if !still_referenced {
                    if let Some(set) = guard.followers.get_mut(&prev_p_did) {
                        set.remove(&f_did);
                        if set.is_empty() {
                            guard.followers.remove(&prev_p_did);
                        }
                    }
                }
            }
        }
        guard.followers.entry(p_did).or_default().insert(f_did);
    }

    /// Checks whether any incoming follower relationship is tracked for `follower_did`.
    ///
    /// Cheap read-lock probe used to avoid write-lock contention on the firehose when
    /// processing unfollows from accounts that never followed a protected user.
    #[must_use]
    pub fn tracks_incoming_follower(&self, follower_did: &str) -> bool {
        let guard = self.inner.read();
        guard
            .incoming_rkey_index
            .get(follower_did)
            .is_some_and(|m| !m.is_empty())
    }

    /// Removes an incoming follower using the follower's `rkey`.
    ///
    /// Uses the reverse `(follower_did, rkey)` index to resolve the protected user and
    /// removes the relationship from the active follower set.
    ///
    /// Returns `Some(protected_did)` if the incoming follow existed and was removed, or `None`.
    pub fn remove_follower_by_rkey(&self, follower_did: &str, rkey: &str) -> Option<String> {
        let mut guard = self.inner.write();
        remove_index_entry(&mut guard, false, rkey, follower_did)
    }

    /// Hydrates a batch of known incoming followers on cold start.
    ///
    /// Acquires the write lock **once** for the entire batch and populates only `followers`
    /// (without inserting synthetic entries into `incoming_rkey_index`), preventing unrelated
    /// Bluesky unfollows from hydrated followers from acquiring write locks on the firehose.
    ///
    /// Returns the number of hydrated incoming followers.
    pub fn hydrate_followers<I, S>(&self, protected_did: impl Into<String>, followers: I) -> usize
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let p_did = protected_did.into();
        let mut iter = followers.into_iter().peekable();
        if iter.peek().is_none() {
            return 0;
        }
        let mut guard = self.inner.write();
        let mut count = 0;
        let set = guard.followers.entry(p_did.clone()).or_default();
        for follower_did in iter {
            let f_did = follower_did.into();
            if f_did.is_empty() {
                continue;
            }
            set.insert(f_did);
            count += 1;
        }
        if set.is_empty() {
            guard.followers.remove(&p_did);
        }
        count
    }

    /// Returns the number of accounts following a protected user.
    #[must_use]
    pub fn follower_count(&self, protected_did: &str) -> usize {
        let guard = self.inner.read();
        guard.followers.get(protected_did).map_or(0, HashSet::len)
    }

    /// Inserts a followed account relationship with its record key.
    ///
    /// Updates both the direct lookup set and the reverse `rkey -> followed_did` index.
    ///
    /// # Arguments
    /// * `protected_did` - DID of the follower (the protected user).
    /// * `rkey` - Record key (`rkey`) of the follow record in ATProto.
    /// * `followed_did` - DID of the account being followed.
    pub fn add_follow(
        &self,
        protected_did: impl Into<String>,
        rkey: impl Into<String>,
        followed_did: impl Into<String>,
    ) {
        let p_did = protected_did.into();
        let rk = rkey.into();
        let f_did = followed_did.into();

        let mut guard = self.inner.write();

        // Check if an existing follow for this rkey pointed to a different DID
        if let Some(user_rkeys) = guard.rkey_to_followed.get_mut(&p_did) {
            if let Some(old_followed) = user_rkeys.insert(rk.clone(), f_did.clone()) {
                if old_followed != f_did {
                    // Clean up old followed DID if no other rkey points to it
                    let still_referenced = user_rkeys.values().any(|v| v == &old_followed);
                    if !still_referenced {
                        if let Some(set) = guard.follows.get_mut(&p_did) {
                            set.remove(&old_followed);
                            if set.is_empty() {
                                guard.follows.remove(&p_did);
                            }
                        }
                    }
                }
            }
        } else {
            let mut user_rkeys = HashMap::new();
            user_rkeys.insert(rk, f_did.clone());
            guard.rkey_to_followed.insert(p_did.clone(), user_rkeys);
        }

        guard.follows.entry(p_did).or_default().insert(f_did);
    }
    /// Removes a followed account using its record key (`rkey`).
    ///
    /// Uses the reverse index to resolve `rkey -> followed_did` and removes the
    /// relationship from the active follow set.
    ///
    /// Returns `Some(followed_did)` if the follow existed and was removed, or `None`.
    pub fn remove_follow_by_rkey(&self, protected_did: &str, rkey: &str) -> Option<String> {
        let mut guard = self.inner.write();
        remove_index_entry(&mut guard, true, rkey, protected_did)
    }

    /// Removes a followed account directly by target DID.
    ///
    /// Also prunes any associated reverse index entries for that DID.
    /// Returns `true` if the follow was present and removed.
    pub fn remove_follow_by_did(&self, protected_did: &str, followed_did: &str) -> bool {
        let mut guard = self.inner.write();

        let removed = if let Some(set) = guard.follows.get_mut(protected_did) {
            let hit = set.remove(followed_did);
            if set.is_empty() {
                guard.follows.remove(protected_did);
            }
            hit
        } else {
            false
        };

        if removed {
            if let Some(user_rkeys) = guard.rkey_to_followed.get_mut(protected_did) {
                user_rkeys.retain(|_, v| v != followed_did);
                if user_rkeys.is_empty() {
                    guard.rkey_to_followed.remove(protected_did);
                }
            }
        }

        removed
    }

    /// Removes a synthetic follow relationship when a real Jetstream delete commit arrives
    /// for an untracked TID, reconciling cold-start hydration desync.
    ///
    /// Inspects the reverse index for `protected_did` to find a synthetic key (prefixed with
    /// `hydrate_` or `seed_`), removes that key, and removes the followed account from the
    /// active set if not referenced by any other record key.
    ///
    /// # Determinism & inherent ambiguity
    ///
    /// A follow `Delete` commit does not carry the followed account, so a real-TID delete
    /// arriving after synthetic hydration cannot be correlated to a specific account. This
    /// reconciliation is therefore inherently best-effort. To keep behavior reproducible across
    /// restarts and repeated commits, the synthetic key is selected deterministically
    /// (lowest numeric `hydrate_*` index first, then `seed_*` lexicographically) rather than
    /// relying on `HashMap` iteration order. Real (non-synthetic) rkeys are never selected.
    ///
    /// # Arguments
    /// * `protected_did` - DID of the follower (the protected user).
    ///
    /// Returns `Some(followed_did)` if a synthetic follow was found and removed, or `None`.
    pub fn remove_synthetic_follow_fallback(&self, protected_did: &str) -> Option<String> {
        let mut guard = self.inner.write();
        remove_synthetic_entry(&mut guard, true, protected_did, |k| {
            k.starts_with("hydrate_") || k.starts_with("seed_")
        })
    }

    /// Removes a synthetic incoming follow relationship when a real Jetstream delete commit
    /// arrives for an untracked TID, reconciling cold-start follower hydration desync.
    ///
    /// Mirrors [`FollowGraph::remove_synthetic_follow_fallback`] for the incoming direction:
    /// selects the lowest numeric `hydrate_in_*` key deterministically.
    ///
    /// Returns `Some(protected_did)` if a synthetic follower was found and removed, or `None`.
    pub fn remove_synthetic_follower_fallback(&self, follower_did: &str) -> Option<String> {
        let mut guard = self.inner.write();
        remove_synthetic_entry(&mut guard, false, follower_did, |k| {
            k.starts_with("hydrate_in_")
        })
    }

    /// Synchronizes the follow graph from a Jetstream firehose commit in real-time.
    ///
    /// # Invariants
    /// 1. Commits for collections other than `app.bsky.graph.follow` are immediately ignored.
    /// 2. Commits authored by a protected DID update that user's outgoing follow set.
    /// 3. Commits authored by an untracked DID whose record `subject` is a protected DID update
    ///    that protected user's incoming follower set (the reverse direction).
    /// 4. [`CommitOperation::Create`] and [`CommitOperation::Update`] parse the `subject` DID from the record payload.
    /// 5. [`CommitOperation::Delete`] removes the relationship using reverse `rkey` indexes with fallbacks for synthetic hydration keys.
    pub fn handle_commit(
        &self,
        commit: &JetstreamCommit,
        protected_dids: &HashSet<String>,
    ) -> FollowSyncEvent {
        if commit.collection != "app.bsky.graph.follow" {
            return FollowSyncEvent::Ignored;
        }

        let author_is_protected = protected_dids.contains(&commit.did);
        let subject_did = commit
            .record
            .as_ref()
            .and_then(|r| r.get("subject"))
            .and_then(|s| s.as_str());

        // Outgoing direction: a protected user follows someone.
        // If `subject` is also a protected user, keep both `follows` and `followers` synchronized.
        if author_is_protected {
            return match commit.operation {
                CommitOperation::Create | CommitOperation::Update => match subject_did {
                    Some(subject) => {
                        self.add_follow(&commit.did, &commit.rkey, subject);
                        if protected_dids.contains(subject) {
                            self.add_follower(subject, &commit.did, &commit.rkey);
                        }
                        FollowSyncEvent::FollowAdded {
                            protected_did: commit.did.clone(),
                            rkey: commit.rkey.clone(),
                            followed_did: subject.to_string(),
                        }
                    }
                    None => {
                        tracing::warn!(
                            did = %commit.did,
                            rkey = %commit.rkey,
                            "Missing or invalid 'subject' in follow commit record"
                        );
                        FollowSyncEvent::Ignored
                    }
                },
                CommitOperation::Delete => {
                    let removed = self.remove_follow_by_rkey(&commit.did, &commit.rkey);

                    // Fallback: Check if payload specifies subject DID
                    let removed = removed.or_else(|| {
                        subject_did.and_then(|subject| {
                            if self.remove_follow_by_did(&commit.did, subject) {
                                Some(subject.to_string())
                            } else {
                                None
                            }
                        })
                    });

                    // Fallback: Check if rkey itself is a DID
                    let removed = removed.or_else(|| {
                        if commit.rkey.starts_with("did:")
                            && self.remove_follow_by_did(&commit.did, &commit.rkey)
                        {
                            Some(commit.rkey.clone())
                        } else {
                            None
                        }
                    });

                    // Fallback: Reconcile synthetic rkey if present
                    let removed =
                        removed.or_else(|| self.remove_synthetic_follow_fallback(&commit.did));

                    // Synchronize incoming follower edge when unfollowing another protected user.
                    let removed_incoming = self.remove_follower_by_rkey(&commit.did, &commit.rkey);
                    if removed_incoming.is_none() {
                        if let Some(ref target_did) = removed {
                            if protected_dids.contains(target_did) {
                                let mut guard = self.inner.write();
                                if let Some(set) = guard.followers.get_mut(target_did) {
                                    set.remove(&commit.did);
                                    if set.is_empty() {
                                        guard.followers.remove(target_did);
                                    }
                                }
                            }
                        }
                    }

                    match removed {
                        Some(followed_did) => FollowSyncEvent::FollowRemoved {
                            protected_did: commit.did.clone(),
                            rkey: commit.rkey.clone(),
                            followed_did,
                        },
                        None => {
                            tracing::debug!(
                                did = %commit.did,
                                rkey = %commit.rkey,
                                "Delete follow commit for untracked rkey"
                            );
                            FollowSyncEvent::Ignored
                        }
                    }
                }
            };
        }

        // Incoming direction: someone else follows a protected user.
        match commit.operation {
            CommitOperation::Create | CommitOperation::Update => match subject_did {
                Some(subject) if protected_dids.contains(subject) => {
                    self.add_follower(subject, &commit.did, &commit.rkey);
                    FollowSyncEvent::FollowerAdded {
                        protected_did: subject.to_string(),
                        follower_did: commit.did.clone(),
                        rkey: commit.rkey.clone(),
                    }
                }
                _ => FollowSyncEvent::Ignored,
            },
            CommitOperation::Delete => {
                // Cheap read-lock probe: skip write-lock acquisition for unfollows from
                // accounts that have never followed a protected user.
                if !self.tracks_incoming_follower(&commit.did) {
                    return FollowSyncEvent::Ignored;
                }
                // Only remove an incoming follower when `commit.rkey` matches a known
                // incoming follow record key. Never fall back to removing a synthetic
                // `hydrate_in_*` entry on an unknown `rkey`: on the global Jetstream
                // firehose, a follower deleting an unrelated follow record (unfollowing
                // someone else on Bluesky) also arrives as `CommitOperation::Delete` with
                // `commit.did == follower_did` and no `subject`, which would falsely evict
                // them from the protected user's follower set.
                let removed = self.remove_follower_by_rkey(&commit.did, &commit.rkey);

                match removed {
                    Some(protected_did) => FollowSyncEvent::FollowerRemoved {
                        protected_did,
                        follower_did: commit.did.clone(),
                        rkey: commit.rkey.clone(),
                    },
                    None => {
                        tracing::debug!(
                            did = %commit.did,
                            rkey = %commit.rkey,
                            "Delete follow commit for untracked incoming follower rkey"
                        );
                        FollowSyncEvent::Ignored
                    }
                }
            }
        }
    }

    /// Hydrates a batch of known follows on cold start.
    ///
    /// Acquires the write lock once for the entire batch to ensure atomic loading
    /// and optimal performance.
    ///
    /// # Arguments
    /// * `protected_did` - Protected user DID.
    /// * `records` - Iterator of `(rkey, followed_did)` tuples.
    ///
    /// Returns the number of hydrated follow records.
    pub fn hydrate_batch<I>(&self, protected_did: impl Into<String>, records: I) -> usize
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let p_did = protected_did.into();
        let mut iter = records.into_iter().peekable();
        if iter.peek().is_none() {
            return 0;
        }
        let mut count = 0;
        let mut guard = self.inner.write();

        let FollowGraphInner {
            ref mut follows,
            ref mut rkey_to_followed,
            ..
        } = *guard;

        let follows_set = follows.entry(p_did.clone()).or_default();
        let rkeys_map = rkey_to_followed.entry(p_did).or_default();

        for (rkey, followed_did) in iter {
            follows_set.insert(followed_did.clone());
            rkeys_map.insert(rkey, followed_did);
            count += 1;
        }

        count
    }

    /// Pre-seeds followed DIDs when rkeys are not known (e.g. for hermetic testing).
    ///
    /// Generates deterministic synthetic rkeys (`seed_{did}`).
    /// Returns the number of pre-seeded accounts.
    pub fn hydrate_dids<I, S>(&self, protected_did: impl Into<String>, dids: I) -> usize
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let p_did = protected_did.into();
        let records = dids.into_iter().map(|d| {
            let did = d.into();
            (format!("seed_{did}"), did)
        });
        self.hydrate_batch(p_did, records)
    }

    /// Returns the number of accounts followed by a protected user.
    #[must_use]
    pub fn follow_count(&self, protected_did: &str) -> usize {
        let guard = self.inner.read();
        guard.follows.get(protected_did).map_or(0, HashSet::len)
    }

    /// Returns the total number of protected users tracked in the follow graph.
    #[must_use]
    pub fn total_protected_users(&self) -> usize {
        let guard = self.inner.read();
        guard.follows.len()
    }

    /// Returns the total number of follow relationships tracked across all protected users.
    #[must_use]
    pub fn total_follows_count(&self) -> usize {
        let guard = self.inner.read();
        guard.follows.values().map(HashSet::len).sum()
    }

    /// Returns a copy of all followed DIDs for a given protected user.
    #[must_use]
    pub fn get_followed_dids(&self, protected_did: &str) -> HashSet<String> {
        let guard = self.inner.read();
        guard
            .follows
            .get(protected_did)
            .cloned()
            .unwrap_or_default()
    }

    /// Checks if a specific `rkey` is tracked in the reverse index.
    #[must_use]
    pub fn contains_rkey(&self, protected_did: &str, rkey: &str) -> bool {
        let guard = self.inner.read();
        guard
            .rkey_to_followed
            .get(protected_did)
            .is_some_and(|m| m.contains_key(rkey))
    }

    /// Checks whether the follow graph is completely empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let guard = self.inner.read();
        guard.follows.is_empty()
    }

    /// Sub-microsecond query checking if `protected_did` is blocking `candidate_did`
    /// (either via a direct `app.bsky.graph.block` record or a non-expired cached block-list hit).
    ///
    /// Acquires a shared read lock from [`parking_lot::RwLock`] with zero heap allocations
    /// and uses clock-warp-safe `saturating_duration_since` for list-block TTL expiry.
    ///
    /// # Arguments
    /// * `protected_did` - DID of the protected user.
    /// * `candidate_did` - DID of the interaction author.
    #[must_use]
    pub fn is_blocking(&self, protected_did: &str, candidate_did: &str) -> bool {
        let guard = self.inner.read();
        if guard
            .blocks
            .get(protected_did)
            .is_some_and(|set| set.contains(candidate_did))
        {
            return true;
        }
        guard
            .list_blocks
            .get(protected_did)
            .and_then(|map| map.get(candidate_did))
            .is_some_and(|cached_at| {
                Instant::now().saturating_duration_since(*cached_at) < DEFAULT_LIST_BLOCK_CACHE_TTL
            })
    }

    /// Sub-microsecond query checking whether `protected_did` holds a direct
    /// `app.bsky.graph.block` record targeting `candidate_did`.
    #[must_use]
    pub fn is_directly_blocking(&self, protected_did: &str, candidate_did: &str) -> bool {
        let guard = self.inner.read();
        guard
            .blocks
            .get(protected_did)
            .is_some_and(|set| set.contains(candidate_did))
    }

    /// Inserts a direct block relationship with its repository record key (`rkey`).
    ///
    /// Updates both the direct lookup set and the reverse `rkey -> blocked_did` index.
    /// Empty arguments are ignored.
    pub fn add_block(
        &self,
        protected_did: impl Into<String>,
        rkey: impl Into<String>,
        blocked_did: impl Into<String>,
    ) {
        let p_did = protected_did.into();
        let rk = rkey.into();
        let b_did = blocked_did.into();
        if p_did.is_empty() || rk.is_empty() || b_did.is_empty() {
            return;
        }

        let mut guard = self.inner.write();
        if let Some(user_rkeys) = guard.rkey_to_blocked.get_mut(&p_did) {
            if let Some(old_blocked) = user_rkeys.insert(rk, b_did.clone()) {
                if old_blocked != b_did {
                    let still_referenced = user_rkeys.values().any(|v| v == &old_blocked);
                    if !still_referenced {
                        if let Some(set) = guard.blocks.get_mut(&p_did) {
                            set.remove(&old_blocked);
                            if set.is_empty() {
                                guard.blocks.remove(&p_did);
                            }
                        }
                    }
                }
            }
        } else {
            let mut user_rkeys = HashMap::new();
            user_rkeys.insert(rk, b_did.clone());
            guard.rkey_to_blocked.insert(p_did.clone(), user_rkeys);
        }

        guard.blocks.entry(p_did).or_default().insert(b_did);
    }

    /// Removes a direct block relationship using its repository record key (`rkey`).
    ///
    /// Uses the reverse `(protected_did, rkey)` index to resolve `blocked_did` and prunes
    /// it from the active block set when no other `rkey` still references it.
    ///
    /// Returns `Some(blocked_did)` if the block existed and was removed, or `None`.
    pub fn remove_block_by_rkey(&self, protected_did: &str, rkey: &str) -> Option<String> {
        let mut guard = self.inner.write();
        let (blocked_did, still_referenced) = {
            let user_rkeys = guard.rkey_to_blocked.get_mut(protected_did)?;
            let blocked_did = user_rkeys.remove(rkey)?;
            let still_referenced = user_rkeys.values().any(|v| v == &blocked_did);
            if user_rkeys.is_empty() {
                guard.rkey_to_blocked.remove(protected_did);
            }
            (blocked_did, still_referenced)
        };
        if !still_referenced {
            if let Some(set) = guard.blocks.get_mut(protected_did) {
                set.remove(&blocked_did);
                if set.is_empty() {
                    guard.blocks.remove(protected_did);
                }
            }
        }
        Some(blocked_did)
    }

    /// Removes a direct block relationship by target DID and prunes any reverse index entries.
    ///
    /// Returns `true` if the block was present and removed.
    pub fn remove_block_by_did(&self, protected_did: &str, blocked_did: &str) -> bool {
        let mut guard = self.inner.write();
        let removed = if let Some(set) = guard.blocks.get_mut(protected_did) {
            let hit = set.remove(blocked_did);
            if set.is_empty() {
                guard.blocks.remove(protected_did);
            }
            hit
        } else {
            false
        };
        if removed {
            if let Some(user_rkeys) = guard.rkey_to_blocked.get_mut(protected_did) {
                user_rkeys.retain(|_, v| v != blocked_did);
                if user_rkeys.is_empty() {
                    guard.rkey_to_blocked.remove(protected_did);
                }
            }
        }
        removed
    }

    /// Caches a TTL-bounded block-list match (`blockingByList`) for `(protected_did, blocked_did)`.
    pub fn cache_list_block(
        &self,
        protected_did: impl Into<String>,
        blocked_did: impl Into<String>,
    ) {
        let p_did = protected_did.into();
        let b_did = blocked_did.into();
        if p_did.is_empty() || b_did.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self.inner.write();
        let map = guard.list_blocks.entry(p_did).or_default();
        if map.len() >= MAX_LIST_BLOCK_CACHE_ENTRIES_PER_USER && !map.contains_key(&b_did) {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < DEFAULT_LIST_BLOCK_CACHE_TTL);
            if map.len() >= MAX_LIST_BLOCK_CACHE_ENTRIES_PER_USER {
                map.clear();
            }
        }
        map.insert(b_did, now);
    }

    /// Removes a cached block-list match for `(protected_did, blocked_did)` (e.g. after pardon).
    ///
    /// Returns `true` if a cached list-block entry existed and was removed.
    pub fn remove_list_block(&self, protected_did: &str, blocked_did: &str) -> bool {
        let mut guard = self.inner.write();
        let Some(map) = guard.list_blocks.get_mut(protected_did) else {
            return false;
        };
        let removed = map.remove(blocked_did).is_some();
        if map.is_empty() {
            guard.list_blocks.remove(protected_did);
        }
        removed
    }

    /// Prunes expired TTL-bounded list-block cache entries across all protected users.
    ///
    /// Returns the number of expired entries removed.
    pub fn prune_expired_list_blocks(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.inner.write();
        let mut removed = 0usize;
        guard.list_blocks.retain(|_, map| {
            let before = map.len();
            map.retain(|_, ts| now.saturating_duration_since(*ts) < DEFAULT_LIST_BLOCK_CACHE_TTL);
            removed = removed.saturating_add(before.saturating_sub(map.len()));
            !map.is_empty()
        });
        removed
    }

    /// Backdates a cached list-block entry for deterministic TTL expiration testing.
    #[cfg(test)]
    pub(crate) fn set_list_block_age_for_test(
        &self,
        protected_did: &str,
        blocked_did: &str,
        age: Duration,
    ) {
        if let Some(ts) = self
            .inner
            .write()
            .list_blocks
            .get_mut(protected_did)
            .and_then(|map| map.get_mut(blocked_did))
        {
            if let Some(earlier) = Instant::now().checked_sub(age) {
                *ts = earlier;
            }
        }
    }

    /// Hydrates a batch of direct `app.bsky.graph.block` records `(rkey, blocked_did)` under a single write lock.
    ///
    /// Returns the number of hydrated block records.
    pub fn hydrate_block_batch<I>(&self, protected_did: impl Into<String>, records: I) -> usize
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let p_did = protected_did.into();
        if p_did.is_empty() {
            return 0;
        }
        let mut iter = records.into_iter().peekable();
        if iter.peek().is_none() {
            return 0;
        }
        let mut count = 0usize;
        let mut guard = self.inner.write();
        let FollowGraphInner {
            ref mut blocks,
            ref mut rkey_to_blocked,
            ..
        } = *guard;

        let blocks_set = blocks.entry(p_did.clone()).or_default();
        let rkeys_map = rkey_to_blocked.entry(p_did.clone()).or_default();

        for (rkey, blocked_did) in iter {
            if rkey.is_empty() || blocked_did.is_empty() {
                continue;
            }
            blocks_set.insert(blocked_did.clone());
            rkeys_map.insert(rkey, blocked_did);
            count += 1;
        }
        if blocks_set.is_empty() {
            blocks.remove(&p_did);
        }
        if rkeys_map.is_empty() {
            rkey_to_blocked.remove(&p_did);
        }
        count
    }

    /// Pre-seeds directly blocked DIDs when repository rkeys are not known (e.g. for hermetic testing).
    ///
    /// Generates deterministic synthetic rkeys (`seed_block_{did}`).
    /// Returns the number of pre-seeded blocked accounts.
    pub fn hydrate_blocked_dids<I, S>(&self, protected_did: impl Into<String>, dids: I) -> usize
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let p_did = protected_did.into();
        let records = dids.into_iter().filter_map(|d| {
            let did = d.into();
            (!did.is_empty()).then(|| (format!("seed_block_{did}"), did))
        });
        self.hydrate_block_batch(p_did, records)
    }

    /// Returns the number of directly blocked accounts tracked for a protected user.
    #[must_use]
    pub fn block_count(&self, protected_did: &str) -> usize {
        let guard = self.inner.read();
        guard.blocks.get(protected_did).map_or(0, HashSet::len)
    }

    /// Synchronizes the direct block set from a Jetstream `app.bsky.graph.block` commit in real time.
    ///
    /// Only commits authored by a protected DID are tracked. [`CommitOperation::Create`] and
    /// [`CommitOperation::Update`] parse `record.subject` and record `(rkey, subject)`;
    /// [`CommitOperation::Delete`] resolves the unblocked DID via the reverse `rkey` index.
    pub fn handle_block_commit(
        &self,
        commit: &JetstreamCommit,
        protected_dids: &HashSet<String>,
    ) -> BlockSyncEvent {
        if commit.collection != "app.bsky.graph.block" || !protected_dids.contains(&commit.did) {
            return BlockSyncEvent::Ignored;
        }

        let subject_did = commit
            .record
            .as_ref()
            .and_then(|r| r.get("subject"))
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match commit.operation {
            CommitOperation::Create | CommitOperation::Update => match subject_did {
                Some(subject) if !commit.rkey.is_empty() => {
                    self.add_block(&commit.did, &commit.rkey, subject);
                    BlockSyncEvent::BlockAdded {
                        protected_did: commit.did.clone(),
                        rkey: commit.rkey.clone(),
                        blocked_did: subject.to_string(),
                    }
                }
                _ => {
                    tracing::warn!(
                        did = %commit.did,
                        rkey = %commit.rkey,
                        "Missing or invalid 'subject' or rkey in block commit record"
                    );
                    BlockSyncEvent::Ignored
                }
            },
            CommitOperation::Delete => {
                let removed = self.remove_block_by_rkey(&commit.did, &commit.rkey);
                let removed = removed.or_else(|| {
                    subject_did.and_then(|subject| {
                        self.remove_block_by_did(&commit.did, subject)
                            .then(|| subject.to_string())
                    })
                });
                match removed {
                    Some(blocked_did) => BlockSyncEvent::BlockRemoved {
                        protected_did: commit.did.clone(),
                        rkey: commit.rkey.clone(),
                        blocked_did,
                    },
                    None => {
                        tracing::debug!(
                            did = %commit.did,
                            rkey = %commit.rkey,
                            "Delete block commit for untracked rkey"
                        );
                        BlockSyncEvent::Ignored
                    }
                }
            }
        }
    }

    /// Clears all follow relationships, block relationships, and reverse indexes.
    pub fn clear(&self) {
        let mut guard = self.inner.write();
        guard.follows.clear();
        guard.rkey_to_followed.clear();
        guard.followers.clear();
        guard.incoming_rkey_index.clear();
        guard.blocks.clear();
        guard.rkey_to_blocked.clear();
        guard.list_blocks.clear();
    }
}
