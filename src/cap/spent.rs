//! Single use: the spent set, and the session state a verifier may consult.

use std::collections::BTreeMap;

use thiserror::Error;

use super::token::SessionId;

/// What a spent set remembers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SpentKey {
    /// A single-use grant or a consent, by the id of the first element of its chain that is single use: the chain
    /// id when that is the root, otherwise that block's id. Every descendant of that element shares the entry.
    Consent { block_id: [u8; 32] },
    /// A proof-of-possession nonce, within one chain.
    Pop { chain_id: [u8; 32], nonce: [u8; 16] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SpentSetError {
    #[error("the spent set is full")]
    Full,
}

/// A set of things that may be used once. An implementation must make [`SpentSet::insert_if_absent`] atomic: the
/// verifier relies on exactly one of two concurrent calls with the same key seeing `Ok(true)`.
pub trait SpentSet {
    /// Remember `key` until `until_unix` (after which it can no longer be presented). `Ok(true)` if the key was
    /// absent and is now stored; `Ok(false)` if it was already there. An error means the set could not
    /// remember it, and the verifier then denies.
    fn insert_if_absent(&mut self, key: SpentKey, until_unix: u64) -> Result<bool, SpentSetError>;

    /// From when this set can vouch for what it has not seen. `None` (the default) is right for a set that keeps
    /// what it remembers across restarts, as a persisted one does: it has no gap. A set that forgets when its
    /// process ends answers with the time it began remembering, as [`MemorySpentSet`] does.
    ///
    /// What was presented before that time may have been spent without this set knowing. A verifier accepts a token
    /// or a proof of possession up to its clock-skew allowance before it starts (`nbf` or `ts`), and the process that
    /// ran earlier may have used any allowance up to [`MAX_CLOCK_SKEW_SECS`](super::verify::MAX_CLOCK_SKEW_SECS) (30 seconds), whatever this one uses.
    /// So what can have been presented before `since` is exactly:
    ///
    /// * a single-use token whose first single-use link has `nbf < since + 30` (`ConsentReplayed`), however long it
    ///   lives; and
    /// * a proof of possession with `ts < since + 30` (`PopInvalid`), because proof nonces are remembered here too.
    ///
    /// The verifier refuses those before it remembers anything. Anything that starts at or after `since + 30` could
    /// not have been presented earlier and is accepted at once. A channel binding carries no nonce and needs nothing.
    ///
    /// This holds while the clock is the same clock: a wall clock that is stepped back by more than 30 seconds across
    /// a restart (a time correction at boot, say) makes the new `since` earlier than the time the old process last
    /// accepted something, and the rule no longer covers what that process spent. A set that persists what it
    /// remembers has no such gap.
    fn remembers_since(&self) -> Option<u64> {
        None
    }
}

/// Which sessions are still live. A token bound to a session is only good while its session is.
pub trait SessionState {
    fn is_live(&self, sess: &SessionId) -> bool;
}

/// An in-memory spent set with a fixed capacity. When it is full, insertion fails (and the verifier denies):
/// "cannot prove unspent" is a denial.
///
/// It forgets everything when the process restarts, and says so: [`SpentSet::remembers_since`] is the time it was
/// built, so a single-use token or a proof of possession that could have been presented before then is refused (see
/// there for the rule). An enforcer that must accept such tokens after a restart attaches a [`SpentSet`] of its own
/// that persists what it remembers, proof nonces included; the default [`SpentSet::remembers_since`] (`None`) lifts
/// the rule.
#[derive(Debug, Clone)]
pub struct MemorySpentSet {
    capacity: usize,
    started_at: u64,
    entries: BTreeMap<SpentKey, u64>,
}

impl MemorySpentSet {
    /// An empty set of `capacity` entries, built at `started_at_unix` (the caller's clock, so tests can fix it): the
    /// time from which it remembers.
    pub fn new(capacity: usize, started_at_unix: u64) -> Self {
        Self {
            capacity,
            started_at: started_at_unix,
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Forget entries that can no longer be presented at `now_unix`.
    pub fn prune(&mut self, now_unix: u64) {
        self.entries.retain(|_, until| *until >= now_unix);
    }
}

impl SpentSet for MemorySpentSet {
    fn insert_if_absent(&mut self, key: SpentKey, until_unix: u64) -> Result<bool, SpentSetError> {
        if self.entries.contains_key(&key) {
            return Ok(false);
        }
        if self.entries.len() >= self.capacity {
            return Err(SpentSetError::Full);
        }
        self.entries.insert(key, until_unix);
        Ok(true)
    }

    fn remembers_since(&self) -> Option<u64> {
        Some(self.started_at)
    }
}
