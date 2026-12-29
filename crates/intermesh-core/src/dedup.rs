//! Bounded, TTL-governed deduplication cache keyed by `(Network, origin_msg_id)`.

use std::collections::{HashSet, VecDeque};

use crate::model::Network;

/// One deduplication record persisted across daemon restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DedupEntry {
    pub network: Network,
    pub msg_id: String,
    pub seen_at_secs: u64,
}

/// Serialisable snapshot of a `DedupCache`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DedupSnapshot {
    pub high_water_secs: u64,
    pub entries: Vec<DedupEntry>,
}

/// Bounded LRU/FIFO deduplication cache with TTL expiry and clock-rollback protection.
#[derive(Debug, Clone)]
pub struct DedupCache {
    ttl_secs: u64,
    max_entries: usize,
    high_water_secs: u64,
    order: VecDeque<DedupEntry>,
    index: HashSet<(Network, String)>,
}

impl DedupCache {
    /// Creates an empty cache with `ttl_secs` expiry and `max_entries` capacity.
    #[must_use]
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            ttl_secs,
            max_entries: max_entries.max(1),
            high_water_secs: 0,
            order: VecDeque::new(),
            index: HashSet::new(),
        }
    }

    /// Reconstructs a bounded cache from a persisted snapshot, pruning expired entries at `now_secs`.
    #[must_use]
    pub fn from_snapshot(
        snapshot: DedupSnapshot,
        ttl_secs: u64,
        max_entries: usize,
        now_secs: u64,
    ) -> Self {
        let mut cache = Self::new(ttl_secs, max_entries);
        cache.high_water_secs = snapshot.high_water_secs.max(now_secs);
        for entry in snapshot.entries {
            if cache.high_water_secs.saturating_sub(entry.seen_at_secs) > ttl_secs {
                continue;
            }
            let key = (entry.network, entry.msg_id.clone());
            if cache.index.insert(key) {
                cache.order.push_back(entry);
            }
        }
        while cache.order.len() > cache.max_entries {
            if let Some(evicted) = cache.order.pop_front() {
                cache.index.remove(&(evicted.network, evicted.msg_id));
            }
        }
        cache
    }

    /// Exports the current cache state for durable storage.
    #[must_use]
    pub fn snapshot(&self) -> DedupSnapshot {
        DedupSnapshot {
            high_water_secs: self.high_water_secs,
            entries: self.order.iter().cloned().collect(),
        }
    }

    /// Expires entries older than `ttl_secs` relative to monotonic `high_water_secs`.
    pub fn prune(&mut self, now_secs: u64) {
        self.high_water_secs = self.high_water_secs.max(now_secs);
        let ref_now = self.high_water_secs;
        while let Some(front) = self.order.front() {
            if ref_now.saturating_sub(front.seen_at_secs) > self.ttl_secs {
                if let Some(expired) = self.order.pop_front() {
                    self.index.remove(&(expired.network, expired.msg_id));
                }
            } else {
                break;
            }
        }
    }

    /// Returns `true` if `(network, msg_id)` is currently active in the cache.
    pub fn contains(&mut self, network: Network, msg_id: &str, now_secs: u64) -> bool {
        self.prune(now_secs);
        self.index.contains(&(network, msg_id.to_string()))
    }

    /// Admits `(network, msg_id)` if unseen. Returns `true` when newly inserted, `false` if duplicate.
    pub fn check_and_insert(&mut self, network: Network, msg_id: &str, now_secs: u64) -> bool {
        self.prune(now_secs);
        let key = (network, msg_id.to_string());
        if self.index.contains(&key) {
            return false;
        }
        while self.order.len() >= self.max_entries {
            if let Some(evicted) = self.order.pop_front() {
                self.index.remove(&(evicted.network, evicted.msg_id));
            }
        }
        self.index.insert(key);
        self.order.push_back(DedupEntry {
            network,
            msg_id: msg_id.to_string(),
            seen_at_secs: self.high_water_secs,
        });
        true
    }

    /// Returns the number of entries currently cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Returns `true` when the cache holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

impl Default for DedupCache {
    fn default() -> Self {
        Self::new(172_800, 2048)
    }
}
