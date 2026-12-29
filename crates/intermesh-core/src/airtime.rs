//! Conservative rolling LoRa airtime reservations and sliding-window rate limiting.

use std::collections::{BTreeMap, VecDeque};

/// Rolling duty-cycle window: 62 minutes (60 min + 2 min queue/rounding margin).
pub const WINDOW_MS: u64 = 3_720_000;
/// Default EU 868 cap: 180 seconds per hour (half of a 10% duty cycle, leaving headroom for native traffic).
pub const DEFAULT_CAP_MS_PER_HOUR: u64 = 180_000;

const MAX_RATE_SOURCES: usize = 256;
const RATE_WINDOW_MS: u64 = 60_000;

/// Conservative Meshtastic LongFast (SF11 / BW250 / CR4:5, preamble 16) airtime in microseconds.
#[must_use]
pub fn meshtastic_longfast_us(payload_bytes: usize) -> u64 {
    let clamped = payload_bytes.min(233);
    // 16-byte Meshtastic mesh header + 3-byte Data header + length varint + payload.
    let phy = 16 + 3 + 1 + if clamped < 128 { 1 } else { 2 } + clamped as u64;
    let symbols = (8 * phy).div_ceil(44) * 5;
    (113 + 4 * symbols) * 2048
}

/// Conservative Meshtastic LongFast airtime in milliseconds including a 10% safety margin.
#[must_use]
pub fn meshtastic_charged_ms(payload_bytes: usize) -> u64 {
    (meshtastic_longfast_us(payload_bytes) * 11).div_ceil(10_000)
}

/// Conservative MeshCore EU/UK Narrow preset (SF8 / BW62.5 / CR4:8, preamble 16) airtime in microseconds.
///
/// Uses `T_sym = 2^8 / 62.5e3 = 4.096 ms` (4096 us), explicit header, CRC, LDRO off (4 bits/sym
/// before 4/8 coding), and a conservative 24-byte header overhead for path + MAC + framing.
#[must_use]
pub fn meshcore_eu_us(payload_bytes: usize) -> u64 {
    let clamped = payload_bytes.min(176);
    let phy = 24 + clamped as u64;
    // 8*phy bits encoded at CR 4/8; conservative upper bound:
    let data_symbols = (8 * phy).div_ceil(32) * 8;
    let preamble_and_header_quarter_syms = 81; // (16 + 4.25) * 4 = 81 quarter-symbols
    (preamble_and_header_quarter_syms + 4 * data_symbols) * 1024
}

/// Conservative MeshCore EU airtime in milliseconds including a 10% safety margin.
#[must_use]
pub fn meshcore_charged_ms(payload_bytes: usize) -> u64 {
    (meshcore_eu_us(payload_bytes) * 11).div_ceil(10_000)
}

/// One-minute airtime reservation bucket.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AirtimeBucket {
    pub at_ms: u64,
    pub total_ms: u64,
}

/// Clock-rollback-safe rolling airtime ledger.
///
/// ```
/// use intermesh_core::{AirtimeLedger, DEFAULT_CAP_MS_PER_HOUR};
///
/// let mut ledger = AirtimeLedger::default();
/// assert!(ledger.reserve(1_000_000, 1_200, DEFAULT_CAP_MS_PER_HOUR));
/// assert_eq!(ledger.used_ms(1_001_000), 1_200);
/// ```
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AirtimeLedger {
    pub high_water_ms: u64,
    pub buckets: Vec<AirtimeBucket>,
}

impl AirtimeLedger {
    /// Advances `high_water_ms` monotonically and expires buckets older than `WINDOW_MS`.
    pub fn prune(&mut self, now_ms: u64) {
        self.high_water_ms = self.high_water_ms.max(now_ms);
        let ref_now = self.high_water_ms;
        self.buckets
            .retain(|b| ref_now.saturating_sub(b.at_ms) <= WINDOW_MS);
    }

    /// Returns total reserved airtime milliseconds in the active rolling window.
    pub fn used_ms(&mut self, now_ms: u64) -> u64 {
        self.prune(now_ms);
        self.buckets
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.total_ms))
    }

    /// Attempts to reserve `ms` milliseconds against `cap_ms`.
    pub fn reserve(&mut self, now_ms: u64, ms: u64, cap_ms: u64) -> bool {
        let used = self.used_ms(now_ms);
        if used.saturating_add(ms) > cap_ms {
            return false;
        }
        let at_ms = self.high_water_ms;
        if self
            .buckets
            .last()
            .is_none_or(|b| b.at_ms / 60_000 != at_ms / 60_000)
        {
            self.buckets.push(AirtimeBucket { at_ms, total_ms: 0 });
        }
        if let Some(last) = self.buckets.last_mut() {
            last.at_ms = at_ms;
            last.total_ms = last.total_ms.saturating_add(ms);
        }
        true
    }
}

/// Bounded per-source and global sliding-window message rate limiter (1-minute window).
#[derive(Debug, Clone)]
pub struct RateLimiter {
    per_source_per_min: usize,
    global_per_min: usize,
    high_water_ms: u64,
    global: VecDeque<u64>,
    sources: BTreeMap<String, VecDeque<u64>>,
}

impl RateLimiter {
    /// Creates a rate limiter with explicit per-source and global 1-minute limits.
    #[must_use]
    pub fn new(per_source_per_min: usize, global_per_min: usize) -> Self {
        Self {
            per_source_per_min,
            global_per_min,
            high_water_ms: 0,
            global: VecDeque::new(),
            sources: BTreeMap::new(),
        }
    }

    /// Checks and records one message from `source` at `now_ms`.
    pub fn allow(&mut self, source: &str, now_ms: u64) -> bool {
        self.high_water_ms = self.high_water_ms.max(now_ms);
        let ref_now = self.high_water_ms;
        prune_queue(&mut self.global, ref_now);

        if self.global.len() >= self.global_per_min {
            return false;
        }

        if let Some(q) = self.sources.get_mut(source) {
            prune_queue(q, ref_now);
            if q.len() >= self.per_source_per_min {
                return false;
            }
        } else {
            // Evict expired sources before enforcing the bounded source-table cap.
            self.sources.retain(|_, q| {
                prune_queue(q, ref_now);
                !q.is_empty()
            });
            if self.sources.len() >= MAX_RATE_SOURCES {
                if let Some(oldest_key) = self
                    .sources
                    .iter()
                    .min_by_key(|(_, q)| q.front().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
                {
                    self.sources.remove(&oldest_key);
                }
            }
        }

        if self.per_source_per_min == 0 || self.global_per_min == 0 {
            return false;
        }

        self.global.push_back(ref_now);
        self.sources
            .entry(source.to_string())
            .or_default()
            .push_back(ref_now);
        true
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(6, 20)
    }
}

fn prune_queue(q: &mut VecDeque<u64>, ref_now: u64) {
    while let Some(&ts) = q.front() {
        if ref_now.saturating_sub(ts) >= RATE_WINDOW_MS {
            q.pop_front();
        } else {
            break;
        }
    }
}
