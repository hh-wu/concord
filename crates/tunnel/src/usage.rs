//! Counted from connection counters, never on the data path. One lock serializes every
//! sample with start and stop, and only the ledger decides which slot a sample lands in.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::ConnRecord;
use concord_common::sync::lock;
use dashmap::DashMap;

/// Every time zone offset is a multiple of it.
pub const SLOT_SECONDS: u64 = 15 * 60;

/// Per-page cap on distinct attributable keys before rotating into bounded FIFO spill pages.
const MAX_ENTRIES: usize = 32 * 1024;

/// Bounded FIFO of frozen in-memory spill pages held within a process lifetime before falling back
/// to direction-only totals: `(1 + MAX_SPILLED_PAGES) * (MAX_ENTRIES - 2) = 5 * 32,766 = 163,830`
/// simultaneously uncollected globally distinct attributable keys.
const MAX_SPILLED_PAGES: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UsageKey {
    pub slot: u64,
    pub app: String,
    pub host: String,
    pub node: String,
    pub direct: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsageBytes {
    pub up: u64,
    pub down: u64,
}

impl UsageBytes {
    fn add(&mut self, other: UsageBytes) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }
}

#[derive(Default)]
pub(crate) struct UsageLedger {
    /// Every connection from `prepare` until its owner ends, listed or not.
    metered: DashMap<u64, Arc<ConnRecord>>,
    recording: Mutex<Option<Recording>>,
}

impl UsageLedger {
    pub(crate) fn enter(&self, record: &Arc<ConnRecord>) {
        self.metered.insert(record.seq, record.clone());
    }

    pub(crate) fn leave(&self, record: &ConnRecord) {
        let mut recording = lock(&self.recording);
        if let Some(recording) = recording.as_mut() {
            recording.advance(&self.metered);
            recording.count(record);
        }
        self.metered.remove(&record.seq);
    }

    pub(crate) fn start(&self, clock: fn() -> SystemTime) {
        let mut recording = lock(&self.recording);
        if recording.is_some() {
            return;
        }
        for entry in &self.metered {
            uncounted(entry.value());
        }
        *recording = Some(Recording {
            slot: slot_of(clock()),
            clock,
            tallies: Tallies::default(),
        });
    }

    pub(crate) fn stop(&self) {
        *lock(&self.recording) = None;
    }

    pub(crate) fn advance(&self) {
        if let Some(recording) = lock(&self.recording).as_mut() {
            recording.advance(&self.metered);
        }
    }

    pub(crate) fn take(&self, accept: impl FnMut(&UsageKey, UsageBytes) -> bool) {
        let mut recording = lock(&self.recording);
        let Some(recording) = recording.as_mut() else {
            return;
        };
        recording.advance(&self.metered);
        recording.sweep(&self.metered);
        recording.tallies.take(accept);
    }
}

struct Recording {
    clock: fn() -> SystemTime,
    /// Uncounted bytes go here, also when the first sample comes after the slot ended.
    slot: u64,
    tallies: Tallies,
}

impl Recording {
    fn advance(&mut self, metered: &DashMap<u64, Arc<ConnRecord>>) {
        let now = slot_of((self.clock)());
        if now != self.slot {
            self.sweep(metered);
            self.slot = now;
        }
    }

    fn sweep(&mut self, metered: &DashMap<u64, Arc<ConnRecord>>) {
        for entry in metered {
            self.count(entry.value());
        }
    }

    fn count(&mut self, record: &ConnRecord) {
        let bytes = uncounted(record);
        if bytes != UsageBytes::default() {
            self.tallies.add(key(record, self.slot), bytes);
        }
    }
}

#[derive(Default)]
struct Tallies {
    spilled: VecDeque<HashMap<UsageKey, UsageBytes>>,
    entries: HashMap<UsageKey, UsageBytes>,
    rest: [Option<(u64, UsageBytes)>; 2],
}

impl Tallies {
    fn total_attributable(&self) -> usize {
        self.entries.len() + self.spilled.iter().map(HashMap::len).sum::<usize>()
    }

    fn add(&mut self, key: UsageKey, bytes: UsageBytes) {
        // Deduplicate globally across the active page and <= MAX_SPILLED_PAGES frozen FIFO pages
        // so repeated identities update in place and never allocate cross-page duplicate slots.
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.add(bytes);
            return;
        }
        for page in &mut self.spilled {
            if let Some(existing) = page.get_mut(&key) {
                existing.add(bytes);
                return;
            }
        }
        let page_cap = MAX_ENTRIES - self.rest.len();
        let max_attributable = (1 + MAX_SPILLED_PAGES) * page_cap;
        if self.total_attributable() >= max_attributable {
            if let Some(rest) = self.rest.get_mut(usize::from(key.direct)) {
                let (_, sum) = rest.get_or_insert((key.slot, UsageBytes::default()));
                sum.add(bytes);
            }
            return;
        }
        if self.entries.len() >= page_cap && self.spilled.len() < MAX_SPILLED_PAGES {
            let frozen = std::mem::take(&mut self.entries);
            self.spilled.push_back(frozen);
        }
        self.entries.insert(key, bytes);
    }

    fn take(&mut self, mut accept: impl FnMut(&UsageKey, UsageBytes) -> bool) {
        let mut stopped = false;
        while let Some(front) = self.spilled.front_mut() {
            front.retain(|key, bytes| {
                if stopped {
                    return true;
                }
                if accept(key, *bytes) {
                    false
                } else {
                    stopped = true;
                    true
                }
            });
            if front.is_empty() {
                self.spilled.pop_front();
            } else {
                return;
            }
        }
        self.entries.retain(|key, bytes| {
            if stopped {
                return true;
            }
            if accept(key, *bytes) {
                false
            } else {
                stopped = true;
                true
            }
        });
        if stopped {
            return;
        }
        for (direct, rest) in [false, true].into_iter().zip(&mut self.rest) {
            let Some((slot, bytes)) = *rest else {
                continue;
            };
            let key = UsageKey {
                slot,
                app: String::new(),
                host: String::new(),
                node: String::new(),
                direct,
            };
            if accept(&key, bytes) {
                *rest = None;
            } else {
                return;
            }
        }
    }
}

fn uncounted(record: &ConnRecord) -> UsageBytes {
    let since = |total: &AtomicU64, counted: &AtomicU64| {
        let total = total.load(Ordering::Relaxed);
        total.saturating_sub(counted.swap(total, Ordering::Relaxed))
    };
    UsageBytes {
        up: since(&record.upload, &record.counted_upload),
        down: since(&record.download, &record.counted_download),
    }
}

fn slot_of(now: SystemTime) -> u64 {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    seconds - seconds % SLOT_SECONDS
}

fn key(record: &ConnRecord, slot: u64) -> UsageKey {
    let meta = &record.meta;
    let host = if !meta.host.is_empty() {
        meta.host.to_string()
    } else if !meta.sniff_host.is_empty() {
        meta.sniff_host.to_string()
    } else {
        meta.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
    };
    UsageKey {
        slot,
        app: meta.process.clone(),
        host,
        node: record
            .chains
            .first()
            .map(|node| node.to_string())
            .unwrap_or_default(),
        direct: record.direct,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_of(slot: u64, host: usize, direct: bool) -> UsageKey {
        UsageKey {
            slot,
            app: "app".into(),
            host: format!("{host}.example.com"),
            node: "HK".into(),
            direct,
        }
    }

    #[test]
    fn a_full_ledger_stays_at_its_cap_and_keeps_the_totals() {
        let one = UsageBytes { up: 1, down: 0 };
        let mut tallies = Tallies::default();
        let page_cap = MAX_ENTRIES - 2;
        let attributable_cap = (1 + MAX_SPILLED_PAGES) * page_cap;
        for host in 0..attributable_cap + 2 {
            tallies.add(key_of(0, host, false), one);
        }
        for slot in 1..4 {
            for direct in [false, true] {
                tallies.add(key_of(slot * SLOT_SECONDS, 0, direct), one);
            }
        }

        let mut taken = Vec::new();
        tallies.take(|key, bytes| {
            taken.push((key.clone(), bytes));
            true
        });

        assert_eq!(taken.len(), attributable_cap + 2);
        let up: u64 = taken.iter().map(|(_, bytes)| bytes.up).sum();
        assert_eq!(up, attributable_cap as u64 + 8);
        let mut rest: Vec<_> = taken
            .iter()
            .filter(|(key, _)| key.host.is_empty())
            .map(|(key, bytes)| (key.direct, key.slot, key.node.as_str(), bytes.up))
            .collect();
        rest.sort_unstable();
        assert_eq!(rest, [(false, 0, "", 5), (true, SLOT_SECONDS, "", 3)]);
    }

    #[test]
    fn spilled_pages_preserve_40k_identities_and_drain_fifo_without_starvation() {
        let mut tallies = Tallies::default();
        let page_cap = MAX_ENTRIES - 2;
        let total_initial = 40_000usize;
        assert!(total_initial > page_cap);
        for host in 0..total_initial {
            tallies.add(
                key_of(0, host, host % 2 == 1),
                UsageBytes {
                    up: (host as u64) + 1,
                    down: 2,
                },
            );
        }
        assert_eq!(tallies.spilled.len(), 1);
        assert_eq!(tallies.spilled[0].len(), page_cap);
        assert_eq!(tallies.entries.len(), total_initial - page_cap);

        // Drain in small 5,000-entry chunks while interleaving brand-new keys:
        // EVERY entry from the oldest spilled page (hosts 0..32,766) must drain strictly BEFORE
        // any active or newly arriving entry (hosts >= 32,766).
        let mut seen = HashMap::new();
        let mut next_new = total_initial;
        let mut taken_order = 0usize;
        loop {
            let mut batch_count = 0usize;
            tallies.take(|key, bytes| {
                if batch_count >= 5_000 {
                    return false;
                }
                assert!(
                    !key.host.is_empty(),
                    "40k keys must not hit anonymous fallback"
                );
                let host_idx: usize = key
                    .host
                    .strip_suffix(".example.com")
                    .unwrap()
                    .parse()
                    .unwrap();
                if taken_order < page_cap {
                    assert!(
                        host_idx < page_cap,
                        "spilled page 0 must drain strictly before active entries (order={taken_order}, host={host_idx})"
                    );
                } else {
                    assert!(
                        host_idx >= page_cap,
                        "active entries must follow spilled page 0 (order={taken_order}, host={host_idx})"
                    );
                }
                let prev = seen.insert(key.clone(), bytes);
                assert!(prev.is_none());
                batch_count += 1;
                taken_order += 1;
                true
            });
            if batch_count == 0 {
                break;
            }
            if next_new < total_initial + 500 {
                for _ in 0..50 {
                    tallies.add(key_of(0, next_new, false), UsageBytes { up: 9, down: 1 });
                    next_new += 1;
                }
            }
        }
        assert!(tallies.spilled.is_empty());
        assert_eq!(seen.len(), total_initial + 500);
    }

    #[test]
    fn repeated_identities_across_pages_deduplicate_without_spilling_or_fallback() {
        let mut tallies = Tallies::default();
        let page_cap = MAX_ENTRIES - 2;
        let distinct_keys = page_cap + 1; // 32,767 distinct keys spanning active + 1 spill page
        for _round in 0..10usize {
            for host in 0..distinct_keys {
                tallies.add(
                    key_of(0, host, false),
                    UsageBytes {
                        up: (host as u64) + 1,
                        down: 3,
                    },
                );
            }
        }
        assert_eq!(
            tallies.spilled.len(),
            1,
            "repeated identities must update in place instead of spawning duplicate spill pages"
        );
        assert_eq!(tallies.total_attributable(), distinct_keys);
        assert_eq!(tallies.rest, [None, None]);

        let mut seen = HashMap::new();
        tallies.take(|key, bytes| {
            assert!(
                !key.host.is_empty(),
                "32,767 repeated keys must never fall back to anonymous totals"
            );
            assert!(seen.insert(key.clone(), bytes).is_none());
            true
        });
        assert_eq!(seen.len(), distinct_keys);
        for host in 0..distinct_keys {
            let got = seen.get(&key_of(0, host, false)).copied();
            assert_eq!(
                got,
                Some(UsageBytes {
                    up: 10 * ((host as u64) + 1),
                    down: 30,
                })
            );
        }
    }

    #[test]
    fn partial_front_page_drain_frees_global_capacity_for_new_identities() {
        let mut tallies = Tallies::default();
        let page_cap = MAX_ENTRIES - 2;
        let max_attributable = (1 + MAX_SPILLED_PAGES) * page_cap;
        for host in 0..max_attributable {
            tallies.add(key_of(0, host, false), UsageBytes { up: 1, down: 2 });
        }
        assert_eq!(tallies.spilled.len(), MAX_SPILLED_PAGES);
        assert_eq!(tallies.total_attributable(), max_attributable);

        // Partially drain 10,000 entries from the front spilled page (leaving all 4 spill pages
        // present, but freeing 10,000 global attributable slots).
        let partial = 10_000usize;
        let mut drained = HashMap::new();
        tallies.take(|key, bytes| {
            if drained.len() >= partial {
                return false;
            }
            assert!(!key.host.is_empty());
            assert!(drained.insert(key.clone(), bytes).is_none());
            true
        });
        assert_eq!(drained.len(), partial);
        assert_eq!(tallies.spilled.len(), MAX_SPILLED_PAGES);
        assert_eq!(tallies.total_attributable(), max_attributable - partial);

        // Admit 10,000 brand-new distinct keys: all 10,000 must receive attributable slots with
        // zero fallback and total occupancy staying strictly at `max_attributable`.
        for host in max_attributable..max_attributable + partial {
            tallies.add(key_of(0, host, false), UsageBytes { up: 5, down: 7 });
        }
        assert_eq!(tallies.rest, [None, None]);
        assert_eq!(tallies.spilled.len(), MAX_SPILLED_PAGES);
        assert_eq!(tallies.total_attributable(), max_attributable);

        tallies.take(|key, bytes| {
            assert!(
                !key.host.is_empty(),
                "partial front-page drain + refill must produce zero fallback entries"
            );
            assert!(drained.insert(key.clone(), bytes).is_none());
            true
        });
        assert!(tallies.spilled.is_empty());
        assert_eq!(drained.len(), max_attributable + partial);
    }
}
