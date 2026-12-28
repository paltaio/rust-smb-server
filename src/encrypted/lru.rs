//! A map with a weight limit that drops its least recently used entries
//! first.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use tokio::time::Instant;

struct Slot<V> {
    value: V,
    weight: usize,
    /// The tick of the last use, which is the entry's key in `order`.
    used: u64,
}

/// Listings can finish out of order. Index their start times separately
/// from recency, and break weight ties in favor of the most recent use.
struct Snapshots<V> {
    ttl: Duration,
    built: fn(&V) -> Instant,
    by_start: BTreeSet<(Instant, u64)>,
    by_weight: BTreeSet<(usize, u64)>,
}

impl<V> Snapshots<V> {
    fn expired(&self) -> Option<u64> {
        let &(built, used) = self.by_start.first()?;
        (built.elapsed() >= self.ttl).then_some(used)
    }

    fn insert(&mut self, slot: &Slot<V>) {
        self.by_start.insert(((self.built)(&slot.value), slot.used));
        self.by_weight.insert((slot.weight, slot.used));
    }

    fn remove(&mut self, slot: &Slot<V>) {
        self.by_start
            .remove(&((self.built)(&slot.value), slot.used));
        self.by_weight.remove(&(slot.weight, slot.used));
    }
}

pub(super) struct Lru<V> {
    limit: usize,
    weight: usize,
    clock: u64,
    slots: HashMap<String, Slot<V>>,
    /// Keys by tick of last use, oldest first.
    order: BTreeMap<u64, String>,
    snapshots: Option<Snapshots<V>>,
}

impl<V: Clone> Lru<V> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            weight: 0,
            clock: 0,
            slots: HashMap::new(),
            order: BTreeMap::new(),
            snapshots: None,
        }
    }

    /// The heaviest live snapshot is exempt from the weight limit.
    pub(super) fn snapshots(limit: usize, ttl: Duration, built: fn(&V) -> Instant) -> Self {
        Self {
            snapshots: Some(Snapshots {
                ttl,
                built,
                by_start: BTreeSet::new(),
                by_weight: BTreeSet::new(),
            }),
            ..Self::new(limit)
        }
    }

    /// The value at `key`, which becomes the most recently used entry.
    pub(super) fn get(&mut self, key: &str) -> Option<V> {
        self.touch(key, |slot| slot.value.clone())
    }

    fn touch<R>(&mut self, key: &str, change: impl FnOnce(&mut Slot<V>) -> R) -> Option<R> {
        let slot = self.slots.get_mut(key)?;
        if let Some(index) = &mut self.snapshots {
            index.remove(slot);
        }
        let before = slot.weight;
        let result = change(slot);
        self.weight = self.weight - before + slot.weight;
        self.clock += 1;
        let key = self.order.remove(&slot.used).expect("every slot has a key");
        slot.used = self.clock;
        self.order.insert(slot.used, key);
        if let Some(index) = &mut self.snapshots {
            index.insert(slot);
        }
        Some(result)
    }

    /// Stores `value` at `key` as the most recently used entry, replacing
    /// the value there.
    pub(super) fn insert(&mut self, key: String, value: V, weight: usize) {
        self.remove(&key);
        self.clock += 1;
        self.weight += weight;
        self.order.insert(self.clock, key.clone());
        let slot = Slot {
            value,
            weight,
            used: self.clock,
        };
        if let Some(index) = &mut self.snapshots {
            index.insert(&slot);
        }
        self.slots.insert(key, slot);
        self.evict();
    }

    /// Changes the value in place and counts the change as a use.
    /// `change` returns the new weight.
    pub(super) fn modify(&mut self, key: &str, change: impl FnOnce(&mut V) -> usize) -> bool {
        let changed = self.touch(key, |slot| slot.weight = change(&mut slot.value));
        self.evict();
        changed.is_some()
    }

    fn evict(&mut self) {
        while let Some(used) = self.snapshots.as_ref().and_then(Snapshots::expired) {
            self.remove_tick(used);
        }

        let exempt = self
            .snapshots
            .as_ref()
            .and_then(|s| s.by_weight.last().copied());
        let exempt_weight = exempt.map_or(0, |(weight, _)| weight);
        // Evict snapshots that cannot fit on their own before evicting smaller ones.
        while let Some((weight, used)) = self
            .snapshots
            .as_ref()
            .and_then(|s| s.by_weight.iter().rev().nth(1).copied())
            && weight > self.limit
        {
            self.remove_tick(used);
        }
        while self.weight - exempt_weight > self.limit && self.order.len() > 1 {
            let used = self
                .order
                .keys()
                .copied()
                .find(|&tick| exempt.is_none_or(|(_, protected)| tick != protected))
                .expect("at most one exempt entry");
            self.remove_tick(used);
        }
    }

    fn remove_tick(&mut self, used: u64) {
        let key = self.order.remove(&used).expect("every tick has a key");
        let slot = self.slots.remove(&key).expect("every key has a slot");
        if let Some(index) = &mut self.snapshots {
            index.remove(&slot);
        }
        self.weight -= slot.weight;
    }

    pub(super) fn remove(&mut self, key: &str) {
        if let Some(slot) = self.slots.get(key) {
            self.remove_tick(slot.used);
        }
    }

    /// Drops the entries whose key `matches` accepts.
    pub(super) fn remove_where(&mut self, matches: impl Fn(&str) -> bool) {
        let keys: Vec<String> = self
            .slots
            .keys()
            .filter(|key| matches(key))
            .cloned()
            .collect();
        for key in keys {
            self.remove(&key);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    pub(super) fn weight(&self) -> usize {
        self.weight
    }

    /// The keys, least recently used first.
    #[cfg(test)]
    pub(super) fn keys(&self) -> Vec<String> {
        self.order.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lru(limit: usize) -> Lru<u32> {
        Lru::new(limit)
    }

    #[test]
    fn the_least_recently_used_entry_goes_first() {
        let mut cache = lru(3);
        for (key, value) in [("a", 1), ("b", 2), ("c", 3)] {
            cache.insert(key.to_string(), value, 1);
        }
        assert_eq!(cache.get("a"), Some(1));
        cache.insert("d".to_string(), 4, 1);
        assert_eq!(cache.get("b"), None, "b was the oldest after a was used");
        assert_eq!(cache.keys(), ["c", "a", "d"]);
        assert_eq!((cache.len(), cache.weight()), (3, 3));
    }

    #[test]
    fn an_insert_replaces_the_value_and_the_weight() {
        let mut cache = lru(10);
        cache.insert("a".to_string(), 1, 4);
        cache.insert("b".to_string(), 2, 3);
        cache.insert("a".to_string(), 9, 2);
        assert_eq!(cache.get("a"), Some(9));
        assert_eq!((cache.len(), cache.weight()), (2, 5));
        assert_eq!(cache.keys(), ["b", "a"]);
    }

    #[test]
    fn oversized_snapshots_leave_room_for_small_directories() {
        let remaining = [11, 13].map(|weight| {
            let mut cache = Lru::snapshots(10, Duration::from_secs(30), |time: &Instant| *time);
            let now = Instant::now();
            cache.insert("a".into(), now, 6);
            cache.insert("b".into(), now, 4);
            cache.insert("first".into(), now, 12);
            cache.insert("second".into(), now, weight);
            cache.keys()
        });
        assert_eq!(remaining, [["a", "b", "first"], ["a", "b", "second"]]);
    }

    #[test]
    fn an_entry_heavier_than_the_limit_is_kept_alone() {
        let mut cache = lru(10);
        cache.insert("a".to_string(), 1, 4);
        cache.insert("b".to_string(), 2, 4);
        cache.insert("big".to_string(), 3, 25);
        assert_eq!(cache.keys(), ["big"]);
        assert_eq!(cache.weight(), 25);

        cache.insert("c".to_string(), 4, 1);
        assert_eq!(cache.keys(), ["c"], "the next entry pushes it out");
        assert_eq!(cache.weight(), 1);
    }

    #[test]
    fn a_change_in_place_updates_the_value_the_weight_and_the_recency() {
        let mut cache = lru(10);
        cache.insert("a".to_string(), 1, 4);
        cache.insert("b".to_string(), 2, 4);
        assert!(cache.modify("a", |value| {
            *value = 7;
            5
        }));
        assert_eq!(cache.get("a"), Some(7));
        assert_eq!((cache.len(), cache.weight()), (2, 9));
        assert_eq!(cache.keys(), ["b", "a"], "a change is a use");
        assert!(!cache.modify("missing", |_| 1));
        assert_eq!(cache.weight(), 9);
    }

    #[test]
    fn a_change_that_overflows_the_limit_drops_older_entries_and_never_the_changed_one() {
        let mut cache = lru(10);
        cache.insert("a".to_string(), 1, 4);
        cache.insert("b".to_string(), 2, 4);
        cache.insert("c".to_string(), 3, 2);
        cache.modify("b", |_| 5);
        assert_eq!(cache.keys(), ["c", "b"]);
        assert_eq!(cache.weight(), 7);

        cache.modify("b", |_| 25);
        assert_eq!(cache.keys(), ["b"], "kept alone over the limit");
        assert_eq!(cache.weight(), 25);
        cache.modify("b", |_| 3);
        assert_eq!(cache.weight(), 3);
    }

    #[test]
    fn removing_an_entry_frees_its_weight() {
        let mut cache = lru(10);
        cache.insert("a".to_string(), 1, 4);
        cache.insert("b".to_string(), 2, 4);
        cache.remove("a");
        cache.remove("missing");
        assert_eq!((cache.len(), cache.weight()), (1, 4));
        cache.insert("c".to_string(), 3, 6);
        assert_eq!(cache.keys(), ["b", "c"]);
    }

    #[test]
    fn entries_that_match_are_dropped_with_their_weight() {
        let mut cache = lru(100);
        for (key, weight) in [("a", 1), ("ab", 2), ("b", 4), ("abc", 8)] {
            cache.insert(key.to_string(), 0, weight);
        }
        cache.remove_where(|key| key.starts_with('a'));
        assert_eq!(cache.keys(), ["b"]);
        assert_eq!((cache.len(), cache.weight()), (1, 4));
        cache.remove_where(|_| false);
        assert_eq!(cache.len(), 1);
    }
}
