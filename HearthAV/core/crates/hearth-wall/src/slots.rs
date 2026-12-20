// SPDX-License-Identifier: GPL-2.0-only
//! Four-way set-associative tables. One keyed hash and at most four comparisons
//! per operation, even if an untrusted peer keeps changing destination tuples.
//! A collision discards history. It never substitutes another key's history.

use std::hash::{BuildHasher, Hash, RandomState};

const WAYS: usize = 4;

struct Entry<K, V> {
    key: K,
    ticket: u64,
    value: V,
}

pub(super) struct Slots<K, V, const CAPACITY: usize> {
    hash: RandomState,
    clock: u64,
    entries: Box<[Option<Entry<K, V>>]>,
}

impl<K, V, const C: usize> Default for Slots<K, V, C> {
    fn default() -> Self {
        const { assert!(C >= WAYS && C.is_power_of_two()) }
        Self {
            hash: RandomState::new(),
            clock: 0,
            entries: std::iter::repeat_with(|| None).take(C).collect(),
        }
    }
}

impl<K: Eq + Hash, V, const C: usize> Slots<K, V, C> {
    fn start(&self, key: &K) -> usize {
        self.hash.hash_one(key) as usize & (C - WAYS)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        let first = self.start(key);
        self.entries
            .get(first..first + WAYS)?
            .iter()
            .flatten()
            .find(|row| &row.key == key)
            .map(|row| &row.value)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let first = self.start(key);
        self.entries
            .get_mut(first..first + WAYS)?
            .iter_mut()
            .flatten()
            .find(|row| &row.key == key)
            .map(|row| &mut row.value)
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let first = self.start(key);
        self.entries
            .get_mut(first..first + WAYS)?
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|row| &row.key == key))?
            .take()
            .map(|row| row.value)
    }

    /// Return a matching value, or replace the least recently updated row.
    /// Count evictions separately from loss in the delivery queue.
    pub fn entry(
        &mut self,
        key: K,
        evictions: &mut u64,
        new: impl FnOnce() -> V,
    ) -> Option<&mut V> {
        let first = self.start(&key);
        let bucket = self.entries.get_mut(first..first + WAYS)?;
        let slot = bucket.iter_mut().min_by_key(|row| match row {
            Some(row) if key == row.key => (0, 0),
            None => (1, 0),
            Some(row) => (2, row.ticket),
        })?;
        if slot.as_ref().is_some_and(|row| key != row.key) {
            *evictions = evictions.saturating_add(1);
            *slot = None;
        }
        self.clock = self.clock.saturating_add(1);
        let row = slot.get_or_insert_with(|| Entry {
            key,
            ticket: self.clock,
            value: new(),
        });
        row.ticket = self.clock;
        Some(&mut row.value)
    }

    pub fn retain(&mut self, keep: impl Fn(&V) -> bool) {
        for entry in &mut self.entries {
            if entry.as_ref().is_some_and(|row| !keep(&row.value)) {
                *entry = None;
            }
        }
    }

    pub fn clear(&mut self) {
        self.clock = 0;
        self.entries.fill_with(|| None);
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        std::mem::size_of_val(&*self.entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collisions_discard_history_and_do_not_alias() {
        let mut map = Slots::<u64, u64, 4>::default();
        let mut lost = 0;
        for n in 0..4 {
            assert_eq!(map.entry(n, &mut lost, || 11 + n).copied(), Some(11 + n));
        }
        assert_eq!(map.entry(0, &mut lost, || 0).copied(), Some(11));
        assert_eq!(map.entry(4, &mut lost, || 15).copied(), Some(15));
        assert_eq!(lost, 1);
        assert_eq!(map.get(&1), None);
        assert_eq!(map.remove(&0), Some(11));
        assert_eq!(map.remove(&0), None);
        assert_eq!(map.entry(4, &mut lost, || 99).copied(), Some(15));
        assert_eq!(map.entry(5, &mut lost, || 16).copied(), Some(16));
        assert_eq!(lost, 1);
        assert!(map.bytes() <= 128);
    }
}
