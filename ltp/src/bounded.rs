//! Memory-bounded `#![no_std]` collection primitives for DoS-resilient LTP state.
//!
//! All collections enforce a minimum capacity of `1` (clamping `0` to `1` without panicking) and
//! allocate lazily so configuring a generous upper bound does not pre-allocate large buffers.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use core::borrow::Borrow;
use core::ops::RangeBounds;

/// A double-ended queue with a hard upper bound on the number of stored elements.
///
/// Supports explicit drop-newest ([`Self::push_back_or_drop`]) and evict-oldest
/// ([`Self::push_back_evicting_oldest`]) backpressure policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedVecDeque<T> {
    inner: VecDeque<T>,
    capacity: usize,
}

impl<T> BoundedVecDeque<T> {
    /// Creates a new empty `BoundedVecDeque` with the given maximum capacity.
    ///
    /// A requested capacity of `0` is clamped to `1` so the invariant `capacity >= 1` always holds.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Returns the maximum number of elements this deque can hold (`>= 1`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current number of elements stored in the deque.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the deque contains no elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Appends `item` to the back if capacity permits; otherwise drops `item` and returns `false`.
    pub fn push_back_or_drop(&mut self, item: T) -> bool {
        self.try_push_back(item).is_ok()
    }

    /// Appends `item` to the back if capacity permits; otherwise returns `Err(item)` unchanged.
    ///
    /// # Errors
    ///
    /// Returns `Err(item)` if the deque is already at capacity.
    pub fn try_push_back(&mut self, item: T) -> Result<(), T> {
        if self.inner.len() >= self.capacity {
            return Err(item);
        }
        self.inner.push_back(item);
        Ok(())
    }

    /// Appends `item` to the back, evicting and returning the oldest front element if full.
    pub fn push_back_evicting_oldest(&mut self, item: T) -> Option<T> {
        let evicted = if self.inner.len() >= self.capacity {
            self.inner.pop_front()
        } else {
            None
        };
        self.inner.push_back(item);
        evicted
    }

    /// Returns a reference to the oldest element at the front, or `None` if empty.
    #[must_use]
    pub fn front(&self) -> Option<&T> {
        self.inner.front()
    }

    /// Returns a reference to the element at `index`, or `None` if out of bounds.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&T> {
        self.inner.get(index)
    }

    /// Removes and returns the element at `index`, shifting subsequent elements left,
    /// or `None` if out of bounds.
    pub fn remove(&mut self, index: usize) -> Option<T> {
        self.inner.remove(index)
    }

    /// Removes and returns the oldest element from the front, or `None` if empty.
    pub fn pop_front(&mut self) -> Option<T> {
        self.inner.pop_front()
    }

    /// Removes all elements from the deque while preserving its configured capacity.
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// Returns a front-to-back iterator over the stored elements.
    pub fn iter(&self) -> alloc::collections::vec_deque::Iter<'_, T> {
        self.inner.iter()
    }

    /// Removes the specified range from the deque in bulk, returning all removed elements as an
    /// iterator (delegates to [`VecDeque::drain`], commonly invoked as `drain(..)`).
    pub fn drain<R>(&mut self, range: R) -> alloc::collections::vec_deque::Drain<'_, T>
    where
        R: RangeBounds<usize>,
    {
        self.inner.drain(range)
    }
}

/// An ordered set with a hard upper bound on cardinality and deterministic FIFO eviction.
///
/// Backed by a [`BTreeSet`] for `O(log n)` membership lookups without hash-flooding exposure,
/// paired with a [`VecDeque`] tracking insertion order so [`Self::insert_evicting`] evicts the
/// oldest entry deterministically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedSet<T: Ord + Clone> {
    set: BTreeSet<T>,
    order: VecDeque<T>,
    capacity: usize,
}

impl<T: Ord + Clone> BoundedSet<T> {
    /// Creates a new empty `BoundedSet` with the given maximum capacity.
    ///
    /// A requested capacity of `0` is clamped to `1` so the invariant `capacity >= 1` always holds.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            set: BTreeSet::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Returns the maximum number of elements this set can hold (`>= 1`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current number of elements stored in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Returns `true` if the set contains no elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Returns `true` if the set contains a value equal to `value`.
    #[must_use]
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.set.contains(value)
    }

    /// Attempts to insert `value` without evicting existing elements.
    ///
    /// - Returns `Ok(true)` if `value` was newly inserted.
    /// - Returns `Ok(false)` if an equal value was already present (even when at capacity).
    /// - Returns `Err(value)` if the set is at capacity and `value` was not present.
    pub fn try_insert(&mut self, value: T) -> Result<bool, T> {
        if self.set.contains(&value) {
            return Ok(false);
        }
        if self.set.len() >= self.capacity {
            return Err(value);
        }
        self.order.push_back(value.clone());
        self.set.insert(value);
        Ok(true)
    }

    /// Inserts `value`, evicting and returning the oldest entry in FIFO order if the set is full.
    ///
    /// If `value` is already present, the set and insertion order remain unchanged and `None` is
    /// returned.
    pub fn insert_evicting(&mut self, value: T) -> Option<T> {
        if self.set.contains(&value) {
            return None;
        }
        let evicted = if self.set.len() >= self.capacity {
            self.order.pop_front().inspect(|oldest| {
                self.set.remove(oldest);
            })
        } else {
            None
        };
        self.order.push_back(value.clone());
        self.set.insert(value);
        evicted
    }

    /// Removes `value` from the set, returning `true` if it was present.
    ///
    /// Runs in `O(capacity)` time to maintain exact FIFO eviction order.
    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        if self.set.remove(value) {
            if let Some(pos) = self.order.iter().position(|item| item.borrow() == value) {
                self.order.remove(pos);
            }
            true
        } else {
            false
        }
    }

    /// Removes all elements from the set while preserving its configured capacity.
    pub fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

/// An ordered map with a hard upper bound on cardinality and deterministic FIFO eviction.
///
/// Backed by a [`BTreeMap`] for `O(log n)` key lookups without hash-flooding exposure,
/// paired with a [`VecDeque`] tracking insertion order so [`Self::insert_evicting`] evicts
/// the oldest entry deterministically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedMap<K: Ord + Clone, V> {
    map: BTreeMap<K, V>,
    order: VecDeque<K>,
    capacity: usize,
}

impl<K: Ord + Clone, V> BoundedMap<K, V> {
    /// Creates a new empty `BoundedMap` with the given maximum capacity.
    ///
    /// A requested capacity of `0` is clamped to `1` so the invariant `capacity >= 1` always holds.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Returns the maximum number of entries this map can hold (`>= 1`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current number of entries stored in the map.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if the map contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns `true` if the map contains an entry for `key`.
    #[must_use]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.map.contains_key(key)
    }

    /// Returns a shared reference to the value corresponding to `key`.
    #[must_use]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.map.get(key)
    }

    /// Returns a mutable reference to the value corresponding to `key`.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.map.get_mut(key)
    }

    /// Inserts `(key, value)`, evicting and returning the oldest `(K, V)` entry in FIFO order
    /// if the map is at capacity and `key` is not already present.
    ///
    /// If `key` is already present, its value is updated in place without changing insertion order
    /// and `None` is returned.
    pub fn insert_evicting(&mut self, key: K, value: V) -> Option<(K, V)> {
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = value;
            return None;
        }
        let evicted = if self.map.len() >= self.capacity {
            self.order
                .pop_front()
                .and_then(|oldest| self.map.remove(&oldest).map(|v| (oldest, v)))
        } else {
            None
        };
        self.order.push_back(key.clone());
        self.map.insert(key, value);
        evicted
    }

    /// Removes `key` from the map, returning its value if present.
    ///
    /// Runs in `O(capacity)` time to maintain exact FIFO eviction order.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let removed = self.map.remove(key)?;
        if let Some(pos) = self.order.iter().position(|item| item.borrow() == key) {
            self.order.remove(pos);
        }
        Some(removed)
    }

    /// Removes all entries from the map while preserving its configured capacity.
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn test_bounded_vec_deque_min_capacity_clamped() {
        let mut q = BoundedVecDeque::new(0);
        assert_eq!(q.capacity(), 1);
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);

        assert!(q.push_back_or_drop(42));
        assert_eq!(q.len(), 1);
        assert!(!q.is_empty());
        assert!(!q.push_back_or_drop(99));
        assert_eq!(q.try_push_back(77), Err(77));
        assert_eq!(q.pop_front(), Some(42));
        assert_eq!(q.try_push_back(77), Ok(()));
        assert_eq!(q.pop_front(), Some(77));
        assert_eq!(q.pop_front(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn test_bounded_vec_deque_push_back_or_drop_and_evicting() {
        let mut q = BoundedVecDeque::new(2);
        assert_eq!(q.push_back_evicting_oldest(1), None);
        assert_eq!(q.push_back_evicting_oldest(2), None);
        assert_eq!(q.push_back_evicting_oldest(3), Some(1));
        assert_eq!(q.len(), 2);
        assert_eq!(q.iter().copied().collect::<Vec<_>>(), vec![2, 3]);

        let drained: Vec<_> = q.drain(..).collect();
        assert_eq!(drained, vec![2, 3]);
        assert!(q.is_empty());

        assert!(q.push_back_or_drop(10));
        q.clear();
        assert!(q.is_empty());
        assert_eq!(q.capacity(), 2);
    }

    #[test]
    fn test_bounded_set_min_capacity_and_try_insert() {
        let mut s = BoundedSet::new(0);
        assert_eq!(s.capacity(), 1);
        assert!(s.is_empty());

        assert_eq!(s.try_insert("alpha".to_string()), Ok(true));
        assert_eq!(s.try_insert("alpha".to_string()), Ok(false));
        assert_eq!(s.try_insert("beta".to_string()), Err("beta".to_string()));
        assert!(s.contains("alpha"));
        assert!(!s.contains("beta"));
        assert!(s.remove("alpha"));
        assert!(!s.remove("alpha"));
        assert!(s.is_empty());
    }

    #[test]
    fn test_bounded_set_insert_evicting_fifo_and_duplicates() {
        let mut s = BoundedSet::new(3);
        assert_eq!(s.insert_evicting(10), None);
        assert_eq!(s.insert_evicting(20), None);
        assert_eq!(s.insert_evicting(30), None);

        // Duplicate while full must not evict anything or grow order queue.
        assert_eq!(s.insert_evicting(20), None);
        assert_eq!(s.len(), 3);
        assert_eq!(s.order.len(), 3);

        // Evicts 10 (oldest).
        assert_eq!(s.insert_evicting(40), Some(10));
        assert!(!s.contains(&10));
        assert!(s.contains(&40));

        // Removing 20 ensures 30 is next to be evicted.
        assert!(s.remove(&20));
        assert_eq!(s.insert_evicting(50), None);
        assert_eq!(s.insert_evicting(60), Some(30));
        assert_eq!(s.len(), 3);
        assert_eq!(s.set.len(), s.order.len());

        s.clear();
        assert!(s.is_empty());
        assert_eq!(s.order.len(), 0);
        assert_eq!(s.capacity(), 3);
    }

    #[test]
    fn test_bounded_map_fifo_eviction_and_updates() {
        let mut m = BoundedMap::new(0);
        assert_eq!(m.capacity(), 1);
        assert!(m.is_empty());
        assert_eq!(m.insert_evicting(1u64, "a"), None);
        assert_eq!(m.insert_evicting(2u64, "b"), Some((1, "a")));
        assert_eq!(m.get(&2), Some(&"b"));

        let mut m2 = BoundedMap::new(3);
        assert_eq!(m2.insert_evicting(10, 100), None);
        assert_eq!(m2.insert_evicting(20, 200), None);
        assert_eq!(m2.insert_evicting(30, 300), None);

        // Updating an existing key must not evict or grow order deque.
        assert_eq!(m2.insert_evicting(20, 250), None);
        assert_eq!(m2.len(), 3);
        assert_eq!(m2.order.len(), 3);
        assert_eq!(m2.get(&20), Some(&250));

        // Mutating in place via get_mut.
        if let Some(v) = m2.get_mut(&20) {
            *v = 275;
        }
        assert_eq!(m2.get(&20), Some(&275));

        // Evicts 10 (oldest).
        assert_eq!(m2.insert_evicting(40, 400), Some((10, 100)));
        assert!(!m2.contains_key(&10));
        assert_eq!(m2.get(&40), Some(&400));

        // Removing 20 makes 30 next to evict.
        assert_eq!(m2.remove(&20), Some(275));
        assert_eq!(m2.insert_evicting(50, 500), None);
        assert_eq!(m2.insert_evicting(60, 600), Some((30, 300)));
        assert_eq!(m2.len(), 3);
        assert_eq!(m2.map.len(), m2.order.len());

        m2.clear();
        assert!(m2.is_empty());
        assert_eq!(m2.order.len(), 0);
        assert_eq!(m2.capacity(), 3);
    }

    #[test]
    fn test_bounded_vec_deque_front_get_remove() {
        let mut q = BoundedVecDeque::new(4);
        assert_eq!(q.front(), None);
        assert!(q.push_back_or_drop(10));
        assert!(q.push_back_or_drop(20));
        assert!(q.push_back_or_drop(30));
        assert_eq!(q.front(), Some(&10));
        assert_eq!(q.get(1), Some(&20));
        assert_eq!(q.get(3), None);
        assert_eq!(q.remove(1), Some(20));
        assert_eq!(q.remove(5), None);
        assert_eq!(q.iter().copied().collect::<Vec<_>>(), vec![10, 30]);
    }
}
