//! Memory-bounded `#![no_std]` collection primitives for DoS-resilient LTP state.
//!
//! All collections enforce a minimum capacity of `1` (clamping `0` to `1` without panicking) and
//! allocate lazily so configuring a generous upper bound does not pre-allocate large buffers.

use alloc::collections::{BTreeSet, VecDeque};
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
        if self.inner.len() >= self.capacity {
            return false;
        }
        self.inner.push_back(item);
        true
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
        assert_eq!(q.pop_front(), Some(42));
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
}
