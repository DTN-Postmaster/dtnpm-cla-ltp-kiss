//! Sorted, coalesced, non-overlapping half-open `u64` ranges.
//!
//! Tracks received byte extents for the receiver and cumulative acknowledged claims
//! for the sender (RFC 5326 §6.12, §6.13) with `O(log N)` worst-case insertion and
//! lookup across arbitrary arrival orders.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Range;

/// A set of `u64` values stored as sorted, non-overlapping, non-adjacent half-open ranges.
///
/// Backed by a [`BTreeMap`] mapping `start -> end` so out-of-order and descending insertions
/// stay `O(log N)` amortized instead of degrading to `O(N²)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet {
    runs: BTreeMap<u64, u64>,
}

impl RangeSet {
    /// Creates an empty `RangeSet`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes all ranges from the set.
    pub fn clear(&mut self) {
        self.runs.clear();
    }

    /// Inserts a range into the set, coalescing adjacent and overlapping runs.
    ///
    /// Returns the number of newly covered values.
    pub fn insert(&mut self, r: Range<u64>) -> u64 {
        if r.start >= r.end {
            return 0;
        }

        // Fast path: empty set or strictly sequential/trailing arrival
        if let Some(mut last) = self.runs.last_entry() {
            let last_start = *last.key();
            let last_end = *last.get();
            if last_end == r.start {
                *last.get_mut() = r.end;
                return r.end - r.start;
            }
            if last_end < r.start {
                self.runs.insert(r.start, r.end);
                return r.end - r.start;
            }
            if last_start <= r.start && r.end <= last_end {
                return 0;
            }
        } else {
            self.runs.insert(r.start, r.end);
            return r.end - r.start;
        }

        let mut new_start = r.start;
        let mut new_end = r.end;
        let mut newly = r.end - r.start;
        let mut to_remove = Vec::new();

        // Check predecessor run strictly before `r.start` for overlap or adjacency.
        if let Some((&prev_s, &prev_e)) = self.runs.range(..r.start).next_back()
            && prev_e >= r.start
        {
            if prev_e >= r.end {
                return 0;
            }
            newly = newly.saturating_sub(overlap(&(prev_s..prev_e), &r));
            new_start = prev_s;
            new_end = new_end.max(prev_e);
            to_remove.push(prev_s);
        }

        // Scan all runs starting in `[r.start, r.end]` (including adjacent run starting at `r.end`).
        for (&s, &e) in self.runs.range(r.start..=r.end) {
            newly = newly.saturating_sub(overlap(&(s..e), &r));
            new_end = new_end.max(e);
            to_remove.push(s);
        }

        for key in to_remove {
            self.runs.remove(&key);
        }
        self.runs.insert(new_start, new_end);
        newly
    }

    /// Returns true if every point in `r` is contained in the set.
    #[must_use]
    pub fn covers(&self, r: &Range<u64>) -> bool {
        if r.start >= r.end {
            return true;
        }
        self.runs
            .range(..=r.start)
            .next_back()
            .is_some_and(|(_, &end)| end >= r.end)
    }

    /// Returns the total count of covered discrete values.
    #[must_use]
    pub fn covered_len(&self) -> u64 {
        self.runs.iter().fold(0u64, |acc, (&s, &e)| {
            acc.saturating_add(e.saturating_sub(s))
        })
    }

    /// Returns the number of disjoint runs.
    #[must_use]
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// Returns an iterator over all covered sub-ranges clipped to `scope`, in ascending order.
    ///
    /// Yields an empty iterator if `scope.start >= scope.end`.
    pub fn runs_within(&self, scope: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let start_bound = if scope.start >= scope.end {
            None
        } else if let Some((&prev_s, &prev_e)) = self.runs.range(..=scope.start).next_back()
            && prev_e > scope.start
        {
            Some(prev_s)
        } else {
            Some(scope.start)
        };
        start_bound
            .into_iter()
            .flat_map(move |lo| self.runs.range(lo..scope.end))
            .map(move |(&s, &e)| s.max(scope.start)..e.min(scope.end))
    }

    /// Returns an iterator over all gaps within `scope` in ascending order.
    pub fn gaps(&self, scope: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let (cursor, end, done) = if scope.start >= scope.end {
            (scope.start, scope.start, true)
        } else {
            (scope.start, scope.end, false)
        };
        GapIter {
            inner: self.runs_within(scope),
            cursor,
            end,
            done,
        }
    }
}

fn overlap(a: &Range<u64>, b: &Range<u64>) -> u64 {
    let start = a.start.max(b.start);
    let end = a.end.min(b.end);
    end.saturating_sub(start)
}

struct GapIter<I> {
    inner: I,
    cursor: u64,
    end: u64,
    done: bool,
}

impl<I> Iterator for GapIter<I>
where
    I: Iterator<Item = Range<u64>>,
{
    type Item = Range<u64>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        for run in self.inner.by_ref() {
            if run.start > self.cursor {
                let gap = self.cursor..run.start;
                self.cursor = run.end;
                return Some(gap);
            }
            self.cursor = run.end;
        }

        if self.cursor < self.end {
            self.done = true;
            Some(self.cursor..self.end)
        } else {
            self.done = true;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_coalesce() {
        let mut set = RangeSet::new();
        assert_eq!(set.insert(10..20), 10);
        assert_eq!(set.insert(20..30), 10); // Coalesces into 10..30
        assert_eq!(set.run_count(), 1);
        assert_eq!(set.covered_len(), 20);
        assert!(set.covers(&(15..25)));

        // Overlapping insert
        assert_eq!(set.insert(5..15), 5); // Coalesces into 5..30
        assert_eq!(set.run_count(), 1);
        assert_eq!(set.covered_len(), 25);

        // Bridge two disjoint ranges
        assert_eq!(set.insert(40..50), 10);
        assert_eq!(set.run_count(), 2);
        assert_eq!(set.insert(30..40), 10);
        assert_eq!(set.run_count(), 1);
        assert_eq!(set.covered_len(), 45);
        assert!(set.covers(&(5..50)));

        // Contained duplicate returns 0
        assert_eq!(set.insert(10..20), 0);
        assert_eq!(set.run_count(), 1);

        set.clear();
        assert_eq!(set.run_count(), 0);
        assert_eq!(set.covered_len(), 0);
    }

    #[test]
    fn gaps_iteration() {
        let mut set = RangeSet::new();
        set.insert(10..20);
        set.insert(30..40);
        assert_eq!(set.run_count(), 2);

        let gaps: Vec<_> = set.gaps(0..50).collect();
        assert_eq!(gaps, alloc::vec![0..10, 20..30, 40..50]);
    }

    #[test]
    fn runs_within_empty_and_inverted_scopes() {
        let mut set = RangeSet::new();
        set.insert(0..100);

        let inverted = Range { start: 50, end: 20 };
        assert_eq!(set.runs_within(50..50).collect::<Vec<_>>(), alloc::vec![]);
        assert_eq!(
            set.runs_within(inverted.clone()).collect::<Vec<_>>(),
            alloc::vec![]
        );
        assert_eq!(set.gaps(50..50).collect::<Vec<_>>(), alloc::vec![]);
        assert_eq!(set.gaps(inverted).collect::<Vec<_>>(), alloc::vec![]);
        assert_eq!(
            set.runs_within(20..80).collect::<Vec<_>>(),
            alloc::vec![20..80]
        );
        assert_eq!(set.runs_within(100..200).collect::<Vec<_>>(), alloc::vec![]);
    }

    #[test]
    fn descending_insert_remains_fast_and_exact() {
        let mut set = RangeSet::new();
        for i in (0..5_000u64).rev() {
            let start = i * 2;
            assert_eq!(set.insert(start..start + 1), 1);
        }
        assert_eq!(set.run_count(), 5_000);
        assert_eq!(set.covered_len(), 5_000);

        // Bridge all gaps in reverse order -> coalesces into single run
        for i in (0..5_000u64).rev() {
            let start = i * 2 + 1;
            assert_eq!(set.insert(start..start + 1), 1);
        }
        assert_eq!(set.run_count(), 1);
        assert!(set.covers(&(0..10_000)));
    }
}
