//! Session representations for sending and receiving LTP blocks (RFC 5326 §8).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::num::NonZeroU64;

use bytes::Bytes;

use crate::bounded::BoundedSet;

use crate::range::RangeSet;
use crate::segment::ReportSegment;
use crate::types::{CancelReason, EngineId, SessionId};

fn copy_deque_to_slice(dq: &VecDeque<u8>, dst: &mut [u8]) {
    let (front, back) = dq.as_slices();
    if let Some(first) = dst.get_mut(..front.len()) {
        first.copy_from_slice(front);
    }
    if let Some(end) = front.len().checked_add(back.len())
        && let Some(second) = dst.get_mut(front.len()..end)
    {
        second.copy_from_slice(back);
    }
}

fn overwrite_deque_range(dq: &mut VecDeque<u8>, rel_start: usize, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    let (front, back) = dq.as_mut_slices();
    let front_len = front.len();
    if rel_start < front_len {
        let first_len = (front_len - rel_start).min(src.len());
        if let Some(first_end) = rel_start.checked_add(first_len)
            && let Some(dst) = front.get_mut(rel_start..first_end)
            && let Some(part) = src.get(..first_len)
        {
            dst.copy_from_slice(part);
        }
        if let Some(rest) = src.get(first_len..)
            && !rest.is_empty()
            && let Some(dst) = back.get_mut(..rest.len())
        {
            dst.copy_from_slice(rest);
        }
    } else {
        let back_start = rel_start - front_len;
        if let Some(back_end) = back_start.checked_add(src.len())
            && let Some(dst) = back.get_mut(back_start..back_end)
        {
            dst.copy_from_slice(src);
        }
    }
}

/// A recorded checkpoint issued by the block sender.
#[derive(Debug, Clone)]
pub struct CheckpointRecord {
    /// Checkpoint serial number.
    pub serial: NonZeroU64,
    /// Report serial echoed by this checkpoint.
    pub report_serial: u64,
    /// Block offset of the checkpoint segment data.
    pub offset: u64,
    /// Payload length of the checkpoint segment data.
    pub length: u64,
    /// End of red part indicator.
    pub is_eorp: bool,
    /// End of block indicator.
    pub is_eob: bool,
    /// Number of times this checkpoint has been transmitted.
    pub retries: u32,
    /// Monotonic timestamp in microseconds when this checkpoint was initially transmitted.
    pub transmitted_at: u64,
}

/// Sender-side session tracking a transmitted block (RFC 5326 §8.1).
#[derive(Debug)]
pub struct SendSession {
    /// Session identifier.
    pub id: SessionId,
    /// Destination peer engine ID.
    pub peer: EngineId,
    /// Destination client service ID.
    pub client_service: u64,
    /// Retained block data until red part is fully acknowledged.
    pub block: Bytes,
    /// Length of the reliable (red) part in octets.
    pub red_len: u64,
    /// Most recently issued checkpoint serial.
    pub last_cp_serial: u64,
    /// Issued checkpoints awaiting report, keyed by checkpoint serial.
    pub checkpoints: BTreeMap<u64, CheckpointRecord>,
    /// Cumulative union of all received report claims.
    pub claims_received: RangeSet,
    /// Bounded set of report serials already processed for deduplication.
    pub report_serials_seen: BoundedSet<u64>,
    /// True once the EOB segment has been queued/emitted.
    pub eob_sent: bool,
    /// Monotonic timestamp of last session activity in microseconds.
    pub last_activity: u64,
    /// Cancellation reason if this session is currently cancelling.
    pub cancel_reason: Option<CancelReason>,
    /// Number of cancellation segments transmitted.
    pub cancel_retries: u32,
    /// Number of retransmission cycles initiated upon receiving reports.
    pub rxmt_cycles: u32,
}

impl SendSession {
    /// Creates a new sender session.
    #[must_use]
    pub fn new(
        id: SessionId,
        peer: EngineId,
        client_service: u64,
        block: Bytes,
        red_len: u64,
        initial_cp_serial: u64,
        now: u64,
    ) -> Self {
        Self {
            id,
            peer,
            client_service,
            block,
            red_len,
            last_cp_serial: initial_cp_serial,
            checkpoints: BTreeMap::new(),
            claims_received: RangeSet::new(),
            report_serials_seen: BoundedSet::new(256),
            eob_sent: false,
            last_activity: now,
            cancel_reason: None,
            cancel_retries: 0,
            rxmt_cycles: 0,
        }
    }

    /// Configures the maximum number of distinct report serials tracked by this session.
    #[must_use]
    pub fn with_max_report_serials_seen(mut self, max_report_serials_seen: usize) -> Self {
        self.report_serials_seen = BoundedSet::new(max_report_serials_seen);
        self
    }

    /// Returns true if the red part has been fully claimed and all block segments emitted.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.eob_sent && self.claims_received.covers(&(0..self.red_len))
    }
}

/// An issued report segment recorded by the receiver awaiting acknowledgment (RA).
#[derive(Debug, Clone)]
pub struct ReportRecord {
    /// Exact report segment body for byte-identical retransmission.
    pub report: ReportSegment,
    /// Number of times this report has been transmitted.
    pub retries: u32,
    /// True once an RA has acknowledged this report (note: [`crate::engine::Engine`] removes
    /// acknowledged entries from `RecvSession::reports` immediately upon `ReportAck`).
    pub acked: bool,
    /// Monotonic timestamp in microseconds when this report was initially transmitted.
    pub transmitted_at: u64,
}

/// Receiver-side session tracking an incoming block (RFC 5326 §8.2).
#[derive(Debug)]
pub struct RecvSession {
    /// Session identifier.
    pub id: SessionId,
    /// Sender peer engine ID.
    pub peer: EngineId,
    /// Destination client service ID.
    pub client_service: u64,
    /// Reassembly buffer for the reliable (red) part.
    pub red_buf: Vec<u8>,
    /// Received red extents.
    pub red_received: RangeSet,
    /// Red-part total length (known when EORP arrives).
    pub red_part_len: Option<u64>,
    /// Total block length (known when EOB arrives).
    pub block_len: Option<u64>,
    /// True if the red part ends the block.
    pub red_ends_block: bool,
    /// True once any red-part data segment (including 0-length red segments) has been accepted.
    pub has_red: bool,
    /// Most recently issued report serial number.
    pub last_report_serial: u64,
    /// Issued reports keyed by report serial number.
    pub reports: BTreeMap<u64, ReportRecord>,
    /// Checkpoint serials answered -> report serials issued.
    pub cp_serials_answered: BTreeMap<u64, Vec<u64>>,
    /// Union of claims acknowledged by RA.
    pub reported_coverage: RangeSet,
    /// True once the complete red part has been delivered as a notice.
    pub red_delivered: bool,
    /// Monotonic timestamp of last session activity in microseconds.
    pub last_activity: u64,
    /// Disjoint out-of-order red runs stored as double-ended growable buffers for `O(B log B)`
    /// worst-case small-to-large coalescing across arbitrary arrival orders.
    pub sparse_red: BTreeMap<u64, VecDeque<u8>>,
    /// Total received bytes in sparse buffer to prevent memory exhaustion.
    pub total_received_bytes: usize,
    /// Minimum received green data offset for Miscolored detection (RFC 5326 §6.21).
    pub min_green_offset: Option<u64>,
    /// Maximum end offset of received red data.
    pub max_red_end: u64,
    /// Maximum end offset of received green data.
    pub max_green_end: u64,
    /// Cancellation reason if this session is currently cancelling.
    pub cancel_reason: Option<CancelReason>,
    /// Number of cancellation segments transmitted.
    pub cancel_retries: u32,
}

impl RecvSession {
    /// Creates a new receiver session.
    #[must_use]
    pub fn new(
        id: SessionId,
        peer: EngineId,
        client_service: u64,
        initial_rs_serial: u64,
        now: u64,
    ) -> Self {
        Self {
            id,
            peer,
            client_service,
            red_buf: Vec::new(),
            red_received: RangeSet::new(),
            red_part_len: None,
            block_len: None,
            red_ends_block: false,
            has_red: false,
            last_report_serial: initial_rs_serial,
            reports: BTreeMap::new(),
            cp_serials_answered: BTreeMap::new(),
            reported_coverage: RangeSet::new(),
            red_delivered: false,
            last_activity: now,
            sparse_red: BTreeMap::new(),
            total_received_bytes: 0,
            min_green_offset: None,
            max_red_end: 0,
            max_green_end: 0,
            cancel_reason: None,
            cancel_retries: 0,
        }
    }

    /// Returns `true` if this receive session has only observed green data so far
    /// (no red data, no EORP, no checkpoints/reports).
    #[must_use]
    pub fn is_pure_green(&self) -> bool {
        !self.has_red
            && self.red_part_len.is_none()
            && self.max_red_end == 0
            && self.reports.is_empty()
            && self.cp_serials_answered.is_empty()
    }

    /// Returns the number of currently unacknowledged reports tracked by this session.
    ///
    /// Note: [`crate::engine::Engine`] removes acknowledged reports from `reports` on `ReportAck`,
    /// while this method also filters `!rec.acked` defensively.
    #[must_use]
    pub fn unacked_report_count(&self) -> usize {
        self.reports.values().filter(|rec| !rec.acked).count()
    }

    /// Returns the total number of red payload bytes currently buffered in this session
    /// (contiguous reassembly buffer plus out-of-order sparse chunks).
    #[must_use]
    pub fn buffered_red_bytes(&self) -> usize {
        self.red_buf.len().saturating_add(self.total_received_bytes)
    }

    /// Clears all buffered red data (contiguous and sparse), releasing heap capacity,
    /// and returns the number of freed bytes.
    pub fn clear_red_buffers(&mut self) -> usize {
        let freed = self.buffered_red_bytes();
        self.red_buf = Vec::new();
        self.sparse_red.clear();
        self.total_received_bytes = 0;
        freed
    }

    /// Stores a red data segment into the reassembly buffer with sparse out-of-order storage.
    pub fn insert_red(&mut self, offset: u64, data: &[u8], max_block_size: u64) -> bool {
        self.insert_red_with_limits(offset, data, max_block_size, usize::MAX, usize::MAX)
    }

    /// Stores a red data segment into the reassembly buffer while enforcing both `max_block_size`
    /// and a per-call additional byte budget (`max_additional_bytes`) for global memory caps.
    pub fn insert_red_with_budget(
        &mut self,
        offset: u64,
        data: &[u8],
        max_block_size: u64,
        max_additional_bytes: usize,
    ) -> bool {
        self.insert_red_with_limits(
            offset,
            data,
            max_block_size,
            max_additional_bytes,
            usize::MAX,
        )
    }

    /// Stores a red data segment into the reassembly buffer while enforcing `max_block_size`,
    /// a per-call additional byte budget (`max_additional_bytes`), and a hard cap on the number
    /// of disjoint out-of-order fragments in `sparse_red` (`max_sparse_fragments`).
    pub fn insert_red_with_limits(
        &mut self,
        offset: u64,
        data: &[u8],
        max_block_size: u64,
        max_additional_bytes: usize,
        max_sparse_fragments: usize,
    ) -> bool {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return false;
        };
        if end > max_block_size {
            return false;
        }
        if data.is_empty() {
            self.max_red_end = self.max_red_end.max(end);
            return true;
        }
        if self.red_received.covers(&(offset..end)) {
            return true;
        }

        let Ok(start_idx) = usize::try_from(offset) else {
            return false;
        };
        let Ok(end_idx) = usize::try_from(end) else {
            return false;
        };

        if start_idx <= self.red_buf.len() {
            // Compute exact net byte increase after draining any newly adjacent sparse chunks.
            let mut new_red_len = self.red_buf.len().max(end_idx);
            let mut drained_sparse = 0usize;
            for (&sp_offset, sp_bytes) in &self.sparse_red {
                let Ok(sp_start) = usize::try_from(sp_offset) else {
                    break;
                };
                if sp_start <= new_red_len {
                    drained_sparse = drained_sparse.saturating_add(sp_bytes.len());
                    new_red_len = new_red_len.max(sp_start.saturating_add(sp_bytes.len()));
                } else {
                    break;
                }
            }
            let old_buffered = self.buffered_red_bytes();
            let new_buffered = new_red_len
                .saturating_add(self.total_received_bytes.saturating_sub(drained_sparse));
            if new_buffered.saturating_sub(old_buffered) > max_additional_bytes {
                return false;
            }

            self.max_red_end = self.max_red_end.max(end);

            // Contiguous or partially overlapping with existing buffer
            if end_idx > self.red_buf.len() {
                self.red_buf.resize(end_idx, 0);
            }

            // Connect any sparse segments that are now adjacent to red_buf before writing new slice
            while let Some((&sp_offset, _)) = self.sparse_red.first_key_value() {
                let Ok(sp_start) = usize::try_from(sp_offset) else {
                    break;
                };
                if sp_start <= self.red_buf.len() {
                    let Some((_, sp_bytes)) = self.sparse_red.pop_first() else {
                        break;
                    };
                    self.total_received_bytes =
                        self.total_received_bytes.saturating_sub(sp_bytes.len());
                    let Some(sp_end) = sp_start.checked_add(sp_bytes.len()) else {
                        break;
                    };
                    if sp_end > self.red_buf.len() {
                        self.red_buf.resize(sp_end, 0);
                    }
                    if let Some(dst) = self.red_buf.get_mut(sp_start..sp_end) {
                        copy_deque_to_slice(&sp_bytes, dst);
                    }
                } else {
                    break;
                }
            }

            let Some(dst) = self.red_buf.get_mut(start_idx..end_idx) else {
                return false;
            };
            dst.copy_from_slice(data);
            self.red_received.insert(offset..end);
        } else {
            // Out of order gap: coalesce with overlapping/adjacent sparse entries via
            // small-to-large VecDeque merging so sparse_red stays disjoint, total_received_bytes
            // stays exact, and worst-case copy work is O(B log B) across any arrival order.
            let mut merged_start = offset;
            let mut merged_end = end;
            let mut overlapping_keys = Vec::new();
            let mut existing_bytes = 0usize;

            if let Some((&prev_k, prev_v)) = self.sparse_red.range(..offset).next_back() {
                let prev_end = prev_k.saturating_add(prev_v.len() as u64);
                if prev_end >= offset {
                    merged_start = merged_start.min(prev_k);
                    merged_end = merged_end.max(prev_end);
                    overlapping_keys.push(prev_k);
                    existing_bytes = existing_bytes.saturating_add(prev_v.len());
                }
            }
            for (&k, v) in self.sparse_red.range(offset..=end) {
                let v_end = k.saturating_add(v.len() as u64);
                merged_end = merged_end.max(v_end);
                overlapping_keys.push(k);
                existing_bytes = existing_bytes.saturating_add(v.len());
            }

            // Cap disjoint fragment count to prevent metadata memory amplification (~100x per 1-byte chunk).
            if overlapping_keys.is_empty() && self.sparse_red.len() >= max_sparse_fragments.max(1) {
                return false;
            }

            let Ok(merged_start_idx) = usize::try_from(merged_start) else {
                return false;
            };
            let Ok(merged_end_idx) = usize::try_from(merged_end) else {
                return false;
            };
            let Some(merged_len) = merged_end_idx.checked_sub(merged_start_idx) else {
                return false;
            };
            let new_bytes = merged_len.saturating_sub(existing_bytes);
            if new_bytes > max_additional_bytes
                || usize::try_from(max_block_size)
                    .is_ok_and(|cap| self.total_received_bytes.saturating_add(new_bytes) > cap)
            {
                return false;
            }

            self.max_red_end = self.max_red_end.max(end);

            let new_chunk = if overlapping_keys.is_empty() {
                let mut dq = VecDeque::with_capacity(data.len());
                dq.extend(data);
                dq
            } else {
                let mut chunks: Vec<(u64, VecDeque<u8>)> =
                    Vec::with_capacity(overlapping_keys.len());
                for key in overlapping_keys {
                    if let Some(old) = self.sparse_red.remove(&key) {
                        self.total_received_bytes =
                            self.total_received_bytes.saturating_sub(old.len());
                        chunks.push((key, old));
                    }
                }

                // Small-to-large merge: reuse the largest existing VecDeque in place so
                // ascending appends, descending prepends, and arbitrary bridges stay O(B log B).
                let pivot_idx = chunks
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, (_, dq))| dq.len())
                    .map_or(0, |(idx, _)| idx);

                let (pivot_start, mut base) = if pivot_idx < chunks.len() {
                    chunks.swap_remove(pivot_idx)
                } else {
                    (merged_start, VecDeque::new())
                };

                let pivot_end = pivot_start.saturating_add(base.len() as u64);
                let left_pad = pivot_start
                    .checked_sub(merged_start)
                    .and_then(|d| usize::try_from(d).ok())
                    .unwrap_or(0);
                let right_pad = merged_end
                    .checked_sub(pivot_end)
                    .and_then(|d| usize::try_from(d).ok())
                    .unwrap_or(0);

                base.reserve(left_pad.saturating_add(right_pad));
                for _ in 0..left_pad {
                    base.push_front(0);
                }
                if right_pad > 0 {
                    let target_len = base.len().saturating_add(right_pad);
                    base.resize(target_len, 0);
                }

                for (key, other) in chunks {
                    if let Some(rel) = key
                        .checked_sub(merged_start)
                        .and_then(|d| usize::try_from(d).ok())
                    {
                        let (s1, s2) = other.as_slices();
                        overwrite_deque_range(&mut base, rel, s1);
                        if !s2.is_empty()
                            && let Some(rel2) = rel.checked_add(s1.len())
                        {
                            overwrite_deque_range(&mut base, rel2, s2);
                        }
                    }
                }

                if let Some(rel_new) = offset
                    .checked_sub(merged_start)
                    .and_then(|d| usize::try_from(d).ok())
                {
                    overwrite_deque_range(&mut base, rel_new, data);
                }
                base
            };

            self.total_received_bytes = self.total_received_bytes.saturating_add(new_chunk.len());
            self.sparse_red.insert(merged_start, new_chunk);
            self.red_received.insert(offset..end);
        }
        true
    }

    /// Returns true if the complete red part has been received.
    #[must_use]
    pub fn is_red_complete(&self) -> bool {
        if let Some(len) = self.red_part_len {
            self.red_received.covers(&(0..len))
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_red_overlapping_out_of_order_does_not_leak_accounting() {
        let mut sess = RecvSession::new(
            SessionId {
                originator: EngineId(1),
                number: 1,
            },
            EngineId(1),
            1,
            0,
            0,
        );

        // First out-of-order slice [10..20)
        assert!(sess.insert_red(10, b"0123456789", 64));
        assert_eq!(sess.total_received_bytes, 10);
        assert_eq!(sess.sparse_red.len(), 1);

        // Overlapping extension at same offset [10..25)
        assert!(sess.insert_red(10, b"0123456789abcde", 64));
        assert_eq!(sess.total_received_bytes, 15);
        assert_eq!(sess.sparse_red.len(), 1);

        // Overlapping later slice [22..30) coalesces into single disjoint chunk [10..30)
        assert!(sess.insert_red(22, b"cdefghij", 64));
        assert_eq!(sess.total_received_bytes, 20);
        assert_eq!(sess.sparse_red.len(), 1);

        // Another disjoint slice [40..50)
        assert!(sess.insert_red(40, b"KLMNOPQRST", 64));
        assert_eq!(sess.total_received_bytes, 30);
        assert_eq!(sess.sparse_red.len(), 2);

        // Bridge [25..40) connects [10..30) and [40..50)
        assert!(sess.insert_red(25, b"fghij0123456789", 64));
        assert_eq!(sess.total_received_bytes, 40);
        assert_eq!(sess.sparse_red.len(), 1);

        // Fill leading gap [0..10) -> drains entire sparse_red into red_buf
        assert!(sess.insert_red(0, b"ABCDEFGHIJ", 64));
        assert_eq!(sess.total_received_bytes, 0);
        assert!(sess.sparse_red.is_empty());
        assert_eq!(
            &sess.red_buf[..50],
            b"ABCDEFGHIJ0123456789abcdefghij0123456789KLMNOPQRST"
        );
    }

    #[test]
    fn sparse_red_fragment_cap_blocks_amplification_but_allows_coalescing() {
        let mut sess = RecvSession::new(
            SessionId {
                originator: EngineId(1),
                number: 2,
            },
            EngineId(1),
            1,
            0,
            0,
        );

        // Insert 4 disjoint 1-byte fragments at offsets 10, 12, 14, 16 (cap = 4)
        assert!(sess.insert_red_with_limits(10, b"a", 1024, 1024, 4));
        assert!(sess.insert_red_with_limits(12, b"b", 1024, 1024, 4));
        assert!(sess.insert_red_with_limits(14, b"c", 1024, 1024, 4));
        assert!(sess.insert_red_with_limits(16, b"d", 1024, 1024, 4));
        assert_eq!(sess.sparse_red.len(), 4);

        // 5th disjoint fragment must be rejected
        assert!(!sess.insert_red_with_limits(18, b"e", 1024, 1024, 4));
        assert_eq!(sess.sparse_red.len(), 4);

        // Bridging fragment [11..12) coalesces [10..11) and [12..13) -> allowed and shrinks len to 3
        assert!(sess.insert_red_with_limits(11, b"X", 1024, 1024, 4));
        assert_eq!(sess.sparse_red.len(), 3);

        // Overflow offset returns false cleanly without panicking
        assert!(!sess.insert_red_with_limits(u64::MAX, b"z", u64::MAX, 1024, 4));
    }

    #[test]
    fn clear_red_buffers_releases_heap_capacity() {
        let mut sess = RecvSession::new(
            SessionId {
                originator: EngineId(1),
                number: 3,
            },
            EngineId(1),
            1,
            0,
            0,
        );
        let payload = alloc::vec![0xABu8; 64 * 1024];
        assert!(sess.insert_red(0, &payload, 128 * 1024));
        assert!(sess.red_buf.capacity() >= 64 * 1024);

        let freed = sess.clear_red_buffers();
        assert_eq!(freed, 64 * 1024);
        assert_eq!(sess.red_buf.len(), 0);
        assert_eq!(
            sess.red_buf.capacity(),
            0,
            "clear_red_buffers must deallocate red_buf backing capacity"
        );
        assert_eq!(sess.buffered_red_bytes(), 0);
    }

    #[test]
    fn sparse_red_large_ooo_ascending_descending_and_bridging_linear_and_exact() {
        const COUNT: usize = 20_000;
        const CHUNK: usize = 16;
        let total = 1 + COUNT * CHUNK;
        let expected: Vec<u8> = (0..total)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();

        // 1) Ascending out-of-order with byte 0 omitted until the end
        let mut asc = RecvSession::new(
            SessionId {
                originator: EngineId(1),
                number: 10,
            },
            EngineId(1),
            1,
            0,
            0,
        );
        for i in 0..COUNT {
            let off = 1 + i * CHUNK;
            assert!(asc.insert_red(off as u64, &expected[off..off + CHUNK], total as u64));
        }
        assert_eq!(asc.sparse_red.len(), 1);
        assert_eq!(asc.total_received_bytes, COUNT * CHUNK);
        assert!(asc.insert_red(0, &expected[0..1], total as u64));
        assert!(asc.sparse_red.is_empty());
        assert_eq!(asc.total_received_bytes, 0);
        assert_eq!(asc.red_buf, expected);

        // 2) Descending out-of-order with byte 0 omitted until the end
        let mut desc = RecvSession::new(
            SessionId {
                originator: EngineId(1),
                number: 11,
            },
            EngineId(1),
            1,
            0,
            0,
        );
        for i in (0..COUNT).rev() {
            let off = 1 + i * CHUNK;
            assert!(desc.insert_red(off as u64, &expected[off..off + CHUNK], total as u64));
        }
        assert_eq!(desc.sparse_red.len(), 1);
        assert_eq!(desc.total_received_bytes, COUNT * CHUNK);
        assert!(desc.insert_red(0, &expected[0..1], total as u64));
        assert!(desc.sparse_red.is_empty());
        assert_eq!(desc.total_received_bytes, 0);
        assert_eq!(desc.red_buf, expected);

        // 3) Alternating even chunks then odd bridging chunks
        const BRIDGE_COUNT: usize = 1_000;
        let bridge_total = 1 + BRIDGE_COUNT * CHUNK;
        let mut bridge = RecvSession::new(
            SessionId {
                originator: EngineId(1),
                number: 12,
            },
            EngineId(1),
            1,
            0,
            0,
        );
        for i in (0..BRIDGE_COUNT).step_by(2) {
            let off = 1 + i * CHUNK;
            assert!(bridge.insert_red(
                off as u64,
                &expected[off..off + CHUNK],
                bridge_total as u64
            ));
        }
        assert_eq!(bridge.sparse_red.len(), BRIDGE_COUNT / 2);
        for i in (1..BRIDGE_COUNT).step_by(2) {
            let off = 1 + i * CHUNK;
            assert!(bridge.insert_red(
                off as u64,
                &expected[off..off + CHUNK],
                bridge_total as u64
            ));
        }
        assert_eq!(bridge.sparse_red.len(), 1);
        assert_eq!(bridge.total_received_bytes, BRIDGE_COUNT * CHUNK);
        assert!(bridge.insert_red(0, &expected[0..1], bridge_total as u64));
        assert!(bridge.sparse_red.is_empty());
        assert_eq!(bridge.red_buf, expected[..bridge_total]);
    }
}
