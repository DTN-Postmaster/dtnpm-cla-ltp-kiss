//! Sender-side transmission and reception-report handling for [`Engine`] (RFC 5326 §6.1–§6.13).

use alloc::vec::Vec;
use core::ops::Range;

use bytes::Bytes;

use super::session::{CheckpointRecord, SendSession};
use super::timer::TimerKey;
use super::{
    Engine, Error, Notice, Result, block_slice, encode_plain_segment, next_nonzero_serial,
    peer_timeout_deadline_with, red_cp_kind, update_peer_rtt_sample_with,
};
use crate::segment::{Checkpoint, DataSegKind, DataSegment, ReportSegment, SegmentBody};
use crate::types::{CancelReason, EngineId, SessionId};

fn build_gap_retransmissions(
    session: &mut SendSession,
    session_id: SessionId,
    gaps: &[Range<u64>],
    report_serial: u64,
    block_len: u64,
    mtu_u64: u64,
    now: u64,
) -> (Vec<(bool, Vec<u8>)>, Vec<u64>) {
    let mut gap_outputs = Vec::new();
    let mut cp_serials_to_arm = Vec::new();

    for (gap_idx, gap) in gaps.iter().enumerate() {
        let is_last_gap = gap_idx + 1 == gaps.len();
        let mut offset = gap.start;

        while offset < gap.end {
            let chunk_len = (gap.end - offset).min(mtu_u64);
            let end = offset.saturating_add(chunk_len);
            let is_final_chunk = is_last_gap && end == gap.end;
            let is_eorp = end == session.red_len;
            let is_eob = end == block_len;

            let (kind, cp_rec) = if is_final_chunk {
                let serial = next_nonzero_serial(&mut session.last_cp_serial);
                let cp = Checkpoint {
                    serial,
                    report_serial,
                };
                let kind = red_cp_kind(is_eorp, is_eob, cp);
                let record = CheckpointRecord {
                    serial,
                    report_serial,
                    offset,
                    length: chunk_len,
                    is_eorp,
                    is_eob,
                    retries: 0,
                    transmitted_at: now,
                };
                (kind, Some(record))
            } else {
                (DataSegKind::Red, None)
            };

            if let Some(slice) = block_slice(&session.block, offset, chunk_len) {
                let encoded = encode_plain_segment(
                    session_id,
                    SegmentBody::Data(DataSegment {
                        client_service: session.client_service,
                        offset,
                        kind,
                        data: slice,
                    }),
                );
                gap_outputs.push((cp_rec.is_some(), encoded));

                if let Some(record) = cp_rec {
                    let serial_u64 = record.serial.get();
                    session.checkpoints.insert(serial_u64, record);
                    cp_serials_to_arm.push(serial_u64);
                }
            }

            offset = end;
        }
    }

    (gap_outputs, cp_serials_to_arm)
}

fn build_recovery_checkpoint(
    session: &mut SendSession,
    session_id: SessionId,
    report_serial: u64,
    block_len: u64,
    now: u64,
) -> Option<(u64, Vec<u8>)> {
    let serial = next_nonzero_serial(&mut session.last_cp_serial);
    let cp_offset = session.red_len.saturating_sub(1);
    let cp_len = if session.red_len > 0 { 1 } else { 0 };
    let is_eob = session.red_len == block_len;
    let cp = Checkpoint {
        serial,
        report_serial,
    };
    let kind = red_cp_kind(true, is_eob, cp);
    let slice = block_slice(&session.block, cp_offset, cp_len)?;
    let encoded = encode_plain_segment(
        session_id,
        SegmentBody::Data(DataSegment {
            client_service: session.client_service,
            offset: cp_offset,
            kind,
            data: slice,
        }),
    );
    let serial_u64 = serial.get();
    session.checkpoints.insert(
        serial_u64,
        CheckpointRecord {
            serial,
            report_serial,
            offset: cp_offset,
            length: cp_len,
            is_eorp: true,
            is_eob,
            retries: 0,
            transmitted_at: now,
        },
    );
    Some((serial_u64, encoded))
}

impl Engine {
    /// Requests transmission of a client service data block (RFC 5326 §4.1).
    ///
    /// # Errors
    ///
    /// Returns [`Error::BlockTooLarge`] if `block.len() > max_block_size`,
    /// [`Error::InvalidRedLength`] if `red_len > block.len()`,
    /// [`Error::MaxSendSessionsReached`] if active red send sessions reached `max_send_sessions`,
    /// or [`Error::OutboundQueueFull`] if the outbound data queue cannot hold all
    /// segments for this block atomically without dropping checkpoints or EOB markers.
    pub fn request_transmission(
        &mut self,
        peer: EngineId,
        client_service: u64,
        block: Bytes,
        red_len: u64,
        now: u64,
    ) -> Result<SessionId> {
        let block_len = u64::try_from(block.len()).unwrap_or(u64::MAX);
        if block_len > self.config.max_block_size {
            return Err(Error::BlockTooLarge {
                block_len,
                max_block_size: self.config.max_block_size,
            });
        }
        if red_len > block_len {
            return Err(Error::InvalidRedLength { red_len, block_len });
        }
        let max_send = self.config.max_send_sessions.max(1);
        if red_len > 0 && self.send_sessions.len() >= max_send {
            return Err(Error::MaxSendSessionsReached {
                max_send_sessions: max_send,
            });
        }

        let mtu = self.config.max_segment_payload_len.max(1);
        let mtu_u64 = u64::try_from(mtu).unwrap_or(u64::MAX);
        let red_segs = if red_len > 0 {
            red_len.div_ceil(mtu_u64)
        } else {
            0
        };
        let green_len = block_len.saturating_sub(red_len);
        let green_segs = if green_len > 0 {
            green_len.div_ceil(mtu_u64)
        } else {
            0
        };
        let needed = usize::try_from(red_segs.saturating_add(green_segs)).unwrap_or(usize::MAX);
        let avail_data = self
            .max_data_outbound_segments()
            .saturating_sub(self.outbound_data.len());
        let avail_total = self
            .max_total_outbound_segments()
            .saturating_sub(self.outbound_len());
        let available = avail_data.min(avail_total);
        if needed > available {
            return Err(Error::OutboundQueueFull { needed, available });
        }

        let session_id = SessionId {
            originator: self.config.engine_id,
            number: self.next_session_number,
        };
        self.next_session_number = self.next_session_number.wrapping_add(1);
        if self.next_session_number == 0 {
            self.next_session_number = 1;
        }

        let mut session = SendSession::new(
            session_id,
            peer,
            client_service,
            block.clone(),
            red_len,
            0,
            now,
        )
        .with_max_report_serials_seen(self.config.max_report_serials_seen);

        let mut offset = 0u64;

        // 1. Segment Red part
        while offset < red_len {
            let chunk_len = (red_len - offset).min(mtu_u64);
            let end = offset.saturating_add(chunk_len);
            let Some(slice) = block_slice(&block, offset, chunk_len) else {
                break;
            };
            let is_last_red = end == red_len;

            let (kind, cp_rec) = if is_last_red {
                let serial = next_nonzero_serial(&mut session.last_cp_serial);
                let is_eob = end == block_len;
                let cp = Checkpoint {
                    serial,
                    report_serial: 0,
                };
                let kind = red_cp_kind(true, is_eob, cp);
                let record = CheckpointRecord {
                    serial,
                    report_serial: 0,
                    offset,
                    length: chunk_len,
                    is_eorp: true,
                    is_eob,
                    retries: 0,
                    transmitted_at: now,
                };
                (kind, Some(record))
            } else {
                (DataSegKind::Red, None)
            };

            let encoded = encode_plain_segment(
                session_id,
                SegmentBody::Data(DataSegment {
                    client_service,
                    offset,
                    kind,
                    data: slice,
                }),
            );
            let _ = self.push_outbound_data(peer, encoded);

            if let Some(record) = cp_rec {
                session.checkpoints.insert(record.serial.get(), record);
                let deadline = self.peer_timeout_deadline(peer, now);
                self.timer_table.set(
                    TimerKey::checkpoint(session_id, session.last_cp_serial),
                    deadline,
                );
            }

            offset = end;
        }

        // 2. Segment Green part (if any)
        while offset < block_len {
            let chunk_len = (block_len - offset).min(mtu_u64);
            let end = offset.saturating_add(chunk_len);
            let Some(slice) = block_slice(&block, offset, chunk_len) else {
                break;
            };
            let kind = if end == block_len {
                DataSegKind::GreenEob
            } else {
                DataSegKind::Green
            };

            let encoded = encode_plain_segment(
                session_id,
                SegmentBody::Data(DataSegment {
                    client_service,
                    offset,
                    kind,
                    data: slice,
                }),
            );
            let _ = self.push_outbound_data(peer, encoded);
            offset = end;
        }

        session.eob_sent = true;

        if session.is_complete() {
            self.push_notice(Notice::TransmissionSessionCompleted {
                session: session_id,
            });
        } else {
            self.arm_inactivity_timer(session_id, true, now);
            self.send_sessions.insert(session_id, session);
        }

        Ok(session_id)
    }

    pub(super) fn handle_incoming_report(
        &mut self,
        from: EngineId,
        session_id: SessionId,
        rs: ReportSegment,
        now: u64,
    ) {
        // Unconditional RA emission on priority control queue (RFC 5326 §6.13, DECISIONS D-6)
        let report_serial = rs.report_serial.get();
        let ra_encoded = encode_plain_segment(session_id, SegmentBody::ReportAck { report_serial });
        let _ = self.push_outbound_ctrl(from, ra_encoded);

        let Some(session) = self.send_sessions.get_mut(&session_id) else {
            return;
        };

        if session.cancel_reason.is_some() || rs.lower_bound >= session.red_len {
            return; // Cancel isolation / out-of-scope report
        }

        match session.report_serials_seen.try_insert(report_serial) {
            Ok(false) => return, // Deduplicate before disarming any active checkpoint timer
            Err(_) => {
                self.initiate_cancel_sender(session_id, CancelReason::RxmtCycExc, now);
                return;
            }
            Ok(true) => {}
        }

        // Disarm matching CP timer only after confirming this report serial is fresh
        self.timer_table
            .cancel(&TimerKey::checkpoint(session_id, rs.checkpoint_serial));

        session.last_activity = now;
        let session_peer = session.peer;

        if let Some(cp_rec) = session.checkpoints.remove(&rs.checkpoint_serial) {
            // Karn's algorithm: only sample RTT on checkpoints never retransmitted
            if cp_rec.retries == 0 && now >= cp_rec.transmitted_at {
                let sample_rtt = now.saturating_sub(cp_rec.transmitted_at);
                update_peer_rtt_sample_with(
                    &mut self.configured_peer_timings,
                    &mut self.learned_peer_timings,
                    &self.config,
                    session_peer,
                    sample_rtt,
                );
            }
        }

        let red_len = session.red_len;
        let block_len = u64::try_from(session.block.len()).unwrap_or(u64::MAX);
        let max_claim_runs = self.config.max_sparse_fragments_per_session.max(1);

        // Record claimed ranges safely clamped to red_len, enforcing bounded run count.
        for claim in &rs.claims {
            let start = rs.lower_bound.saturating_add(claim.offset);
            let end = start.saturating_add(claim.length);
            let clamped_start = start.min(red_len);
            let clamped_end = end.min(red_len);
            if clamped_start < clamped_end {
                session.claims_received.insert(clamped_start..clamped_end);
                if session.claims_received.run_count() > max_claim_runs {
                    self.initiate_cancel_sender(session_id, CancelReason::RxmtCycExc, now);
                    return;
                }
            }
        }

        // Clamp the report scope to [0, red_len] to prevent out-of-bounds indexing
        let scope_lower = rs.lower_bound.min(red_len);
        let scope_upper = rs.upper_bound.min(red_len);
        let gaps: Vec<_> = if scope_lower < scope_upper {
            session
                .claims_received
                .gaps(scope_lower..scope_upper)
                .collect()
        } else {
            Vec::new()
        };

        // RFC 5326 §6.22: Retransmission-Cycles Limit (mitigate infinite retransmission loops)
        let needs_rxmt = !gaps.is_empty()
            || (!session.claims_received.covers(&(0..session.red_len))
                && session.checkpoints.is_empty());
        if needs_rxmt {
            session.rxmt_cycles = session.rxmt_cycles.saturating_add(1);
            if session.rxmt_cycles > self.config.max_rxmt_cycles {
                self.initiate_cancel_sender(session_id, CancelReason::RxmtCycExc, now);
                return;
            }
        }

        let mtu_u64 = u64::try_from(self.config.max_segment_payload_len.max(1)).unwrap_or(u64::MAX);
        let cp_deadline = peer_timeout_deadline_with(
            &self.configured_peer_timings,
            &self.learned_peer_timings,
            &self.config,
            session_peer,
            now,
        );

        let (gap_outputs, mut cp_serials_to_arm) = build_gap_retransmissions(
            session,
            session_id,
            &gaps,
            report_serial,
            block_len,
            mtu_u64,
            now,
        );

        let recovery_cp_output = if gaps.is_empty()
            && !session.claims_received.covers(&(0..session.red_len))
            && session.checkpoints.is_empty()
        {
            build_recovery_checkpoint(session, session_id, report_serial, block_len, now).map(
                |(serial_u64, encoded)| {
                    cp_serials_to_arm.push(serial_u64);
                    encoded
                },
            )
        } else {
            None
        };

        let completed = session.is_complete();

        self.arm_inactivity_timer(session_id, true, now);
        for cp_serial in cp_serials_to_arm {
            self.timer_table
                .set(TimerKey::checkpoint(session_id, cp_serial), cp_deadline);
        }

        self.enqueue_report_retransmissions(session_peer, gap_outputs, recovery_cp_output);

        if completed {
            self.push_notice(Notice::TransmissionSessionCompleted {
                session: session_id,
            });
            self.send_sessions.remove(&session_id);
            self.timer_table.cancel_session(session_id);
        }
    }

    fn enqueue_report_retransmissions(
        &mut self,
        peer: EngineId,
        gap_outputs: Vec<(bool, Vec<u8>)>,
        recovery_cp_output: Option<Vec<u8>>,
    ) {
        let mut all_gap_data_queued = true;
        for (is_cp, encoded) in gap_outputs {
            let queued = if is_cp {
                match self.push_outbound_data_or_return(peer, encoded) {
                    Ok(()) => true,
                    Err(seg) => {
                        // Only promote the gap checkpoint to outbound_ctrl if all preceding
                        // gap data chunks were enqueued; otherwise let the already-armed CP
                        // timer recover cleanly after RTT once outbound_data drains instead of
                        // sending an orphaned CP that livelocks into RXMTCYCEXC.
                        if all_gap_data_queued {
                            self.push_outbound_ctrl(peer, seg)
                        } else {
                            false
                        }
                    }
                }
            } else {
                let ok = self.push_outbound_data(peer, encoded);
                if !ok {
                    all_gap_data_queued = false;
                }
                ok
            };
            if queued {
                self.rtx_count = self.rtx_count.saturating_add(1);
            }
        }
        if let Some(encoded) = recovery_cp_output
            && self.push_outbound_ctrl(peer, encoded)
        {
            self.rtx_count = self.rtx_count.saturating_add(1);
        }
    }
}
