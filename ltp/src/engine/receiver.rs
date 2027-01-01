//! Receiver-side data reassembly, checkpoint/report generation, and RA handling
//! for [`Engine`] (RFC 5326 §6.11–§6.14, §6.21).

use alloc::vec::Vec;
use core::num::NonZeroU64;

use super::session::{RecvSession, ReportRecord};
use super::timer::TimerKey;
use super::{
    ClosedRecvRecord, Engine, GreenEobRecord, Notice, encode_plain_segment, next_nonzero_serial,
    push_outbound_ctrl_with, update_peer_rtt_sample_with,
};
use crate::segment::{Checkpoint, DataSegment, ReceptionClaim, ReportSegment, SegmentBody};
use crate::types::{CancelReason, EngineId, SessionId};

fn is_data_segment_miscolored(session: &RecvSession, ds: &DataSegment<'_>, seg_end: u64) -> bool {
    if ds.kind.is_red() {
        session.red_part_len.is_some_and(|r| seg_end > r)
            || session
                .min_green_offset
                .is_some_and(|g| seg_end > g || g == 0)
            || (ds.kind.is_eorp()
                && (session.red_part_len.is_some_and(|r| r != seg_end)
                    || seg_end < session.max_red_end
                    || (session.red_part_len.is_some()
                        && ds.kind.is_eob() != session.red_ends_block)))
            || (ds.kind.is_eob()
                && (session.min_green_offset.is_some()
                    || session.block_len.is_some_and(|b| b != seg_end)))
            || session.block_len.is_some_and(|b| seg_end > b)
    } else {
        session.red_ends_block
            || session.red_part_len.is_some_and(|r| ds.offset < r)
            || ds.offset < session.max_red_end
            || session
                .block_len
                .is_some_and(|b| seg_end > b || (ds.kind.is_eob() && seg_end != b))
            || (ds.kind.is_eob() && seg_end < session.max_green_end)
    }
}

impl Engine {
    fn handle_closed_recv_data(
        &mut self,
        from: EngineId,
        session_id: SessionId,
        ds: DataSegment<'_>,
        seg_end: u64,
    ) {
        let client_allowed = self.is_client_service_allowed(ds.client_service);
        let max_block_size = self.config.max_block_size;

        let Some(rec) = self.closed_recv_sessions.get_mut(&session_id) else {
            return;
        };

        if ds.kind.is_red() {
            // Already delivered. If this is a retransmitted checkpoint, re-emit a fresh RS
            // with a strictly monotonic report_serial covering the truthful delivered red part.
            if let Some(cp) = ds.kind.checkpoint() {
                let cp_serial = cp.serial.get();
                let report_serial =
                    NonZeroU64::new(rec.next_report_serial).unwrap_or(NonZeroU64::MIN);
                let mut next_rs = report_serial.get();
                rec.next_report_serial = next_nonzero_serial(&mut next_rs).get();
                let (upper_bound, claims) = if rec.red_part_len == 0 {
                    (1, Vec::new())
                } else {
                    (
                        rec.red_part_len,
                        alloc::vec![ReceptionClaim {
                            offset: 0,
                            length: rec.red_part_len,
                        }],
                    )
                };
                let report_seg = ReportSegment {
                    report_serial,
                    checkpoint_serial: cp_serial,
                    upper_bound,
                    lower_bound: 0,
                    claims,
                };
                let encoded = encode_plain_segment(session_id, SegmentBody::Report(report_seg));
                let _ = self.push_outbound_ctrl(from, encoded);
            }
            return;
        }

        // Trailing Green segment on a mixed session whose Red part already closed via RA:
        // deliver if it lies validly after the red part and within EOB bounds; reject if
        // Red ended the block or the segment violates RFC 5326 §6.21 ordering.
        if client_allowed
            && seg_end <= max_block_size
            && !rec.red_ends_block
            && ds.offset >= rec.red_part_len
            && !rec
                .block_len
                .is_some_and(|b| seg_end > b || (ds.kind.is_eob() && seg_end != b))
            && !(ds.kind.is_eob() && seg_end < rec.max_green_end)
        {
            rec.max_green_end = rec.max_green_end.max(seg_end);
            if ds.kind.is_eob() {
                rec.block_len = Some(seg_end);
            }
            self.push_green_notice(session_id, from, ds.offset, ds.data, ds.kind.is_eob());
        }
    }

    fn handle_green_eob_data(
        &mut self,
        from: EngineId,
        session_id: SessionId,
        ds: DataSegment<'_>,
        seg_end: u64,
    ) {
        let client_allowed = self.is_client_service_allowed(ds.client_service);
        let Some(rec) = self.green_eob_sessions.get_mut(&session_id) else {
            return;
        };
        if client_allowed
            && seg_end <= rec.block_len
            && (!ds.kind.is_eob() || seg_end == rec.block_len)
        {
            rec.min_green_offset = rec.min_green_offset.min(ds.offset);
            rec.max_green_end = rec.max_green_end.max(seg_end);
            self.push_green_notice(session_id, from, ds.offset, ds.data, ds.kind.is_eob());
        }
    }

    pub(super) fn handle_incoming_data(
        &mut self,
        from: EngineId,
        session_id: SessionId,
        ds: DataSegment<'_>,
        now: u64,
    ) {
        let Some(seg_end) = ds.offset.checked_add(ds.data.len() as u64) else {
            return;
        };

        // Cancel isolation (RFC 5326 §6.16): discard all segments for cancelled sessions first.
        if self.cancelled_sessions.contains(&session_id) {
            return;
        }

        if self.closed_recv_sessions.contains_key(&session_id) {
            self.handle_closed_recv_data(from, session_id, ds, seg_end);
            return;
        }

        if seg_end > self.config.max_block_size {
            return;
        }

        // Out-of-order Green segment arriving after a pure-green GreenEob evicted its RecvSession.
        if !ds.kind.is_red()
            && !self.recv_sessions.contains_key(&session_id)
            && self.green_eob_sessions.contains_key(&session_id)
        {
            self.handle_green_eob_data(from, session_id, ds, seg_end);
            return;
        }

        // Cancel isolation: if session exists and is already cancelling, ignore data
        if let Some(existing) = self.recv_sessions.get(&session_id) {
            if existing.cancel_reason.is_some() {
                return;
            }
        } else if self.recv_sessions.len() >= self.config.max_recv_sessions
            || (ds.kind.is_red()
                && self.total_red_bytes.saturating_add(ds.data.len())
                    > self.config.max_total_red_bytes)
        {
            // DoS protection: reject new sessions when capacity or global red budget is exhausted
            return;
        }

        let prior_green = if self.recv_sessions.contains_key(&session_id) {
            None
        } else {
            self.green_eob_sessions.remove(&session_id)
        };

        let session = self.recv_sessions.entry(session_id).or_insert_with(|| {
            let mut s = RecvSession::new(session_id, from, ds.client_service, 0, now);
            if let Some(rec) = prior_green {
                s.min_green_offset = Some(rec.min_green_offset);
                s.max_green_end = rec.max_green_end;
                s.block_len = Some(rec.block_len);
            }
            s
        });

        session.last_activity = now;
        let miscolored = is_data_segment_miscolored(session, &ds, seg_end);

        self.arm_inactivity_timer(session_id, false, now);

        // RFC 5326 §6.2: Validate client service identifier
        if !self.is_client_service_allowed(ds.client_service) {
            self.initiate_cancel_receiver(session_id, from, CancelReason::Unreach, now);
            return;
        }

        // RFC 5326 §6.21: Red/green ordering and EORP/EOB boundary violation checks (Miscolored)
        if miscolored {
            self.initiate_cancel_receiver(session_id, from, CancelReason::Miscolored, now);
            return;
        }

        if ds.kind.is_red() {
            let remaining_budget = self
                .config
                .max_total_red_bytes
                .saturating_sub(self.total_red_bytes);
            let max_block_size = self.config.max_block_size;
            let max_sparse = self.config.max_sparse_fragments_per_session.max(1);

            let Some(session) = self.recv_sessions.get_mut(&session_id) else {
                return;
            };
            let before = session.buffered_red_bytes();
            if !session.insert_red_with_limits(
                ds.offset,
                ds.data,
                max_block_size,
                remaining_budget,
                max_sparse,
            ) {
                return;
            }
            session.has_red = true;
            let after = session.buffered_red_bytes();
            self.total_red_bytes = self
                .total_red_bytes
                .saturating_sub(before)
                .saturating_add(after);

            if ds.kind.is_eorp() {
                session.red_part_len = Some(seg_end);
            }
            if ds.kind.is_eob() {
                session.block_len = Some(seg_end);
                session.red_ends_block = ds.kind.is_eorp();
            }

            if let Some(cp) = ds.kind.checkpoint() {
                self.handle_checkpoint(from, session_id, cp, seg_end, now);
            }
        } else {
            let evict_green_eob = {
                let Some(session) = self.recv_sessions.get_mut(&session_id) else {
                    return;
                };
                session.min_green_offset = Some(
                    session
                        .min_green_offset
                        .map_or(ds.offset, |m| m.min(ds.offset)),
                );
                session.max_green_end = session.max_green_end.max(seg_end);
                if ds.kind.is_eob() {
                    session.block_len = Some(seg_end);
                }
                if ds.kind.is_eob() && session.is_pure_green() {
                    Some(GreenEobRecord {
                        min_green_offset: session.min_green_offset.unwrap_or(ds.offset),
                        max_green_end: session.max_green_end.max(seg_end),
                        block_len: seg_end,
                    })
                } else {
                    None
                }
            };

            self.push_green_notice(session_id, from, ds.offset, ds.data, ds.kind.is_eob());

            if let Some(record) = evict_green_eob {
                self.remove_recv_session(&session_id);
                self.timer_table.cancel_session(session_id);
                let _ = self.green_eob_sessions.insert_evicting(session_id, record);
                return;
            }
        }

        self.deliver_red_if_complete(session_id, from);
    }

    fn handle_checkpoint(
        &mut self,
        from: EngineId,
        session_id: SessionId,
        cp: Checkpoint,
        seg_end: u64,
        now: u64,
    ) {
        let cp_serial = cp.serial.get();
        let eff_upper_bound = seg_end.max(1);
        let deadline = self.peer_timeout_deadline(from, now);
        let max_total = self.max_total_outbound_segments();

        // RFC 5326 §6.8 (b): Redundantly retransmitted checkpoint.
        // Re-emit previously issued RS segment(s) without resetting retry counts.
        let existing_rtx = self.recv_sessions.get(&session_id).and_then(|session| {
            let serials = session.cp_serials_answered.get(&cp_serial)?;
            let mut to_emit = Vec::new();
            for &rs_serial in serials {
                if let Some(rec) = session.reports.get(&rs_serial)
                    && !rec.acked
                {
                    let encoded =
                        encode_plain_segment(session_id, SegmentBody::Report(rec.report.clone()));
                    to_emit.push((rs_serial, encoded));
                }
            }
            Some(to_emit)
        });

        if let Some(to_emit) = existing_rtx {
            for (rs_serial, encoded) in to_emit {
                if push_outbound_ctrl_with(
                    &mut self.outbound_ctrl,
                    &self.outbound_data,
                    max_total,
                    from,
                    encoded,
                ) {
                    self.rtx_count = self.rtx_count.saturating_add(1);
                }
                self.timer_table
                    .set(TimerKey::report(session_id, rs_serial), deadline);
            }
            return;
        }

        // Fresh checkpoint: pre-check capacity BEFORE allocating all runs or mutating session.
        let max_claims = self.config.max_claims_per_report.max(1);
        let max_reports = self.config.max_reports_per_session;
        let fresh_reports = {
            let Some(session) = self.recv_sessions.get_mut(&session_id) else {
                return;
            };
            let remaining_slots = max_reports.saturating_sub(session.unacked_report_count());
            if remaining_slots == 0 {
                None
            } else {
                let max_runs = remaining_slots.saturating_mul(max_claims);
                let all_runs: Vec<_> = session
                    .red_received
                    .runs_within(0..eff_upper_bound)
                    .take(max_runs.saturating_add(1))
                    .collect();
                if all_runs.len() > max_runs {
                    None
                } else {
                    let mut reports = Vec::new();
                    if all_runs.is_empty() {
                        // Valid report with 0 claims (RFC 5326 §3.2.2); eff_upper_bound >= 1
                        // ensures lower_bound < upper_bound even for 0-length CP at offset 0.
                        let report_serial = next_nonzero_serial(&mut session.last_report_serial);
                        reports.push(ReportSegment {
                            report_serial,
                            checkpoint_serial: cp_serial,
                            upper_bound: eff_upper_bound,
                            lower_bound: 0,
                            claims: Vec::new(),
                        });
                    } else {
                        // Contiguous tiling across [0, eff_upper_bound): tile_lo = prev_tile_hi
                        // ensures no inter-chunk gap is dropped between segmented reports.
                        let chunks: Vec<_> = all_runs.chunks(max_claims).collect();
                        let num_chunks = chunks.len();
                        let mut tile_lo = 0u64;

                        for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
                            let Some(last_run) = chunk.last() else {
                                continue;
                            };
                            let rs_serial = next_nonzero_serial(&mut session.last_report_serial);
                            let lower_bound = tile_lo;
                            let chunk_upper = if chunk_idx + 1 == num_chunks {
                                eff_upper_bound
                            } else {
                                last_run.end
                            };
                            tile_lo = chunk_upper;

                            let claims: Vec<_> = chunk
                                .iter()
                                .map(|r| ReceptionClaim {
                                    offset: r.start.saturating_sub(lower_bound),
                                    length: r.end.saturating_sub(r.start),
                                })
                                .collect();

                            reports.push(ReportSegment {
                                report_serial: rs_serial,
                                checkpoint_serial: cp_serial,
                                upper_bound: chunk_upper,
                                lower_bound,
                                claims,
                            });
                        }
                    }

                    let mut rs_serials = Vec::with_capacity(reports.len());
                    let mut to_emit = Vec::with_capacity(reports.len());
                    for report_seg in reports {
                        let rs_serial_u64 = report_seg.report_serial.get();
                        rs_serials.push(rs_serial_u64);
                        let encoded = encode_plain_segment(
                            session_id,
                            SegmentBody::Report(report_seg.clone()),
                        );
                        to_emit.push((rs_serial_u64, encoded));
                        session.reports.insert(
                            rs_serial_u64,
                            ReportRecord {
                                report: report_seg,
                                retries: 0,
                                acked: false,
                                transmitted_at: now,
                            },
                        );
                    }
                    session.cp_serials_answered.insert(cp_serial, rs_serials);
                    Some(to_emit)
                }
            }
        };

        let Some(to_emit) = fresh_reports else {
            // RFC 5326 §6.11: Session problem limit exceeded
            self.initiate_cancel_receiver(session_id, from, CancelReason::Rlexc, now);
            return;
        };

        for (rs_serial_u64, encoded) in to_emit {
            let _ = push_outbound_ctrl_with(
                &mut self.outbound_ctrl,
                &self.outbound_data,
                max_total,
                from,
                encoded,
            );
            self.timer_table
                .set(TimerKey::report(session_id, rs_serial_u64), deadline);
        }
    }

    fn deliver_red_if_complete(&mut self, session_id: SessionId, from: EngineId) {
        let delivered = {
            let Some(session) = self.recv_sessions.get_mut(&session_id) else {
                return;
            };
            if !session.is_red_complete() || session.red_delivered {
                return;
            }
            let before = session.buffered_red_bytes();
            let red_len =
                usize::try_from(session.red_part_len.unwrap_or(0)).unwrap_or(session.red_buf.len());
            session.red_buf.truncate(red_len);
            let data = core::mem::take(&mut session.red_buf);
            let after = session.buffered_red_bytes();
            self.total_red_bytes = self
                .total_red_bytes
                .saturating_sub(before)
                .saturating_add(after);
            session.red_delivered = true;
            (session.client_service, data, session.red_ends_block)
        };

        self.push_notice(Notice::RedPartReceived {
            session: session_id,
            source: from,
            client_service: delivered.0,
            data: delivered.1,
            eob: delivered.2,
        });
    }

    pub(super) fn handle_incoming_report_ack(
        &mut self,
        session_id: SessionId,
        report_serial: u64,
        now: u64,
    ) {
        self.timer_table
            .cancel(&TimerKey::report(session_id, report_serial));

        enum RaOutcome {
            KeepAlive,
            CancelRlexc(EngineId),
            Close(ClosedRecvRecord),
        }

        let max_reported_runs = self.config.max_sparse_fragments_per_session.max(1);
        let outcome = {
            let Some(session) = self.recv_sessions.get_mut(&session_id) else {
                return;
            };
            if session.cancel_reason.is_some() {
                return; // Cancel isolation
            }

            // Unknown or duplicate RA: do not refresh inactivity timer on bogus serials.
            let Some(rec) = session.reports.remove(&report_serial) else {
                return;
            };

            session.last_activity = now;
            let peer = session.peer;

            if !rec.acked && rec.retries == 0 && now >= rec.transmitted_at {
                let sample_rtt = now.saturating_sub(rec.transmitted_at);
                update_peer_rtt_sample_with(
                    &mut self.configured_peer_timings,
                    &mut self.learned_peer_timings,
                    &self.config,
                    peer,
                    sample_rtt,
                );
            }

            let mut exceeded_runs = false;
            for claim in &rec.report.claims {
                let start = rec.report.lower_bound.saturating_add(claim.offset);
                let end = start.saturating_add(claim.length);
                session.reported_coverage.insert(start..end);
                if session.reported_coverage.run_count() > max_reported_runs {
                    exceeded_runs = true;
                    break;
                }
            }

            if exceeded_runs {
                RaOutcome::CancelRlexc(peer)
            } else {
                // Eagerly prune the acknowledged report serial from cp_serials_answered so
                // checkpoint-to-report history stays tightly bounded even under high traffic.
                for serials in session.cp_serials_answered.values_mut() {
                    serials.retain(|&s| s != report_serial);
                    if serials.is_empty() {
                        *serials = Vec::new();
                    }
                }
                let max_cp_history = self
                    .config
                    .max_reports_per_session
                    .saturating_mul(4)
                    .max(256);
                if session.cp_serials_answered.len() > max_cp_history {
                    let active_reports = &session.reports;
                    session.cp_serials_answered.retain(|_, serials| {
                        serials.iter().any(|s| active_reports.contains_key(s))
                    });
                }

                if session.is_red_complete() && session.red_delivered {
                    let red_len = session.red_part_len.unwrap_or(0);
                    if session.reported_coverage.covers(&(0..red_len)) {
                        let mut next_rs = session.last_report_serial;
                        let next_report_serial = next_nonzero_serial(&mut next_rs).get();
                        RaOutcome::Close(ClosedRecvRecord {
                            red_part_len: red_len,
                            next_report_serial,
                            red_ends_block: session.red_ends_block,
                            block_len: session.block_len,
                            max_green_end: session.max_green_end,
                        })
                    } else {
                        RaOutcome::KeepAlive
                    }
                } else {
                    RaOutcome::KeepAlive
                }
            }
        };

        match outcome {
            RaOutcome::CancelRlexc(peer) => {
                self.initiate_cancel_receiver(session_id, peer, CancelReason::Rlexc, now);
            }
            RaOutcome::Close(record) => {
                self.remove_recv_session(&session_id);
                self.timer_table.cancel_session(session_id);
                let _ = self
                    .closed_recv_sessions
                    .insert_evicting(session_id, record);
            }
            RaOutcome::KeepAlive => {
                self.arm_inactivity_timer(session_id, false, now);
            }
        }
    }
}
