//! Cancellation lifecycle and timer expiration handlers for [`Engine`] (RFC 5326 §6.7–§6.19).

use alloc::vec::Vec;

use bytes::Bytes;

use super::timer::{TimerKey, TimerKind};
use super::{Engine, Notice, block_slice, encode_plain_segment, red_cp_kind};
use crate::segment::{Checkpoint, DataSegment, SegmentBody};
use crate::types::{CancelReason, EngineId, SessionId};

fn cancel_segment_body(is_sender: bool, reason: CancelReason) -> SegmentBody<'static> {
    if is_sender {
        SegmentBody::CancelSender { reason }
    } else {
        SegmentBody::CancelReceiver { reason }
    }
}

impl Engine {
    pub(super) fn record_cancelled(&mut self, session_id: SessionId) {
        // Only receive sessions (originated by remote peers) participate in receive-side
        // cancel isolation; avoid polluting the bounded history set with local send sessions.
        if session_id.originator != self.config.engine_id {
            let _ = self.closed_recv_sessions.remove(&session_id);
            let _ = self.green_eob_sessions.remove(&session_id);
            let _ = self.cancelled_sessions.insert_evicting(session_id);
        }
    }

    fn finish_cancel_initiation(
        &mut self,
        session_id: SessionId,
        peer: EngineId,
        reason: CancelReason,
        is_sender: bool,
        now: u64,
    ) {
        self.record_cancelled(session_id);
        self.timer_table.cancel_session(session_id);

        let encoded = encode_plain_segment(session_id, cancel_segment_body(is_sender, reason));
        let _ = self.push_outbound_ctrl(peer, encoded);

        let deadline = self.peer_timeout_deadline(peer, now);
        self.timer_table
            .set(TimerKey::cancel(session_id, is_sender), deadline);

        self.push_notice(Notice::TransmissionSessionCancelled {
            session: session_id,
            reason,
        });
    }

    pub(super) fn initiate_cancel_receiver(
        &mut self,
        session_id: SessionId,
        peer: EngineId,
        reason: CancelReason,
        now: u64,
    ) {
        if let Some(session) = self.recv_sessions.get_mut(&session_id) {
            if session.cancel_reason.is_some() {
                return;
            }
            let freed = session.clear_red_buffers();
            self.total_red_bytes = self.total_red_bytes.saturating_sub(freed);
            session.reports.clear();
            session.cp_serials_answered.clear();
            session.red_received.clear();
            session.reported_coverage.clear();
            session.cancel_reason = Some(reason);
            session.cancel_retries = 0;
            self.finish_cancel_initiation(session_id, peer, reason, false, now);
        }
    }

    pub(super) fn initiate_cancel_sender(
        &mut self,
        session_id: SessionId,
        reason: CancelReason,
        now: u64,
    ) {
        if let Some(session) = self.send_sessions.get_mut(&session_id) {
            if session.cancel_reason.is_some() {
                return;
            }
            let peer = session.peer;
            session.block = Bytes::new();
            session.checkpoints.clear();
            session.claims_received.clear();
            session.report_serials_seen.clear();
            session.cancel_reason = Some(reason);
            session.cancel_retries = 0;
            self.finish_cancel_initiation(session_id, peer, reason, true, now);
        }
    }

    pub(super) fn handle_incoming_cancel(
        &mut self,
        from: EngineId,
        session_id: SessionId,
        reason: CancelReason,
        from_sender: bool,
    ) {
        let ack_body = if from_sender {
            SegmentBody::CancelAckSender
        } else {
            SegmentBody::CancelAckReceiver
        };

        let ack_encoded = encode_plain_segment(session_id, ack_body);
        let _ = self.push_outbound_ctrl(from, ack_encoded);

        let mut notify = false;
        if let Some(s) = self.send_sessions.remove(&session_id)
            && s.cancel_reason.is_none()
        {
            notify = true;
        }
        if let Some(r) = self.remove_recv_session(&session_id)
            && r.cancel_reason.is_none()
        {
            notify = true;
        }
        self.timer_table.cancel_session(session_id);
        self.record_cancelled(session_id);

        if notify {
            self.push_notice(Notice::TransmissionSessionCancelled {
                session: session_id,
                reason,
            });
        }
    }

    pub(super) fn handle_incoming_cancel_ack(&mut self, session_id: SessionId, is_sender: bool) {
        // RFC 5326 §6.17 / §6.19: Ignore unsolicited CAS/CAR unless this engine actively
        // initiated cancellation for the session (`cancel_reason.is_some()`).
        let is_cancelling = if is_sender {
            self.send_sessions
                .get(&session_id)
                .is_some_and(|s| s.cancel_reason.is_some())
        } else {
            self.recv_sessions
                .get(&session_id)
                .is_some_and(|r| r.cancel_reason.is_some())
        };
        if !is_cancelling {
            return;
        }

        self.timer_table
            .cancel(&TimerKey::cancel(session_id, is_sender));
        if is_sender {
            self.send_sessions.remove(&session_id);
        } else {
            self.remove_recv_session(&session_id);
        }
        self.timer_table.cancel_session(session_id);
        self.record_cancelled(session_id);
    }

    /// Handles timer expirations and session inactivity timeouts at timestamp `now`.
    pub fn handle_timer_tick(&mut self, now: u64) {
        let mut expired = Vec::new();
        while let Some(expired_key) = self.timer_table.poll_expired(now) {
            expired.push(expired_key);
        }

        for expired_key in expired {
            match expired_key.kind {
                TimerKind::Checkpoint(serial) => {
                    self.handle_cp_timeout(expired_key.session, serial, now);
                }
                TimerKind::Report(serial) => {
                    self.handle_rs_timeout(expired_key.session, serial, now);
                }
                TimerKind::Cancel { is_sender } => {
                    self.handle_cancel_timeout(expired_key.session, is_sender, now);
                }
                TimerKind::Inactivity { is_sender } => {
                    self.handle_inactivity_timeout(expired_key.session, is_sender, now);
                }
            }
        }
    }

    fn handle_inactivity_timeout(&mut self, session_id: SessionId, is_sender: bool, now: u64) {
        let timeout = self.config.session_inactivity_timeout_micros;
        if timeout == 0 {
            return;
        }
        if is_sender {
            let action = self.send_sessions.get(&session_id).map(|session| {
                if session.cancel_reason.is_some() {
                    None
                } else if now.saturating_sub(session.last_activity) >= timeout {
                    Some(true)
                } else {
                    Some(false)
                }
            });
            match action {
                Some(Some(true)) => {
                    self.initiate_cancel_sender(session_id, CancelReason::Rlexc, now);
                }
                Some(Some(false)) => {
                    if let Some(session) = self.send_sessions.get(&session_id) {
                        let next_dl = session.last_activity.saturating_add(timeout);
                        self.timer_table
                            .set(TimerKey::inactivity(session_id, true), next_dl);
                    }
                }
                _ => {}
            }
        } else {
            let action = self.recv_sessions.get(&session_id).map(|session| {
                if session.cancel_reason.is_some() {
                    None
                } else if now.saturating_sub(session.last_activity) >= timeout {
                    Some((true, session.peer, session.is_pure_green()))
                } else {
                    Some((false, session.peer, false))
                }
            });
            match action {
                Some(Some((true, _peer, true))) => {
                    // Pure-green incomplete reassembly expires cleanly without sending CR.
                    self.remove_recv_session(&session_id);
                    self.timer_table.cancel_session(session_id);
                    self.record_cancelled(session_id);
                }
                Some(Some((true, peer, false))) => {
                    self.initiate_cancel_receiver(session_id, peer, CancelReason::Rlexc, now);
                }
                Some(Some((false, _, _))) => {
                    if let Some(session) = self.recv_sessions.get(&session_id) {
                        let next_dl = session.last_activity.saturating_add(timeout);
                        self.timer_table
                            .set(TimerKey::inactivity(session_id, false), next_dl);
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_cp_timeout(&mut self, session_id: SessionId, serial: u64, now: u64) {
        let Some(session) = self.send_sessions.get_mut(&session_id) else {
            return;
        };
        if session.cancel_reason.is_some() {
            return;
        }

        let Some(cp) = session.checkpoints.get_mut(&serial) else {
            return;
        };

        if cp.retries < self.config.checkpoint_rtx_limit {
            cp.retries += 1;
            let peer = session.peer;

            let checkpoint = Checkpoint {
                serial: cp.serial,
                report_serial: cp.report_serial,
            };
            let kind = red_cp_kind(cp.is_eorp, cp.is_eob, checkpoint);

            let Some(slice) = block_slice(&session.block, cp.offset, cp.length) else {
                return;
            };
            let encoded = encode_plain_segment(
                session_id,
                SegmentBody::Data(DataSegment {
                    client_service: session.client_service,
                    offset: cp.offset,
                    kind,
                    data: slice,
                }),
            );

            let deadline = self.peer_timeout_deadline(peer, now);
            self.timer_table
                .set(TimerKey::checkpoint(session_id, serial), deadline);
            if self.push_outbound_ctrl(peer, encoded) {
                self.rtx_count = self.rtx_count.saturating_add(1);
            }
        } else {
            // Retransmission limit exceeded: initiate cancellation
            self.initiate_cancel_sender(session_id, CancelReason::Rlexc, now);
        }
    }

    fn handle_rs_timeout(&mut self, session_id: SessionId, serial: u64, now: u64) {
        let Some(session) = self.recv_sessions.get_mut(&session_id) else {
            return;
        };
        if session.cancel_reason.is_some() {
            return;
        }

        let Some(rec) = session.reports.get_mut(&serial) else {
            return;
        };

        if rec.acked {
            return;
        }

        if rec.retries < self.config.report_rtx_limit {
            rec.retries += 1;
            let peer = session.peer;
            let encoded = encode_plain_segment(session_id, SegmentBody::Report(rec.report.clone()));

            let deadline = self.peer_timeout_deadline(peer, now);
            self.timer_table
                .set(TimerKey::report(session_id, serial), deadline);
            if self.push_outbound_ctrl(peer, encoded) {
                self.rtx_count = self.rtx_count.saturating_add(1);
            }
        } else {
            // Retransmission limit exceeded: initiate cancellation
            let peer = session.peer;
            self.initiate_cancel_receiver(session_id, peer, CancelReason::Rlexc, now);
        }
    }

    fn handle_cancel_timeout(&mut self, session_id: SessionId, is_sender: bool, now: u64) {
        let retry_payload = {
            let state = if is_sender {
                self.send_sessions
                    .get_mut(&session_id)
                    .map(|s| (s.peer, &mut s.cancel_retries, s.cancel_reason))
            } else {
                self.recv_sessions
                    .get_mut(&session_id)
                    .map(|s| (s.peer, &mut s.cancel_retries, s.cancel_reason))
            };
            let Some((peer, retries, reason)) = state else {
                return;
            };
            if *retries < self.config.cancel_rtx_limit {
                *retries += 1;
                Some((peer, reason.unwrap_or(CancelReason::Rlexc)))
            } else {
                None
            }
        };

        if let Some((peer, reason)) = retry_payload {
            let encoded = encode_plain_segment(session_id, cancel_segment_body(is_sender, reason));
            let deadline = self.peer_timeout_deadline(peer, now);
            self.timer_table
                .set(TimerKey::cancel(session_id, is_sender), deadline);
            if self.push_outbound_ctrl(peer, encoded) {
                self.rtx_count = self.rtx_count.saturating_add(1);
            }
        } else {
            if is_sender {
                self.send_sessions.remove(&session_id);
            } else {
                self.remove_recv_session(&session_id);
            }
            self.timer_table.cancel_session(session_id);
            self.record_cancelled(session_id);
        }
    }
}
