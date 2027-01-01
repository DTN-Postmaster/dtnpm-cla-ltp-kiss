//! Stateright formal model-checking suites driving the real sans-I/O `hardy_ltp::engine::Engine`.
//!
//! Because [`Engine`] does not implement `Clone`/`Hash`/`Eq`, each `stateright::Model` state stores:
//! - a deterministic action `trace` used to replay the real [`Engine`] pair bit-for-bit, and
//! - a canonical [`Hash`]/[`Eq`] snapshot (`obs`) covering engine/session/timer/network state so
//!   BFS deduplicates equivalent interleavings while preserving transition soundness and DAG
//!   acyclicity for `Property::eventually`.
//!
//! Note: Only public `hardy_ltp` APIs common to both pre-fix `main` and post-fix
//! `fix/ltp-model-audit-bugs` are used so this test file runs unchanged in before/after comparisons.

use core::num::NonZeroU64;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::time::Instant;

use bytes::Bytes;
use stateright::{Checker, Expectation, Model, Property};

use hardy_ltp::engine::{Engine, EngineConfig, Notice};
use hardy_ltp::segment::{
    Checkpoint, DataSegKind, DataSegment, ReceptionClaim, ReportSegment, Segment, SegmentBody,
};
use hardy_ltp::types::{CancelReason, EngineId, SessionId};

const SENDER_ID: EngineId = EngineId(1);
const RECEIVER_ID: EngineId = EngineId(2);
const CLIENT_SERVICE: u64 = 1;
const BASE_TIME: u64 = 1_000_000;

/// Summary of a single `stateright` BFS checker run across all model properties.
struct CheckReport {
    model_name: &'static str,
    total_states: usize,
    unique_states: usize,
    max_depth: usize,
    elapsed_ms: u128,
    property_results: Vec<(&'static str, Expectation, bool, Option<String>)>,
}

impl CheckReport {
    fn print(&self) {
        println!(
            "\n=== [stateright] {} ===\n  states: {} total / {} unique | max_depth: {} | elapsed: {} ms",
            self.model_name, self.total_states, self.unique_states, self.max_depth, self.elapsed_ms
        );
        for (name, exp, passed, detail) in &self.property_results {
            let status = if *passed { "PASS" } else { "FAIL" };
            let kind = match exp {
                Expectation::Always => "always",
                Expectation::Eventually => "eventually",
                Expectation::Sometimes => "sometimes",
            };
            println!("  [{status}] ({kind}) {name}");
            if let Some(trace) = detail {
                println!("         trace: {trace}");
            }
        }
    }

    fn failed_properties(&self) -> Vec<&'static str> {
        self.property_results
            .iter()
            .filter(|(_, _, passed, _)| !*passed)
            .map(|(name, _, _, _)| *name)
            .collect()
    }
}

fn run_bfs_and_report<M>(
    model_name: &'static str,
    model: M,
    max_states: Option<usize>,
) -> CheckReport
where
    M: Model + Send + Sync + 'static,
    M::State: Hash + Send + Sync + Clone + PartialEq + Debug + 'static,
    M::Action: Clone + PartialEq + Debug + 'static,
{
    let props = model.properties();
    let start = Instant::now();
    let mut builder = model.checker();
    if let Some(limit) = max_states {
        builder = builder.target_state_count(limit);
    }
    let checker = builder.spawn_bfs().join();
    let elapsed_ms = start.elapsed().as_millis();

    let discoveries = checker.discoveries();
    let mut property_results = Vec::with_capacity(props.len());
    for prop in &props {
        let disc = discoveries.get(prop.name);
        let passed = match prop.expectation {
            Expectation::Always | Expectation::Eventually => disc.is_none(),
            Expectation::Sometimes => disc.is_some(),
        };
        let detail = if !passed {
            disc.map(|path| match prop.expectation {
                Expectation::Always => {
                    // Trim to the first state along the path where the invariant broke
                    // (BfsChecker overwrites `discoveries` on deeper states when latches persist).
                    let steps = path.clone().into_vec();
                    let mut prefix_actions = Vec::new();
                    for (st, maybe_act) in steps {
                        if !(prop.condition)(checker.model(), &st) {
                            break;
                        }
                        if let Some(act) = maybe_act {
                            prefix_actions.push(act);
                        }
                    }
                    format!("{prefix_actions:?}")
                }
                _ => format!("{:?}", path.clone().into_actions()),
            })
            .or_else(|| Some("<no example path found>".to_string()))
        } else {
            None
        };
        property_results.push((prop.name, prop.expectation.clone(), passed, detail));
    }

    let report = CheckReport {
        model_name,
        total_states: checker.state_count(),
        unique_states: checker.unique_state_count(),
        max_depth: checker.max_depth(),
        elapsed_ms,
        property_results,
    };
    report.print();
    report
}

/// Wrapper pairing an action replay trace with a canonical observable state snapshot.
///
/// Equality and hashing operate strictly on `obs` so BFS merges equivalent engine+network states
/// while `trace` deterministically reconstructs the exact non-Clone [`Engine`] instances.
#[derive(Clone, Debug)]
struct ReplayState<A, O> {
    trace: Vec<A>,
    obs: O,
}

impl<A, O: PartialEq> PartialEq for ReplayState<A, O> {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl<A, O: Eq> Eq for ReplayState<A, O> {}

impl<A, O: Hash> Hash for ReplayState<A, O> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

/// Helper: insert one copy of a wire segment into a bounded canonical multiset.
fn net_push(net: &mut BTreeMap<Vec<u8>, u8>, seg: Vec<u8>) {
    let entry = net.entry(seg).or_insert(0);
    *entry = entry.saturating_add(1).min(3);
}

/// Helper: pop one copy of the `idx`-th distinct wire segment from a canonical multiset.
fn net_pop_index(net: &mut BTreeMap<Vec<u8>, u8>, idx: usize) -> Option<Vec<u8>> {
    let key = net.keys().nth(idx)?.clone();
    let count = net.get_mut(&key)?;
    if *count <= 1 {
        net.remove(&key);
    } else {
        *count -= 1;
    }
    Some(key)
}

/// Helper: duplicate the `idx`-th distinct wire segment if multiplicity < 2.
fn net_dup_index(net: &mut BTreeMap<Vec<u8>, u8>, idx: usize) -> bool {
    let Some(key) = net.keys().nth(idx).cloned() else {
        return false;
    };
    if let Some(count) = net.get_mut(&key)
        && *count < 2
    {
        *count += 1;
        return true;
    }
    false
}

fn net_total_packets(net: &BTreeMap<Vec<u8>, u8>) -> usize {
    net.values().map(|&c| usize::from(c)).sum()
}

/// Probe helper for AUD-02: checks whether a fresh real `Engine` Sender that has already
/// observed `report_serial = 1` (covering `[0..4)`) accepts `closed_rs_bytes` and completes
/// the 8-byte Red session instead of deduplicating/ignoring it.
fn probe_sender_accepts_closed_rs(
    session_id: SessionId,
    block: &[u8],
    closed_rs_bytes: &[u8],
) -> bool {
    let mut probe_sender = Engine::new(EngineConfig {
        engine_id: SENDER_ID,
        max_segment_payload_len: 4,
        initial_session_number: session_id.number,
        ..EngineConfig::default()
    });
    let Ok(sid) = probe_sender.request_transmission(
        RECEIVER_ID,
        CLIENT_SERVICE,
        Bytes::copy_from_slice(block),
        block.len() as u64,
        BASE_TIME,
    ) else {
        return false;
    };
    if sid != session_id {
        return false;
    }
    while probe_sender.poll_output().is_some() {}

    // Feed an earlier partial RS with report_serial = 1 covering [0..4), so serial 1 is seen.
    let partial_rs1 = Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Report(ReportSegment {
            report_serial: NonZeroU64::MIN,
            checkpoint_serial: 0,
            upper_bound: 4,
            lower_bound: 0,
            claims: vec![ReceptionClaim {
                offset: 0,
                length: 4,
            }],
        }),
    };
    if probe_sender
        .handle_incoming_segment(RECEIVER_ID, &partial_rs1.encode_to_vec(), BASE_TIME + 10)
        .is_err()
    {
        return false;
    }
    while probe_sender.poll_output().is_some() {}
    while probe_sender.poll_notice().is_some() {}
    if probe_sender.active_send_sessions() != 1 {
        return false;
    }

    // Now feed the closed-session RS produced by Receiver.
    if probe_sender
        .handle_incoming_segment(RECEIVER_ID, closed_rs_bytes, BASE_TIME + 20)
        .is_err()
    {
        return false;
    }
    let mut completed = false;
    while let Some(notice) = probe_sender.poll_notice() {
        if matches!(
            notice,
            Notice::TransmissionSessionCompleted { session } if session == session_id
        ) {
            completed = true;
        }
    }
    completed && probe_sender.active_send_sessions() == 0
}

// =============================================================================
// SUITE 1: Red Session Lifecycle, Cancel, Timers, Closed-Session CP & 0-len CP
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Suite1Variant {
    /// rtx = 100, inactivity = 250, cp_rtx = 1, rs_rtx = 1, cancel_rtx = 2.
    /// Exercises CP exhaustion, RS exhaustion, Receiver inactivity, cancel retries,
    /// packet duplication, and late CP on closed session (AUD-02, AUD-07).
    Standard,
    /// rtx = 100, inactivity = 150, cp_rtx = 2, rs_rtx = 1, cancel_rtx = 2.
    /// Exercises Sender inactivity timeout firing between CP retries at +150 (AUD-07).
    ShortInactivity,
    /// Single-segment Red session prefixed by a valid RFC 5326 0-length CP at offset 0 (AUD-06).
    ZeroLenCp,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Suite1Action {
    DeliverS2R(usize),
    DropS2R(usize),
    DupS2R(usize),
    DeliverR2S(usize),
    DropR2S(usize),
    DupR2S(usize),
    AdvanceToNextTimer,
    InjectZeroLenCpAtOffset0,
    InjectLateCpOnClosedRecv,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Suite1Obs {
    variant: Suite1Variant,
    at_init: bool,
    now: u64,
    net_s2r: BTreeMap<Vec<u8>, u8>,
    net_r2s: BTreeMap<Vec<u8>, u8>,
    data_drop_budget: u8,
    dup_budget: u8,
    zero_cp_injected: bool,
    late_cp_injected: bool,

    // Real Engine state mirrors (sound canonical fingerprint)
    sender_active: usize,
    recv_active: usize,
    sender_next_dl: Option<u64>,
    recv_next_dl: Option<u64>,
    recv_total_red_bytes: usize,
    recv_sum_red_bytes: usize,
    sender_seen_rs_count: usize,

    // Shadow wire/session progress for exact state disambiguation
    s2r_delivered_hist: BTreeMap<Vec<u8>, u8>,
    r2s_delivered_hist: BTreeMap<Vec<u8>, u8>,
    recv_emitted_rs_serials: BTreeSet<u64>,

    // Observed protocol outcomes & counters
    red_deliveries: u8,
    delivered_red_data_ok: bool,
    sender_completed: u8,
    sender_cancelled: u8,
    recv_cancelled: u8,
    recv_closed: bool,

    sender_initiated_cancel: bool,
    sender_cancel_aborted_by_peer: bool,
    cs_emitted_count: u32,

    recv_initiated_cancel: bool,
    recv_cancel_aborted_by_peer: bool,
    cr_emitted_count: u32,

    // Property violation latches
    unparseable_segment_emitted: bool,
    closed_session_cp_rejected: bool,
    inactivity_cancel_missing_timer: bool,
    cancel_retry_mismatch: bool,
}

impl Suite1Obs {
    fn both_terminated(&self) -> bool {
        self.sender_active == 0
            && self.recv_active == 0
            && self.sender_next_dl.is_none()
            && self.recv_next_dl.is_none()
            && self.recv_total_red_bytes == 0
    }
}

struct RedLifecycleModel;

impl RedLifecycleModel {
    const PAYLOAD: &'static [u8] = b"ABCDEFGH"; // 8 bytes -> 2 segments of 4 bytes

    fn configs(variant: Suite1Variant) -> (EngineConfig, EngineConfig, u32, &'static [u8]) {
        let cancel_rtx = 2;
        let (cp_rtx, inact, payload): (u32, u64, &'static [u8]) = match variant {
            Suite1Variant::Standard => (1, 250, Self::PAYLOAD),
            Suite1Variant::ShortInactivity => (2, 150, Self::PAYLOAD),
            Suite1Variant::ZeroLenCp => (1, 250, &Self::PAYLOAD[..4]),
        };
        let sender_cfg = EngineConfig {
            engine_id: SENDER_ID,
            max_segment_payload_len: 4,
            checkpoint_rtx_limit: cp_rtx,
            report_rtx_limit: 1,
            cancel_rtx_limit: cancel_rtx,
            rtt_micros: 50,
            ack_margin_micros: 50, // rtx timeout = 100
            session_inactivity_timeout_micros: inact,
            max_rxmt_cycles: 1,
            ..EngineConfig::default()
        };
        let recv_cfg = EngineConfig {
            engine_id: RECEIVER_ID,
            ..sender_cfg.clone()
        };
        (sender_cfg, recv_cfg, cancel_rtx, payload)
    }

    fn replay(variant: Suite1Variant, trace: &[Suite1Action]) -> Suite1Obs {
        let (sender_cfg, recv_cfg, cancel_rtx_limit, payload) = Self::configs(variant);
        let mut sender = Engine::new(sender_cfg);
        let mut receiver = Engine::new(recv_cfg);
        let mut now = BASE_TIME;

        let session_id = sender
            .request_transmission(
                RECEIVER_ID,
                CLIENT_SERVICE,
                Bytes::from_static(payload),
                payload.len() as u64,
                now,
            )
            .expect("initial Red transmission must succeed");

        let mut obs = Suite1Obs {
            variant,
            at_init: trace.is_empty(),
            now,
            net_s2r: BTreeMap::new(),
            net_r2s: BTreeMap::new(),
            data_drop_budget: match variant {
                Suite1Variant::Standard => 3,
                Suite1Variant::ShortInactivity => 3,
                Suite1Variant::ZeroLenCp => 2,
            },
            dup_budget: match variant {
                Suite1Variant::Standard => 1,
                Suite1Variant::ShortInactivity | Suite1Variant::ZeroLenCp => 0,
            },
            zero_cp_injected: false,
            late_cp_injected: false,
            sender_active: 0,
            recv_active: 0,
            sender_next_dl: None,
            recv_next_dl: None,
            recv_total_red_bytes: 0,
            recv_sum_red_bytes: 0,
            sender_seen_rs_count: 0,
            s2r_delivered_hist: BTreeMap::new(),
            r2s_delivered_hist: BTreeMap::new(),
            recv_emitted_rs_serials: BTreeSet::new(),
            red_deliveries: 0,
            delivered_red_data_ok: true,
            sender_completed: 0,
            sender_cancelled: 0,
            recv_cancelled: 0,
            recv_closed: false,
            sender_initiated_cancel: false,
            sender_cancel_aborted_by_peer: false,
            cs_emitted_count: 0,
            recv_initiated_cancel: false,
            recv_cancel_aborted_by_peer: false,
            cr_emitted_count: 0,
            unparseable_segment_emitted: false,
            closed_session_cp_rejected: false,
            inactivity_cancel_missing_timer: false,
            cancel_retry_mismatch: false,
        };

        let drain_sender = |sender: &mut Engine, obs: &mut Suite1Obs| -> bool {
            let mut emitted_cs = false;
            while let Some((_peer, raw)) = sender.poll_output() {
                match Segment::parse(&raw) {
                    Ok((seg, consumed)) if consumed == raw.len() => {
                        if matches!(seg.body, SegmentBody::CancelSender { .. }) {
                            obs.cs_emitted_count += 1;
                            obs.sender_initiated_cancel = true;
                            emitted_cs = true;
                        }
                    }
                    _ => {
                        obs.unparseable_segment_emitted = true;
                    }
                }
                net_push(&mut obs.net_s2r, raw);
            }
            while let Some(notice) = sender.poll_notice() {
                match notice {
                    Notice::TransmissionSessionCompleted { .. } => {
                        obs.sender_completed = obs.sender_completed.saturating_add(1);
                    }
                    Notice::TransmissionSessionCancelled { .. } => {
                        obs.sender_cancelled = obs.sender_cancelled.saturating_add(1);
                    }
                    _ => {}
                }
            }
            emitted_cs
        };

        let drain_receiver =
            |receiver: &mut Engine, obs: &mut Suite1Obs, closed_before: bool| -> bool {
                let mut emitted_cr = false;
                while let Some((_peer, raw)) = receiver.poll_output() {
                    match Segment::parse(&raw) {
                        Ok((seg, consumed)) if consumed == raw.len() => match seg.body {
                            SegmentBody::CancelReceiver { .. } => {
                                obs.cr_emitted_count += 1;
                                obs.recv_initiated_cancel = true;
                                emitted_cr = true;
                            }
                            SegmentBody::Report(rs) => {
                                let serial = rs.report_serial.get();
                                if closed_before {
                                    let fresh_serial =
                                        !obs.recv_emitted_rs_serials.contains(&serial);
                                    let full_scope = rs.lower_bound == 0
                                        && rs.upper_bound == payload.len() as u64;
                                    let accepted_by_probe = if payload.len() == 8 {
                                        probe_sender_accepts_closed_rs(session_id, payload, &raw)
                                    } else {
                                        true
                                    };
                                    if !fresh_serial || !full_scope || !accepted_by_probe {
                                        obs.closed_session_cp_rejected = true;
                                    }
                                }
                                obs.recv_emitted_rs_serials.insert(serial);
                            }
                            _ => {}
                        },
                        _ => {
                            obs.unparseable_segment_emitted = true;
                        }
                    }
                    net_push(&mut obs.net_r2s, raw);
                }
                while let Some(notice) = receiver.poll_notice() {
                    match notice {
                        Notice::RedPartReceived { data, .. } => {
                            obs.red_deliveries = obs.red_deliveries.saturating_add(1);
                            if data != payload {
                                obs.delivered_red_data_ok = false;
                            }
                        }
                        Notice::TransmissionSessionCancelled { .. } => {
                            obs.recv_cancelled = obs.recv_cancelled.saturating_add(1);
                        }
                        _ => {}
                    }
                }
                emitted_cr
            };

        let _ = drain_sender(&mut sender, &mut obs);
        let _ = drain_receiver(&mut receiver, &mut obs, false);

        for action in trace {
            match *action {
                Suite1Action::DeliverS2R(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_s2r, idx) {
                        let was_active = receiver.active_recv_sessions() > 0;
                        let closed_before = obs.recv_closed;
                        if let Ok((seg, _)) = Segment::parse(&raw)
                            && was_active
                            && matches!(
                                seg.body,
                                SegmentBody::CancelSender { .. } | SegmentBody::CancelAckReceiver
                            )
                        {
                            obs.recv_cancel_aborted_by_peer = true;
                        }
                        let _ = receiver.handle_incoming_segment(SENDER_ID, &raw, now);
                        let e = obs.s2r_delivered_hist.entry(raw).or_insert(0);
                        *e = e.saturating_add(1).min(3);
                        let _ = drain_receiver(&mut receiver, &mut obs, closed_before);
                    }
                }
                Suite1Action::DropS2R(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_s2r, idx) {
                        let is_cancel = Segment::parse(&raw).is_ok_and(|(s, _)| {
                            matches!(
                                s.body,
                                SegmentBody::CancelSender { .. } | SegmentBody::CancelAckReceiver
                            )
                        });
                        if !is_cancel {
                            obs.data_drop_budget = obs.data_drop_budget.saturating_sub(1);
                        }
                    }
                }
                Suite1Action::DupS2R(idx) => {
                    if obs.dup_budget > 0 && net_dup_index(&mut obs.net_s2r, idx) {
                        obs.dup_budget -= 1;
                    }
                }
                Suite1Action::DeliverR2S(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_r2s, idx) {
                        let was_active = sender.active_send_sessions() > 0;
                        if let Ok((seg, _)) = Segment::parse(&raw)
                            && was_active
                            && matches!(
                                seg.body,
                                SegmentBody::CancelReceiver { .. } | SegmentBody::CancelAckSender
                            )
                        {
                            obs.sender_cancel_aborted_by_peer = true;
                        }
                        let _ = sender.handle_incoming_segment(RECEIVER_ID, &raw, now);
                        let e = obs.r2s_delivered_hist.entry(raw).or_insert(0);
                        *e = e.saturating_add(1).min(3);
                        let _ = drain_sender(&mut sender, &mut obs);
                    }
                }
                Suite1Action::DropR2S(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_r2s, idx) {
                        let is_cancel = Segment::parse(&raw).is_ok_and(|(s, _)| {
                            matches!(
                                s.body,
                                SegmentBody::CancelReceiver { .. } | SegmentBody::CancelAckSender
                            )
                        });
                        if !is_cancel {
                            obs.data_drop_budget = obs.data_drop_budget.saturating_sub(1);
                        }
                    }
                }
                Suite1Action::DupR2S(idx) => {
                    if obs.dup_budget > 0 && net_dup_index(&mut obs.net_r2s, idx) {
                        obs.dup_budget -= 1;
                    }
                }
                Suite1Action::AdvanceToNextTimer => {
                    let next_dl =
                        match (sender.next_timer_deadline(), receiver.next_timer_deadline()) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                    if let Some(dl) = next_dl {
                        now = now.max(dl);
                        let s_active_before = sender.active_send_sessions() > 0;
                        let s_cancel_before = obs.sender_initiated_cancel;
                        let r_active_before = receiver.active_recv_sessions() > 0;
                        let r_cancel_before = obs.recv_initiated_cancel;
                        let r_closed_before = obs.recv_closed;

                        sender.handle_timer_tick(now);
                        receiver.handle_timer_tick(now);

                        let s_emitted_cs = drain_sender(&mut sender, &mut obs);
                        let r_emitted_cr = drain_receiver(&mut receiver, &mut obs, r_closed_before);

                        // AUD-07 check: initiating cancel via timer (incl. inactivity) MUST keep
                        // the session active and arm a Cancel retry timer when cancel_rtx_limit > 0.
                        if s_active_before
                            && !s_cancel_before
                            && s_emitted_cs
                            && cancel_rtx_limit > 0
                            && (sender.active_send_sessions() == 0
                                || sender.next_timer_deadline().is_none())
                        {
                            obs.inactivity_cancel_missing_timer = true;
                        }
                        if r_active_before
                            && !r_cancel_before
                            && r_emitted_cr
                            && cancel_rtx_limit > 0
                            && (receiver.active_recv_sessions() == 0
                                || receiver.next_timer_deadline().is_none())
                        {
                            obs.inactivity_cancel_missing_timer = true;
                        }
                    }
                }
                Suite1Action::InjectZeroLenCpAtOffset0 => {
                    obs.zero_cp_injected = true;
                    let closed_before = obs.recv_closed;
                    let zero_cp = Segment {
                        session: session_id,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Data(DataSegment {
                            client_service: CLIENT_SERVICE,
                            offset: 0,
                            kind: DataSegKind::RedCp(Checkpoint {
                                serial: NonZeroU64::new(99).expect("nonzero"),
                                report_serial: 0,
                            }),
                            data: &[],
                        }),
                    };
                    let _ =
                        receiver.handle_incoming_segment(SENDER_ID, &zero_cp.encode_to_vec(), now);
                    let _ = drain_receiver(&mut receiver, &mut obs, closed_before);
                }
                Suite1Action::InjectLateCpOnClosedRecv => {
                    obs.late_cp_injected = true;
                    let closed_before = obs.recv_closed;
                    let late_cp = Segment {
                        session: session_id,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Data(DataSegment {
                            client_service: CLIENT_SERVICE,
                            offset: 0,
                            kind: DataSegKind::RedCp(Checkpoint {
                                serial: NonZeroU64::new(77).expect("nonzero"),
                                report_serial: 0,
                            }),
                            data: &Self::PAYLOAD[..4],
                        }),
                    };
                    let _ =
                        receiver.handle_incoming_segment(SENDER_ID, &late_cp.encode_to_vec(), now);
                    let _ = drain_receiver(&mut receiver, &mut obs, closed_before);
                }
            }

            if obs.red_deliveries >= 1
                && receiver.active_recv_sessions() == 0
                && obs.recv_cancelled == 0
            {
                obs.recv_closed = true;
            }

            // AUD-07 uniform retry count check: 1 + cancel_rtx_limit total transmissions on exhaustion
            let expected_total = 1 + cancel_rtx_limit;
            if obs.cs_emitted_count > expected_total || obs.cr_emitted_count > expected_total {
                obs.cancel_retry_mismatch = true;
            }
            if obs.sender_initiated_cancel
                && !obs.sender_cancel_aborted_by_peer
                && sender.active_send_sessions() == 0
                && obs.cs_emitted_count != expected_total
            {
                obs.cancel_retry_mismatch = true;
            }
            if obs.recv_initiated_cancel
                && !obs.recv_cancel_aborted_by_peer
                && receiver.active_recv_sessions() == 0
                && obs.cr_emitted_count != expected_total
            {
                obs.cancel_retry_mismatch = true;
            }
        }

        obs.now = now;
        obs.sender_active = sender.active_send_sessions();
        obs.recv_active = receiver.active_recv_sessions();
        obs.sender_next_dl = sender.next_timer_deadline();
        obs.recv_next_dl = receiver.next_timer_deadline();
        obs.recv_total_red_bytes = receiver.total_red_bytes();
        obs.recv_sum_red_bytes = receiver.sum_recv_red_bytes();
        obs.sender_seen_rs_count = sender.max_active_report_serials_seen();
        obs
    }
}

impl Model for RedLifecycleModel {
    type State = ReplayState<Suite1Action, Suite1Obs>;
    type Action = Suite1Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            ReplayState {
                trace: Vec::new(),
                obs: Self::replay(Suite1Variant::Standard, &[]),
            },
            ReplayState {
                trace: Vec::new(),
                obs: Self::replay(Suite1Variant::ShortInactivity, &[]),
            },
            ReplayState {
                trace: Vec::new(),
                obs: Self::replay(Suite1Variant::ZeroLenCp, &[]),
            },
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;

        // Variant ZeroLenCp always starts by injecting the 0-length CP at offset 0 (AUD-06)
        if obs.variant == Suite1Variant::ZeroLenCp && !obs.zero_cp_injected {
            actions.push(Suite1Action::InjectZeroLenCpAtOffset0);
            return;
        }

        for (idx, raw) in obs.net_s2r.keys().enumerate() {
            actions.push(Suite1Action::DeliverS2R(idx));
            let is_cancel = Segment::parse(raw).is_ok_and(|(s, _)| {
                matches!(
                    s.body,
                    SegmentBody::CancelSender { .. } | SegmentBody::CancelAckReceiver
                )
            });
            if is_cancel || obs.data_drop_budget > 0 {
                actions.push(Suite1Action::DropS2R(idx));
            }
            let is_cp_or_ra = Segment::parse(raw).is_ok_and(|(s, _)| match &s.body {
                SegmentBody::Data(ds) => ds.kind.checkpoint().is_some(),
                SegmentBody::ReportAck { .. } => true,
                _ => false,
            });
            if obs.dup_budget > 0 && is_cp_or_ra && net_total_packets(&obs.net_s2r) < 3 {
                actions.push(Suite1Action::DupS2R(idx));
            }
        }
        for (idx, raw) in obs.net_r2s.keys().enumerate() {
            actions.push(Suite1Action::DeliverR2S(idx));
            let is_cancel = Segment::parse(raw).is_ok_and(|(s, _)| {
                matches!(
                    s.body,
                    SegmentBody::CancelReceiver { .. } | SegmentBody::CancelAckSender
                )
            });
            if is_cancel || obs.data_drop_budget > 0 {
                actions.push(Suite1Action::DropR2S(idx));
            }
            let is_rs =
                Segment::parse(raw).is_ok_and(|(s, _)| matches!(s.body, SegmentBody::Report(_)));
            if obs.dup_budget > 0 && is_rs && net_total_packets(&obs.net_r2s) < 3 {
                actions.push(Suite1Action::DupR2S(idx));
            }
        }

        if (obs.sender_next_dl.is_some() || obs.recv_next_dl.is_some())
            && obs.net_s2r.is_empty()
            && obs.net_r2s.is_empty()
        {
            actions.push(Suite1Action::AdvanceToNextTimer);
        }

        // Inject late non-EORP checkpoint on closed Receiver once (AUD-02)
        if obs.variant == Suite1Variant::Standard
            && obs.recv_closed
            && !obs.late_cp_injected
            && obs.net_s2r.is_empty()
            && obs.net_r2s.is_empty()
        {
            actions.push(Suite1Action::InjectLateCpOnClosedRecv);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let obs = Self::replay(last_state.obs.variant, &trace);
        Some(ReplayState { trace, obs })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("no_premature_completion", |_, s| {
                s.obs.sender_completed == 0
                    || (s.obs.red_deliveries >= 1 && s.obs.delivered_red_data_ok)
            }),
            Property::<Self>::always("at_most_once_delivery", |_, s| {
                s.obs.red_deliveries <= 1
                    && s.obs.sender_completed <= 1
                    && s.obs.delivered_red_data_ok
                    && s.obs.recv_total_red_bytes == s.obs.recv_sum_red_bytes
            }),
            Property::<Self>::always("all_emitted_segments_parseable", |_, s| {
                !s.obs.unparseable_segment_emitted
            }),
            Property::<Self>::always("closed_session_cp_accepted_by_sender", |_, s| {
                !s.obs.closed_session_cp_rejected
            }),
            Property::<Self>::always("inactivity_arms_cancel_retry", |_, s| {
                !s.obs.inactivity_cancel_missing_timer
            }),
            Property::<Self>::always("cancel_retry_count_uniform", |_, s| {
                !s.obs.cancel_retry_mismatch
            }),
            Property::<Self>::eventually("eventually_both_terminated", |_, s| {
                s.obs.both_terminated()
            }),
        ]
    }
}

#[test]
fn stateright_red_session_lifecycle_and_cancel() {
    let report = run_bfs_and_report(
        "Suite 1: RedLifecycleModel (AUD-02, AUD-06, AUD-07, safety & liveness)",
        RedLifecycleModel,
        None,
    );
    let failures = report.failed_properties();
    assert!(
        failures.is_empty(),
        "Suite 1 property violations detected: {failures:?}"
    );
}

// =============================================================================
// SUITE 2: Bounded Outbound Queue (AUD-01), Report Tiling (AUD-03), Report Cap (AUD-10a)
// =============================================================================

// --- Sub-model 2A: Bounded max_outbound_segments (AUD-01) ---

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum OutboundAction {
    QueueBulkGreen,
    RequestOversizedRed,
    RequestOversizedGreen,
    DeliverInboundRs,
    DrainAllOutbound,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OutboundObs {
    bulk_green_attempts: u8,
    oversized_red_done: bool,
    oversized_green_done: bool,
    inbound_rs_count: u8,
    outbound_len: usize,
    active_send_sessions: usize,
    queued_data_sessions: Vec<(SessionId, usize, bool)>, // (sid, expected_segs, is_red)
    pending_ra_serials: BTreeSet<u64>,
    ctrl_queued_behind_data: bool,

    // Violation latches
    silent_cp_or_eob_drop: bool,
    false_green_completion: bool,
    dropped_report_ack: bool,
    ctrl_starved_behind_data: bool,
    unparseable_segment: bool,
}

struct OutboundQueueModel;

impl OutboundQueueModel {
    fn replay(trace: &[OutboundAction]) -> OutboundObs {
        let mut engine = Engine::new(EngineConfig {
            engine_id: SENDER_ID,
            max_segment_payload_len: 4,
            max_outbound_segments: 8,
            ..EngineConfig::default()
        });
        let mut now = BASE_TIME;

        // Start one small active Red session (8 bytes = 2 segments) and drain its data
        // so the sender has an active session awaiting a ReportSegment.
        let small_red_sid = engine
            .request_transmission(
                RECEIVER_ID,
                CLIENT_SERVICE,
                Bytes::from_static(b"12345678"),
                8,
                now,
            )
            .expect("small red session fits");
        while engine.poll_output().is_some() {}
        while engine.poll_notice().is_some() {}

        let mut obs = OutboundObs {
            bulk_green_attempts: 0,
            oversized_red_done: false,
            oversized_green_done: false,
            inbound_rs_count: 0,
            outbound_len: 0,
            active_send_sessions: engine.active_send_sessions(),
            queued_data_sessions: Vec::new(),
            pending_ra_serials: BTreeSet::new(),
            ctrl_queued_behind_data: false,
            silent_cp_or_eob_drop: false,
            false_green_completion: false,
            dropped_report_ack: false,
            ctrl_starved_behind_data: false,
            unparseable_segment: false,
        };
        let mut completed_green_sids: BTreeSet<SessionId> = BTreeSet::new();

        for action in trace {
            now += 10;
            match action {
                OutboundAction::QueueBulkGreen => {
                    obs.bulk_green_attempts += 1;
                    if let Ok(sid) = engine.request_transmission(
                        RECEIVER_ID,
                        CLIENT_SERVICE,
                        Bytes::from_static(b"GREENBLK"), // 8 bytes = 2 segs
                        0,
                        now,
                    ) {
                        obs.queued_data_sessions.push((sid, 2, false));
                    }
                    while let Some(notice) = engine.poll_notice() {
                        if let Notice::TransmissionSessionCompleted { session } = notice {
                            completed_green_sids.insert(session);
                        }
                    }
                }
                OutboundAction::RequestOversizedRed => {
                    obs.oversized_red_done = true;
                    let big = vec![0xAAu8; 40]; // 10 segments > max_outbound_segments (8)
                    if let Ok(sid) = engine.request_transmission(
                        RECEIVER_ID,
                        CLIENT_SERVICE,
                        Bytes::from(big),
                        40,
                        now,
                    ) {
                        obs.queued_data_sessions.push((sid, 10, true));
                    }
                    while engine.poll_notice().is_some() {}
                }
                OutboundAction::RequestOversizedGreen => {
                    obs.oversized_green_done = true;
                    let big = vec![0xBBu8; 40]; // 10 segments > max_outbound_segments (8)
                    if let Ok(sid) = engine.request_transmission(
                        RECEIVER_ID,
                        CLIENT_SERVICE,
                        Bytes::from(big),
                        0,
                        now,
                    ) {
                        obs.queued_data_sessions.push((sid, 10, false));
                    }
                    while let Some(notice) = engine.poll_notice() {
                        if let Notice::TransmissionSessionCompleted { session } = notice {
                            completed_green_sids.insert(session);
                        }
                    }
                }
                OutboundAction::DeliverInboundRs => {
                    obs.inbound_rs_count += 1;
                    let rs_serial = u64::from(obs.inbound_rs_count);
                    if !obs.queued_data_sessions.is_empty() {
                        obs.ctrl_queued_behind_data = true;
                    }
                    let rs = Segment {
                        session: small_red_sid,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Report(ReportSegment {
                            report_serial: NonZeroU64::new(rs_serial).expect("nonzero"),
                            checkpoint_serial: 1,
                            upper_bound: 8,
                            lower_bound: 0,
                            claims: vec![ReceptionClaim {
                                offset: 0,
                                length: 8,
                            }],
                        }),
                    };
                    let _ = engine.handle_incoming_segment(RECEIVER_ID, &rs.encode_to_vec(), now);
                    obs.pending_ra_serials.insert(rs_serial);
                    while engine.poll_notice().is_some() {}
                }
                OutboundAction::DrainAllOutbound => {
                    let mut drained_counts: BTreeMap<SessionId, (usize, bool, bool)> =
                        BTreeMap::new();
                    let mut drained_ras: BTreeSet<u64> = BTreeSet::new();
                    let mut saw_bulk_data_before_ra = false;
                    let mut seen_any_data = false;

                    while let Some((_peer, raw)) = engine.poll_output() {
                        match Segment::parse(&raw) {
                            Ok((seg, consumed)) if consumed == raw.len() => match seg.body {
                                SegmentBody::Data(ds) => {
                                    seen_any_data = true;
                                    let entry = drained_counts
                                        .entry(seg.session)
                                        .or_insert((0, false, false));
                                    entry.0 += 1;
                                    if ds.kind.checkpoint().is_some() {
                                        entry.1 = true;
                                    }
                                    if ds.kind.is_eob() {
                                        entry.2 = true;
                                    }
                                }
                                SegmentBody::ReportAck { report_serial } => {
                                    if seen_any_data {
                                        saw_bulk_data_before_ra = true;
                                    }
                                    drained_ras.insert(report_serial);
                                }
                                _ => {}
                            },
                            _ => {
                                obs.unparseable_segment = true;
                            }
                        }
                    }

                    // Verify every accepted data block emitted all segments + trailing CP/EOB
                    for (sid, expected_segs, is_red) in obs.queued_data_sessions.drain(..) {
                        let (count, has_cp, has_eob) = drained_counts
                            .get(&sid)
                            .copied()
                            .unwrap_or((0, false, false));
                        if count != expected_segs || !has_eob || (is_red && !has_cp) {
                            obs.silent_cp_or_eob_drop = true;
                        }
                        if !is_red && completed_green_sids.contains(&sid) && !has_eob {
                            obs.false_green_completion = true;
                        }
                    }

                    // Verify every inbound RS received its unconditional RA without drop or starvation
                    for expected_serial in &obs.pending_ra_serials {
                        if !drained_ras.contains(expected_serial) {
                            obs.dropped_report_ack = true;
                        }
                    }
                    if obs.ctrl_queued_behind_data
                        && !obs.pending_ra_serials.is_empty()
                        && saw_bulk_data_before_ra
                    {
                        obs.ctrl_starved_behind_data = true;
                    }
                    obs.pending_ra_serials.clear();
                    obs.ctrl_queued_behind_data = false;
                }
            }
        }

        obs.outbound_len = engine.outbound_len();
        obs.active_send_sessions = engine.active_send_sessions();
        obs
    }
}

impl Model for OutboundQueueModel {
    type State = ReplayState<OutboundAction, OutboundObs>;
    type Action = OutboundAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![ReplayState {
            trace: Vec::new(),
            obs: Self::replay(&[]),
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;
        if obs.bulk_green_attempts < 4 {
            actions.push(OutboundAction::QueueBulkGreen);
        }
        if !obs.oversized_red_done {
            actions.push(OutboundAction::RequestOversizedRed);
        }
        if !obs.oversized_green_done {
            actions.push(OutboundAction::RequestOversizedGreen);
        }
        if obs.inbound_rs_count < 2 {
            actions.push(OutboundAction::DeliverInboundRs);
        }
        if obs.outbound_len > 0
            || !obs.queued_data_sessions.is_empty()
            || !obs.pending_ra_serials.is_empty()
        {
            actions.push(OutboundAction::DrainAllOutbound);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let obs = Self::replay(&trace);
        Some(ReplayState { trace, obs })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("no_silent_cp_or_eob_drop", |_, s| {
                !s.obs.silent_cp_or_eob_drop && !s.obs.unparseable_segment
            }),
            Property::<Self>::always("no_false_green_completion", |_, s| {
                !s.obs.false_green_completion
            }),
            Property::<Self>::always("no_dropped_report_ack", |_, s| !s.obs.dropped_report_ack),
            Property::<Self>::always("ctrl_priority_over_bulk_data", |_, s| {
                !s.obs.ctrl_starved_behind_data
            }),
        ]
    }
}

// --- Sub-model 2B: Split ReportSegment Contiguous Tiling (AUD-03) ---

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum TilingAction {
    DeliverSeg(usize),
    DropSeg(usize),
    DeliverSplitReportsToSender,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TilingObs {
    decided_mask: u8,
    delivered_mask: u8,
    reports_emitted: usize,
    reports_delivered_to_sender: bool,

    // Violation latches
    unparseable_report: bool,
    tiling_gap_detected: bool,
    missing_byte_not_retransmitted: bool,
}

struct ReportTilingModel;

impl ReportTilingModel {
    const PAYLOAD: &'static [u8] = b"0123456789ABCDEFGHIJ"; // 20 bytes -> 5 segments of 4 bytes

    fn replay(trace: &[TilingAction]) -> TilingObs {
        let mut sender = Engine::new(EngineConfig {
            engine_id: SENDER_ID,
            max_segment_payload_len: 4,
            max_claims_per_report: 2,
            ..EngineConfig::default()
        });
        let mut receiver = Engine::new(EngineConfig {
            engine_id: RECEIVER_ID,
            max_segment_payload_len: 4,
            max_claims_per_report: 2,
            max_reports_per_session: 8,
            ..EngineConfig::default()
        });
        let now = BASE_TIME;

        let _sid = sender
            .request_transmission(
                RECEIVER_ID,
                CLIENT_SERVICE,
                Bytes::from_static(Self::PAYLOAD),
                Self::PAYLOAD.len() as u64,
                now,
            )
            .expect("20-byte transmission");
        let mut init_segs = Vec::new();
        while let Some((_peer, raw)) = sender.poll_output() {
            init_segs.push(raw);
        }
        assert_eq!(init_segs.len(), 5);

        let mut obs = TilingObs {
            decided_mask: 0,
            delivered_mask: 0,
            reports_emitted: 0,
            reports_delivered_to_sender: false,
            unparseable_report: false,
            tiling_gap_detected: false,
            missing_byte_not_retransmitted: false,
        };
        let mut raw_reports: Vec<Vec<u8>> = Vec::new();
        let mut parsed_reports: Vec<ReportSegment> = Vec::new();

        for action in trace {
            match *action {
                TilingAction::DeliverSeg(idx) => {
                    obs.decided_mask |= 1 << idx;
                    obs.delivered_mask |= 1 << idx;
                    let _ = receiver.handle_incoming_segment(SENDER_ID, &init_segs[idx], now);
                    while let Some((_peer, raw)) = receiver.poll_output() {
                        match Segment::parse(&raw) {
                            Ok((seg, consumed)) if consumed == raw.len() => {
                                if let SegmentBody::Report(rs) = seg.body {
                                    parsed_reports.push(rs);
                                    raw_reports.push(raw);
                                }
                            }
                            _ => {
                                obs.unparseable_report = true;
                            }
                        }
                    }
                    // When checkpoint (seg 4, offset 16..20) was delivered, check contiguous tiling
                    if idx == 4 && !parsed_reports.is_empty() {
                        let mut sorted = parsed_reports.clone();
                        sorted.sort_by_key(|r| r.lower_bound);
                        if sorted[0].lower_bound != 0
                            || sorted.last().map(|r| r.upper_bound) != Some(20)
                        {
                            obs.tiling_gap_detected = true;
                        }
                        for pair in sorted.windows(2) {
                            if pair[0].upper_bound != pair[1].lower_bound {
                                obs.tiling_gap_detected = true;
                            }
                        }
                    }
                }
                TilingAction::DropSeg(idx) => {
                    obs.decided_mask |= 1 << idx;
                }
                TilingAction::DeliverSplitReportsToSender => {
                    obs.reports_delivered_to_sender = true;
                    let mut retransmitted_bytes = [false; 20];
                    for raw in &raw_reports {
                        let _ = sender.handle_incoming_segment(RECEIVER_ID, raw, now + 10);
                    }
                    while let Some((_peer, raw)) = sender.poll_output() {
                        if let Ok((seg, _)) = Segment::parse(&raw)
                            && let SegmentBody::Data(ds) = seg.body
                        {
                            let start = ds.offset as usize;
                            let end = (start + ds.data.len()).min(20);
                            for slot in &mut retransmitted_bytes[start..end] {
                                *slot = true;
                            }
                        }
                    }
                    // Every missing byte in [0..20) MUST have been retransmitted in this single round
                    for seg_idx in 0..5usize {
                        if (obs.delivered_mask & (1 << seg_idx)) == 0 {
                            let start = seg_idx * 4;
                            for b in &retransmitted_bytes[start..start + 4] {
                                if !*b {
                                    obs.missing_byte_not_retransmitted = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        obs.reports_emitted = raw_reports.len();
        obs
    }
}

impl Model for ReportTilingModel {
    type State = ReplayState<TilingAction, TilingObs>;
    type Action = TilingAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![ReplayState {
            trace: Vec::new(),
            obs: Self::replay(&[]),
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;
        // Decide segments 0..4 in canonical index order (still covers all 2^4 = 16 subsets,
        // including the exact 3-disjoint-chunk pattern {seg0, seg2, seg4}!)
        if let Some(next_idx) = (0..4usize).find(|i| (obs.decided_mask & (1 << i)) == 0) {
            actions.push(TilingAction::DeliverSeg(next_idx));
            actions.push(TilingAction::DropSeg(next_idx));
            return;
        }
        // Finally deliver the checkpoint segment (seg 4: [16..20) RedCpEorpEob)
        if (obs.decided_mask & (1 << 4)) == 0 {
            actions.push(TilingAction::DeliverSeg(4));
            return;
        }
        if obs.reports_emitted > 0 && !obs.reports_delivered_to_sender {
            actions.push(TilingAction::DeliverSplitReportsToSender);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let obs = Self::replay(&trace);
        Some(ReplayState { trace, obs })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("all_split_reports_parseable", |_, s| {
                !s.obs.unparseable_report
            }),
            Property::<Self>::always("split_report_contiguous_tiling", |_, s| {
                !s.obs.tiling_gap_detected
            }),
            Property::<Self>::always("all_missing_bytes_retransmitted_in_single_round", |_, s| {
                !s.obs.missing_byte_not_retransmitted
            }),
        ]
    }
}

// --- Sub-model 2C: Repeated ACKed Report Cycles vs max_reports_per_session (AUD-10a) ---

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ReportCapAction {
    /// Deliver only the trailing CP segment from current Sender outbound wave (dropping earlier
    /// data segments so another report cycle is needed).
    DeliverCpOnly,
    /// Deliver all remaining segments from current Sender outbound wave.
    DeliverAllDataAndCp,
    /// Deliver latest RS to Sender (generating RA + next retransmit wave).
    DeliverRsToSender,
    /// Deliver pending RA to Receiver (acknowledging active RS before next CP).
    DeliverRaToReceiver,
    /// Drop pending RA so unacked reports genuinely accumulate toward max_reports_per_session.
    DropRa,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ReportCapObs {
    wave_data_count: usize,
    pending_rs: bool,
    pending_ra: bool,
    unacked_reports: usize,
    acked_reports_total: usize,
    recv_cancelled_reason: Option<CancelReason>,
    red_delivered: bool,
    sender_completed: bool,
    spurious_rlexc: bool,
}

struct AckedReportCapModel;

impl AckedReportCapModel {
    const PAYLOAD: &'static [u8] = b"0123456789ABCDEF"; // 16 bytes = 4 segments of 4 bytes
    const MAX_REPORTS: usize = 2;

    fn replay(trace: &[ReportCapAction]) -> ReportCapObs {
        let mut sender = Engine::new(EngineConfig {
            engine_id: SENDER_ID,
            max_segment_payload_len: 4,
            max_rxmt_cycles: 10,
            checkpoint_rtx_limit: 5,
            report_rtx_limit: 5,
            ..EngineConfig::default()
        });
        let mut receiver = Engine::new(EngineConfig {
            engine_id: RECEIVER_ID,
            max_segment_payload_len: 4,
            max_reports_per_session: Self::MAX_REPORTS,
            max_rxmt_cycles: 10,
            checkpoint_rtx_limit: 5,
            report_rtx_limit: 5,
            ..EngineConfig::default()
        });
        let mut now = BASE_TIME;

        let _sid = sender
            .request_transmission(
                RECEIVER_ID,
                CLIENT_SERVICE,
                Bytes::from_static(Self::PAYLOAD),
                Self::PAYLOAD.len() as u64,
                now,
            )
            .expect("16-byte red transmission");

        let mut wave_data: Vec<Vec<u8>> = Vec::new();
        while let Some((_peer, raw)) = sender.poll_output() {
            wave_data.push(raw);
        }
        let mut pending_rs: Option<Vec<u8>> = None;
        let mut pending_ra: Option<Vec<u8>> = None;
        let mut unacked_reports: usize = 0;
        let mut acked_reports_total: usize = 0;
        let mut recv_cancelled_reason: Option<CancelReason> = None;
        let mut red_delivered = false;
        let mut sender_completed = false;
        let mut spurious_rlexc = false;

        let drain_recv_notices = |receiver: &mut Engine,
                                  unacked_before_cp: usize,
                                  recv_cancelled_reason: &mut Option<CancelReason>,
                                  red_delivered: &mut bool,
                                  spurious_rlexc: &mut bool| {
            while let Some(notice) = receiver.poll_notice() {
                match notice {
                    Notice::RedPartReceived { .. } => *red_delivered = true,
                    Notice::TransmissionSessionCancelled { reason, .. } => {
                        *recv_cancelled_reason = Some(reason);
                        if reason == CancelReason::Rlexc && unacked_before_cp < Self::MAX_REPORTS {
                            *spurious_rlexc = true;
                        }
                    }
                    _ => {}
                }
            }
        };

        for action in trace {
            now += 10;
            match action {
                ReportCapAction::DeliverCpOnly => {
                    if let Some(cp_raw) = wave_data.pop() {
                        wave_data.clear();
                        let unacked_before = unacked_reports;
                        let _ = receiver.handle_incoming_segment(SENDER_ID, &cp_raw, now);
                        while let Some((_peer, raw)) = receiver.poll_output() {
                            if let Ok((seg, _)) = Segment::parse(&raw)
                                && matches!(seg.body, SegmentBody::Report(_))
                            {
                                pending_rs = Some(raw);
                                unacked_reports += 1;
                            }
                        }
                        drain_recv_notices(
                            &mut receiver,
                            unacked_before,
                            &mut recv_cancelled_reason,
                            &mut red_delivered,
                            &mut spurious_rlexc,
                        );
                    }
                }
                ReportCapAction::DeliverAllDataAndCp => {
                    let unacked_before = unacked_reports;
                    for raw in wave_data.drain(..) {
                        let _ = receiver.handle_incoming_segment(SENDER_ID, &raw, now);
                    }
                    while let Some((_peer, raw)) = receiver.poll_output() {
                        if let Ok((seg, _)) = Segment::parse(&raw)
                            && matches!(seg.body, SegmentBody::Report(_))
                        {
                            pending_rs = Some(raw);
                            unacked_reports += 1;
                        }
                    }
                    drain_recv_notices(
                        &mut receiver,
                        unacked_before,
                        &mut recv_cancelled_reason,
                        &mut red_delivered,
                        &mut spurious_rlexc,
                    );
                }
                ReportCapAction::DeliverRsToSender => {
                    if let Some(rs_raw) = pending_rs.take() {
                        let _ = sender.handle_incoming_segment(RECEIVER_ID, &rs_raw, now);
                        while let Some((_peer, raw)) = sender.poll_output() {
                            if let Ok((seg, _)) = Segment::parse(&raw) {
                                match seg.body {
                                    SegmentBody::ReportAck { .. } => pending_ra = Some(raw),
                                    SegmentBody::Data(_) => wave_data.push(raw),
                                    _ => {}
                                }
                            }
                        }
                        while let Some(notice) = sender.poll_notice() {
                            if matches!(notice, Notice::TransmissionSessionCompleted { .. }) {
                                sender_completed = true;
                            }
                        }
                    }
                }
                ReportCapAction::DeliverRaToReceiver => {
                    if let Some(ra_raw) = pending_ra.take() {
                        let _ = receiver.handle_incoming_segment(SENDER_ID, &ra_raw, now);
                        unacked_reports = unacked_reports.saturating_sub(1);
                        acked_reports_total += 1;
                        while receiver.poll_output().is_some() {}
                        drain_recv_notices(
                            &mut receiver,
                            unacked_reports,
                            &mut recv_cancelled_reason,
                            &mut red_delivered,
                            &mut spurious_rlexc,
                        );
                    }
                }
                ReportCapAction::DropRa => {
                    pending_ra = None;
                }
            }
        }

        ReportCapObs {
            wave_data_count: wave_data.len(),
            pending_rs: pending_rs.is_some(),
            pending_ra: pending_ra.is_some(),
            unacked_reports,
            acked_reports_total,
            recv_cancelled_reason,
            red_delivered,
            sender_completed,
            spurious_rlexc,
        }
    }
}

impl Model for AckedReportCapModel {
    type State = ReplayState<ReportCapAction, ReportCapObs>;
    type Action = ReportCapAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![ReplayState {
            trace: Vec::new(),
            obs: Self::replay(&[]),
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;
        if obs.recv_cancelled_reason.is_some() || (obs.red_delivered && obs.sender_completed) {
            return;
        }
        if obs.pending_ra {
            actions.push(ReportCapAction::DeliverRaToReceiver);
            actions.push(ReportCapAction::DropRa);
            return;
        }
        if obs.pending_rs {
            actions.push(ReportCapAction::DeliverRsToSender);
            return;
        }
        if obs.wave_data_count > 1 {
            actions.push(ReportCapAction::DeliverCpOnly);
            actions.push(ReportCapAction::DeliverAllDataAndCp);
        } else if obs.wave_data_count == 1 {
            actions.push(ReportCapAction::DeliverAllDataAndCp);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let obs = Self::replay(&trace);
        Some(ReplayState { trace, obs })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("acked_reports_no_spurious_rlexc", |_, s| {
                !s.obs.spurious_rlexc
            }),
            Property::<Self>::sometimes("exceeding_cap_with_acked_reports_completes", |_, s| {
                s.obs.acked_reports_total >= 3 && s.obs.red_delivered && s.obs.sender_completed
            }),
        ]
    }
}

#[test]
fn stateright_outbound_queue_tiling_and_report_cap() {
    let r1 = run_bfs_and_report(
        "Suite 2A: OutboundQueueModel (AUD-01 bounded outbound & ctrl priority)",
        OutboundQueueModel,
        None,
    );
    let r2 = run_bfs_and_report(
        "Suite 2B: ReportTilingModel (AUD-03 split ReportSegment contiguous tiling)",
        ReportTilingModel,
        None,
    );
    let r3 = run_bfs_and_report(
        "Suite 2C: AckedReportCapModel (AUD-10a ACKed reports vs max_reports_per_session)",
        AckedReportCapModel,
        None,
    );

    let mut all_failures = Vec::new();
    all_failures.extend(r1.failed_properties());
    all_failures.extend(r2.failed_properties());
    all_failures.extend(r3.failed_properties());
    assert!(
        all_failures.is_empty(),
        "Suite 2 property violations detected: {all_failures:?}"
    );
}

// =============================================================================
// SUITE 3: Adversarial Reorder, Mixed Red+Green, Concurrent Cancel & Premature EOB
// =============================================================================

// --- Sub-model 3A: Mixed Red+Green Block under Reordering & Adversarial EOB ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum MixedVariant {
    /// Legitimate 12-byte mixed block (8B Red + 4B GreenEob) under arbitrary reordering.
    ValidMixed,
    /// Legitimate 8-byte fully-Red EOB block plus adversarial trailing Green past RedCpEorpEob.
    FullyRedWithTrailingGreen,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum MixedAction {
    DeliverS2R(usize),
    DropS2R(usize),
    DeliverR2S(usize),
    DropR2S(usize),
    AdvanceToNextTimer,
    /// Inject a reordered GreenEob at offset 4 (overlapping Red [4..8)) before Red arrives.
    InjectReorderedOverlappingGreenEob,
    /// Inject a trailing Green segment at offset 8 after RedCpEorpEob [0..8) arrived.
    InjectTrailingGreenAfterRedEob,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MixedObs {
    variant: MixedVariant,
    at_init: bool,
    now: u64,
    net_s2r: BTreeMap<Vec<u8>, u8>,
    net_r2s: BTreeMap<Vec<u8>, u8>,
    s2r_delivered_hist: BTreeMap<Vec<u8>, u8>,
    r2s_delivered_hist: BTreeMap<Vec<u8>, u8>,
    drops: u8,
    injected_overlapping_green: bool,
    injected_trailing_green: bool,

    sender_active: usize,
    recv_active: usize,
    sender_next_dl: Option<u64>,
    recv_next_dl: Option<u64>,
    recv_total_red_bytes: usize,
    recv_sum_red_bytes: usize,

    red_deliveries: u8,
    red_delivered_eob: bool,
    red_data_ok: bool,
    green_offsets_delivered: BTreeSet<(u64, usize, bool)>,
    sender_completed: u8,
    recv_cancelled_reason: Option<CancelReason>,
    green_accepted_after_red_eob: bool,
}

struct MixedRedGreenAdversarialModel;

impl MixedRedGreenAdversarialModel {
    const MIXED_BLOCK: &'static [u8] = b"0123456789AB"; // 8B red + 4B green
    const RED_ONLY_BLOCK: &'static [u8] = b"01234567"; // 8B fully red

    fn replay(variant: MixedVariant, trace: &[MixedAction]) -> MixedObs {
        let cfg_s = EngineConfig {
            engine_id: SENDER_ID,
            max_segment_payload_len: 4,
            checkpoint_rtx_limit: 1,
            report_rtx_limit: 1,
            cancel_rtx_limit: 1,
            rtt_micros: 50,
            ack_margin_micros: 50,
            session_inactivity_timeout_micros: 250,
            max_rxmt_cycles: 2,
            ..EngineConfig::default()
        };
        let cfg_r = EngineConfig {
            engine_id: RECEIVER_ID,
            ..cfg_s.clone()
        };
        let mut sender = Engine::new(cfg_s);
        let mut receiver = Engine::new(cfg_r);
        let mut now = BASE_TIME;

        let (block, red_len) = match variant {
            MixedVariant::ValidMixed => (Self::MIXED_BLOCK, 8u64),
            MixedVariant::FullyRedWithTrailingGreen => (Self::RED_ONLY_BLOCK, 8u64),
        };
        let session_id = sender
            .request_transmission(
                RECEIVER_ID,
                CLIENT_SERVICE,
                Bytes::from_static(block),
                red_len,
                now,
            )
            .expect("transmission succeeds");

        let mut obs = MixedObs {
            variant,
            at_init: trace.is_empty(),
            now,
            net_s2r: BTreeMap::new(),
            net_r2s: BTreeMap::new(),
            s2r_delivered_hist: BTreeMap::new(),
            r2s_delivered_hist: BTreeMap::new(),
            drops: 0,
            injected_overlapping_green: false,
            injected_trailing_green: false,
            sender_active: 0,
            recv_active: 0,
            sender_next_dl: None,
            recv_next_dl: None,
            recv_total_red_bytes: 0,
            recv_sum_red_bytes: 0,
            red_deliveries: 0,
            red_delivered_eob: false,
            red_data_ok: true,
            green_offsets_delivered: BTreeSet::new(),
            sender_completed: 0,
            recv_cancelled_reason: None,
            green_accepted_after_red_eob: false,
        };

        let drain_sender = |sender: &mut Engine, obs: &mut MixedObs| {
            while let Some((_peer, raw)) = sender.poll_output() {
                net_push(&mut obs.net_s2r, raw);
            }
            while let Some(notice) = sender.poll_notice() {
                if matches!(notice, Notice::TransmissionSessionCompleted { .. }) {
                    obs.sender_completed = obs.sender_completed.saturating_add(1);
                }
            }
        };

        let drain_receiver = |receiver: &mut Engine, obs: &mut MixedObs| {
            while let Some((_peer, raw)) = receiver.poll_output() {
                net_push(&mut obs.net_r2s, raw);
            }
            while let Some(notice) = receiver.poll_notice() {
                match notice {
                    Notice::RedPartReceived { data, eob, .. } => {
                        obs.red_deliveries = obs.red_deliveries.saturating_add(1);
                        obs.red_delivered_eob = eob;
                        if data != block[..red_len as usize] {
                            obs.red_data_ok = false;
                        }
                    }
                    Notice::GreenSegmentArrived {
                        offset, data, eob, ..
                    } => {
                        if obs.red_delivered_eob {
                            obs.green_accepted_after_red_eob = true;
                        }
                        obs.green_offsets_delivered
                            .insert((offset, data.len(), eob));
                    }
                    Notice::TransmissionSessionCancelled { reason, .. } => {
                        obs.recv_cancelled_reason = Some(reason);
                    }
                    _ => {}
                }
            }
        };

        drain_sender(&mut sender, &mut obs);
        drain_receiver(&mut receiver, &mut obs);

        for action in trace {
            match *action {
                MixedAction::DeliverS2R(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_s2r, idx) {
                        let _ = receiver.handle_incoming_segment(SENDER_ID, &raw, now);
                        let e = obs.s2r_delivered_hist.entry(raw).or_insert(0);
                        *e = e.saturating_add(1).min(3);
                        drain_receiver(&mut receiver, &mut obs);
                    }
                }
                MixedAction::DropS2R(idx) => {
                    if net_pop_index(&mut obs.net_s2r, idx).is_some() {
                        obs.drops = obs.drops.saturating_add(1);
                    }
                }
                MixedAction::DeliverR2S(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_r2s, idx) {
                        let _ = sender.handle_incoming_segment(RECEIVER_ID, &raw, now);
                        let e = obs.r2s_delivered_hist.entry(raw).or_insert(0);
                        *e = e.saturating_add(1).min(3);
                        drain_sender(&mut sender, &mut obs);
                    }
                }
                MixedAction::DropR2S(idx) => {
                    if net_pop_index(&mut obs.net_r2s, idx).is_some() {
                        obs.drops = obs.drops.saturating_add(1);
                    }
                }
                MixedAction::AdvanceToNextTimer => {
                    let next_dl =
                        match (sender.next_timer_deadline(), receiver.next_timer_deadline()) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                    if let Some(dl) = next_dl {
                        now = now.max(dl);
                        sender.handle_timer_tick(now);
                        receiver.handle_timer_tick(now);
                        drain_sender(&mut sender, &mut obs);
                        drain_receiver(&mut receiver, &mut obs);
                    }
                }
                MixedAction::InjectReorderedOverlappingGreenEob => {
                    obs.injected_overlapping_green = true;
                    let bad_green = Segment {
                        session: session_id,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Data(DataSegment {
                            client_service: CLIENT_SERVICE,
                            offset: 4, // overlaps Red [4..8)!
                            kind: DataSegKind::GreenEob,
                            data: b"XXXX",
                        }),
                    };
                    let _ = receiver.handle_incoming_segment(
                        SENDER_ID,
                        &bad_green.encode_to_vec(),
                        now,
                    );
                    drain_receiver(&mut receiver, &mut obs);
                }
                MixedAction::InjectTrailingGreenAfterRedEob => {
                    obs.injected_trailing_green = true;
                    let bad_green = Segment {
                        session: session_id,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Data(DataSegment {
                            client_service: CLIENT_SERVICE,
                            offset: 8, // strictly past RedCpEorpEob [0..8)!
                            kind: DataSegKind::GreenEob,
                            data: b"PAST",
                        }),
                    };
                    let _ = receiver.handle_incoming_segment(
                        SENDER_ID,
                        &bad_green.encode_to_vec(),
                        now,
                    );
                    drain_receiver(&mut receiver, &mut obs);
                }
            }
        }

        obs.now = now;
        obs.sender_active = sender.active_send_sessions();
        obs.recv_active = receiver.active_recv_sessions();
        obs.sender_next_dl = sender.next_timer_deadline();
        obs.recv_next_dl = receiver.next_timer_deadline();
        obs.recv_total_red_bytes = receiver.total_red_bytes();
        obs.recv_sum_red_bytes = receiver.sum_recv_red_bytes();
        obs
    }
}

impl Model for MixedRedGreenAdversarialModel {
    type State = ReplayState<MixedAction, MixedObs>;
    type Action = MixedAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            ReplayState {
                trace: Vec::new(),
                obs: Self::replay(MixedVariant::ValidMixed, &[]),
            },
            ReplayState {
                trace: Vec::new(),
                obs: Self::replay(MixedVariant::FullyRedWithTrailingGreen, &[]),
            },
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;

        for idx in 0..obs.net_s2r.len() {
            actions.push(MixedAction::DeliverS2R(idx));
            if obs.drops < 1 {
                actions.push(MixedAction::DropS2R(idx));
            }
        }
        for idx in 0..obs.net_r2s.len() {
            actions.push(MixedAction::DeliverR2S(idx));
            if obs.drops < 1 {
                actions.push(MixedAction::DropR2S(idx));
            }
        }

        if (obs.sender_next_dl.is_some() || obs.recv_next_dl.is_some())
            && obs.net_s2r.is_empty()
            && obs.net_r2s.is_empty()
        {
            actions.push(MixedAction::AdvanceToNextTimer);
        }

        // Adversarial injection 1: reordered GreenEob at offset 4 before Red arrives
        if obs.variant == MixedVariant::ValidMixed && obs.at_init && !obs.injected_overlapping_green
        {
            actions.push(MixedAction::InjectReorderedOverlappingGreenEob);
        }

        // Adversarial injection 2: trailing Green after RedCpEorpEob arrived (while session active)
        if obs.variant == MixedVariant::FullyRedWithTrailingGreen
            && !obs.injected_trailing_green
            && obs.red_delivered_eob
            && obs.recv_active > 0
        {
            actions.push(MixedAction::InjectTrailingGreenAfterRedEob);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let obs = Self::replay(last_state.obs.variant, &trace);
        Some(ReplayState { trace, obs })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            // NEW BUG CANDIDATE #1: Lossless reordered mixed Red+Green must deliver BOTH Red & Green
            Property::<Self>::always("mixed_lossless_delivers_both_red_and_green", |_, s| {
                let o = &s.obs;
                let terminal = o.net_s2r.is_empty()
                    && o.net_r2s.is_empty()
                    && o.sender_active == 0
                    && o.recv_active == 0;
                if o.variant == MixedVariant::ValidMixed
                    && o.drops == 0
                    && !o.injected_overlapping_green
                    && terminal
                {
                    o.red_deliveries == 1
                        && o.red_data_ok
                        && o.green_offsets_delivered.contains(&(8, 4, true))
                } else {
                    true
                }
            }),
            // NEW BUG CANDIDATE #2: Overlapping reordered GreenEob(4..8) + Red(0..8) MUST be rejected as Miscolored
            Property::<Self>::always("reordered_green_eob_miscolored_detected", |_, s| {
                let o = &s.obs;
                !(o.green_offsets_delivered.contains(&(4, 4, true)) && o.red_deliveries > 0)
            }),
            // NEW BUG CANDIDATE #4: No Green segment accepted after RedCpEorpEob (red_ends_block)
            Property::<Self>::always("no_green_accepted_after_red_eob", |_, s| {
                !s.obs.green_accepted_after_red_eob
            }),
            Property::<Self>::always("mixed_red_byte_accounting", |_, s| {
                s.obs.recv_total_red_bytes == s.obs.recv_sum_red_bytes
            }),
        ]
    }
}

// --- Sub-model 3B: 3-Segment Out-of-Order Red, Concurrent Cancel, Stale Reports & Premature EORP ---

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum AdvRedAction {
    DeliverS2R(usize),
    DropS2R(usize),
    DeliverR2S(usize),
    DropR2S(usize),
    AdvanceToNextTimer,
    /// Out-of-scope report (lower_bound >= red_len) delivered to Sender.
    InjectOutOfScopeReport,
    /// Stale/duplicate report with unknown checkpoint serial delivered to Sender.
    InjectStaleReport,
    /// Conflicting premature RedCpEorp ending at offset 4 after Red [8..12) already arrived.
    InjectPrematureEorp,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AdvRedObs {
    at_init: bool,
    now: u64,
    net_s2r: BTreeMap<Vec<u8>, u8>,
    net_r2s: BTreeMap<Vec<u8>, u8>,
    s2r_delivered_hist: BTreeMap<Vec<u8>, u8>,
    r2s_delivered_hist: BTreeMap<Vec<u8>, u8>,
    recv_max_red_end: u64,
    drops: u8,
    injected_oos_rs: bool,
    injected_stale_rs: bool,
    injected_premature_eorp: bool,

    sender_active: usize,
    recv_active: usize,
    sender_next_dl: Option<u64>,
    recv_next_dl: Option<u64>,
    recv_total_red_bytes: usize,
    recv_sum_red_bytes: usize,
    sender_seen_rs: usize,

    red_deliveries: u8,
    red_delivered_len: Option<usize>,
    red_data_ok: bool,
    sender_completed: u8,
    sender_cancelled: u8,
    recv_cancelled: u8,
    recv_cancelled_reason: Option<CancelReason>,
    concurrent_cancel_in_flight: bool,

    // Violation latches
    delivery_after_cancel: bool,
    oos_report_violation: bool,
    premature_eorp_accepted: bool,
}

impl AdvRedObs {
    fn both_terminated(&self) -> bool {
        self.sender_active == 0
            && self.recv_active == 0
            && self.sender_next_dl.is_none()
            && self.recv_next_dl.is_none()
            && self.recv_total_red_bytes == 0
    }
}

struct AdversarialReorderCancelModel;

impl AdversarialReorderCancelModel {
    const PAYLOAD: &'static [u8] = b"0123456789AB"; // 12 bytes = 3 segments of 4 bytes

    fn replay(trace: &[AdvRedAction]) -> AdvRedObs {
        let cfg_s = EngineConfig {
            engine_id: SENDER_ID,
            max_segment_payload_len: 4,
            checkpoint_rtx_limit: 1,
            report_rtx_limit: 1,
            cancel_rtx_limit: 1,
            rtt_micros: 50,
            ack_margin_micros: 50,
            session_inactivity_timeout_micros: 250,
            max_rxmt_cycles: 2,
            ..EngineConfig::default()
        };
        let cfg_r = EngineConfig {
            engine_id: RECEIVER_ID,
            ..cfg_s.clone()
        };
        let mut sender = Engine::new(cfg_s);
        let mut receiver = Engine::new(cfg_r);
        let mut now = BASE_TIME;

        let session_id = sender
            .request_transmission(
                RECEIVER_ID,
                CLIENT_SERVICE,
                Bytes::from_static(Self::PAYLOAD),
                Self::PAYLOAD.len() as u64,
                now,
            )
            .expect("12-byte red transmission");

        let mut obs = AdvRedObs {
            at_init: trace.is_empty(),
            now,
            net_s2r: BTreeMap::new(),
            net_r2s: BTreeMap::new(),
            s2r_delivered_hist: BTreeMap::new(),
            r2s_delivered_hist: BTreeMap::new(),
            recv_max_red_end: 0,
            drops: 0,
            injected_oos_rs: false,
            injected_stale_rs: false,
            injected_premature_eorp: false,
            sender_active: 0,
            recv_active: 0,
            sender_next_dl: None,
            recv_next_dl: None,
            recv_total_red_bytes: 0,
            recv_sum_red_bytes: 0,
            sender_seen_rs: 0,
            red_deliveries: 0,
            red_delivered_len: None,
            red_data_ok: true,
            sender_completed: 0,
            sender_cancelled: 0,
            recv_cancelled: 0,
            recv_cancelled_reason: None,
            concurrent_cancel_in_flight: false,
            delivery_after_cancel: false,
            oos_report_violation: false,
            premature_eorp_accepted: false,
        };

        let drain_sender = |sender: &mut Engine, obs: &mut AdvRedObs| {
            while let Some((_peer, raw)) = sender.poll_output() {
                net_push(&mut obs.net_s2r, raw);
            }
            while let Some(notice) = sender.poll_notice() {
                match notice {
                    Notice::TransmissionSessionCompleted { .. } => {
                        if obs.sender_cancelled > 0 {
                            obs.delivery_after_cancel = true;
                        }
                        obs.sender_completed = obs.sender_completed.saturating_add(1);
                    }
                    Notice::TransmissionSessionCancelled { .. } => {
                        obs.sender_cancelled = obs.sender_cancelled.saturating_add(1);
                    }
                    _ => {}
                }
            }
        };

        let drain_receiver = |receiver: &mut Engine, obs: &mut AdvRedObs| {
            while let Some((_peer, raw)) = receiver.poll_output() {
                net_push(&mut obs.net_r2s, raw);
            }
            while let Some(notice) = receiver.poll_notice() {
                match notice {
                    Notice::RedPartReceived { data, .. } => {
                        if obs.recv_cancelled > 0 {
                            obs.delivery_after_cancel = true;
                        }
                        obs.red_deliveries = obs.red_deliveries.saturating_add(1);
                        obs.red_delivered_len = Some(data.len());
                        if data != Self::PAYLOAD {
                            obs.red_data_ok = false;
                        }
                    }
                    Notice::TransmissionSessionCancelled { reason, .. } => {
                        obs.recv_cancelled = obs.recv_cancelled.saturating_add(1);
                        obs.recv_cancelled_reason = Some(reason);
                    }
                    _ => {}
                }
            }
        };

        drain_sender(&mut sender, &mut obs);
        drain_receiver(&mut receiver, &mut obs);

        for action in trace {
            match *action {
                AdvRedAction::DeliverS2R(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_s2r, idx) {
                        if let Ok((seg, _)) = Segment::parse(&raw)
                            && let SegmentBody::Data(ds) = seg.body
                            && ds.kind.is_red()
                        {
                            obs.recv_max_red_end = obs
                                .recv_max_red_end
                                .max(ds.offset.saturating_add(ds.data.len() as u64));
                        }
                        let _ = receiver.handle_incoming_segment(SENDER_ID, &raw, now);
                        let e = obs.s2r_delivered_hist.entry(raw).or_insert(0);
                        *e = e.saturating_add(1).min(3);
                        drain_receiver(&mut receiver, &mut obs);
                    }
                }
                AdvRedAction::DropS2R(idx) => {
                    if net_pop_index(&mut obs.net_s2r, idx).is_some() {
                        obs.drops = obs.drops.saturating_add(1);
                    }
                }
                AdvRedAction::DeliverR2S(idx) => {
                    if let Some(raw) = net_pop_index(&mut obs.net_r2s, idx) {
                        let _ = sender.handle_incoming_segment(RECEIVER_ID, &raw, now);
                        let e = obs.r2s_delivered_hist.entry(raw).or_insert(0);
                        *e = e.saturating_add(1).min(3);
                        drain_sender(&mut sender, &mut obs);
                    }
                }
                AdvRedAction::DropR2S(idx) => {
                    if net_pop_index(&mut obs.net_r2s, idx).is_some() {
                        obs.drops = obs.drops.saturating_add(1);
                    }
                }
                AdvRedAction::AdvanceToNextTimer => {
                    let next_dl =
                        match (sender.next_timer_deadline(), receiver.next_timer_deadline()) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                    if let Some(dl) = next_dl {
                        now = now.max(dl);
                        sender.handle_timer_tick(now);
                        receiver.handle_timer_tick(now);
                        drain_sender(&mut sender, &mut obs);
                        drain_receiver(&mut receiver, &mut obs);
                        let cs_in_flight = obs.net_s2r.keys().any(|raw| {
                            Segment::parse(raw).is_ok_and(|(s, _)| {
                                matches!(s.body, SegmentBody::CancelSender { .. })
                            })
                        });
                        let cr_in_flight = obs.net_r2s.keys().any(|raw| {
                            Segment::parse(raw).is_ok_and(|(s, _)| {
                                matches!(s.body, SegmentBody::CancelReceiver { .. })
                            })
                        });
                        if cs_in_flight && cr_in_flight {
                            obs.concurrent_cancel_in_flight = true;
                        }
                    }
                }
                AdvRedAction::InjectOutOfScopeReport => {
                    obs.injected_oos_rs = true;
                    let seen_before = sender.max_active_report_serials_seen();
                    let completed_before = obs.sender_completed;
                    let oos_rs = Segment {
                        session: session_id,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Report(ReportSegment {
                            report_serial: NonZeroU64::new(50).expect("nonzero"),
                            checkpoint_serial: 1,
                            upper_bound: 16,
                            lower_bound: 12, // == red_len -> strictly out-of-scope!
                            claims: vec![ReceptionClaim {
                                offset: 0,
                                length: 4,
                            }],
                        }),
                    };
                    let _ =
                        sender.handle_incoming_segment(RECEIVER_ID, &oos_rs.encode_to_vec(), now);
                    let mut got_ra50 = false;
                    while let Some((_peer, raw)) = sender.poll_output() {
                        if let Ok((seg, _)) = Segment::parse(&raw)
                            && matches!(seg.body, SegmentBody::ReportAck { report_serial: 50 })
                        {
                            got_ra50 = true;
                        }
                        net_push(&mut obs.net_s2r, raw);
                    }
                    while let Some(notice) = sender.poll_notice() {
                        if matches!(notice, Notice::TransmissionSessionCompleted { .. }) {
                            obs.sender_completed = obs.sender_completed.saturating_add(1);
                        }
                    }
                    if !got_ra50
                        || sender.max_active_report_serials_seen() != seen_before
                        || obs.sender_completed != completed_before
                    {
                        obs.oos_report_violation = true;
                    }
                }
                AdvRedAction::InjectStaleReport => {
                    obs.injected_stale_rs = true;
                    let stale_rs = Segment {
                        session: session_id,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Report(ReportSegment {
                            report_serial: NonZeroU64::new(60).expect("nonzero"),
                            checkpoint_serial: 999, // unknown CP serial
                            upper_bound: 4,
                            lower_bound: 0,
                            claims: vec![ReceptionClaim {
                                offset: 0,
                                length: 4,
                            }],
                        }),
                    };
                    let _ =
                        sender.handle_incoming_segment(RECEIVER_ID, &stale_rs.encode_to_vec(), now);
                    drain_sender(&mut sender, &mut obs);
                }
                AdvRedAction::InjectPrematureEorp => {
                    obs.injected_premature_eorp = true;
                    // Receiver already buffered non-EORP Red data extending to offset 8 ([4..8))
                    // or offset 12. Sending a conflicting RedCpEorp ending at offset 4 MUST cancel
                    // with CancelReason::Miscolored, NEVER truncate and deliver 4 bytes!
                    let bad_eorp = Segment {
                        session: session_id,
                        header_ext: Vec::new(),
                        trailer_ext: Vec::new(),
                        body: SegmentBody::Data(DataSegment {
                            client_service: CLIENT_SERVICE,
                            offset: 0,
                            kind: DataSegKind::RedCpEorp(Checkpoint {
                                serial: NonZeroU64::new(88).expect("nonzero"),
                                report_serial: 0,
                            }),
                            data: &Self::PAYLOAD[0..4],
                        }),
                    };
                    let _ =
                        receiver.handle_incoming_segment(SENDER_ID, &bad_eorp.encode_to_vec(), now);
                    drain_receiver(&mut receiver, &mut obs);
                    if obs.recv_cancelled_reason != Some(CancelReason::Miscolored) {
                        obs.premature_eorp_accepted = true;
                    }
                }
            }
        }

        obs.now = now;
        obs.sender_active = sender.active_send_sessions();
        obs.recv_active = receiver.active_recv_sessions();
        obs.sender_next_dl = sender.next_timer_deadline();
        obs.recv_next_dl = receiver.next_timer_deadline();
        obs.recv_total_red_bytes = receiver.total_red_bytes();
        obs.recv_sum_red_bytes = receiver.sum_recv_red_bytes();
        obs.sender_seen_rs = sender.max_active_report_serials_seen();
        obs
    }
}

impl Model for AdversarialReorderCancelModel {
    type State = ReplayState<AdvRedAction, AdvRedObs>;
    type Action = AdvRedAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![ReplayState {
            trace: Vec::new(),
            obs: Self::replay(&[]),
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;

        for idx in 0..obs.net_s2r.len() {
            actions.push(AdvRedAction::DeliverS2R(idx));
            if obs.drops < 3 {
                actions.push(AdvRedAction::DropS2R(idx));
            }
        }
        for idx in 0..obs.net_r2s.len() {
            actions.push(AdvRedAction::DeliverR2S(idx));
            if obs.drops < 3 {
                actions.push(AdvRedAction::DropR2S(idx));
            }
        }

        if (obs.sender_next_dl.is_some() || obs.recv_next_dl.is_some())
            && obs.net_s2r.is_empty()
            && obs.net_r2s.is_empty()
        {
            actions.push(AdvRedAction::AdvanceToNextTimer);
        }

        if !obs.injected_oos_rs && obs.sender_active > 0 && obs.at_init {
            actions.push(AdvRedAction::InjectOutOfScopeReport);
        }
        if !obs.injected_stale_rs && obs.sender_active > 0 && obs.at_init {
            actions.push(AdvRedAction::InjectStaleReport);
        }
        // Inject premature EORP ending at 4 once Receiver has buffered out-of-order Red past 4
        // while red_part_len is still unknown (no EORP/RS emitted yet).
        if !obs.injected_premature_eorp
            && obs.recv_active > 0
            && obs.recv_max_red_end > 4
            && obs.red_deliveries == 0
            && obs.recv_cancelled == 0
            && obs.net_r2s.is_empty()
        {
            actions.push(AdvRedAction::InjectPrematureEorp);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let obs = Self::replay(&trace);
        Some(ReplayState { trace, obs })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("red_byte_accounting_invariant", |_, s| {
                s.obs.recv_total_red_bytes == s.obs.recv_sum_red_bytes
                    && (s.obs.recv_active > 0 || s.obs.recv_total_red_bytes == 0)
            }),
            Property::<Self>::always("sender_completed_xor_cancelled", |_, s| {
                !(s.obs.sender_completed > 0 && s.obs.sender_cancelled > 0)
            }),
            Property::<Self>::always("no_duplicate_cancel_notice", |_, s| {
                s.obs.sender_cancelled <= 1 && s.obs.recv_cancelled <= 1
            }),
            Property::<Self>::always("cancel_isolation_no_delivery_after_cancel", |_, s| {
                !s.obs.delivery_after_cancel
            }),
            Property::<Self>::always("out_of_scope_report_ignored_with_ra", |_, s| {
                !s.obs.oos_report_violation
            }),
            // NEW BUG CANDIDATE #3: Premature EORP with seg_end < max_red_end MUST be Miscolored
            Property::<Self>::always(
                "premature_eorp_below_max_red_rejected_as_miscolored",
                |_, s| !s.obs.premature_eorp_accepted,
            ),
            Property::<Self>::always("red_delivery_integrity", |_, s| {
                s.obs.red_deliveries <= 1 && (s.obs.injected_premature_eorp || s.obs.red_data_ok)
            }),
            Property::<Self>::sometimes("concurrent_sender_and_receiver_cancel_reached", |_, s| {
                s.obs.concurrent_cancel_in_flight
            }),
            Property::<Self>::eventually("eventually_both_terminated", |_, s| {
                s.obs.both_terminated()
            }),
        ]
    }
}

#[test]
fn stateright_adversarial_reorder_and_mixed() {
    let r1 = run_bfs_and_report(
        "Suite 3A: MixedRedGreenAdversarialModel (mixed reorder, miscolored GreenEob, trailing Green)",
        MixedRedGreenAdversarialModel,
        None,
    );
    let r2 = run_bfs_and_report(
        "Suite 3B: AdversarialReorderCancelModel (3-seg OOO Red, concurrent cancel, stale RS, premature EORP)",
        AdversarialReorderCancelModel,
        None,
    );

    let mut all_failures = Vec::new();
    all_failures.extend(r1.failed_properties());
    all_failures.extend(r2.failed_properties());
    assert!(
        all_failures.is_empty(),
        "Suite 3 property violations detected: {all_failures:?}"
    );
}
