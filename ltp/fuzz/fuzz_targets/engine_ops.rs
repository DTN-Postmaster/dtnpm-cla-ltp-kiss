#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;

use hardy_ltp::{
    engine::{Engine, EngineConfig},
    types::EngineId,
};
use hardy_ltp_fuzz::EngineOp;

fn assert_engine_invariants(engine: &Engine) {
    let cfg = engine.config();
    assert!(
        engine.active_recv_sessions() <= cfg.max_recv_sessions,
        "active_recv_sessions ({}) exceeded max_recv_sessions ({})",
        engine.active_recv_sessions(),
        cfg.max_recv_sessions
    );
    assert!(
        engine.total_red_bytes() <= cfg.max_total_red_bytes,
        "total_red_bytes ({}) exceeded max_total_red_bytes ({})",
        engine.total_red_bytes(),
        cfg.max_total_red_bytes
    );
    assert_eq!(
        engine.total_red_bytes(),
        engine.sum_recv_red_bytes(),
        "total_red_bytes ({}) diverged from recomputed sum_recv_red_bytes ({})",
        engine.total_red_bytes(),
        engine.sum_recv_red_bytes()
    );
    if engine.active_recv_sessions() == 0 {
        assert_eq!(
            engine.total_red_bytes(),
            0,
            "total_red_bytes must be zero when no receive sessions are active"
        );
    }
    assert!(
        engine.outbound_len() <= cfg.max_outbound_segments.max(1),
        "outbound_len ({}) exceeded max_outbound_segments ({})",
        engine.outbound_len(),
        cfg.max_outbound_segments.max(1)
    );
    assert!(
        engine.max_active_report_serials_seen() <= cfg.max_report_serials_seen.max(1),
        "max_active_report_serials_seen ({}) exceeded max_report_serials_seen ({})",
        engine.max_active_report_serials_seen(),
        cfg.max_report_serials_seen.max(1)
    );
    assert!(
        engine.active_send_sessions() <= cfg.max_send_sessions.max(1),
        "active_send_sessions ({}) exceeded max_send_sessions ({})",
        engine.active_send_sessions(),
        cfg.max_send_sessions.max(1)
    );
    assert!(
        engine.notices_len() <= cfg.max_notices.max(1),
        "notices_len ({}) exceeded max_notices ({})",
        engine.notices_len(),
        cfg.max_notices.max(1)
    );
    assert!(
        engine.learned_peer_timings_len() <= cfg.max_peer_timings.max(1),
        "learned_peer_timings_len ({}) exceeded max_peer_timings ({})",
        engine.learned_peer_timings_len(),
        cfg.max_peer_timings.max(1)
    );
}

fuzz_target!(|ops: Vec<EngineOp>| {
    let config = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 64,
        max_block_size: 256,
        max_total_red_bytes: 512,
        max_recv_sessions: 4,
        max_outbound_segments: 16,
        max_report_serials_seen: 8,
        checkpoint_rtx_limit: 3,
        report_rtx_limit: 3,
        cancel_rtx_limit: 3,
        ..EngineConfig::default()
    };

    let mut engine = Engine::new(config);
    assert_engine_invariants(&engine);

    // Limit execution length to keep fuzz iterations deterministic and fast.
    for op in ops.into_iter().take(64) {
        match op {
            EngineOp::IncomingSegment { from, data, now } => {
                let _ = engine.handle_incoming_segment(EngineId(from), &data, now);
            }
            EngineOp::RequestTransmission {
                peer,
                client_service,
                mut block,
                red_len,
                now,
            } => {
                // Keep allocations small while still exercising both valid and BlockTooLarge paths.
                block.truncate(512);
                let _ = engine.request_transmission(
                    EngineId(peer),
                    client_service,
                    Bytes::from(block),
                    red_len,
                    now,
                );
            }
            EngineOp::TimerTick { now } => {
                engine.handle_timer_tick(now);
            }
            EngineOp::DrainOutputs => {
                let mut count = 0;
                while engine.poll_output().is_some() && count < 64 {
                    count += 1;
                }
            }
            EngineOp::DrainNotices => {
                let mut count = 0;
                while engine.poll_notice().is_some() && count < 64 {
                    count += 1;
                }
            }
        }
        assert_engine_invariants(&engine);
    }

    engine.abort_all_sessions();
    assert_eq!(engine.active_recv_sessions(), 0);
    assert_eq!(engine.active_send_sessions(), 0);
    assert_eq!(engine.total_red_bytes(), 0);
    assert_eq!(engine.outbound_len(), 0);
    assert_engine_invariants(&engine);
});
