#![no_main]

use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{Arc, OnceLock},
    time::Duration,
};

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use tokio::{net::UdpSocket, runtime::Runtime, time::timeout};

use dtnpm_cla_ltp_kiss::LtpCla;
use dtnpm_cla_ltp_kiss_fuzz::{
    FUZZ_MAX_BLOCK_SIZE, FUZZ_MAX_RECV_SESSIONS, FUZZ_MAX_REPORT_SERIALS_SEEN,
    assert_engine_invariants, fuzz_engine_config, setup_udp_cla,
};
use hardy_ltp::{
    engine::Engine,
    segment::{DataSegKind, DataSegment, ReportSegment, Segment, SegmentBody},
    types::{EngineId, SessionId},
};

static STATE: OnceLock<(Runtime, Arc<LtpCla>, UdpSocket, SocketAddr)> = OnceLock::new();

fn get_state() -> &'static (Runtime, Arc<LtpCla>, UdpSocket, SocketAddr) {
    STATE.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to create tokio runtime");

        let (cla, addr, client) = rt.block_on(async {
            let (cla, bound_addr) = setup_udp_cla().await;
            let client = UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("failed to bind fuzz UDP client socket");
            (cla, bound_addr, client)
        });

        (rt, cla, client, addr)
    })
}

fn build_green_eob_wire(data: &[u8]) -> Vec<u8> {
    let session_num = u64::from(data.first().copied().unwrap_or(1)).max(1);
    let payload_len = data.len().min(FUZZ_MAX_BLOCK_SIZE as usize);
    let seg = Segment {
        session: SessionId {
            originator: EngineId(3),
            number: session_num,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: &data[..payload_len],
        }),
    };
    seg.encode_to_vec()
}

fn build_out_of_scope_report_wire(
    session: SessionId,
    red_len: u64,
    serial: NonZeroU64,
    extra_offset: u64,
) -> Vec<u8> {
    let lower_bound = red_len.saturating_add(extra_offset);
    let upper_bound = lower_bound.saturating_add(1);
    let seg = Segment {
        session,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Report(ReportSegment {
            report_serial: serial,
            checkpoint_serial: 0,
            upper_bound,
            lower_bound,
            claims: Vec::new(),
        }),
    };
    seg.encode_to_vec()
}

fuzz_target!(|data: &[u8]| {
    let now = 1_000_000u64;

    // 1. Deterministic Engine invariant checks: raw packet, GreenEob, and out-of-scope Report.
    let mut engine = Engine::new(fuzz_engine_config());
    assert_engine_invariants(&engine);

    let _ = engine.handle_incoming_segment(EngineId(2), data, now);
    assert_engine_invariants(&engine);

    // Pure GreenEob on a fresh peer/session must never leak a receive session slot.
    let green_eob_wire = build_green_eob_wire(data);
    let mut green_engine = Engine::new(fuzz_engine_config());
    let _ = green_engine.handle_incoming_segment(EngineId(3), &green_eob_wire, now);
    assert_eq!(
        green_engine.active_recv_sessions(),
        0,
        "pure GreenEob session must not leak a recv_sessions slot"
    );
    assert_engine_invariants(&green_engine);

    // Also feed GreenEob into the dirty engine after `data`: it must never increase
    // active_recv_sessions (though it may legitimately decrease via Miscolored cancel
    // if `data` opened the exact same SessionId).
    let recv_before_green = engine.active_recv_sessions();
    let _ = engine.handle_incoming_segment(EngineId(3), &green_eob_wire, now);
    assert!(
        engine.active_recv_sessions() <= recv_before_green,
        "GreenEob on dirty engine must not leak a recv_sessions slot (before={}, after={})",
        recv_before_green,
        engine.active_recv_sessions()
    );
    assert_engine_invariants(&engine);

    // Out-of-scope Reports (lower_bound >= red_len) must not pollute report_serials_seen
    // or exhaust outbound bounds even when flooded past max_report_serials_seen.
    let red_len = u64::from((data.first().copied().unwrap_or(0) % 64) + 1);
    let block = Bytes::from(vec![0xA5u8; red_len as usize]);
    let mut sample_oos_report_wire = Vec::new();
    if let Ok(send_sid) = engine.request_transmission(EngineId(2), 1, block, red_len, now) {
        assert_engine_invariants(&engine);
        while engine.poll_output().is_some() {}
        let extra = u64::from(data.get(1).copied().unwrap_or(0));
        let count = (FUZZ_MAX_REPORT_SERIALS_SEEN as u64).saturating_add(4);
        for i in 1..=count {
            let serial = NonZeroU64::new(i).unwrap_or(NonZeroU64::MIN);
            let rs_wire = build_out_of_scope_report_wire(send_sid, red_len, serial, extra);
            if i == 1 {
                sample_oos_report_wire = rs_wire.clone();
            }
            let _ = engine.handle_incoming_segment(EngineId(2), &rs_wire, now);
            assert_eq!(
                engine.max_active_report_serials_seen(),
                0,
                "out-of-scope Report must never record report_serial in report_serials_seen"
            );
            assert_engine_invariants(&engine);
        }
    }

    engine.abort_all_sessions();
    assert_eq!(engine.active_recv_sessions(), 0);
    assert_eq!(engine.active_send_sessions(), 0);
    assert_eq!(engine.total_red_bytes(), 0);
    assert_eq!(engine.outbound_len(), 0);
    assert_engine_invariants(&engine);

    // 2. Live UDP CLA ingress path with bounded resource checks.
    let (rt, cla, client, target_addr) = get_state();
    rt.block_on(async {
        let _ = timeout(Duration::from_millis(200), async {
            let _ = client.send_to(data, target_addr).await;
            let _ = client.send_to(&green_eob_wire, target_addr).await;
            if !sample_oos_report_wire.is_empty() {
                let _ = client.send_to(&sample_oos_report_wire, target_addr).await;
            }
            // Yield so the single-threaded runtime drives Driver::run_udp and finishes
            // spawned dispatch tasks instead of queuing unbounded unpolled tasks.
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        })
        .await;

        let snap = cla.telemetry_snapshot().await;
        assert!(
            snap.active_rx_sessions <= FUZZ_MAX_RECV_SESSIONS,
            "live CLA active_rx_sessions ({}) exceeded bound ({})",
            snap.active_rx_sessions,
            FUZZ_MAX_RECV_SESSIONS
        );
    });
});
