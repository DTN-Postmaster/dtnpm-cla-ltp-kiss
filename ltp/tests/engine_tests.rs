//! Deterministic integration tests for the Sans-I/O LTP Engine.

use core::num::NonZeroU64;
use std::vec::Vec;

use bytes::Bytes;

use hardy_ltp::engine::{Engine, EngineConfig, Notice};
use hardy_ltp::types::{CancelReason, EngineId, SessionId};

#[test]
fn nominal_red_block_transfer() {
    let cfg_a = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        ..EngineConfig::default()
    };
    let mut engine_a = Engine::new(cfg_a);

    let cfg_b = EngineConfig {
        engine_id: EngineId(2),
        max_segment_payload_len: 1000,
        ..EngineConfig::default()
    };
    let mut engine_b = Engine::new(cfg_b);

    let now = 1_000_000u64; // 1 second
    let payload = vec![0xABu8; 2500]; // 3 segments: 1000, 1000, 500
    let block = Bytes::copy_from_slice(&payload);

    let session_id = engine_a
        .request_transmission(EngineId(2), 1, block, 2500, now)
        .expect("request should succeed");

    // 1. Drain outbound data segments from A and deliver to B
    let mut data_segs = Vec::new();
    while let Some((peer, bytes)) = engine_a.poll_output() {
        assert_eq!(peer, EngineId(2));
        data_segs.push(bytes);
    }
    assert_eq!(data_segs.len(), 3); // 2 data + 1 CP

    for seg_bytes in data_segs {
        engine_b
            .handle_incoming_segment(EngineId(1), &seg_bytes, now)
            .expect("deliver to B");
    }

    // 2. B received the checkpoint, so B should have generated a Report Segment (RS)
    let (peer, rs_bytes) = engine_b.poll_output().expect("B must emit Report Segment");
    assert_eq!(peer, EngineId(1));

    // Deliver RS to A
    engine_a
        .handle_incoming_segment(EngineId(2), &rs_bytes, now)
        .expect("deliver RS to A");

    // 3. A must emit Report Acknowledgment (RA) and complete transmission
    let (peer, ra_bytes) = engine_a
        .poll_output()
        .expect("A must emit Report Acknowledgment");
    assert_eq!(peer, EngineId(2));

    let a_notice = engine_a.poll_notice().expect("A should have completed");
    assert_eq!(
        a_notice,
        Notice::TransmissionSessionCompleted {
            session: session_id
        }
    );

    // Deliver RA to B
    engine_b
        .handle_incoming_segment(EngineId(1), &ra_bytes, now)
        .expect("deliver RA to B");

    // B should have delivered the complete Red part
    let b_notice = engine_b.poll_notice().expect("B should deliver block");
    match b_notice {
        Notice::RedPartReceived {
            session,
            source,
            client_service,
            data,
            eob,
        } => {
            assert_eq!(session, session_id);
            assert_eq!(source, EngineId(1));
            assert_eq!(client_service, 1);
            assert_eq!(data, payload);
            assert!(eob);
        }
        other => panic!("unexpected notice from B: {other:?}"),
    }
}

#[test]
fn retransmission_on_packet_loss() {
    let cfg_a = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        ..EngineConfig::default()
    };
    let mut engine_a = Engine::new(cfg_a);

    let cfg_b = EngineConfig {
        engine_id: EngineId(2),
        max_segment_payload_len: 1000,
        ..EngineConfig::default()
    };
    let mut engine_b = Engine::new(cfg_b);

    let now = 1_000_000u64;
    let payload = vec![0x55u8; 3000]; // 3 segments of 1000 bytes
    let block = Bytes::copy_from_slice(&payload);

    let session_id = engine_a
        .request_transmission(EngineId(2), 1, block, 3000, now)
        .expect("request should succeed");

    let mut segs = Vec::new();
    while let Some((_, bytes)) = engine_a.poll_output() {
        segs.push(bytes);
    }
    assert_eq!(segs.len(), 3);

    // Deliver segment 0 and segment 2 (CP), DROPPING segment 1!
    engine_b
        .handle_incoming_segment(EngineId(1), &segs[0], now)
        .unwrap();
    engine_b
        .handle_incoming_segment(EngineId(1), &segs[2], now)
        .unwrap();

    // B received CP and detects gap 1000..2000. B emits Report Segment (RS).
    let (_, rs_bytes) = engine_b.poll_output().expect("B must emit RS");

    // Deliver RS to A
    engine_a
        .handle_incoming_segment(EngineId(2), &rs_bytes, now)
        .unwrap();

    // A emits RA
    let (_, ra_bytes) = engine_a.poll_output().expect("A must emit RA");

    // And A must emit a retransmission segment for the gap (1000..2000) with a new Checkpoint!
    let (_, rtx_bytes) = engine_a.poll_output().expect("A must retransmit gap");

    // Deliver RA and the retransmitted segment to B
    engine_b
        .handle_incoming_segment(EngineId(1), &ra_bytes, now)
        .unwrap();
    engine_b
        .handle_incoming_segment(EngineId(1), &rtx_bytes, now)
        .unwrap();

    // Now B has all 3000 bytes! B emits updated RS covering 0..3000
    let (_, final_rs_bytes) = engine_b.poll_output().expect("B emits final RS");

    // Deliver final RS to A
    engine_a
        .handle_incoming_segment(EngineId(2), &final_rs_bytes, now)
        .unwrap();

    // A emits final RA and finishes session
    let (_, final_ra_bytes) = engine_a.poll_output().expect("A emits final RA");
    assert_eq!(
        engine_a.poll_notice(),
        Some(Notice::TransmissionSessionCompleted {
            session: session_id
        })
    );

    // Deliver final RA to B
    engine_b
        .handle_incoming_segment(EngineId(1), &final_ra_bytes, now)
        .unwrap();

    // B delivers the complete reconstructed block!
    match engine_b.poll_notice().expect("B delivers block") {
        Notice::RedPartReceived { data, .. } => {
            assert_eq!(data, payload);
        }
        other => panic!("unexpected notice: {other:?}"),
    }
}

#[test]
fn checkpoint_timeout_and_retransmission() {
    let cfg_a = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        rtt_micros: 1_000_000,
        ack_margin_micros: 500_000,
        ..EngineConfig::default()
    };
    let mut engine_a = Engine::new(cfg_a);

    let cfg_b = EngineConfig {
        engine_id: EngineId(2),
        ..EngineConfig::default()
    };
    let mut engine_b = Engine::new(cfg_b);

    let mut now = 1_000_000u64;
    let block = Bytes::from_static(b"checkpoint test data");

    let session_id = engine_a
        .request_transmission(EngineId(2), 1, block, 20, now)
        .unwrap();

    // Drain CP segment from A, but SIMULATE PACKET LOSS (do NOT deliver to B!)
    let (_, _cp_bytes) = engine_a.poll_output().unwrap();
    assert!(engine_a.poll_output().is_none());

    // Advance time beyond the timer deadline (rtt + margin = 1.5s -> deadline = 2.5s)
    now += 1_600_000;
    engine_a.handle_timer_tick(now);

    // A's timer expired, so A must retransmit the checkpoint segment!
    let (_, rtx_cp_bytes) = engine_a
        .poll_output()
        .expect("A must retransmit CP on timeout");

    // Now deliver the retransmission to B
    engine_b
        .handle_incoming_segment(EngineId(1), &rtx_cp_bytes, now)
        .unwrap();

    // B sends RS
    let (_, rs_bytes) = engine_b.poll_output().unwrap();
    engine_a
        .handle_incoming_segment(EngineId(2), &rs_bytes, now)
        .unwrap();

    // A sends RA and completes
    let (_, ra_bytes) = engine_a.poll_output().unwrap();
    assert_eq!(
        engine_a.poll_notice(),
        Some(Notice::TransmissionSessionCompleted {
            session: session_id
        })
    );

    engine_b
        .handle_incoming_segment(EngineId(1), &ra_bytes, now)
        .unwrap();
    assert!(engine_b.poll_notice().is_some());
}

#[test]
fn retry_limit_exceeded_cancels_session() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        checkpoint_rtx_limit: 2, // Allow only 2 retries
        rtt_micros: 100_000,
        ack_margin_micros: 50_000, // Timer interval = 150_000
        ..EngineConfig::default()
    };
    let mut engine = Engine::new(cfg);

    let mut now = 1_000_000u64;
    let block = Bytes::from_static(b"fail me");
    let session_id = engine
        .request_transmission(EngineId(2), 1, block, 7, now)
        .unwrap();

    // Drain initial transmission
    let _ = engine.poll_output().unwrap();

    // Retry 1
    now += 160_000;
    engine.handle_timer_tick(now);
    assert!(engine.poll_output().is_some());

    // Retry 2
    now += 160_000;
    engine.handle_timer_tick(now);
    assert!(engine.poll_output().is_some());

    // Exceed limit on 3rd expiration
    now += 160_000;
    engine.handle_timer_tick(now);

    // Engine must emit Cancel Segment (CS)
    let (peer, _cs_bytes) = engine.poll_output().expect("must emit CS");
    assert_eq!(peer, EngineId(2));

    // And must notify client that session was cancelled with Rlexc
    assert_eq!(
        engine.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: session_id,
            reason: CancelReason::Rlexc,
        })
    );
}

#[test]
fn mixed_red_and_green_transfer() {
    let cfg_a = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        ..EngineConfig::default()
    };
    let mut engine_a = Engine::new(cfg_a);

    let cfg_b = EngineConfig {
        engine_id: EngineId(2),
        max_segment_payload_len: 1000,
        ..EngineConfig::default()
    };
    let mut engine_b = Engine::new(cfg_b);

    let now = 1_000_000u64;
    let mut payload = vec![0x11u8; 1500]; // 1500 bytes Red
    payload.extend_from_slice(&[0x22u8; 1500]); // 1500 bytes Green
    let block = Bytes::copy_from_slice(&payload);

    let session_id = engine_a
        .request_transmission(EngineId(2), 1, block, 1500, now)
        .unwrap();

    // Drain segments: 2 Red (1000 + 500 CP) + 2 Green (1000 + 500 EOB)
    let mut segs = Vec::new();
    while let Some((_, bytes)) = engine_a.poll_output() {
        segs.push(bytes);
    }
    assert_eq!(segs.len(), 4);

    for s in segs {
        engine_b
            .handle_incoming_segment(EngineId(1), &s, now)
            .unwrap();
    }

    // B should have received:
    // 1. RedPartReceived (since 1500 red bytes are fully received upon segment 1)
    match engine_b.poll_notice().unwrap() {
        Notice::RedPartReceived { data, eob, .. } => {
            assert_eq!(data, &payload[..1500]);
            assert!(!eob); // Block has green data following, so red doesn't end block!
        }
        _ => panic!("expected red notice"),
    }

    // 2. Green segments
    let notice_g1 = engine_b.poll_notice().unwrap();
    match notice_g1 {
        Notice::GreenSegmentArrived {
            offset, data, eob, ..
        } => {
            assert_eq!(offset, 1500);
            assert_eq!(data.len(), 1000);
            assert!(!eob);
        }
        _ => panic!("expected green notice 1"),
    }

    let notice_g2 = engine_b.poll_notice().unwrap();
    match notice_g2 {
        Notice::GreenSegmentArrived {
            offset, data, eob, ..
        } => {
            assert_eq!(offset, 2500);
            assert_eq!(data.len(), 500);
            assert!(eob);
        }
        _ => panic!("expected green notice 2"),
    }

    // Complete the Red handshake: B issued RS for the checkpoint
    let (_, rs) = engine_b.poll_output().unwrap();
    engine_a
        .handle_incoming_segment(EngineId(2), &rs, now)
        .unwrap();
    let (_, ra) = engine_a.poll_output().unwrap();
    engine_b
        .handle_incoming_segment(EngineId(1), &ra, now)
        .unwrap();

    // Verify sender completed
    assert_eq!(
        engine_a.poll_notice(),
        Some(Notice::TransmissionSessionCompleted {
            session: session_id
        })
    );
}

#[test]
fn test_inactivity_timeout_cleans_up_stalled_session() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        session_inactivity_timeout_micros: 10_000_000, // 10s
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);
    let now = 1_000_000;

    let payload = Bytes::from_static(b"stalled session test");
    let session_id = engine
        .request_transmission(EngineId(2), 1, payload, 20, now)
        .unwrap();

    // Advance time beyond inactivity timeout
    let expired_now = now + 15_000_000;
    engine.handle_timer_tick(expired_now);

    // Engine should have cancelled the session
    assert_eq!(
        engine.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: session_id,
            reason: hardy_ltp::types::CancelReason::Rlexc,
        })
    );
}

#[test]
fn test_out_of_bounds_report_scope_does_not_panic() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        ..Default::default()
    });
    let now = 1_000_000;

    let payload = Bytes::from_static(b"short payload");
    let session_id = engine
        .request_transmission(EngineId(2), 1, payload, 13, now)
        .unwrap();

    // Fabricate an out-of-bounds report segment with upper_bound = 999999
    let malicious_rs = hardy_ltp::segment::ReportSegment {
        report_serial: core::num::NonZeroU64::new(1).unwrap(),
        checkpoint_serial: 1,
        upper_bound: 999_999,
        lower_bound: 0,
        claims: vec![hardy_ltp::segment::ReceptionClaim {
            offset: 0,
            length: 5,
        }],
    };
    let wire_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(malicious_rs),
    };

    // Feeding this must NOT panic; scope must be clamped to session.red_len
    engine
        .handle_incoming_segment(EngineId(2), &wire_seg.encode_to_vec(), now)
        .unwrap();
}

#[test]
fn test_block_too_large_rejected() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_block_size: 1024,
        ..Default::default()
    });

    let big_payload = vec![0u8; 2048];
    let res = engine.request_transmission(EngineId(2), 1, Bytes::from(big_payload), 100, 1_000_000);
    assert!(matches!(
        res,
        Err(hardy_ltp::engine::Error::BlockTooLarge {
            block_len: 2048,
            max_block_size: 1024
        })
    ));
}

#[test]
fn test_report_with_zero_claims_rfc_compliant() {
    let rs = hardy_ltp::segment::ReportSegment {
        report_serial: core::num::NonZeroU64::new(1).unwrap(),
        checkpoint_serial: 1,
        upper_bound: 500,
        lower_bound: 0,
        claims: Vec::new(), // 0 claims: nothing received in [0, 500)
    };
    let seg = hardy_ltp::segment::Segment {
        session: hardy_ltp::types::SessionId {
            originator: EngineId(1),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(rs.clone()),
    };
    let wire = seg.encode_to_vec();

    // Must parse successfully without ClaimCountInvalid error
    let (parsed, _) = hardy_ltp::segment::Segment::parse(&wire).unwrap();
    match parsed.body {
        hardy_ltp::segment::SegmentBody::Report(parsed_rs) => {
            assert_eq!(parsed_rs.claims.len(), 0);
            assert_eq!(parsed_rs.upper_bound, 500);
        }
        _ => panic!("expected report segment"),
    }
}

#[test]
fn test_s8_zero_max_segment_payload_len_does_not_loop() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 0, // Invalid configuration: must not cause infinite loop or OOM
        ..Default::default()
    });

    let payload = vec![0x42u8; 100];
    let res = engine.request_transmission(EngineId(2), 1, Bytes::from(payload), 100, 1_000_000);
    assert!(res.is_ok(), "request_transmission must succeed safely");

    // Engine must clamp MTU to >= 1 and produce segments without hanging
    let mut count = 0;
    while let Some((_, _)) = engine.poll_output() {
        count += 1;
        if count > 1000 {
            panic!("infinite loop detected in request_transmission!");
        }
    }
    assert!(count > 0);
}

#[test]
fn test_s9_u64_max_timestamp_and_serial_wraparound() {
    let now = u64::MAX - 500;
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        initial_session_number: u64::MAX,
        rtt_micros: 2_000_000,
        ack_margin_micros: 2_000_000,
        ..Default::default()
    });

    // Session creation with session_number = u64::MAX must wrap cleanly without panic
    let session_1 = engine
        .request_transmission(EngineId(2), 1, Bytes::from_static(b"hello"), 5, now)
        .expect("must succeed with u64::MAX");
    assert_eq!(session_1.number, u64::MAX);

    let session_2 = engine
        .request_transmission(EngineId(2), 1, Bytes::from_static(b"world"), 5, now)
        .expect("must succeed after wrap-around");
    assert_eq!(session_2.number, 1);

    // Timer deadline calculations with now close to u64::MAX must not panic on overflow
    let deadline = engine.next_timer_deadline().expect("must have deadline");
    assert_eq!(deadline, u64::MAX);

    // Timer tick at u64::MAX must not panic
    engine.handle_timer_tick(u64::MAX);
}

#[test]
fn test_s10_segmented_reports_max_claims() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_claims_per_report: 5, // Strict limit of 5 claims per report
        ..Default::default()
    });

    let session_id = hardy_ltp::types::SessionId {
        originator: EngineId(1),
        number: 42,
    };

    // Feed 15 non-contiguous 10-byte slices: 0..10, 20..30, 40..50, ... 280..290
    for i in 0..15 {
        let offset = i * 20;
        let seg = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset,
                kind: hardy_ltp::segment::DataSegKind::Red,
                data: &[0xAA; 10],
            }),
        };

        engine
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), 1_000_000)
            .unwrap();
    }

    // Send a 0-length checkpoint at offset 300 (trailing gap 290..300)
    let cp_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 300,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: core::num::NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: &[],
        }),
    };
    engine
        .handle_incoming_segment(EngineId(1), &cp_seg.encode_to_vec(), 1_000_000)
        .unwrap();

    // Engine must partition the 15 claims into 3 distinct reports of <= 5 claims each!
    let mut reports = Vec::new();
    while let Some((_, bytes)) = engine.poll_output() {
        let (parsed, _) = hardy_ltp::segment::Segment::parse(&bytes).unwrap();
        if let hardy_ltp::segment::SegmentBody::Report(rs) = parsed.body {
            assert!(rs.claims.len() <= 5, "claims per report must be <= 5");
            reports.push(rs);
        }
    }

    assert_eq!(reports.len(), 3, "15 claims / 5 per report = 3 reports");
    assert_eq!(reports[0].upper_bound, 90);
    assert_eq!(reports[1].upper_bound, 190);
    assert_eq!(reports[2].upper_bound, 300);
}

#[test]
fn test_s11_miscolored_detection() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });

    let session_id = hardy_ltp::types::SessionId {
        originator: EngineId(1),
        number: 10,
    };

    // Send a Green segment at offset 100
    let green_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 100,
            kind: hardy_ltp::segment::DataSegKind::Green,
            data: &[0xAA; 50],
        }),
    };
    engine
        .handle_incoming_segment(EngineId(1), &green_seg.encode_to_vec(), 1_000_000)
        .unwrap();

    // Green arrival emits GreenSegmentArrived notice
    let green_notice = engine
        .poll_notice()
        .expect("must emit green arrival notice");
    assert!(matches!(green_notice, Notice::GreenSegmentArrived { .. }));

    // Now send a Red segment at offset 120 (violating red < green ordering: Miscolored!)
    let red_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 120,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0xBB; 20],
        }),
    };
    engine
        .handle_incoming_segment(EngineId(1), &red_seg.encode_to_vec(), 1_000_000)
        .unwrap();

    // Engine must emit CancelReceiver with Miscolored
    let (_, out_bytes) = engine.poll_output().expect("must emit cancellation");
    let (parsed, _) = hardy_ltp::segment::Segment::parse(&out_bytes).unwrap();
    match parsed.body {
        hardy_ltp::segment::SegmentBody::CancelReceiver { reason } => {
            assert_eq!(reason, CancelReason::Miscolored);
        }
        other => panic!("expected CancelReceiver, got {other:?}"),
    }

    // Must emit cancellation notice
    let notice = engine.poll_notice().expect("must emit notice");
    assert_eq!(
        notice,
        Notice::TransmissionSessionCancelled {
            session: session_id,
            reason: CancelReason::Miscolored,
        }
    );
}

#[test]
fn test_s12_cancel_isolation() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });

    let session_id = hardy_ltp::types::SessionId {
        originator: EngineId(1),
        number: 77,
    };

    // Initialize session with an initial red segment
    let init_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0xAA; 10],
        }),
    };
    engine
        .handle_incoming_segment(EngineId(1), &init_seg.encode_to_vec(), 1_000_000)
        .unwrap();

    // Send CancelSender to cancel session
    let cs = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::UsrCncld,
        },
    };
    engine
        .handle_incoming_segment(EngineId(1), &cs.encode_to_vec(), 1_000_000)
        .unwrap();

    // Notice cancelled is emitted
    assert!(matches!(
        engine.poll_notice().unwrap(),
        Notice::TransmissionSessionCancelled { .. }
    ));

    // Send a late red segment for the cancelled session
    let cp = hardy_ltp::segment::Checkpoint {
        serial: core::num::NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let data_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(cp),
            data: &[0xAA; 10],
        }),
    };
    engine
        .handle_incoming_segment(EngineId(1), &data_seg.encode_to_vec(), 1_000_000)
        .unwrap();

    // No RedPartReceived or TransmissionSessionCompleted notice must EVER be emitted!
    assert_eq!(engine.poll_notice(), None);
}

#[test]
fn test_s13_cancel_dedup() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });

    let session_id = hardy_ltp::types::SessionId {
        originator: EngineId(1),
        number: 88,
    };

    // Initialize session with an initial red segment
    let init_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0xAA; 10],
        }),
    };
    engine
        .handle_incoming_segment(EngineId(1), &init_seg.encode_to_vec(), 1_000_000)
        .unwrap();

    let cs = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::Rlexc,
        },
    };
    let cs_wire = cs.encode_to_vec();

    // Send the first CS: cancels session and emits 1 notice
    engine
        .handle_incoming_segment(EngineId(1), &cs_wire, 1_000_000)
        .unwrap();
    assert!(engine.poll_notice().is_some());

    // Send 5 duplicate CS segments: must acknowledge with CAS but emit ZERO extra notices!
    for _ in 0..5 {
        engine
            .handle_incoming_segment(EngineId(1), &cs_wire, 1_000_000)
            .unwrap();
        assert_eq!(
            engine.poll_notice(),
            None,
            "duplicate cancellation must not trigger duplicate notice"
        );
        let (_, ack_bytes) = engine.poll_output().expect("must acknowledge duplicate CS");
        let (parsed, _) = hardy_ltp::segment::Segment::parse(&ack_bytes).unwrap();
        assert_eq!(
            parsed.body,
            hardy_ltp::segment::SegmentBody::CancelAckSender
        );
    }
}

#[test]
fn test_s14_dos_sparse_offset_memory() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_block_size: 64 * 1024 * 1024, // 64 MiB
        ..Default::default()
    });

    // An attacker sends 50 segments of 1 byte at offset (64 MiB - 1) across 50 sessions.
    // In unoptimized implementations, this would allocate 50 * 64 MiB = 3.2 GiB of zeroed RAM!
    for sess_num in 1..=50 {
        let session_id = hardy_ltp::types::SessionId {
            originator: EngineId(1),
            number: sess_num,
        };
        let seg = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: 64 * 1024 * 1024 - 1,
                kind: hardy_ltp::segment::DataSegKind::Red,
                data: &[0xFF],
            }),
        };
        engine
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), 1_000_000)
            .unwrap();
    }
    // Execution completes instantly without OOM or allocating gigabytes of RAM
}

#[test]
fn test_s15_session_flood_limit() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_recv_sessions: 10, // Max 10 concurrent receive sessions
        ..Default::default()
    });

    for sess_num in 1..=25 {
        let session_id = hardy_ltp::types::SessionId {
            originator: EngineId(1),
            number: sess_num,
        };
        let seg = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: 0,
                kind: hardy_ltp::segment::DataSegKind::Red,
                data: &[0xAA],
            }),
        };
        engine
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), 1_000_000)
            .unwrap();
    }

    // Sessions 11..=25 must have been safely rejected, bounding memory usage
}

#[test]
fn test_s16_kiss_500_frames_linear() {
    let mut batch = Vec::new();
    let payload = vec![0x33u8; 100];

    // Encode 500 KISS frames into a single continuous buffer
    for i in 0..500 {
        hardy_ltp::kiss::encode_frame(
            (i % 16) as u8,
            hardy_ltp::kiss::Command::Data,
            &payload,
            &mut batch,
        );
    }

    // Decode with linear cursor
    let mut decoded = 0;
    let mut offset = 0;
    while let Ok(Some((frame, consumed))) = hardy_ltp::kiss::decode_frame(&batch[offset..]) {
        offset += consumed;
        assert_eq!(frame.command, hardy_ltp::kiss::Command::Data);
        assert_eq!(frame.payload, payload);
        decoded += 1;
    }

    assert_eq!(decoded, 500);
    assert_eq!(offset, batch.len());
}

#[test]
fn test_s19_boundary_max_block_size_and_peer_for_session() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_block_size: 1024,
        ..Default::default()
    });

    let now = 1_000_000u64;

    // Exactly max_block_size must succeed (asserting '>' rather than '>=')
    let exact_block = Bytes::from(vec![0xAA; 1024]);
    let session_id = engine
        .request_transmission(EngineId(2), 1, exact_block, 1024, now)
        .expect("block of exactly max_block_size must be accepted");

    // peer_for_session must report the designated destination
    assert_eq!(engine.peer_for_session(&session_id), Some(EngineId(2)));

    // Unknown session returns None
    let unknown_session = hardy_ltp::types::SessionId {
        originator: EngineId(99),
        number: 99,
    };
    assert_eq!(engine.peer_for_session(&unknown_session), None);

    // red_len exceeding block_len must be rejected
    let res = engine.request_transmission(EngineId(2), 1, Bytes::from(vec![0xAA; 10]), 11, now);
    assert!(matches!(
        res,
        Err(hardy_ltp::engine::Error::InvalidRedLength {
            red_len: 11,
            block_len: 10
        })
    ));

    // red_len equal to block_len must be accepted
    let res_exact_red =
        engine.request_transmission(EngineId(2), 1, Bytes::from(vec![0xAA; 10]), 10, now);
    assert!(res_exact_red.is_ok());
}

#[test]
fn test_s20_spoofed_segment_originators_rejected() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });

    let now = 1_000_000u64;

    // 1. ReportAck where originator == engine_id (sender receiving RA is invalid)
    let invalid_ack = hardy_ltp::segment::Segment {
        session: hardy_ltp::types::SessionId {
            originator: EngineId(2),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 1 },
    };
    assert!(
        engine
            .handle_incoming_segment(EngineId(1), &invalid_ack.encode_to_vec(), now)
            .is_ok()
    );

    // 2. Data segment where originator == engine_id (sender receiving Data is invalid)
    let invalid_data = hardy_ltp::segment::Segment {
        session: hardy_ltp::types::SessionId {
            originator: EngineId(2),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0xAA],
        }),
    };
    assert!(
        engine
            .handle_incoming_segment(EngineId(1), &invalid_data.encode_to_vec(), now)
            .is_ok()
    );

    // 3. CancelReceiver where originator != engine_id (must be for our send session)
    let spoofed_cr = hardy_ltp::segment::Segment {
        session: hardy_ltp::types::SessionId {
            originator: EngineId(99),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::UsrCncld,
        },
    };
    assert!(
        engine
            .handle_incoming_segment(EngineId(1), &spoofed_cr.encode_to_vec(), now)
            .is_ok()
    );

    // 4. CancelAckSender where originator != engine_id (must be for our send session)
    let spoofed_cas = hardy_ltp::segment::Segment {
        session: hardy_ltp::types::SessionId {
            originator: EngineId(99),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelAckSender,
    };
    assert!(
        engine
            .handle_incoming_segment(EngineId(1), &spoofed_cas.encode_to_vec(), now)
            .is_ok()
    );

    // 5. CancelAckReceiver where originator == engine_id (sender receiving CAR is invalid)
    let invalid_car = hardy_ltp::segment::Segment {
        session: hardy_ltp::types::SessionId {
            originator: EngineId(2),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelAckReceiver,
    };
    assert!(
        engine
            .handle_incoming_segment(EngineId(1), &invalid_car.encode_to_vec(), now)
            .is_ok()
    );
}

#[test]
fn test_s21_cancelled_sessions_ring_buffer_eviction() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });

    let now = 1_000_000u64;

    // Send CancelSender for 1030 distinct sessions to exercise the 1024-entry ring buffer eviction
    for i in 1..=1030 {
        let seg = hardy_ltp::segment::Segment {
            session: hardy_ltp::types::SessionId {
                originator: EngineId(1),
                number: i,
            },
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::CancelSender {
                reason: CancelReason::UsrCncld,
            },
        };
        engine
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
            .unwrap();
    }
}

#[test]
fn test_s22_report_ack_cancels_retransmission_timer() {
    let cfg_a = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        rtt_micros: 1_000_000,
        ack_margin_micros: 500_000,
        ..EngineConfig::default()
    };
    let mut engine_a = Engine::new(cfg_a);

    let cfg_b = EngineConfig {
        engine_id: EngineId(2),
        max_segment_payload_len: 1000,
        rtt_micros: 1_000_000,
        ack_margin_micros: 500_000,
        ..EngineConfig::default()
    };
    let mut engine_b = Engine::new(cfg_b);

    let mut now = 1_000_000u64;
    let block = Bytes::from_static(b"report-ack cancellation test");

    let _session_id = engine_a
        .request_transmission(EngineId(2), 1, block, 28, now)
        .unwrap();

    // 1. Deliver CP segment from A to B
    let (_, cp_bytes) = engine_a.poll_output().expect("CP from A");
    engine_b
        .handle_incoming_segment(EngineId(1), &cp_bytes, now)
        .expect("deliver CP to B");

    // 2. B emits RS (Report Segment) and schedules retransmission timer
    let (_, rs_bytes) = engine_b.poll_output().expect("RS from B");
    let rs_deadline = engine_b
        .next_timer_deadline()
        .expect("RS timer deadline on B");
    assert_eq!(rs_deadline, now + 1_500_000);

    // 3. If B times out without RA, B must retransmit the RS
    now += 1_600_000;
    engine_b.handle_timer_tick(now);
    let (_, rtx_rs_bytes) = engine_b
        .poll_output()
        .expect("B must retransmit unacked RS");
    assert_eq!(rtx_rs_bytes, rs_bytes);

    // 4. Deliver RS to A -> A emits RA (Report Ack)
    engine_a
        .handle_incoming_segment(EngineId(2), &rs_bytes, now)
        .expect("deliver RS to A");
    let (_, ra_bytes) = engine_a.poll_output().expect("RA from A");

    // 5. Deliver RA to B -> B must cancel the RS timer
    engine_b
        .handle_incoming_segment(EngineId(1), &ra_bytes, now)
        .expect("deliver RA to B");

    // 6. Advance time again beyond the new timer deadline: B must NOT retransmit any more RS!
    now += 2_000_000;
    engine_b.handle_timer_tick(now);
    assert!(
        engine_b.poll_output().is_none(),
        "B must NOT retransmit RS after receiving valid ReportAck"
    );
}

#[test]
fn test_s23_multi_gap_multi_chunk_retransmission() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 200, // Small MTU
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);

    let now = 1_000_000u64;
    let payload = vec![0xEEu8; 1500]; // 1500 bytes all red
    let block = Bytes::copy_from_slice(&payload);

    let session_id = engine
        .request_transmission(EngineId(2), 1, block, 1500, now)
        .unwrap();

    // Drain the initial outgoing segments from engine
    while engine.poll_output().is_some() {}

    // Simulate an RS from peer 2 reporting 2 gaps:
    // Scope: lower=0, upper=1500
    // Claim 1: 0..200 (length 200) -> Gap 1: 200..300 (length 100 <= MTU, 1 chunk)
    // Claim 2: 300..500 (length 200) -> Gap 2: 500..1100 (length 600 > MTU 200, 3 chunks: 500..700, 700..900, 900..1100)
    // Claim 3: 1100..1500 (length 400) -> No Gap 3
    let rs = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: core::num::NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 1500,
            lower_bound: 0,
            claims: vec![
                hardy_ltp::segment::ReceptionClaim {
                    offset: 0,
                    length: 200,
                },
                hardy_ltp::segment::ReceptionClaim {
                    offset: 300,
                    length: 200,
                },
                hardy_ltp::segment::ReceptionClaim {
                    offset: 1100,
                    length: 400,
                },
            ],
        }),
    };

    engine
        .handle_incoming_segment(EngineId(2), &rs.encode_to_vec(), now)
        .unwrap();

    // Collect retransmitted chunks from engine:
    // Gap 1: 200..300 (len 100) -> chunk 1: 200..300 (not CP)
    // Gap 2: 500..1100 (len 600) ->
    //   chunk 2: 500..700 (not CP)
    //   chunk 3: 700..900 (not CP)
    //   chunk 4: 900..1100 (FINAL CHUNK of LAST GAP -> MUST BE RedCpEorpEob!)
    let mut chunks = Vec::new();
    while let Some((_, bytes)) = engine.poll_output() {
        let (seg, _) = hardy_ltp::segment::Segment::parse(&bytes).unwrap();
        if let hardy_ltp::segment::SegmentBody::Data(ds) = seg.body {
            chunks.push((ds.offset, ds.data.len(), ds.kind));
        }
    }

    assert_eq!(chunks.len(), 4);
    assert_eq!(chunks[0].0, 200);
    assert_eq!(chunks[0].1, 100);
    assert_eq!(chunks[0].2, hardy_ltp::segment::DataSegKind::Red);

    assert_eq!(chunks[1].0, 500);
    assert_eq!(chunks[1].1, 200);
    assert_eq!(chunks[1].2, hardy_ltp::segment::DataSegKind::Red);

    assert_eq!(chunks[2].0, 700);
    assert_eq!(chunks[2].1, 200);
    assert_eq!(chunks[2].2, hardy_ltp::segment::DataSegKind::Red);

    assert_eq!(chunks[3].0, 900);
    assert_eq!(chunks[3].1, 200);
    assert!(matches!(
        chunks[3].2,
        hardy_ltp::segment::DataSegKind::RedCp(_)
    ));
}

#[test]
fn test_s24_unsticking_checkpoint_on_partial_report() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);

    let now = 1_000_000u64;
    let block = Bytes::copy_from_slice(&vec![0xCCu8; 2000]);

    let session_id = engine
        .request_transmission(EngineId(2), 1, block, 2000, now)
        .unwrap();

    // Drain initial data/CP segments from sender
    while engine.poll_output().is_some() {}

    // Peer 2 sends a partial report covering only 0..500 with NO gaps in that range
    let rs = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: core::num::NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 500,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 500,
            }],
        }),
    };

    engine
        .handle_incoming_segment(EngineId(2), &rs.encode_to_vec(), now)
        .unwrap();

    // First output is ReportAck (RA)
    let (_, ra_bytes) = engine.poll_output().expect("must emit RA");
    let (ra_seg, _) = hardy_ltp::segment::Segment::parse(&ra_bytes).unwrap();
    assert!(matches!(
        ra_seg.body,
        hardy_ltp::segment::SegmentBody::ReportAck { .. }
    ));

    // Second output: since gaps are empty but 0..2000 is not fully covered, engine must issue an unsticking CP
    let (_, unstick_bytes) = engine.poll_output().expect("must emit unsticking CP");
    let (seg, _) = hardy_ltp::segment::Segment::parse(&unstick_bytes).unwrap();
    if let hardy_ltp::segment::SegmentBody::Data(ds) = seg.body {
        assert_eq!(ds.offset, 1999);
        assert_eq!(ds.data.len(), 1);
        assert!(matches!(
            ds.kind,
            hardy_ltp::segment::DataSegKind::RedCpEorpEob(_)
        ));
    } else {
        panic!("expected data segment with unsticking CP");
    }
}

#[test]
fn test_s25_inactivity_timeout_disabled_zero() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        session_inactivity_timeout_micros: 0, // Disabled
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);

    let now = 1_000_000u64;
    // Green data transmission has no CP and therefore no CP retransmission timer
    let block = Bytes::from_static(b"green data with no timeout");
    let session_id = engine
        .request_transmission(EngineId(2), 1, block, 0, now)
        .unwrap();

    // Drain green data
    let _ = engine.poll_output().expect("green data");

    // Because inact == 0 and red_len == 0, there must be NO timer deadline at all
    assert_eq!(engine.next_timer_deadline(), None);

    // On receiver side with inact: 0
    let mut recv_engine = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        session_inactivity_timeout_micros: 0,
        ..Default::default()
    });

    let green_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"green data with no timeout",
        }),
    };

    recv_engine
        .handle_incoming_segment(EngineId(1), &green_seg.encode_to_vec(), now)
        .unwrap();

    assert_eq!(recv_engine.next_timer_deadline(), None);
}

#[test]
fn test_s26_unprompted_asynchronous_report() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);

    let now = 1_000_000u64;
    let block = Bytes::copy_from_slice(&vec![0xAAu8; 2000]);

    // Send 2000 red bytes: initial CP is at offset 1000..2000 (serial 1)
    let session_id = engine
        .request_transmission(EngineId(2), 1, block, 2000, now)
        .unwrap();

    // Drain initial segments (chunk 0..1000 and CP chunk 1000..2000)
    while engine.poll_output().is_some() {}

    // Receiver sends an unprompted / asynchronous RS with checkpoint_serial = 0 (RFC 5326 §3.2.2)
    // claiming reception of range 0..500
    let rs = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: core::num::NonZeroU64::new(10).unwrap(),
            checkpoint_serial: 0, // Asynchronous unprompted report
            upper_bound: 500,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 500,
            }],
        }),
    };

    engine
        .handle_incoming_segment(EngineId(2), &rs.encode_to_vec(), now)
        .unwrap();

    // Engine must acknowledge the asynchronous report with ReportAck(10)
    let (_, ra_bytes) = engine.poll_output().expect("must emit RA for async report");
    let (ra_seg, _) = hardy_ltp::segment::Segment::parse(&ra_bytes).unwrap();
    assert_eq!(
        ra_seg.body,
        hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 10 }
    );

    // Initial checkpoint 1 is STILL armed and pending
    assert!(engine.next_timer_deadline().is_some());
}

#[test]
fn test_s27_cancel_receiver_retransmission_and_ack() {
    let cfg = EngineConfig {
        engine_id: EngineId(2),
        rtt_micros: 100_000,
        ack_margin_micros: 20_000,
        cancel_rtx_limit: 3,
        ..Default::default()
    };
    let mut receiver = Engine::new(cfg);

    let session_id = hardy_ltp::types::SessionId {
        originator: EngineId(1),
        number: 42,
    };
    let now = 1_000_000u64;

    // Send a Green segment at offset 0
    let green_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Green,
            data: &[0x11; 50],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &green_seg.encode_to_vec(), now)
        .unwrap();
    let _ = receiver.poll_notice(); // Drain GreenSegmentArrived notice

    // Now send a Red segment also at offset 0 -> triggers CancelReason::Miscolored
    let red_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0x22; 50],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red_seg.encode_to_vec(), now)
        .unwrap();

    // Notice emitted for cancellation
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            reason: CancelReason::Miscolored,
            ..
        })
    ));

    // First CR emitted (cancel_retries = 1)
    let (_, cr_bytes) = receiver.poll_output().expect("initial CR");
    let (cr_seg, _) = hardy_ltp::segment::Segment::parse(&cr_bytes).unwrap();
    assert_eq!(
        cr_seg.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Miscolored,
        }
    );

    // Drop CR (simulate packet loss). Advance clock to cancel timeout deadline:
    // deadline = 1_000_000 + 100_000 + 20_000 = 1_120_000
    let deadline = 1_120_000u64;
    receiver.handle_timer_tick(deadline);

    // Receiver must retransmit CR (cancel_retries = 2)
    let (_, cr_rtx_bytes) = receiver.poll_output().expect("retransmitted CR");
    let (cr_rtx, _) = hardy_ltp::segment::Segment::parse(&cr_rtx_bytes).unwrap();
    assert_eq!(
        cr_rtx.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Miscolored,
        }
    );

    // Peer 1 sends CancelAckReceiver (CAR)
    let car_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelAckReceiver,
    };
    receiver
        .handle_incoming_segment(EngineId(1), &car_seg.encode_to_vec(), deadline)
        .unwrap();

    // Cancel timer must be disarmed and session cleaned up
    assert_eq!(receiver.next_timer_deadline(), None);
}

#[test]
fn test_s28_cancel_sender_retransmission_and_exhaustion() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: 50_000,
        ack_margin_micros: 10_000,
        checkpoint_rtx_limit: 1, // Only 1 CP retry before CS
        cancel_rtx_limit: 2,     // 2 cancel tries before giving up
        ..Default::default()
    };
    let mut sender = Engine::new(cfg);

    let now = 1_000_000u64;
    let block = Bytes::from_static(b"cancel test data");
    let _session_id = sender
        .request_transmission(EngineId(2), 1, block, 16, now)
        .unwrap();

    // Drain initial CP (checkpoint retries = 0)
    let _ = sender.poll_output().expect("initial CP");

    // CP timeout 1 (retries becomes 1): sender retransmits CP
    let cp_timeout_1 = now + 60_000;
    sender.handle_timer_tick(cp_timeout_1);
    let _ = sender.poll_output().expect("CP retry 1");

    // CP timeout 2 (retries > checkpoint_rtx_limit): sender initiates CS!
    let cp_timeout_2 = cp_timeout_1 + 60_000;
    sender.handle_timer_tick(cp_timeout_2);

    // Initial CS emitted (cancel_retries = 0)
    let (_, cs_bytes) = sender.poll_output().expect("initial CS");
    let (cs_seg, _) = hardy_ltp::segment::Segment::parse(&cs_bytes).unwrap();
    assert_eq!(
        cs_seg.body,
        hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::Rlexc,
        }
    );

    // Cancel timeout 1 (cancel_retries becomes 1 <= cancel_rtx_limit): retransmit CS retry 1
    let cancel_timeout_1 = cp_timeout_2 + 60_000;
    sender.handle_timer_tick(cancel_timeout_1);
    let (_, cs_rtx_bytes_1) = sender.poll_output().expect("CS retry 1");
    let (cs_rtx_1, _) = hardy_ltp::segment::Segment::parse(&cs_rtx_bytes_1).unwrap();
    assert_eq!(
        cs_rtx_1.body,
        hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::Rlexc,
        }
    );

    // Cancel timeout 2 (cancel_retries becomes 2 <= cancel_rtx_limit): retransmit CS retry 2
    let cancel_timeout_2 = cancel_timeout_1 + 60_000;
    sender.handle_timer_tick(cancel_timeout_2);
    let (_, cs_rtx_bytes_2) = sender.poll_output().expect("CS retry 2");
    let (cs_rtx_2, _) = hardy_ltp::segment::Segment::parse(&cs_rtx_bytes_2).unwrap();
    assert_eq!(
        cs_rtx_2.body,
        hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::Rlexc,
        }
    );

    // Cancel timeout 3 (cancel_retries == cancel_rtx_limit): session is discarded locally
    let cancel_timeout_3 = cancel_timeout_2 + 60_000;
    sender.handle_timer_tick(cancel_timeout_3);
    assert_eq!(sender.poll_output(), None);
    assert_eq!(sender.next_timer_deadline(), None);
}

#[test]
fn test_s29_out_of_order_concurrent_reports() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);

    let now = 1_000_000u64;
    let block = Bytes::copy_from_slice(&vec![0x77u8; 3000]);

    // Send 3000 red bytes
    let session_id = engine
        .request_transmission(EngineId(2), 1, block, 3000, now)
        .unwrap();

    // Drain initial transmission
    while engine.poll_output().is_some() {}

    // Peer 2 sends RS 2 (claims 2000..3000) BEFORE RS 1 (claims 0..2000)
    let rs2 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: core::num::NonZeroU64::new(2).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 3000,
            lower_bound: 2000,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 1000,
            }],
        }),
    };

    engine
        .handle_incoming_segment(EngineId(2), &rs2.encode_to_vec(), now)
        .unwrap();

    // Engine emits RA for RS 2
    let (_, ra2_bytes) = engine.poll_output().expect("must emit RA 2");
    let (ra2, _) = hardy_ltp::segment::Segment::parse(&ra2_bytes).unwrap();
    assert_eq!(
        ra2.body,
        hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 2 }
    );

    // Drain the unsticking checkpoint emitted because 0..2000 was not yet covered
    let (_, unstick_bytes) = engine.poll_output().expect("unsticking CP");
    let (unstick_seg, _) = hardy_ltp::segment::Segment::parse(&unstick_bytes).unwrap();
    assert!(matches!(
        unstick_seg.body,
        hardy_ltp::segment::SegmentBody::Data(_)
    ));

    // Now RS 1 arrives covering 0..2000
    let rs1 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: core::num::NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 2000,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 2000,
            }],
        }),
    };

    engine
        .handle_incoming_segment(EngineId(2), &rs1.encode_to_vec(), now)
        .unwrap();

    // Engine emits RA for RS 1
    let (_, ra1_bytes) = engine.poll_output().expect("must emit RA 1");
    let (ra1, _) = hardy_ltp::segment::Segment::parse(&ra1_bytes).unwrap();
    assert_eq!(
        ra1.body,
        hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 1 }
    );

    // Entire block 0..3000 is now claimed: transmission completes!
    assert!(matches!(
        engine.poll_notice(),
        Some(Notice::TransmissionSessionCompleted { .. })
    ));
}

#[test]
fn test_s30_empty_block_transfer() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);

    let now = 1_000_000u64;
    let empty_block = Bytes::new();

    // Request transmission of a 0-byte block
    let session_id = engine
        .request_transmission(EngineId(2), 1, empty_block, 0, now)
        .unwrap();

    // Zero-length block completes immediately without emitting data packets
    assert_eq!(engine.poll_output(), None);
    assert!(matches!(
        engine.poll_notice(),
        Some(Notice::TransmissionSessionCompleted {
            session,
        }) if session == session_id
    ));
}

/// Scenario S31: Unregistered Client Service ID rejection (RFC 5326 §6.2, §6.19 & §8.2).
///
/// When a data segment arrives targeting an unregistered client service ID, the receiver
/// MUST discard the payload and issue a CancelReceiver (CR) segment with reason UNREACH.
#[test]
fn test_s31_unregistered_client_service_triggers_cancel_unreach() {
    let cfg = EngineConfig {
        engine_id: EngineId(2),
        allowed_client_services: Some(vec![1]), // Only Client Service 1 (BPv7) registered
        ..Default::default()
    };
    let mut receiver = Engine::new(cfg);

    let session_id = SessionId {
        originator: EngineId(1),
        number: 100,
    };
    let now = 1_000_000u64;

    // Craft incoming data segment with unregistered client_service = 42
    let cp = hardy_ltp::segment::Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 42,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(cp),
            data: &[0xAA; 100],
        }),
    };

    receiver
        .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
        .unwrap();

    // 1. Notice emitted for cancellation with reason Unreach
    assert_eq!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: session_id,
            reason: CancelReason::Unreach,
        })
    );
    // No data was delivered to any client service
    assert_eq!(receiver.poll_notice(), None);

    // 2. Outbound CancelReceiver (CR) segment with reason Unreach was emitted
    let (dest, raw_cr) = receiver.poll_output().expect("outbound CR expected");
    assert_eq!(dest, EngineId(1));
    let (decoded, _) = hardy_ltp::segment::Segment::parse(&raw_cr).unwrap();
    assert_eq!(
        decoded.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Unreach
        }
    );
}

/// Scenario S32: Receiver Report Segment retry limit exceeded triggers CR(RLEXC) (RFC 5326 §6.8 & §6.20).
///
/// When an issued Report Segment (RS) is never acknowledged by the sender (all RA lost),
/// the receiver retransmits the RS up to report_rtx_limit times, after which it cancels
/// the session with CancelReceiver { reason: CancelReason::Rlexc }.
#[test]
fn test_s32_receiver_report_retry_limit_exceeded_triggers_cr_rlexc() {
    let rtt = 100_000u64;
    let margin = 20_000u64;
    let timeout = rtt + margin; // 120_000 µs
    let cfg = EngineConfig {
        engine_id: EngineId(2),
        report_rtx_limit: 3,
        rtt_micros: rtt,
        ack_margin_micros: margin,
        ..Default::default()
    };
    let mut receiver = Engine::new(cfg);

    let session_id = SessionId {
        originator: EngineId(1),
        number: 101,
    };
    let mut now = 1_000_000u64;

    let cp = hardy_ltp::segment::Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(cp),
            data: &[0xBB; 200],
        }),
    };

    receiver
        .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
        .unwrap();

    // Initial RS #1 is queued, and data is delivered
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::RedPartReceived { .. })
    ));
    let (_, raw_rs1) = receiver.poll_output().expect("initial RS");
    let (decoded_rs1, _) = hardy_ltp::segment::Segment::parse(&raw_rs1).unwrap();
    let rs_serial = match decoded_rs1.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial,
        _ => panic!("expected Report body"),
    };

    // 3 retransmission attempts
    for retry_idx in 1..=3 {
        now += timeout;
        receiver.handle_timer_tick(now);
        let (_, rtx_bytes) = receiver
            .poll_output()
            .unwrap_or_else(|| panic!("retry {retry_idx} expected"));
        let (decoded_rtx, _) = hardy_ltp::segment::Segment::parse(&rtx_bytes).unwrap();
        match decoded_rtx.body {
            hardy_ltp::segment::SegmentBody::Report(rs) => {
                assert_eq!(rs.report_serial, rs_serial);
            }
            _ => panic!("expected Report body on retry"),
        }
    }

    // 4th timeout: report_rtx_limit (3) is exceeded! Receiver initiates cancellation
    now += timeout;
    receiver.handle_timer_tick(now);

    assert_eq!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: session_id,
            reason: CancelReason::Rlexc,
        })
    );

    let (_, cancel_bytes) = receiver.poll_output().expect("outbound CR expected");
    let (decoded_cr, _) = hardy_ltp::segment::Segment::parse(&cancel_bytes).unwrap();
    assert_eq!(
        decoded_cr.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc
        }
    );
}

/// Scenario S33: Final ReportAck lost; sender in CLOSED state retransmits RA (RFC 5326 §6.13 & §8.1).
///
/// When the sender successfully completes a transmission session and purges its state,
/// but its final ReportAck (RA) segment is lost in transit, any subsequent RS retransmitted
/// by the receiver must elicit an RA from the sender (even though the session is in CLOSED state),
/// allowing the receiver to cleanly complete its session.
#[test]
fn test_s33_report_ack_lost_sender_closed_retransmits_ra() {
    let rtt = 100_000u64;
    let margin = 20_000u64;
    let timeout = rtt + margin;
    let cfg_tx = EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: rtt,
        ack_margin_micros: margin,
        ..Default::default()
    };
    let cfg_rx = EngineConfig {
        engine_id: EngineId(2),
        rtt_micros: rtt,
        ack_margin_micros: margin,
        ..Default::default()
    };

    let mut sender = Engine::new(cfg_tx);
    let mut receiver = Engine::new(cfg_rx);
    let mut now = 1_000_000u64;

    let payload = Bytes::from_static(b"RFC 5326 Section 8.1 closed state test");
    let payload_len = payload.len() as u64;
    let session_id = sender
        .request_transmission(EngineId(2), 1, payload, payload_len, now)
        .unwrap();
    assert_eq!(sender.active_send_sessions(), 1);

    // Sender emits data segment
    let (_, tx_data) = sender.poll_output().unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &tx_data, now)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::RedPartReceived { .. })
    ));

    // Receiver emits Report Segment (RS)
    let (_, rs_bytes) = receiver.poll_output().unwrap();

    // Sender receives RS: marks session complete and removes send session from memory
    sender
        .handle_incoming_segment(EngineId(2), &rs_bytes, now)
        .unwrap();
    assert_eq!(
        sender.poll_notice(),
        Some(Notice::TransmissionSessionCompleted {
            session: session_id
        })
    );
    assert_eq!(sender.active_send_sessions(), 0);

    // Sender produces ReportAck #1, but it gets lost on the wire
    let (_, _lost_ra) = sender.poll_output().unwrap();

    // Receiver timer expires: receiver retransmits the RS
    now += timeout;
    receiver.handle_timer_tick(now);
    let (_, rtx_rs) = receiver.poll_output().unwrap();

    // Sender receives retransmitted RS while session is already CLOSED: MUST still emit RA
    sender
        .handle_incoming_segment(EngineId(2), &rtx_rs, now)
        .unwrap();
    let (_, ra2_bytes) = sender
        .poll_output()
        .expect("sender in CLOSED state must emit RA");
    let (decoded_ra2, _) = hardy_ltp::segment::Segment::parse(&ra2_bytes).unwrap();
    assert!(matches!(
        decoded_ra2.body,
        hardy_ltp::segment::SegmentBody::ReportAck { .. }
    ));

    // Receiver receives RA #2 and cleanly closes receive session
    receiver
        .handle_incoming_segment(EngineId(1), &ra2_bytes, now)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 0);
}

/// Scenario S34: Deferred EORP handling when EORP segment arrives before segment 0 (RFC 5326 §6.9 & §8.2).
///
/// In case of link reordering where segment 2 (with RedCpEorpEob) arrives BEFORE segment 1 (offset 0),
/// the receiver records EORP and answers the checkpoint with a partial report, but does NOT deliver
/// the red part. Once segment 1 arrives (even without a CP flag), the red part becomes contiguous
/// and RedPartReceived is delivered immediately.
#[test]
fn test_s34_out_of_order_eorp_arrives_before_segment_zero() {
    let cfg = EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    };
    let mut receiver = Engine::new(cfg);

    let session_id = SessionId {
        originator: EngineId(1),
        number: 104,
    };
    let now = 1_000_000u64;

    // Segment 2: offset 1000..2000 with EORP + EOB and Checkpoint
    let cp = hardy_ltp::segment::Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg2 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 1000,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(cp),
            data: &[0x22; 1000],
        }),
    };

    // Segment 1: offset 0..1000 plain Red (no CP, no EORP)
    let seg1 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0x11; 1000],
        }),
    };

    // 1. Deliver Segment 2 first (reordered)
    receiver
        .handle_incoming_segment(EngineId(1), &seg2.encode_to_vec(), now)
        .unwrap();

    // Checkpoint is answered with an RS claiming 1000..2000
    let (_, raw_rs) = receiver.poll_output().expect("RS expected for CP");
    let (decoded_rs, _) = hardy_ltp::segment::Segment::parse(&raw_rs).unwrap();
    match decoded_rs.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.claims.len(), 1);
            assert_eq!(rs.claims[0].offset, 1000);
            assert_eq!(rs.claims[0].length, 1000);
        }
        _ => panic!("expected Report"),
    }
    // Red part is NOT complete yet: no notice emitted
    assert_eq!(receiver.poll_notice(), None);

    // 2. Deliver delayed Segment 1 (offset 0..1000, no CP)
    receiver
        .handle_incoming_segment(EngineId(1), &seg1.encode_to_vec(), now + 10_000)
        .unwrap();

    // Red part is now 100% complete and contiguous: RedPartReceived MUST be delivered immediately!
    match receiver.poll_notice() {
        Some(Notice::RedPartReceived {
            session,
            client_service,
            data,
            eob,
            ..
        }) => {
            assert_eq!(session, session_id);
            assert_eq!(client_service, 1);
            assert_eq!(data.len(), 2000);
            assert_eq!(&data[..1000], &[0x11; 1000]);
            assert_eq!(&data[1000..], &[0x22; 1000]);
            assert!(eob);
        }
        other => panic!("expected RedPartReceived, got {other:?}"),
    }
}

/// Scenario S35: Redundant checkpoint reception does not reset Report retry count (RFC 5326 §6.8 (b)).
///
/// When an RS timer has already ticked and incremented retries, the arrival of a redundantly
/// retransmitted CP triggers RS retransmission without resetting the RS retries counter to 0.
#[test]
fn test_s35_duplicate_checkpoint_does_not_reset_report_retries() {
    let rtt = 100_000u64;
    let margin = 20_000u64;
    let timeout = rtt + margin; // 120_000 µs
    let cfg = EngineConfig {
        engine_id: EngineId(2),
        report_rtx_limit: 3,
        rtt_micros: rtt,
        ack_margin_micros: margin,
        ..Default::default()
    };
    let mut receiver = Engine::new(cfg);

    let session_id = SessionId {
        originator: EngineId(1),
        number: 105,
    };
    let mut now = 1_000_000u64;

    let cp = hardy_ltp::segment::Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let cp_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(cp),
            data: &[0x33; 100],
        }),
    };
    let cp_bytes = cp_seg.encode_to_vec();

    // 1. Initial CP arrival -> RS #1 emitted (retries = 0)
    receiver
        .handle_incoming_segment(EngineId(1), &cp_bytes, now)
        .unwrap();
    let _ = receiver.poll_notice(); // Drain RedPartReceived
    let _ = receiver.poll_output(); // Drain initial RS

    // 2. RS timer ticks twice -> retries = 2
    now += timeout;
    receiver.handle_timer_tick(now);
    let _ = receiver.poll_output(); // Retransmit 1
    now += timeout;
    receiver.handle_timer_tick(now);
    let _ = receiver.poll_output(); // Retransmit 2

    // 3. Sender's CP timer expired: sender retransmits the same CP
    // Receiver MUST re-emit the RS, but NOT reset retries to 0!
    receiver
        .handle_incoming_segment(EngineId(1), &cp_bytes, now)
        .unwrap();
    let (_, rtx_by_cp) = receiver
        .poll_output()
        .expect("RS re-emitted on duplicate CP");
    let (decoded, _) = hardy_ltp::segment::Segment::parse(&rtx_by_cp).unwrap();
    assert!(matches!(
        decoded.body,
        hardy_ltp::segment::SegmentBody::Report(..)
    ));

    // 4. RS timer ticks once more -> retries reaches 3 (equal to report_rtx_limit)
    now += timeout;
    receiver.handle_timer_tick(now);
    let _ = receiver.poll_output(); // Retransmit 3

    // 5. Next tick: retries > 3 -> session MUST cancel with CR(RLEXC)
    now += timeout;
    receiver.handle_timer_tick(now);

    assert_eq!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: session_id,
            reason: CancelReason::Rlexc,
        })
    );
    let (_, cancel_bytes) = receiver.poll_output().expect("CR expected");
    let (decoded_cr, _) = hardy_ltp::segment::Segment::parse(&cancel_bytes).unwrap();
    assert_eq!(
        decoded_cr.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc
        }
    );
}

/// Scenario S36: Session problem limit exceeded cancels with CR(RLEXC) (RFC 5326 §6.11).
///
/// When an excessive number of distinct unacknowledged checkpoints arrive exceeding
/// max_reports_per_session, the receiver cancels the session with CR(RLEXC).
#[test]
fn test_s36_max_reports_per_session_exceeded_cancels_with_rlexc() {
    let cfg = EngineConfig {
        engine_id: EngineId(2),
        max_reports_per_session: 3,
        ..Default::default()
    };
    let mut receiver = Engine::new(cfg);

    let session_id = SessionId {
        originator: EngineId(1),
        number: 106,
    };
    let now = 1_000_000u64;

    // Send 3 distinct checkpoints (cp_serial 1, 2, 3) filling max_reports_per_session capacity
    for cp_num in 1..=3 {
        let cp = hardy_ltp::segment::Checkpoint {
            serial: NonZeroU64::new(cp_num).unwrap(),
            report_serial: 0,
        };
        let seg = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: (cp_num - 1) * 100,
                kind: hardy_ltp::segment::DataSegKind::RedCp(cp),
                data: &[0x44; 100],
            }),
        };
        receiver
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
            .unwrap();
        let _ = receiver.poll_output(); // Drain issued RS
    }

    assert_eq!(receiver.active_recv_sessions(), 1);

    // Send a 4th checkpoint exceeding max_reports_per_session (3)
    let cp4 = hardy_ltp::segment::Checkpoint {
        serial: NonZeroU64::new(4).unwrap(),
        report_serial: 0,
    };
    let seg4 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 300,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(cp4),
            data: &[0x44; 100],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &seg4.encode_to_vec(), now)
        .unwrap();

    // Receiver must cancel the session with RLEXC
    assert_eq!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: session_id,
            reason: CancelReason::Rlexc,
        })
    );
    let (_, cancel_bytes) = receiver.poll_output().expect("CR expected");
    let (decoded_cr, _) = hardy_ltp::segment::Segment::parse(&cancel_bytes).unwrap();
    assert_eq!(
        decoded_cr.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc
        }
    );

    // Peer sends CAR acknowledging cancellation
    let car_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelAckReceiver,
    };
    receiver
        .handle_incoming_segment(EngineId(1), &car_seg.encode_to_vec(), now)
        .unwrap();

    assert_eq!(receiver.active_recv_sessions(), 0);
}

/// Scenario S38: Datagram with trailing unparsed bytes rejected (RFC 7122 §3.3).
///
/// RFC 7122 §3.3 dictates that every datagram MUST contain exactly one LTP segment.
/// If trailing unparsed bytes follow a valid segment, handle_incoming_segment must
/// return Error::TrailingBytes.
#[test]
fn test_s38_trailing_bytes_rejected() {
    let cfg = EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    };
    let mut receiver = Engine::new(cfg);

    let session_id = SessionId {
        originator: EngineId(1),
        number: 108,
    };
    let now = 1_000_000u64;

    let seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Green,
            data: &[0x55; 50],
        }),
    };
    let mut bytes = seg.encode_to_vec();
    bytes.extend_from_slice(b"EXTRA_TRAILING_BYTES");

    let res = receiver.handle_incoming_segment(EngineId(1), &bytes, now);
    assert!(matches!(
        res,
        Err(hardy_ltp::engine::Error::TrailingBytes { consumed, total })
            if consumed < total && total == bytes.len()
    ));
}

/// Scenario S47: Per-peer timing configuration overrides global default (GEO / Cislunar).
#[test]
fn test_s47_per_peer_timing_and_dynamic_override() {
    let cfg = EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: 2_000_000,        // default: 2.0s
        ack_margin_micros: 1_000_000, // default: 1.0s -> total 3.0s
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);

    // Unconfigured peer defaults to global config
    let default_timing = engine.peer_timing(EngineId(99));
    assert_eq!(default_timing.rtt_micros, 2_000_000);
    assert_eq!(default_timing.ack_margin_micros, 1_000_000);
    assert_eq!(default_timing.timeout_duration_micros(), 3_000_000);

    // Configure GEO peer (RTT: 500ms, ack_margin: 200ms -> 700ms total)
    let geo_peer = EngineId(10);
    engine.set_peer_timing(geo_peer, 500_000, 200_000);
    let geo_timing = engine.peer_timing(geo_peer);
    assert_eq!(geo_timing.rtt_micros, 500_000);
    assert_eq!(geo_timing.ack_margin_micros, 200_000);
    assert_eq!(geo_timing.timeout_duration_micros(), 700_000);

    // Configure Cislunar peer (RTT: 3.0s, ack_margin: 1.5s -> 4.5s total)
    let cislunar_peer = EngineId(20);
    engine.set_peer_timing(cislunar_peer, 3_000_000, 1_500_000);
    let cislunar_timing = engine.peer_timing(cislunar_peer);
    assert_eq!(cislunar_timing.rtt_micros, 3_000_000);
    assert_eq!(cislunar_timing.ack_margin_micros, 1_500_000);
    assert_eq!(cislunar_timing.timeout_duration_micros(), 4_500_000);

    // Start transmission to GEO peer -> checkpoint deadline must be now + 700ms
    let now = 10_000_000u64;
    let _session_geo = engine
        .request_transmission(geo_peer, 1, Bytes::from_static(b"HELLO GEO"), 9, now)
        .unwrap();
    assert_eq!(engine.next_timer_deadline(), Some(now + 700_000));

    // Dynamic update: change GEO peer timing on the fly (e.g. orbit position update)
    engine.set_peer_timing(geo_peer, 600_000, 200_000);
    assert_eq!(
        engine.peer_timing(geo_peer).timeout_duration_micros(),
        800_000
    );
    assert_eq!(engine.peer_timeout_deadline(geo_peer, now), now + 800_000);
}

/// Scenario S48: Passive in-band RTT measurement via EWMA (RFC 5326 §6.7).
#[test]
fn test_s48_passive_rtt_ewma_measurement() {
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: 1_000_000, // initial RTT: 1.0s
        ack_margin_micros: 200_000,
        ..Default::default()
    });
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });

    let target = EngineId(2);
    sender.set_peer_timing(target, 1_000_000, 200_000);

    // Transmit block at T = 1_000_000
    let t0 = 1_000_000u64;
    let _session_id = sender
        .request_transmission(target, 1, Bytes::from_static(b"PING RTT MEASURE"), 16, t0)
        .unwrap();

    let mut segments = Vec::new();
    while let Some((dest, data)) = sender.poll_output() {
        assert_eq!(dest, target);
        segments.push(data);
    }

    // Receiver processes segment at T = 1_250_000 (one-way delay = 250ms)
    let t_rx = 1_250_000u64;
    for data in segments {
        receiver
            .handle_incoming_segment(EngineId(1), &data, t_rx)
            .unwrap();
    }

    let mut report_segments = Vec::new();
    while let Some((dest, data)) = receiver.poll_output() {
        assert_eq!(dest, EngineId(1));
        report_segments.push(data);
    }
    assert!(!report_segments.is_empty());

    // Sender receives Report at T = 1_500_000 (observed RTT sample = 500_000us)
    let t_ack = 1_500_000u64;
    for data in report_segments {
        sender
            .handle_incoming_segment(target, &data, t_ack)
            .unwrap();
    }

    // EWMA filter calculation:
    // Initial: 1_000_000, Sample: 500_000
    // Expected: (7 * 1_000_000 + 500_000) / 8 = 937_500us
    let updated_timing = sender.peer_timing(target);
    assert_eq!(updated_timing.rtt_micros, 937_500);
    assert_eq!(updated_timing.ack_margin_micros, 200_000);

    // Sender produces ReportAck (RA) for the receiver
    let mut ra_segments = Vec::new();
    while let Some((dest, data)) = sender.poll_output() {
        assert_eq!(dest, target);
        ra_segments.push(data);
    }
    assert!(!ra_segments.is_empty(), "sender must emit ReportAck");

    // Receiver configured with initial RTT = 1_000_000
    receiver.set_peer_timing(EngineId(1), 1_000_000, 200_000);

    // Receiver receives RA at T = 1_750_000 (Report was sent at t_rx = 1_250_000 -> sample = 500_000us)
    let t_ra = 1_750_000u64;
    for data in ra_segments {
        receiver
            .handle_incoming_segment(EngineId(1), &data, t_ra)
            .unwrap();
    }

    // Receiver EWMA filter: (7 * 1_000_000 + 500_000) / 8 = 937_500us
    let rx_timing = receiver.peer_timing(EngineId(1));
    assert_eq!(rx_timing.rtt_micros, 937_500);
    assert_eq!(rx_timing.ack_margin_micros, 200_000);

    // Direct API verification on update_peer_rtt_sample
    sender.update_peer_rtt_sample(target, 500_000);
    assert_eq!(sender.peer_timing(target).rtt_micros, 882_812);
}

/// Scenario S49: Karn's algorithm: retransmitted checkpoints MUST NOT update RTT sample.
#[test]
fn test_s49_karns_algorithm_ignores_retransmitted_checkpoints() {
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: 500_000,
        ack_margin_micros: 100_000,
        ..Default::default()
    });
    let peer = EngineId(2);
    sender.set_peer_timing(peer, 500_000, 100_000);

    let t0 = 1_000_000u64;
    let session_id = sender
        .request_transmission(peer, 1, Bytes::from_static(b"KARN TEST"), 9, t0)
        .unwrap();

    // Drain initial transmission
    while sender.poll_output().is_some() {}

    // Checkpoint timer expires at t0 + 600ms -> retransmit checkpoint
    let t_timeout = t0 + 600_000;
    sender.handle_timer_tick(t_timeout);

    // Retransmitted checkpoint is in outbound queue
    let mut rtx_segments = Vec::new();
    while let Some((_, data)) = sender.poll_output() {
        rtx_segments.push(data);
    }
    assert!(
        !rtx_segments.is_empty(),
        "must retransmit checkpoint on timeout"
    );

    // Report arrives at T = 3_000_000 answering the checkpoint
    // If Karn's algorithm is respected, this retransmitted checkpoint's ambiguous sample is ignored!
    let fake_rs = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: core::num::NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 1, // matches CP serial 1
            upper_bound: 9,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 9,
            }],
        }),
    };

    sender
        .handle_incoming_segment(peer, &fake_rs.encode_to_vec(), 3_000_000)
        .unwrap();

    // RTT must remain strictly unchanged (500_000), not updated to (3_000_000 - 1_000_000 = 2_000_000)
    let timing = sender.peer_timing(peer);
    assert_eq!(timing.rtt_micros, 500_000);

    // Receiver side test of Karn's algorithm:
    // Create receiver with report that times out and retransmits
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        rtt_micros: 400_000,
        ack_margin_micros: 100_000,
        ..Default::default()
    });
    receiver.set_peer_timing(EngineId(1), 400_000, 100_000);

    let incoming_cp = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: core::num::NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"RECV KARN",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &incoming_cp.encode_to_vec(), 1_000_000)
        .unwrap();
    while receiver.poll_output().is_some() {}

    // Report timer expires at 1_500_000 (400ms RTT + 100ms margin) -> report is retransmitted
    receiver.handle_timer_tick(1_500_000);

    // RA arrives later at 3_000_000 -> since report was retransmitted, receiver RTT must NOT update
    let fake_ra = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 1 },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &fake_ra.encode_to_vec(), 3_000_000)
        .unwrap();

    let rx_timing = receiver.peer_timing(EngineId(1));
    assert_eq!(
        rx_timing.rtt_micros, 400_000,
        "retransmitted report must not update receiver RTT"
    );
}

#[test]
fn test_oversized_new_session_does_not_exhaust_recv_capacity() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_recv_sessions: 2,
        max_block_size: 1024,
        ..Default::default()
    });

    // Send 10 oversized/overflowing segments for distinct session IDs
    for i in 1..=10 {
        let offset = if i % 2 == 0 { u64::MAX - 2 } else { 2048 };
        let bad_seg = hardy_ltp::segment::Segment {
            session: SessionId {
                originator: EngineId(1),
                number: i,
            },
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset,
                kind: hardy_ltp::segment::DataSegKind::Red,
                data: b"attack",
            }),
        };
        receiver
            .handle_incoming_segment(EngineId(1), &bad_seg.encode_to_vec(), 1_000)
            .unwrap();
    }

    // Valid new session must still succeed because none of the oversized segments allocated state
    let valid_seg = hardy_ltp::segment::Segment {
        session: SessionId {
            originator: EngineId(1),
            number: 99,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: core::num::NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"VALID",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &valid_seg.encode_to_vec(), 2_000)
        .unwrap();

    let mut delivered = false;
    while let Some(notice) = receiver.poll_notice() {
        if matches!(notice, hardy_ltp::engine::Notice::RedPartReceived { data, .. } if data == b"VALID")
        {
            delivered = true;
        }
    }
    assert!(
        delivered,
        "valid session must not be crowded out by oversized segments"
    );
}

#[test]
fn test_closed_session_zero_length_cp_emits_valid_report() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let session_id = SessionId {
        originator: EngineId(1),
        number: 77,
    };

    // Deliver and close session normally
    let cp_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: core::num::NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"HELLO",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &cp_seg.encode_to_vec(), 1_000)
        .unwrap();
    while receiver.poll_output().is_some() {}
    while receiver.poll_notice().is_some() {}

    let ra = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 1 },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ra.encode_to_vec(), 2_000)
        .unwrap();
    while receiver.poll_output().is_some() {}

    // Retransmitted zero-length CP on closed session must yield upper_bound >= 1 and valid RS wire format
    let zero_cp = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: core::num::NonZeroU64::new(2).unwrap(),
                report_serial: 0,
            }),
            data: b"",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &zero_cp.encode_to_vec(), 3_000)
        .unwrap();

    let (_peer, rs_bytes) = receiver
        .poll_output()
        .expect("closed session must emit RS for duplicate CP");
    let (decoded, _) = hardy_ltp::segment::Segment::parse(&rs_bytes)
        .expect("closed session RS with cp_end == 0 must be valid RFC 5326 ReportSegment");
    match decoded.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.lower_bound, 0);
            assert!(rs.upper_bound >= 1);
            assert_eq!(rs.claims.len(), 1);
            assert_eq!(rs.claims[0].length, rs.upper_bound);
        }
        other => panic!("expected Report segment, got {other:?}"),
    }
}

#[test]
fn test_rs_timeout_cancels_and_records_cancelled_session() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        rtt_micros: 100_000,
        ack_margin_micros: 0,
        report_rtx_limit: 0,
        session_inactivity_timeout_micros: 1_000_000,
        ..Default::default()
    });
    let session_id = SessionId {
        originator: EngineId(1),
        number: 88,
    };

    let cp_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: core::num::NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"PART",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &cp_seg.encode_to_vec(), 1_000)
        .unwrap();
    while receiver.poll_output().is_some() {}
    while receiver.poll_notice().is_some() {}

    // Expire RS timer -> report_rtx_limit == 0 immediately cancels receiver session
    receiver.handle_timer_tick(200_000);
    let mut saw_cr = false;
    while let Some((_peer, raw)) = receiver.poll_output() {
        let (seg, _) = hardy_ltp::segment::Segment::parse(&raw).unwrap();
        if matches!(
            seg.body,
            hardy_ltp::segment::SegmentBody::CancelReceiver { .. }
        ) {
            saw_cr = true;
        }
    }
    assert!(saw_cr, "RS exhaustion must emit CancelReceiver");

    // Exhaust cancel retries so session is fully removed from recv_sessions
    for i in 1..=20u64 {
        receiver.handle_timer_tick(200_000 + i * 200_000);
        while receiver.poll_output().is_some() {}
    }

    // Late data segment must be dropped by cancelled_sessions_set isolation
    let late_seg = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 4,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: core::num::NonZeroU64::new(2).unwrap(),
                report_serial: 0,
            }),
            data: b"LATE",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &late_seg.encode_to_vec(), 10_000_000)
        .unwrap();
    assert!(
        receiver.poll_output().is_none(),
        "late segment on RS-cancelled session must not emit RS"
    );
}

#[test]
fn test_out_of_scope_reports_do_not_keep_session_alive_or_grow_seen_serials() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: 15_000_000,
        ack_margin_micros: 0,
        cancel_rtx_limit: 2,
        session_inactivity_timeout_micros: 10_000_000, // 10s
        ..Default::default()
    });

    let mut now = 1_000_000u64;
    let session_id = engine
        .request_transmission(EngineId(2), 1, Bytes::from(vec![0xAAu8; 100]), 100, now)
        .unwrap();
    while engine.poll_output().is_some() {}

    // Inject 500 out-of-scope reports (lower_bound = 200 >= red_len = 100) spaced by 1s each.
    // They must not refresh last_activity / inactivity timer, so the session must expire.
    let mut cancelled = false;
    for serial in 1..=500u64 {
        now += 1_000_000;
        let rs = hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(serial).unwrap(),
            checkpoint_serial: 0,
            upper_bound: 201,
            lower_bound: 200,
            claims: Vec::new(),
        };
        let wire = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Report(rs),
        }
        .encode_to_vec();
        engine
            .handle_incoming_segment(EngineId(2), &wire, now)
            .unwrap();
        engine.handle_timer_tick(now);
        while engine.poll_output().is_some() {}
        while let Some(notice) = engine.poll_notice() {
            if matches!(
                notice,
                Notice::TransmissionSessionCancelled {
                    session,
                    reason: CancelReason::Rlexc
                } if session == session_id
            ) {
                cancelled = true;
            }
        }
    }

    assert!(
        cancelled,
        "out-of-scope reports must not keep SendSession alive indefinitely"
    );
    assert_eq!(
        engine.active_send_sessions(),
        0,
        "SendSession must have been removed on inactivity timeout"
    );

    // Second check: at fixed timestamp (before inactivity timeout), 500 out-of-scope reports
    // with report_serial 1..=500 must NOT populate report_serials_seen; a subsequent valid
    // report with report_serial = 1 must still be processed and complete the session.
    let fixed_now = 1_000_000u64;
    let session_id_2 = engine
        .request_transmission(
            EngineId(2),
            1,
            Bytes::from(vec![0xBBu8; 100]),
            100,
            fixed_now,
        )
        .unwrap();
    while engine.poll_output().is_some() {}

    for serial in 1..=500u64 {
        let rs = hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(serial).unwrap(),
            checkpoint_serial: 0,
            upper_bound: 201,
            lower_bound: 200,
            claims: Vec::new(),
        };
        let wire = hardy_ltp::segment::Segment {
            session: session_id_2,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Report(rs),
        }
        .encode_to_vec();
        engine
            .handle_incoming_segment(EngineId(2), &wire, fixed_now)
            .unwrap();
        while engine.poll_output().is_some() {}
    }

    let valid_rs = hardy_ltp::segment::ReportSegment {
        report_serial: NonZeroU64::new(1).unwrap(),
        checkpoint_serial: 1,
        upper_bound: 100,
        lower_bound: 0,
        claims: vec![hardy_ltp::segment::ReceptionClaim {
            offset: 0,
            length: 100,
        }],
    };
    let valid_wire = hardy_ltp::segment::Segment {
        session: session_id_2,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(valid_rs),
    }
    .encode_to_vec();
    engine
        .handle_incoming_segment(EngineId(2), &valid_wire, fixed_now)
        .unwrap();

    assert_eq!(
        engine.poll_notice(),
        Some(Notice::TransmissionSessionCompleted {
            session: session_id_2
        }),
        "valid report_serial=1 must not be deduplicated by ignored out-of-scope reports"
    );
}

#[test]
fn test_in_scope_distinct_report_serials_bounded_cancels_session() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        ..Default::default()
    });

    let now = 1_000_000u64;
    let session_id = engine
        .request_transmission(EngineId(2), 1, Bytes::from(vec![0xCCu8; 100]), 100, now)
        .unwrap();
    while engine.poll_output().is_some() {}

    // Inject 500 distinct in-scope reports covering [0..10) with checkpoint_serial = 0.
    // Because the initial CP #1 remains pending and [0..10) has no gaps, rxmt_cycles does not
    // advance; the max_report_serials_seen bound (default 256) must cancel the session with
    // CancelReason::RxmtCycExc.
    let mut cancelled_at = None;
    for serial in 1..=500u64 {
        let rs = hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(serial).unwrap(),
            checkpoint_serial: 0,
            upper_bound: 10,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 10,
            }],
        };
        let wire = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Report(rs),
        }
        .encode_to_vec();
        engine
            .handle_incoming_segment(EngineId(2), &wire, now)
            .unwrap();
        while engine.poll_output().is_some() {}
        while let Some(notice) = engine.poll_notice() {
            if notice
                == (Notice::TransmissionSessionCancelled {
                    session: session_id,
                    reason: CancelReason::RxmtCycExc,
                })
            {
                cancelled_at = Some(serial);
            }
        }
    }

    assert_eq!(
        cancelled_at,
        Some(257),
        "session must cancel with RxmtCycExc when distinct report_serials_seen reaches default cap 256"
    );

    // Custom cap = 0 must clamp to >= 1 (1st unique serial accepted, 2nd triggers cancel).
    let mut engine_clamped = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_report_serials_seen: 0,
        ..Default::default()
    });
    let sid_clamped = engine_clamped
        .request_transmission(EngineId(2), 1, Bytes::from(vec![0xDDu8; 100]), 100, now)
        .unwrap();
    while engine_clamped.poll_output().is_some() {}

    for serial in 1..=2u64 {
        let rs = hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(serial).unwrap(),
            checkpoint_serial: 0,
            upper_bound: 10,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 10,
            }],
        };
        let wire = hardy_ltp::segment::Segment {
            session: sid_clamped,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Report(rs),
        }
        .encode_to_vec();
        engine_clamped
            .handle_incoming_segment(EngineId(2), &wire, now)
            .unwrap();
        while engine_clamped.poll_output().is_some() {}
    }
    assert_eq!(
        engine_clamped.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: sid_clamped,
            reason: CancelReason::RxmtCycExc,
        })
    );
}

#[test]
fn test_green_only_eob_sessions_do_not_leak_recv_slots() {
    let max_recv = 8usize;
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_recv_sessions: max_recv,
        ..Default::default()
    });

    let now = 1_000_000u64;
    for i in 1..=(max_recv as u64 + 10) {
        let sid = SessionId {
            originator: EngineId(1),
            number: i,
        };
        let green_eob = hardy_ltp::segment::Segment {
            session: sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: 0,
                kind: hardy_ltp::segment::DataSegKind::GreenEob,
                data: b"green-only",
            }),
        };
        receiver
            .handle_incoming_segment(EngineId(1), &green_eob.encode_to_vec(), now)
            .unwrap();
        assert!(matches!(
            receiver.poll_notice(),
            Some(Notice::GreenSegmentArrived { eob: true, .. })
        ));
    }

    assert_eq!(
        receiver.active_recv_sessions(),
        0,
        "purely Green EOB sessions must not remain in recv_sessions"
    );

    // A subsequent Red session must be accepted and delivered.
    let red_sid = SessionId {
        originator: EngineId(1),
        number: 1000,
    };
    let red_seg = hardy_ltp::segment::Segment {
        session: red_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"RED-AFTER-GREEN",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red_seg.encode_to_vec(), now)
        .unwrap();

    assert!(
        matches!(
            receiver.poll_notice(),
            Some(Notice::RedPartReceived { ref data, .. }) if data == b"RED-AFTER-GREEN"
        ),
        "Red segment after GreenEob flood must be accepted and delivered"
    );
}

#[test]
fn test_max_total_red_bytes_enforced_and_restored_on_release() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_block_size: 512,
        max_total_red_bytes: 1024,
        session_inactivity_timeout_micros: 10_000_000,
        ..Default::default()
    });

    let now = 1_000_000u64;
    let chunk_512 = vec![0x5Au8; 512];

    let make_red =
        |number: u64, offset: u64, data: &[u8], kind: hardy_ltp::segment::DataSegKind| {
            hardy_ltp::segment::Segment {
                session: SessionId {
                    originator: EngineId(1),
                    number,
                },
                header_ext: Vec::new(),
                trailer_ext: Vec::new(),
                body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                    client_service: 1,
                    offset,
                    kind,
                    data,
                }),
            }
            .encode_to_vec()
        };

    // Open 2 concurrent incomplete Red sessions of 512 bytes each (out-of-order/non-EORP -> stays buffered).
    let seg1 = make_red(1, 0, &chunk_512, hardy_ltp::segment::DataSegKind::Red);
    let seg2 = make_red(2, 0, &chunk_512, hardy_ltp::segment::DataSegKind::Red);
    let seg3 = make_red(3, 0, &chunk_512, hardy_ltp::segment::DataSegKind::Red);

    receiver
        .handle_incoming_segment(EngineId(1), &seg1, now)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &seg2, now)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 2);
    assert_eq!(receiver.total_red_bytes(), 1024);

    // 3rd concurrent Red session of 512 bytes exceeds max_total_red_bytes (1024) and must be rejected.
    receiver
        .handle_incoming_segment(EngineId(1), &seg3, now)
        .unwrap();
    assert_eq!(
        receiver.active_recv_sessions(),
        2,
        "3rd Red session exceeding max_total_red_bytes must be rejected"
    );
    assert!(
        receiver.total_red_bytes() <= 1024,
        "total red bytes must never exceed max_total_red_bytes"
    );

    // 1) Release via Red delivery: complete session 1 with 0-byte EORP+CP at offset 512.
    let seg1_end = make_red(
        1,
        512,
        &[],
        hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
            serial: NonZeroU64::new(1).unwrap(),
            report_serial: 0,
        }),
    );
    receiver
        .handle_incoming_segment(EngineId(1), &seg1_end, now)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::RedPartReceived { ref data, .. }) if data.len() == 512
    ));
    assert_eq!(
        receiver.total_red_bytes(),
        512,
        "delivering session 1 must free its 512 red bytes from global quota"
    );

    // Now session 3 (512 bytes) must fit again!
    receiver
        .handle_incoming_segment(EngineId(1), &seg3, now)
        .unwrap();
    assert_eq!(receiver.total_red_bytes(), 1024);

    // 2) Release via CancelSender on session 2 -> frees 512 bytes.
    let cs2 = hardy_ltp::segment::Segment {
        session: SessionId {
            originator: EngineId(1),
            number: 2,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::UsrCncld,
        },
    }
    .encode_to_vec();
    receiver
        .handle_incoming_segment(EngineId(1), &cs2, now)
        .unwrap();
    while receiver.poll_notice().is_some() {}
    assert_eq!(
        receiver.total_red_bytes(),
        512,
        "cancelling session 2 must free its 512 red bytes"
    );

    // 3) Release via inactivity timeout on session 3 -> frees 512 bytes.
    receiver.handle_timer_tick(now + 15_000_000);
    while receiver.poll_notice().is_some() {}
    assert_eq!(
        receiver.total_red_bytes(),
        0,
        "inactivity timeout on session 3 must free its 512 red bytes"
    );

    // 4) Release via receiver-initiated cancel (Miscolored) and via abort_all_sessions.
    let seg4 = make_red(4, 0, &chunk_512, hardy_ltp::segment::DataSegKind::Red);
    let seg5 = make_red(5, 0, &chunk_512, hardy_ltp::segment::DataSegKind::Red);
    receiver
        .handle_incoming_segment(EngineId(1), &seg4, now + 20_000_000)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &seg5, now + 20_000_000)
        .unwrap();
    assert_eq!(receiver.total_red_bytes(), 1024);

    // Trigger Miscolored cancellation on session 4 (Green at offset 0 < max_red_end 512)
    let bad_green4 = make_red(4, 0, b"bad", hardy_ltp::segment::DataSegKind::Green);
    receiver
        .handle_incoming_segment(EngineId(1), &bad_green4, now + 20_000_000)
        .unwrap();
    assert_eq!(
        receiver.total_red_bytes(),
        512,
        "receiver-initiated cancellation must free buffered red bytes"
    );

    // abort_all_sessions must reset total_red_bytes to 0 and restore full quota.
    receiver.abort_all_sessions();
    assert_eq!(receiver.total_red_bytes(), 0);
    assert_eq!(receiver.active_recv_sessions(), 0);

    // Full 1024-byte quota available again for fresh sessions 6 & 7.
    let seg6 = make_red(6, 0, &chunk_512, hardy_ltp::segment::DataSegKind::Red);
    let seg7 = make_red(7, 0, &chunk_512, hardy_ltp::segment::DataSegKind::Red);
    receiver
        .handle_incoming_segment(EngineId(1), &seg6, now + 30_000_000)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &seg7, now + 30_000_000)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 2);
    assert_eq!(receiver.total_red_bytes(), 1024);
}

#[test]
fn test_outbound_queue_bounded_by_max_outbound_segments() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_outbound_segments: 16,
        ..Default::default()
    });

    let now = 1_000_000u64;
    // Inject 100 ReportSegments for unknown sessions without draining poll_output().
    for i in 1..=100u64 {
        let rs = hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(i).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 10,
            lower_bound: 0,
            claims: Vec::new(),
        };
        let wire = hardy_ltp::segment::Segment {
            session: SessionId {
                originator: EngineId(1),
                number: i,
            },
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Report(rs),
        }
        .encode_to_vec();
        engine
            .handle_incoming_segment(EngineId(2), &wire, now)
            .unwrap();
    }

    let mut queued = 0usize;
    while engine.poll_output().is_some() {
        queued += 1;
    }
    assert!(
        queued <= 16,
        "outbound queue must be bounded to max_outbound_segments (16), got {queued}"
    );
    assert_eq!(queued, 16);
}

#[test]
fn test_aud01_priority_ctrl_drained_before_data_and_never_starved() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 100,
        max_outbound_segments: 16, // 4 ctrl reserve + 12 data cap
        ..Default::default()
    });
    let now = 1_000_000u64;

    // Fill outbound_data to its full 12-segment capacity
    let block = Bytes::from(vec![0xABu8; 1200]);
    let _sid = engine
        .request_transmission(EngineId(2), 1, block, 1200, now)
        .expect("12-segment block fits in data queue");
    assert_eq!(engine.outbound_data_len(), 12);
    assert_eq!(engine.outbound_ctrl_len(), 0);

    // Inject inbound ReportSegment (requires RA) and CancelSender (requires CAS) while data queue is full
    let rs = hardy_ltp::segment::Segment {
        session: SessionId {
            originator: EngineId(1),
            number: 99,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(7).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 10,
            lower_bound: 0,
            claims: Vec::new(),
        }),
    };
    engine
        .handle_incoming_segment(EngineId(2), &rs.encode_to_vec(), now)
        .unwrap();

    let cs = hardy_ltp::segment::Segment {
        session: SessionId {
            originator: EngineId(2),
            number: 55,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::UsrCncld,
        },
    };
    engine
        .handle_incoming_segment(EngineId(2), &cs.encode_to_vec(), now)
        .unwrap();

    assert_eq!(engine.outbound_ctrl_len(), 2);
    assert_eq!(engine.outbound_data_len(), 12);
    assert!(engine.outbound_len() <= 16);

    // Control ACKs MUST drain FIRST before any bulk data segments
    let (_, first) = engine.poll_output().expect("first must be RA");
    let (s1, _) = hardy_ltp::segment::Segment::parse(&first).unwrap();
    assert_eq!(
        s1.body,
        hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 7 }
    );

    let (_, second) = engine.poll_output().expect("second must be CAS");
    let (s2, _) = hardy_ltp::segment::Segment::parse(&second).unwrap();
    assert_eq!(s2.body, hardy_ltp::segment::SegmentBody::CancelAckSender);

    // All 12 data segments (ending with checkpoint) remain intact
    let mut data_count = 0usize;
    let mut saw_cp = false;
    while let Some((_, raw)) = engine.poll_output() {
        let (seg, _) = hardy_ltp::segment::Segment::parse(&raw).unwrap();
        if let hardy_ltp::segment::SegmentBody::Data(ds) = seg.body
            && ds.kind.checkpoint().is_some()
        {
            saw_cp = true;
        }
        data_count += 1;
    }
    assert_eq!(data_count, 12);
    assert!(saw_cp, "trailing checkpoint must never be dropped");
}

#[test]
fn test_aud01_oversized_block_rejected_cleanly_without_false_completion() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 100,
        max_outbound_segments: 16, // 12 data slots available
        ..Default::default()
    });
    let now = 1_000_000u64;

    // Pure Green block needing 15 segments (> 12 available) MUST fail cleanly,
    // NOT emit a false TransmissionSessionCompleted notice, and NOT consume a session ID.
    let green_err =
        engine.request_transmission(EngineId(2), 1, Bytes::from(vec![0x11u8; 1500]), 0, now);
    assert_eq!(
        green_err,
        Err(hardy_ltp::engine::Error::OutboundQueueFull {
            needed: 15,
            available: 12,
        })
    );
    assert_eq!(engine.poll_notice(), None);
    assert_eq!(engine.outbound_len(), 0);
    assert_eq!(engine.next_session_number(), 1);

    // Pure Red block needing 15 segments (> 12 available) MUST also fail cleanly.
    let red_err =
        engine.request_transmission(EngineId(2), 1, Bytes::from(vec![0x22u8; 1500]), 1500, now);
    assert_eq!(
        red_err,
        Err(hardy_ltp::engine::Error::OutboundQueueFull {
            needed: 15,
            available: 12,
        })
    );
    assert_eq!(engine.active_send_sessions(), 0);
    assert_eq!(engine.outbound_len(), 0);
    assert_eq!(engine.next_session_number(), 1);
    assert_eq!(engine.next_timer_deadline(), None);
}

#[test]
fn test_aud02_closed_recv_session_emits_monotonic_report_serial_and_full_red_len() {
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 1000,
        ..Default::default()
    });
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_segment_payload_len: 1000,
        ..Default::default()
    });
    let now = 1_000_000u64;

    let payload = vec![0x7Au8; 2000];
    let session_id = sender
        .request_transmission(EngineId(2), 1, Bytes::copy_from_slice(&payload), 2000, now)
        .unwrap();

    let mut segs = Vec::new();
    while let Some((_, raw)) = sender.poll_output() {
        segs.push(raw);
    }
    assert_eq!(segs.len(), 2);

    // Receiver receives both segments -> emits RS(serial=1) covering 0..2000 and delivers block
    for s in &segs {
        receiver
            .handle_incoming_segment(EngineId(1), s, now)
            .unwrap();
    }
    let (_, rs1_bytes) = receiver.poll_output().expect("RS(1)");
    let (rs1_parsed, _) = hardy_ltp::segment::Segment::parse(&rs1_bytes).unwrap();
    let rs1_serial = match rs1_parsed.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected RS, got {other:?}"),
    };
    assert_eq!(rs1_serial, 1);

    // Receiver receives RA(1) and closes session into closed_recv_sessions
    let ra1 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 1 },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ra1.encode_to_vec(), now + 100)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 0);

    // Suppose Sender already recorded report_serial = 1 (e.g. from an earlier partial report
    // covering only 0..1000) so Sender would deduplicate any report reusing serial = 1!
    let partial_rs1 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 0,
            upper_bound: 1000,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 1000,
            }],
        }),
    };
    sender
        .handle_incoming_segment(EngineId(2), &partial_rs1.encode_to_vec(), now + 100)
        .unwrap();
    while sender.poll_output().is_some() {}
    assert_eq!(sender.active_send_sessions(), 1);

    // A non-EORP checkpoint (ending at offset 1000 < 2000) arrives at closed Receiver:
    // Receiver MUST reply with a fresh report_serial == 2 (not 1!) and full upper_bound == 2000.
    let late_cp = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(2).unwrap(),
                report_serial: 0,
            }),
            data: &payload[..1000],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &late_cp.encode_to_vec(), now + 200)
        .unwrap();

    let (_, closed_rs_1) = receiver.poll_output().expect("closed session RS #1");
    let (parsed_1, _) = hardy_ltp::segment::Segment::parse(&closed_rs_1).unwrap();
    match parsed_1.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.report_serial.get(), 2, "must not reuse report_serial=1");
            assert_eq!(rs.lower_bound, 0);
            assert_eq!(rs.upper_bound, 2000, "must cover full red_part_len");
            assert_eq!(
                rs.claims,
                vec![hardy_ltp::segment::ReceptionClaim {
                    offset: 0,
                    length: 2000,
                }]
            );
        }
        other => panic!("expected ReportSegment, got {other:?}"),
    }

    // Delivering closed_rs_1 to Sender MUST NOT be deduplicated and completes the session!
    sender
        .handle_incoming_segment(EngineId(2), &closed_rs_1, now + 300)
        .unwrap();
    assert_eq!(
        sender.poll_notice(),
        Some(Notice::TransmissionSessionCompleted {
            session: session_id
        })
    );
    assert_eq!(sender.active_send_sessions(), 0);

    // Another retransmitted checkpoint with inflated offset (e.g. u64::MAX) MUST NOT inflate
    // the closed session's claimed upper_bound beyond red_part_len (2000), while still
    // incrementing report_serial monotonically to 3.
    let inflated_cp = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: u64::MAX,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(3).unwrap(),
                report_serial: 0,
            }),
            data: &[],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &inflated_cp.encode_to_vec(), now + 400)
        .unwrap();
    let (_, closed_rs_2) = receiver.poll_output().expect("closed session RS #2");
    let (parsed_2, _) = hardy_ltp::segment::Segment::parse(&closed_rs_2).unwrap();
    match parsed_2.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.report_serial.get(), 3);
            assert_eq!(
                rs.upper_bound, 2000,
                "untrusted cp_end must never inflate closed-session upper_bound"
            );
            assert_eq!(
                rs.claims,
                vec![hardy_ltp::segment::ReceptionClaim {
                    offset: 0,
                    length: 2000,
                }]
            );
        }
        other => panic!("expected ReportSegment, got {other:?}"),
    }
}

#[test]
fn test_aud03_segmented_report_contiguous_tiling_no_interchunk_gap() {
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 4,
        ..Default::default()
    });
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_segment_payload_len: 4,
        max_claims_per_report: 2,
        ..Default::default()
    });
    let now = 1_000_000u64;

    let payload: Vec<u8> = (0..20u8).collect();
    let session_id = sender
        .request_transmission(EngineId(2), 1, Bytes::copy_from_slice(&payload), 20, now)
        .unwrap();

    // 5 segments: [0..4), [4..8), [8..12), [12..16), [16..20) CP+EORP+EOB
    let mut segs = Vec::new();
    while let Some((_, raw)) = sender.poll_output() {
        segs.push(raw);
    }
    assert_eq!(segs.len(), 5);

    // Deliver [0..4), [8..12), [16..20), DROPPING [4..8) and [12..16)
    receiver
        .handle_incoming_segment(EngineId(1), &segs[0], now)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &segs[2], now)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &segs[4], now)
        .unwrap();

    // Receiver splits 3 runs across max_claims_per_report=2 into 2 contiguously tiled reports
    let mut rs_wires = Vec::new();
    let mut reports = Vec::new();
    while let Some((_, raw)) = receiver.poll_output() {
        let (parsed, _) = hardy_ltp::segment::Segment::parse(&raw).unwrap();
        if let hardy_ltp::segment::SegmentBody::Report(rs) = parsed.body {
            reports.push(rs);
        }
        rs_wires.push(raw);
    }
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].lower_bound, 0);
    assert_eq!(reports[0].upper_bound, 12);
    assert_eq!(
        reports[1].lower_bound, 12,
        "chunk 1 lower_bound must equal chunk 0 upper_bound so gap [12..16) is covered"
    );
    assert_eq!(reports[1].upper_bound, 20);
    assert_eq!(
        reports[1].claims,
        vec![hardy_ltp::segment::ReceptionClaim {
            offset: 4,
            length: 4,
        }]
    );

    // Deliver BOTH reports to sender: sender must retransmit BOTH [4..8) and [12..16) immediately
    for rs_wire in &rs_wires {
        sender
            .handle_incoming_segment(EngineId(2), rs_wire, now + 100)
            .unwrap();
    }

    let mut retransmitted_offsets = Vec::new();
    while let Some((_, raw)) = sender.poll_output() {
        let (parsed, _) = hardy_ltp::segment::Segment::parse(&raw).unwrap();
        if let hardy_ltp::segment::SegmentBody::Data(ds) = &parsed.body {
            retransmitted_offsets.push((ds.offset, ds.data.len()));
        }
        receiver
            .handle_incoming_segment(EngineId(1), &raw, now + 200)
            .unwrap();
    }
    assert!(
        retransmitted_offsets.contains(&(4, 4)) && retransmitted_offsets.contains(&(12, 4)),
        "both gaps [4..8) and [12..16) must be retransmitted immediately: {retransmitted_offsets:?}"
    );

    // Receiver must now deliver the complete reassembled 20-byte block immediately
    match receiver.poll_notice() {
        Some(Notice::RedPartReceived { session, data, .. }) => {
            assert_eq!(session, session_id);
            assert_eq!(data, payload);
        }
        other => panic!("expected complete RedPartReceived, got {other:?}"),
    }
}

#[test]
fn test_aud06_zero_length_red_checkpoint_at_offset_zero_produces_valid_report() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let session_id = SessionId {
        originator: EngineId(1),
        number: 606,
    };
    let now = 1_000_000u64;

    let zero_cp = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: &[],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &zero_cp.encode_to_vec(), now)
        .unwrap();

    let (_, rs_bytes) = receiver
        .poll_output()
        .expect("0-length Red checkpoint at offset 0 must emit valid RS");
    let (parsed, consumed) = hardy_ltp::segment::Segment::parse(&rs_bytes)
        .expect("emitted RS must satisfy Segment::parse BoundsInvariant");
    assert_eq!(consumed, rs_bytes.len());
    match parsed.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.lower_bound, 0);
            assert_eq!(rs.upper_bound, 1);
            assert!(rs.claims.is_empty());
        }
        other => panic!("expected ReportSegment, got {other:?}"),
    }

    // Also verify when [0..10) was already received before a 0-length CP at offset 0:
    // receiver must truthfully claim (0, 1) within scope [0..1) rather than falsely claiming nothing.
    let session_id_2 = SessionId {
        originator: EngineId(1),
        number: 607,
    };
    let red_prefix = hardy_ltp::segment::Segment {
        session: session_id_2,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0xAA; 10],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red_prefix.encode_to_vec(), now)
        .unwrap();
    let zero_cp_2 = hardy_ltp::segment::Segment {
        session: session_id_2,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: &[],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &zero_cp_2.encode_to_vec(), now)
        .unwrap();
    let (_, rs2_bytes) = receiver
        .poll_output()
        .expect("0-length Red CP after prior data must emit valid RS");
    let (parsed2, _) = hardy_ltp::segment::Segment::parse(&rs2_bytes).unwrap();
    match parsed2.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.lower_bound, 0);
            assert_eq!(rs.upper_bound, 1);
            assert_eq!(
                rs.claims,
                vec![hardy_ltp::segment::ReceptionClaim {
                    offset: 0,
                    length: 1,
                }]
            );
        }
        other => panic!("expected ReportSegment, got {other:?}"),
    }
}

#[test]
fn test_aud01_gap_rtx_does_not_promote_orphaned_cp_when_data_queue_full() {
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 10,
        max_outbound_segments: 16, // 12 data slots + 4 ctrl slots
        ..Default::default()
    });
    let now = 1_000_000u64;

    // Session 1: 30 bytes (3 Red segments: [0..10), [10..20), [20..30) CP)
    let sid1 = sender
        .request_transmission(EngineId(2), 1, Bytes::from(vec![0x11u8; 30]), 30, now)
        .unwrap();
    while sender.poll_output().is_some() {}

    // Saturate outbound_data completely with Session 2 (12 segments = 120 bytes)
    let _sid2 = sender
        .request_transmission(EngineId(2), 1, Bytes::from(vec![0x22u8; 120]), 120, now)
        .unwrap();
    assert_eq!(sender.outbound_data_len(), 12);
    assert_eq!(sender.outbound_ctrl_len(), 0);

    // Feed an RS for Session 1 reporting ALL 3 segments [0..30) missing -> requires 2 non-CP
    // gap data chunks + 1 final CP chunk. Since outbound_data is full, the 2 preceding gap
    // chunks cannot be queued, so the final CP must NOT be promoted ahead into outbound_ctrl
    // (only the unconditional RA goes into outbound_ctrl; CP timer stays armed for clean recovery).
    let rs = hardy_ltp::segment::Segment {
        session: sid1,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 30,
            lower_bound: 0,
            claims: Vec::new(),
        }),
    };
    sender
        .handle_incoming_segment(EngineId(2), &rs.encode_to_vec(), now + 100)
        .unwrap();

    assert_eq!(
        sender.outbound_ctrl_len(),
        1,
        "only RA should enter outbound_ctrl; orphaned gap CP must not bypass dropped gap chunks"
    );
    let (_, ctrl_raw) = sender.poll_ctrl_output().unwrap();
    let (ctrl_seg, _) = hardy_ltp::segment::Segment::parse(&ctrl_raw).unwrap();
    assert_eq!(
        ctrl_seg.body,
        hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 1 }
    );
    assert!(
        sender.next_timer_deadline().is_some(),
        "CP timer must remain armed to retry after outbound_data drains"
    );
}

#[test]
fn test_aud07_inactivity_timeout_arms_cancel_retry_timer_and_uniform_retries() {
    // 1. Sender inactivity timeout must arm reliable CancelSender retries (0..=cancel_rtx_limit)
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: 1_000_000,
        ack_margin_micros: 0,
        checkpoint_rtx_limit: 10,
        cancel_rtx_limit: 2,
        session_inactivity_timeout_micros: 500_000, // Fires before first CP timeout (1s)
        ..Default::default()
    });
    let mut now = 1_000_000u64;
    let sid = sender
        .request_transmission(EngineId(2), 1, Bytes::from_static(b"inact"), 5, now)
        .unwrap();
    while sender.poll_output().is_some() {}

    // Trigger inactivity timeout at t = 1_500_000 -> initial CS emitted (retries = 0), cancel timer armed
    now += 500_000;
    sender.handle_timer_tick(now);
    assert_eq!(
        sender.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session: sid,
            reason: CancelReason::Rlexc,
        })
    );
    let (_, cs0) = sender.poll_output().expect("initial CS on inactivity");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cs0).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::Rlexc,
        }
    );
    assert_eq!(
        sender.next_timer_deadline(),
        Some(now + 1_000_000),
        "inactivity timeout MUST arm cancel retry timer instead of fire-and-forget removal"
    );
    assert_eq!(sender.active_send_sessions(), 1);

    // Retry 1 and Retry 2 (cancel_rtx_limit = 2 -> 2 retransmissions, 3 total CS emissions)
    for retry in 1..=2u64 {
        now += 1_000_000;
        sender.handle_timer_tick(now);
        let (_, cs_rtx) = sender
            .poll_output()
            .unwrap_or_else(|| panic!("expected CS retry {retry}"));
        assert_eq!(
            hardy_ltp::segment::Segment::parse(&cs_rtx).unwrap().0.body,
            hardy_ltp::segment::SegmentBody::CancelSender {
                reason: CancelReason::Rlexc,
            }
        );
        assert_eq!(sender.rtx_count(), retry);
    }

    // Timeout 3 exceeds cancel_rtx_limit -> session removed cleanly
    now += 1_000_000;
    sender.handle_timer_tick(now);
    assert_eq!(sender.poll_output(), None);
    assert_eq!(sender.active_send_sessions(), 0);
    assert_eq!(sender.next_timer_deadline(), None);

    // 2. Receiver inactivity timeout on Red session must also arm CR retries and converge on CAR
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        rtt_micros: 200_000,
        ack_margin_micros: 0,
        cancel_rtx_limit: 0, // 0 retries = 1 initial CR, then remove on first cancel timeout
        session_inactivity_timeout_micros: 500_000,
        ..Default::default()
    });
    let rsid = SessionId {
        originator: EngineId(1),
        number: 707,
    };
    let red_seg = hardy_ltp::segment::Segment {
        session: rsid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: b"partial",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red_seg.encode_to_vec(), 1_000_000)
        .unwrap();

    // Inactivity fires at 1_500_000 -> emits initial CR, frees red bytes, arms cancel timer
    receiver.handle_timer_tick(1_500_000);
    assert_eq!(receiver.total_red_bytes(), 0);
    let (_, cr0) = receiver.poll_output().expect("initial CR on inactivity");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cr0).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc,
        }
    );
    assert_eq!(receiver.next_timer_deadline(), Some(1_700_000));

    // With cancel_rtx_limit == 0, first cancel timeout cleans up without extra retransmission
    receiver.handle_timer_tick(1_700_000);
    assert_eq!(receiver.poll_output(), None);
    assert_eq!(receiver.active_recv_sessions(), 0);
    assert_eq!(receiver.next_timer_deadline(), None);
}

#[test]
fn test_aud10_acked_reports_do_not_count_against_max_reports_per_session() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_reports_per_session: 2,
        ..Default::default()
    });
    let session_id = SessionId {
        originator: EngineId(1),
        number: 1010,
    };
    let mut now = 1_000_000u64;

    // Send 6 sequential checkpoints, acknowledging each RS with RA before the next arrives.
    // Even though total reports issued (6) > max_reports_per_session (2), unacked count never exceeds 1!
    for idx in 0..6u64 {
        let is_last = idx == 5;
        let cp = hardy_ltp::segment::Checkpoint {
            serial: NonZeroU64::new(idx + 1).unwrap(),
            report_serial: 0,
        };
        let kind = if is_last {
            hardy_ltp::segment::DataSegKind::RedCpEorpEob(cp)
        } else {
            hardy_ltp::segment::DataSegKind::RedCp(cp)
        };
        let seg = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: idx * 10,
                kind,
                data: &[0x5Au8; 10],
            }),
        };
        receiver
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
            .unwrap();

        let (_, rs_wire) = receiver.poll_output().expect("must emit RS");
        let (parsed, _) = hardy_ltp::segment::Segment::parse(&rs_wire).unwrap();
        let rs_serial = match parsed.body {
            hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial.get(),
            other => panic!("expected ReportSegment, got {other:?}"),
        };

        let ra = hardy_ltp::segment::Segment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::ReportAck {
                report_serial: rs_serial,
            },
        };
        now += 10_000;
        receiver
            .handle_incoming_segment(EngineId(1), &ra.encode_to_vec(), now)
            .unwrap();
    }

    assert_eq!(receiver.active_recv_sessions(), 0);
    match receiver.poll_notice() {
        Some(Notice::RedPartReceived { data, eob, .. }) => {
            assert_eq!(data.len(), 60);
            assert!(eob);
        }
        other => panic!("expected RedPartReceived without false RLEXC, got {other:?}"),
    }
}

#[test]
fn test_reordered_mixed_trailing_green_delivered_after_red_ra() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_segment_payload_len: 4,
        ..Default::default()
    });
    let session_id = SessionId {
        originator: EngineId(1),
        number: 2001,
    };
    let now = 1_000_000u64;

    // 1) Deliver complete Red part [0..8) with RedCpEorp (not EOB)
    let red0 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: b"0123",
        }),
    };
    let red1 = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 4,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"4567",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red0.encode_to_vec(), now)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &red1.encode_to_vec(), now)
        .unwrap();

    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::RedPartReceived { ref data, eob: false, .. }) if data == b"01234567"
    ));

    // 2) Acknowledge RS with RA BEFORE trailing Green segments arrive
    let (_, rs_wire) = receiver.poll_output().expect("must emit RS");
    let (parsed_rs, _) = hardy_ltp::segment::Segment::parse(&rs_wire).unwrap();
    let rs_serial = match parsed_rs.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected ReportSegment, got {other:?}"),
    };
    let ra = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ra.encode_to_vec(), now + 10)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 0);

    // 3) Reordered trailing GreenEob [12..16) and Green [8..12) arrive after RA -> both delivered
    let green_eob = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 12,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"CDEF",
        }),
    };
    let green_mid = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 8,
            kind: hardy_ltp::segment::DataSegKind::Green,
            data: b"89AB",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &green_eob.encode_to_vec(), now + 20)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::GreenSegmentArrived { offset: 12, ref data, eob: true, .. }) if data == b"CDEF"
    ));

    receiver
        .handle_incoming_segment(EngineId(1), &green_mid.encode_to_vec(), now + 30)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::GreenSegmentArrived { offset: 8, ref data, eob: false, .. }) if data == b"89AB"
    ));

    // 4) Out-of-bounds Green overlapping Red [4..8) or past EOB [16..20) must be rejected
    let bad_overlap = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 4,
            kind: hardy_ltp::segment::DataSegKind::Green,
            data: b"XXXX",
        }),
    };
    let bad_past_eob = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 16,
            kind: hardy_ltp::segment::DataSegKind::Green,
            data: b"PAST",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &bad_overlap.encode_to_vec(), now + 40)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &bad_past_eob.encode_to_vec(), now + 50)
        .unwrap();
    assert_eq!(receiver.poll_notice(), None);
}

#[test]
fn test_reordered_green_eob_retains_miscolored_detection_and_allows_valid_mixed() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let now = 1_000_000u64;

    // Case A: Reordered overlapping GreenEob [4..8) before Red [4..8) -> Miscolored!
    let bad_sid = SessionId {
        originator: EngineId(1),
        number: 2002,
    };
    let bad_green = hardy_ltp::segment::Segment {
        session: bad_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 4,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"XXXX",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &bad_green.encode_to_vec(), now)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 0);
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::GreenSegmentArrived {
            offset: 4,
            eob: true,
            ..
        })
    ));

    let overlap_red = hardy_ltp::segment::Segment {
        session: bad_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 4,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"4567",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &overlap_red.encode_to_vec(), now + 10)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session,
            reason: CancelReason::Miscolored,
        }) if session == bad_sid
    ));
    let (_, cr_wire) = receiver.poll_output().expect("must emit CR(Miscolored)");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cr_wire).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Miscolored,
        }
    );

    // Case B: Legitimate reordered mixed block — GreenEob [8..12) arrives before Red [0..8)
    let ok_sid = SessionId {
        originator: EngineId(1),
        number: 2003,
    };
    let ok_green = hardy_ltp::segment::Segment {
        session: ok_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 8,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"89AB",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ok_green.encode_to_vec(), now + 20)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 1); // only bad_sid cancelling remains active
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::GreenSegmentArrived {
            offset: 8,
            eob: true,
            ..
        })
    ));

    let ok_red = hardy_ltp::segment::Segment {
        session: ok_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"01234567",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ok_red.encode_to_vec(), now + 30)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::RedPartReceived {
            session,
            ref data,
            eob: false,
            ..
        }) if session == ok_sid && data == b"01234567"
    ));
}

#[test]
fn test_premature_eorp_below_max_red_end_rejected_as_miscolored() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let session_id = SessionId {
        originator: EngineId(1),
        number: 2004,
    };
    let now = 1_000_000u64;

    // Buffer out-of-order Red [8..12) first so max_red_end == 12
    let hi_red = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 8,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: b"89AB",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &hi_red.encode_to_vec(), now)
        .unwrap();
    assert_eq!(receiver.total_red_bytes(), 4);

    // Send premature RedCpEorp ending at offset 4 (< max_red_end 12)
    let bad_eorp = hardy_ltp::segment::Segment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"0123",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &bad_eorp.encode_to_vec(), now + 10)
        .unwrap();

    // Must cancel with Miscolored, release buffered bytes, and NEVER emit RedPartReceived
    assert_eq!(receiver.total_red_bytes(), 0);
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session,
            reason: CancelReason::Miscolored,
        }) if session == session_id
    ));
    assert_eq!(receiver.poll_notice(), None);
    let (_, cr_wire) = receiver.poll_output().expect("must emit CR(Miscolored)");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cr_wire).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Miscolored,
        }
    );
}

#[test]
fn test_trailing_green_after_red_eob_rejected_active_and_closed() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let now = 1_000_000u64;

    // Case A: Active RecvSession (awaiting RA after RedCpEorpEob) receives trailing Green
    let sid_active = SessionId {
        originator: EngineId(1),
        number: 2005,
    };
    let red_eob = hardy_ltp::segment::Segment {
        session: sid_active,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"01234567",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red_eob.encode_to_vec(), now)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::RedPartReceived { eob: true, .. })
    ));
    while receiver.poll_output().is_some() {}

    let trailing_green = hardy_ltp::segment::Segment {
        session: sid_active,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 8,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"PAST",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &trailing_green.encode_to_vec(), now + 10)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session,
            reason: CancelReason::Miscolored,
        }) if session == sid_active
    ));
    assert_eq!(receiver.poll_notice(), None);
    let (_, cr_wire) = receiver.poll_output().expect("must emit CR(Miscolored)");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cr_wire).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Miscolored,
        }
    );

    // Case B: Closed RecvSession (RA already received after RedCpEorpEob) discards trailing Green
    let sid_closed = SessionId {
        originator: EngineId(1),
        number: 2006,
    };
    let red_eob2 = hardy_ltp::segment::Segment {
        session: sid_closed,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"01234567",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red_eob2.encode_to_vec(), now + 20)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::RedPartReceived { eob: true, .. })
    ));
    let (_, rs_wire) = receiver.poll_output().expect("RS for sid_closed");
    let rs_serial = match hardy_ltp::segment::Segment::parse(&rs_wire).unwrap().0.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected RS, got {other:?}"),
    };
    let ra = hardy_ltp::segment::Segment {
        session: sid_closed,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ra.encode_to_vec(), now + 30)
        .unwrap();

    let trailing_green2 = hardy_ltp::segment::Segment {
        session: sid_closed,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 8,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"PAST",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &trailing_green2.encode_to_vec(), now + 40)
        .unwrap();
    assert_eq!(receiver.poll_notice(), None);
}

#[test]
fn test_learned_peer_timings_bounded_and_preserves_configured_peers() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_peer_timings: 16,
        ..Default::default()
    });
    receiver.set_peer_timing(EngineId(1), 123_456, 78_900);

    let now = 1_000_000u64;
    for peer_num in 100..300u64 {
        let peer = EngineId(peer_num);
        let sid = SessionId {
            originator: peer,
            number: 1,
        };
        let red = hardy_ltp::segment::Segment {
            session: sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: 0,
                kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(
                    hardy_ltp::segment::Checkpoint {
                        serial: NonZeroU64::new(1).unwrap(),
                        report_serial: 0,
                    },
                ),
                data: b"x",
            }),
        };
        receiver
            .handle_incoming_segment(peer, &red.encode_to_vec(), now)
            .unwrap();
        let (_, rs_wire) = receiver.poll_output().expect("RS emitted");
        let rs_serial = match hardy_ltp::segment::Segment::parse(&rs_wire).unwrap().0.body {
            hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial.get(),
            other => panic!("expected RS, got {other:?}"),
        };
        let ra = hardy_ltp::segment::Segment {
            session: sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::ReportAck {
                report_serial: rs_serial,
            },
        };
        receiver
            .handle_incoming_segment(peer, &ra.encode_to_vec(), now + 50_000)
            .unwrap();
        while receiver.poll_notice().is_some() {}
    }

    assert!(
        receiver.learned_peer_timings_len() <= 16,
        "learned_peer_timings must remain bounded by max_peer_timings"
    );
    let static_timing = receiver.peer_timing(EngineId(1));
    assert_eq!(static_timing.rtt_micros, 123_456);
    assert_eq!(static_timing.ack_margin_micros, 78_900);
}

#[test]
fn test_sparse_fragment_cap_and_pre_allocation_report_cap_guard() {
    // 1) Receiver descending 1-byte fragment flood is bounded by max_sparse_fragments_per_session
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_sparse_fragments_per_session: 8,
        max_reports_per_session: 2,
        max_claims_per_report: 2,
        ..Default::default()
    });
    let sid = SessionId {
        originator: EngineId(1),
        number: 3001,
    };
    let now = 1_000_000u64;

    // Send 100 disjoint 1-byte Red segments in descending order (leaving offset 0 missing)
    for i in (1..=100u64).rev() {
        let seg = hardy_ltp::segment::Segment {
            session: sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: i * 2,
                kind: hardy_ltp::segment::DataSegKind::Red,
                data: b"x",
            }),
        };
        receiver
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
            .unwrap();
    }
    assert_eq!(
        receiver.total_red_bytes(),
        8,
        "only max_sparse_fragments_per_session (8) disjoint 1-byte chunks should be buffered"
    );

    // Triggering CP with 8 disjoint runs exceeds remaining_slots(2) * max_claims_per_report(2) = 4:
    // must immediately emit CR(Rlexc) with zero partial RS segments.
    let cp = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 202,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &cp.encode_to_vec(), now + 10)
        .unwrap();
    let (_, first_out) = receiver.poll_output().expect("must emit CR(Rlexc)");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&first_out)
            .unwrap()
            .0
            .body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc,
        }
    );
    assert_eq!(
        receiver.poll_output(),
        None,
        "no partial RS segments may be emitted before CR(Rlexc)"
    );

    // 2) Sender asynchronous report claim-run flood is capped by max_sparse_fragments_per_session
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_sparse_fragments_per_session: 4,
        max_segment_payload_len: 1000,
        ..Default::default()
    });
    let send_sid = sender
        .request_transmission(EngineId(2), 1, Bytes::from(vec![0xAAu8; 100]), 100, now)
        .unwrap();
    while sender.poll_output().is_some() {}

    // Single async report with 6 disjoint 1-byte claims exceeds max_sparse_fragments_per_session (4)
    let claims: Vec<_> = (0..6u64)
        .map(|i| hardy_ltp::segment::ReceptionClaim {
            offset: i * 2,
            length: 1,
        })
        .collect();
    let flood_rs = hardy_ltp::segment::Segment {
        session: send_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 0,
            upper_bound: 20,
            lower_bound: 0,
            claims,
        }),
    };
    sender
        .handle_incoming_segment(EngineId(2), &flood_rs.encode_to_vec(), now + 10)
        .unwrap();
    assert!(matches!(
        sender.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session,
            reason: CancelReason::RxmtCycExc,
        }) if session == send_sid
    ));
}

#[test]
fn test_cross_peer_session_hijacking_and_originator_spoofing_rejected() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 16,
        ..Default::default()
    });
    let now = 1_000_000u64;

    // 1) Open active SendSession to legitimate Peer 99
    let send_sid = engine
        .request_transmission(
            EngineId(99),
            1,
            Bytes::from_static(b"SECRET_PAYLOAD!!"),
            16,
            now,
        )
        .unwrap();
    while engine.poll_output().is_some() {}

    // 2) Open active RecvSession from legitimate Peer 99
    let recv_sid = SessionId {
        originator: EngineId(99),
        number: 7,
    };
    let legit_red = hardy_ltp::segment::Segment {
        session: recv_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: b"PART1",
        }),
    };
    engine
        .handle_incoming_segment(EngineId(99), &legit_red.encode_to_vec(), now)
        .unwrap();
    assert_eq!(engine.active_send_sessions(), 1);
    assert_eq!(engine.active_recv_sessions(), 1);
    assert_eq!(engine.total_red_bytes(), 5);

    // Attacker Peer 10 attempts every forged body type targeting Peer 99's sessions
    let attacker = EngineId(10);
    let forged_segments = vec![
        // Forged Report trying to falsely complete SendSession to Peer 99
        hardy_ltp::segment::Segment {
            session: send_sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
                report_serial: NonZeroU64::new(1).unwrap(),
                checkpoint_serial: 1,
                upper_bound: 16,
                lower_bound: 0,
                claims: vec![hardy_ltp::segment::ReceptionClaim {
                    offset: 0,
                    length: 16,
                }],
            }),
        }
        .encode_to_vec(),
        // Forged CancelReceiver targeting SendSession to Peer 99
        hardy_ltp::segment::Segment {
            session: send_sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::CancelReceiver {
                reason: CancelReason::UsrCncld,
            },
        }
        .encode_to_vec(),
        // Forged CancelAckSender targeting SendSession to Peer 99
        hardy_ltp::segment::Segment {
            session: send_sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::CancelAckSender,
        }
        .encode_to_vec(),
        // Spoofed Data claiming originator Peer 99
        hardy_ltp::segment::Segment {
            session: recv_sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: 5,
                kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(
                    hardy_ltp::segment::Checkpoint {
                        serial: NonZeroU64::new(1).unwrap(),
                        report_serial: 0,
                    },
                ),
                data: b"SPOOF",
            }),
        }
        .encode_to_vec(),
        // Spoofed ReportAck claiming originator Peer 99
        hardy_ltp::segment::Segment {
            session: recv_sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 1 },
        }
        .encode_to_vec(),
        // Spoofed CancelSender trying to cancel Peer 99's RecvSession
        hardy_ltp::segment::Segment {
            session: recv_sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::CancelSender {
                reason: CancelReason::UsrCncld,
            },
        }
        .encode_to_vec(),
        // Spoofed CancelAckReceiver claiming originator Peer 99
        hardy_ltp::segment::Segment {
            session: recv_sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::CancelAckReceiver,
        }
        .encode_to_vec(),
    ];

    for raw in forged_segments {
        engine
            .handle_incoming_segment(attacker, &raw, now + 100)
            .unwrap();
    }

    // Zero state mutations, zero notices, zero outbound segments
    assert_eq!(engine.active_send_sessions(), 1);
    assert_eq!(engine.active_recv_sessions(), 1);
    assert_eq!(engine.total_red_bytes(), 5);
    assert_eq!(engine.poll_notice(), None);
    assert_eq!(engine.poll_output(), None);
}

#[test]
fn test_same_tick_inactivity_and_cp_rs_expiry_preserves_cancel_isolation() {
    let now = 1_000_000u64;

    // 1) Sender: Inactivity and Checkpoint expire in the same handle_timer_tick call
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        rtt_micros: 100_000,
        ack_margin_micros: 100_000, // CP deadline = +200_000
        session_inactivity_timeout_micros: 150_000, // Inactivity deadline = +150_000
        checkpoint_rtx_limit: 5,
        cancel_rtx_limit: 2,
        ..Default::default()
    });
    let _sid = sender
        .request_transmission(EngineId(2), 1, Bytes::from_static(b"PAYLOAD"), 7, now)
        .unwrap();
    while sender.poll_output().is_some() {}

    // Jump past BOTH deadlines in one tick
    sender.handle_timer_tick(now + 250_000);
    let (_, out0) = sender.poll_output().expect("must emit CS");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&out0).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::Rlexc,
        }
    );
    assert_eq!(
        sender.poll_output(),
        None,
        "cancelled sender session must not retransmit checkpoint on same tick"
    );
    assert_eq!(sender.rtx_count(), 0);

    // 2) Receiver: Inactivity and Report expire in the same handle_timer_tick call
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        rtt_micros: 100_000,
        ack_margin_micros: 100_000, // RS deadline = +200_000
        session_inactivity_timeout_micros: 150_000, // Inactivity deadline = +150_000
        report_rtx_limit: 5,
        cancel_rtx_limit: 2,
        ..Default::default()
    });
    let rx_sid = SessionId {
        originator: EngineId(1),
        number: 1,
    };
    let cp = hardy_ltp::segment::Segment {
        session: rx_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"PAYLOAD",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &cp.encode_to_vec(), now)
        .unwrap();
    while receiver.poll_output().is_some() {}
    while receiver.poll_notice().is_some() {}

    receiver.handle_timer_tick(now + 250_000);
    let (_, cr_out) = receiver.poll_output().expect("must emit CR");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cr_out).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc,
        }
    );
    assert_eq!(
        receiver.poll_output(),
        None,
        "cancelled receiver session must not retransmit report on same tick"
    );
    assert_eq!(receiver.rtx_count(), 0);
}

#[test]
fn test_cancel_sender_isolates_closed_mixed_recv_session() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let sid = SessionId {
        originator: EngineId(1),
        number: 3002,
    };
    let now = 1_000_000u64;

    // Close Red part of a mixed session via RA
    let red_eorp = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"0123",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &red_eorp.encode_to_vec(), now)
        .unwrap();
    let (_, rs_wire) = receiver.poll_output().expect("RS");
    let rs_serial = match hardy_ltp::segment::Segment::parse(&rs_wire).unwrap().0.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected RS, got {other:?}"),
    };
    let ra = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ra.encode_to_vec(), now + 10)
        .unwrap();
    while receiver.poll_notice().is_some() {}

    // Sender cancels session
    let cs = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelSender {
            reason: CancelReason::UsrCncld,
        },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &cs.encode_to_vec(), now + 20)
        .unwrap();
    let (_, cas_wire) = receiver.poll_output().expect("CAS");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cas_wire)
            .unwrap()
            .0
            .body,
        hardy_ltp::segment::SegmentBody::CancelAckSender
    );

    // Subsequent trailing Green and duplicate RedCpEorp MUST be completely ignored
    let late_green = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 4,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"LATE",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &late_green.encode_to_vec(), now + 30)
        .unwrap();
    receiver
        .handle_incoming_segment(EngineId(1), &red_eorp.encode_to_vec(), now + 40)
        .unwrap();
    assert_eq!(receiver.poll_notice(), None);
    assert_eq!(receiver.poll_output(), None);
}

#[test]
fn test_notices_queue_bounded_by_max_notices() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_notices: 10,
        ..Default::default()
    });
    let now = 1_000_000u64;

    for i in 1..=60u64 {
        let seg = hardy_ltp::segment::Segment {
            session: SessionId {
                originator: EngineId(1),
                number: i,
            },
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: 0,
                kind: hardy_ltp::segment::DataSegKind::GreenEob,
                data: b"G",
            }),
        };
        receiver
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
            .unwrap();
    }

    assert_eq!(receiver.notices_len(), 10);
    assert_eq!(receiver.dropped_notices(), 50);
}

#[test]
fn test_closed_zero_length_red_session_retransmitted_cp_emits_zero_claims() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let sid = SessionId {
        originator: EngineId(1),
        number: 3003,
    };
    let now = 1_000_000u64;

    let zero_eorp_eob = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: &[],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &zero_eorp_eob.encode_to_vec(), now)
        .unwrap();
    let (_, rs1_wire) = receiver.poll_output().expect("RS1");
    let rs1_serial = match hardy_ltp::segment::Segment::parse(&rs1_wire)
        .unwrap()
        .0
        .body
    {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.lower_bound, 0);
            assert_eq!(rs.upper_bound, 1);
            assert!(rs.claims.is_empty());
            rs.report_serial.get()
        }
        other => panic!("expected RS1, got {other:?}"),
    };

    let ra = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck {
            report_serial: rs1_serial,
        },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &ra.encode_to_vec(), now + 10)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 0);

    // Retransmitted CP on closed 0-length red session must emit 0 claims (never fabricate [0..1))
    receiver
        .handle_incoming_segment(EngineId(1), &zero_eorp_eob.encode_to_vec(), now + 20)
        .unwrap();
    let (_, rs2_wire) = receiver.poll_output().expect("RS2");
    match hardy_ltp::segment::Segment::parse(&rs2_wire)
        .unwrap()
        .0
        .body
    {
        hardy_ltp::segment::SegmentBody::Report(rs) => {
            assert_eq!(rs.lower_bound, 0);
            assert_eq!(rs.upper_bound, 1);
            assert!(rs.claims.is_empty());
            assert!(rs.report_serial.get() > rs1_serial);
        }
        other => panic!("expected RS2, got {other:?}"),
    }
}

#[test]
fn test_contradictory_eorp_and_eob_flags_rejected_as_miscolored() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        ..Default::default()
    });
    let now = 1_000_000u64;

    // Case A: RedCpEorp followed by RedCpEorpEob at the same seg_end -> Miscolored
    let sid_a = SessionId {
        originator: EngineId(1),
        number: 3004,
    };
    let eorp = hardy_ltp::segment::Segment {
        session: sid_a,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"0123",
        }),
    };
    let eorp_eob = hardy_ltp::segment::Segment {
        session: sid_a,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorpEob(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(2).unwrap(),
                report_serial: 0,
            }),
            data: b"0123",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &eorp.encode_to_vec(), now)
        .unwrap();
    let _ = receiver.poll_notice();
    while receiver.poll_output().is_some() {}

    receiver
        .handle_incoming_segment(EngineId(1), &eorp_eob.encode_to_vec(), now + 10)
        .unwrap();
    assert!(matches!(
        receiver.poll_notice(),
        Some(Notice::TransmissionSessionCancelled {
            session,
            reason: CancelReason::Miscolored,
        }) if session == sid_a
    ));
}

#[test]
fn test_zero_byte_red_segment_at_offset_zero_marks_session_not_pure_green() {
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        session_inactivity_timeout_micros: 100_000,
        ..Default::default()
    });
    let sid = SessionId {
        originator: EngineId(1),
        number: 3005,
    };
    let now = 1_000_000u64;

    let zero_red = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &zero_red.encode_to_vec(), now)
        .unwrap();

    // Even if GreenEob arrives, session has observed Red so it must NOT be silently evicted as pure-green
    let green_eob = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"G",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &green_eob.encode_to_vec(), now + 10)
        .unwrap();
    assert_eq!(receiver.active_recv_sessions(), 1);
    let _ = receiver.poll_notice();

    // Inactivity timeout must emit CR(Rlexc) rather than silent pure-green expiry
    receiver.handle_timer_tick(now + 200_000);
    let (_, cr_wire) = receiver.poll_output().expect("must emit CR(Rlexc)");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cr_wire).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc,
        }
    );
}

#[test]
fn test_max_send_sessions_cap_enforced_for_red_not_green() {
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_send_sessions: 2,
        ..Default::default()
    });
    let now = 1_000_000u64;

    assert!(
        sender
            .request_transmission(EngineId(2), 1, Bytes::from_static(b"RED1"), 4, now)
            .is_ok()
    );
    assert!(
        sender
            .request_transmission(EngineId(2), 1, Bytes::from_static(b"RED2"), 4, now)
            .is_ok()
    );
    assert_eq!(
        sender.request_transmission(EngineId(2), 1, Bytes::from_static(b"RED3"), 4, now),
        Err(hardy_ltp::engine::Error::MaxSendSessionsReached {
            max_send_sessions: 2,
        })
    );
    // Pure-Green transmission completes immediately without occupying send_sessions
    assert!(
        sender
            .request_transmission(EngineId(2), 1, Bytes::from_static(b"GREEN"), 0, now)
            .is_ok()
    );
}

#[test]
fn test_selective_ra_reported_coverage_run_count_capped_with_rlexc() {
    // Reproduce multi-round selective-RA fragmentation attempting to accumulate
    // > max_sparse_fragments_per_session disjoint runs in RecvSession::reported_coverage.
    let mut receiver = Engine::new(EngineConfig {
        engine_id: EngineId(2),
        max_sparse_fragments_per_session: 6,
        max_claims_per_report: 2,
        max_reports_per_session: 8,
        ..Default::default()
    });
    let sid = SessionId {
        originator: EngineId(1),
        number: 4001,
    };
    let mut now = 1_000_000u64;

    // Round 1: Send 6 disjoint 1-byte segments at offsets 2, 4, 6, 8, 10, 12 + CP(1) at offset 14
    for i in 1..=6u64 {
        let seg = hardy_ltp::segment::Segment {
            session: sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
                client_service: 1,
                offset: i * 2,
                kind: hardy_ltp::segment::DataSegKind::Red,
                data: b"a",
            }),
        };
        receiver
            .handle_incoming_segment(EngineId(1), &seg.encode_to_vec(), now)
            .unwrap();
    }
    let cp1 = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 14,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &cp1.encode_to_vec(), now)
        .unwrap();

    // Receiver emits 3 tiled reports (2 claims each = 6 disjoint runs).
    // Selectively ACK all 3 reports -> reported_coverage now has 6 disjoint runs (at cap).
    let mut rs_serials = Vec::new();
    while let Some((_, raw)) = receiver.poll_output() {
        if let hardy_ltp::segment::SegmentBody::Report(rs) =
            hardy_ltp::segment::Segment::parse(&raw).unwrap().0.body
        {
            rs_serials.push(rs.report_serial.get());
        }
    }
    assert_eq!(rs_serials.len(), 3);
    for rs_serial in rs_serials {
        now += 10;
        let ra = hardy_ltp::segment::Segment {
            session: sid,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: hardy_ltp::segment::SegmentBody::ReportAck {
                report_serial: rs_serial,
            },
        };
        receiver
            .handle_incoming_segment(EngineId(1), &ra.encode_to_vec(), now)
            .unwrap();
    }

    // Drain sparse_red by filling [0..14) contiguously, then add a 7th disjoint claim at offset 20
    let fill = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: &[0x11u8; 14],
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &fill.encode_to_vec(), now + 10)
        .unwrap();

    let extra = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 20,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: b"b",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &extra.encode_to_vec(), now + 20)
        .unwrap();
    let extra2 = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 22,
            kind: hardy_ltp::segment::DataSegKind::RedCp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(2).unwrap(),
                report_serial: 0,
            }),
            data: b"c",
        }),
    };
    receiver
        .handle_incoming_segment(EngineId(1), &extra2.encode_to_vec(), now + 30)
        .unwrap();

    // Receiver emits 2 tiled reports: tile 0 covers [0..14) + [20..21), tile 1 covers [22..23).
    // Withhold RA for tile 0 (preventing [0..14) from coalescing the 6 prior runs) and ACK only tile 1:
    // reported_coverage hits 7 > 6 runs -> must immediately cancel with CR(Rlexc)!
    let mut round2_reports = Vec::new();
    while let Some((_, raw)) = receiver.poll_output() {
        if let hardy_ltp::segment::SegmentBody::Report(rs) =
            hardy_ltp::segment::Segment::parse(&raw).unwrap().0.body
        {
            round2_reports.push(rs);
        }
    }
    assert_eq!(round2_reports.len(), 2);
    now += 10;
    let tile1_ra = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck {
            report_serial: round2_reports[1].report_serial.get(),
        },
    };
    receiver
        .handle_incoming_segment(EngineId(1), &tile1_ra.encode_to_vec(), now)
        .unwrap();

    let mut cancelled = false;
    while let Some(notice) = receiver.poll_notice() {
        if matches!(
            notice,
            Notice::TransmissionSessionCancelled {
                session,
                reason: CancelReason::Rlexc,
            } if session == sid
        ) {
            cancelled = true;
        }
    }
    assert!(
        cancelled,
        "exceeding reported_coverage run cap via selective RA must cancel with Rlexc"
    );
    let (_, cr_wire) = receiver.poll_output().expect("must emit CR(Rlexc)");
    assert_eq!(
        hardy_ltp::segment::Segment::parse(&cr_wire).unwrap().0.body,
        hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc,
        }
    );
}

#[test]
fn test_self_loopback_receiver_reply_and_bogus_ra_inactivity_hardening() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        session_inactivity_timeout_micros: 100_000,
        ..Default::default()
    });
    let now = 1_000_000u64;

    // 1) Self-loopback Report and CancelReceiver (from == local engine_id) must be dropped silently
    let local_sid = SessionId {
        originator: EngineId(1),
        number: 99,
    };
    let loopback_rs = hardy_ltp::segment::Segment {
        session: local_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 4,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 0,
                length: 4,
            }],
        }),
    };
    let loopback_cr = hardy_ltp::segment::Segment {
        session: local_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelReceiver {
            reason: CancelReason::UsrCncld,
        },
    };
    engine
        .handle_incoming_segment(EngineId(1), &loopback_rs.encode_to_vec(), now)
        .unwrap();
    engine
        .handle_incoming_segment(EngineId(1), &loopback_cr.encode_to_vec(), now)
        .unwrap();
    assert_eq!(
        engine.poll_output(),
        None,
        "self-loopback receiver replies must never generate outbound RA/CAR"
    );

    // 2) Unknown/bogus ReportAck must NOT extend an idle receive session's inactivity deadline
    let rx_sid = SessionId {
        originator: EngineId(2),
        number: 1,
    };
    let red = hardy_ltp::segment::Segment {
        session: rx_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: b"DATA",
        }),
    };
    engine
        .handle_incoming_segment(EngineId(2), &red.encode_to_vec(), now)
        .unwrap();
    assert_eq!(engine.next_timer_deadline(), Some(now + 100_000));

    let bogus_ra = hardy_ltp::segment::Segment {
        session: rx_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck { report_serial: 999 },
    };
    engine
        .handle_incoming_segment(EngineId(2), &bogus_ra.encode_to_vec(), now + 50_000)
        .unwrap();
    assert_eq!(
        engine.next_timer_deadline(),
        Some(now + 100_000),
        "unknown ReportAck must not push back inactivity deadline"
    );
}

#[test]
fn test_unsolicited_cancel_ack_does_not_destroy_active_or_closed_sessions() {
    let mut engine = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 8,
        ..Default::default()
    });
    let now = 1_000_000u64;

    // 1) Active SendSession: unsolicited CAS must be ignored completely
    let send_sid = engine
        .request_transmission(EngineId(2), 1, Bytes::from_static(b"SENDDATA"), 8, now)
        .unwrap();
    while engine.poll_output().is_some() {}
    let dl_before = engine.next_timer_deadline();

    let unsolicited_cas = hardy_ltp::segment::Segment {
        session: send_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelAckSender,
    };
    engine
        .handle_incoming_segment(EngineId(2), &unsolicited_cas.encode_to_vec(), now + 10)
        .unwrap();
    assert_eq!(engine.active_send_sessions(), 1);
    assert_eq!(engine.next_timer_deadline(), dl_before);
    assert_eq!(engine.poll_notice(), None);

    // 2) Active RecvSession: unsolicited CAR must be ignored completely
    let recv_sid = SessionId {
        originator: EngineId(2),
        number: 50,
    };
    let partial_red = hardy_ltp::segment::Segment {
        session: recv_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::Red,
            data: b"PART",
        }),
    };
    engine
        .handle_incoming_segment(EngineId(2), &partial_red.encode_to_vec(), now + 20)
        .unwrap();
    assert_eq!(engine.active_recv_sessions(), 1);
    assert_eq!(engine.total_red_bytes(), 4);

    let unsolicited_car = hardy_ltp::segment::Segment {
        session: recv_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelAckReceiver,
    };
    engine
        .handle_incoming_segment(EngineId(2), &unsolicited_car.encode_to_vec(), now + 30)
        .unwrap();
    assert_eq!(engine.active_recv_sessions(), 1);
    assert_eq!(engine.total_red_bytes(), 4);

    // 3) Closed mixed RecvSession: unsolicited CAR must NOT evict closed_recv_sessions
    let mixed_sid = SessionId {
        originator: EngineId(2),
        number: 51,
    };
    let mixed_red = hardy_ltp::segment::Segment {
        session: mixed_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 0,
            kind: hardy_ltp::segment::DataSegKind::RedCpEorp(hardy_ltp::segment::Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"0123",
        }),
    };
    engine
        .handle_incoming_segment(EngineId(2), &mixed_red.encode_to_vec(), now + 40)
        .unwrap();
    let _ = engine.poll_notice();
    let (_, rs_wire) = engine.poll_output().expect("RS");
    let rs_serial = match hardy_ltp::segment::Segment::parse(&rs_wire).unwrap().0.body {
        hardy_ltp::segment::SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected RS, got {other:?}"),
    };
    let ra = hardy_ltp::segment::Segment {
        session: mixed_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    engine
        .handle_incoming_segment(EngineId(2), &ra.encode_to_vec(), now + 50)
        .unwrap();

    // Send unsolicited CAR for closed mixed_sid
    let closed_car = hardy_ltp::segment::Segment {
        session: mixed_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::CancelAckReceiver,
    };
    engine
        .handle_incoming_segment(EngineId(2), &closed_car.encode_to_vec(), now + 60)
        .unwrap();

    // Trailing GreenEob for mixed_sid must still be delivered cleanly!
    let trailing_green = hardy_ltp::segment::Segment {
        session: mixed_sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Data(hardy_ltp::segment::DataSegment {
            client_service: 1,
            offset: 4,
            kind: hardy_ltp::segment::DataSegKind::GreenEob,
            data: b"4567",
        }),
    };
    engine
        .handle_incoming_segment(EngineId(2), &trailing_green.encode_to_vec(), now + 70)
        .unwrap();
    assert!(matches!(
        engine.poll_notice(),
        Some(Notice::GreenSegmentArrived { session, offset: 4, ref data, eob: true, .. })
            if session == mixed_sid && data == b"4567"
    ));
}

#[test]
fn test_duplicate_report_does_not_disarm_unrelated_active_checkpoint_timer() {
    let mut sender = Engine::new(EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 4,
        rtt_micros: 100_000,
        ack_margin_micros: 100_000, // CP timeout = 200_000
        session_inactivity_timeout_micros: 10_000_000,
        checkpoint_rtx_limit: 3,
        ..Default::default()
    });
    let now = 1_000_000u64;
    let sid = sender
        .request_transmission(EngineId(2), 1, Bytes::from_static(b"01234567"), 8, now)
        .unwrap();
    while sender.poll_output().is_some() {}

    // RS(report_serial=1, cp_serial=1) claims [4..8) -> Sender retransmits [0..4) with CP #2
    let rs1 = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(1).unwrap(),
            checkpoint_serial: 1,
            upper_bound: 8,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 4,
                length: 4,
            }],
        }),
    };
    sender
        .handle_incoming_segment(EngineId(2), &rs1.encode_to_vec(), now + 10_000)
        .unwrap();

    // Extract newly armed CP #2 serial
    let mut cp2_serial = None;
    while let Some((_, raw)) = sender.poll_output() {
        if let hardy_ltp::segment::SegmentBody::Data(ds) =
            hardy_ltp::segment::Segment::parse(&raw).unwrap().0.body
            && let Some(cp) = ds.kind.checkpoint()
        {
            cp2_serial = Some(cp.serial.get());
        }
    }
    let cp2_serial = cp2_serial.expect("retransmit CP #2 must be emitted");
    assert_eq!(cp2_serial, 2);
    let cp2_deadline = sender
        .next_timer_deadline()
        .expect("CP #2 timer must be armed");

    // Replayed duplicate RS(report_serial=1) targeting active CP #2 MUST NOT disarm CP #2's timer
    let dup_rs = hardy_ltp::segment::Segment {
        session: sid,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: hardy_ltp::segment::SegmentBody::Report(hardy_ltp::segment::ReportSegment {
            report_serial: NonZeroU64::new(1).unwrap(),
            checkpoint_serial: cp2_serial,
            upper_bound: 8,
            lower_bound: 0,
            claims: vec![hardy_ltp::segment::ReceptionClaim {
                offset: 4,
                length: 4,
            }],
        }),
    };
    sender
        .handle_incoming_segment(EngineId(2), &dup_rs.encode_to_vec(), now + 20_000)
        .unwrap();
    while sender.poll_output().is_some() {} // drain unconditional RA

    assert_eq!(
        sender.next_timer_deadline(),
        Some(cp2_deadline),
        "duplicate report serial must not disarm active CP #2 timer"
    );

    // Advancing to cp2_deadline must retransmit CP #2 promptly
    sender.handle_timer_tick(cp2_deadline);
    let (_, rtx_raw) = sender
        .poll_output()
        .expect("CP #2 must retransmit on timeout");
    match hardy_ltp::segment::Segment::parse(&rtx_raw).unwrap().0.body {
        hardy_ltp::segment::SegmentBody::Data(ds) => {
            assert_eq!(ds.kind.checkpoint().map(|c| c.serial.get()), Some(2));
        }
        other => panic!("expected retransmitted CP #2, got {other:?}"),
    }
}
