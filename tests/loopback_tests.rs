//! Niveau 4 : Loopback integration tests for the LTP Convergence Layer Adapter.
//!
//! Tests UDP datagram transport (RFC 7122) and KISS over TCP transport
//! using local loopback and mock BPA sinks.

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;
use std::vec::Vec;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use dtnpm_cla_ltp_kiss::{
    Config, EngineId, LtpCla, PeerEntry, TransportMode, TurnaroundMode, cla_address_to_engine_id,
    engine_id_to_cla_address,
};
use hardy_bpa::async_trait;
use hardy_bpa::cla::{
    Acceptance, Cla, ClaAddress, ForwardBundleResult, Result as ClaResult, Segment, Sink,
    TransferOutcome,
};
use hardy_bpa::stream::Receiver;
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;
use hardy_ltp::kiss::{Command as KissCommand, decode_frame, encode_frame};
use hardy_ltp::segment::{
    Checkpoint, DataSegKind, DataSegment, ReceptionClaim, ReportSegment, Segment as LtpSegment,
    SegmentBody,
};
use hardy_ltp::types::{CancelReason, SessionId};

/// Mock BPA sink capturing dispatches and transfer outcomes.
struct MockSink {
    dispatches: mpsc::Sender<(Option<NodeId>, Option<ClaAddress>, Bytes)>,
    outcomes: mpsc::Sender<(Id, TransferOutcome)>,
}

#[async_trait]
impl Sink for MockSink {
    async fn unregister(&self) {}

    async fn dispatch(
        &self,
        peer_node: Option<&NodeId>,
        peer_addr: Option<&ClaAddress>,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<Acceptance> {
        let mut buf = Vec::new();
        while let Ok(segment) = stream.recv().await {
            match segment {
                Segment::Next(b) => buf.extend_from_slice(&b),
                Segment::Final(b) => {
                    buf.extend_from_slice(&b);
                    break;
                }
            }
        }
        let _ = self
            .dispatches
            .send((peer_node.cloned(), peer_addr.cloned(), Bytes::from(buf)))
            .await;
        Ok(Acceptance::Accepted)
    }

    async fn add_peer(&self, _addr: ClaAddress, _nodes: &[NodeId]) -> ClaResult<bool> {
        Ok(true)
    }

    async fn remove_peer(&self, _addr: &ClaAddress) -> ClaResult<bool> {
        Ok(true)
    }

    async fn transfer_outcome(&self, bundle_id: &Id, outcome: TransferOutcome) -> ClaResult<()> {
        let _ = self.outcomes.send((bundle_id.clone(), outcome)).await;
        Ok(())
    }
}

fn create_test_bundle_id(source_name: &str) -> Id {
    Id {
        source: format!("dtn://{source_name}/test").parse().unwrap(),
        ..Default::default()
    }
}

#[tokio::test]
async fn test_udp_cla_nominal_transfer() {
    let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
    let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_tx_1,
        outcomes: outc_tx_1,
    });

    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(16);
    let (outc_tx_2, _outc_rx_2) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });

    // Node 1: Engine 1
    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    cla_1.on_register(sink_1, &[], None).await;
    let addr_1 = cla_1.local_addr().await.expect("cla_1 local addr");

    // Node 2: Engine 2
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;
    let addr_2 = cla_2.local_addr().await.expect("cla_2 local addr");

    let node_id_1: NodeId = "dtn://node-1/".parse().unwrap();
    let node_id_2: NodeId = "dtn://node-2/".parse().unwrap();

    // Cross-register peers
    cla_1
        .register_peer(EngineId(2), addr_2, Some(node_id_2.clone()))
        .await
        .unwrap();
    cla_2
        .register_peer(EngineId(1), addr_1, Some(node_id_1.clone()))
        .await
        .unwrap();

    // 20 KiB test payload (multi-segment transfer)
    let mut payload = vec![0u8; 20480];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 47) ^ 0x33) as u8;
    }
    let expected_hash = Sha256::digest(&payload);

    let bundle_id = create_test_bundle_id("node-1");
    let mut stream = Bytes::copy_from_slice(&payload);

    // Forward from Node 1 to Node 2
    let forward_res = cla_1
        .forward(
            None,
            &ClaAddress::Tcp(addr_2),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("forward call succeeds");

    assert!(matches!(forward_res, ForwardBundleResult::Accepted));

    // Wait for Node 2 to dispatch the received bundle
    let (received_peer_node, received_peer_addr, received_bytes) =
        tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
            .await
            .expect("the timeout only bounds a regression")
            .expect("must receive dispatched bundle");

    assert_eq!(received_peer_node.as_ref(), Some(&node_id_1));
    assert_eq!(
        received_peer_addr,
        Some(engine_id_to_cla_address(EngineId(1)))
    );
    assert_eq!(Sha256::digest(&received_bytes), expected_hash);

    // Wait for Node 1 to receive confirmation outcome
    let (outcome_bundle_id, outcome) =
        tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("the timeout only bounds a regression")
            .expect("must receive transfer outcome");

    assert_eq!(outcome_bundle_id, bundle_id);
    assert_eq!(outcome, TransferOutcome::Completed);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[tokio::test]
async fn test_kiss_tcp_cla_nominal_transfer() {
    // 1. Start a mock KISS bridge TCP server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    // Spawn server bridge task accepting two clients and piping their streams
    tokio::spawn(async move {
        let (mut client_a, _) = listener.accept().await.unwrap();
        let (mut client_b, _) = listener.accept().await.unwrap();

        let (mut ra, mut wa) = client_a.split();
        let (mut rb, mut wb) = client_b.split();

        let a_to_b = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = ra.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wb.write_all(&buf[..n]).await.unwrap();
            }
        };

        let b_to_a = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = rb.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wa.write_all(&buf[..n]).await.unwrap();
            }
        };

        tokio::select! {
            _ = a_to_b => {}
            _ = b_to_a => {}
        }
    });

    let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
    let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_tx_1,
        outcomes: outc_tx_1,
    });

    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(16);
    let (outc_tx_2, _outc_rx_2) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });

    let node_id_1: NodeId = "dtn://node-1/".parse().unwrap();
    let node_id_2: NodeId = "dtn://node-2/".parse().unwrap();

    // Node 1: Engine 1 over KISS TCP with pre-configured peer 2
    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: Some(node_id_2.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    cla_1.on_register(sink_1, &[], None).await;

    // Node 2: Engine 2 over KISS TCP with pre-configured peer 1
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::kiss_tcp(server_addr, 0),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(1),
            address: Some(server_addr),
            node_id: Some(node_id_1.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;

    // 15 KiB test payload
    let mut payload = vec![0u8; 15360];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 31) ^ 0x99) as u8;
    }
    let expected_hash = Sha256::digest(&payload);

    let bundle_id = create_test_bundle_id("node-1");
    let mut stream = Bytes::copy_from_slice(&payload);

    // Forward bundle from Node 1 to Node 2 over KISS
    let forward_res = cla_1
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("KISS forward call succeeds");

    assert!(matches!(forward_res, ForwardBundleResult::Accepted));

    // Wait for Node 2 to dispatch the received bundle
    let (_, _, received_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("must receive dispatched bundle over KISS");

    assert_eq!(Sha256::digest(&received_bytes), expected_hash);

    // Wait for Node 1 to receive transfer completed outcome
    let (outcome_bundle_id, outcome) =
        tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("the timeout only bounds a regression")
            .expect("must receive transfer outcome over KISS");

    assert_eq!(outcome_bundle_id, bundle_id);
    assert_eq!(outcome, TransferOutcome::Completed);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[tokio::test]
async fn test_kiss_tcp_reconnection_and_backoff() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (conn2_signal_tx, mut conn2_signal_rx) = mpsc::channel(1);

    // Mock KISS server that drops connection 1 and accepts connection 2
    tokio::spawn(async move {
        // First connection: accept and immediately drop socket (simulating server crash)
        let (sock1, _) = listener.accept().await.unwrap();
        drop(sock1);

        // Second connection: accept after backoff retry and receive frame
        let (mut sock2, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let n = sock2.read(&mut buf).await.unwrap();
        assert!(n > 0, "must receive frame on reconnected socket");
        let _ = conn2_signal_tx.send(()).await;
    });

    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp_with_reconnect(
            server_addr,
            0,
            Duration::from_millis(50),
            Duration::from_millis(200),
        ),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };

    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    // Forward a bundle; the driver reconnects via backoff and transmits over connection 2
    let payload = vec![0xAB; 256];
    let bundle_id = create_test_bundle_id("node-1");
    let mut stream = Bytes::copy_from_slice(&payload);

    let forward_res = cla
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("forward succeeds");

    assert!(matches!(forward_res, ForwardBundleResult::Accepted));

    // Wait for the reconnected socket to receive the frame
    tokio::time::timeout(Duration::from_secs(5), conn2_signal_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("must successfully reconnect and send frame");

    cla.unregister().await;
}

#[tokio::test]
async fn test_s17_multi_station_kiss_tcp_peer_resolution() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (frame_tx, mut frame_rx) = mpsc::channel(16);

    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let mut accum = Vec::new();
        loop {
            let n = match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            accum.extend_from_slice(&buf[..n]);
            let mut offset = 0;
            while let Ok(Some((frame, consumed))) = hardy_ltp::kiss::decode_frame(&accum[offset..])
            {
                offset += consumed;
                if frame.command == hardy_ltp::kiss::Command::Data {
                    let _ = frame_tx.send(frame.payload).await;
                }
            }
            if offset > 0 {
                accum.drain(..offset);
            }
        }
    });

    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp_with_reconnect(
            server_addr,
            0,
            Duration::from_millis(50),
            Duration::from_millis(200),
        ),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(100),
        ack_margin: Duration::from_millis(50),
        checkpoint_rtx_limit: 3,
        report_rtx_limit: 3,
        peers: vec![
            PeerEntry {
                engine_id: EngineId(2),
                address: None, // Defaults to server_addr
                node_id: Some("dtn://station2/".parse().unwrap()),
                ..Default::default()
            },
            PeerEntry {
                engine_id: EngineId(3),
                address: None, // Defaults to server_addr
                node_id: Some("dtn://station3/".parse().unwrap()),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    // Send bundle to station 2
    let payload2 = vec![0x22; 64];
    let bundle2 = create_test_bundle_id("bundle-to-station-2");
    let mut stream2 = Bytes::copy_from_slice(&payload2);
    let addr2 = ClaAddress::Private(Bytes::copy_from_slice(&2u64.to_be_bytes()));
    let res2 = cla
        .forward(None, &addr2, &bundle2, payload2.len() as u64, &mut stream2)
        .await
        .expect("forward to station 2 succeeds");
    assert!(matches!(res2, ForwardBundleResult::Accepted));

    // Send bundle to station 3
    let payload3 = vec![0x33; 64];
    let bundle3 = create_test_bundle_id("bundle-to-station-3");
    let mut stream3 = Bytes::copy_from_slice(&payload3);
    let addr3 = ClaAddress::Private(Bytes::copy_from_slice(&3u64.to_be_bytes()));
    let res3 = cla
        .forward(None, &addr3, &bundle3, payload3.len() as u64, &mut stream3)
        .await
        .expect("forward to station 3 succeeds");
    assert!(matches!(res3, ForwardBundleResult::Accepted));

    // Receive both frames over the single KISS TCP connection
    let f1 = tokio::time::timeout(Duration::from_secs(5), frame_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("must receive frame 1");
    let f2 = tokio::time::timeout(Duration::from_secs(5), frame_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("must receive frame 2");

    let (seg1, _) = hardy_ltp::segment::Segment::parse(&f1).unwrap();
    let (seg2, _) = hardy_ltp::segment::Segment::parse(&f2).unwrap();

    assert_eq!(seg1.session.originator, EngineId(1));
    assert_eq!(seg2.session.originator, EngineId(1));
    // Verify distinct session numbers for the two destinations
    assert_ne!(seg1.session.number, seg2.session.number);

    cla.unregister().await;
}

#[tokio::test]
async fn test_s18_driver_shutdown_notifies_pending_transfers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    // Accept connection so driver is connected, but do not send LTP acknowledgments (keeps transfer pending)
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });

    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, mut outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp_with_reconnect(
            server_addr,
            0,
            Duration::from_millis(50),
            Duration::from_millis(200),
        ),
        max_segment_payload_len: 1024,
        rtt: Duration::from_secs(10), // Long RTT so it doesn't expire during test
        ack_margin: Duration::from_secs(5),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };

    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let payload = vec![0xEE; 128];
    let bundle_id = create_test_bundle_id("pending-bundle");
    let mut stream = Bytes::copy_from_slice(&payload);

    let res = cla
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("forward succeeds");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // Unregister / shutdown the CLA while the transfer is still pending
    cla.unregister().await;

    // Driver shutdown MUST notify pending transfer with TransferOutcome::Failed
    let (notified_id, outcome) = tokio::time::timeout(Duration::from_secs(5), outc_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("must receive outcome notification");

    assert_eq!(notified_id, bundle_id);
    assert_eq!(outcome, TransferOutcome::Failed);
}

/// Scenario S37: UDP keep-alive packet of 4 zero octets (0x00000000) is discarded (RFC 7122 §3.3 & §3.4).
///
/// A peer sending a 4-octet zero keep-alive packet to preserve NAT/firewall pinholes
/// must not trigger any error, warning, table pollution, or spurious cancellation.
#[tokio::test]
async fn test_s37_udp_keepalive_packet_discarded() {
    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // 1. Send 4-octet zero keep-alive datagram (RFC 7122 §3.4)
    peer_socket
        .send_to(&[0x00, 0x00, 0x00, 0x00], local_addr)
        .await
        .unwrap();

    // 2. Send valid LTP Red segment from peer EngineId(2)
    let payload = b"Hello through LTP UDP after keepalive";
    let session_id = SessionId {
        originator: EngineId(2),
        number: 1,
    };
    let cp = Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(cp),
            data: payload,
        }),
    };
    peer_socket
        .send_to(&seg.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Peer receives ReportSegment from Node 1
    let mut rx_buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), peer_socket.recv_from(&mut rx_buf))
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    let (rs_seg, _) = LtpSegment::parse(&rx_buf[..n]).unwrap();
    let rs_serial = match rs_seg.body {
        SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected Report segment, got {other:?}"),
    };

    // Peer replies with ReportAck
    let ra_seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    peer_socket
        .send_to(&ra_seg.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Node 1 dispatches bundle to sink
    let (_, _, received_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("bundle delivered");
    assert_eq!(&received_bytes[..], payload);

    cla.unregister().await;
}

/// Scenario S39: Dynamic UDP peer port migration (NAT rebinding) mid-session (RFC 7122 §3.2).
///
/// When a peer sends segment 1 from ephemeral port A, and segment 2 from port B,
/// the CLA updates the peer mapping and routes the ReportSegment back to port B.
#[tokio::test]
async fn test_s39_udp_peer_port_migration_dynamic_rebinding() {
    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()), // Dummy address updated dynamically
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let session_id = SessionId {
        originator: EngineId(2),
        number: 39,
    };

    // Socket A sends segment 1: offset 0..500 Red (no CP)
    let seg1 = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::Red,
            data: &[0x11; 500],
        }),
    };
    socket_a
        .send_to(&seg1.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Socket B (migrated port) sends segment 2: offset 500..1000 RedCpEorpEob
    let cp = Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg2 = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 500,
            kind: DataSegKind::RedCpEorpEob(cp),
            data: &[0x22; 500],
        }),
    };
    socket_b
        .send_to(&seg2.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Node 1 MUST dynamically route the ReportSegment to Socket B (the new peer port)
    let mut rx_buf = [0u8; 1024];
    let (n, from_addr) =
        tokio::time::timeout(Duration::from_secs(5), socket_b.recv_from(&mut rx_buf))
            .await
            .expect("the timeout only bounds a regression")
            .unwrap();
    assert_eq!(from_addr, local_addr);

    let (rs_seg, _) = LtpSegment::parse(&rx_buf[..n]).unwrap();
    let rs_serial = match rs_seg.body {
        SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected Report segment, got {other:?}"),
    };

    // Socket B acknowledges with RA
    let ra_seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    socket_b
        .send_to(&ra_seg.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Delivery of complete 1000-byte bundle to sink
    let (_, _, received_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("bundle delivered");
    assert_eq!(received_bytes.len(), 1000);
    assert_eq!(&received_bytes[..500], &[0x11; 500]);
    assert_eq!(&received_bytes[500..], &[0x22; 500]);

    cla.unregister().await;
}

/// Scenario S40: Eviction of addr_to_engine table (> 1024 addresses) maintains peer operations.
#[tokio::test]
async fn test_s40_udp_addr_to_engine_table_eviction() {
    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    let spammer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Send 1050 packets from different simulated session originator IDs
    for i in 100..1150 {
        let session_id = SessionId {
            originator: EngineId(i),
            number: 1,
        };
        let seg = LtpSegment {
            session: session_id,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: SegmentBody::CancelAckSender,
        };
        spammer
            .send_to(&seg.encode_to_vec(), local_addr)
            .await
            .unwrap();
    }

    // Now send legitimate transfer from EngineId(2)
    let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session_id = SessionId {
        originator: EngineId(2),
        number: 40,
    };
    let cp = Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(cp),
            data: b"Data after 1024 evictions",
        }),
    };
    peer_socket
        .send_to(&seg.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Node 1 responds with ReportSegment
    let mut rx_buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), peer_socket.recv_from(&mut rx_buf))
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    let (rs_seg, _) = LtpSegment::parse(&rx_buf[..n]).unwrap();
    let rs_serial = match rs_seg.body {
        SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected Report, got {other:?}"),
    };

    // Acknowledge with RA
    let ra_seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    peer_socket
        .send_to(&ra_seg.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Sink receives bundle without disruption
    let (_, _, received) = tokio::time::timeout(Duration::from_secs(5), disp_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("bundle delivered");
    assert_eq!(&received[..], b"Data after 1024 evictions");

    cla.unregister().await;
}

/// Scenario S41: KISS TCP extreme byte stream fragmentation across escape sequences (FESC / TFESC / TFEND).
#[tokio::test]
async fn test_s41_kiss_tcp_extreme_stream_fragmentation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp_with_reconnect(
            server_addr,
            0,
            Duration::from_millis(50),
            Duration::from_millis(200),
        ),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let (mut client_stream, _) = listener.accept().await.unwrap();

    // Payload containing embedded FEND (0xC0) and FESC (0xDB)
    let mut payload = vec![0x42u8; 100];
    payload[20] = 0xC0;
    payload[50] = 0xDB;
    payload[80] = 0xC0;

    let session_id = SessionId {
        originator: EngineId(2),
        number: 41,
    };
    let cp = Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(cp),
            data: &payload,
        }),
    };
    let mut framed = Vec::new();
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::Data,
        &seg.encode_to_vec(),
        &mut framed,
    );

    // Send the KISS frame byte-by-byte (chunks of 2-3 bytes) over TCP
    for chunk in framed.chunks(3) {
        client_stream.write_all(chunk).await.unwrap();
        client_stream.flush().await.unwrap();
    }

    // Read response RS frame from Node 1
    let mut rx_buf = vec![0u8; 1024];
    let n = client_stream.read(&mut rx_buf).await.unwrap();
    let (frame, _) = hardy_ltp::kiss::decode_frame(&rx_buf[..n])
        .unwrap()
        .expect("valid RS frame");
    assert_eq!(frame.command, hardy_ltp::kiss::Command::Data);
    let (rs_seg, _) = LtpSegment::parse(&frame.payload).unwrap();
    let rs_serial = match rs_seg.body {
        SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected Report, got {other:?}"),
    };

    // Send RA frame also in tiny 2-byte fragments
    let ra_seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    let mut framed_ra = Vec::new();
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::Data,
        &ra_seg.encode_to_vec(),
        &mut framed_ra,
    );
    for chunk in framed_ra.chunks(2) {
        client_stream.write_all(chunk).await.unwrap();
        client_stream.flush().await.unwrap();
    }

    // Verify delivery
    let (_, _, received) = tokio::time::timeout(Duration::from_secs(5), disp_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("bundle delivered");
    assert_eq!(&received[..], &payload[..]);

    cla.unregister().await;
}

/// Scenario S42: MAX_KISS_ACCUMULATOR overflow recovery (> 2 MiB without FEND).
#[tokio::test]
async fn test_s42_kiss_tcp_accumulator_overflow_and_recovery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp_with_reconnect(
            server_addr,
            0,
            Duration::from_millis(50),
            Duration::from_millis(200),
        ),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let (mut client_stream, _) = listener.accept().await.unwrap();

    // 1. Send 2 MiB + 16 KiB of garbage without 0xC0 (FEND) to trigger accumulator overflow
    let garbage = vec![0x77u8; 64 * 1024];
    for _ in 0..33 {
        client_stream.write_all(&garbage).await.unwrap();
    }
    client_stream.flush().await.unwrap();

    // 2. Now send a valid framed LTP segment
    let payload = b"Recovered bundle after 2MiB accumulator overflow";
    let session_id = SessionId {
        originator: EngineId(2),
        number: 42,
    };
    let cp = Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(cp),
            data: payload,
        }),
    };
    let mut framed = Vec::new();
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::Data,
        &seg.encode_to_vec(),
        &mut framed,
    );
    client_stream.write_all(&framed).await.unwrap();
    client_stream.flush().await.unwrap();

    // Read RS
    let mut rx_buf = vec![0u8; 1024];
    let n = client_stream.read(&mut rx_buf).await.unwrap();
    let (frame, _) = hardy_ltp::kiss::decode_frame(&rx_buf[..n])
        .unwrap()
        .expect("valid RS");
    let (rs_seg, _) = LtpSegment::parse(&frame.payload).unwrap();
    let rs_serial = match rs_seg.body {
        SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected Report, got {other:?}"),
    };

    // Reply with RA
    let ra_seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    let mut framed_ra = Vec::new();
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::Data,
        &ra_seg.encode_to_vec(),
        &mut framed_ra,
    );
    client_stream.write_all(&framed_ra).await.unwrap();
    client_stream.flush().await.unwrap();

    // Verify delivery
    let (_, _, received) = tokio::time::timeout(Duration::from_secs(5), disp_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("bundle delivered");
    assert_eq!(&received[..], payload);

    cla.unregister().await;
}

/// Scenario S43: KISS non-Data commands (TxDelay, Persistence, Port != 0) are ignored.
#[tokio::test]
async fn test_s43_kiss_tcp_non_data_commands_ignored() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp_with_reconnect(
            server_addr,
            0,
            Duration::from_millis(50),
            Duration::from_millis(200),
        ),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let (mut client_stream, _) = listener.accept().await.unwrap();

    // Send TxDelay (cmd 1), Persistence (cmd 2), and Port 1 data frames
    let mut non_data_frames = Vec::new();
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::TxDelay,
        &[0x1E],
        &mut non_data_frames,
    );
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::Persistence,
        &[0x3F],
        &mut non_data_frames,
    );
    hardy_ltp::kiss::encode_frame(
        1,
        hardy_ltp::kiss::Command::Data,
        &[0xAA, 0xBB],
        &mut non_data_frames,
    );
    client_stream.write_all(&non_data_frames).await.unwrap();
    client_stream.flush().await.unwrap();

    // Now send valid Port 0 Data frame
    let payload = b"Valid bundle on port 0";
    let session_id = SessionId {
        originator: EngineId(2),
        number: 43,
    };
    let cp = Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(cp),
            data: payload,
        }),
    };
    let mut framed = Vec::new();
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::Data,
        &seg.encode_to_vec(),
        &mut framed,
    );
    client_stream.write_all(&framed).await.unwrap();
    client_stream.flush().await.unwrap();

    // Read RS
    let mut rx_buf = vec![0u8; 1024];
    let n = client_stream.read(&mut rx_buf).await.unwrap();
    let (frame, _) = hardy_ltp::kiss::decode_frame(&rx_buf[..n])
        .unwrap()
        .expect("valid RS");
    let (rs_seg, _) = LtpSegment::parse(&frame.payload).unwrap();
    let rs_serial = match rs_seg.body {
        SegmentBody::Report(rs) => rs.report_serial.get(),
        other => panic!("expected Report, got {other:?}"),
    };

    // Reply with RA
    let ra_seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::ReportAck {
            report_serial: rs_serial,
        },
    };
    let mut framed_ra = Vec::new();
    hardy_ltp::kiss::encode_frame(
        0,
        hardy_ltp::kiss::Command::Data,
        &ra_seg.encode_to_vec(),
        &mut framed_ra,
    );
    client_stream.write_all(&framed_ra).await.unwrap();
    client_stream.flush().await.unwrap();

    // Verify delivery
    let (_, _, received) = tokio::time::timeout(Duration::from_secs(5), disp_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("bundle delivered");
    assert_eq!(&received[..], payload);

    cla.unregister().await;
}

/// Scenario S44: Propagation of TransferOutcome::Failed when an LTP transmission is cancelled.
#[tokio::test]
async fn test_s44_transfer_outcome_failed_on_remote_cancellation_or_timeout() {
    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, mut outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let mock_receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_receiver.local_addr().unwrap();

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 2,
        report_rtx_limit: 2,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(mock_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let payload = vec![0x99; 100];
    let bundle_id = create_test_bundle_id("cancel-bundle");
    let mut stream = Bytes::copy_from_slice(&payload);

    let res = cla
        .forward(
            None,
            &ClaAddress::Tcp(mock_addr),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("forward accepted");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // The mock receiver gets the data segment from Node 1
    let mut rx_buf = [0u8; 1024];
    let (n, from_addr) =
        tokio::time::timeout(Duration::from_secs(5), mock_receiver.recv_from(&mut rx_buf))
            .await
            .expect("the timeout only bounds a regression")
            .unwrap();

    let (decoded_seg, _) = LtpSegment::parse(&rx_buf[..n]).unwrap();

    // Mock receiver cancels the session with CancelReceiver { reason: CancelReason::Rlexc }
    let cr = LtpSegment {
        session: decoded_seg.session,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::CancelReceiver {
            reason: CancelReason::Rlexc,
        },
    };
    mock_receiver
        .send_to(&cr.encode_to_vec(), from_addr)
        .await
        .unwrap();

    // Node 1 receives CR, cancels session, and sink MUST receive TransferOutcome::Failed!
    let (notified_id, outcome) = tokio::time::timeout(Duration::from_secs(5), outc_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("outcome received");

    assert_eq!(notified_id, bundle_id);
    assert_eq!(outcome, TransferOutcome::Failed);

    cla.unregister().await;
}

/// Scenario S45: Non-bundle Client Service ID segments trigger CR(UNREACH) and are never dispatched (RFC 7122 §3.1).
#[tokio::test]
async fn test_s45_client_service_filtered_before_dispatch() {
    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Send data segment with client_service = 99 (invalid: only 1 is BP)
    let session_id = SessionId {
        originator: EngineId(2),
        number: 45,
    };
    let cp = Checkpoint {
        serial: NonZeroU64::new(1).unwrap(),
        report_serial: 0,
    };
    let seg = LtpSegment {
        session: session_id,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 99,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(cp),
            data: b"alien service payload",
        }),
    };
    peer.send_to(&seg.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Node 1 MUST reply with CancelReceiver { reason: CancelReason::Unreach }
    let mut rx_buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut rx_buf))
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    let (reply, _) = LtpSegment::parse(&rx_buf[..n]).unwrap();
    assert_eq!(
        reply.body,
        SegmentBody::CancelReceiver {
            reason: CancelReason::Unreach
        }
    );

    // Verify sink never received any dispatch
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(disp_rx.try_recv().is_err());

    cla.unregister().await;
}

/// Scenario S46: Concurrent bidirectional multi-bundle stress over UDP loopback.
#[tokio::test]
async fn test_s46_concurrent_bidirectional_multi_bundle_stress() {
    let (disp_tx_1, mut disp_rx_1) = mpsc::channel(32);
    let (outc_tx_1, mut outc_rx_1) = mpsc::channel(32);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_tx_1,
        outcomes: outc_tx_1,
    });

    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(32);
    let (outc_tx_2, mut outc_rx_2) = mpsc::channel(32);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });

    // Node 1
    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 500,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    cla_1.on_register(sink_1, &[], None).await;
    let addr_1 = cla_1.local_addr().await.unwrap();

    // Node 2
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 500,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(1),
            address: Some(addr_1),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;
    let addr_2 = cla_2.local_addr().await.unwrap();

    // Register peer on Node 1 pointing to Node 2
    cla_1
        .register_peer(EngineId(2), addr_2, None)
        .await
        .expect("register peer 2 on cla 1");

    // Prepare 3 bundles from 1 -> 2, and 3 bundles from 2 -> 1
    let payloads_1_to_2 = [vec![0x11u8; 800], vec![0x22u8; 1500], vec![0x33u8; 2500]];
    let payloads_2_to_1 = [vec![0x44u8; 600], vec![0x55u8; 1800], vec![0x66u8; 3000]];

    let mut expected_hashes_at_2 = Vec::new();
    let mut fwd_futs_1 = Vec::new();
    for (i, p) in payloads_1_to_2.iter().enumerate() {
        expected_hashes_at_2.push(Sha256::digest(p));
        let bundle_id = create_test_bundle_id(&format!("b-1-to-2-{i}"));
        let mut stream = Bytes::copy_from_slice(p);
        let cla_ref = &cla_1;
        fwd_futs_1.push(async move {
            cla_ref
                .forward(
                    None,
                    &ClaAddress::Tcp(addr_2),
                    &bundle_id,
                    p.len() as u64,
                    &mut stream,
                )
                .await
                .expect("fwd 1->2 succeeds");
        });
    }

    let mut expected_hashes_at_1 = Vec::new();
    let mut fwd_futs_2 = Vec::new();
    for (i, p) in payloads_2_to_1.iter().enumerate() {
        expected_hashes_at_1.push(Sha256::digest(p));
        let bundle_id = create_test_bundle_id(&format!("b-2-to-1-{i}"));
        let mut stream = Bytes::copy_from_slice(p);
        let cla_ref = &cla_2;
        fwd_futs_2.push(async move {
            cla_ref
                .forward(
                    None,
                    &ClaAddress::Tcp(addr_1),
                    &bundle_id,
                    p.len() as u64,
                    &mut stream,
                )
                .await
                .expect("fwd 2->1 succeeds");
        });
    }

    // Launch all forward calls simultaneously
    let ((), ()) = tokio::join!(
        async {
            for fut in fwd_futs_1 {
                fut.await;
            }
        },
        async {
            for fut in fwd_futs_2 {
                fut.await;
            }
        }
    );

    // Collect 3 outcomes at Node 1 and 3 outcomes at Node 2
    for _ in 0..3 {
        let (_, outc) = tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("the timeout only bounds a regression")
            .unwrap();
        assert_eq!(outc, TransferOutcome::Completed);
    }
    for _ in 0..3 {
        let (_, outc) = tokio::time::timeout(Duration::from_secs(5), outc_rx_2.recv())
            .await
            .expect("the timeout only bounds a regression")
            .unwrap();
        assert_eq!(outc, TransferOutcome::Completed);
    }

    // Verify dispatches at Node 2
    let mut received_hashes_at_2 = Vec::new();
    for _ in 0..3 {
        let (_, _, bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
            .await
            .expect("the timeout only bounds a regression")
            .unwrap();
        received_hashes_at_2.push(Sha256::digest(&bytes));
    }
    assert_eq!(received_hashes_at_2, expected_hashes_at_2);

    // Verify dispatches at Node 1
    let mut received_hashes_at_1 = Vec::new();
    for _ in 0..3 {
        let (_, _, bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_1.recv())
            .await
            .expect("the timeout only bounds a regression")
            .unwrap();
        received_hashes_at_1.push(Sha256::digest(&bytes));
    }
    assert_eq!(received_hashes_at_1, expected_hashes_at_1);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[tokio::test]
async fn test_canonical_ltp_address_resolution() {
    let eid = EngineId(0x1234_5678_9ABC_DEF0);
    let cla_addr = engine_id_to_cla_address(eid);
    assert_eq!(cla_address_to_engine_id(&cla_addr), Some(eid));

    // Unknown address formats fail resolution
    let dummy_addr = ClaAddress::Tcp("127.0.0.1:9600".parse().unwrap());
    assert_eq!(cla_address_to_engine_id(&dummy_addr), None);
    let short_private = ClaAddress::Private(Bytes::from_static(&[1, 2, 3]));
    assert_eq!(cla_address_to_engine_id(&short_private), None);
}

#[tokio::test]
async fn test_ltp_cla_init_lane_count() {
    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    let init = cla.cla_init();
    assert_eq!(init.lane_count, NonZeroU32::new(2));
    assert_eq!(init.address_type, None);
}

#[tokio::test]
async fn test_udp_cla_green_data_transfer() {
    let (disp_tx_1, mut _disp_rx_1) = mpsc::channel(16);
    let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_tx_1,
        outcomes: outc_tx_1,
    });

    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(16);
    let (outc_tx_2, mut _outc_rx_2) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });

    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    cla_1.on_register(sink_1, &[], None).await;
    let addr_1 = cla_1.local_addr().await.unwrap();

    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;
    let addr_2 = cla_2.local_addr().await.unwrap();

    let node_id_1: NodeId = "dtn://node-1/".parse().unwrap();
    let node_id_2: NodeId = "dtn://node-2/".parse().unwrap();

    cla_1
        .register_peer(EngineId(2), addr_2, Some(node_id_2.clone()))
        .await
        .unwrap();
    cla_2
        .register_peer(EngineId(1), addr_1, Some(node_id_1.clone()))
        .await
        .unwrap();

    // 1. Single-segment green bundle (lane = Some(1))
    let single_payload = vec![0x42u8; 128];
    let single_hash = Sha256::digest(&single_payload);
    let bundle_id_single = create_test_bundle_id("green-single");
    let mut stream_single = Bytes::copy_from_slice(&single_payload);

    let res = cla_1
        .forward(
            Some(1), // Lane 1: Green data
            &engine_id_to_cla_address(EngineId(2)),
            &bundle_id_single,
            single_payload.len() as u64,
            &mut stream_single,
        )
        .await
        .expect("forward succeeds");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // Verify dispatch at Node 2
    let (_, _, received_single) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    assert_eq!(Sha256::digest(&received_single), single_hash);

    // Verify immediate completion outcome at Node 1
    let (outcome_id, outcome) = tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    assert_eq!(outcome_id, bundle_id_single);
    assert_eq!(outcome, TransferOutcome::Completed);

    // 2. Multi-segment green bundle (lane = Some(1), 5 KiB over 1024 MTU)
    let multi_payload = vec![0x77u8; 5120];
    let multi_hash = Sha256::digest(&multi_payload);
    let bundle_id_multi = create_test_bundle_id("green-multi");
    let mut stream_multi = Bytes::copy_from_slice(&multi_payload);

    let res = cla_1
        .forward(
            Some(1), // Lane 1: Green data
            &engine_id_to_cla_address(EngineId(2)),
            &bundle_id_multi,
            multi_payload.len() as u64,
            &mut stream_multi,
        )
        .await
        .expect("forward succeeds");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    let (_, _, received_multi) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    assert_eq!(Sha256::digest(&received_multi), multi_hash);

    let (outcome_id, outcome) = tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    assert_eq!(outcome_id, bundle_id_multi);
    assert_eq!(outcome, TransferOutcome::Completed);

    // 3. Verify that Green data on Lane 1 completes immediately without waiting for any ACKs
    let dummy_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dummy_addr = dummy_rx.local_addr().unwrap();
    cla_1
        .register_peer(EngineId(99), dummy_addr, None)
        .await
        .unwrap();

    let unacked_payload = vec![0x99u8; 64];
    let unacked_id = create_test_bundle_id("unacked-green");
    let mut unacked_stream = Bytes::copy_from_slice(&unacked_payload);

    let res = cla_1
        .forward(
            Some(1), // Lane 1: Green data
            &engine_id_to_cla_address(EngineId(99)),
            &unacked_id,
            unacked_payload.len() as u64,
            &mut unacked_stream,
        )
        .await
        .expect("forward succeeds");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // Must complete immediately without any remote acknowledgments
    let (out_id, out) = tokio::time::timeout(Duration::from_millis(500), outc_rx_1.recv())
        .await
        .expect("the timeout only bounds a regression")
        .unwrap();
    assert_eq!(out_id, unacked_id);
    assert_eq!(out, TransferOutcome::Completed);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[tokio::test]
async fn test_max_bundle_size_enforcement() {
    let (disp_tx, _) = mpsc::channel(16);
    let (outc_tx, _) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.register_peer(EngineId(2), "127.0.0.1:9999".parse().unwrap(), None)
        .await
        .unwrap();
    // Register with a cap of 1000 bytes
    cla.on_register(sink, &[], NonZeroU64::new(1000)).await;

    // 1. Bundle of 1500 bytes exceeds the cap -> rejected
    let big_payload = vec![0xEEu8; 1500];
    let big_bundle = create_test_bundle_id("too-big");
    let mut big_stream = Bytes::copy_from_slice(&big_payload);

    let err = match cla
        .forward(
            None,
            &engine_id_to_cla_address(EngineId(2)),
            &big_bundle,
            big_payload.len() as u64,
            &mut big_stream,
        )
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("expected forward to fail with PayloadTooLarge"),
    };

    match err {
        hardy_bpa::cla::Error::PayloadTooLarge { size, max } => {
            assert_eq!(size, 1500);
            assert_eq!(max, 1000);
        }
        other => panic!("expected PayloadTooLarge, got: {other:?}"),
    }

    // 2. Bundle of exactly 1000 bytes (boundary condition: total_len == cap) -> accepted
    let exact_payload = vec![0xDDu8; 1000];
    let exact_bundle = create_test_bundle_id("exact-cap");
    let mut exact_stream = Bytes::copy_from_slice(&exact_payload);

    let res = cla
        .forward(
            Some(1),
            &engine_id_to_cla_address(EngineId(2)),
            &exact_bundle,
            exact_payload.len() as u64,
            &mut exact_stream,
        )
        .await
        .expect("exact cap bundle must be accepted");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    cla.unregister().await;
}

struct PeerTrackingSink {
    peers_added: mpsc::Sender<(ClaAddress, Vec<NodeId>)>,
    peers_removed: Option<mpsc::Sender<ClaAddress>>,
}

#[async_trait]
impl Sink for PeerTrackingSink {
    async fn unregister(&self) {}
    async fn dispatch(
        &self,
        _: Option<&NodeId>,
        _: Option<&ClaAddress>,
        _: &mut dyn Receiver<Segment>,
    ) -> ClaResult<Acceptance> {
        Ok(Acceptance::Accepted)
    }
    async fn add_peer(&self, addr: ClaAddress, nodes: &[NodeId]) -> ClaResult<bool> {
        let _ = self.peers_added.send((addr, nodes.to_vec())).await;
        Ok(true)
    }
    async fn remove_peer(&self, addr: &ClaAddress) -> ClaResult<bool> {
        if let Some(ref tx) = self.peers_removed {
            let _ = tx.send(addr.clone()).await;
        }
        Ok(true)
    }
    async fn transfer_outcome(&self, _: &Id, _: TransferOutcome) -> ClaResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn test_dynamic_peer_discovery_registers_with_sink() {
    let (peer_tx, mut peer_rx) = mpsc::channel(16);
    let sink = Box::new(PeerTrackingSink {
        peers_added: peer_tx,
        peers_removed: None,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        peers: Vec::new(), // No pre-configured peers
        ..Default::default()
    };
    let cla = LtpCla::new(cfg).with_allow_unauthenticated_udp(true);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    // Unknown station (Engine 77) sends an LTP green segment to Node 1 via raw UDP socket
    let remote_engine = EngineId(77);
    let ltp_seg = LtpSegment {
        session: SessionId {
            originator: remote_engine,
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: &[0xAA; 32],
        }),
    };
    let raw_bytes = ltp_seg.encode_to_vec();

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_sock.send_to(&raw_bytes, local_addr).await.unwrap();

    // Node 1 driver must dynamically discover Engine 77 and register it via sink.add_peer
    let (discovered_addr, nodes) = tokio::time::timeout(Duration::from_secs(5), peer_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("must discover and add peer");

    assert_eq!(discovered_addr, engine_id_to_cla_address(remote_engine));
    assert!(nodes.is_empty());

    cla.unregister().await;
}

#[tokio::test]
async fn test_forward_to_unreachable_neighbor_returns_no_neighbour() {
    let (disp_tx, _) = mpsc::channel(16);
    let (outc_tx, _) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        peers: Vec::new(),
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    // 1. Peer address that cannot be parsed as an EngineId
    let bundle_id = create_test_bundle_id("no-neighbour");
    let payload = vec![0x11u8; 64];
    let mut stream = Bytes::copy_from_slice(&payload);
    let unparseable_addr = ClaAddress::Tcp("127.0.0.1:9".parse().unwrap());

    let res1 = cla
        .forward(
            None,
            &unparseable_addr,
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .unwrap();
    assert!(matches!(res1, ForwardBundleResult::NoNeighbour));

    // 2. Peer with a valid EngineId format, but no known network address endpoint
    let mut stream2 = Bytes::copy_from_slice(&payload);
    let disconnected_addr = engine_id_to_cla_address(EngineId(888));

    let res2 = cla
        .forward(
            None,
            &disconnected_addr,
            &bundle_id,
            payload.len() as u64,
            &mut stream2,
        )
        .await
        .unwrap();
    assert!(matches!(res2, ForwardBundleResult::NoNeighbour));

    cla.unregister().await;
}

#[tokio::test]
async fn test_unregister_peer_lifecycle() {
    let (peer_add_tx, _) = mpsc::channel(16);
    let (peer_rem_tx, mut peer_rem_rx) = mpsc::channel(16);
    let sink = Box::new(PeerTrackingSink {
        peers_added: peer_add_tx,
        peers_removed: Some(peer_rem_tx),
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let target_engine = EngineId(42);
    let target_addr: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    cla.register_peer(target_engine, target_addr, None)
        .await
        .unwrap();

    let target_cla_addr = engine_id_to_cla_address(target_engine);

    // Forward succeeds while neighbor is registered
    let payload = vec![0x22u8; 64];
    let bundle_id = create_test_bundle_id("contact-open");
    let mut stream = Bytes::copy_from_slice(&payload);
    let res = cla
        .forward(
            Some(1),
            &target_cla_addr,
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .unwrap();
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // Simulate contact closing: unregister peer
    cla.unregister_peer(target_engine).await.unwrap();

    // Verify sink.remove_peer was notified
    let removed = tokio::time::timeout(Duration::from_secs(5), peer_rem_rx.recv())
        .await
        .expect("the timeout only bounds a regression")
        .expect("must receive removed peer notification");
    assert_eq!(removed, target_cla_addr);

    // Forward now returns NoNeighbour
    let mut stream2 = Bytes::copy_from_slice(&payload);
    let res2 = cla
        .forward(
            Some(1),
            &target_cla_addr,
            &bundle_id,
            payload.len() as u64,
            &mut stream2,
        )
        .await
        .unwrap();
    assert!(matches!(res2, ForwardBundleResult::NoNeighbour));

    cla.unregister().await;
}

#[tokio::test]
async fn test_dynamic_peer_timing_geo_and_cislunar() {
    let (disp_1_tx, _) = mpsc::channel(16);
    let (outc_1_tx, _) = mpsc::channel(16);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_1_tx,
        outcomes: outc_1_tx,
    });

    let (disp_2_tx, mut disp_2_rx) = mpsc::channel(16);
    let (outc_2_tx, _) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_2_tx,
        outcomes: outc_2_tx,
    });

    // Node 1 configured with peer 2 having initial GEO timing (RTT = 500ms, ack_margin = 200ms)
    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            node_id: None,
            rtt: Some(Duration::from_millis(500)),
            ack_margin: Some(Duration::from_millis(200)),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    assert_eq!(
        cla_1.peer_timing(EngineId(2)).await,
        Some((Duration::from_millis(500), Duration::from_millis(200)))
    );
    assert_eq!(cla_1.peer_timing(EngineId(999)).await, None);
    cla_1.on_register(sink_1, &[], None).await;
    let addr_1 = cla_1.local_addr().await.unwrap();

    // Node 2 listening
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;
    let addr_2 = cla_2.local_addr().await.unwrap();
    cla_2
        .register_peer(EngineId(1), addr_1, None)
        .await
        .unwrap();

    // Dynamically update peer 2's socket address and re-tune to Cislunar timing (RTT = 3.0s, ack_margin = 1.0s)
    cla_1
        .register_peer(EngineId(2), addr_2, None)
        .await
        .unwrap();
    cla_1
        .set_peer_timing(EngineId(2), Duration::from_secs(3), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        cla_1.peer_timing(EngineId(2)).await,
        Some((Duration::from_secs(3), Duration::from_secs(1)))
    );

    let target_cla_addr = engine_id_to_cla_address(EngineId(2));
    let bundle_id = create_test_bundle_id("cislunar-bundle");
    let payload = vec![0x33u8; 128];
    let mut stream = Bytes::copy_from_slice(&payload);

    let res = cla_1
        .forward(
            None,
            &target_cla_addr,
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .unwrap();
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // Receiver should receive the complete bundle
    let (_node, _cla_addr, received_payload) =
        tokio::time::timeout(Duration::from_secs(5), disp_2_rx.recv())
            .await
            .expect("the timeout only bounds a regression")
            .expect("must receive bundle");

    assert_eq!(received_payload, payload);

    // Unregister peer clears peer timing
    cla_1.unregister_peer(EngineId(2)).await.unwrap();
    assert_eq!(cla_1.peer_timing(EngineId(2)).await, None);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[test]
fn test_pad_segment_for_tnc_minimum_size() {
    use hardy_ltp::segment::{Segment as LtpSegment, SegmentBody};
    use hardy_ltp::types::{CancelReason, EngineId, SessionId};

    // 1. Tiny ReportAck (6 bytes)
    let ra = LtpSegment {
        session: SessionId {
            originator: EngineId(1),
            number: 42,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::ReportAck { report_serial: 100 },
    };
    let ra_raw = ra.encode_to_vec();
    assert!(ra_raw.len() < 15);

    // 0. Zero minimum frame length (Mercury mode) -> no padding applied, exact length preserved
    let unpadded_ra = dtnpm_cla_ltp_kiss::pad_segment_for_tnc(&ra_raw, 0);
    assert_eq!(unpadded_ra.len(), ra_raw.len());

    // 1. Tiny ReportAck (6 bytes) with Direwolf min_frame_len = 15
    let padded_ra = dtnpm_cla_ltp_kiss::pad_segment_for_tnc(&ra_raw, 15);
    assert!(padded_ra.len() >= 15);
    let (parsed_ra, consumed_ra) = LtpSegment::parse(&padded_ra).unwrap();
    assert_eq!(consumed_ra, padded_ra.len());
    assert_eq!(parsed_ra.trailer_ext.len(), 1);
    assert_eq!(parsed_ra.trailer_ext[0].tag, 0xFF);
    match parsed_ra.body {
        SegmentBody::ReportAck { report_serial } => assert_eq!(report_serial, 100),
        other => panic!("expected ReportAck, got {other:?}"),
    }

    // 2. Tiny CancelSender (5 bytes) with Direwolf min_frame_len = 15
    let cs = LtpSegment {
        session: SessionId {
            originator: EngineId(1),
            number: 42,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::CancelSender {
            reason: CancelReason::UsrCncld,
        },
    };
    let cs_raw = cs.encode_to_vec();
    assert!(cs_raw.len() < 15);

    let padded_cs = dtnpm_cla_ltp_kiss::pad_segment_for_tnc(&cs_raw, 15);
    assert!(padded_cs.len() >= 15);
    let (_parsed_cs, consumed_cs) = LtpSegment::parse(&padded_cs).unwrap();
    assert_eq!(consumed_cs, padded_cs.len());

    // 3. Large segment (already >= 15 bytes)
    let large = vec![0x42u8; 50];
    let padded_large = dtnpm_cla_ltp_kiss::pad_segment_for_tnc(&large, 15);
    assert_eq!(padded_large.len(), 50);
}

#[tokio::test]
async fn test_kiss_tcp_leaky_bucket_transfer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut sa, _) = listener.accept().await.unwrap();
        let (mut sb, _) = listener.accept().await.unwrap();
        let (mut ra, mut wa) = sa.split();
        let (mut rb, mut wb) = sb.split();

        let a_to_b = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = ra.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wb.write_all(&buf[..n]).await.unwrap();
            }
        };

        let b_to_a = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = rb.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wa.write_all(&buf[..n]).await.unwrap();
            }
        };

        tokio::select! {
            _ = a_to_b => {}
            _ = b_to_a => {}
        }
    });

    let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
    let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_tx_1,
        outcomes: outc_tx_1,
    });

    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(16);
    let (outc_tx_2, _outc_rx_2) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });

    let node_id_1: NodeId = "dtn://node-1/".parse().unwrap();
    let node_id_2: NodeId = "dtn://node-2/".parse().unwrap();

    // Node 1: Engine 1 with Leaky-Bucket enabled (50,000 B/s, 2048 B burst)
    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0).with_rate_limit(50_000, 2048),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: Some(node_id_2.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    cla_1.on_register(sink_1, &[], None).await;

    // Node 2: Engine 2 with Leaky-Bucket enabled
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::kiss_tcp(server_addr, 0).with_rate_limit(50_000, 2048),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(1),
            address: Some(server_addr),
            node_id: Some(node_id_1.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;

    let mut payload = vec![0u8; 8192];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 17) ^ 0xAA) as u8;
    }
    let expected_hash = Sha256::digest(&payload);
    let bundle_id = create_test_bundle_id("node-1");
    let mut stream = Bytes::copy_from_slice(&payload);

    let forward_res = cla_1
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("KISS rate limited forward succeeds");

    assert!(matches!(forward_res, ForwardBundleResult::Accepted));

    let (_, _, received_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
        .await
        .expect("dispatched bundle received")
        .expect("stream ok");

    assert_eq!(Sha256::digest(&received_bytes), expected_hash);

    let (outcome_bundle_id, outcome) =
        tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("transfer outcome received")
            .expect("stream ok");

    assert_eq!(outcome_bundle_id, bundle_id);
    assert_eq!(outcome, TransferOutcome::Completed);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[tokio::test]
async fn test_kiss_tcp_half_duplex_wait_for_report() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut sa, _) = listener.accept().await.unwrap();
        let (mut sb, _) = listener.accept().await.unwrap();
        let (mut ra, mut wa) = sa.split();
        let (mut rb, mut wb) = sb.split();

        let a_to_b = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = ra.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wb.write_all(&buf[..n]).await.unwrap();
            }
        };

        let b_to_a = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = rb.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wa.write_all(&buf[..n]).await.unwrap();
            }
        };

        tokio::select! {
            _ = a_to_b => {}
            _ = b_to_a => {}
        }
    });

    let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
    let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_tx_1,
        outcomes: outc_tx_1,
    });

    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(16);
    let (outc_tx_2, _outc_rx_2) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });

    let node_id_1: NodeId = "dtn://node-1/".parse().unwrap();
    let node_id_2: NodeId = "dtn://node-2/".parse().unwrap();

    // Node 1: Engine 1 with Half-Duplex WaitForReport mode
    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0)
            .with_half_duplex(TurnaroundMode::WaitForReport, Duration::from_millis(500)),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: Some(node_id_2.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    cla_1.on_register(sink_1, &[], None).await;

    // Node 2: Engine 2 with Half-Duplex WaitForReport mode
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::kiss_tcp(server_addr, 0)
            .with_half_duplex(TurnaroundMode::WaitForReport, Duration::from_millis(500)),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(1),
            address: Some(server_addr),
            node_id: Some(node_id_1.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;

    let mut payload = vec![0u8; 8192];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 23) ^ 0x55) as u8;
    }
    let expected_hash = Sha256::digest(&payload);
    let bundle_id = create_test_bundle_id("node-1");
    let mut stream = Bytes::copy_from_slice(&payload);

    let forward_res = cla_1
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("KISS half-duplex forward succeeds");

    assert!(matches!(forward_res, ForwardBundleResult::Accepted));

    let (_, _, received_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
        .await
        .expect("dispatched bundle received")
        .expect("stream ok");

    assert_eq!(Sha256::digest(&received_bytes), expected_hash);

    let (outcome_bundle_id, outcome) =
        tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("transfer outcome received")
            .expect("stream ok");

    assert_eq!(outcome_bundle_id, bundle_id);
    assert_eq!(outcome, TransferOutcome::Completed);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[tokio::test]
async fn test_kiss_tcp_half_duplex_fixed_dwell() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut sa, _) = listener.accept().await.unwrap();
        let (mut sb, _) = listener.accept().await.unwrap();
        let (mut ra, mut wa) = sa.split();
        let (mut rb, mut wb) = sb.split();

        let a_to_b = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = ra.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wb.write_all(&buf[..n]).await.unwrap();
            }
        };

        let b_to_a = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = rb.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                wa.write_all(&buf[..n]).await.unwrap();
            }
        };

        tokio::select! {
            _ = a_to_b => {}
            _ = b_to_a => {}
        }
    });

    let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
    let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
    let sink_1 = Box::new(MockSink {
        dispatches: disp_tx_1,
        outcomes: outc_tx_1,
    });

    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(16);
    let (outc_tx_2, _outc_rx_2) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });

    let node_id_1: NodeId = "dtn://node-1/".parse().unwrap();
    let node_id_2: NodeId = "dtn://node-2/".parse().unwrap();

    // Node 1: Engine 1 with FixedDwell mode
    let cfg_1 = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0)
            .with_dwell_time(Duration::from_millis(50)),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: Some(node_id_2.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_1 = LtpCla::new(cfg_1);
    cla_1.on_register(sink_1, &[], None).await;

    // Node 2: Engine 2 with FixedDwell mode
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::kiss_tcp(server_addr, 0)
            .with_dwell_time(Duration::from_millis(50)),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(1),
            address: Some(server_addr),
            node_id: Some(node_id_1.clone()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;

    let mut payload = vec![0u8; 8192];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 29) ^ 0x33) as u8;
    }
    let expected_hash = Sha256::digest(&payload);
    let bundle_id = create_test_bundle_id("node-1");
    let mut stream = Bytes::copy_from_slice(&payload);

    let forward_res = cla_1
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("KISS dwell forward succeeds");

    assert!(matches!(forward_res, ForwardBundleResult::Accepted));

    let (_, _, received_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
        .await
        .expect("dispatched bundle received")
        .expect("stream ok");

    assert_eq!(Sha256::digest(&received_bytes), expected_hash);

    let (outcome_bundle_id, outcome) =
        tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("transfer outcome received")
            .expect("stream ok");

    assert_eq!(outcome_bundle_id, bundle_id);
    assert_eq!(outcome, TransferOutcome::Completed);

    cla_1.unregister().await;
    cla_2.unregister().await;
}

#[tokio::test]
async fn test_udp_unauthenticated_unknown_peer_rejected_by_default() {
    let (peer_tx, mut peer_rx) = mpsc::channel(16);
    let sink = Box::new(PeerTrackingSink {
        peers_added: peer_tx,
        peers_removed: None,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        peers: Vec::new(),
        ..Default::default()
    };
    let cla = LtpCla::new(cfg); // allow_unauthenticated_udp defaults to false
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    let unknown_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(77),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"SPOOFED",
        }),
    };
    let attacker_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    attacker_sock
        .send_to(&unknown_seg.encode_to_vec(), local_addr)
        .await
        .unwrap();

    // Unknown peer must neither trigger add_peer nor receive an RS response
    let res = tokio::time::timeout(Duration::from_millis(250), peer_rx.recv()).await;
    assert!(
        res.is_err(),
        "unauthenticated unknown UDP peer must not be discovered when opt-in is disabled"
    );

    let mut buf = [0u8; 256];
    let rs = tokio::time::timeout(
        Duration::from_millis(200),
        attacker_sock.recv_from(&mut buf),
    )
    .await;
    assert!(
        rs.is_err(),
        "unauthenticated unknown UDP peer must not receive RS reply"
    );

    cla.unregister().await;
}

#[tokio::test]
async fn test_udp_cross_ip_spoofing_rejected_by_default() {
    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "0.0.0.0:0".parse().unwrap(),
        },
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            allow_ip_migration: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let bound = cla.local_addr().await.unwrap();
    let target_addr: std::net::SocketAddr = format!("127.0.0.1:{}", bound.port()).parse().unwrap();

    // Attacker bound on distinct loopback IP 127.0.0.2 spoofs EngineId(2)
    let spoof_sock = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let spoof_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 500,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"SPOOFED_CROSS_IP",
        }),
    };
    spoof_sock
        .send_to(&spoof_seg.encode_to_vec(), target_addr)
        .await
        .unwrap();

    // Spoofed packet from 127.0.0.2 must not dispatch or get an RS back
    assert!(
        tokio::time::timeout(Duration::from_millis(200), disp_rx.recv())
            .await
            .is_err(),
        "cross-IP spoofed segment must be rejected by default"
    );
    let mut rx_buf = [0u8; 512];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            spoof_sock.recv_from(&mut rx_buf)
        )
        .await
        .is_err(),
        "cross-IP spoofed source must not overwrite engine_to_addr"
    );

    // Legitimate peer on expected IP 127.0.0.1 (different port) still succeeds
    let legit_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let legit_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 501,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"LEGIT_SAME_IP",
        }),
    };
    legit_sock
        .send_to(&legit_seg.encode_to_vec(), target_addr)
        .await
        .unwrap();

    let (_, _, delivered) = tokio::time::timeout(Duration::from_secs(3), disp_rx.recv())
        .await
        .expect("timeout")
        .expect("legit same-IP packet must dispatch");
    assert_eq!(&delivered[..], b"LEGIT_SAME_IP");

    let (n, _) = tokio::time::timeout(Duration::from_secs(3), legit_sock.recv_from(&mut rx_buf))
        .await
        .expect("timeout")
        .unwrap();
    let (rs, _) = LtpSegment::parse(&rx_buf[..n]).unwrap();
    assert!(matches!(rs.body, SegmentBody::Report(_)));

    cla.unregister().await;
}

#[tokio::test]
async fn test_udp_cross_ip_migration_allowed_when_opted_in() {
    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "0.0.0.0:0".parse().unwrap(),
        },
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some("127.0.0.1:9".parse().unwrap()),
            allow_ip_migration: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let bound = cla.local_addr().await.unwrap();
    let target_addr: std::net::SocketAddr = format!("127.0.0.1:{}", bound.port()).parse().unwrap();

    let migrated_sock = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let seg = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 600,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(Checkpoint {
                serial: NonZeroU64::new(1).unwrap(),
                report_serial: 0,
            }),
            data: b"MIGRATED_PEER",
        }),
    };
    migrated_sock
        .send_to(&seg.encode_to_vec(), target_addr)
        .await
        .unwrap();

    let (_, _, delivered) = tokio::time::timeout(Duration::from_secs(3), disp_rx.recv())
        .await
        .expect("timeout")
        .expect("allow_ip_migration peer must dispatch");
    assert_eq!(&delivered[..], b"MIGRATED_PEER");

    let mut rx_buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), migrated_sock.recv_from(&mut rx_buf))
        .await
        .expect("timeout")
        .unwrap();
    let (rs, _) = LtpSegment::parse(&rx_buf[..n]).unwrap();
    assert!(matches!(rs.body, SegmentBody::Report(_)));

    cla.unregister().await;
}

#[tokio::test]
async fn test_udp_dynamic_peer_cap_256_evicts_oldest() {
    let (add_tx, mut add_rx) = mpsc::channel(512);
    let (rem_tx, mut rem_rx) = mpsc::channel(64);
    let sink = Box::new(PeerTrackingSink {
        peers_added: add_tx,
        peers_removed: Some(rem_tx),
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        peers: Vec::new(),
        ..Default::default()
    };
    let cla = LtpCla::new(cfg).with_allow_unauthenticated_udp(true);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // 260 dynamic discoveries -> oldest 4 (1000..1004) must be evicted to enforce 256 cap.
    // Await each add_peer before sending the next datagram so loopback UDP doesn't drop packets
    // under instrumentation and insertion order remains deterministic.
    for engine_num in 1000..1260u64 {
        let seg = LtpSegment {
            session: SessionId {
                originator: EngineId(engine_num),
                number: 1,
            },
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: SegmentBody::Data(DataSegment {
                client_service: 1,
                offset: 0,
                kind: DataSegKind::GreenEob,
                data: b"DYN",
            }),
        };
        client_sock
            .send_to(&seg.encode_to_vec(), local_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), add_rx.recv())
            .await
            .expect("timeout waiting for add_peer")
            .expect("add_peer closed");
    }

    let mut removed = Vec::new();
    for _ in 0..4 {
        let addr = tokio::time::timeout(Duration::from_secs(5), rem_rx.recv())
            .await
            .expect("timeout waiting for dynamic peer eviction")
            .expect("remove_peer closed");
        removed.push(addr);
    }
    assert_eq!(
        removed,
        vec![
            engine_id_to_cla_address(EngineId(1000)),
            engine_id_to_cla_address(EngineId(1001)),
            engine_id_to_cla_address(EngineId(1002)),
            engine_id_to_cla_address(EngineId(1003)),
        ]
    );

    cla.unregister().await;
}

#[tokio::test]
async fn test_unregister_peer_clears_tcp_mapping_too() {
    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let peer_addr: std::net::SocketAddr = "127.0.0.1:45555".parse().unwrap();
    cla.register_peer(EngineId(55), peer_addr, None)
        .await
        .unwrap();
    cla.unregister_peer(EngineId(55)).await.unwrap();

    let bundle_id = create_test_bundle_id("unregistered-tcp");
    let mut stream = Bytes::from_static(b"PAYLOAD");
    let res = cla
        .forward(
            None,
            &ClaAddress::Tcp(peer_addr),
            &bundle_id,
            7,
            &mut stream,
        )
        .await
        .unwrap();
    assert!(
        matches!(res, ForwardBundleResult::NoNeighbour),
        "unregister_peer must remove ClaAddress::Tcp mapping as well as ClaAddress::Private"
    );

    cla.unregister().await;
}

#[tokio::test]
async fn test_udp_pause_drops_inbound_stops_tx_and_resume_restores() {
    let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(peer_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await.unwrap();

    // Pause an already-bound UDP LtpCla
    cla.pause().await.unwrap();

    // 1. Inbound segment while paused must be dropped
    let inbound_paused = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: b"PAUSED-IN",
        }),
    };
    peer_sock
        .send_to(&inbound_paused.encode_to_vec(), local_addr)
        .await
        .unwrap();

    assert!(
        tokio::time::timeout(Duration::from_millis(150), disp_rx.recv())
            .await
            .is_err(),
        "paused UDP LtpCla must drop inbound segments"
    );

    // 2. Outbound forward while paused must be rejected and emit no datagrams
    let bundle_id_paused = create_test_bundle_id("paused-tx");
    let mut stream_paused = Bytes::from_static(b"PAUSED-OUT");
    let res_paused = cla
        .forward(
            None,
            &engine_id_to_cla_address(EngineId(2)),
            &bundle_id_paused,
            10,
            &mut stream_paused,
        )
        .await
        .unwrap();
    assert!(matches!(res_paused, ForwardBundleResult::NoNeighbour));

    let mut rx_buf = [0u8; 2048];
    assert!(
        tokio::time::timeout(Duration::from_millis(150), peer_sock.recv_from(&mut rx_buf))
            .await
            .is_err(),
        "paused UDP LtpCla must not transmit datagrams"
    );

    // 3. Resume restores both inbound and outbound
    cla.resume().await.unwrap();

    let inbound_resumed = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 2,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: b"RESUMED-IN",
        }),
    };
    peer_sock
        .send_to(&inbound_resumed.encode_to_vec(), local_addr)
        .await
        .unwrap();

    let (_peer_node, _peer_cla_addr, payload) =
        tokio::time::timeout(Duration::from_secs(2), disp_rx.recv())
            .await
            .expect("timeout waiting for resumed inbound dispatch")
            .expect("dispatch channel closed");
    assert_eq!(payload.as_ref(), b"RESUMED-IN");

    let bundle_id_resumed = create_test_bundle_id("resumed-tx");
    let mut stream_resumed = Bytes::from_static(b"RESUMED-OUT");
    let res_resumed = cla
        .forward(
            None,
            &engine_id_to_cla_address(EngineId(2)),
            &bundle_id_resumed,
            11,
            &mut stream_resumed,
        )
        .await
        .unwrap();
    assert!(matches!(res_resumed, ForwardBundleResult::Accepted));

    let (len, _) = tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut rx_buf))
        .await
        .expect("timeout waiting for resumed outbound datagram")
        .expect("recv_from failed");
    assert!(len > 0);

    cla.unregister().await;
}

/// Verifies ADR 0015 §2 end-to-end over KISS TCP: in `WaitForReport` half-duplex mode,
/// unrelated-session and malformed Report Segments must NOT unpause TX, whereas a matching
/// valid Report Segment unpauses TX immediately (well before `turnaround_timeout`).
#[tokio::test]
async fn test_kiss_tcp_half_duplex_wait_for_report_matches_session_id()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;

    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, mut outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let node_id_2: NodeId = "dtn://node-2/".parse()?;
    let turnaround_timeout = Duration::from_secs(2);
    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0)
            .with_half_duplex(TurnaroundMode::WaitForReport, turnaround_timeout),
        max_segment_payload_len: 1024,
        rtt: Duration::from_secs(5),
        ack_margin: Duration::from_secs(1),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: Some(node_id_2),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let (mut server_stream, _) =
        tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;

    // Queue two red bundles back-to-back: bundle 1 emits a checkpoint and pauses TX,
    // holding bundle 2 back until the matching Report Segment arrives.
    let bundle_id_1 = create_test_bundle_id("hd-session-1");
    let mut stream_1 = Bytes::from_static(b"BUNDLE-1");
    let res_1 = cla
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id_1,
            8,
            &mut stream_1,
        )
        .await?;
    assert!(matches!(res_1, ForwardBundleResult::Accepted));

    // Read the first KISS frame (checkpoint for bundle 1) from the driver
    let mut rx_accum = Vec::new();
    let mut buf = [0u8; 2048];
    let (cp_session, cp_serial) = loop {
        let n =
            tokio::time::timeout(Duration::from_secs(2), server_stream.read(&mut buf)).await??;
        assert!(n > 0, "unexpected EOF waiting for checkpoint");
        rx_accum.extend_from_slice(&buf[..n]);
        if let Some((frame, consumed)) = decode_frame(&rx_accum)? {
            rx_accum.drain(..consumed);
            let (seg, seg_consumed) = LtpSegment::parse(&frame.payload)?;
            assert_eq!(seg_consumed, frame.payload.len());
            let SegmentBody::Data(ds) = seg.body else {
                return Err("expected data checkpoint segment".into());
            };
            let Some(cp) = ds.kind.checkpoint() else {
                return Err("expected checkpoint data segment".into());
            };
            break (seg.session, cp.serial);
        }
    };
    let cp_received_at = tokio::time::Instant::now();

    // Enqueue bundle 2 while the driver is paused waiting for cp_session's RS
    let bundle_id_2 = create_test_bundle_id("hd-session-2");
    let mut stream_2 = Bytes::from_static(b"BUNDLE-2");
    let res_2 = cla
        .forward(
            None,
            &ClaAddress::Tcp(server_addr),
            &bundle_id_2,
            8,
            &mut stream_2,
        )
        .await?;
    assert!(matches!(res_2, ForwardBundleResult::Accepted));

    let send_kiss_data = |payload: &[u8]| {
        let mut framed = Vec::new();
        encode_frame(0, KissCommand::Data, payload, &mut framed);
        framed
    };

    let make_rs_bytes = |session: SessionId, checkpoint_serial: u64| {
        LtpSegment {
            session,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: SegmentBody::Report(ReportSegment {
                report_serial: NonZeroU64::MIN,
                checkpoint_serial,
                upper_bound: 8,
                lower_bound: 0,
                claims: vec![ReceptionClaim {
                    offset: 0,
                    length: 8,
                }],
            }),
        }
        .encode_to_vec()
    };

    // 1. Valid RS for same originator, different session number -> MUST NOT unpause
    let wrong_num_rs = make_rs_bytes(
        SessionId {
            originator: cp_session.originator,
            number: cp_session.number.saturating_add(99),
        },
        cp_serial.get(),
    );
    server_stream
        .write_all(&send_kiss_data(&wrong_num_rs))
        .await?;

    // 2. Valid RS for different originator engine -> MUST NOT unpause
    let wrong_orig_rs = make_rs_bytes(
        SessionId {
            originator: EngineId(99),
            number: cp_session.number,
        },
        cp_serial.get(),
    );
    server_stream
        .write_all(&send_kiss_data(&wrong_orig_rs))
        .await?;

    // 3. Truncated/malformed RS carrying matching session header -> MUST NOT unpause
    let matching_rs = make_rs_bytes(cp_session, cp_serial.get());
    let truncated_rs = &matching_rs[..matching_rs.len().saturating_sub(1)];
    assert_eq!(LtpSegment::peek_session(truncated_rs), Ok(cp_session));
    assert!(LtpSegment::parse(truncated_rs).is_err());
    server_stream
        .write_all(&send_kiss_data(truncated_rs))
        .await?;
    server_stream.flush().await?;

    // Verify TX remains paused (no ReportAck or Bundle 2 emitted)
    assert!(
        tokio::time::timeout(Duration::from_millis(200), server_stream.read(&mut buf))
            .await
            .is_err(),
        "unrelated or malformed Report Segments must not unpause HalfDuplexPacer"
    );

    // 4. Send the real matching Report Segment for session 1 -> TX must unpause immediately,
    //    transmit Bundle 2's checkpoint, and re-enter checkpoint pause awaiting session 2.
    server_stream
        .write_all(&send_kiss_data(&matching_rs))
        .await?;
    server_stream.flush().await?;

    let (cp2_session, cp2_serial) = 'found: loop {
        while let Some((frame, consumed)) = decode_frame(&rx_accum)? {
            rx_accum.drain(..consumed);
            let (seg, seg_consumed) = LtpSegment::parse(&frame.payload)?;
            assert_eq!(seg_consumed, frame.payload.len());
            if let SegmentBody::Data(ds) = seg.body
                && ds.data == b"BUNDLE-2"
                && let Some(cp) = ds.kind.checkpoint()
            {
                assert_ne!(seg.session, cp_session);
                break 'found (seg.session, cp.serial);
            }
        }
        let n = tokio::time::timeout(Duration::from_millis(500), server_stream.read(&mut buf))
            .await??;
        assert!(n > 0, "unexpected EOF waiting for Bundle 2 checkpoint");
        rx_accum.extend_from_slice(&buf[..n]);
    };

    assert!(
        cp_received_at.elapsed() < turnaround_timeout,
        "matching RS must unpause TX before turnaround_timeout ({turnaround_timeout:?})"
    );
    assert!(
        rx_accum.is_empty(),
        "unexpected extra frame transmitted behind Bundle 2 checkpoint while paused"
    );

    let (done_id_1, outcome_1) = tokio::time::timeout(Duration::from_secs(2), outc_rx.recv())
        .await?
        .ok_or("outcome channel closed")?;
    assert_eq!(done_id_1, bundle_id_1);
    assert_eq!(outcome_1, TransferOutcome::Completed);

    // 5. While now paused awaiting session 2 (with session 1's ReportAck queued behind it),
    //    re-sending session 1's RS MUST NOT unpause TX.
    server_stream
        .write_all(&send_kiss_data(&matching_rs))
        .await?;
    server_stream.flush().await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(150), server_stream.read(&mut buf))
            .await
            .is_err(),
        "stale previous-session RS must not unpause TX after re-entering checkpoint pause"
    );

    // 6. Send the matching RS for session 2 -> TX unpauses immediately and flushes queued ReportAck.
    let matching_rs_2 = make_rs_bytes(cp2_session, cp2_serial.get());
    server_stream
        .write_all(&send_kiss_data(&matching_rs_2))
        .await?;
    server_stream.flush().await?;

    let mut saw_report_ack_1 = false;
    let mut saw_report_ack_2 = false;
    while !(saw_report_ack_1 && saw_report_ack_2) {
        while let Some((frame, consumed)) = decode_frame(&rx_accum)? {
            rx_accum.drain(..consumed);
            let (seg, seg_consumed) = LtpSegment::parse(&frame.payload)?;
            assert_eq!(seg_consumed, frame.payload.len());
            if let SegmentBody::ReportAck { .. } = seg.body {
                if seg.session == cp_session {
                    saw_report_ack_1 = true;
                } else if seg.session == cp2_session {
                    saw_report_ack_2 = true;
                }
            }
        }
        if !(saw_report_ack_1 && saw_report_ack_2) {
            let n = tokio::time::timeout(Duration::from_millis(500), server_stream.read(&mut buf))
                .await??;
            assert!(n > 0, "unexpected EOF waiting for ReportAcks");
            rx_accum.extend_from_slice(&buf[..n]);
        }
    }

    let (done_id_2, outcome_2) = tokio::time::timeout(Duration::from_secs(2), outc_rx.recv())
        .await?
        .ok_or("outcome channel closed")?;
    assert_eq!(done_id_2, bundle_id_2);
    assert_eq!(outcome_2, TransferOutcome::Completed);

    cla.unregister().await;
    Ok(())
}

#[tokio::test]
async fn test_udp_cla_sender_restart_delivers_first_bundle_to_live_receiver() {
    struct TempStateDir(std::path::PathBuf);
    impl TempStateDir {
        fn new() -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "dtnpm_ltp_loopback_restart_{}_{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp state dir");
            Self(path)
        }
    }
    impl Drop for TempStateDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let state_dir = TempStateDir::new();
    let node_id_1: NodeId = "dtn://node-1/".parse().unwrap();
    let node_id_2: NodeId = "dtn://node-2/".parse().unwrap();

    // Live receiver (Engine 2) stays running across sender restarts, retaining
    // closed_recv_sessions_set for all sessions from Engine 1.
    let (disp_tx_2, mut disp_rx_2) = mpsc::channel(16);
    let (outc_tx_2, _outc_rx_2) = mpsc::channel(16);
    let sink_2 = Box::new(MockSink {
        dispatches: disp_tx_2,
        outcomes: outc_tx_2,
    });
    let cfg_2 = Config {
        engine_id: EngineId(2),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        ..Default::default()
    };
    let cla_2 = LtpCla::new(cfg_2);
    cla_2.on_register(sink_2, &[], None).await;
    let addr_2 = cla_2.local_addr().await.expect("cla_2 local addr");

    let make_sender_cfg = || Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        checkpoint_rtx_limit: 5,
        report_rtx_limit: 5,
        session_state_dir: Some(state_dir.0.clone()),
        session_block_size: 10,
        ..Default::default()
    };

    // 1. First sender run: send 3 bundles (sessions #1, #2, #3).
    {
        let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
        let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
        let sink_1 = Box::new(MockSink {
            dispatches: disp_tx_1,
            outcomes: outc_tx_1,
        });
        let cla_1 = LtpCla::new(make_sender_cfg());
        cla_1.on_register(sink_1, &[], None).await;
        let addr_1 = cla_1.local_addr().await.expect("cla_1 local addr");

        cla_1
            .register_peer(EngineId(2), addr_2, Some(node_id_2.clone()))
            .await
            .unwrap();
        cla_2
            .register_peer(EngineId(1), addr_1, Some(node_id_1.clone()))
            .await
            .unwrap();

        for i in 1..=3u8 {
            let payload = vec![i; 64];
            let bundle_id = create_test_bundle_id(&format!("node-1-run1-{i}"));
            let mut stream = Bytes::copy_from_slice(&payload);
            let res = cla_1
                .forward(
                    None,
                    &ClaAddress::Tcp(addr_2),
                    &bundle_id,
                    payload.len() as u64,
                    &mut stream,
                )
                .await
                .expect("forward succeeds");
            assert!(matches!(res, ForwardBundleResult::Accepted));

            let (_pn, _pa, rx_bytes) =
                tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
                    .await
                    .expect("receiver dispatch timeout")
                    .expect("receiver dispatch");
            assert_eq!(rx_bytes.as_ref(), payload.as_slice());

            let (done_id, outcome) = tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
                .await
                .expect("sender outcome timeout")
                .expect("sender outcome");
            assert_eq!(done_id, bundle_id);
            assert_eq!(outcome, TransferOutcome::Completed);
        }

        cla_1.unregister().await;
    }
    let state_path = state_dir.0.join("ltp_session_engine_1.state");
    assert_eq!(
        std::fs::read_to_string(&state_path).unwrap().trim(),
        "4",
        "clean shutdown after 3 sessions must compact state to 4"
    );

    // 2. Clean restart of sender: first bundle after restart MUST be delivered by live receiver.
    {
        let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
        let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
        let sink_1 = Box::new(MockSink {
            dispatches: disp_tx_1,
            outcomes: outc_tx_1,
        });
        let cla_1 = LtpCla::new(make_sender_cfg());
        cla_1.on_register(sink_1, &[], None).await;
        let addr_1 = cla_1.local_addr().await.expect("cla_1 restart local addr");

        cla_1
            .register_peer(EngineId(2), addr_2, Some(node_id_2.clone()))
            .await
            .unwrap();
        cla_2
            .register_peer(EngineId(1), addr_1, Some(node_id_1.clone()))
            .await
            .unwrap();

        let payload = b"first-bundle-after-clean-restart".to_vec();
        let bundle_id = create_test_bundle_id("node-1-run2-first");
        let mut stream = Bytes::copy_from_slice(&payload);
        let res = cla_1
            .forward(
                None,
                &ClaAddress::Tcp(addr_2),
                &bundle_id,
                payload.len() as u64,
                &mut stream,
            )
            .await
            .expect("forward after clean restart succeeds");
        assert!(matches!(res, ForwardBundleResult::Accepted));

        let (_pn, _pa, rx_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
            .await
            .expect("receiver must deliver first bundle after clean restart")
            .expect("receiver dispatch");
        assert_eq!(rx_bytes.as_ref(), payload.as_slice());

        let (done_id, outcome) = tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("sender outcome timeout")
            .expect("sender outcome");
        assert_eq!(done_id, bundle_id);
        assert_eq!(outcome, TransferOutcome::Completed);

        cla_1.unregister().await;
    }
    assert_eq!(
        std::fs::read_to_string(&state_path).unwrap().trim(),
        "5",
        "clean shutdown after 1 session from 4 must compact state to 5"
    );

    // 3. Simulated crash restart: restore the pre-reserved block boundary (14) on disk
    // without shutdown compaction and verify the first bundle after restart is delivered.
    std::fs::write(&state_path, "14\n").expect("simulate pre-reserved block boundary on crash");
    {
        let (disp_tx_1, _disp_rx_1) = mpsc::channel(16);
        let (outc_tx_1, mut outc_rx_1) = mpsc::channel(16);
        let sink_1 = Box::new(MockSink {
            dispatches: disp_tx_1,
            outcomes: outc_tx_1,
        });
        let cla_1 = LtpCla::new(make_sender_cfg());
        cla_1.on_register(sink_1, &[], None).await;
        let addr_1 = cla_1.local_addr().await.expect("cla_1 crash local addr");

        cla_1
            .register_peer(EngineId(2), addr_2, Some(node_id_2.clone()))
            .await
            .unwrap();
        cla_2
            .register_peer(EngineId(1), addr_1, Some(node_id_1.clone()))
            .await
            .unwrap();

        let payload = b"first-bundle-after-crash-restart".to_vec();
        let bundle_id = create_test_bundle_id("node-1-run3-crash");
        let mut stream = Bytes::copy_from_slice(&payload);
        let res = cla_1
            .forward(
                None,
                &ClaAddress::Tcp(addr_2),
                &bundle_id,
                payload.len() as u64,
                &mut stream,
            )
            .await
            .expect("forward after crash restart succeeds");
        assert!(matches!(res, ForwardBundleResult::Accepted));

        let (_pn, _pa, rx_bytes) = tokio::time::timeout(Duration::from_secs(5), disp_rx_2.recv())
            .await
            .expect("receiver must deliver first bundle after crash restart")
            .expect("receiver dispatch");
        assert_eq!(rx_bytes.as_ref(), payload.as_slice());

        let (done_id, outcome) = tokio::time::timeout(Duration::from_secs(5), outc_rx_1.recv())
            .await
            .expect("sender outcome timeout")
            .expect("sender outcome");
        assert_eq!(done_id, bundle_id);
        assert_eq!(outcome, TransferOutcome::Completed);

        cla_1.unregister().await;
    }
    assert_eq!(
        std::fs::read_to_string(&state_path).unwrap().trim(),
        "15",
        "clean shutdown after crash-restart session 14 must compact state to 15"
    );

    cla_2.unregister().await;
}

#[tokio::test]
async fn test_forward_enforces_config_max_block_size_before_buffering_stream() {
    struct PanickingReceiver;

    #[async_trait]
    impl Receiver<Segment> for PanickingReceiver {
        async fn recv(&mut self) -> Result<Segment, hardy_bpa::stream::RecvError> {
            panic!("stream must not be read when total_len exceeds effective max_block_size cap");
        }
    }

    let (disp_tx, _) = mpsc::channel(16);
    let (outc_tx, _) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_block_size: 1024,
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    assert_eq!(
        cla.cla_init().max_bundle_size,
        NonZeroU64::new(1024),
        "cla_init must advertise configured max_block_size as max_bundle_size"
    );

    cla.register_peer(EngineId(2), "127.0.0.1:9999".parse().unwrap(), None)
        .await
        .unwrap();
    // Register with max_bundle_size = None (BPA imposes no extra cap).
    cla.on_register(sink, &[], None).await;

    let bundle_id = create_test_bundle_id("oversized-no-read");
    let mut rx = PanickingReceiver;
    let res = cla
        .forward(
            None,
            &engine_id_to_cla_address(EngineId(2)),
            &bundle_id,
            2048,
            &mut rx,
        )
        .await;

    match res {
        Err(hardy_bpa::cla::Error::PayloadTooLarge { size, max }) => {
            assert_eq!(size, 2048);
            assert_eq!(max, 1024);
        }
        Err(other) => panic!("expected PayloadTooLarge {{ size: 2048, max: 1024 }}, got {other:?}"),
        Ok(_) => panic!("expected PayloadTooLarge {{ size: 2048, max: 1024 }}, got Ok(_)"),
    }

    cla.unregister().await;
}

#[tokio::test]
async fn test_truncated_udp_datagram_does_not_overwrite_static_peer_route() {
    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let legit_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let legit_addr = legit_socket.local_addr().unwrap();
    let attacker_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(200),
        ack_margin: Duration::from_millis(100),
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(legit_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let cla_addr = cla.local_addr().await.unwrap();

    // Send a truncated LTP datagram (header + originator=2 + session=1, missing body) from a
    // second local port. Because parsing fails, it must NOT hijack engine_to_addr[EngineId(2)].
    attacker_socket
        .send_to(&[0x00, 0x02, 0x01], cla_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Forward an outbound bundle to EngineId(2); it must still route to legit_socket, not attacker_socket.
    let payload = b"legitimate-destination-check";
    let bundle_id = create_test_bundle_id("route-check");
    let mut stream = Bytes::from_static(payload);
    let res = cla
        .forward(
            Some(1), // Green: single segment, no ack needed
            &engine_id_to_cla_address(EngineId(2)),
            &bundle_id,
            payload.len() as u64,
            &mut stream,
        )
        .await
        .expect("forward must succeed");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    let mut legit_buf = [0u8; 2048];
    let mut attacker_buf = [0u8; 2048];

    tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(2), legit_socket.recv_from(&mut legit_buf)) => {
            let (n, _) = res.expect("timed out waiting for outbound traffic at legitimate peer").unwrap();
            assert!(n > 0);
        }
        res = attacker_socket.recv_from(&mut attacker_buf) => {
            let (n, _) = res.unwrap();
            panic!("outbound traffic for EngineId(2) was hijacked to attacker socket ({n} bytes)!");
        }
    }

    cla.unregister().await;
}

#[tokio::test]
async fn test_kiss_tcp_rejects_unknown_engine_id_by_default() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg); // allow_unidentified_rf defaults to false
    cla.on_register(sink, &[], None).await;

    let (mut server_stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("KISS client must connect")
        .unwrap();

    // 1. Send a valid segment from unconfigured EngineId(999) first.
    let unknown_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(999),
            number: 1,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: b"UNIDENTIFIED-RF-PAYLOAD",
        }),
    };
    // 2. Immediately follow with a valid segment from configured EngineId(2) on the same TCP stream.
    let known_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 2,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: b"KNOWN-PEER-PAYLOAD",
        }),
    };

    let mut wire = Vec::new();
    encode_frame(
        0,
        KissCommand::Data,
        &unknown_seg.encode_to_vec(),
        &mut wire,
    );
    encode_frame(0, KissCommand::Data, &known_seg.encode_to_vec(), &mut wire);
    server_stream.write_all(&wire).await.unwrap();
    server_stream.flush().await.unwrap();

    let (_node, peer_addr, payload) = tokio::time::timeout(Duration::from_secs(2), disp_rx.recv())
        .await
        .expect("known peer bundle must be delivered")
        .expect("dispatch channel open");

    assert_eq!(
        peer_addr,
        Some(engine_id_to_cla_address(EngineId(2))),
        "unconfigured EngineId(999) must be rejected; first dispatched bundle must come from EngineId(2)"
    );
    assert_eq!(payload.as_ref(), b"KNOWN-PEER-PAYLOAD");

    // Ensure no late dispatch for EngineId(999) arrives.
    assert!(
        tokio::time::timeout(Duration::from_millis(150), disp_rx.recv())
            .await
            .is_err(),
        "EngineId(999) payload must never be delivered to Sink::dispatch"
    );

    cla.unregister().await;
}

#[tokio::test]
async fn test_kiss_tcp_accepts_unknown_engine_id_when_allow_unidentified_rf_enabled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0),
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(50),
        ack_margin: Duration::from_millis(25),
        peers: Vec::new(),
        ..Default::default()
    };
    let cla = LtpCla::new(cfg).with_allow_unidentified_rf(true);
    cla.on_register(sink, &[], None).await;

    let (mut server_stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("KISS client must connect")
        .unwrap();

    let unknown_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(999),
            number: 7,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: b"UNIDENTIFIED-RF-OPT-IN",
        }),
    };
    let mut wire = Vec::new();
    encode_frame(
        0,
        KissCommand::Data,
        &unknown_seg.encode_to_vec(),
        &mut wire,
    );
    server_stream.write_all(&wire).await.unwrap();
    server_stream.flush().await.unwrap();

    let (_node, peer_addr, payload) = tokio::time::timeout(Duration::from_secs(2), disp_rx.recv())
        .await
        .expect("EngineId(999) bundle must be delivered when allow_unidentified_rf is true")
        .expect("dispatch channel open");

    assert_eq!(peer_addr, Some(engine_id_to_cla_address(EngineId(999))));
    assert_eq!(payload.as_ref(), b"UNIDENTIFIED-RF-OPT-IN");

    cla.unregister().await;
}

/// AUD-04: Late ReportSegments on recently closed send sessions resolve the exact destination
/// peer EngineId via `closed_send_peers` (both in multi-peer KISS-TCP and UDP NAT-rebinding),
/// never falling back to a random HashMap key or hardcoded `EngineId(2)`.
#[tokio::test]
async fn test_aud04_closed_send_session_late_rs_resolves_exact_peer_kiss_and_udp()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Multi-peer KISS-TCP with EngineId(10) and EngineId(20) (neither is EngineId(2))
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;

    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, mut outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0),
        max_segment_payload_len: 1024,
        rtt: Duration::from_secs(5),
        ack_margin: Duration::from_secs(1),
        peers: vec![
            PeerEntry {
                engine_id: EngineId(10),
                address: Some(server_addr),
                node_id: Some("dtn://peer-10/".parse()?),
                ..Default::default()
            },
            PeerEntry {
                engine_id: EngineId(20),
                address: Some(server_addr),
                node_id: Some("dtn://peer-20/".parse()?),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg); // allow_unidentified_rf = false
    cla.on_register(sink, &[], None).await;

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;

    // Forward bundle to EngineId(20)
    let bundle_id = create_test_bundle_id("aud04-kiss");
    let mut payload_stream = Bytes::from_static(b"AUD04-DATA");
    let res = cla
        .forward(
            None,
            &engine_id_to_cla_address(EngineId(20)),
            &bundle_id,
            10,
            &mut payload_stream,
        )
        .await?;
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // Read CP from driver
    let mut accum = Vec::new();
    let mut buf = [0u8; 2048];
    let (cp_session, cp_serial) = loop {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await??;
        accum.extend_from_slice(&buf[..n]);
        if let Some((frame, consumed)) = decode_frame(&accum)? {
            accum.drain(..consumed);
            let (seg, _) = LtpSegment::parse(&frame.payload)?;
            if let SegmentBody::Data(ds) = seg.body
                && let Some(cp) = ds.kind.checkpoint()
            {
                break (seg.session, cp.serial);
            }
        }
    };

    // Complete the session by sending RS(1)
    let rs1 = LtpSegment {
        session: cp_session,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Report(ReportSegment {
            report_serial: NonZeroU64::MIN,
            checkpoint_serial: cp_serial.get(),
            upper_bound: 10,
            lower_bound: 0,
            claims: vec![ReceptionClaim {
                offset: 0,
                length: 10,
            }],
        }),
    }
    .encode_to_vec();
    let mut framed_rs1 = Vec::new();
    encode_frame(0, KissCommand::Data, &rs1, &mut framed_rs1);
    stream.write_all(&framed_rs1).await?;
    stream.flush().await?;

    // Wait for completion outcome AND drain first RA(1)
    let (_, outcome) = tokio::time::timeout(Duration::from_secs(2), outc_rx.recv())
        .await?
        .ok_or("outcome closed")?;
    assert_eq!(outcome, TransferOutcome::Completed);

    loop {
        if let Some((frame, consumed)) = decode_frame(&accum)? {
            accum.drain(..consumed);
            let (seg, _) = LtpSegment::parse(&frame.payload)?;
            if matches!(seg.body, SegmentBody::ReportAck { report_serial: 1 }) {
                break;
            }
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await??;
        accum.extend_from_slice(&buf[..n]);
    }

    // Re-send RS(1) AFTER SendSession was closed and removed from Engine:
    // Driver MUST resolve exact peer EngineId(20) via closed_send_peers and emit RA(1).
    stream.write_all(&framed_rs1).await?;
    stream.flush().await?;

    let mut got_late_ra = false;
    while !got_late_ra {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await??;
        accum.extend_from_slice(&buf[..n]);
        while let Some((frame, consumed)) = decode_frame(&accum)? {
            accum.drain(..consumed);
            let (seg, _) = LtpSegment::parse(&frame.payload)?;
            if seg.session == cp_session
                && matches!(seg.body, SegmentBody::ReportAck { report_serial: 1 })
            {
                got_late_ra = true;
                break;
            }
        }
    }
    assert!(got_late_ra, "late RS on closed KISS session must emit RA");

    cla.unregister().await;

    // 2. Multi-peer UDP with ephemeral port rebinding sending late RS on closed session
    let (disp_tx_u, _disp_rx_u) = mpsc::channel(16);
    let (outc_tx_u, mut outc_rx_u) = mpsc::channel(16);
    let sink_u = Box::new(MockSink {
        dispatches: disp_tx_u,
        outcomes: outc_tx_u,
    });
    let peer10_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let peer20_sock_a = UdpSocket::bind("127.0.0.1:0").await?;
    let peer20_sock_b = UdpSocket::bind("127.0.0.1:0").await?;

    let udp_cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse()?,
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_secs(5),
        ack_margin: Duration::from_secs(1),
        peers: vec![
            PeerEntry {
                engine_id: EngineId(10),
                address: Some(peer10_sock.local_addr()?),
                node_id: None,
                ..Default::default()
            },
            PeerEntry {
                engine_id: EngineId(20),
                address: Some(peer20_sock_a.local_addr()?),
                node_id: None,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let udp_cla = LtpCla::new(udp_cfg);
    udp_cla.on_register(sink_u, &[], None).await;
    let udp_addr = udp_cla.local_addr().await?;

    let bundle_u = create_test_bundle_id("aud04-udp");
    let mut u_stream = Bytes::from_static(b"AUD04-UDP!");
    assert!(matches!(
        udp_cla
            .forward(
                None,
                &engine_id_to_cla_address(EngineId(20)),
                &bundle_u,
                10,
                &mut u_stream,
            )
            .await?,
        ForwardBundleResult::Accepted
    ));

    let mut ubuf = [0u8; 2048];
    let (n, _) =
        tokio::time::timeout(Duration::from_secs(2), peer20_sock_a.recv_from(&mut ubuf)).await??;
    let (cp_u, _) = LtpSegment::parse(&ubuf[..n])?;
    let cp_u_session = cp_u.session;
    let cp_u_serial = match cp_u.body {
        SegmentBody::Data(ds) => ds.kind.checkpoint().ok_or("expected CP")?.serial.get(),
        _ => return Err("expected Data".into()),
    };

    // Complete session from sock_a
    let rs_u = LtpSegment {
        session: cp_u_session,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Report(ReportSegment {
            report_serial: NonZeroU64::MIN,
            checkpoint_serial: cp_u_serial,
            upper_bound: 10,
            lower_bound: 0,
            claims: vec![ReceptionClaim {
                offset: 0,
                length: 10,
            }],
        }),
    }
    .encode_to_vec();
    peer20_sock_a.send_to(&rs_u, udp_addr).await?;
    let _ =
        tokio::time::timeout(Duration::from_secs(2), peer20_sock_a.recv_from(&mut ubuf)).await??;
    let (_, u_outcome) = tokio::time::timeout(Duration::from_secs(2), outc_rx_u.recv())
        .await?
        .ok_or("udp outcome closed")?;
    assert_eq!(u_outcome, TransferOutcome::Completed);

    // Late retransmitted RS arrives from peer20_sock_b (new ephemeral port on same IP, NOT in addr_to_engine!)
    peer20_sock_b.send_to(&rs_u, udp_addr).await?;
    let (rn, _) =
        tokio::time::timeout(Duration::from_secs(2), peer20_sock_b.recv_from(&mut ubuf)).await??;
    let (late_ra, _) = LtpSegment::parse(&ubuf[..rn])?;
    assert_eq!(late_ra.session, cp_u_session);
    assert_eq!(late_ra.body, SegmentBody::ReportAck { report_serial: 1 });

    udp_cla.unregister().await;
    Ok(())
}

/// AUD-05: Concurrent inbound session control ACKs (`RS`) are never starved behind our own
/// outbound `WaitForReport` half-duplex checkpoint turnaround pause, even if an outbound `RA`
/// sits ahead in the control queue.
#[tokio::test]
async fn test_aud05_half_duplex_wait_for_report_does_not_starve_inbound_rs()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0)
            .with_half_duplex(TurnaroundMode::WaitForReport, Duration::from_secs(4)),
        max_segment_payload_len: 1024,
        rtt: Duration::from_secs(10),
        ack_margin: Duration::from_secs(1),
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: Some("dtn://peer-2/".parse()?),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;

    // Station 1 sends outbound bundle -> emits CP and enters 4-second WaitForReport pause
    let bid = create_test_bundle_id("aud05-outbound");
    let mut s = Bytes::from_static(b"OUTBOUND");
    assert!(matches!(
        cla.forward(None, &ClaAddress::Tcp(server_addr), &bid, 8, &mut s)
            .await?,
        ForwardBundleResult::Accepted
    ));

    let mut accum = Vec::new();
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await??;
    accum.extend_from_slice(&buf[..n]);
    let (cp_frame, consumed) = decode_frame(&accum)?.ok_or("expected outbound CP frame")?;
    accum.drain(..consumed);
    let (cp_seg, _) = LtpSegment::parse(&cp_frame.payload)?;
    assert_eq!(cp_seg.session.originator, EngineId(1));

    // While Station 1 is paused on WaitForReport (4s timeout), inject:
    // (a) an unrelated outbound RS (putting an outbound RA at the head of outbound_ctrl)
    let stale_outbound_rs = LtpSegment {
        session: SessionId {
            originator: EngineId(1),
            number: 999,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Report(ReportSegment {
            report_serial: NonZeroU64::MIN,
            checkpoint_serial: 1,
            upper_bound: 8,
            lower_bound: 0,
            claims: vec![ReceptionClaim {
                offset: 0,
                length: 8,
            }],
        }),
    }
    .encode_to_vec();
    let mut framed_stale = Vec::new();
    encode_frame(0, KissCommand::Data, &stale_outbound_rs, &mut framed_stale);

    // (b) a concurrent inbound CP from EngineId(2)
    let inbound_session = SessionId {
        originator: EngineId(2),
        number: 50,
    };
    let inbound_cp = LtpSegment {
        session: inbound_session,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::RedCpEorpEob(Checkpoint {
                serial: NonZeroU64::MIN,
                report_serial: 0,
            }),
            data: b"INBOUND-MSG",
        }),
    }
    .encode_to_vec();
    let mut framed_in_cp = Vec::new();
    encode_frame(0, KissCommand::Data, &inbound_cp, &mut framed_in_cp);

    // (c) a peer CancelReceiver on a non-awaited local session -> must emit CAR immediately
    let non_awaited_cr = LtpSegment {
        session: SessionId {
            originator: EngineId(1),
            number: 888,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::CancelReceiver {
            reason: CancelReason::UsrCncld,
        },
    }
    .encode_to_vec();
    let mut framed_cr = Vec::new();
    encode_frame(0, KissCommand::Data, &non_awaited_cr, &mut framed_cr);

    // (d) a peer CancelSender on an inbound session -> must emit CAS immediately
    let inbound_cs_session = SessionId {
        originator: EngineId(2),
        number: 51,
    };
    let inbound_cs = LtpSegment {
        session: inbound_cs_session,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::CancelSender {
            reason: CancelReason::UsrCncld,
        },
    }
    .encode_to_vec();
    let mut framed_cs = Vec::new();
    encode_frame(0, KissCommand::Data, &inbound_cs, &mut framed_cs);

    let sent_at = tokio::time::Instant::now();
    stream.write_all(&framed_stale).await?;
    stream.write_all(&framed_in_cp).await?;
    stream.write_all(&framed_cr).await?;
    stream.write_all(&framed_cs).await?;
    stream.flush().await?;

    // Station 1 MUST emit inbound RS, inbound CAS, and non-awaited CAR immediately (< 4s timeout)
    let mut saw_inbound_rs = false;
    let mut saw_car = false;
    let mut saw_cas = false;
    while !(saw_inbound_rs && saw_car && saw_cas) {
        let n2 = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await??;
        accum.extend_from_slice(&buf[..n2]);
        while let Some((frame, consumed2)) = decode_frame(&accum)? {
            accum.drain(..consumed2);
            let (seg, _) = LtpSegment::parse(&frame.payload)?;
            if seg.session == inbound_session && matches!(seg.body, SegmentBody::Report(_)) {
                saw_inbound_rs = true;
            } else if seg.session
                == (SessionId {
                    originator: EngineId(1),
                    number: 888,
                })
                && matches!(seg.body, SegmentBody::CancelAckReceiver)
            {
                saw_car = true;
            } else if seg.session == inbound_cs_session
                && matches!(seg.body, SegmentBody::CancelAckSender)
            {
                saw_cas = true;
            }
        }
    }
    assert!(
        sent_at.elapsed() < Duration::from_secs(1),
        "inbound RS, CAS, and non-awaited CAR must not wait for 4s half-duplex turnaround timeout"
    );

    // Inbound bundle is also delivered cleanly
    let (_, _, rx_data) = tokio::time::timeout(Duration::from_secs(2), disp_rx.recv())
        .await?
        .ok_or("dispatch closed")?;
    assert_eq!(rx_data.as_ref(), b"INBOUND-MSG");

    cla.unregister().await;
    Ok(())
}

/// AUD-05: A KISS TCP disconnect/write failure preserves un-popped outbound segments for
/// transmission on reconnect and resets `transport_connected = false` telemetry accurately.
#[tokio::test]
async fn test_aud05_kiss_write_error_preserves_segment_and_resets_telemetry()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;

    let (disp_tx, _disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp_with_reconnect(
            server_addr,
            0,
            Duration::from_millis(40),
            Duration::from_millis(80),
        ),
        max_segment_payload_len: 1024,
        rtt: Duration::from_secs(10),
        ack_margin: Duration::from_secs(1),
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    // Accept connection 1, wait until driver reports transport_connected == true,
    // then drop sock1 to provoke EOF disconnect.
    let (sock1, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
    let mut saw_connected = false;
    for _ in 0..40 {
        if cla.telemetry_snapshot().await.transport_connected {
            saw_connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_connected,
        "driver must report transport_connected = true"
    );
    drop(sock1);

    let mut saw_disconnected = false;
    for _ in 0..40 {
        let snap = cla.telemetry_snapshot().await;
        if !snap.transport_connected && snap.last_error.is_some() {
            saw_disconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_disconnected,
        "telemetry must reset transport_connected to false and populate last_error on disconnect"
    );

    // Enqueue a bundle while disconnected; on connection 2 the queued frame must arrive intact
    let bid = create_test_bundle_id("aud05-reconnect");
    let mut stream = Bytes::from_static(b"PRESERVED-PAYLOAD");
    assert!(matches!(
        cla.forward(None, &ClaAddress::Tcp(server_addr), &bid, 17, &mut stream)
            .await?,
        ForwardBundleResult::Accepted
    ));

    let (mut sock2, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), sock2.read(&mut buf)).await??;
    let (frame, _) = decode_frame(&buf[..n])?.ok_or("expected frame on reconnect")?;
    let (seg, _) = LtpSegment::parse(&frame.payload)?;
    match seg.body {
        SegmentBody::Data(ds) => assert_eq!(ds.data, b"PRESERVED-PAYLOAD"),
        other => panic!("expected DataSegment, got {other:?}"),
    }

    cla.unregister().await;
    Ok(())
}

/// AUD-09: Corrupt or unwritable `session_state_dir` MUST fail closed on startup and mid-run
/// block reservation instead of silently falling back to in-memory `SessionId = 1`.
#[tokio::test]
async fn test_aud09_fail_closed_on_session_state_open_and_reserve_failure()
-> Result<(), Box<dyn std::error::Error>> {
    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "dtnpm_ltp_aud09_{label}_{}_{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // 1. Corrupt state file on startup -> driver fails closed (never falls back to SessionId = 1)
    let corrupt_dir = TempDir::new("corrupt_startup");
    std::fs::write(
        corrupt_dir.0.join("ltp_session_engine_1.state"),
        "corrupt-non-numeric\n",
    )?;
    let (disp_tx, _disp_rx) = mpsc::channel(4);
    let (outc_tx, _outc_rx) = mpsc::channel(4);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });
    let cla_corrupt = LtpCla::new(Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse()?,
        },
        session_state_dir: Some(corrupt_dir.0.clone()),
        ..Default::default()
    });
    cla_corrupt.on_register(sink, &[], None).await;
    assert!(
        cla_corrupt.local_addr().await.is_err(),
        "CLA must refuse to start when persistent session state file is corrupt"
    );
    let corrupt_snap = cla_corrupt.telemetry_snapshot().await;
    assert!(
        corrupt_snap
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("persistence")),
        "startup telemetry_snapshot().last_error must expose persistence failure, got {:?}",
        corrupt_snap.last_error
    );
    let bid = create_test_bundle_id("aud09-corrupt");
    let mut s = Bytes::from_static(b"fail");
    assert!(
        cla_corrupt
            .forward(
                None,
                &engine_id_to_cla_address(EngineId(2)),
                &bid,
                4,
                &mut s
            )
            .await
            .is_err(),
        "forward must fail closed when driver refused startup"
    );

    // 2. Mid-run block reservation failure -> Forward refuses transmission (fail-closed)
    let live_dir = TempDir::new("midrun_reserve");
    let peer_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let (disp_tx2, _disp_rx2) = mpsc::channel(4);
    let (outc_tx2, _outc_rx2) = mpsc::channel(4);
    let sink2 = Box::new(MockSink {
        dispatches: disp_tx2,
        outcomes: outc_tx2,
    });
    let cla_live = LtpCla::new(Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse()?,
        },
        session_state_dir: Some(live_dir.0.clone()),
        session_block_size: 1, // Exhausts reserved block after 1 bundle
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(peer_sock.local_addr()?),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    });
    cla_live.on_register(sink2, &[], None).await;

    // Bundle 1 consumes the single pre-reserved session ID (succeeds)
    let b1 = create_test_bundle_id("aud09-ok");
    let mut s1 = Bytes::from_static(b"OK1");
    assert!(matches!(
        cla_live
            .forward(
                None,
                &engine_id_to_cla_address(EngineId(2)),
                &b1,
                3,
                &mut s1
            )
            .await?,
        ForwardBundleResult::Accepted
    ));

    // Destroy the state directory and replace it with a regular file so the next atomic
    // block reservation fails on disk.
    std::fs::remove_dir_all(&live_dir.0)?;
    std::fs::write(&live_dir.0, b"blocker")?;

    // Bundle 2 requires reserving the next block -> MUST fail closed with an error!
    let b2 = create_test_bundle_id("aud09-fail");
    let mut s2 = Bytes::from_static(b"FAIL2");
    let forward_res = cla_live
        .forward(
            None,
            &engine_id_to_cla_address(EngineId(2)),
            &b2,
            5,
            &mut s2,
        )
        .await;
    assert!(
        forward_res.is_err(),
        "forward must refuse transmission when persistent session block reservation fails"
    );
    let snap = cla_live.telemetry_snapshot().await;
    assert!(
        snap.last_error
            .as_deref()
            .is_some_and(|e| e.contains("persistence")),
        "telemetry last_error must record persistence failure, got {:?}",
        snap.last_error
    );

    cla_live.unregister().await;
    let _ = std::fs::remove_file(&live_dir.0);
    Ok(())
}

/// AUD-10: `LtpDriverSnapshot::rtx_count` increments when the LTP engine retransmits segments.
#[tokio::test]
async fn test_aud10_driver_snapshot_rtx_count_increments_on_retransmission()
-> Result<(), Box<dyn std::error::Error>> {
    let peer_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let (disp_tx, _disp_rx) = mpsc::channel(4);
    let (outc_tx, mut outc_rx) = mpsc::channel(4);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse()?,
        },
        max_segment_payload_len: 1024,
        rtt: Duration::from_millis(30),
        ack_margin: Duration::from_millis(10),
        checkpoint_rtx_limit: 5,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(peer_sock.local_addr()?),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;
    let local_addr = cla.local_addr().await?;

    assert_eq!(cla.telemetry_snapshot().await.rtx_count, 0);

    let bid = create_test_bundle_id("aud10-rtx");
    let mut s = Bytes::from_static(b"RTX-TEST");
    assert!(matches!(
        cla.forward(
            None,
            &engine_id_to_cla_address(EngineId(2)),
            &bid,
            8,
            &mut s
        )
        .await?,
        ForwardBundleResult::Accepted
    ));

    // Receive and DROP the initial CP so the sender timer expires and retransmits
    let mut buf = [0u8; 1024];
    let (_n1, _) =
        tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut buf)).await??;

    // Receive retransmitted CP and acknowledge it with RS
    let (n2, _) =
        tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut buf)).await??;
    let (cp_seg, _) = LtpSegment::parse(&buf[..n2])?;
    let cp_serial = match cp_seg.body {
        SegmentBody::Data(ds) => ds.kind.checkpoint().ok_or("expected CP")?.serial.get(),
        _ => return Err("expected DataSegment".into()),
    };

    let rs = LtpSegment {
        session: cp_seg.session,
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Report(ReportSegment {
            report_serial: NonZeroU64::MIN,
            checkpoint_serial: cp_serial,
            upper_bound: 8,
            lower_bound: 0,
            claims: vec![ReceptionClaim {
                offset: 0,
                length: 8,
            }],
        }),
    }
    .encode_to_vec();
    peer_sock.send_to(&rs, local_addr).await?;

    let (_, outcome) = tokio::time::timeout(Duration::from_secs(2), outc_rx.recv())
        .await?
        .ok_or("outcome closed")?;
    assert_eq!(outcome, TransferOutcome::Completed);

    let snap = cla.telemetry_snapshot().await;
    assert!(
        snap.rtx_count >= 1,
        "LtpDriverSnapshot::rtx_count must reflect retransmissions (got {})",
        snap.rtx_count
    );

    cla.unregister().await;
    Ok(())
}

/// AUD-10 / H1: Multi-chunk oversized KISS frames split across TCP reads MUST discard the
/// entire remainder through the closing FEND so an attacker cannot smuggle the tail as a new frame.
#[tokio::test]
async fn test_aud10_oversized_split_kiss_frame_blocks_tail_smuggling()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;

    let (disp_tx, mut disp_rx) = mpsc::channel(16);
    let (outc_tx, _outc_rx) = mpsc::channel(16);
    let sink = Box::new(MockSink {
        dispatches: disp_tx,
        outcomes: outc_tx,
    });

    // Small max_block_size -> max_kiss_frame_size is clamped to 4096 bytes
    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::kiss_tcp(server_addr, 0),
        max_block_size: 1024,
        max_segment_payload_len: 512,
        peers: vec![PeerEntry {
            engine_id: EngineId(2),
            address: Some(server_addr),
            node_id: None,
            ..Default::default()
        }],
        ..Default::default()
    };
    let cla = LtpCla::new(cfg);
    cla.on_register(sink, &[], None).await;

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;

    // Write #1: start of oversized frame (> 4096 bytes) WITHOUT closing FEND
    let mut chunk1 = Vec::with_capacity(4200);
    chunk1.push(hardy_ltp::kiss::FEND);
    chunk1.push(0x00); // KISS Port 0 Data
    chunk1.extend_from_slice(&vec![0x41u8; 4150]);
    stream.write_all(&chunk1).await?;
    stream.flush().await?;

    // Give driver time to read chunk1 and hit FrameTooLarge without a closing FEND
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Write #2: tail of the oversized frame crafted to look like `[0x00, <valid GreenEob>, FEND]`
    // followed immediately by a genuinely separate valid KISS frame!
    let smuggled_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 666,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: b"SMUGGLED-TAIL",
        }),
    }
    .encode_to_vec();
    let mut chunk2 = Vec::new();
    // Tail of the oversized frame (NO leading FEND): must be discarded through its closing FEND!
    chunk2.push(0x00);
    hardy_ltp::kiss::escape(&smuggled_seg, &mut chunk2);
    chunk2.push(hardy_ltp::kiss::FEND);

    // Legitimate next frame after the closing FEND
    let legit_seg = LtpSegment {
        session: SessionId {
            originator: EngineId(2),
            number: 777,
        },
        header_ext: Vec::new(),
        trailer_ext: Vec::new(),
        body: SegmentBody::Data(DataSegment {
            client_service: 1,
            offset: 0,
            kind: DataSegKind::GreenEob,
            data: b"LEGIT-NEXT-FRAME",
        }),
    }
    .encode_to_vec();
    encode_frame(0, KissCommand::Data, &legit_seg, &mut chunk2);

    stream.write_all(&chunk2).await?;
    stream.flush().await?;

    // Driver MUST skip SMUGGLED-TAIL completely and deliver ONLY LEGIT-NEXT-FRAME
    let (_, _, received) = tokio::time::timeout(Duration::from_secs(2), disp_rx.recv())
        .await?
        .ok_or("dispatch closed")?;
    assert_eq!(
        received.as_ref(),
        b"LEGIT-NEXT-FRAME",
        "oversized KISS frame tail must never be smuggled as a valid frame"
    );

    cla.unregister().await;
    Ok(())
}
