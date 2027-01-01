use std::{net::SocketAddr, sync::Arc};

use dtnpm_cla_ltp_kiss::{Config, LtpCla, TransportMode};
use hardy_bpa::{
    async_trait,
    cla::{Acceptance, Cla, ClaAddress, Result as ClaResult, Segment, Sink, TransferOutcome},
    stream::Receiver,
};
use hardy_bpv7::{bundle::Id, eid::NodeId};
use hardy_ltp::{
    engine::{Engine, EngineConfig},
    types::EngineId,
};

/// Tight resource bounds exercised by the CLA fuzz targets.
pub const FUZZ_MAX_BLOCK_SIZE: u64 = 256;
pub const FUZZ_MAX_TOTAL_RED_BYTES: usize = 512;
pub const FUZZ_MAX_RECV_SESSIONS: usize = 4;
pub const FUZZ_MAX_OUTBOUND_SEGMENTS: usize = 16;
pub const FUZZ_MAX_REPORT_SERIALS_SEEN: usize = 8;
pub const FUZZ_MAX_GREEN_REASSEMBLIES: usize = 4;
pub const FUZZ_MAX_GREEN_BUNDLE_SIZE: usize = 256;
pub const FUZZ_MAX_TOTAL_GREEN_BYTES: usize = 512;
pub const FUZZ_MAX_DYNAMIC_UDP_PEERS: usize = 4;
pub const FUZZ_MAX_UDP_PEER_MAP_ENTRIES: usize = 8;

/// A mock CLA Sink that accepts dispatches and reports.
pub struct MockSink;

#[async_trait]
impl Sink for MockSink {
    async fn unregister(&self) {}

    async fn dispatch(
        &self,
        _peer_node: Option<&NodeId>,
        _peer_addr: Option<&ClaAddress>,
        _stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<Acceptance> {
        Ok(Acceptance::Accepted)
    }

    async fn add_peer(&self, _addr: ClaAddress, _nodes: &[NodeId]) -> ClaResult<bool> {
        Ok(true)
    }

    async fn remove_peer(&self, _addr: &ClaAddress) -> ClaResult<bool> {
        Ok(true)
    }

    async fn transfer_outcome(&self, _bundle_id: &Id, _outcome: TransferOutcome) -> ClaResult<()> {
        Ok(())
    }
}

/// Builds an [`EngineConfig`] with small deterministic bounds suitable for invariant fuzzing.
#[must_use]
pub fn fuzz_engine_config() -> EngineConfig {
    EngineConfig {
        engine_id: EngineId(1),
        max_segment_payload_len: 64,
        max_block_size: FUZZ_MAX_BLOCK_SIZE,
        max_total_red_bytes: FUZZ_MAX_TOTAL_RED_BYTES,
        max_recv_sessions: FUZZ_MAX_RECV_SESSIONS,
        max_outbound_segments: FUZZ_MAX_OUTBOUND_SEGMENTS,
        max_report_serials_seen: FUZZ_MAX_REPORT_SERIALS_SEEN,
        checkpoint_rtx_limit: 3,
        report_rtx_limit: 3,
        cancel_rtx_limit: 3,
        ..EngineConfig::default()
    }
}

/// Verifies all resource-bound and accounting invariants on an [`Engine`].
pub fn assert_engine_invariants(engine: &Engine) {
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
        "total_red_bytes ({}) diverged from sum_recv_red_bytes ({})",
        engine.total_red_bytes(),
        engine.sum_recv_red_bytes()
    );
    if engine.active_recv_sessions() == 0 {
        assert_eq!(
            engine.total_red_bytes(),
            0,
            "total_red_bytes must be zero when active_recv_sessions is zero"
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
}

/// Spawns an LTP CLA listener on an ephemeral UDP port with tight fuzzing resource caps.
pub async fn setup_udp_cla() -> (Arc<LtpCla>, SocketAddr) {
    let cfg = Config {
        engine_id: EngineId(1),
        transport: TransportMode::Udp {
            bind_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        },
        max_segment_payload_len: 64,
        max_block_size: FUZZ_MAX_BLOCK_SIZE,
        max_total_red_bytes: FUZZ_MAX_TOTAL_RED_BYTES,
        max_recv_sessions: FUZZ_MAX_RECV_SESSIONS,
        max_report_serials_seen: FUZZ_MAX_REPORT_SERIALS_SEEN,
        max_outbound_segments: FUZZ_MAX_OUTBOUND_SEGMENTS,
        max_green_reassemblies: FUZZ_MAX_GREEN_REASSEMBLIES,
        max_green_bundle_size: FUZZ_MAX_GREEN_BUNDLE_SIZE,
        max_total_green_bytes: FUZZ_MAX_TOTAL_GREEN_BYTES,
        max_dynamic_udp_peers: FUZZ_MAX_DYNAMIC_UDP_PEERS,
        max_udp_peer_map_entries: FUZZ_MAX_UDP_PEER_MAP_ENTRIES,
        ..Default::default()
    };
    let cla = Arc::new(LtpCla::new(cfg).with_allow_unauthenticated_udp(true));
    let sink = Box::new(MockSink);
    cla.on_register(sink, &[], None).await;
    let addr = cla.local_addr().await.expect("local_addr");
    (cla, addr)
}
