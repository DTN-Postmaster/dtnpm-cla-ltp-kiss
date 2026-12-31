//! Background runtime driver coordinating the LTP sans-I/O Engine with network I/O.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, error, info, trace, warn};

use dtnpm_core::bounded::BoundedVecDeque;
use dtnpm_core::pacing::LeakyBucket;
use hardy_async::TaskPool;
use hardy_bpa::cla::{Acceptance, ClaAddress, ForwardBundleResult, Sink, TransferOutcome};
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;
use hardy_ltp::engine::{Engine, EngineConfig, Notice};
use hardy_ltp::kiss::{Command, decode_frame, encode_frame};
use hardy_ltp::segment::{Extension, Segment};
use hardy_ltp::types::{EngineId, SessionId};

use crate::cla::engine_id_to_cla_address;
use crate::config::{Config, TransportMode};
use crate::error::{Error, Result};
use crate::session_store::SessionCounterStore;

/// Live telemetry snapshot exposed by the LTP driver.
#[derive(Debug, Clone, Default)]
pub struct LtpDriverSnapshot {
    pub transport_connected: bool,
    pub last_error: Option<String>,
    pub active_tx_sessions: usize,
    pub active_rx_sessions: usize,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub rtx_count: u64,
    pub turnaround: Option<dtnpm_core::cla_supervisor::LtpTurnaroundDto>,
    pub kiss_hw: dtnpm_core::kiss_hw::KissHardwareState,
    pub ptt_tx: bool,
    pub updated_at_ms: u64,
}

/// Commands sent to the driver actor from the CLA interface.
pub enum DriverCommand {
    /// Initiate block transmission for a forwarded bundle.
    Forward {
        bundle_id: Id,
        destination_engine: EngineId,
        data: Bytes,
        red_len: u64,
        reply_tx: oneshot::Sender<Result<ForwardBundleResult>>,
    },
    /// Register a mapping between a remote Engine ID, its network address, and BPA NodeId.
    RegisterPeer {
        engine_id: EngineId,
        addr: SocketAddr,
        node_id: Option<NodeId>,
    },
    /// Unregister a remote peer and remove its routing associations.
    UnregisterPeer { engine_id: EngineId },
    /// Configure or dynamically update the RTT and ACK margin for a remote peer engine.
    SetPeerTiming {
        engine_id: EngineId,
        rtt: Duration,
        ack_margin: Duration,
    },
    /// Send a KISS `SetHardware (0x06)` or timing command.
    ApplyKissHardware {
        req: dtnpm_core::kiss_hw::KissHardwareRequest,
        reply_tx: oneshot::Sender<std::result::Result<(), String>>,
    },
    /// Abort active TX sessions immediately.
    AbortActiveSessions { reply_tx: oneshot::Sender<()> },
    /// Pause the driver (`PAUSED_BY_USER`): abort active sessions, reject inbound/outbound, reset backoff.
    Pause { reply_tx: oneshot::Sender<()> },
    /// Resume the driver from `PAUSED_BY_USER`.
    Resume { reply_tx: oneshot::Sender<()> },
    /// Gracefully shutdown the driver task.
    Shutdown,
}

#[derive(Debug)]
struct GreenReassembly {
    _source: EngineId,
    chunks: BTreeMap<usize, Vec<u8>>,
    stored_bytes: usize,
    total_len: Option<usize>,
    last_update: Instant,
}

impl GreenReassembly {
    fn new(source: EngineId, now: Instant) -> Self {
        Self {
            _source: source,
            chunks: BTreeMap::new(),
            stored_bytes: 0,
            total_len: None,
            last_update: now,
        }
    }

    fn max_end_offset(&self) -> usize {
        self.chunks
            .last_key_value()
            .map_or(0, |(&k, v)| k.saturating_add(v.len()))
    }

    /// Inserts a green slice, coalescing overlapping/adjacent chunks and enforcing global budget.
    ///
    /// Returns `Ok(())` on success or `Err(())` if global buffer cap would be exceeded.
    fn insert(
        &mut self,
        offset: usize,
        data: &[u8],
        now: Instant,
        total_green_bytes: &mut usize,
        max_total_green_bytes: usize,
    ) -> std::result::Result<(), ()> {
        self.last_update = now;
        if data.is_empty() {
            return Ok(());
        }
        let end_offset = offset.checked_add(data.len()).ok_or(())?;

        // Fast path: incoming slice is already completely covered by an existing chunk
        if let Some((&prev_k, prev_v)) = self.chunks.range(..=offset).next_back()
            && prev_k.saturating_add(prev_v.len()) >= end_offset
        {
            return Ok(());
        }

        let mut merged_start = offset;
        let mut merged_end = end_offset;
        let mut overlapping_keys = Vec::new();
        let mut existing_bytes = 0usize;

        if let Some((&prev_k, prev_v)) = self.chunks.range(..offset).next_back() {
            let prev_end = prev_k.saturating_add(prev_v.len());
            if prev_end >= offset {
                merged_start = merged_start.min(prev_k);
                merged_end = merged_end.max(prev_end);
                overlapping_keys.push(prev_k);
                existing_bytes = existing_bytes.saturating_add(prev_v.len());
            }
        }

        for (&k, v) in self.chunks.range(offset..=end_offset) {
            let v_end = k.saturating_add(v.len());
            merged_end = merged_end.max(v_end);
            overlapping_keys.push(k);
            existing_bytes = existing_bytes.saturating_add(v.len());
        }

        let merged_len = merged_end.checked_sub(merged_start).ok_or(())?;
        let net_added = merged_len.saturating_sub(existing_bytes);
        if total_green_bytes.saturating_add(net_added) > max_total_green_bytes {
            return Err(());
        }

        let new_chunk = if overlapping_keys.is_empty() {
            data.to_vec()
        } else {
            let mut buf = vec![0u8; merged_len];
            for key in overlapping_keys {
                if let Some(old) = self.chunks.remove(&key) {
                    self.stored_bytes = self.stored_bytes.saturating_sub(old.len());
                    *total_green_bytes = total_green_bytes.saturating_sub(old.len());
                    let rel = key - merged_start;
                    buf[rel..rel + old.len()].copy_from_slice(&old);
                }
            }
            let rel_new = offset - merged_start;
            buf[rel_new..rel_new + data.len()].copy_from_slice(data);
            buf
        };

        self.stored_bytes = self.stored_bytes.saturating_add(new_chunk.len());
        *total_green_bytes = total_green_bytes.saturating_add(new_chunk.len());
        self.chunks.insert(merged_start, new_chunk);
        Ok(())
    }

    /// Returns true when `0..total_len` is completely and contiguously covered.
    fn is_complete(&self) -> bool {
        let Some(total) = self.total_len else {
            return false;
        };
        if total == 0 {
            return true;
        }
        let mut cursor = 0usize;
        for (&start, chunk) in &self.chunks {
            if start > cursor {
                return false;
            }
            let end = start.saturating_add(chunk.len());
            if end > cursor {
                cursor = end;
            }
            if cursor >= total {
                return cursor == total;
            }
        }
        cursor == total
    }

    fn take_complete(&mut self, total_green_bytes: &mut usize) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let total = self.total_len?;
        let drained = std::mem::take(&mut self.chunks);
        *total_green_bytes = total_green_bytes.saturating_sub(self.stored_bytes);
        self.stored_bytes = 0;

        if total == 0 {
            return Some(Vec::new());
        }
        if drained.len() == 1
            && let Some((start, buf)) = drained.into_iter().next()
            && start == 0
            && buf.len() == total
        {
            return Some(buf);
        }

        // Fallback linear copy (unreachable while coalesced, preserves general chunk invariant)
        None
    }
}

/// The background task running the LTP engine.
pub struct Driver {
    config: Config,
    allow_unauthenticated_udp: bool,
    allow_unidentified_rf: bool,
    engine: Engine,
    session_store: SessionCounterStore,
    sink: Arc<dyn Sink>,
    tasks: Arc<TaskPool>,
    cmd_rx: mpsc::Receiver<DriverCommand>,
    abort_notify: Arc<tokio::sync::Notify>,
    telemetry_tx: watch::Sender<LtpDriverSnapshot>,
    start_time: Instant,
    static_peers: HashMap<EngineId, SocketAddr>,
    allow_ip_migration_peers: HashSet<EngineId>,
    dynamic_peers: BoundedVecDeque<EngineId>,
    engine_to_addr: HashMap<EngineId, SocketAddr>,
    addr_to_engine: HashMap<SocketAddr, EngineId>,
    engine_to_node: HashMap<EngineId, NodeId>,
    pending_transfers: HashMap<SessionId, Id>,
    green_reassemblies: HashMap<SessionId, GreenReassembly>,
    total_green_bytes: usize,
    paused: bool,
}

/// Minimum frame length required by standard packet radio TNCs (e.g. Direwolf).
/// Ensures an LTP segment is padded to at least `min_frame_len` bytes using an
/// RFC 5326 trailer extension so that it is accepted by packet radio TNCs (such as Direwolf).
/// If `min_frame_len` is 0 or if the segment is already long enough, no padding is applied.
#[must_use]
pub fn pad_segment_for_tnc(bytes: &[u8], min_frame_len: usize) -> std::borrow::Cow<'_, [u8]> {
    if min_frame_len == 0 || bytes.len() >= min_frame_len {
        return std::borrow::Cow::Borrowed(bytes);
    }

    if let Ok((mut seg, consumed)) = Segment::parse(bytes)
        && consumed == bytes.len()
        && seg.trailer_ext.len() < 15
    {
        let cur_len = bytes.len();
        let pad_len = min_frame_len.saturating_sub(cur_len + 2);
        let pad_zeros = vec![0u8; pad_len];
        seg.trailer_ext.push(Extension {
            tag: 0xFF,
            value: &pad_zeros,
        });
        let padded = seg.encode_to_vec();
        return std::borrow::Cow::Owned(padded);
    }

    std::borrow::Cow::Borrowed(bytes)
}

#[derive(Debug, Clone)]
pub(crate) struct KissPacingConfig {
    pub min_frame_len: usize,
    pub rate_limit_bytes_per_sec: Option<u64>,
    pub burst_capacity_bytes: usize,
    pub half_duplex: bool,
    pub turnaround_mode: crate::config::TurnaroundMode,
    pub turnaround_timeout: Duration,
    pub dwell_time: Duration,
}

fn is_checkpoint_segment(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|&first| matches!(first, 1..=3))
}

fn is_report_segment(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|&first| first == 8)
}

struct HalfDuplexPacer {
    enabled: bool,
    mode: crate::config::TurnaroundMode,
    turnaround_timeout: Duration,
    dwell_time: Duration,
    pause_deadline: Option<tokio::time::Instant>,
    awaiting_session: Option<SessionId>,
}

impl HalfDuplexPacer {
    fn new(config: &KissPacingConfig) -> Self {
        Self {
            enabled: config.half_duplex,
            mode: config.turnaround_mode,
            turnaround_timeout: config.turnaround_timeout,
            dwell_time: config.dwell_time,
            pause_deadline: None,
            awaiting_session: None,
        }
    }

    fn is_paused(&self, now: tokio::time::Instant) -> bool {
        self.enabled && self.pause_deadline.is_some_and(|dl| now < dl)
    }

    fn on_checkpoint_sent(&mut self, session: Option<SessionId>) {
        if !self.enabled {
            return;
        }
        let duration = match self.mode {
            crate::config::TurnaroundMode::WaitForReport => self.turnaround_timeout,
            crate::config::TurnaroundMode::FixedDwell => self.dwell_time,
        };
        self.pause_deadline = Some(tokio::time::Instant::now() + duration);
        self.awaiting_session = match self.mode {
            crate::config::TurnaroundMode::WaitForReport => session,
            crate::config::TurnaroundMode::FixedDwell => None,
        };
        debug!(
            "Half-duplex: Checkpoint emitted (session={session:?}), pausing transmission queue for {duration:?}"
        );
    }

    fn on_report_received(&mut self, session: Option<SessionId>) {
        if !self.enabled
            || self.mode != crate::config::TurnaroundMode::WaitForReport
            || self.pause_deadline.is_none()
        {
            return;
        }
        match (self.awaiting_session, session) {
            (Some(expected), Some(received)) if expected == received => {
                debug!(
                    "Half-duplex: Report Segment received for awaiting session {received}, unpausing transmission queue immediately"
                );
                self.clear_pause();
            }
            (expected, received) => {
                debug!(
                    "Half-duplex: ignoring Report Segment for session {received:?} (awaiting {expected:?}); keeping transmission queue paused"
                );
            }
        }
    }

    fn next_deadline(&self) -> Option<tokio::time::Instant> {
        if !self.enabled {
            None
        } else {
            self.pause_deadline
        }
    }

    fn clear_pause(&mut self) {
        self.pause_deadline = None;
        self.awaiting_session = None;
    }

    fn turnaround_dto(&self) -> Option<dtnpm_core::cla_supervisor::LtpTurnaroundDto> {
        let now = tokio::time::Instant::now();
        if !self.is_paused(now) {
            return None;
        }
        let (mode, total_dur) = match self.mode {
            crate::config::TurnaroundMode::WaitForReport => {
                ("wait-for-report", self.turnaround_timeout)
            }
            crate::config::TurnaroundMode::FixedDwell => ("fixed-dwell", self.dwell_time),
        };
        let elapsed_ms = self
            .pause_deadline
            .map(|dl| {
                total_dur
                    .saturating_sub(dl.saturating_duration_since(now))
                    .as_millis() as u64
            })
            .unwrap_or(0);
        Some(dtnpm_core::cla_supervisor::LtpTurnaroundDto {
            mode: mode.to_string(),
            waiting: true,
            elapsed_ms,
            timeout_ms: total_dur.as_millis() as u64,
        })
    }
}

impl Driver {
    /// Spawns the driver task based on configuration.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        config: Config,
        allow_unauthenticated_udp: bool,
        allow_unidentified_rf: bool,
        sink: Arc<dyn Sink>,
        cmd_rx: mpsc::Receiver<DriverCommand>,
        abort_notify: Arc<tokio::sync::Notify>,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
        tasks: Arc<TaskPool>,
        telemetry_tx: watch::Sender<LtpDriverSnapshot>,
        initial_paused: bool,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let start_time = Instant::now();
            let state_dir_owned = config.session_state_dir.clone();
            let open_engine_id = config.engine_id;
            let open_block_size = config.session_block_size;
            let open_initial = config.initial_session_number;
            let open_result = tokio::task::spawn_blocking(move || {
                SessionCounterStore::open(
                    state_dir_owned.as_deref(),
                    open_engine_id,
                    open_block_size,
                    open_initial,
                )
            })
            .await;
            let session_store = match open_result {
                Ok(Ok(store)) => store,
                Ok(Err(err)) => {
                    warn!(
                        "Failed to open persistent LTP session state for Engine {:?}: {err}; falling back to in-memory session counter",
                        config.engine_id
                    );
                    SessionCounterStore::in_memory(
                        config.initial_session_number.unwrap_or(1).max(1),
                        config.session_block_size,
                    )
                }
                Err(err) => {
                    warn!(
                        "Blocking task failed while opening LTP session state for Engine {:?}: {err}; falling back to in-memory session counter",
                        config.engine_id
                    );
                    SessionCounterStore::in_memory(
                        config.initial_session_number.unwrap_or(1).max(1),
                        config.session_block_size,
                    )
                }
            };
            let engine_cfg = EngineConfig {
                engine_id: config.engine_id,
                max_segment_payload_len: config.max_segment_payload_len,
                checkpoint_rtx_limit: config.checkpoint_rtx_limit,
                report_rtx_limit: config.report_rtx_limit,
                rtt_micros: u64::try_from(config.rtt.as_micros()).unwrap_or(u64::MAX),
                ack_margin_micros: u64::try_from(config.ack_margin.as_micros()).unwrap_or(u64::MAX),
                max_block_size: config.max_block_size,
                max_total_red_bytes: config.max_total_red_bytes,
                max_recv_sessions: config.max_recv_sessions,
                max_report_serials_seen: config.max_report_serials_seen,
                max_outbound_segments: config.max_outbound_segments,
                initial_session_number: session_store.initial_session_number(),
                allowed_client_services: Some(vec![1]),
                ..Default::default()
            };
            let mut engine = Engine::new(engine_cfg);
            let mut static_peers = HashMap::new();
            let mut allow_ip_migration_peers = HashSet::new();
            let default_kiss_addr = match &config.transport {
                TransportMode::KissTcp { server_addr, .. } => Some(*server_addr),
                TransportMode::Udp { .. } => None,
            };
            for peer in &config.peers {
                if peer.allow_ip_migration {
                    allow_ip_migration_peers.insert(peer.engine_id);
                }
                if let Some(addr) = peer.address.or(default_kiss_addr) {
                    static_peers.insert(peer.engine_id, addr);
                }
                if let (Some(rtt), Some(ack_margin)) = (peer.rtt, peer.ack_margin) {
                    let rtt_micros = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
                    let ack_margin_micros =
                        u64::try_from(ack_margin.as_micros()).unwrap_or(u64::MAX);
                    engine.set_peer_timing(peer.engine_id, rtt_micros, ack_margin_micros);
                }
            }

            let max_dynamic_udp_peers = config.max_dynamic_udp_peers;
            let mut driver = Self {
                config,
                allow_unauthenticated_udp,
                allow_unidentified_rf,
                engine,
                session_store,
                sink,
                tasks,
                cmd_rx,
                abort_notify,
                telemetry_tx,
                start_time,
                static_peers,
                allow_ip_migration_peers,
                dynamic_peers: BoundedVecDeque::new(max_dynamic_udp_peers),
                engine_to_addr: HashMap::new(),
                addr_to_engine: HashMap::new(),
                engine_to_node: HashMap::new(),
                pending_transfers: HashMap::new(),
                green_reassemblies: HashMap::new(),
                total_green_bytes: 0,
                paused: initial_paused,
            };

            if let Err(err) = driver.run(addr_tx).await {
                error!("LTP driver exited with error: {err}");
            }

            if let Err(err) = driver
                .session_store
                .flush_on_shutdown_async(driver.engine.next_session_number())
                .await
            {
                warn!(
                    "Failed to flush LTP session state on shutdown for Engine {:?}: {err}",
                    driver.config.engine_id
                );
            }

            // Clean shutdown: notify all remaining pending transfers with Failed outcome
            for (_session, bundle_id) in driver.pending_transfers.drain() {
                let _ = driver
                    .sink
                    .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                    .await;
            }
        })
    }

    fn remove_green_reassembly(&mut self, session: &SessionId) {
        if let Some(removed) = self.green_reassemblies.remove(session) {
            self.total_green_bytes = self.total_green_bytes.saturating_sub(removed.stored_bytes);
        }
    }

    fn prune_expired_green_reassemblies(&mut self, max_age: Duration) {
        let now = Instant::now();
        let mut removed_bytes = 0usize;
        self.green_reassemblies.retain(|_, r| {
            let keep = now.duration_since(r.last_update) < max_age;
            if !keep {
                removed_bytes = removed_bytes.saturating_add(r.stored_bytes);
            }
            keep
        });
        self.total_green_bytes = self.total_green_bytes.saturating_sub(removed_bytes);
    }

    /// Removes any tracking entries for `engine_id` from the bounded dynamic-peer queue while
    /// preserving the FIFO order of all other entries.
    fn remove_dynamic_peer_entry(&mut self, engine_id: EngineId) {
        let remaining: Vec<EngineId> = self
            .dynamic_peers
            .drain(..)
            .filter(|&id| id != engine_id)
            .collect();
        for id in remaining {
            let _ = self.dynamic_peers.push_back_or_drop(id);
        }
    }

    /// Removes a dynamic UDP peer from local routing maps and returns its BPA `ClaAddress`
    /// for route withdrawal. Static peers are never evicted.
    fn evict_dynamic_peer(&mut self, evicted_id: EngineId) -> Option<ClaAddress> {
        if self.static_peers.contains_key(&evicted_id) {
            return None;
        }
        if let Some(old_addr) = self.engine_to_addr.remove(&evicted_id)
            && self.addr_to_engine.get(&old_addr) == Some(&evicted_id)
        {
            self.addr_to_engine.remove(&old_addr);
        }
        Some(engine_id_to_cla_address(evicted_id))
    }

    /// Admits or refreshes a dynamic (non-static) UDP peer when unauthenticated UDP is enabled.
    ///
    /// Enforces both the global `engine_to_addr` table cap (sweeping only dynamic peers while
    /// preserving static peers) and the FIFO dynamic-peer cap (`config.max_dynamic_udp_peers`),
    /// withdrawing evicted peer routes from the BPA sink.
    fn record_dynamic_udp_peer(&mut self, peer_engine: EngineId, peer_addr: SocketAddr) {
        if self.static_peers.contains_key(&peer_engine) {
            return;
        }
        let max_peer_map_entries = self.config.max_udp_peer_map_entries.max(1);
        let is_new_peer = !self.engine_to_addr.contains_key(&peer_engine);
        let mut evicted_addrs = Vec::new();
        if is_new_peer {
            if self.engine_to_addr.len() >= max_peer_map_entries {
                while let Some(evicted_id) = self.dynamic_peers.pop_front() {
                    if let Some(cla_addr) = self.evict_dynamic_peer(evicted_id) {
                        evicted_addrs.push(cla_addr);
                    }
                }
                let stray_dynamic: Vec<EngineId> = self
                    .engine_to_addr
                    .keys()
                    .copied()
                    .filter(|id| !self.static_peers.contains_key(id))
                    .collect();
                for evicted_id in stray_dynamic {
                    if let Some(cla_addr) = self.evict_dynamic_peer(evicted_id) {
                        evicted_addrs.push(cla_addr);
                    }
                }
            }
            if let Some(evicted_id) = self.dynamic_peers.push_back_evicting_oldest(peer_engine)
                && let Some(cla_addr) = self.evict_dynamic_peer(evicted_id)
            {
                evicted_addrs.push(cla_addr);
            }
        }
        if self.addr_to_engine.len() >= max_peer_map_entries
            && !self.addr_to_engine.contains_key(&peer_addr)
        {
            self.addr_to_engine
                .retain(|_, id| self.static_peers.contains_key(id));
        }
        self.addr_to_engine.insert(peer_addr, peer_engine);
        self.engine_to_addr.insert(peer_engine, peer_addr);

        if !evicted_addrs.is_empty() {
            let sink = self.sink.clone();
            self.tasks.spawn(async move {
                for cla_addr in evicted_addrs {
                    let _ = sink.remove_peer(&cla_addr).await;
                }
            });
        }

        if is_new_peer {
            info!("discovered new dynamic LTP peer Engine {peer_engine:?} at {peer_addr}");
            let cla_addr = engine_id_to_cla_address(peer_engine);
            let sink = self.sink.clone();
            self.tasks.spawn(async move {
                let _ = sink.add_peer(cla_addr, &[]).await;
            });
        }
    }

    fn now_micros(&self) -> u64 {
        u64::try_from(self.start_time.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    async fn run(&mut self, addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>) -> Result<()> {
        match self.config.transport.clone() {
            TransportMode::Udp { bind_addr } => self.run_udp(bind_addr, addr_tx).await,
            TransportMode::KissTcp {
                server_addr,
                bind_addr,
                port,
                reconnect_initial_delay,
                reconnect_max_delay,
                min_frame_len,
                rate_limit_bytes_per_sec,
                burst_capacity_bytes,
                half_duplex,
                turnaround_mode,
                turnaround_timeout,
                dwell_time,
                hardware_profile,
            } => {
                let pacing = KissPacingConfig {
                    min_frame_len,
                    rate_limit_bytes_per_sec,
                    burst_capacity_bytes,
                    half_duplex,
                    turnaround_mode,
                    turnaround_timeout,
                    dwell_time,
                };
                self.run_kiss_tcp(
                    server_addr,
                    bind_addr,
                    port,
                    reconnect_initial_delay,
                    reconnect_max_delay,
                    pacing,
                    hardware_profile,
                    addr_tx,
                )
                .await
            }
        }
    }

    async fn run_udp(
        &mut self,
        bind_addr: SocketAddr,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
    ) -> Result<()> {
        let mut addr_sender = Some(addr_tx);
        let cancel = self.tasks.cancel_token().clone();
        while self.paused {
            if let Some(tx) = addr_sender.take() {
                let _ = tx.send(Ok(bind_addr));
            }
            tokio::select! {
                _ = cancel.cancelled() => {
                    debug!("LTP UDP driver cancelled while paused");
                    return Ok(());
                }
                cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return Ok(()); };
                    if !self.handle_command(cmd).await? {
                        return Ok(());
                    }
                }
            }
        }

        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                if let Some(tx) = addr_sender.take() {
                    let _ = tx.send(Err(e));
                }
                return Ok(());
            }
        };
        let local_addr = match socket.local_addr() {
            Ok(a) => a,
            Err(e) => {
                if let Some(tx) = addr_sender.take() {
                    let _ = tx.send(Err(e));
                }
                return Ok(());
            }
        };
        if let Some(tx) = addr_sender.take() {
            let _ = tx.send(Ok(local_addr));
        }
        {
            let mut st = self.telemetry_tx.borrow().clone();
            st.transport_connected = true;
            st.last_error = None;
            st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
            let _ = self.telemetry_tx.send(st);
        }
        info!("LTP UDP transport listening on {local_addr}");

        let mut rx_buf = vec![0u8; 65536];

        loop {
            let now = self.now_micros();
            let next_timer = self.engine.next_timer_deadline();

            // Calculate duration to next deadline
            let timer_future = async {
                match next_timer {
                    Some(deadline) if deadline > now => {
                        tokio::time::sleep(Duration::from_micros(deadline - now)).await;
                    }
                    Some(_) => {
                        // Expired or due immediately
                    }
                    None => {
                        // Indefinite sleep until interrupted by other events
                        std::future::pending::<()>().await;
                    }
                }
            };

            tokio::select! {
                _ = cancel.cancelled() => {
                    debug!("LTP UDP driver loop cancelled");
                    break;
                }
                // 1. Ingress UDP packet
                recv_res = socket.recv_from(&mut rx_buf) => {
                    let (len, peer_addr) = match recv_res {
                        Ok(res) => res,
                        Err(err) => {
                            warn!("LTP UDP recv_from error (transient): {err}");
                            continue;
                        }
                    };

                    if self.paused {
                        trace!("LTP driver paused; dropping inbound UDP datagram from {peer_addr}");
                        continue;
                    }

                    if len == 4 && rx_buf[..4] == [0, 0, 0, 0] {
                        // RFC 7122 §3.3 & §3.4: 4-octet keep-alive packet MUST be discarded
                        trace!("discarding 4-octet keep-alive datagram from {peer_addr}");
                        continue;
                    }

                    let now = self.now_micros();

                    // Always peek the LTP session header first so a cached socket address cannot
                    // spoof a different peer's EngineId in Engine::handle_incoming_segment.
                    let Ok(session) = Segment::peek_session(&rx_buf[..len]) else {
                        trace!("discarding malformed UDP datagram from {peer_addr}");
                        continue;
                    };

                    let peer_engine = if session.originator != self.config.engine_id {
                        session.originator
                    } else if let Some(peer) = self.engine.peer_for_session(&session) {
                        peer
                    } else if let Some(&cached) = self.addr_to_engine.get(&peer_addr) {
                        cached
                    } else if let (1, Some(&only_peer)) =
                        (self.engine_to_addr.len(), self.engine_to_addr.keys().next())
                    {
                        only_peer
                    } else {
                        warn!("received packet from unregistered UDP peer {peer_addr}");
                        continue;
                    };

                    let is_static_peer = if let Some(&static_addr) =
                        self.static_peers.get(&peer_engine)
                    {
                        let allow_migration = self.allow_unauthenticated_udp
                            || self.allow_ip_migration_peers.contains(&peer_engine);
                        if static_addr.ip() != peer_addr.ip() && !allow_migration {
                            warn!(
                                "rejecting UDP segment for static Engine {:?} from mismatched IP {} (expected {})",
                                peer_engine,
                                peer_addr.ip(),
                                static_addr.ip()
                            );
                            continue;
                        }
                        true
                    } else if !self.allow_unauthenticated_udp {
                        warn!(
                            "rejecting UDP segment from unauthenticated dynamic Engine {:?} at {} (enable --allow-unauthenticated-udp to permit)",
                            peer_engine, peer_addr
                        );
                        continue;
                    } else {
                        false
                    };

                    if let Err(err) =
                        self.engine
                            .handle_incoming_segment(peer_engine, &rx_buf[..len], now)
                    {
                        trace!("failed to parse LTP segment from {peer_addr}: {err}");
                        continue;
                    }

                    if is_static_peer {
                        let max_peer_map_entries = self.config.max_udp_peer_map_entries.max(1);
                        if self.addr_to_engine.len() >= max_peer_map_entries
                            && !self.addr_to_engine.contains_key(&peer_addr)
                        {
                            self.addr_to_engine
                                .retain(|_, id| self.static_peers.contains_key(id));
                        }
                        self.addr_to_engine.insert(peer_addr, peer_engine);
                        self.engine_to_addr.insert(peer_engine, peer_addr);
                    } else {
                        self.record_dynamic_udp_peer(peer_engine, peer_addr);
                    }
                }

                // 2. Timer expiration
                _ = timer_future => {
                    if !self.paused {
                        let now = self.now_micros();
                        self.engine.handle_timer_tick(now);
                    }
                }

                // 3. Command from CLA
                cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        break;
                    };
                    if !self.handle_command(cmd).await? {
                        break;
                    }
                }
            }

            // Drain outputs and notices after any event
            if !self.paused {
                self.drain_outputs_udp(&socket).await?;
            }
            self.drain_notices().await?;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_kiss_tcp(
        &mut self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        port: u8,
        reconnect_initial_delay: Duration,
        reconnect_max_delay: Duration,
        pacing: KissPacingConfig,
        hardware_profile: dtnpm_core::kiss_hw::KissHardwareProfile,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
    ) -> Result<()> {
        // Signal server address immediately so on_register does not block
        let _ = addr_tx.send(Ok(server_addr));

        let mut backoff = dtnpm_core::backoff::ExponentialBackoff::new(
            dtnpm_core::backoff::BackoffConfig::with_bounds(
                reconnect_initial_delay,
                reconnect_max_delay,
                None,
            ),
        );
        let connect_timeout = Duration::from_secs(5);
        const MAX_KISS_ACCUMULATOR: usize = 2 * 1024 * 1024; // 2 MiB
        let cancel = self.tasks.cancel_token().clone();

        'reconnect_loop: loop {
            while self.paused {
                tokio::select! {
                    _ = cancel.cancelled() => break 'reconnect_loop,
                    cmd = self.cmd_rx.recv() => {
                        let Some(cmd) = cmd else {
                            break 'reconnect_loop;
                        };
                        if matches!(cmd, DriverCommand::Pause { .. } | DriverCommand::Resume { .. }) {
                            backoff.reset();
                        }
                        if !self.handle_command(cmd).await? {
                            break 'reconnect_loop;
                        }
                    }
                }
            }
            info!("connecting LTP CLA to KISS TCP server at {server_addr}");
            let connect_fut = async {
                if let Some(baddr) = bind_addr {
                    let socket = if baddr.is_ipv4() {
                        TcpSocket::new_v4()?
                    } else {
                        TcpSocket::new_v6()?
                    };
                    socket.bind(baddr)?;
                    socket.connect(server_addr).await
                } else {
                    TcpStream::connect(server_addr).await
                }
            };

            let connect_res = tokio::time::timeout(connect_timeout, connect_fut).await;

            match connect_res {
                Ok(Ok(stream)) => {
                    info!("connected to KISS TCP server at {server_addr}");
                    // Reset backoff delay on successful connection
                    backoff.reset();
                    {
                        let mut st = self.telemetry_tx.borrow().clone();
                        st.transport_connected = true;
                        st.last_error = None;
                        st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
                        let _ = self.telemetry_tx.send(st);
                    }

                    // Disable Nagle's algorithm for timely transmission of small frames (ACKs/checkpoints)
                    let _ = stream.set_nodelay(true);

                    let (mut reader, mut writer) = stream.into_split();
                    let mut raw_rx_buf = vec![0u8; 4096];
                    let mut kiss_accumulator = Vec::with_capacity(8192);

                    let mut leaky_bucket = pacing
                        .rate_limit_bytes_per_sec
                        .map(|rate| LeakyBucket::new(rate, pacing.burst_capacity_bytes));
                    let mut pacer = HalfDuplexPacer::new(&pacing);

                    // Drain any output segments queued while disconnected obeying pacing and shaper
                    let mut write_err = false;
                    if !pacer.is_paused(tokio::time::Instant::now()) {
                        while let Some((_peer, bytes)) = self.engine.poll_output() {
                            let is_cp = is_checkpoint_segment(&bytes);
                            let payload = pad_segment_for_tnc(&bytes, pacing.min_frame_len);
                            let mut frame = Vec::new();
                            encode_frame(port, Command::Data, &payload, &mut frame);

                            if let Some(ref mut shaper) = leaky_bucket {
                                let aborted = tokio::select! {
                                    _ = shaper.acquire(frame.len()) => false,
                                    _ = self.abort_notify.notified() => true,
                                };
                                if aborted {
                                    pacer.clear_pause();
                                    write_err = true;
                                    break;
                                }
                            }

                            if let Err(e) = writer.write_all(&frame).await {
                                warn!("KISS TCP initial write error to {server_addr}: {e}");
                                write_err = true;
                                break;
                            }

                            if is_cp {
                                pacer.on_checkpoint_sent(Segment::peek_session(&bytes).ok());
                                break;
                            }
                        }
                    }

                    if !write_err {
                        let disconnect_reason = 'connected_loop: loop {
                            let now = self.now_micros();
                            let next_timer = self.engine.next_timer_deadline();

                            let timer_future = async {
                                match next_timer {
                                    Some(deadline) if deadline > now => {
                                        tokio::time::sleep(Duration::from_micros(deadline - now))
                                            .await;
                                    }
                                    Some(_) => {}
                                    None => {
                                        std::future::pending::<()>().await;
                                    }
                                }
                            };

                            let pacer_deadline = pacer.next_deadline();
                            let pacer_future = async {
                                match pacer_deadline {
                                    Some(dl) => tokio::time::sleep_until(dl).await,
                                    None => std::future::pending::<()>().await,
                                }
                            };

                            tokio::select! {
                                _ = cancel.cancelled() => {
                                    debug!("LTP KISS TCP connected loop cancelled");
                                    break "driver cancelled";
                                }
                                _ = pacer_future => {
                                    debug!("Half-duplex: pacer turnaround deadline elapsed, unpausing");
                                    pacer.clear_pause();
                                }
                                read_res = reader.read(&mut raw_rx_buf) => {
                                    match read_res {
                                        Ok(0) => {
                                            warn!("KISS TCP server at {server_addr} closed connection (EOF)");
                                            let mut st = self.telemetry_tx.borrow().clone();
                                            st.transport_connected = false;
                                            st.ptt_tx = false;
                                            st.turnaround = None;
                                            st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
                                            let _ = self.telemetry_tx.send(st);
                                            break "server closed connection (EOF)";
                                        }
                                        Ok(n) => {
                                            if kiss_accumulator.len() + n > MAX_KISS_ACCUMULATOR {
                                                warn!(
                                                    "KISS accumulator exceeded {MAX_KISS_ACCUMULATOR} bytes, dropping corrupt buffer"
                                                );
                                                kiss_accumulator.clear();
                                            }
                                            kiss_accumulator.extend_from_slice(&raw_rx_buf[..n]);

                                            // Extract all complete KISS frames with linear O(N) cursor traversal
                                            let mut offset = 0;
                                            while offset < kiss_accumulator.len() {
                                                match decode_frame(&kiss_accumulator[offset..]) {
                                                    Ok(Some((frame, consumed))) => {
                                                        offset += consumed;
                                                        if frame.port != port {
                                                            continue;
                                                        }
                                                        if frame.command == Command::Data {
                                                            let peeked_session =
                                                                Segment::peek_session(&frame.payload)
                                                                    .ok();
                                                            let now = self.now_micros();
                                                            // Dynamic peer identification on KISS frames (supports shared TNC / multi-station)
                                                            let peer_engine = if let Some(session) =
                                                                peeked_session
                                                            {
                                                                if session.originator != self.config.engine_id {
                                                                    session.originator
                                                                } else if let Some(peer) = self.engine.peer_for_session(&session) {
                                                                    peer
                                                                } else {
                                                                    self.engine_to_addr.keys().copied().next().unwrap_or(EngineId(2))
                                                                }
                                                            } else {
                                                                self.engine_to_addr.keys().copied().next().unwrap_or(EngineId(2))
                                                            };
                                                            if !self.allow_unidentified_rf
                                                                && !self
                                                                    .static_peers
                                                                    .contains_key(&peer_engine)
                                                            {
                                                                warn!(
                                                                    "rejecting KISS-TCP LTP segment from unconfigured Engine {:?} (enable --allow-unidentified-rf to permit)",
                                                                    peer_engine
                                                                );
                                                                continue;
                                                            }
                                                            let parsed_ok = self
                                                                .engine
                                                                .handle_incoming_segment(
                                                                    peer_engine,
                                                                    &frame.payload,
                                                                    now,
                                                                )
                                                                .is_ok();
                                                            if parsed_ok
                                                                && is_report_segment(&frame.payload)
                                                            {
                                                                pacer.on_report_received(
                                                                    peeked_session,
                                                                );
                                                            }
                                                            let mut st = self.telemetry_tx.borrow().clone();
                                                            st.transport_connected = true;
                                                            st.rx_frames = st.rx_frames.saturating_add(1);
                                                            st.active_tx_sessions = self.engine.active_send_sessions();
                                                            st.active_rx_sessions = self.engine.active_recv_sessions();
                                                            st.turnaround = pacer.turnaround_dto();
                                                            st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
                                                            let _ = self.telemetry_tx.send(st);
                                                        } else if frame.command == Command::SetHardware {
                                                            let decoded = dtnpm_core::kiss_hw::decode_hardware_payload(
                                                                hardware_profile,
                                                                &frame.payload,
                                                            );
                                                            let mut st = self.telemetry_tx.borrow().clone();
                                                            st.transport_connected = true;
                                                            st.kiss_hw.apply_decoded(
                                                                decoded,
                                                                dtnpm_core::cla_supervisor::now_epoch_ms(),
                                                            );
                                                            st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
                                                            let _ = self.telemetry_tx.send(st);
                                                        }
                                                    }
                                                    Ok(None) => break,
                                                    Err(_) => {
                                                        // Skip malformed bytes up to the next FEND (0xC0) so decoder never stalls
                                                        if let Some(rel) = kiss_accumulator[offset + 1..]
                                                            .iter()
                                                            .position(|&b| b == 0xC0)
                                                        {
                                                            offset += 1 + rel;
                                                        } else {
                                                            offset = kiss_accumulator.len();
                                                        }
                                                    }
                                                }
                                            }
                                            if offset > 0 {
                                                kiss_accumulator.drain(..offset);
                                            }
                                        }
                                        Err(e) => {
                                            warn!("KISS TCP read error from {server_addr}: {e}");
                                            break "read error";
                                        }
                                    }
                                }

                                _ = timer_future => {
                                    let now = self.now_micros();
                                    self.engine.handle_timer_tick(now);
                                }

                                cmd = self.cmd_rx.recv() => {
                                    let Some(cmd) = cmd else {
                                        break 'reconnect_loop;
                                    };
                                    match cmd {
                                        DriverCommand::ApplyKissHardware { req, reply_tx } => {
                                            let res = match dtnpm_core::kiss_hw::build_kiss_hardware_frames(port, &req) {
                                                Ok(bytes) => match writer.write_all(&bytes).await {
                                                    Ok(()) => {
                                                        let _ = writer.flush().await;
                                                        Ok(())
                                                    }
                                                    Err(e) => Err(format!("KISS write error: {e}")),
                                                },
                                                Err(e) => Err(e),
                                            };
                                            let _ = reply_tx.send(res);
                                        }
                                        DriverCommand::AbortActiveSessions { reply_tx } => {
                                            pacer.clear_pause();
                                            if !self.handle_command(DriverCommand::AbortActiveSessions { reply_tx }).await? {
                                                break 'reconnect_loop;
                                            }
                                        }
                                        DriverCommand::Pause { reply_tx } => {
                                            pacer.clear_pause();
                                            if !self
                                                .handle_command(DriverCommand::Pause { reply_tx })
                                                .await?
                                            {
                                                break 'reconnect_loop;
                                            }
                                            break 'connected_loop "paused";
                                        }
                                        other => {
                                            if !self.handle_command(other).await? {
                                                break 'reconnect_loop;
                                            }
                                        }
                                    }
                                }
                            }

                            // Drain outputs over KISS obeying half-duplex pacing and leaky-bucket rate limiting
                            if !pacer.is_paused(tokio::time::Instant::now()) {
                                while let Some((_peer, bytes)) = self.engine.poll_output() {
                                    let is_cp = is_checkpoint_segment(&bytes);
                                    let payload = pad_segment_for_tnc(&bytes, pacing.min_frame_len);
                                    let mut frame = Vec::new();
                                    encode_frame(port, Command::Data, &payload, &mut frame);

                                    if let Some(ref mut shaper) = leaky_bucket {
                                        let aborted = tokio::select! {
                                            _ = shaper.acquire(frame.len()) => false,
                                            _ = self.abort_notify.notified() => true,
                                        };
                                        if aborted {
                                            pacer.clear_pause();
                                            break;
                                        }
                                    }

                                    if let Err(e) = writer.write_all(&frame).await {
                                        warn!("KISS TCP write error to {server_addr}: {e}");
                                        break 'connected_loop "write error";
                                    }

                                    if is_cp {
                                        pacer
                                            .on_checkpoint_sent(Segment::peek_session(&bytes).ok());
                                    }
                                    {
                                        let mut st = self.telemetry_tx.borrow().clone();
                                        st.transport_connected = true;
                                        st.tx_frames = st.tx_frames.saturating_add(1);
                                        st.active_tx_sessions = self.engine.active_send_sessions();
                                        st.active_rx_sessions = self.engine.active_recv_sessions();
                                        st.turnaround = pacer.turnaround_dto();
                                        st.ptt_tx = st.active_tx_sessions > 0;
                                        st.updated_at_ms =
                                            dtnpm_core::cla_supervisor::now_epoch_ms();
                                        let _ = self.telemetry_tx.send(st);
                                    }
                                    if is_cp {
                                        break;
                                    }
                                }
                            }

                            self.drain_notices().await?;
                        };
                        {
                            let mut st = self.telemetry_tx.borrow().clone();
                            st.transport_connected = false;
                            st.ptt_tx = false;
                            st.last_error = Some(disconnect_reason.to_string());
                            st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
                            let _ = self.telemetry_tx.send(st);
                        }
                        debug!(
                            "KISS TCP session ended ({disconnect_reason}); will reconnect with backoff"
                        );
                    }
                }
                Ok(Err(e)) => {
                    warn!("Failed to connect to KISS TCP server at {server_addr}: {e}");
                }
                Err(_) => {
                    warn!("Connection to KISS TCP server at {server_addr} timed out");
                }
            }

            if self.paused {
                backoff.reset();
                continue 'reconnect_loop;
            }

            // Disconnected state: backoff sleep while still servicing commands and timers!
            let next_delay = backoff.next_delay().unwrap_or(reconnect_max_delay);
            let backoff_deadline = tokio::time::sleep(next_delay);
            tokio::pin!(backoff_deadline);

            loop {
                let now = self.now_micros();
                let next_timer = self.engine.next_timer_deadline();

                let timer_future = async {
                    match next_timer {
                        Some(deadline) if deadline > now => {
                            tokio::time::sleep(Duration::from_micros(deadline - now)).await;
                        }
                        Some(_) => {}
                        None => {
                            std::future::pending::<()>().await;
                        }
                    }
                };

                tokio::select! {
                    _ = cancel.cancelled() => {
                        debug!("LTP KISS TCP backoff loop cancelled");
                        break 'reconnect_loop;
                    }

                    () = &mut backoff_deadline => {
                        // Backoff period elapsed: try reconnecting
                        break;
                    }

                    _ = timer_future => {
                        let now = self.now_micros();
                        self.engine.handle_timer_tick(now);
                        self.drain_notices().await?;
                    }

                    cmd = self.cmd_rx.recv() => {
                        let Some(cmd) = cmd else {
                            break 'reconnect_loop;
                        };
                        if matches!(cmd, DriverCommand::Pause { .. } | DriverCommand::Resume { .. }) {
                            backoff.reset();
                        }
                        if !self.handle_command(cmd).await? {
                            break 'reconnect_loop;
                        }
                        if self.paused {
                            continue 'reconnect_loop;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn handle_command(&mut self, cmd: DriverCommand) -> Result<bool> {
        match cmd {
            DriverCommand::Forward {
                bundle_id,
                destination_engine,
                data,
                red_len,
                reply_tx,
            } => {
                if self.paused {
                    let _ = reply_tx.send(Ok(ForwardBundleResult::NoNeighbour));
                    return Ok(true);
                }
                if !self.engine_to_addr.contains_key(&destination_engine) {
                    let _ = reply_tx.send(Ok(ForwardBundleResult::NoNeighbour));
                    return Ok(true);
                }
                let now = self.now_micros();
                let next_session = self.engine.next_session_number();
                if let Err(err) = self.session_store.ensure_reserved_async(next_session).await {
                    warn!(
                        "Failed to persist next LTP session block for Engine {:?}: {err}",
                        self.config.engine_id
                    );
                }
                match self
                    .engine
                    .request_transmission(destination_engine, 1, data, red_len, now)
                {
                    Ok(session_id) => {
                        self.session_store.note_allocated(session_id.number);
                        self.pending_transfers.insert(session_id, bundle_id);
                        let _ = reply_tx.send(Ok(ForwardBundleResult::Accepted));
                    }
                    Err(e) => {
                        let _ = reply_tx.send(Err(Error::Ltp(e)));
                    }
                }
                Ok(true)
            }
            DriverCommand::RegisterPeer {
                engine_id,
                addr,
                node_id,
            } => {
                self.static_peers.insert(engine_id, addr);
                self.remove_dynamic_peer_entry(engine_id);
                self.engine_to_addr.insert(engine_id, addr);
                self.addr_to_engine.insert(addr, engine_id);
                if let Some(node) = node_id {
                    self.engine_to_node.insert(engine_id, node);
                }
                Ok(true)
            }
            DriverCommand::UnregisterPeer { engine_id } => {
                self.static_peers.remove(&engine_id);
                self.allow_ip_migration_peers.remove(&engine_id);
                self.remove_dynamic_peer_entry(engine_id);
                if let Some(addr) = self.engine_to_addr.remove(&engine_id) {
                    self.addr_to_engine.remove(&addr);
                }
                self.engine_to_node.remove(&engine_id);
                Ok(true)
            }
            DriverCommand::SetPeerTiming {
                engine_id,
                rtt,
                ack_margin,
            } => {
                let rtt_micros = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
                let ack_margin_micros = u64::try_from(ack_margin.as_micros()).unwrap_or(u64::MAX);
                self.engine
                    .set_peer_timing(engine_id, rtt_micros, ack_margin_micros);
                Ok(true)
            }
            DriverCommand::ApplyKissHardware { req: _, reply_tx } => {
                let _ = reply_tx.send(Err(
                    "KISS SetHardware requires an active KISS TCP connection".to_string(),
                ));
                Ok(true)
            }
            DriverCommand::AbortActiveSessions { reply_tx } => {
                self.engine.abort_all_sessions();
                for (_, bundle_id) in self.pending_transfers.drain() {
                    let _ = self
                        .sink
                        .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                        .await;
                }
                {
                    let mut st = self.telemetry_tx.borrow().clone();
                    st.ptt_tx = false;
                    st.active_tx_sessions = 0;
                    st.active_rx_sessions = 0;
                    st.turnaround = None;
                    st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
                    let _ = self.telemetry_tx.send(st);
                }
                let _ = reply_tx.send(());
                Ok(true)
            }
            DriverCommand::Pause { reply_tx } => {
                self.paused = true;
                self.engine.abort_all_sessions();
                for (_, bundle_id) in self.pending_transfers.drain() {
                    let _ = self
                        .sink
                        .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                        .await;
                }
                {
                    let mut st = self.telemetry_tx.borrow().clone();
                    st.ptt_tx = false;
                    st.active_tx_sessions = 0;
                    st.active_rx_sessions = 0;
                    st.turnaround = None;
                    st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
                    let _ = self.telemetry_tx.send(st);
                }
                let _ = reply_tx.send(());
                Ok(true)
            }
            DriverCommand::Resume { reply_tx } => {
                self.paused = false;
                let _ = reply_tx.send(());
                Ok(true)
            }
            DriverCommand::Shutdown => {
                for (_, bundle_id) in self.pending_transfers.drain() {
                    let _ = self
                        .sink
                        .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                        .await;
                }
                Ok(false)
            }
        }
    }

    async fn drain_outputs_udp(&mut self, socket: &UdpSocket) -> Result<()> {
        while let Some((peer, bytes)) = self.engine.poll_output() {
            if let Some(&dest_addr) = self.engine_to_addr.get(&peer) {
                if let Err(err) = socket.send_to(&bytes, dest_addr).await {
                    warn!("failed to send LTP datagram to {dest_addr}: {err}");
                }
            } else {
                warn!("no destination socket address configured for Engine {peer:?}");
            }
        }
        Ok(())
    }

    async fn drain_notices(&mut self) -> Result<()> {
        while let Some(notice) = self.engine.poll_notice() {
            match notice {
                Notice::RedPartReceived {
                    session: _,
                    source,
                    client_service,
                    data,
                    eob: _,
                } => {
                    if self.paused {
                        debug!("LTP driver paused/disabled; dropping inbound red segment");
                        continue;
                    }
                    if client_service != 1 {
                        warn!(
                            "ignoring received red-part for unsupported client service {client_service}"
                        );
                        continue;
                    }
                    let peer_node = self.engine_to_node.get(&source).cloned();
                    let peer_addr = engine_id_to_cla_address(source);
                    let sink = self.sink.clone();

                    self.tasks.spawn(async move {
                        debug!(
                            "delivering received bundle ({} bytes) from Engine {:?}",
                            data.len(),
                            source
                        );
                        let mut bundle_stream = Bytes::from(data);
                        match sink
                            .dispatch(peer_node.as_ref(), Some(&peer_addr), &mut bundle_stream)
                            .await
                        {
                            Ok(Acceptance::Accepted) => {}
                            Ok(Acceptance::Refused) => {
                                warn!("bundle from Engine {source:?} refused by BPA");
                            }
                            Err(err) => {
                                error!("dispatch to BPA failed: {err}");
                            }
                        }
                    });
                }
                Notice::TransmissionSessionCompleted { session } => {
                    if let Some(bundle_id) = self.pending_transfers.remove(&session) {
                        debug!("transmission session {session:?} completed for bundle {bundle_id}");
                        let sink = self.sink.clone();
                        self.tasks.spawn(async move {
                            let _ = sink
                                .transfer_outcome(&bundle_id, TransferOutcome::Completed)
                                .await;
                        });
                    }
                }
                Notice::TransmissionSessionCancelled { session, reason } => {
                    if let Some(bundle_id) = self.pending_transfers.remove(&session) {
                        warn!(
                            "transmission session {session:?} cancelled ({reason:?}) for bundle {bundle_id}"
                        );
                        let sink = self.sink.clone();
                        self.tasks.spawn(async move {
                            let _ = sink
                                .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                                .await;
                        });
                    }
                }
                Notice::GreenSegmentArrived {
                    session,
                    source,
                    offset,
                    data,
                    eob,
                } => {
                    if self.paused {
                        debug!("LTP driver paused/disabled; dropping inbound green segment");
                        continue;
                    }
                    let sink = self.sink.clone();
                    let peer_node = self.engine_to_node.get(&source).cloned();
                    let peer_addr = engine_id_to_cla_address(source);

                    let Ok(offset_usize) = usize::try_from(offset) else {
                        warn!(
                            "Green segment offset {} exceeds platform address space; dropping",
                            offset
                        );
                        self.remove_green_reassembly(&session);
                        continue;
                    };

                    let max_green_bundle_size = self.config.max_green_bundle_size;
                    let max_green_reassemblies = self.config.max_green_reassemblies;
                    let max_total_green_bytes = self.config.max_total_green_bytes;

                    if offset_usize == 0 && eob {
                        // Single-segment green block (fast-path)
                        self.remove_green_reassembly(&session);
                        if data.len() > max_green_bundle_size {
                            warn!(
                                "Green single-segment bundle size {} exceeds max size {}; dropping",
                                data.len(),
                                max_green_bundle_size
                            );
                            continue;
                        }
                        self.tasks.spawn(async move {
                            debug!(
                                "delivering single-segment green bundle ({} bytes) from Engine {:?}",
                                data.len(),
                                source
                            );
                            let mut bundle_stream = Bytes::from(data);
                            let _ = sink
                                .dispatch(peer_node.as_ref(), Some(&peer_addr), &mut bundle_stream)
                                .await;
                        });
                    } else {
                        // Multi-segment green block reassembly
                        let Some(end_offset) = offset_usize.checked_add(data.len()) else {
                            warn!(
                                "integer overflow in Green segment offset {}; dropping",
                                offset
                            );
                            self.remove_green_reassembly(&session);
                            continue;
                        };

                        if end_offset > max_green_bundle_size {
                            warn!(
                                "Green segment session {:?} end offset {} exceeds max size {}; dropping",
                                session, end_offset, max_green_bundle_size
                            );
                            self.remove_green_reassembly(&session);
                            continue;
                        }

                        if !self.green_reassemblies.contains_key(&session)
                            && self.green_reassemblies.len() >= max_green_reassemblies
                        {
                            // Sweep expired reassemblies before rejecting new sessions
                            self.prune_expired_green_reassemblies(Duration::from_secs(60));
                            if self.green_reassemblies.len() >= max_green_reassemblies {
                                warn!(
                                    "too many concurrent Green reassemblies; dropping new session {:?}",
                                    session
                                );
                                continue;
                            }
                        }

                        let reassembly_result = {
                            let now_inst = Instant::now();
                            let entry = self
                                .green_reassemblies
                                .entry(session)
                                .or_insert_with(|| GreenReassembly::new(source, now_inst));

                            if entry.total_len.is_some_and(|total| end_offset > total)
                                || (eob
                                    && (entry.total_len.is_some_and(|prev| prev != end_offset)
                                        || entry.max_end_offset() > end_offset))
                            {
                                Err("inconsistent Green EOB bounds")
                            } else if entry
                                .insert(
                                    offset_usize,
                                    &data,
                                    now_inst,
                                    &mut self.total_green_bytes,
                                    max_total_green_bytes,
                                )
                                .is_err()
                            {
                                Err("global Green reassembly buffer cap exceeded")
                            } else {
                                if eob {
                                    entry.total_len = Some(end_offset);
                                }
                                Ok(entry.take_complete(&mut self.total_green_bytes))
                            }
                        };

                        match reassembly_result {
                            Err(reason) => {
                                warn!("{reason} for session {:?}; dropping", session);
                                self.remove_green_reassembly(&session);
                                continue;
                            }
                            Ok(Some(complete_data)) => {
                                self.green_reassemblies.remove(&session);
                                self.tasks.spawn(async move {
                                    debug!(
                                        "delivering reassembled green bundle ({} bytes) from Engine {:?}",
                                        complete_data.len(),
                                        source
                                    );
                                    let mut bundle_stream = Bytes::from(complete_data);
                                    let _ = sink
                                        .dispatch(
                                            peer_node.as_ref(),
                                            Some(&peer_addr),
                                            &mut bundle_stream,
                                        )
                                        .await;
                                });
                            }
                            Ok(None) => {}
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        DEFAULT_MAX_TOTAL_GREEN_BYTES, DEFAULT_MAX_UDP_PEER_MAP_ENTRIES, TurnaroundMode,
    };

    #[test]
    fn test_is_checkpoint_and_report_segment() {
        // Red Data non-CP (0)
        assert!(!is_checkpoint_segment(&[0x00, 0x11, 0x22]));
        // Red Data Checkpoints (1, 2, 3)
        assert!(is_checkpoint_segment(&[0x01, 0x11, 0x22]));
        assert!(is_checkpoint_segment(&[0x02, 0x11, 0x22]));
        assert!(is_checkpoint_segment(&[0x03, 0x11, 0x22]));
        // Red Data EORP non-CP (4)
        assert!(!is_checkpoint_segment(&[0x04, 0x11, 0x22]));
        // Report Segment (8)
        assert!(is_report_segment(&[0x08, 0x11, 0x22]));
        // Report Ack (9)
        assert!(!is_report_segment(&[0x09, 0x11, 0x22]));
        // Invalid non-zero LTP version nibble (RFC 5326 §3.1.1)
        assert!(!is_checkpoint_segment(&[0x11, 0x11, 0x22]));
        assert!(!is_report_segment(&[0x18, 0x11, 0x22]));
        // Empty buffer
        assert!(!is_checkpoint_segment(&[]));
        assert!(!is_report_segment(&[]));
    }

    #[tokio::test]
    async fn test_leaky_bucket_pacing() {
        let mut bucket = LeakyBucket::new(10_000, 500); // 10,000 B/s, max burst 500 B
        let start = tokio::time::Instant::now();

        // Immediate consumption of initial burst
        bucket.acquire(500).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "Burst acquisition should be near instantaneous"
        );

        // Consuming 1000 more bytes at 10,000 B/s requires ~100ms
        bucket.acquire(1000).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(80),
            "Paced acquisition should sleep for token replenishment"
        );
    }

    fn test_pacer_config(
        turnaround_mode: TurnaroundMode,
        turnaround_timeout: Duration,
        dwell_time: Duration,
    ) -> KissPacingConfig {
        KissPacingConfig {
            min_frame_len: 0,
            rate_limit_bytes_per_sec: None,
            burst_capacity_bytes: 512,
            half_duplex: true,
            turnaround_mode,
            turnaround_timeout,
            dwell_time,
        }
    }

    #[tokio::test]
    async fn test_half_duplex_pacer_wait_for_report() {
        let cfg = test_pacer_config(
            TurnaroundMode::WaitForReport,
            Duration::from_millis(300),
            Duration::from_millis(100),
        );
        let mut pacer = HalfDuplexPacer::new(&cfg);
        let session = SessionId {
            originator: EngineId(1),
            number: 42,
        };

        let now = tokio::time::Instant::now();
        assert!(!pacer.is_paused(now));

        // Checkpoint emitted -> paused awaiting `session`
        pacer.on_checkpoint_sent(Some(session));
        assert!(pacer.is_paused(tokio::time::Instant::now()));
        assert_eq!(pacer.awaiting_session, Some(session));

        // Matching Report Segment received -> unpaused immediately
        pacer.on_report_received(Some(session));
        assert!(!pacer.is_paused(tokio::time::Instant::now()));
        assert!(pacer.next_deadline().is_none());
        assert_eq!(pacer.awaiting_session, None);
    }

    #[tokio::test]
    async fn test_half_duplex_pacer_ignores_unrelated_and_unparseable_reports() {
        use core::num::NonZeroU64;
        use hardy_ltp::segment::{
            Checkpoint, DataSegKind, DataSegment, ReportSegment, SegmentBody,
        };

        let cfg = test_pacer_config(
            TurnaroundMode::WaitForReport,
            Duration::from_millis(500),
            Duration::from_millis(100),
        );
        let mut pacer = HalfDuplexPacer::new(&cfg);

        let awaited = SessionId {
            originator: EngineId(1),
            number: 10,
        };
        let other_number = SessionId {
            originator: EngineId(1),
            number: 11,
        };
        let other_originator = SessionId {
            originator: EngineId(2),
            number: 10,
        };

        // Encode real wire segments to validate peek_session + segment type helpers end-to-end
        let cp_wire = Segment {
            session: awaited,
            header_ext: Vec::new(),
            trailer_ext: Vec::new(),
            body: SegmentBody::Data(DataSegment {
                client_service: 1,
                offset: 0,
                kind: DataSegKind::RedCp(Checkpoint {
                    serial: NonZeroU64::MIN,
                    report_serial: 0,
                }),
                data: b"hello",
            }),
        }
        .encode_to_vec();
        assert!(is_checkpoint_segment(&cp_wire));
        assert_eq!(Segment::peek_session(&cp_wire).ok(), Some(awaited));

        let make_rs_wire = |session: SessionId| {
            Segment {
                session,
                header_ext: Vec::new(),
                trailer_ext: Vec::new(),
                body: SegmentBody::Report(ReportSegment {
                    report_serial: NonZeroU64::MIN,
                    checkpoint_serial: 1,
                    upper_bound: 5,
                    lower_bound: 0,
                    claims: Vec::new(),
                }),
            }
            .encode_to_vec()
        };

        let rs_other_number = make_rs_wire(other_number);
        let rs_other_originator = make_rs_wire(other_originator);
        let rs_matching = make_rs_wire(awaited);
        assert!(is_report_segment(&rs_other_number));
        assert!(is_report_segment(&rs_other_originator));
        assert!(is_report_segment(&rs_matching));

        // Emit checkpoint -> pacer pauses for `awaited`
        pacer.on_checkpoint_sent(Segment::peek_session(&cp_wire).ok());
        assert!(pacer.is_paused(tokio::time::Instant::now()));

        // RS for different session number -> MUST stay paused
        pacer.on_report_received(Segment::peek_session(&rs_other_number).ok());
        assert!(
            pacer.is_paused(tokio::time::Instant::now()),
            "RS with different session number must not unpause pacer"
        );

        // RS for different originator engine -> MUST stay paused
        pacer.on_report_received(Segment::peek_session(&rs_other_originator).ok());
        assert!(
            pacer.is_paused(tokio::time::Instant::now()),
            "RS with different originator engine must not unpause pacer"
        );

        // Unparseable / truncated RS header -> MUST stay paused
        let malformed_rs = [0x08u8];
        assert!(is_report_segment(&malformed_rs));
        assert!(Segment::peek_session(&malformed_rs).is_err());
        pacer.on_report_received(Segment::peek_session(&malformed_rs).ok());
        assert!(
            pacer.is_paused(tokio::time::Instant::now()),
            "Unparseable RS must not unpause pacer"
        );

        // Matching RS arrives -> unpauses immediately
        pacer.on_report_received(Segment::peek_session(&rs_matching).ok());
        assert!(
            !pacer.is_paused(tokio::time::Instant::now()),
            "Matching session RS must unpause pacer immediately"
        );
        assert!(pacer.next_deadline().is_none());
        assert_eq!(pacer.awaiting_session, None);
    }

    #[tokio::test]
    async fn test_half_duplex_pacer_turnaround_timeout() {
        let cfg = test_pacer_config(
            TurnaroundMode::WaitForReport,
            Duration::from_millis(50),
            Duration::from_millis(100),
        );
        let mut pacer = HalfDuplexPacer::new(&cfg);
        let awaited = SessionId {
            originator: EngineId(1),
            number: 1,
        };
        let unrelated = SessionId {
            originator: EngineId(1),
            number: 2,
        };

        pacer.on_checkpoint_sent(Some(awaited));
        assert!(pacer.is_paused(tokio::time::Instant::now()));

        // Unrelated RS does not unpause early
        pacer.on_report_received(Some(unrelated));
        assert!(pacer.is_paused(tokio::time::Instant::now()));

        // Wait past turnaround timeout -> fallback unpauses even though matching RS never arrived
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(
            !pacer.is_paused(tokio::time::Instant::now()),
            "Pacer should unpause when turnaround timeout expires"
        );
    }

    #[tokio::test]
    async fn test_half_duplex_pacer_reenter_updates_awaiting_session() {
        let cfg = test_pacer_config(
            TurnaroundMode::WaitForReport,
            Duration::from_millis(50),
            Duration::from_millis(100),
        );
        let mut pacer = HalfDuplexPacer::new(&cfg);
        let session_a = SessionId {
            originator: EngineId(1),
            number: 100,
        };
        let session_b = SessionId {
            originator: EngineId(1),
            number: 200,
        };

        // First checkpoint pause awaits session A
        pacer.on_checkpoint_sent(Some(session_a));
        assert_eq!(pacer.awaiting_session, Some(session_a));
        assert!(pacer.is_paused(tokio::time::Instant::now()));

        // Re-entering checkpoint pause for session B overwrites previous awaiting session A
        pacer.on_checkpoint_sent(Some(session_b));
        assert_eq!(pacer.awaiting_session, Some(session_b));
        assert!(pacer.is_paused(tokio::time::Instant::now()));

        // Late RS for previous session A must NOT unpause session B's checkpoint wait
        pacer.on_report_received(Some(session_a));
        assert!(
            pacer.is_paused(tokio::time::Instant::now()),
            "Previous awaiting session RS must not unpause after re-entering for a new session"
        );

        // Matching RS for current session B DOES unpause
        pacer.on_report_received(Some(session_b));
        assert!(!pacer.is_paused(tokio::time::Instant::now()));
        assert_eq!(pacer.awaiting_session, None);

        // Re-entering with unparseable checkpoint session (None) clears previous session and
        // never matches either an old session RS or a None RS; timeout fallback still unpauses.
        pacer.on_checkpoint_sent(Some(session_a));
        pacer.on_checkpoint_sent(None);
        assert_eq!(pacer.awaiting_session, None);
        pacer.on_report_received(Some(session_a));
        assert!(pacer.is_paused(tokio::time::Instant::now()));
        pacer.on_report_received(None);
        assert!(pacer.is_paused(tokio::time::Instant::now()));

        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(
            !pacer.is_paused(tokio::time::Instant::now()),
            "Timeout fallback must still unpause when checkpoint session was None"
        );
    }

    #[tokio::test]
    async fn test_half_duplex_pacer_clear_pause_resets_awaiting_session() {
        let cfg = test_pacer_config(
            TurnaroundMode::WaitForReport,
            Duration::from_millis(300),
            Duration::from_millis(100),
        );
        let mut pacer = HalfDuplexPacer::new(&cfg);
        let session = SessionId {
            originator: EngineId(1),
            number: 7,
        };

        pacer.on_checkpoint_sent(Some(session));
        assert!(pacer.is_paused(tokio::time::Instant::now()));
        assert_eq!(pacer.awaiting_session, Some(session));

        pacer.clear_pause();
        assert!(!pacer.is_paused(tokio::time::Instant::now()));
        assert!(pacer.next_deadline().is_none());
        assert_eq!(pacer.awaiting_session, None);
    }

    #[tokio::test]
    async fn test_half_duplex_pacer_fixed_dwell() {
        let cfg = test_pacer_config(
            TurnaroundMode::FixedDwell,
            Duration::from_millis(300),
            Duration::from_millis(60),
        );
        let mut pacer = HalfDuplexPacer::new(&cfg);
        let session = SessionId {
            originator: EngineId(1),
            number: 1,
        };

        pacer.on_checkpoint_sent(Some(session));
        assert!(pacer.is_paused(tokio::time::Instant::now()));
        assert_eq!(pacer.awaiting_session, None);

        // In FixedDwell mode, receiving even a matching RS does NOT cancel the dwell pause
        pacer.on_report_received(Some(session));
        assert!(pacer.is_paused(tokio::time::Instant::now()));

        // Once dwell_time expires, pacer unpauses
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !pacer.is_paused(tokio::time::Instant::now()),
            "Pacer should unpause after dwell time"
        );
    }

    #[test]
    fn test_green_reassembly_out_of_order_overlap_and_gap_check() {
        let now = Instant::now();
        let mut total_bytes = 0usize;
        let mut reassembly = GreenReassembly::new(EngineId(2), now);

        // Out-of-order EOB arrives first at [20..30), gap at [0..20)
        assert!(
            reassembly
                .insert(
                    20,
                    b"0123456789",
                    now,
                    &mut total_bytes,
                    DEFAULT_MAX_TOTAL_GREEN_BYTES,
                )
                .is_ok()
        );
        reassembly.total_len = Some(30);
        assert_eq!(total_bytes, 10);
        assert!(!reassembly.is_complete());

        // Overlapping duplicate at [10..25) -> only 15 total unique bytes in [10..30)
        // [10..25) overlaps [20..30), coalesced chunk is [10..30) = 20 bytes
        assert!(
            reassembly
                .insert(
                    10,
                    b"ABCDEFGHIJ01234",
                    now,
                    &mut total_bytes,
                    DEFAULT_MAX_TOTAL_GREEN_BYTES,
                )
                .is_ok()
        );
        assert_eq!(total_bytes, 20);
        assert_eq!(reassembly.stored_bytes, 20);
        assert!(
            !reassembly.is_complete(),
            "gap [0..10) must prevent completion even after overlapping retransmissions"
        );

        // Re-sending overlapping [10..25) must NOT inflate total_bytes or trigger completion
        assert!(
            reassembly
                .insert(
                    10,
                    b"ABCDEFGHIJ01234",
                    now,
                    &mut total_bytes,
                    DEFAULT_MAX_TOTAL_GREEN_BYTES,
                )
                .is_ok()
        );
        assert_eq!(total_bytes, 20);
        assert!(!reassembly.is_complete());

        // Missing prefix [0..10) arrives -> completes contiguously
        assert!(
            reassembly
                .insert(
                    0,
                    b"0123456789",
                    now,
                    &mut total_bytes,
                    DEFAULT_MAX_TOTAL_GREEN_BYTES,
                )
                .is_ok()
        );
        assert_eq!(total_bytes, 30);
        let assembled = reassembly
            .take_complete(&mut total_bytes)
            .expect("contiguous 0..30 must complete");
        assert_eq!(assembled, b"0123456789ABCDEFGHIJ0123456789");
        assert_eq!(total_bytes, 0);
        assert_eq!(reassembly.stored_bytes, 0);
    }

    #[test]
    fn test_green_reassembly_enforces_32mib_global_cap() {
        let now = Instant::now();
        let mut total_bytes = 0usize;
        let chunk_16m = vec![0xABu8; 16 * 1024 * 1024];

        let mut s1 = GreenReassembly::new(EngineId(2), now);
        assert!(
            s1.insert(
                0,
                &chunk_16m,
                now,
                &mut total_bytes,
                DEFAULT_MAX_TOTAL_GREEN_BYTES,
            )
            .is_ok()
        );
        assert_eq!(total_bytes, 16 * 1024 * 1024);

        let mut s2 = GreenReassembly::new(EngineId(3), now);
        assert!(
            s2.insert(
                0,
                &chunk_16m,
                now,
                &mut total_bytes,
                DEFAULT_MAX_TOTAL_GREEN_BYTES,
            )
            .is_ok()
        );
        assert_eq!(total_bytes, DEFAULT_MAX_TOTAL_GREEN_BYTES);

        // Adding 1 more byte across any session must fail against 32 MiB cap
        let mut s3 = GreenReassembly::new(EngineId(4), now);
        assert!(
            s3.insert(
                0,
                b"X",
                now,
                &mut total_bytes,
                DEFAULT_MAX_TOTAL_GREEN_BYTES,
            )
            .is_err()
        );
        assert_eq!(total_bytes, DEFAULT_MAX_TOTAL_GREEN_BYTES);
    }

    #[tokio::test]
    async fn test_ltp_paused_driver_rejects_forward() {
        struct NoopSink;
        #[hardy_bpa::async_trait]
        impl Sink for NoopSink {
            async fn unregister(&self) {}
            async fn dispatch(
                &self,
                _peer_node: Option<&NodeId>,
                _peer_addr: Option<&hardy_bpa::cla::ClaAddress>,
                _stream: &mut dyn hardy_bpa::stream::Receiver<hardy_bpa::stream::Segment>,
            ) -> hardy_bpa::cla::Result<Acceptance> {
                Ok(Acceptance::Accepted)
            }
            async fn add_peer(
                &self,
                _cla_addr: hardy_bpa::cla::ClaAddress,
                _node_ids: &[NodeId],
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn remove_peer(
                &self,
                _cla_addr: &hardy_bpa::cla::ClaAddress,
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn transfer_outcome(
                &self,
                _bundle_id: &Id,
                _outcome: hardy_bpa::cla::TransferOutcome,
            ) -> hardy_bpa::cla::Result<()> {
                Ok(())
            }
        }

        let (_cmd_tx, cmd_rx) = mpsc::channel(4);
        let (tel_tx, _) = watch::channel(LtpDriverSnapshot::default());
        let cfg = Config::default();
        let max_dynamic_udp_peers = cfg.max_dynamic_udp_peers;
        let mut driver = Driver {
            config: cfg,
            allow_unauthenticated_udp: false,
            allow_unidentified_rf: false,
            engine: Engine::new(EngineConfig::default()),
            session_store: SessionCounterStore::in_memory(1, 1000),
            sink: Arc::new(NoopSink),
            tasks: Arc::new(TaskPool::new()),
            cmd_rx,
            abort_notify: Arc::new(tokio::sync::Notify::new()),
            telemetry_tx: tel_tx,
            start_time: Instant::now(),
            static_peers: HashMap::new(),
            allow_ip_migration_peers: HashSet::new(),
            dynamic_peers: BoundedVecDeque::new(max_dynamic_udp_peers),
            engine_to_addr: HashMap::new(),
            addr_to_engine: HashMap::new(),
            engine_to_node: HashMap::new(),
            pending_transfers: HashMap::new(),
            green_reassemblies: HashMap::new(),
            total_green_bytes: 0,
            paused: true,
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        let id = Id {
            source: "dtn://stata/app".parse().unwrap(),
            timestamp: hardy_bpv7::creation_timestamp::CreationTimestamp::now(),
            fragment_info: None,
        };
        let keep_going = driver
            .handle_command(DriverCommand::Forward {
                bundle_id: id,
                destination_engine: EngineId(2),
                data: Bytes::from_static(b"bundle"),
                red_len: 6,
                reply_tx,
            })
            .await
            .unwrap();
        assert!(keep_going);
        assert!(matches!(
            reply_rx.await.unwrap(),
            Ok(ForwardBundleResult::NoNeighbour)
        ));
    }

    struct RecordingPeerSink {
        added: Arc<tokio::sync::Mutex<Vec<ClaAddress>>>,
        removed: Arc<tokio::sync::Mutex<Vec<ClaAddress>>>,
    }

    #[hardy_bpa::async_trait]
    impl Sink for RecordingPeerSink {
        async fn unregister(&self) {}
        async fn dispatch(
            &self,
            _peer_node: Option<&NodeId>,
            _peer_addr: Option<&ClaAddress>,
            _stream: &mut dyn hardy_bpa::stream::Receiver<hardy_bpa::stream::Segment>,
        ) -> hardy_bpa::cla::Result<Acceptance> {
            Ok(Acceptance::Accepted)
        }
        async fn add_peer(
            &self,
            cla_addr: ClaAddress,
            _node_ids: &[NodeId],
        ) -> hardy_bpa::cla::Result<bool> {
            self.added.lock().await.push(cla_addr);
            Ok(true)
        }
        async fn remove_peer(&self, cla_addr: &ClaAddress) -> hardy_bpa::cla::Result<bool> {
            self.removed.lock().await.push(cla_addr.clone());
            Ok(true)
        }
        async fn transfer_outcome(
            &self,
            _bundle_id: &Id,
            _outcome: TransferOutcome,
        ) -> hardy_bpa::cla::Result<()> {
            Ok(())
        }
    }

    fn make_test_driver_with_config(
        config: Config,
        sink: Arc<dyn Sink>,
        allow_unauthenticated_udp: bool,
    ) -> (Driver, mpsc::Sender<DriverCommand>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (tel_tx, _) = watch::channel(LtpDriverSnapshot::default());
        let max_dynamic_udp_peers = config.max_dynamic_udp_peers;
        let driver = Driver {
            config,
            allow_unauthenticated_udp,
            allow_unidentified_rf: false,
            engine: Engine::new(EngineConfig::default()),
            session_store: SessionCounterStore::in_memory(1, 1000),
            sink,
            tasks: Arc::new(TaskPool::new()),
            cmd_rx,
            abort_notify: Arc::new(tokio::sync::Notify::new()),
            telemetry_tx: tel_tx,
            start_time: Instant::now(),
            static_peers: HashMap::new(),
            allow_ip_migration_peers: HashSet::new(),
            dynamic_peers: BoundedVecDeque::new(max_dynamic_udp_peers),
            engine_to_addr: HashMap::new(),
            addr_to_engine: HashMap::new(),
            engine_to_node: HashMap::new(),
            pending_transfers: HashMap::new(),
            green_reassemblies: HashMap::new(),
            total_green_bytes: 0,
            paused: false,
        };
        (driver, cmd_tx)
    }

    fn make_test_driver(
        sink: Arc<dyn Sink>,
        allow_unauthenticated_udp: bool,
    ) -> (Driver, mpsc::Sender<DriverCommand>) {
        make_test_driver_with_config(Config::default(), sink, allow_unauthenticated_udp)
    }

    fn test_peer_addr(subnet: u8, index: u16) -> SocketAddr {
        let [hi, lo] = index.to_be_bytes();
        SocketAddr::from(([10, subnet, hi, lo], 4556))
    }

    #[tokio::test]
    async fn test_udp_dynamic_peer_sweep_at_1024_preserves_static_and_notifies_sink() {
        let added = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let removed = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let sink = Arc::new(RecordingPeerSink {
            added: added.clone(),
            removed: removed.clone(),
        });
        let (mut driver, _cmd_tx) = make_test_driver(sink, true);

        let static_count: u16 = 800;
        let dynamic_count: u16 = 224;
        assert_eq!(
            usize::from(static_count) + usize::from(dynamic_count),
            DEFAULT_MAX_UDP_PEER_MAP_ENTRIES
        );

        for i in 1..=static_count {
            let engine_id = EngineId(u64::from(i));
            let addr = test_peer_addr(1, i);
            driver.static_peers.insert(engine_id, addr);
            driver.engine_to_addr.insert(engine_id, addr);
            driver.addr_to_engine.insert(addr, engine_id);
        }

        for i in 0..dynamic_count {
            let engine_id = EngineId(10_000 + u64::from(i));
            let addr = test_peer_addr(2, i);
            driver.record_dynamic_udp_peer(engine_id, addr);
        }

        assert_eq!(
            driver.engine_to_addr.len(),
            DEFAULT_MAX_UDP_PEER_MAP_ENTRIES
        );
        assert_eq!(driver.dynamic_peers.len(), usize::from(dynamic_count));
        assert_eq!(driver.static_peers.len(), usize::from(static_count));

        // Admitting one more dynamic peer crosses >= 1024, triggering a sweep of all 224
        // dynamic peers while keeping all 800 static peers completely untouched.
        let trigger_engine = EngineId(20_000);
        let trigger_addr = test_peer_addr(3, 1);
        driver.record_dynamic_udp_peer(trigger_engine, trigger_addr);

        driver.tasks.shutdown().await;

        assert_eq!(driver.static_peers.len(), usize::from(static_count));
        assert_eq!(driver.engine_to_addr.len(), usize::from(static_count) + 1);
        assert_eq!(
            driver.dynamic_peers.iter().copied().collect::<Vec<_>>(),
            vec![trigger_engine]
        );
        assert_eq!(
            driver.engine_to_addr.get(&trigger_engine),
            Some(&trigger_addr)
        );
        assert_eq!(
            driver.addr_to_engine.get(&trigger_addr),
            Some(&trigger_engine)
        );

        for i in 1..=static_count {
            let engine_id = EngineId(u64::from(i));
            let addr = test_peer_addr(1, i);
            assert_eq!(driver.static_peers.get(&engine_id), Some(&addr));
            assert_eq!(driver.engine_to_addr.get(&engine_id), Some(&addr));
            assert_eq!(driver.addr_to_engine.get(&addr), Some(&engine_id));
        }

        for i in 0..dynamic_count {
            let engine_id = EngineId(10_000 + u64::from(i));
            let addr = test_peer_addr(2, i);
            assert!(!driver.engine_to_addr.contains_key(&engine_id));
            assert!(!driver.addr_to_engine.contains_key(&addr));
        }

        let expected_removed: Vec<ClaAddress> = (0..dynamic_count)
            .map(|i| engine_id_to_cla_address(EngineId(10_000 + u64::from(i))))
            .collect();
        let actual_removed = removed.lock().await.clone();
        assert_eq!(actual_removed, expected_removed);

        let actual_added: HashSet<ClaAddress> = added.lock().await.iter().cloned().collect();
        assert_eq!(actual_added.len(), usize::from(dynamic_count) + 1);
        assert!(actual_added.contains(&engine_id_to_cla_address(trigger_engine)));
    }

    #[tokio::test]
    async fn test_udp_dynamic_peer_sweep_with_1024_static_peers_preserves_all_static() {
        let added = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let removed = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let sink = Arc::new(RecordingPeerSink {
            added: added.clone(),
            removed: removed.clone(),
        });
        let (mut driver, _cmd_tx) = make_test_driver(sink, true);

        let static_count: u16 = 1024;
        for i in 1..=static_count {
            let engine_id = EngineId(u64::from(i));
            let addr = test_peer_addr(1, i);
            driver.static_peers.insert(engine_id, addr);
            driver.engine_to_addr.insert(engine_id, addr);
            driver.addr_to_engine.insert(addr, engine_id);
        }

        let first_dyn = EngineId(30_000);
        let first_addr = test_peer_addr(4, 1);
        let second_dyn = EngineId(30_001);
        let second_addr = test_peer_addr(4, 2);

        driver.record_dynamic_udp_peer(first_dyn, first_addr);
        driver.record_dynamic_udp_peer(second_dyn, second_addr);

        driver.tasks.shutdown().await;

        assert_eq!(driver.static_peers.len(), usize::from(static_count));
        assert_eq!(driver.engine_to_addr.len(), usize::from(static_count) + 1);
        for i in 1..=static_count {
            let engine_id = EngineId(u64::from(i));
            let addr = test_peer_addr(1, i);
            assert_eq!(driver.engine_to_addr.get(&engine_id), Some(&addr));
        }
        assert!(!driver.engine_to_addr.contains_key(&first_dyn));
        assert_eq!(driver.engine_to_addr.get(&second_dyn), Some(&second_addr));
        assert_eq!(
            driver.dynamic_peers.iter().copied().collect::<Vec<_>>(),
            vec![second_dyn]
        );
        assert_eq!(
            removed.lock().await.clone(),
            vec![engine_id_to_cla_address(first_dyn)]
        );
        let actual_added: HashSet<ClaAddress> = added.lock().await.iter().cloned().collect();
        assert_eq!(
            actual_added,
            HashSet::from([
                engine_id_to_cla_address(first_dyn),
                engine_id_to_cla_address(second_dyn),
            ])
        );
    }

    #[tokio::test]
    async fn test_driver_respects_configured_dynamic_udp_peer_cap() {
        let added = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let removed = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let sink = Arc::new(RecordingPeerSink {
            added: added.clone(),
            removed: removed.clone(),
        });
        let (mut driver, _cmd_tx) = make_test_driver_with_config(
            Config {
                max_dynamic_udp_peers: 3,
                max_udp_peer_map_entries: 10,
                ..Config::default()
            },
            sink,
            true,
        );

        for i in 1..=5u16 {
            driver.record_dynamic_udp_peer(EngineId(100 + u64::from(i)), test_peer_addr(5, i));
        }
        driver.tasks.shutdown().await;

        assert_eq!(
            driver.dynamic_peers.len(),
            3,
            "driver must enforce configured max_dynamic_udp_peers (3)"
        );
        assert_eq!(removed.lock().await.len(), 2);
    }

    #[tokio::test]
    async fn test_addr_to_engine_cap_preserves_static_peer_reverse_entries() {
        let added = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let removed = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let sink = Arc::new(RecordingPeerSink {
            added: added.clone(),
            removed: removed.clone(),
        });
        let (mut driver, _cmd_tx) = make_test_driver_with_config(
            Config {
                max_udp_peer_map_entries: 4,
                max_dynamic_udp_peers: 4,
                ..Config::default()
            },
            sink,
            true,
        );

        let static_1 = (EngineId(1), test_peer_addr(1, 1));
        let static_2 = (EngineId(2), test_peer_addr(1, 2));
        for &(eid, addr) in &[static_1, static_2] {
            driver.static_peers.insert(eid, addr);
            driver.engine_to_addr.insert(eid, addr);
            driver.addr_to_engine.insert(addr, eid);
        }

        // Fill addr_to_engine beyond max_udp_peer_map_entries (4): an existing dynamic peer
        // rebinding across multiple ports grows addr_to_engine past the cap without evicting
        // via engine_to_addr, triggering the addr_to_engine cap sweep.
        for i in 1..=6u16 {
            driver.record_dynamic_udp_peer(EngineId(500), test_peer_addr(6, i));
        }
        driver.tasks.shutdown().await;

        // Static reverse entries in addr_to_engine MUST be preserved after cap sweep.
        assert_eq!(
            driver.addr_to_engine.get(&static_1.1),
            Some(&static_1.0),
            "static peer 1 reverse mapping must survive addr_to_engine cap sweep"
        );
        assert_eq!(
            driver.addr_to_engine.get(&static_2.1),
            Some(&static_2.0),
            "static peer 2 reverse mapping must survive addr_to_engine cap sweep"
        );
    }
}
