//! BPA Convergence Layer Adapter implementation for LTP and KISS.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{RwLock, mpsc, oneshot, watch};
use tracing::{debug, info};

use hardy_async::TaskPool;
use hardy_bpa::async_trait;
use hardy_bpa::cla::{
    Cla, ClaAddress, ClaInit, ForwardBundleResult, Result as ClaResult, Segment, Sink,
};
use hardy_bpa::stream::{Receiver, buffer_stream};
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;
use hardy_ltp::types::EngineId;

use crate::config::Config;
use crate::driver::{Driver, DriverCommand, LtpDriverSnapshot};
use crate::error::{Error, Result};

/// Inner state of the LTP CLA.
struct ClaInner {
    sink: Arc<dyn Sink>,
    tasks: Arc<TaskPool>,
    cmd_tx: mpsc::Sender<DriverCommand>,
    abort_notify: Arc<tokio::sync::Notify>,
    telemetry_rx: watch::Receiver<LtpDriverSnapshot>,
    local_addr: SocketAddr,
    max_bundle_size: Option<NonZeroU64>,
    _driver_handle: tokio::task::JoinHandle<()>,
}

/// Converts an LTP [`EngineId`] into its canonical Hardy [`ClaAddress`].
#[must_use]
pub fn engine_id_to_cla_address(engine_id: EngineId) -> ClaAddress {
    ClaAddress::Private(Bytes::copy_from_slice(&engine_id.0.to_be_bytes()))
}

/// Attempts to parse an LTP [`EngineId`] from a [`ClaAddress`].
#[must_use]
pub fn cla_address_to_engine_id(cla_addr: &ClaAddress) -> Option<EngineId> {
    match cla_addr {
        ClaAddress::Private(b) if b.len() == 8 => {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(b);
            Some(EngineId(u64::from_be_bytes(arr)))
        }
        _ => None,
    }
}

/// The Licklider Transmission Protocol Convergence Layer Adapter.
pub struct LtpCla {
    config: Config,
    allow_unauthenticated_udp: bool,
    allow_unidentified_rf: bool,
    inner: Arc<RwLock<Option<ClaInner>>>,
    last_startup_snapshot: Arc<RwLock<Option<LtpDriverSnapshot>>>,
    peer_mappings: Arc<RwLock<HashMap<ClaAddress, EngineId>>>,
    peer_timings: Arc<RwLock<HashMap<EngineId, (Duration, Duration)>>>,
    initial_paused: Arc<std::sync::atomic::AtomicBool>,
}

impl LtpCla {
    /// Creates a new LTP CLA instance with the given configuration.
    #[must_use]
    pub fn new(config: Config) -> Self {
        let mut peer_timings = HashMap::new();
        for peer in &config.peers {
            if let (Some(rtt), Some(ack_margin)) = (peer.rtt, peer.ack_margin) {
                peer_timings.insert(peer.engine_id, (rtt, ack_margin));
            }
        }
        Self {
            config,
            allow_unauthenticated_udp: false,
            allow_unidentified_rf: false,
            inner: Arc::new(RwLock::new(None)),
            last_startup_snapshot: Arc::new(RwLock::new(None)),
            peer_mappings: Arc::new(RwLock::new(HashMap::new())),
            peer_timings: Arc::new(RwLock::new(peer_timings)),
            initial_paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Configures whether the driver starts dormant/paused before `on_register` is called.
    pub fn set_initial_paused(&self, paused: bool) {
        self.initial_paused
            .store(paused, std::sync::atomic::Ordering::Release);
    }

    /// Enables or disables unauthenticated dynamic UDP peer discovery and cross-IP peer migrations.
    ///
    /// Disabled by default (`false`) to protect against UDP source spoofing and peer routing hijacks.
    #[must_use]
    pub fn with_allow_unauthenticated_udp(mut self, allow: bool) -> Self {
        self.allow_unauthenticated_udp = allow;
        self
    }

    /// Enables or disables accepting inbound KISS-TCP/RF LTP segments from unconfigured `EngineId`s.
    ///
    /// Disabled by default (`false`) to reject unidentified stations on shared RF channels.
    #[must_use]
    pub fn with_allow_unidentified_rf(mut self, allow: bool) -> Self {
        self.allow_unidentified_rf = allow;
        self
    }

    /// Configures the directory used to persist per-`engine_id` LTP session counters.
    #[must_use]
    pub fn with_session_state_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.config.session_state_dir = Some(dir.into());
        self
    }

    /// Configures the block size for persistent LTP session counter reservation.
    #[must_use]
    pub fn with_session_block_size(mut self, block_size: u64) -> Self {
        self.config.session_block_size =
            block_size.clamp(1, crate::session_store::MAX_SESSION_BLOCK_SIZE);
        self
    }

    /// Configures a minimum starting session number floor (clamped to `>= 1`).
    #[must_use]
    pub fn with_initial_session_number(mut self, initial: u64) -> Self {
        self.config.initial_session_number = Some(initial.max(1));
        self
    }

    /// Returns the local bound socket address once registered.
    pub async fn local_addr(&self) -> Result<SocketAddr> {
        let inner_guard = self.inner.read().await;
        let inner = inner_guard.as_ref().ok_or(Error::NotRegistered)?;
        Ok(inner.local_addr)
    }

    /// Returns the currently configured timing (RTT, ACK margin) for a peer, if set.
    pub async fn peer_timing(&self, engine_id: EngineId) -> Option<(Duration, Duration)> {
        self.peer_timings.read().await.get(&engine_id).copied()
    }

    /// Maximum single-bundle byte size that can fit both `max_block_size` and the engine's
    /// atomic outbound data queue capacity.
    #[must_use]
    fn effective_max_single_block_size(&self) -> u64 {
        hardy_ltp::engine::Engine::max_single_block_bytes(
            self.config.max_block_size,
            self.config.max_segment_payload_len,
            self.config.max_outbound_segments,
        )
    }

    /// Returns the initialisation parameters for registering this CLA with the BPA.
    ///
    /// Declares 2 lanes:
    /// - Lane 0: Red data (reliable, fully acknowledged)
    /// - Lane 1: Green data (unreliable datagram, no acknowledgments)
    #[must_use]
    pub fn cla_init(&self) -> ClaInit {
        ClaInit {
            address_type: None,
            lane_count: NonZeroU32::new(2),
            max_bundle_size: NonZeroU64::new(self.effective_max_single_block_size()),
        }
    }

    /// Registers a peer address to Engine ID mapping and notifies the driver.
    pub async fn register_peer(
        &self,
        engine_id: EngineId,
        addr: SocketAddr,
        node_id: Option<NodeId>,
    ) -> Result<()> {
        let cla_addr = engine_id_to_cla_address(engine_id);
        {
            let mut mappings = self.peer_mappings.write().await;
            mappings.insert(cla_addr.clone(), engine_id);
            mappings.insert(ClaAddress::Tcp(addr), engine_id);
        }

        let inner_refs = {
            let inner_guard = self.inner.read().await;
            inner_guard
                .as_ref()
                .map(|inner| (inner.sink.clone(), inner.cmd_tx.clone()))
        };
        if let Some((sink, cmd_tx)) = inner_refs {
            if let Some(ref nid) = node_id {
                let _ = sink.add_peer(cla_addr, std::slice::from_ref(nid)).await;
            }
            cmd_tx
                .send(DriverCommand::RegisterPeer {
                    engine_id,
                    addr,
                    node_id,
                })
                .await
                .map_err(|_| Error::DriverClosed)?;
        }

        Ok(())
    }

    /// Unregisters a peer and removes it from the BPA routing table.
    pub async fn unregister_peer(&self, engine_id: EngineId) -> Result<()> {
        let cla_addr = engine_id_to_cla_address(engine_id);
        self.peer_mappings
            .write()
            .await
            .retain(|_, &mut mapped| mapped != engine_id);
        self.peer_timings.write().await.remove(&engine_id);

        let inner_refs = {
            let inner_guard = self.inner.read().await;
            inner_guard
                .as_ref()
                .map(|inner| (inner.sink.clone(), inner.cmd_tx.clone()))
        };
        if let Some((sink, cmd_tx)) = inner_refs {
            let _ = sink.remove_peer(&cla_addr).await;
            cmd_tx
                .send(DriverCommand::UnregisterPeer { engine_id })
                .await
                .map_err(|_| Error::DriverClosed)?;
        }

        Ok(())
    }

    /// Configures or dynamically updates the round-trip time and ACK margin for a remote peer engine (e.g. from TVR).
    pub async fn set_peer_timing(
        &self,
        engine_id: EngineId,
        rtt: Duration,
        ack_margin: Duration,
    ) -> Result<()> {
        self.peer_timings
            .write()
            .await
            .insert(engine_id, (rtt, ack_margin));
        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            inner_guard.as_ref().map(|inner| inner.cmd_tx.clone())
        };
        if let Some(cmd_tx) = cmd_tx {
            cmd_tx
                .send(DriverCommand::SetPeerTiming {
                    engine_id,
                    rtt,
                    ack_margin,
                })
                .await
                .map_err(|_| Error::DriverClosed)?;
        }
        Ok(())
    }

    /// Returns the latest telemetry snapshot from the LTP driver.
    pub async fn telemetry_snapshot(&self) -> LtpDriverSnapshot {
        let inner_guard = self.inner.read().await;
        if let Some(ref inner) = *inner_guard {
            inner.telemetry_rx.borrow().clone()
        } else if let Some(ref startup_snap) = *self.last_startup_snapshot.read().await {
            startup_snap.clone()
        } else {
            let mut snap = LtpDriverSnapshot::default();
            if let crate::config::TransportMode::KissTcp {
                hardware_profile, ..
            } = self.config.transport
            {
                snap.kiss_hw =
                    dtnpm_core::kiss_hw::KissHardwareState::with_profile(hardware_profile);
            }
            snap
        }
    }

    /// Sends a KISS `SetHardware (0x06)` or timing command to the LTP KISS driver.
    pub async fn apply_kiss_hardware(
        &self,
        req: dtnpm_core::kiss_hw::KissHardwareRequest,
    ) -> std::result::Result<(), String> {
        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "LTP CLA not registered".to_string())?;
            inner.cmd_tx.clone()
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::ApplyKissHardware { req, reply_tx })
            .await
            .map_err(|_| "LTP driver closed".to_string())?;
        reply_rx
            .await
            .map_err(|_| "LTP driver dropped reply".to_string())?
    }

    /// Aborts any active LTP TX sessions.
    pub async fn abort_active_sessions(&self) -> std::result::Result<(), String> {
        let (cmd_tx, abort_notify) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "LTP CLA not registered".to_string())?;
            (inner.cmd_tx.clone(), inner.abort_notify.clone())
        };
        abort_notify.notify_waiters();
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::AbortActiveSessions { reply_tx })
            .await
            .map_err(|_| "LTP driver closed".to_string())?;
        let _ = reply_rx.await;
        Ok(())
    }

    /// Pauses the driver (`PAUSED_BY_USER`): aborts active TX sessions, drops inbound segments,
    /// rejects outbound forwards, and resets reconnect backoff.
    pub async fn pause(&self) -> std::result::Result<(), String> {
        let (cmd_tx, abort_notify) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "LTP CLA not registered".to_string())?;
            (inner.cmd_tx.clone(), inner.abort_notify.clone())
        };
        abort_notify.notify_waiters();
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Pause { reply_tx })
            .await
            .map_err(|_| "LTP driver closed".to_string())?;
        let _ = reply_rx.await;
        Ok(())
    }

    /// Resumes the driver from `PAUSED_BY_USER`, re-enabling inbound/outbound and resetting backoff.
    pub async fn resume(&self) -> std::result::Result<(), String> {
        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "LTP CLA not registered".to_string())?;
            inner.cmd_tx.clone()
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Resume { reply_tx })
            .await
            .map_err(|_| "LTP driver closed".to_string())?;
        let _ = reply_rx.await;
        Ok(())
    }

    /// Unregisters this CLA from the BPA and shuts down the background driver.
    pub async fn unregister(&self) {
        let inner = {
            let mut inner_guard = self.inner.write().await;
            inner_guard.take()
        };
        if let Some(inner) = inner {
            inner.sink.unregister().await;
            inner.abort_notify.notify_waiters();
            let _ = inner.cmd_tx.send(DriverCommand::Shutdown).await;
            let _ = inner._driver_handle.await;
            inner.tasks.shutdown().await;
        }
    }
}

#[async_trait]
impl Cla for LtpCla {
    async fn on_register(
        &self,
        sink: Box<dyn Sink>,
        _node_ids: &[NodeId],
        max_bundle_size: Option<NonZeroU64>,
    ) {
        info!(
            "registering LTP CLA (Engine ID {}) with BPA",
            self.config.engine_id
        );
        let sink: Arc<dyn Sink> = sink.into();
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (addr_tx, addr_rx) = oneshot::channel();

        let tasks = Arc::new(TaskPool::new());
        let abort_notify = Arc::new(tokio::sync::Notify::new());
        let (telemetry_tx, telemetry_rx) = watch::channel(LtpDriverSnapshot::default());
        let driver_handle = Driver::spawn(
            self.config.clone(),
            self.allow_unauthenticated_udp,
            self.allow_unidentified_rf,
            sink.clone(),
            cmd_rx,
            abort_notify.clone(),
            addr_tx,
            tasks.clone(),
            telemetry_tx,
            self.initial_paused
                .load(std::sync::atomic::Ordering::Acquire),
        );
        *self.last_startup_snapshot.write().await = None;
        let local_addr = match addr_rx.await {
            Ok(Ok(addr)) => addr,
            Ok(Err(e)) => {
                tracing::error!("LTP CLA driver failed to start: {e}");
                let mut snap = telemetry_rx.borrow().clone();
                if snap.last_error.is_none() {
                    snap.last_error = Some(format!("LTP CLA driver failed to start: {e}"));
                }
                *self.last_startup_snapshot.write().await = Some(snap);
                return;
            }
            Err(_) => {
                tracing::error!("LTP CLA driver dropped address channel without reporting");
                let mut snap = telemetry_rx.borrow().clone();
                if snap.last_error.is_none() {
                    snap.last_error = Some(
                        "LTP CLA driver dropped address channel without reporting".to_string(),
                    );
                }
                *self.last_startup_snapshot.write().await = Some(snap);
                return;
            }
        };

        // Pre-populate driver with configured peers from config
        let default_server_addr = match &self.config.transport {
            crate::config::TransportMode::KissTcp { server_addr, .. } => Some(*server_addr),
            crate::config::TransportMode::Udp { .. } => None,
        };

        for peer in &self.config.peers {
            let cla_addr = engine_id_to_cla_address(peer.engine_id);
            {
                let mut mappings = self.peer_mappings.write().await;
                mappings.insert(cla_addr.clone(), peer.engine_id);
                if let Some(addr) = peer.address {
                    mappings.insert(ClaAddress::Tcp(addr), peer.engine_id);
                }
            }
            if let Some(ref node_id) = peer.node_id {
                let _ = sink.add_peer(cla_addr, std::slice::from_ref(node_id)).await;
            }
            if let Some(addr) = peer.address.or(default_server_addr) {
                let _ = cmd_tx
                    .send(DriverCommand::RegisterPeer {
                        engine_id: peer.engine_id,
                        addr,
                        node_id: peer.node_id.clone(),
                    })
                    .await;
            }
            if let (Some(rtt), Some(ack_margin)) = (peer.rtt, peer.ack_margin) {
                let _ = cmd_tx
                    .send(DriverCommand::SetPeerTiming {
                        engine_id: peer.engine_id,
                        rtt,
                        ack_margin,
                    })
                    .await;
            }
        }

        // Pre-populate driver with any dynamically configured peer mappings
        let mappings = self.peer_mappings.read().await;
        for (cla_addr, &engine_id) in mappings.iter() {
            if let ClaAddress::Tcp(addr) = cla_addr {
                let _ = cmd_tx
                    .send(DriverCommand::RegisterPeer {
                        engine_id,
                        addr: *addr,
                        node_id: None,
                    })
                    .await;
            }
        }

        let timings = self.peer_timings.read().await;
        for (&engine_id, &(rtt, ack_margin)) in timings.iter() {
            let _ = cmd_tx
                .send(DriverCommand::SetPeerTiming {
                    engine_id,
                    rtt,
                    ack_margin,
                })
                .await;
        }

        let mut inner_guard = self.inner.write().await;
        *inner_guard = Some(ClaInner {
            sink,
            tasks,
            cmd_tx,
            abort_notify,
            telemetry_rx,
            local_addr,
            max_bundle_size,
            _driver_handle: driver_handle,
        });
    }

    async fn on_unregister(&self) {
        info!("unregistering LTP CLA from BPA");
        let inner = {
            let mut inner_guard = self.inner.write().await;
            inner_guard.take()
        };
        if let Some(inner) = inner {
            inner.abort_notify.notify_waiters();
            let _ = inner.cmd_tx.send(DriverCommand::Shutdown).await;
            let _ = inner._driver_handle.await;
            inner.tasks.shutdown().await;
        }
    }

    async fn forward(
        &self,
        lane: Option<u32>,
        cla_addr: &ClaAddress,
        bundle_id: &Id,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<ForwardBundleResult> {
        let (cmd_tx, max_bundle_size) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or(hardy_bpa::cla::Error::Disconnected)?;
            (inner.cmd_tx.clone(), inner.max_bundle_size)
        };

        let local_cap = self.effective_max_single_block_size();
        let effective_cap = max_bundle_size.map_or(local_cap, |c| c.get().min(local_cap));
        if total_len > effective_cap {
            return Err(hardy_bpa::cla::Error::PayloadTooLarge {
                size: total_len,
                max: effective_cap,
            });
        }

        // Resolve destination EngineId
        let destination_engine = {
            let mappings = self.peer_mappings.read().await;
            if let Some(&id) = mappings.get(cla_addr) {
                id
            } else if let Some(id) = cla_address_to_engine_id(cla_addr) {
                id
            } else {
                return Ok(ForwardBundleResult::NoNeighbour);
            }
        };

        // Reliability class mapping via lanes:
        // - Lane 1: Green data (unreliable datagram, red_len = 0)
        // - Lane 0 / None: Red data (reliable transfer, red_len = total_len)
        let red_len = match lane {
            Some(1) => 0,
            _ => total_len,
        };

        debug!(
            "buffering bundle {bundle_id} ({total_len} bytes, red_len {red_len}) for LTP transmission to {destination_engine:?}"
        );
        let bundle_bytes = buffer_stream(stream, total_len).await?;

        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Forward {
                bundle_id: bundle_id.clone(),
                destination_engine,
                data: bundle_bytes,
                red_len,
                reply_tx,
            })
            .await
            .map_err(|_| hardy_bpa::cla::Error::from(crate::error::Error::DriverClosed))?;

        let outcome = reply_rx
            .await
            .map_err(|_| hardy_bpa::cla::Error::from(crate::error::Error::DriverClosed))?
            .map_err(hardy_bpa::cla::Error::from)?;

        Ok(outcome)
    }
}
