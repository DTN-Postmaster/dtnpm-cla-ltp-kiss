//! Configuration for the LTP Convergence Layer Adapter.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use std::vec::Vec;

use hardy_bpv7::eid::NodeId;
use hardy_ltp::types::EngineId;

fn default_udp_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 1113))
}

const fn default_mtu() -> usize {
    1400
}

const fn default_rtt() -> Duration {
    Duration::from_millis(500)
}

const fn default_ack_margin() -> Duration {
    Duration::from_millis(250)
}

const fn default_rtx_limit() -> u32 {
    10
}

const fn default_reconnect_initial() -> Duration {
    Duration::from_millis(500)
}

const fn default_reconnect_max() -> Duration {
    Duration::from_secs(30)
}

const fn default_burst_capacity() -> usize {
    2048
}

const fn default_turnaround_timeout() -> Duration {
    Duration::from_secs(3)
}

const fn default_dwell_time() -> Duration {
    Duration::from_millis(500)
}

const fn default_session_block_size() -> u64 {
    crate::session_store::DEFAULT_SESSION_BLOCK_SIZE
}

/// Default maximum LTP block / red-buffer size in octets (64 MiB).
pub const DEFAULT_MAX_BLOCK_SIZE: u64 = 64 * 1024 * 1024;
/// Default global cap on buffered red bytes across all receive sessions (64 MiB).
pub const DEFAULT_MAX_TOTAL_RED_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum concurrent active receive sessions.
pub const DEFAULT_MAX_RECV_SESSIONS: usize = 1024;
/// Default maximum distinct report serials tracked per send session.
pub const DEFAULT_MAX_REPORT_SERIALS_SEEN: usize = 256;
/// Default maximum queued outbound segments awaiting transmission.
pub const DEFAULT_MAX_OUTBOUND_SEGMENTS: usize = 4096;
/// Default maximum concurrent Green multi-segment reassemblies.
pub const DEFAULT_MAX_GREEN_REASSEMBLIES: usize = 64;
/// Default maximum Green bundle size in octets (16 MiB).
pub const DEFAULT_MAX_GREEN_BUNDLE_SIZE: usize = 16 * 1024 * 1024;
/// Default global cap on buffered Green reassembly bytes (32 MiB).
pub const DEFAULT_MAX_TOTAL_GREEN_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum dynamic UDP peers retained when unauthenticated UDP is enabled.
pub const DEFAULT_MAX_DYNAMIC_UDP_PEERS: usize = 256;
/// Default maximum UDP peer address map entries.
pub const DEFAULT_MAX_UDP_PEER_MAP_ENTRIES: usize = 1024;

const fn default_max_block_size() -> u64 {
    DEFAULT_MAX_BLOCK_SIZE
}

const fn default_max_total_red_bytes() -> usize {
    DEFAULT_MAX_TOTAL_RED_BYTES
}

const fn default_max_recv_sessions() -> usize {
    DEFAULT_MAX_RECV_SESSIONS
}

const fn default_max_report_serials_seen() -> usize {
    DEFAULT_MAX_REPORT_SERIALS_SEEN
}

const fn default_max_outbound_segments() -> usize {
    DEFAULT_MAX_OUTBOUND_SEGMENTS
}

const fn default_max_green_reassemblies() -> usize {
    DEFAULT_MAX_GREEN_REASSEMBLIES
}

const fn default_max_green_bundle_size() -> usize {
    DEFAULT_MAX_GREEN_BUNDLE_SIZE
}

const fn default_max_total_green_bytes() -> usize {
    DEFAULT_MAX_TOTAL_GREEN_BYTES
}

const fn default_max_dynamic_udp_peers() -> usize {
    DEFAULT_MAX_DYNAMIC_UDP_PEERS
}

const fn default_max_udp_peer_map_entries() -> usize {
    DEFAULT_MAX_UDP_PEER_MAP_ENTRIES
}

/// Turnaround pacing mode when operating over a half-duplex (simplex) radio channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum TurnaroundMode {
    /// Wait for incoming Report Segment (RS) from peer, with a fallback timeout (default).
    #[default]
    WaitForReport,
    /// Observe a fixed quiet duration (dwell time) after each Checkpoint before resuming.
    FixedDwell,
}

/// A configured remote peer mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub struct PeerEntry {
    /// Remote LTP Engine ID.
    pub engine_id: EngineId,
    /// Destination socket address for UDP or KISS connection.
    #[cfg_attr(feature = "serde", serde(default))]
    pub address: Option<SocketAddr>,
    /// Associated BPA Node ID.
    #[cfg_attr(feature = "serde", serde(default))]
    pub node_id: Option<NodeId>,
    /// Estimated nominal round-trip time for this peer (e.g. GEO ~500ms, cislunar ~3s).
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "dtnpm_core::duration::serde_duration_opt")
    )]
    pub rtt: Option<Duration>,
    /// Extra margin added to retransmission timers for this peer.
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "dtnpm_core::duration::serde_duration_opt")
    )]
    pub ack_margin: Option<Duration>,
    /// Allow this peer's source IP address to change dynamically over UDP.
    ///
    /// Disabled by default (`false`) to prevent cross-IP spoofing and routing hijacks.
    #[cfg_attr(feature = "serde", serde(default))]
    pub allow_ip_migration: bool,
}

impl Default for PeerEntry {
    fn default() -> Self {
        Self {
            engine_id: EngineId(0),
            address: None,
            node_id: None,
            rtt: None,
            ack_margin: None,
            allow_ip_migration: false,
        }
    }
}

/// The underlying link transport utilized by the LTP CLA.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "type", rename_all = "kebab-case"))]
pub enum TransportMode {
    /// Standard UDP datagram transport (RFC 7122).
    #[cfg_attr(feature = "serde", serde(rename = "udp", rename_all = "kebab-case"))]
    Udp {
        /// Local socket address to bind and listen on (e.g. `0.0.0.0:1113`).
        #[cfg_attr(feature = "serde", serde(default = "default_udp_bind"))]
        bind_addr: SocketAddr,
    },
    /// KISS over TCP framing for packet radio / TNC (e.g. Direwolf).
    #[cfg_attr(
        feature = "serde",
        serde(rename = "kiss-tcp", rename_all = "kebab-case")
    )]
    KissTcp {
        /// Remote KISS TCP server socket address (e.g. `127.0.0.1:8001`).
        server_addr: SocketAddr,
        /// Optional local address to bind when connecting out.
        #[cfg_attr(feature = "serde", serde(default))]
        bind_addr: Option<SocketAddr>,
        /// KISS port nibble (0..15, default 0).
        #[cfg_attr(feature = "serde", serde(default))]
        port: u8,
        /// Initial reconnect delay on connection loss (default 500ms).
        #[cfg_attr(
            feature = "serde",
            serde(
                default = "default_reconnect_initial",
                with = "dtnpm_core::duration::serde_duration"
            )
        )]
        reconnect_initial_delay: Duration,
        /// Maximum reconnect delay with exponential backoff (default 30s).
        #[cfg_attr(
            feature = "serde",
            serde(
                default = "default_reconnect_max",
                with = "dtnpm_core::duration::serde_duration"
            )
        )]
        reconnect_max_delay: Duration,
        /// Minimum frame length in bytes required by the underlying TNC (e.g. 15 for Direwolf).
        /// Defaults to 0 (no padding, preserving minimal frame size for modems like Mercury).
        #[cfg_attr(feature = "serde", serde(default))]
        min_frame_len: usize,
        /// Optional rate limit in bytes per second for the aggregate KISS stream (e.g. 1200 or 9600).
        /// If `None`, transmission is unthrottled.
        #[cfg_attr(feature = "serde", serde(default))]
        rate_limit_bytes_per_sec: Option<u64>,
        /// Maximum burst capacity in bytes for the leaky bucket. Defaults to 2048 bytes if rate limiting is enabled.
        #[cfg_attr(feature = "serde", serde(default = "default_burst_capacity"))]
        burst_capacity_bytes: usize,
        /// Enables half-duplex (simplex) channel pacing. When enabled, emitting a Checkpoint pauses the port.
        #[cfg_attr(feature = "serde", serde(default))]
        half_duplex: bool,
        /// Turnaround mode when operating in half-duplex. Defaults to `WaitForReport`.
        #[cfg_attr(feature = "serde", serde(default))]
        turnaround_mode: TurnaroundMode,
        /// Maximum timeout to wait for Report Segment before unblocking in `WaitForReport` mode (default: 3s).
        #[cfg_attr(
            feature = "serde",
            serde(
                default = "default_turnaround_timeout",
                with = "dtnpm_core::duration::serde_duration"
            )
        )]
        turnaround_timeout: Duration,
        /// Fixed quiet / dwell duration after each Checkpoint in `FixedDwell` mode (default: 500ms).
        #[cfg_attr(
            feature = "serde",
            serde(
                default = "default_dwell_time",
                with = "dtnpm_core::duration::serde_duration"
            )
        )]
        dwell_time: Duration,
        /// KISS `SetHardware (0x06)` dialect profile (default: `auto`).
        #[cfg_attr(feature = "serde", serde(default))]
        hardware_profile: dtnpm_core::kiss_hw::KissHardwareProfile,
    },
}

impl TransportMode {
    /// Helper to create a KISS TCP transport mode with standard reconnect defaults.
    #[must_use]
    pub fn kiss_tcp(server_addr: SocketAddr, port: u8) -> Self {
        Self::KissTcp {
            server_addr,
            bind_addr: None,
            port,
            reconnect_initial_delay: default_reconnect_initial(),
            reconnect_max_delay: default_reconnect_max(),
            min_frame_len: 0,
            rate_limit_bytes_per_sec: None,
            burst_capacity_bytes: default_burst_capacity(),
            half_duplex: false,
            turnaround_mode: TurnaroundMode::default(),
            turnaround_timeout: default_turnaround_timeout(),
            dwell_time: default_dwell_time(),
            hardware_profile: dtnpm_core::kiss_hw::KissHardwareProfile::Auto,
        }
    }

    /// Helper to create a KISS TCP transport mode with custom reconnect parameters.
    #[must_use]
    pub fn kiss_tcp_with_reconnect(
        server_addr: SocketAddr,
        port: u8,
        reconnect_initial_delay: Duration,
        reconnect_max_delay: Duration,
    ) -> Self {
        Self::KissTcp {
            server_addr,
            bind_addr: None,
            port,
            reconnect_initial_delay,
            reconnect_max_delay,
            min_frame_len: 0,
            rate_limit_bytes_per_sec: None,
            burst_capacity_bytes: default_burst_capacity(),
            half_duplex: false,
            turnaround_mode: TurnaroundMode::default(),
            turnaround_timeout: default_turnaround_timeout(),
            dwell_time: default_dwell_time(),
            hardware_profile: dtnpm_core::kiss_hw::KissHardwareProfile::Auto,
        }
    }

    /// Sets the minimum frame length in bytes for TNC compatibility.
    #[must_use]
    pub fn with_min_frame_len(mut self, min_len: usize) -> Self {
        if let Self::KissTcp {
            min_frame_len: ref mut len,
            ..
        } = self
        {
            *len = min_len;
        }
        self
    }

    /// Configures the leaky-bucket rate limiter.
    #[must_use]
    pub fn with_rate_limit(mut self, rate_bytes_per_sec: u64, burst_capacity: usize) -> Self {
        if let Self::KissTcp {
            rate_limit_bytes_per_sec: ref mut r,
            burst_capacity_bytes: ref mut b,
            ..
        } = self
        {
            *r = Some(rate_bytes_per_sec);
            *b = burst_capacity;
        }
        self
    }

    /// Configures half-duplex pacing with turnaround timeout.
    #[must_use]
    pub fn with_half_duplex(mut self, mode: TurnaroundMode, timeout: Duration) -> Self {
        if let Self::KissTcp {
            half_duplex: ref mut hd,
            turnaround_mode: ref mut tm,
            turnaround_timeout: ref mut to,
            ..
        } = self
        {
            *hd = true;
            *tm = mode;
            *to = timeout;
        }
        self
    }

    /// Configures fixed quiet / dwell time after Checkpoint.
    #[must_use]
    pub fn with_dwell_time(mut self, dwell: Duration) -> Self {
        if let Self::KissTcp {
            half_duplex: ref mut hd,
            turnaround_mode: ref mut tm,
            dwell_time: ref mut dt,
            ..
        } = self
        {
            *hd = true;
            *tm = TurnaroundMode::FixedDwell;
            *dt = dwell;
        }
        self
    }
}

/// Configuration settings for the LTP CLA.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default, rename_all = "kebab-case"))]
pub struct Config {
    /// Local LTP Engine ID.
    pub engine_id: EngineId,
    /// Link transport mode.
    pub transport: TransportMode,
    /// Maximum segment payload length in bytes (default 1400).
    #[cfg_attr(feature = "serde", serde(default = "default_mtu"))]
    pub max_segment_payload_len: usize,
    /// Estimated Round-Trip Time.
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_rtt", with = "dtnpm_core::duration::serde_duration")
    )]
    pub rtt: Duration,
    /// Remote acknowledgement processing margin.
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_ack_margin",
            with = "dtnpm_core::duration::serde_duration"
        )
    )]
    pub ack_margin: Duration,
    /// Checkpoint retransmission limit before cancellation.
    #[cfg_attr(feature = "serde", serde(default = "default_rtx_limit"))]
    pub checkpoint_rtx_limit: u32,
    /// Report retransmission limit before cancellation.
    #[cfg_attr(feature = "serde", serde(default = "default_rtx_limit"))]
    pub report_rtx_limit: u32,
    /// Pre-configured peer entries.
    #[cfg_attr(feature = "serde", serde(default))]
    pub peers: Vec<PeerEntry>,
    /// Directory for persisting per-`engine_id` LTP session counter state.
    ///
    /// When `None`, session numbers are kept in memory only (unless overridden by
    /// `initial_session_number`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub session_state_dir: Option<PathBuf>,
    /// Number of session IDs reserved per atomic state write (default 1000).
    #[cfg_attr(feature = "serde", serde(default = "default_session_block_size"))]
    pub session_block_size: u64,
    /// Optional minimum starting session number floor (must be >= 1).
    #[cfg_attr(feature = "serde", serde(default))]
    pub initial_session_number: Option<u64>,
    /// Maximum allowed LTP block / red-buffer size in octets (default 64 MiB).
    #[cfg_attr(feature = "serde", serde(default = "default_max_block_size"))]
    pub max_block_size: u64,
    /// Maximum aggregate red bytes buffered across all receive sessions (default 64 MiB).
    #[cfg_attr(feature = "serde", serde(default = "default_max_total_red_bytes"))]
    pub max_total_red_bytes: usize,
    /// Maximum concurrent active receive sessions (default 1024).
    #[cfg_attr(feature = "serde", serde(default = "default_max_recv_sessions"))]
    pub max_recv_sessions: usize,
    /// Maximum distinct report serials tracked per send session (default 256).
    #[cfg_attr(feature = "serde", serde(default = "default_max_report_serials_seen"))]
    pub max_report_serials_seen: usize,
    /// Maximum queued outbound encoded segments awaiting transmission (default 4096).
    #[cfg_attr(feature = "serde", serde(default = "default_max_outbound_segments"))]
    pub max_outbound_segments: usize,
    /// Maximum concurrent Green multi-segment reassemblies (default 64).
    #[cfg_attr(feature = "serde", serde(default = "default_max_green_reassemblies"))]
    pub max_green_reassemblies: usize,
    /// Maximum Green bundle size in octets (default 16 MiB).
    #[cfg_attr(feature = "serde", serde(default = "default_max_green_bundle_size"))]
    pub max_green_bundle_size: usize,
    /// Maximum aggregate Green reassembly bytes buffered across all sessions (default 32 MiB).
    #[cfg_attr(feature = "serde", serde(default = "default_max_total_green_bytes"))]
    pub max_total_green_bytes: usize,
    /// Maximum dynamic UDP peers retained when unauthenticated UDP is enabled (default 256).
    #[cfg_attr(feature = "serde", serde(default = "default_max_dynamic_udp_peers"))]
    pub max_dynamic_udp_peers: usize,
    /// Maximum UDP peer address map entries (default 1024).
    #[cfg_attr(feature = "serde", serde(default = "default_max_udp_peer_map_entries"))]
    pub max_udp_peer_map_entries: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            engine_id: EngineId(1),
            transport: TransportMode::Udp {
                bind_addr: default_udp_bind(),
            },
            max_segment_payload_len: default_mtu(),
            rtt: default_rtt(),
            ack_margin: default_ack_margin(),
            checkpoint_rtx_limit: default_rtx_limit(),
            report_rtx_limit: default_rtx_limit(),
            peers: Vec::new(),
            session_state_dir: None,
            session_block_size: default_session_block_size(),
            initial_session_number: None,
            max_block_size: default_max_block_size(),
            max_total_red_bytes: default_max_total_red_bytes(),
            max_recv_sessions: default_max_recv_sessions(),
            max_report_serials_seen: default_max_report_serials_seen(),
            max_outbound_segments: default_max_outbound_segments(),
            max_green_reassemblies: default_max_green_reassemblies(),
            max_green_bundle_size: default_max_green_bundle_size(),
            max_total_green_bytes: default_max_total_green_bytes(),
            max_dynamic_udp_peers: default_max_dynamic_udp_peers(),
            max_udp_peer_map_entries: default_max_udp_peer_map_entries(),
        }
    }
}

#[cfg(all(test, feature = "serde"))]
mod tests {
    use super::*;

    #[test]
    fn test_serde_kiss_tcp_pacing_config() {
        let yaml_str = r#"
type: kiss-tcp
server-addr: "127.0.0.1:8100"
port: 1
min-frame-len: 15
rate-limit-bytes-per-sec: 1200
burst-capacity-bytes: 1024
half-duplex: true
turnaround-mode: fixed-dwell
turnaround-timeout: 4s
dwell-time: 750ms
"#;
        let transport: TransportMode = yaml_serde::from_str(yaml_str).unwrap();
        match transport {
            TransportMode::KissTcp {
                server_addr,
                port,
                min_frame_len,
                rate_limit_bytes_per_sec,
                burst_capacity_bytes,
                half_duplex,
                turnaround_mode,
                turnaround_timeout,
                dwell_time,
                ..
            } => {
                assert_eq!(server_addr, "127.0.0.1:8100".parse().unwrap());
                assert_eq!(port, 1);
                assert_eq!(min_frame_len, 15);
                assert_eq!(rate_limit_bytes_per_sec, Some(1200));
                assert_eq!(burst_capacity_bytes, 1024);
                assert!(half_duplex);
                assert_eq!(turnaround_mode, TurnaroundMode::FixedDwell);
                assert_eq!(turnaround_timeout, Duration::from_secs(4));
                assert_eq!(dwell_time, Duration::from_millis(750));
            }
            _ => panic!("Expected KissTcp"),
        }
    }

    #[test]
    fn test_serde_config_session_persistence_fields() {
        let minimal_yaml = r#"
engine-id: 7
"#;
        let cfg_default: Config = yaml_serde::from_str(minimal_yaml).unwrap();
        assert_eq!(cfg_default.engine_id, EngineId(7));
        assert_eq!(cfg_default.session_state_dir, None);
        assert_eq!(
            cfg_default.session_block_size,
            crate::session_store::DEFAULT_SESSION_BLOCK_SIZE
        );
        assert_eq!(cfg_default.initial_session_number, None);

        let custom_yaml = r#"
engine-id: 42
session-state-dir: /var/lib/dtnpm/ltp-state
session-block-size: 250
initial-session-number: 9001
"#;
        let cfg_custom: Config = yaml_serde::from_str(custom_yaml).unwrap();
        assert_eq!(cfg_custom.engine_id, EngineId(42));
        assert_eq!(
            cfg_custom.session_state_dir,
            Some(PathBuf::from("/var/lib/dtnpm/ltp-state"))
        );
        assert_eq!(cfg_custom.session_block_size, 250);
        assert_eq!(cfg_custom.initial_session_number, Some(9001));
    }

    #[test]
    fn test_serde_config_resource_bounds_yaml_and_toml() {
        let minimal_yaml = "engine-id: 1\n";
        let cfg_default: Config = yaml_serde::from_str(minimal_yaml).unwrap();
        assert_eq!(cfg_default.max_block_size, DEFAULT_MAX_BLOCK_SIZE);
        assert_eq!(cfg_default.max_total_red_bytes, DEFAULT_MAX_TOTAL_RED_BYTES);
        assert_eq!(cfg_default.max_recv_sessions, DEFAULT_MAX_RECV_SESSIONS);
        assert_eq!(
            cfg_default.max_report_serials_seen,
            DEFAULT_MAX_REPORT_SERIALS_SEEN
        );
        assert_eq!(
            cfg_default.max_outbound_segments,
            DEFAULT_MAX_OUTBOUND_SEGMENTS
        );
        assert_eq!(
            cfg_default.max_green_reassemblies,
            DEFAULT_MAX_GREEN_REASSEMBLIES
        );
        assert_eq!(
            cfg_default.max_green_bundle_size,
            DEFAULT_MAX_GREEN_BUNDLE_SIZE
        );
        assert_eq!(
            cfg_default.max_total_green_bytes,
            DEFAULT_MAX_TOTAL_GREEN_BYTES
        );
        assert_eq!(
            cfg_default.max_dynamic_udp_peers,
            DEFAULT_MAX_DYNAMIC_UDP_PEERS
        );
        assert_eq!(
            cfg_default.max_udp_peer_map_entries,
            DEFAULT_MAX_UDP_PEER_MAP_ENTRIES
        );

        let custom_yaml = r#"
engine-id: 9
max-block-size: 1048576
max-total-red-bytes: 2097152
max-recv-sessions: 128
max-report-serials-seen: 64
max-outbound-segments: 512
max-green-reassemblies: 16
max-green-bundle-size: 262144
max-total-green-bytes: 524288
max-dynamic-udp-peers: 32
max-udp-peer-map-entries: 128
"#;
        let cfg_custom: Config = yaml_serde::from_str(custom_yaml).unwrap();
        assert_eq!(cfg_custom.engine_id, EngineId(9));
        assert_eq!(cfg_custom.max_block_size, 1_048_576);
        assert_eq!(cfg_custom.max_total_red_bytes, 2_097_152);
        assert_eq!(cfg_custom.max_recv_sessions, 128);
        assert_eq!(cfg_custom.max_report_serials_seen, 64);
        assert_eq!(cfg_custom.max_outbound_segments, 512);
        assert_eq!(cfg_custom.max_green_reassemblies, 16);
        assert_eq!(cfg_custom.max_green_bundle_size, 262_144);
        assert_eq!(cfg_custom.max_total_green_bytes, 524_288);
        assert_eq!(cfg_custom.max_dynamic_udp_peers, 32);
        assert_eq!(cfg_custom.max_udp_peer_map_entries, 128);

        #[cfg(feature = "cli")]
        {
            let minimal_toml = "engine-id = 2\n";
            let cfg_toml_default: Config = toml::from_str(minimal_toml).unwrap();
            assert_eq!(cfg_toml_default.max_block_size, DEFAULT_MAX_BLOCK_SIZE);
            assert_eq!(
                cfg_toml_default.max_total_red_bytes,
                DEFAULT_MAX_TOTAL_RED_BYTES
            );
            assert_eq!(
                cfg_toml_default.max_recv_sessions,
                DEFAULT_MAX_RECV_SESSIONS
            );
            assert_eq!(
                cfg_toml_default.max_report_serials_seen,
                DEFAULT_MAX_REPORT_SERIALS_SEEN
            );
            assert_eq!(
                cfg_toml_default.max_outbound_segments,
                DEFAULT_MAX_OUTBOUND_SEGMENTS
            );
            assert_eq!(
                cfg_toml_default.max_green_reassemblies,
                DEFAULT_MAX_GREEN_REASSEMBLIES
            );
            assert_eq!(
                cfg_toml_default.max_green_bundle_size,
                DEFAULT_MAX_GREEN_BUNDLE_SIZE
            );
            assert_eq!(
                cfg_toml_default.max_total_green_bytes,
                DEFAULT_MAX_TOTAL_GREEN_BYTES
            );
            assert_eq!(
                cfg_toml_default.max_dynamic_udp_peers,
                DEFAULT_MAX_DYNAMIC_UDP_PEERS
            );
            assert_eq!(
                cfg_toml_default.max_udp_peer_map_entries,
                DEFAULT_MAX_UDP_PEER_MAP_ENTRIES
            );

            let custom_toml = r#"
engine-id = 11
max-block-size = 4096
max-total-red-bytes = 8192
max-recv-sessions = 32
max-report-serials-seen = 16
max-outbound-segments = 64
max-green-reassemblies = 8
max-green-bundle-size = 2048
max-total-green-bytes = 4096
max-dynamic-udp-peers = 4
max-udp-peer-map-entries = 16
"#;
            let cfg_toml_custom: Config = toml::from_str(custom_toml).unwrap();
            assert_eq!(cfg_toml_custom.engine_id, EngineId(11));
            assert_eq!(cfg_toml_custom.max_block_size, 4096);
            assert_eq!(cfg_toml_custom.max_total_red_bytes, 8192);
            assert_eq!(cfg_toml_custom.max_recv_sessions, 32);
            assert_eq!(cfg_toml_custom.max_report_serials_seen, 16);
            assert_eq!(cfg_toml_custom.max_outbound_segments, 64);
            assert_eq!(cfg_toml_custom.max_green_reassemblies, 8);
            assert_eq!(cfg_toml_custom.max_green_bundle_size, 2048);
            assert_eq!(cfg_toml_custom.max_total_green_bytes, 4096);
            assert_eq!(cfg_toml_custom.max_dynamic_udp_peers, 4);
            assert_eq!(cfg_toml_custom.max_udp_peer_map_entries, 16);
        }
    }
}
