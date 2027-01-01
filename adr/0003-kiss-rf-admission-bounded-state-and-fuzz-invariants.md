# ADR-0003: KISS-TCP/RF Peer Admission, Bounded State, Secret I/O, Fuzz Invariants, and CI Hardening

- **Status**: Accepted
- **Scope**: `ltp/src/bounded.rs`, `ltp/src/engine/`, `src/driver.rs`, `src/main.rs`, `src/session_store.rs`, `ltp/fuzz/`, `fuzz/`, `scripts/check-security.sh`, `.github/workflows/ci.yml`

## Context

Following the UDP peer authentication hardening introduced in [ADR-0002](0002-udp-peer-authentication-and-resource-bounds.md), a security review of `hardy-ltp` and `dtnpm-cla-ltp-kiss` highlighted five remaining defense-in-depth gaps:

1. **Unrestricted KISS-TCP/RF admission**: On shared RF channels (Direwolf, Mercury, ESP-NOW TNCs), inbound KISS-TCP Data frames from unconfigured `EngineId`s were admitted directly into the LTP engine without requiring explicit operator opt-in.
2. **Manual bound checks on internal state**: Outbound segment queues, per-session report serial deduplication sets, closed/cancelled session history caches, and dynamic UDP peer queues relied on ad-hoc length checks or parallel `VecDeque` + `BTreeSet` pairs that could drift over future changes, while `hardy-ltp` must remain `#![no_std]` + `alloc` with zero dependency on `dtnpm-core`.
3. **Duplicated secret-file and state-file I/O**: `src/main.rs` stored CLI bearer tokens in raw `String` values and re-implemented token-file size/permission checks, while `src/session_store.rs` maintained its own `libc`-backed `O_NOFOLLOW | O_NONBLOCK` file opening logic.
4. **Fuzzers lacking resource-bound assertions**: Existing fuzz targets (`engine_ops`, `cla_packet`) checked only for panics/crashes and did not assert memory/session/queue invariants or specifically target `GreenEob` slot release and out-of-scope `Report` handling.
5. **CI workflow hardening**: `.github/workflows/ci.yml` lacked top-level `permissions: {}` with job-scoped `contents: read`, `concurrency` cancellation, `persist-credentials: false` on every `actions/checkout`, and static GitHub Actions auditing via `zizmor`.

## Decisions

1. **Default-Deny KISS-TCP/RF Admission (`--allow-unidentified-rf`)**:
   - `Driver::run_kiss_tcp` rejects inbound KISS-TCP LTP segments whose resolved `EngineId` is not present in `static_peers` by default (`allow_unidentified_rf = false`), logging a warning.
   - Open RF/lab deployments can explicitly opt in via `LtpCla::with_allow_unidentified_rf(true)` or the CLI/environment flag `--allow-unidentified-rf` (`DTN_LTP_ALLOW_UNIDENTIFIED_RF`), which emits a startup warning.

2. **Type-Enforced Bounded Collections (`ltp/src/bounded.rs` and `dtnpm_core::bounded`)**:
   - Add a pure `#![no_std]` + `alloc` module `hardy_ltp::bounded` providing `BoundedVecDeque<T>` and `BoundedSet<T: Ord + Clone>` (clamping capacity `0` to `1` without panicking, lazy allocation, no dependency from `hardy-ltp` on `dtnpm-core`).
   - Enforce bounds by construction in `hardy-ltp`:
     - `Engine::outbound`: `BoundedVecDeque<(EngineId, Vec<u8>)>` sized from `EngineConfig::max_outbound_segments` using `push_back_or_drop`.
     - `SendSession::report_serials_seen`: `BoundedSet<u64>` sized from `EngineConfig::max_report_serials_seen` using `try_insert` (deduplicating repeats even at capacity and cancelling with `CancelReason::RxmtCycExc` on overflow).
     - `Engine::closed_recv_sessions` and `Engine::cancelled_sessions`: `BoundedSet<SessionId>` (capacity 1024) using `insert_evicting`, replacing dual `VecDeque` + `BTreeSet` fields.
   - In `src/driver.rs`, store `Driver::dynamic_peers` in `dtnpm_core::bounded::BoundedVecDeque<EngineId>` sized from `Config::max_dynamic_udp_peers` using `push_back_evicting_oldest`, guaranteeing FIFO eviction and BPA peer-route withdrawal by construction.
   - Expose all engine and driver resource caps in `Config` (YAML/TOML) and validate `max_block_size` in `LtpCla::cla_init` and `LtpCla::forward` prior to stream buffering.

3. **Shared `secrecy` & `dtnpm_core::secure_fs` Integration**:
   - Store `--token` (`DTN_HDY_TOKEN`) in `Args` (`src/main.rs`) as `Option<dtnpm_core::SecretString>` with derived `Debug` redaction (`REDACTED`) and zeroize-on-drop semantics, delegating `resolve_auth_token` to `dtnpm_core::secure_fs::resolve_cli_token` with `DEFAULT_MAX_TOKEN_FILE_BYTES`.
   - Migrate `src/session_store.rs` (`ensure_state_dir`, `read_state_u64`) to `dtnpm_core::secure_fs::{open_regular_nofollow, warn_if_permissive_mode}`, preserving atomic `O_NOFOLLOW | O_NONBLOCK` symlink/FIFO rejection and removing the direct `libc` dependency from `Cargo.toml`.
   - Enforce zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, and `unsafe` across all production code (`src/`, `ltp/src/`).

4. **Resource-Invariant Fuzzing (`ltp/fuzz`, `fuzz`)**:
   - Configure `ltp/fuzz/fuzz_targets/engine_ops.rs` with small deterministic bounds (`max_recv_sessions: 4`, `max_total_red_bytes: 512`, `max_outbound_segments: 16`, `max_report_serials_seen: 8`, `max_block_size: 256`) and assert after every operation:
     - `engine.active_recv_sessions() <= cfg.max_recv_sessions`
     - `engine.total_red_bytes() <= cfg.max_total_red_bytes`
     - `engine.total_red_bytes() == engine.sum_recv_red_bytes()` (and `0` when no receive sessions are active)
     - `engine.outbound_len() <= cfg.max_outbound_segments.max(1)`
     - `engine.max_active_report_serials_seen() <= cfg.max_report_serials_seen.max(1)`
   - Extend `fuzz/fuzz_targets/cla_packet.rs` with matching engine and live UDP CLA resource assertions plus structured checks for `GreenEob` (no receive-session slot leak) and out-of-scope `Report` segments (`lower_bound >= red_len`, zero pollution of `report_serials_seen`).

5. **CI & Security-Gate Hardening (`scripts/check-security.sh`, `.github/workflows/ci.yml`)**:
   - Extend `scripts/check-security.sh` with `zizmor --offline .github/workflows` (failing under `--strict` or in CI when absent or on any finding, emitting `[WARN]` locally when absent, and honoring `--staged-only`).
   - Harden `.github/workflows/ci.yml` with workflow `concurrency` (`cancel-in-progress: true`), workflow-level `permissions: {}` paired with per-job `permissions: { contents: read }`, `persist-credentials: false` on every `actions/checkout`, `step-security/harden-runner`, and cached SHA-256-verified `zizmor` v1.33.1 in `security-audit`.

## Consequences

- Both UDP and KISS-TCP/RF transports enforce default-deny peer admission with explicit, logged opt-ins for lab or open-channel deployments.
- Core protocol and driver memory limits are enforced structurally by bounded collection types while keeping `hardy-ltp` purely `#![no_std]` + `alloc`.
- Secret handling and TOCTOU-safe file opening are consolidated in `dtnpm-core`, eliminating duplicated platform code and direct `libc` coupling.
- Fuzz smoke tests continuously verify resource bounds and accounting coherence against adversarial inputs, and CI workflows are statically audited with `zizmor`.
