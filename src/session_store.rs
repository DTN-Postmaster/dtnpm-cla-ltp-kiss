//! Persistent per-engine LTP session counter allocator (RFC 5326 §3.1.2).
//!
//! Uses ION-style block reservation: on startup (and whenever the current
//! in-memory block is exhausted), the upper bound `next_block_start` is
//! atomically persisted to disk before any session in that block is emitted.
//! On a clean shutdown, the exact next unallocated session number is persisted
//! to avoid wasting the unused tail of the current block, while a crash still
//! guarantees monotonic non-regression above all previously emitted sessions.

use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dtnpm_core::secure_fs::{open_regular_nofollow, warn_if_permissive_mode};
use hardy_ltp::types::EngineId;

/// Default number of LTP session numbers reserved per persistent disk write.
pub const DEFAULT_SESSION_BLOCK_SIZE: u64 = 1000;

/// Maximum allowed block size to prevent wrap-around collisions on crash recovery.
pub const MAX_SESSION_BLOCK_SIZE: u64 = 1_000_000;

/// Maximum byte length accepted when reading a persisted session state file.
const MAX_STATE_FILE_BYTES: u64 = 64;

/// Adds `delta` to `base` in non-zero `u64` space (`1..=u64::MAX`), skipping `0` on wrap-around.
#[must_use]
fn advance_nonzero(base: u64, delta: u64) -> u64 {
    let base_zero_based = u128::from(base.max(1) - 1);
    let modulus = u128::from(u64::MAX);
    (((base_zero_based + u128::from(delta)) % modulus) as u64) + 1
}

/// Computes the forward modular distance from `from` to `to` in non-zero `u64` space
/// (`1..=u64::MAX`, modulus `u64::MAX`).
#[must_use]
fn cyclic_distance_nonzero(from: u64, to: u64) -> u64 {
    let f = u128::from(from.max(1) - 1);
    let t = u128::from(to.max(1) - 1);
    let m = u128::from(u64::MAX);
    ((t + m - f) % m) as u64
}

/// Returns `true` if `candidate` is strictly ahead of `reference` in cyclic non-zero `u64`
/// session space (`1..=u64::MAX`), handling wrap-around across `u64::MAX -> 1`.
#[must_use]
fn is_cyclic_ahead(candidate: u64, reference: u64) -> bool {
    let dist = cyclic_distance_nonzero(reference, candidate);
    dist > 0 && dist <= (u64::MAX / 2)
}

/// Ensures `dir` exists, using `0o700` permissions on Unix when creating new directories.
/// Emits a warning on Unix if an existing directory has group/world permissions (`mode & 0o077 != 0`).
fn ensure_state_dir(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;

    warn_if_permissive_mode(dir, "LTP session state directory");

    Ok(())
}

/// Reads and parses a persisted `u64` session counter without following symlinks or
/// allocating unbounded memory. Returns `Ok(None)` if the file does not exist.
fn read_state_u64(path: &Path) -> io::Result<Option<u64>> {
    let file = match open_regular_nofollow(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => return Err(err),
        Err(err) => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "LTP session state path {} is not a regular file: {err}",
                    path.display()
                ),
            ));
        }
    };

    let mut buf = Vec::with_capacity(32);
    file.take(MAX_STATE_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "LTP session state file {} exceeds {MAX_STATE_FILE_BYTES} bytes",
                path.display()
            ),
        ));
    }

    let raw = std::str::from_utf8(&buf).map_err(|err| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "invalid UTF-8 in LTP session state {}: {err}",
                path.display()
            ),
        )
    })?;
    let parsed: u64 = raw.trim().parse().map_err(|err| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid LTP session state in {}: {err}", path.display()),
        )
    })?;
    Ok(Some(parsed.max(1)))
}

/// Atomically writes a `u64` value to `target_path` using a sibling `.tmp` file,
/// `sync_all`, and `rename`.
fn atomic_write_u64(target_path: &Path, value: u64) -> io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ltp_session.state");
    let tmp_name = format!(".{file_name}.{}.{seq}.tmp", std::process::id());
    let parent = target_path.parent().filter(|p| !p.as_os_str().is_empty());
    let tmp_path = parent.map_or_else(|| PathBuf::from(&tmp_name), |p| p.join(&tmp_name));

    let content = format!("{value}\n");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }

    if let Err(err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    if let Some(dir) = parent
        && let Ok(dir_file) = std::fs::File::open(dir)
    {
        let _ = dir_file.sync_all();
    }

    Ok(())
}

/// Compacts `path` to `next` unless an external process already wrote a cyclically newer value.
/// Returns `(new_persisted_upper, wrote_to_disk)`.
fn compact_state_sync(path: &Path, next: u64, persisted_upper: u64) -> io::Result<(u64, bool)> {
    if next == persisted_upper {
        return Ok((persisted_upper, false));
    }
    match read_state_u64(path) {
        Ok(Some(on_disk)) if is_cyclic_ahead(on_disk, persisted_upper) => {
            tracing::warn!(
                path = %path.display(),
                on_disk,
                persisted_upper,
                "LTP session state on disk was advanced externally; skipping shutdown compaction"
            );
            return Ok((on_disk, false));
        }
        Ok(Some(_)) | Ok(None) => {}
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                "Failed to verify existing LTP session state before compaction: {err}"
            );
            return Err(err);
        }
    }
    atomic_write_u64(path, next)?;
    Ok((next, true))
}

/// Persistent block-reserving LTP session counter store keyed by `EngineId`.
#[derive(Debug)]
pub struct SessionCounterStore {
    state_path: Option<PathBuf>,
    block_size: u64,
    initial_session_number: u64,
    next_expected: u64,
    remaining_in_block: u64,
    persisted_upper: u64,
    persist_writes: u64,
}

impl SessionCounterStore {
    /// Opens or initializes persistent session counter state for `engine_id` in `state_dir`.
    ///
    /// When `state_dir` is `Some`, immediately reserves and persists the initial block
    /// `[start, start + block_size)` before returning so even an immediate crash after
    /// emitting the first bundle cannot cause session number regression.
    pub fn open(
        state_dir: Option<&Path>,
        engine_id: EngineId,
        block_size: u64,
        min_initial_session: Option<u64>,
    ) -> io::Result<Self> {
        let block_size = block_size.clamp(1, MAX_SESSION_BLOCK_SIZE);
        let floor = min_initial_session.unwrap_or(1).max(1);

        let Some(dir) = state_dir else {
            return Ok(Self::in_memory(floor, block_size));
        };

        ensure_state_dir(dir)?;
        let state_path = dir.join(format!("ltp_session_engine_{}.state", engine_id.0));
        let start = match (read_state_u64(&state_path)?, min_initial_session) {
            (Some(persisted), Some(raw_floor)) => {
                let floor = raw_floor.max(1);
                if is_cyclic_ahead(floor, persisted) {
                    floor
                } else {
                    persisted
                }
            }
            (Some(persisted), None) => persisted,
            (None, Some(raw_floor)) => raw_floor.max(1),
            (None, None) => 1,
        };
        let next_block_start = advance_nonzero(start, block_size);
        atomic_write_u64(&state_path, next_block_start)?;

        Ok(Self {
            state_path: Some(state_path),
            block_size,
            initial_session_number: start,
            next_expected: start,
            remaining_in_block: block_size,
            persisted_upper: next_block_start,
            persist_writes: 1,
        })
    }

    /// Creates an in-memory-only session counter store (no disk persistence).
    #[must_use]
    pub fn in_memory(initial_session: u64, block_size: u64) -> Self {
        let initial = initial_session.max(1);
        let block_size = block_size.clamp(1, MAX_SESSION_BLOCK_SIZE);
        Self {
            state_path: None,
            block_size,
            initial_session_number: initial,
            next_expected: initial,
            remaining_in_block: block_size,
            persisted_upper: advance_nonzero(initial, block_size),
            persist_writes: 0,
        }
    }

    /// Returns the initial session number to configure on `EngineConfig`.
    #[must_use]
    pub fn initial_session_number(&self) -> u64 {
        self.initial_session_number
    }

    /// Returns the path of the backing state file, if persistent storage is enabled.
    #[must_use]
    pub fn state_path(&self) -> Option<&Path> {
        self.state_path.as_deref()
    }

    /// Returns the number of atomic state writes performed by this store instance.
    #[must_use]
    pub fn persist_writes(&self) -> u64 {
        self.persist_writes
    }

    /// Ensures that `session_number` falls within a durably reserved block (synchronous).
    pub fn ensure_reserved(&mut self, session_number: u64) -> io::Result<()> {
        let session_number = session_number.max(1);
        if self.remaining_in_block == 0 || session_number != self.next_expected {
            let new_upper = advance_nonzero(session_number, self.block_size);
            if let Some(ref path) = self.state_path {
                atomic_write_u64(path, new_upper)?;
                self.persisted_upper = new_upper;
                self.persist_writes = self.persist_writes.saturating_add(1);
            }
            self.next_expected = session_number;
            self.remaining_in_block = self.block_size;
        }
        Ok(())
    }

    /// Async-safe variant of [`Self::ensure_reserved`] that offloads disk I/O to
    /// `tokio::task::spawn_blocking` only when a new block must be persisted.
    pub async fn ensure_reserved_async(&mut self, session_number: u64) -> io::Result<()> {
        let session_number = session_number.max(1);
        if self.remaining_in_block > 0 && session_number == self.next_expected {
            return Ok(());
        }
        let new_upper = advance_nonzero(session_number, self.block_size);
        if let Some(path) = self.state_path.clone() {
            tokio::task::spawn_blocking(move || atomic_write_u64(&path, new_upper))
                .await
                .map_err(io::Error::other)??;
            self.persisted_upper = new_upper;
            self.persist_writes = self.persist_writes.saturating_add(1);
        }
        self.next_expected = session_number;
        self.remaining_in_block = self.block_size;
        Ok(())
    }

    /// Records that `allocated_session` was just consumed by the LTP engine.
    pub fn note_allocated(&mut self, allocated_session: u64) {
        let allocated_session = allocated_session.max(1);
        self.next_expected = advance_nonzero(allocated_session, 1);
        self.remaining_in_block = self.remaining_in_block.saturating_sub(1);
    }

    /// Compacts the persisted state on clean shutdown to `next_session_number` (synchronous).
    ///
    /// `next_session_number` must be strictly greater than all already-emitted
    /// session numbers (e.g. `engine.next_session_number()`).
    pub fn flush_on_shutdown(&mut self, next_session_number: u64) -> io::Result<()> {
        let next = next_session_number.max(1);
        self.next_expected = next;
        self.remaining_in_block = 0;

        if let Some(ref path) = self.state_path {
            let (new_upper, wrote) = compact_state_sync(path, next, self.persisted_upper)?;
            self.persisted_upper = new_upper;
            if wrote {
                self.persist_writes = self.persist_writes.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Async-safe variant of [`Self::flush_on_shutdown`] that offloads disk I/O to
    /// `tokio::task::spawn_blocking`.
    pub async fn flush_on_shutdown_async(&mut self, next_session_number: u64) -> io::Result<()> {
        let next = next_session_number.max(1);
        self.next_expected = next;
        self.remaining_in_block = 0;

        if let Some(path) = self.state_path.clone() {
            let prev_upper = self.persisted_upper;
            let (new_upper, wrote) =
                tokio::task::spawn_blocking(move || compact_state_sync(&path, next, prev_upper))
                    .await
                    .map_err(io::Error::other)??;
            self.persisted_upper = new_upper;
            if wrote {
                self.persist_writes = self.persist_writes.saturating_add(1);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "dtnpm_ltp_session_test_{label}_{}_{id}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn read_state(path: &Path) -> u64 {
        std::fs::read_to_string(path)
            .expect("read state file")
            .trim()
            .parse()
            .expect("parse u64 state")
    }

    #[test]
    fn test_advance_nonzero_wrap_around() {
        assert_eq!(advance_nonzero(u64::MAX, 1), 1);
        assert_eq!(advance_nonzero(u64::MAX - 1, 2), 1);
        assert_eq!(advance_nonzero(u64::MAX, u64::MAX), u64::MAX);
        assert_eq!(advance_nonzero(1, u64::MAX), 1);
        assert_eq!(advance_nonzero(42, 1000), 1042);
    }

    #[test]
    fn test_cyclic_comparison_across_u64_max_wraparound() {
        assert!(is_cyclic_ahead(1, u64::MAX));
        assert!(is_cyclic_ahead(5, u64::MAX - 10));
        assert!(!is_cyclic_ahead(u64::MAX, 1));
        assert!(!is_cyclic_ahead(u64::MAX - 10, 5));
        assert!(!is_cyclic_ahead(u64::MAX, u64::MAX));
        assert!(is_cyclic_ahead(5000, 104));
        assert!(!is_cyclic_ahead(104, 5000));

        // External advance crossing u64::MAX -> 1 must not be regressed by shutdown compaction.
        let dir = TempDir::new("wraparound_compact");
        let mut store =
            SessionCounterStore::open(Some(dir.path()), EngineId(77), 10, Some(u64::MAX - 15))
                .expect("open near u64::MAX");
        assert_eq!(store.initial_session_number(), u64::MAX - 15);
        let state_path = store.state_path().expect("state path").to_path_buf();
        assert_eq!(read_state(&state_path), u64::MAX - 5);

        // External process wraps past u64::MAX to 12.
        std::fs::write(&state_path, "12\n").expect("write wrapped value");
        store
            .flush_on_shutdown(u64::MAX - 12)
            .expect("flush must detect wraparound advance");
        assert_eq!(
            read_state(&state_path),
            12,
            "shutdown compaction must preserve wrapped external counter 12"
        );
        drop(store);

        // Reopening with an older pre-wrap floor (u64::MAX - 15) must NOT regress from 12.
        let store2 =
            SessionCounterStore::open(Some(dir.path()), EngineId(77), 10, Some(u64::MAX - 15))
                .expect("reopen after wraparound");
        assert_eq!(
            store2.initial_session_number(),
            12,
            "reopen must not regress from wrapped value 12 back to u64::MAX - 15"
        );
    }

    #[test]
    fn test_block_size_clamped_to_max() {
        let dir = TempDir::new("clamp_max");
        let store = SessionCounterStore::open(Some(dir.path()), EngineId(1), u64::MAX, None)
            .expect("open with oversized block_size");
        assert_eq!(store.initial_session_number(), 1);
        assert_eq!(
            read_state(store.state_path().expect("state path")),
            1 + MAX_SESSION_BLOCK_SIZE
        );
    }

    #[test]
    fn test_first_start_reserves_initial_block_atomically() {
        let parent = TempDir::new("first_start");
        let nested_dir = parent.path().join("ltp-state");
        let store = SessionCounterStore::open(Some(&nested_dir), EngineId(42), 1000, None)
            .expect("open initial store");

        assert_eq!(store.initial_session_number(), 1);
        assert_eq!(store.persist_writes(), 1);
        let state_path = store.state_path().expect("state path");
        assert_eq!(state_path, nested_dir.join("ltp_session_engine_42.state"));
        assert_eq!(read_state(state_path), 1001);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&nested_dir)
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "state directory must be 0700 on Unix");
        }

        let leftover_tmps: Vec<_> = std::fs::read_dir(&nested_dir)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "no leftover .tmp files allowed");
    }

    #[test]
    fn test_clean_restarts_advance_monotonically() {
        let dir = TempDir::new("clean_restarts");
        let mut store =
            SessionCounterStore::open(Some(dir.path()), EngineId(7), 1000, None).expect("open 1");
        assert_eq!(store.initial_session_number(), 1);

        for s in 1..=3 {
            store.ensure_reserved(s).expect("reserve");
            store.note_allocated(s);
        }
        assert_eq!(store.persist_writes(), 1);
        store.flush_on_shutdown(4).expect("flush 1");
        assert_eq!(
            read_state(store.state_path().expect("state path")),
            4,
            "clean shutdown must compact state to next unused session"
        );
        drop(store);

        let mut store2 =
            SessionCounterStore::open(Some(dir.path()), EngineId(7), 1000, None).expect("open 2");
        assert_eq!(store2.initial_session_number(), 4);
        assert_eq!(read_state(store2.state_path().expect("state path")), 1004);
        for s in 4..=5 {
            store2.ensure_reserved(s).expect("reserve");
            store2.note_allocated(s);
        }
        store2.flush_on_shutdown(6).expect("flush 2");
        drop(store2);

        let store3 =
            SessionCounterStore::open(Some(dir.path()), EngineId(7), 1000, None).expect("open 3");
        assert_eq!(store3.initial_session_number(), 6);
        assert_eq!(read_state(store3.state_path().expect("state path")), 1006);
    }

    #[test]
    fn test_flush_on_shutdown_updates_state_and_refuses_regression() {
        let dir = TempDir::new("flush_invariants");
        let mut store =
            SessionCounterStore::open(Some(dir.path()), EngineId(8), 100, None).expect("open");
        for s in 1..=3 {
            store.ensure_reserved(s).expect("reserve");
            store.note_allocated(s);
        }
        store.flush_on_shutdown(4).expect("flush");
        let writes_after_flush = store.persist_writes();

        // Calling ensure_reserved after flush_on_shutdown must re-reserve on disk.
        store.ensure_reserved(4).expect("re-reserve after flush");
        assert_eq!(store.persist_writes(), writes_after_flush + 1);
        let state_path = store.state_path().expect("state path").to_path_buf();
        assert_eq!(read_state(&state_path), 104);

        // External process advances disk state beyond persisted_upper; flush must not regress it.
        std::fs::write(&state_path, "5000\n").expect("external advance");
        store.flush_on_shutdown(5).expect("flush skips regression");
        assert_eq!(read_state(&state_path), 5000);
    }

    #[test]
    fn test_crash_restart_without_shutdown_flush_skips_reserved_block() {
        let dir = TempDir::new("crash_restart");
        let mut store =
            SessionCounterStore::open(Some(dir.path()), EngineId(9), 100, None).expect("open 1");
        assert_eq!(store.initial_session_number(), 1);

        for s in 1..=3 {
            store.ensure_reserved(s).expect("reserve");
            store.note_allocated(s);
        }
        // Simulate abrupt crash: drop without calling flush_on_shutdown.
        drop(store);

        let store2 =
            SessionCounterStore::open(Some(dir.path()), EngineId(9), 100, None).expect("open 2");
        assert_eq!(store2.initial_session_number(), 101);
        assert!(store2.initial_session_number() > 3);
        assert_eq!(read_state(store2.state_path().expect("state path")), 201);
    }

    #[test]
    fn test_separate_state_per_engine_id() {
        let dir = TempDir::new("separate_engines");
        let mut s1 =
            SessionCounterStore::open(Some(dir.path()), EngineId(1), 50, None).expect("open e1");
        let mut s2 =
            SessionCounterStore::open(Some(dir.path()), EngineId(2), 50, None).expect("open e2");

        for s in 1..=4 {
            s1.ensure_reserved(s).expect("reserve e1");
            s1.note_allocated(s);
        }
        s1.flush_on_shutdown(5).expect("flush e1");
        drop(s1);

        s2.ensure_reserved(1).expect("reserve e2");
        s2.note_allocated(1);
        s2.flush_on_shutdown(2).expect("flush e2");
        drop(s2);

        let s1_reopened =
            SessionCounterStore::open(Some(dir.path()), EngineId(1), 50, None).expect("reopen e1");
        let s2_reopened =
            SessionCounterStore::open(Some(dir.path()), EngineId(2), 50, None).expect("reopen e2");

        assert_eq!(s1_reopened.initial_session_number(), 5);
        assert_eq!(s2_reopened.initial_session_number(), 2);
    }

    #[test]
    fn test_block_exhaustion_persists_next_block() {
        let dir = TempDir::new("block_exhaustion");
        let mut store =
            SessionCounterStore::open(Some(dir.path()), EngineId(3), 5, None).expect("open");
        assert_eq!(store.initial_session_number(), 1);
        assert_eq!(store.persist_writes(), 1);
        assert_eq!(read_state(store.state_path().expect("state path")), 6);

        // Consuming 1..=5 stays inside the initial block -> zero extra disk writes.
        for s in 1..=5 {
            store.ensure_reserved(s).expect("reserve in block");
            store.note_allocated(s);
        }
        assert_eq!(store.persist_writes(), 1);

        // Session 6 exhausts the block and must persist [6, 11) -> 11 on disk.
        store.ensure_reserved(6).expect("reserve next block");
        store.note_allocated(6);
        assert_eq!(store.persist_writes(), 2);
        assert_eq!(read_state(store.state_path().expect("state path")), 11);

        // Crash after session 6 -> restarts at 11.
        drop(store);
        let reopened =
            SessionCounterStore::open(Some(dir.path()), EngineId(3), 5, None).expect("reopen");
        assert_eq!(reopened.initial_session_number(), 11);
    }

    #[test]
    fn test_initial_session_number_floor_never_regresses() {
        let dir = TempDir::new("floor");
        let mut store = SessionCounterStore::open(Some(dir.path()), EngineId(5), 100, Some(500))
            .expect("open 1");
        assert_eq!(store.initial_session_number(), 500);
        assert_eq!(read_state(store.state_path().expect("state path")), 600);
        store.flush_on_shutdown(510).expect("flush");
        drop(store);

        // Reopening with a lower floor (e.g. Some(10)) must not regress below persisted 510.
        let store2 = SessionCounterStore::open(Some(dir.path()), EngineId(5), 100, Some(10))
            .expect("open 2");
        assert_eq!(store2.initial_session_number(), 510);
        assert_eq!(read_state(store2.state_path().expect("state path")), 610);
    }

    #[test]
    fn test_zero_or_corrupt_or_oversized_state_file() {
        let dir = TempDir::new("zero_or_corrupt");
        let state_path = dir.path().join("ltp_session_engine_11.state");

        std::fs::write(&state_path, "0\n").expect("write zero");
        let store =
            SessionCounterStore::open(Some(dir.path()), EngineId(11), 10, None).expect("clamp 0");
        assert_eq!(store.initial_session_number(), 1);
        assert_eq!(read_state(&state_path), 11);

        std::fs::write(&state_path, "not-a-number\n").expect("write corrupt");
        let err = SessionCounterStore::open(Some(dir.path()), EngineId(11), 10, None)
            .expect_err("corrupt file must return error");
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        std::fs::write(&state_path, "1".repeat(128)).expect("write oversized");
        let err = SessionCounterStore::open(Some(dir.path()), EngineId(11), 10, None)
            .expect_err("oversized file must return error");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn test_rejects_symlink_state_file() {
        let dir = TempDir::new("symlink");
        let target = dir.path().join("real.txt");
        std::fs::write(&target, "42\n").expect("write target");
        let link = dir.path().join("ltp_session_engine_12.state");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let err = SessionCounterStore::open(Some(dir.path()), EngineId(12), 10, None)
            .expect_err("symlink state file must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn test_rejects_fifo_state_file_without_blocking() {
        let dir = TempDir::new("fifo");
        let fifo = dir.path().join("ltp_session_engine_13.state");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let dir_path = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = SessionCounterStore::open(Some(&dir_path), EngineId(13), 10, None);
            let _ = tx.send(res);
        });

        let res = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("SessionCounterStore::open must not block on a FIFO");
        let err = res.expect_err("FIFO state file must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn test_read_state_u64_eliminates_symlink_toctou() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let dir = TempDir::new("toctou");
        let state_path = dir.path().join("ltp_session_engine_14.state");
        let decoy = dir.path().join("decoy.txt");
        std::fs::write(&decoy, "9999\n").expect("write decoy");
        std::fs::write(&state_path, "42\n").expect("write regular state");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let dir_bg = dir.path().to_path_buf();
        let state_bg = state_path.clone();
        let decoy_bg = decoy.clone();

        let swapper = std::thread::spawn(move || {
            let reg_stage = dir_bg.join("reg.stage");
            let sym_stage = dir_bg.join("sym.stage");
            while !stop_bg.load(Ordering::Relaxed) {
                let _ = std::fs::write(&reg_stage, "42\n");
                let _ = std::fs::rename(&reg_stage, &state_bg);
                let _ = std::fs::remove_file(&sym_stage);
                let _ = std::os::unix::fs::symlink(&decoy_bg, &sym_stage);
                let _ = std::fs::rename(&sym_stage, &state_bg);
            }
        });

        let mut followed_symlink = false;
        for _ in 0..4_000 {
            match read_state_u64(&state_path) {
                Ok(Some(9999)) => {
                    followed_symlink = true;
                    break;
                }
                Ok(Some(42)) | Ok(None) | Err(_) => {}
                Ok(Some(other)) => panic!("unexpected value read: {other}"),
            }
        }

        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();

        assert!(
            !followed_symlink,
            "TOCTOU race allowed read_state_u64 to follow swapped symlink and read decoy value 9999"
        );
    }
}
