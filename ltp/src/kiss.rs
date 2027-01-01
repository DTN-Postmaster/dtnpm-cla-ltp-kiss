//! KISS framing protocol codec (RFC KISS / Mike Chepponis 1986).
//!
//! Provides `no_std` framing, byte-escaping, and frame parsing for
//! communicating with hardware or software TNCs (e.g. Direwolf) over TCP
//! or serial connections.

use alloc::vec::Vec;

use memchr::{memchr, memchr2};
use thiserror::Error;

/// Frame End delimiter (`0xC0`).
pub const FEND: u8 = 0xC0;

/// Frame Escape marker (`0xDB`).
pub const FESC: u8 = 0xDB;

/// Transposed Frame End (`0xDC`). Replaces `FEND` in escaped data.
pub const TFEND: u8 = 0xDC;

/// Transposed Frame Escape (`0xDD`). Replaces `FESC` in escaped data.
pub const TFESC: u8 = 0xDD;

/// Default maximum unescaped payload length accepted by [`decode_frame`] (1 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Specialized Result for KISS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors encountered when decoding KISS frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    /// An unexpected byte followed a `FESC` escape octet.
    #[error("invalid escape sequence in KISS frame: FESC followed by 0x{0:02x}")]
    InvalidEscape(u8),

    /// A `FESC` escape octet was found immediately before the end of the frame.
    #[error("truncated escape sequence at end of KISS frame")]
    TruncatedEscape,

    /// A frame contained no data (not even a command byte).
    ///
    /// Note: [`decode_frame`] and [`decode_next_with_limit`] automatically skip empty
    /// inter-frame `FEND` sequences during stream resynchronization.
    #[error("empty KISS frame")]
    EmptyFrame,

    /// A frame's unescaped payload exceeded the configured maximum frame size.
    #[error("KISS frame payload exceeds maximum allowed size of {max_frame_size} bytes")]
    FrameTooLarge {
        /// Configured upper bound on unescaped payload octets.
        max_frame_size: usize,
    },
}

/// Standard KISS command types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Data frame containing higher-layer payload (e.g. an LTP segment).
    Data,
    /// Transmitter keyup delay in 10ms units.
    TxDelay,
    /// Persistence parameter `P = p * 256 - 1`.
    Persistence,
    /// Slot time in 10ms units.
    SlotTime,
    /// Time to hold transmitter on after transmission in 10ms units.
    TxTail,
    /// Full-duplex mode indicator (0 = half duplex, non-zero = full duplex).
    FullDuplex,
    /// Hardware-specific configuration.
    SetHardware,
    /// Exit KISS mode and return to standard command mode.
    Return,
    /// Unknown or vendor-specific command code.
    Unknown(u8),
}

impl Command {
    /// Decodes a command byte into a [`Command`] variant with no-panic guarantee.
    #[cfg_attr(
        all(not(debug_assertions), not(target_env = "msvc")),
        no_panic::no_panic
    )]
    #[must_use]
    pub fn from_u8(code: u8) -> Self {
        match code & 0x0F {
            0x00 => Command::Data,
            0x01 => Command::TxDelay,
            0x02 => Command::Persistence,
            0x03 => Command::SlotTime,
            0x04 => Command::TxTail,
            0x05 => Command::FullDuplex,
            0x06 => Command::SetHardware,
            0x0F => Command::Return,
            other => Command::Unknown(other),
        }
    }

    /// Converts a [`Command`] variant into its wire command byte with no-panic guarantee.
    #[cfg_attr(
        all(not(debug_assertions), not(target_env = "msvc")),
        no_panic::no_panic
    )]
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Command::Data => 0x00,
            Command::TxDelay => 0x01,
            Command::Persistence => 0x02,
            Command::SlotTime => 0x03,
            Command::TxTail => 0x04,
            Command::FullDuplex => 0x05,
            Command::SetHardware => 0x06,
            Command::Return => 0x0F,
            Command::Unknown(code) => code & 0x0F,
        }
    }
}

impl From<u8> for Command {
    fn from(code: u8) -> Self {
        Self::from_u8(code)
    }
}

impl From<Command> for u8 {
    fn from(cmd: Command) -> Self {
        cmd.to_u8()
    }
}

/// A parsed KISS frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Target or originating TNC port (0..=15).
    pub port: u8,
    /// Frame command.
    pub command: Command,
    /// Unescaped frame payload.
    pub payload: Vec<u8>,
}

impl Frame {
    /// Creates a new data frame on the specified port.
    #[must_use]
    pub fn new_data(port: u8, payload: Vec<u8>) -> Self {
        Self {
            port: port & 0x0F,
            command: Command::Data,
            payload,
        }
    }
}

/// Escapes a slice of bytes according to the KISS protocol rules and appends
/// the result to `out`.
///
/// Uses `memchr::memchr2` SIMD-accelerated scanning on runs of unescaped bytes,
/// bulk-copying them via vector `extend_from_slice`.
pub fn escape(input: &[u8], out: &mut Vec<u8>) {
    out.reserve(input.len());
    let mut start = 0;
    while start < input.len() {
        match memchr2(FEND, FESC, &input[start..]) {
            Some(rel_idx) => {
                let pos = start + rel_idx;
                out.extend_from_slice(&input[start..pos]);
                if input[pos] == FEND {
                    out.extend_from_slice(&[FESC, TFEND]);
                } else {
                    out.extend_from_slice(&[FESC, TFESC]);
                }
                start = pos + 1;
            }
            None => {
                out.extend_from_slice(&input[start..]);
                break;
            }
        }
    }
}

/// Unescapes an escaped byte slice in-place without heap allocations.
///
/// Overwrites `buf` and returns the exact number of unescaped valid bytes (`0..=buf.len()`).
/// Guaranteed to never panic at link time in release mode.
///
/// # Errors
///
/// Returns [`Error::InvalidEscape`] if `FESC` is followed by an invalid byte.
/// Returns [`Error::TruncatedEscape`] if `FESC` is the last byte in the slice.
#[cfg_attr(
    all(not(debug_assertions), not(target_env = "msvc")),
    no_panic::no_panic
)]
pub fn unescape_in_place(buf: &mut [u8]) -> Result<usize> {
    let mut read_idx = 0;
    let mut write_idx = 0;
    let len = buf.len();

    while read_idx < len {
        let b = buf[read_idx];
        if b == FESC {
            let next_idx = read_idx + 1;
            if next_idx >= len {
                return Err(Error::TruncatedEscape);
            }
            let next_b = buf[next_idx];
            match next_b {
                TFEND => {
                    buf[write_idx] = FEND;
                    write_idx += 1;
                }
                TFESC => {
                    buf[write_idx] = FESC;
                    write_idx += 1;
                }
                other => return Err(Error::InvalidEscape(other)),
            }
            read_idx += 2;
        } else {
            buf[write_idx] = b;
            write_idx += 1;
            read_idx += 1;
        }
    }

    Ok(write_idx)
}

/// Internal helper appending unescaped bytes from `input` into `out`.
fn unescape_into(input: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut start = 0;
    while start < input.len() {
        match memchr(FESC, &input[start..]) {
            Some(rel_idx) => {
                let pos = start + rel_idx;
                out.extend_from_slice(&input[start..pos]);
                let next_idx = pos + 1;
                if next_idx >= input.len() {
                    return Err(Error::TruncatedEscape);
                }
                match input[next_idx] {
                    TFEND => out.push(FEND),
                    TFESC => out.push(FESC),
                    other => return Err(Error::InvalidEscape(other)),
                }
                start = next_idx + 1;
            }
            None => {
                out.extend_from_slice(&input[start..]);
                break;
            }
        }
    }
    Ok(())
}

/// Unescapes an escaped byte slice.
///
/// Uses `memchr::memchr` SIMD-accelerated scanning to find escape characters (`FESC`),
/// bulk-copying unescaped runs.
///
/// # Errors
///
/// Returns [`Error::InvalidEscape`] if `FESC` is followed by an invalid byte.
/// Returns [`Error::TruncatedEscape`] if `FESC` is the last byte in the slice.
pub fn unescape(input: &[u8]) -> Result<Vec<u8>> {
    if memchr(FESC, input).is_none() {
        return Ok(input.to_vec());
    }
    let mut out = Vec::with_capacity(input.len());
    unescape_into(input, &mut out)?;
    Ok(out)
}

/// Encodes a complete KISS frame into `out`, bounded by `FEND` delimiters.
pub fn encode_frame(port: u8, command: Command, payload: &[u8], out: &mut Vec<u8>) {
    let cmd_byte = ((port & 0x0F) << 4) | (u8::from(command) & 0x0F);
    // Pre-reserve enough capacity for delimiters, command, and payload.
    out.reserve(4 + payload.len() + (payload.len() >> 6));
    out.push(FEND);
    if cmd_byte == FEND {
        out.extend_from_slice(&[FESC, TFEND]);
    } else if cmd_byte == FESC {
        out.extend_from_slice(&[FESC, TFESC]);
    } else {
        out.push(cmd_byte);
    }
    escape(payload, out);
    out.push(FEND);
}

/// Attempts to decode one KISS frame from a byte buffer using [`DEFAULT_MAX_FRAME_SIZE`].
///
/// Returns `Ok(Some((frame, consumed_bytes)))` if a complete frame is decoded,
/// or `Ok(None)` if more bytes are needed.
///
/// Leading `FEND` bytes or empty/corrupted frames are automatically skipped and consumed
/// to ensure stream resynchronization over noisy links.
///
/// # Errors
///
/// Returns [`Error::FrameTooLarge`] if the unescaped payload exceeds [`DEFAULT_MAX_FRAME_SIZE`]
/// (detected prior to payload allocation, including for unterminated oversize frames).
pub fn decode_frame(buf: &[u8]) -> Result<Option<(Frame, usize)>> {
    decode_frame_with_limit(buf, DEFAULT_MAX_FRAME_SIZE)
}

/// Attempts to decode one KISS frame from a byte buffer, enforcing a pre-allocation
/// cap of `max_frame_size` unescaped payload bytes.
///
/// For streaming callers that accumulate bytes in a buffer, prefer [`decode_next_with_limit`]
/// so leading `FEND` runs and terminated corrupted frames can be drained immediately even when
/// no complete valid frame is ready yet (avoiding `O(N²)` rescans under radio noise).
///
/// # Errors
///
/// Returns [`Error::FrameTooLarge`] if the unescaped payload exceeds `max_frame_size`.
pub fn decode_frame_with_limit(
    buf: &[u8],
    max_frame_size: usize,
) -> Result<Option<(Frame, usize)>> {
    match decode_next_with_limit(buf, max_frame_size)? {
        (Some(frame), consumed) => Ok(Some((frame, consumed))),
        (None, _) => Ok(None),
    }
}

/// Streaming KISS frame decoder enforcing a pre-allocation cap of `max_frame_size`
/// unescaped payload bytes.
///
/// Always returns `(maybe_frame, consumed_bytes)` so streaming callers can drain
/// `consumed_bytes` from their accumulator even when `maybe_frame` is `None`:
/// - Leading redundant `FEND` delimiters and terminated corrupted frames are consumed
///   immediately, preventing `O(N²)` rescans and buffer exhaustion under radio noise.
/// - When a partial valid frame is in progress, its single opening `FEND` (if present)
///   and partial body are preserved in the unconsumed suffix.
///
/// # Errors
///
/// Returns [`Error::FrameTooLarge`] if the unescaped payload exceeds `max_frame_size`
/// (detected before any payload allocation, including for unterminated oversize frames).
pub fn decode_next_with_limit(buf: &[u8], max_frame_size: usize) -> Result<(Option<Frame>, usize)> {
    let mut base = 0;
    while base < buf.len() {
        let cur = &buf[base..];
        // Skip leading FEND start delimiters
        let mut start_idx = 0;
        while start_idx < cur.len() && cur[start_idx] == FEND {
            start_idx += 1;
        }

        if start_idx >= cur.len() {
            // Buffer ends with pure FEND delimiters: all of them can be drained immediately.
            return Ok((None, base + start_idx));
        }

        let remaining = &cur[start_idx..];
        // Bytes that can be drained if this frame is incomplete: everything skipped before
        // this frame plus any redundant leading FENDs (preserving at most one opening FEND).
        let drainable_prefix = base + start_idx.saturating_sub(1);

        // Pre-scan without allocating: validate escapes, measure unescaped payload size,
        // and reject oversize frames immediately (even before a closing FEND arrives).
        let mut idx = 0usize;
        let mut cmd_byte = 0u8;
        let mut have_cmd = false;
        let mut payload_start = 0usize;
        let mut unescaped_len = 0usize;
        let mut end_offset: Option<usize> = None;
        let mut corrupt = false;

        while idx < remaining.len() {
            let b = remaining[idx];
            if b == FEND {
                end_offset = Some(idx);
                break;
            }

            let decoded_byte = if b == FESC {
                let next_idx = idx + 1;
                if next_idx >= remaining.len() {
                    // Stream may still be receiving the second byte of the escape sequence.
                    if have_cmd && unescaped_len >= max_frame_size {
                        return Err(Error::FrameTooLarge { max_frame_size });
                    }
                    return Ok((None, drainable_prefix));
                }
                let nb = remaining[next_idx];
                match nb {
                    TFEND => {
                        idx += 2;
                        FEND
                    }
                    TFESC => {
                        idx += 2;
                        FESC
                    }
                    FEND => {
                        // Truncated escape immediately before closing FEND: stop at next_idx
                        // so resync consumes this FEND without swallowing the next valid frame.
                        idx = next_idx;
                        corrupt = true;
                        break;
                    }
                    _ => {
                        idx += 2;
                        corrupt = true;
                        break;
                    }
                }
            } else {
                idx += 1;
                b
            };

            if !have_cmd {
                cmd_byte = decoded_byte;
                have_cmd = true;
                payload_start = idx;
            } else {
                unescaped_len = unescaped_len.saturating_add(1);
                if unescaped_len > max_frame_size {
                    return Err(Error::FrameTooLarge { max_frame_size });
                }
            }
        }

        if corrupt {
            // Radio noise / corrupted escape sequence between FEND delimiters:
            // Consume and discard this terminated corrupted frame so subsequent valid frames recover.
            if let Some(rel_fend) = memchr(FEND, &remaining[idx..]) {
                base += start_idx + idx + rel_fend + 1;
                continue;
            }
            // Reject unbounded unterminated corrupt data instead of buffering forever.
            let max_raw_frame = max_frame_size.saturating_mul(2).saturating_add(2);
            if remaining.len() > max_raw_frame {
                return Err(Error::FrameTooLarge { max_frame_size });
            }
            return Ok((None, drainable_prefix));
        }

        let Some(end_pos) = end_offset else {
            // No closing FEND yet, and unescaped length is within limit: await more bytes.
            return Ok((None, drainable_prefix));
        };

        let total_consumed = base + start_idx + end_pos + 1;
        if !have_cmd {
            base = total_consumed;
            continue;
        }

        // Exact pre-validated allocation (guaranteed <= max_frame_size).
        let payload_slice = &remaining[payload_start..end_pos];
        let mut payload = Vec::with_capacity(unescaped_len);
        unescape_into(payload_slice, &mut payload)?;

        let port = (cmd_byte >> 4) & 0x0F;
        let command = Command::from(cmd_byte & 0x0F);

        return Ok((
            Some(Frame {
                port,
                command,
                payload,
            }),
            total_consumed,
        ));
    }

    Ok((None, base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_and_unescape_roundtrip() {
        let original = alloc::vec![0x00, FEND, 0x12, FESC, 0x34, TFEND, TFESC, FEND];
        let mut escaped = Vec::new();
        escape(&original, &mut escaped);

        // FEND and FESC must not appear unescaped
        assert!(!escaped.contains(&FEND));

        let unescaped = unescape(&escaped).expect("valid unescape");
        assert_eq!(unescaped, original);
    }

    #[test]
    fn invalid_escapes() {
        assert_eq!(unescape(&[FESC]), Err(Error::TruncatedEscape));
        assert_eq!(unescape(&[FESC, 0x00]), Err(Error::InvalidEscape(0x00)));
    }

    #[test]
    fn encode_and_decode_frame() {
        let payload = alloc::vec![0x01, 0x02, FEND, 0x03, FESC, 0x04];
        let mut encoded = Vec::new();
        encode_frame(2, Command::Data, &payload, &mut encoded);

        let (frame, consumed) = decode_frame(&encoded)
            .expect("valid decode")
            .expect("complete frame");

        assert_eq!(consumed, encoded.len());
        assert_eq!(frame.port, 2);
        assert_eq!(frame.command, Command::Data);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn skip_leading_fend_and_partial_frames() {
        let mut buf = alloc::vec![FEND, FEND, FEND];
        assert_eq!(decode_frame(&buf).unwrap(), None);

        let payload = alloc::vec![0x42];
        let mut frame_bytes = Vec::new();
        encode_frame(0, Command::Data, &payload, &mut frame_bytes);

        buf.extend_from_slice(&frame_bytes);
        let (frame, consumed) = decode_frame(&buf).unwrap().unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn skip_corrupted_escape_frames_and_recover() {
        // Frame 1 is corrupted with an invalid escape sequence (FESC followed by 0x00)
        let mut buf = alloc::vec![FEND, 0x00, FESC, 0x00, FEND];

        // Frame 2 is a valid frame
        let valid_payload = alloc::vec![0xAA, 0xBB, 0xCC];
        let mut valid_frame = Vec::new();
        encode_frame(1, Command::Data, &valid_payload, &mut valid_frame);
        buf.extend_from_slice(&valid_frame);

        // decode_frame must skip the corrupted frame and successfully decode Frame 2
        let (frame, consumed) = decode_frame(&buf).unwrap().expect("must recover Frame 2");
        assert_eq!(consumed, buf.len());
        assert_eq!(frame.port, 1);
        assert_eq!(frame.payload, valid_payload);
    }

    #[test]
    fn test_unescape_in_place() {
        let mut buf = alloc::vec![0x01, FESC, TFEND, 0x02, FESC, TFESC, 0x03];
        let n = unescape_in_place(&mut buf).unwrap();
        assert_eq!(n, 5);
        assert_eq!(&buf[..n], &[0x01, FEND, 0x02, FESC, 0x03]);
    }

    #[test]
    fn decode_frame_with_limit_enforces_cap_before_allocation() {
        // Exact-size frame (including escaped bytes) succeeds
        let exact_payload = alloc::vec![FEND, FESC, 0x11, 0x22];
        let mut encoded = Vec::new();
        encode_frame(0, Command::Data, &exact_payload, &mut encoded);
        let (frame, consumed) = decode_frame_with_limit(&encoded, 4)
            .expect("exact cap must succeed")
            .expect("complete frame");
        assert_eq!(consumed, encoded.len());
        assert_eq!(frame.payload, exact_payload);

        // Terminated frame exceeding cap by 1 byte returns FrameTooLarge
        assert_eq!(
            decode_frame_with_limit(&encoded, 3),
            Err(Error::FrameTooLarge { max_frame_size: 3 })
        );

        // Unterminated stream (no closing FEND) exceeding cap also fails immediately
        let mut unterminated = alloc::vec![FEND, 0x00];
        unterminated.extend_from_slice(&[0xAA; 10]);
        assert_eq!(
            decode_frame_with_limit(&unterminated, 8),
            Err(Error::FrameTooLarge { max_frame_size: 8 })
        );

        // Unterminated stream with trailing FESC at exact cap fails instead of waiting forever
        let mut unterminated_fesc = alloc::vec![FEND, 0x00, 0x11, 0x22, FESC];
        assert_eq!(
            decode_frame_with_limit(&unterminated_fesc, 2),
            Err(Error::FrameTooLarge { max_frame_size: 2 })
        );
        // Same stream with higher cap returns Ok(None) waiting for next byte
        assert_eq!(decode_frame_with_limit(&unterminated_fesc, 3), Ok(None));
        unterminated_fesc.push(TFEND);
        unterminated_fesc.push(FEND);
        let (f, _) = decode_frame_with_limit(&unterminated_fesc, 3)
            .unwrap()
            .unwrap();
        assert_eq!(f.payload, alloc::vec![0x11, 0x22, FEND]);
    }

    #[test]
    fn truncated_escape_before_fend_does_not_swallow_next_frame() {
        // Frame 1 ends with truncated FESC immediately before single-FEND separator,
        // followed directly by valid Frame 2 ([0x00, 0xBB, FEND]).
        let buf = alloc::vec![FEND, 0x00, 0xAA, FESC, FEND, 0x00, 0xBB, FEND];
        let (frame, consumed) = decode_frame(&buf)
            .expect("must not error")
            .expect("must recover Frame 2 after truncated FESC+FEND");
        assert_eq!(consumed, buf.len());
        assert_eq!(frame.port, 0);
        assert_eq!(frame.command, Command::Data);
        assert_eq!(frame.payload, alloc::vec![0xBB]);

        // Truncated FESC in command-byte position immediately before FEND must also preserve Frame 2.
        let buf_cmd = alloc::vec![FEND, FESC, FEND, 0x00, 0xCC, FEND];
        let (frame2, consumed2) = decode_frame(&buf_cmd)
            .expect("must not error")
            .expect("must recover Frame 2 after FESC command+FEND");
        assert_eq!(consumed2, buf_cmd.len());
        assert_eq!(frame2.payload, alloc::vec![0xCC]);

        // Standalone truncated FESC+FEND frame with no trailing frame returns Ok(None).
        let solo = alloc::vec![FEND, 0x00, 0xAA, FESC, FEND];
        assert_eq!(decode_frame(&solo), Ok(None));
    }

    #[test]
    fn decode_next_with_limit_reports_consumed_noise_prefix() {
        // Pure FEND flood is completely consumed so streaming callers drain it immediately.
        let fends = alloc::vec![FEND; 64];
        assert_eq!(decode_next_with_limit(&fends, 1024), Ok((None, 64)));

        // Terminated corrupted frame is completely consumed.
        let corrupt = alloc::vec![FEND, 0x00, FESC, 0x00, FEND];
        assert_eq!(
            decode_next_with_limit(&corrupt, 1024),
            Ok((None, corrupt.len()))
        );

        // Terminated corrupted frame followed by a partial valid frame consumes only the corrupt prefix.
        let mut mixed = corrupt.clone();
        mixed.extend_from_slice(&[FEND, 0x00, 0x42]);
        assert_eq!(
            decode_next_with_limit(&mixed, 1024),
            Ok((None, corrupt.len()))
        );

        // Redundant FEND run before a partial valid frame drains all but one opening FEND.
        let mut redundant = alloc::vec![FEND; 16];
        redundant.extend_from_slice(&[0x00, 0x42]);
        assert_eq!(decode_next_with_limit(&redundant, 1024), Ok((None, 15)));
    }
}
