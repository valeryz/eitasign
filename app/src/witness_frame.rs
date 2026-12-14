//! The witness side-channel's framing, and nothing else.
//!
//! Separate from `witness_link` so it can be compiled and tested on its own:
//! the device crate does not build for the host, so tests that live next to
//! the thread and the USB calls are tests that never run. This file has no
//! dependencies at all.
//!
//!     rustc --test --edition 2021 -o /tmp/witness_frame \
//!         app/src/witness_frame.rs && /tmp/witness_frame
//!
//! `tools/test_framing.py` checks the daemon's half of the same wire. Two
//! framers that disagree by one byte fail as a hang, so both are tested.

// Refusals are worth a line in the log on the device and must not drag the
// log crate into a standalone test build.
#[cfg(not(test))]
macro_rules! frame_warn { ($($t:tt)*) => { log::warn!($($t)*) } }
#[cfg(test)]
macro_rules! frame_warn { ($($t:tt)*) => { eprintln!($($t)*) } }

pub const MAX_BUNDLE: usize = 192 * 1024;

pub const MAGIC_REQ: &[u8; 4] = b"EWQ1";
pub const MAGIC_HELLO: &[u8; 4] = b"EWH1";
pub const MAGIC_HERE: &[u8; 4] = b"EWD1";
/// Start of a bundle: the payload is a 4-byte big-endian total length.
pub const MAGIC_START: &[u8; 4] = b"EWS1";
/// One piece of it.
pub const MAGIC_CHUNK: &[u8; 4] = b"EWC1";
/// The device's receipt: the payload is a 4-byte big-endian count of the
/// bundle bytes it holds. This is what makes the transfer stop-and-wait, and
/// the reason is given at the top of this file.
pub const MAGIC_ACK: &[u8; 4] = b"EWA1";

/// A heartbeat older than this does not count as a daemon. The daemon sends
/// one twice a second, so this tolerates three missed beats -- enough for a
/// daemon busy building a bundle, short enough that a daemon somebody killed
/// does not keep the device waiting for it.
pub const HELLO_FRESH_MS: u32 = 2000;

/// What came off the wire.
#[derive(Debug, PartialEq)]
pub enum Frame {
    Hello,
    /// A bundle of this many bytes is about to arrive.
    Start(usize),
    /// One piece of it: where it goes, and the bytes.
    Chunk(usize, Vec<u8>),
}

fn inbound_magic(w: &[u8]) -> bool {
    w == MAGIC_HELLO || w == MAGIC_START || w == MAGIC_CHUNK
}

pub fn take_frame(acc: &mut Vec<u8>) -> Option<Frame> {
    loop {
        if acc.len() < 8 {
            return None;
        }
        if !inbound_magic(&acc[..4]) {
            // Resynchronise: drop up to the next plausible magic, or to the
            // last three bytes if none is in sight (a magic can straddle two
            // reads).
            let next = acc
                .windows(4)
                .skip(1)
                .position(inbound_magic)
                .map(|p| p + 1);
            match next {
                Some(p) => {
                    acc.drain(..p);
                }
                None => {
                    let keep = acc.len().saturating_sub(3);
                    acc.drain(..keep);
                    return None;
                }
            }
            continue;
        }
        let kind = [acc[0], acc[1], acc[2], acc[3]];
        let len = u32::from_be_bytes([acc[4], acc[5], acc[6], acc[7]]) as usize;
        if len > MAX_BUNDLE {
            frame_warn!("witness: a frame claims {len} bytes; refusing it");
            acc.drain(..4); // past this magic, so the hunt can continue
            continue;
        }
        // A frame whose length cannot be right for its kind is rejected HERE,
        // before waiting for a body that size. Waiting first is what wedged
        // the channel: a daemon that wrote `EWS1` and the total with no
        // length field in between had the total read as the length, and the
        // device sat waiting for 38874 bytes that were never coming -- with
        // every heartbeat since queueing up behind the incomplete frame,
        // where `take_frame` could not see it. The device went quiet and
        // looked broken.
        if (&kind == MAGIC_START && len != 4) || (&kind == MAGIC_HELLO && len != 0) {
            frame_warn!("witness: a {} frame cannot be {len} bytes; resynchronising",
                        core::str::from_utf8(&kind).unwrap_or("?"));
            acc.drain(..4);
            continue;
        }
        if acc.len() < 8 + len {
            return None;
        }
        let body = acc[8..8 + len].to_vec();
        acc.drain(..8 + len);
        // A heartbeat carries nothing; anything that claims to be one and is
        // not empty is some other traffic that happens to start with those
        // four bytes, and is dropped rather than guessed at.
        if &kind == MAGIC_HELLO {
            return Some(Frame::Hello);
        }
        if &kind == MAGIC_START {
            let n = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
            if n == 0 || n > MAX_BUNDLE {
                frame_warn!("witness: a daemon announced {n} bytes; refusing it");
                continue;
            }
            return Some(Frame::Start(n));
        }
        // A chunk carries its own offset so that a retransmission -- which
        // happens whenever a receipt is lost -- cannot be appended twice.
        if len < 4 {
            continue;
        }
        let at = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        return Some(Frame::Chunk(at, body[4..].to_vec()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(body: &[u8]) -> Vec<u8> { at_framed(0, body) }

    fn at_framed(at: u32, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(MAGIC_CHUNK);
        v.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
        v.extend_from_slice(&at.to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    fn chunk(b: &[u8]) -> Option<Frame> { Some(Frame::Chunk(0, b.to_vec())) }

    fn start(n: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(MAGIC_START);
        v.extend_from_slice(&4u32.to_be_bytes());
        v.extend_from_slice(&n.to_be_bytes());
        v
    }

    fn hello() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(MAGIC_HELLO);
        v.extend_from_slice(&0u32.to_be_bytes());
        v
    }

    #[test]
    fn whole_frame() {
        let mut acc = framed(b"hello");
        assert_eq!(take_frame(&mut acc), chunk(b"hello"));
        assert!(acc.is_empty());
    }

    #[test]
    fn leading_rubbish_is_skipped() {
        let mut acc = b"\x00\x00noise".to_vec();
        acc.extend_from_slice(&framed(b"abc"));
        assert_eq!(take_frame(&mut acc), chunk(b"abc"));
    }

    #[test]
    fn a_partial_frame_waits() {
        let mut acc = framed(b"abcdef");
        acc.truncate(10);
        assert!(take_frame(&mut acc).is_none());
        assert_eq!(acc.len(), 10, "the partial frame is kept, not eaten");
    }

    #[test]
    fn trailing_padding_does_not_produce_a_frame() {
        let mut acc = framed(b"xy");
        acc.extend_from_slice(&[0u8; 64]);
        assert_eq!(take_frame(&mut acc), chunk(b"xy"));
        assert!(take_frame(&mut acc).is_none());
        assert!(acc.len() <= 3, "padding collapses to at most a straddling magic");
    }

    #[test]
    fn a_heartbeat_between_two_chunks() {
        let mut acc = hello();
        acc.extend_from_slice(&framed(b"after"));
        assert_eq!(take_frame(&mut acc), Some(Frame::Hello));
        assert_eq!(take_frame(&mut acc), chunk(b"after"));
    }

    #[test]
    fn two_frames_in_one_read() {
        let mut acc = framed(b"one");
        acc.extend_from_slice(&framed(b"two"));
        assert_eq!(take_frame(&mut acc), chunk(b"one"));
        assert_eq!(take_frame(&mut acc), chunk(b"two"));
    }

    #[test]
    fn an_absurd_length_is_refused_without_eating_the_next_frame() {
        let mut acc = Vec::new();
        acc.extend_from_slice(MAGIC_CHUNK);
        acc.extend_from_slice(&u32::MAX.to_be_bytes());
        acc.extend_from_slice(&framed(b"real"));
        assert_eq!(take_frame(&mut acc), chunk(b"real"));
    }

    #[test]
    fn a_start_announces_a_length() {
        let mut acc = start(38887);
        assert_eq!(take_frame(&mut acc), Some(Frame::Start(38887)));
    }

    #[test]
    fn a_start_and_its_chunks_arrive_in_one_read() {
        let mut acc = start(6);
        acc.extend_from_slice(&framed(b"abc"));
        acc.extend_from_slice(&framed(b"def"));
        assert_eq!(take_frame(&mut acc), Some(Frame::Start(6)));
        assert_eq!(take_frame(&mut acc), chunk(b"abc"));
        assert_eq!(take_frame(&mut acc), chunk(b"def"));
        assert!(take_frame(&mut acc).is_none());
    }

    #[test]
    fn an_absurd_announcement_is_refused_without_eating_the_next_frame() {
        let mut acc = start(u32::MAX);
        acc.extend_from_slice(&framed(b"real"));
        assert_eq!(take_frame(&mut acc), chunk(b"real"));
    }

    #[test]
    fn a_start_of_zero_is_refused() {
        // Nothing can be assembled from it, and accepting it would leave the
        // reader waiting for a transfer that is already complete.
        let mut acc = start(0);
        acc.extend_from_slice(&framed(b"real"));
        assert_eq!(take_frame(&mut acc), chunk(b"real"));
    }

    #[test]
    fn a_chunk_carries_where_it_goes() {
        let mut acc = at_framed(960, b"xyz");
        assert_eq!(take_frame(&mut acc), Some(Frame::Chunk(960, b"xyz".to_vec())));
    }

    #[test]
    fn a_chunk_too_short_to_hold_an_offset_is_refused() {
        let mut acc = Vec::new();
        acc.extend_from_slice(MAGIC_CHUNK);
        acc.extend_from_slice(&2u32.to_be_bytes());
        acc.extend_from_slice(b"ab");
        acc.extend_from_slice(&framed(b"real"));
        assert_eq!(take_frame(&mut acc), chunk(b"real"));
    }

    #[test]
    fn a_heartbeat_that_carries_something_is_not_one() {
        let mut acc = Vec::new();
        acc.extend_from_slice(MAGIC_HELLO);
        acc.extend_from_slice(&3u32.to_be_bytes());
        acc.extend_from_slice(b"abc");
        acc.extend_from_slice(&framed(b"real"));
        assert_eq!(take_frame(&mut acc), chunk(b"real"));
    }
}
