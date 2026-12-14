//! The witness side-channel: the device asks a daemon for a witness over USB
//! serial, while a browser holds the Ledger HID interface.
//!
//! Why a second channel at all. Showing the EFFECT of a transaction needs a
//! witness -- account and storage proofs against a block's state root -- and
//! only something with a network connection can fetch one. The device can ask
//! the signing host for it (status `SW_WITNESS_NEEDED`), and `tools/witnessd.py`
//! answers that way. But MetaMask and Safe do not speak it and never will on
//! our say-so, and only one process may hold the HID interface: during a
//! MetaMask signature the browser holds it, so no daemon can answer there.
//!
//! The device has a second pipe to the host that nobody else is using: the USB
//! CDC serial. A daemon parks on it, the device writes a request when it needs
//! a witness, the daemon streams one back, and the signing host -- MetaMask,
//! Safe, anything -- sees an ordinary Ledger that happens to describe the
//! transaction completely. No new status word, no host change.
//!
//! ## Framing
//!
//! Both directions: a 4-byte magic, a 4-byte big-endian length, the payload.
//!
//!   device -> host   "EWQ1"  tx_len   the exact transaction bytes to be signed
//!   host -> device   "EWR1"  len      the witness bundle
//!
//! Big-endian because every other length on this wire is, and a reader that
//! has to remember which way round each field goes gets one wrong eventually.
//!
//! A reader resynchronises by hunting for the magic, so stray bytes -- a
//! terminal that was connected earlier, the daemon's own trailing padding --
//! cost a few discarded bytes and nothing else.
//!
//! ## Why the daemon pads
//!
//! The USB service hands a parked listener whatever has queued, but only when
//! the NEXT serial interrupt arrives: data that lands with nothing behind it
//! waits for something behind it. `serial_flush()` exists to force that, and
//! cannot be used -- its handler in xous-core copies into a zero-length Vec
//! with `copy_from_slice`, which panics the USB service rather than flushing
//! (the interrupt path next to it uses `extend_from_slice` and is correct).
//! So the daemon writes a block of zeroes after each frame, which pushes the
//! real tail through and is itself discarded by the resynchroniser.

use std::sync::mpsc::{channel, Receiver, TryRecvError};

/// A witness bigger than this is refused rather than accumulated: a length
/// field is the one part of a frame an attacker controls for free, and the
/// device has no memory to lose to a made-up one. The largest real bundle
/// here is about 50 KB.
const MAX_BUNDLE: usize = 192 * 1024;

const MAGIC_REQ: &[u8; 4] = b"EWQ1";
const MAGIC_RSP: &[u8; 4] = b"EWR1";

/// The receiving half. Requests go out through `UsbHid::serial_send` directly,
/// which does not block; only the reply needs a thread, because the service's
/// serial read parks until data arrives.
pub struct WitnessLink {
    rx: Receiver<Vec<u8>>,
}

impl WitnessLink {
    /// Start the reader. One thread, one job: turn a byte stream into whole
    /// bundles.
    pub fn spawn() -> Self {
        let (tx, rx) = channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let usb = usb_bao1x::UsbHid::new();
            let mut acc: Vec<u8> = Vec::new();
            loop {
                let chunk = usb.serial_wait_binary();
                if chunk.is_empty() {
                    continue;
                }
                acc.extend_from_slice(&chunk);
                // Keep what cannot yet be a frame, emit what can.
                while let Some(frame) = take_frame(&mut acc) {
                    if tx.send(frame).is_err() {
                        return; // the ledger thread is gone
                    }
                }
                // A stream that never produces a frame must not grow without
                // bound: a header plus the biggest payload is all that can
                // ever be useful.
                if acc.len() > MAX_BUNDLE + 8 {
                    log::warn!("witness: {} bytes of serial with no frame in them; \
                                dropping all but the tail", acc.len());
                    let keep = acc.len() - 8;
                    acc.drain(..keep);
                }
            }
        });
        WitnessLink { rx }
    }

    /// Throw away anything that arrived before now.
    ///
    /// A reply to an abandoned request must not be mistaken for the reply to
    /// this one -- that is how the device came to hold a stale confirmation
    /// earlier in this project's history, and it cost a day of believing the
    /// wrong thing.
    pub fn drain(&self) {
        while self.rx.try_recv().is_ok() {}
    }

    /// Ask for a witness for exactly these bytes.
    pub fn request(&self, usb: &usb_bao1x::UsbHid, tx_bytes: &[u8]) {
        let mut frame = Vec::with_capacity(8 + tx_bytes.len());
        frame.extend_from_slice(MAGIC_REQ);
        frame.extend_from_slice(&(tx_bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(tx_bytes);
        // serial_send takes at most one page; a transaction fits several times
        // over, but chunk anyway rather than silently truncate a long one.
        for part in frame.chunks(2048) {
            if usb.serial_send(part).is_err() {
                log::warn!("witness: the serial port would not take the request");
                return;
            }
        }
    }

    /// A bundle, if one has arrived.
    pub fn poll(&self) -> Option<Vec<u8>> {
        match self.rx.try_recv() {
            Ok(b) => Some(b),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => None,
        }
    }
}

/// Pull one complete response frame off the front of `acc`, discarding
/// anything before its magic. Returns None when the front does not yet hold a
/// whole frame.
fn take_frame(acc: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        if acc.len() < 8 {
            return None;
        }
        if &acc[..4] != MAGIC_RSP {
            // Resynchronise: drop up to the next plausible magic, or to the
            // last three bytes if none is in sight (a magic can straddle two
            // reads).
            let next = acc
                .windows(4)
                .skip(1)
                .position(|w| w == MAGIC_RSP)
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
        let len = u32::from_be_bytes([acc[4], acc[5], acc[6], acc[7]]) as usize;
        if len > MAX_BUNDLE {
            log::warn!("witness: a frame claims {len} bytes; refusing it");
            acc.drain(..4); // past this magic, so the hunt can continue
            continue;
        }
        if acc.len() < 8 + len {
            return None;
        }
        let body = acc[8..8 + len].to_vec();
        acc.drain(..8 + len);
        return Some(body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(MAGIC_RSP);
        v.extend_from_slice(&(body.len() as u32).to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn whole_frame() {
        let mut acc = framed(b"hello");
        assert_eq!(take_frame(&mut acc).as_deref(), Some(&b"hello"[..]));
        assert!(acc.is_empty());
    }

    #[test]
    fn leading_rubbish_is_skipped() {
        let mut acc = b"\x00\x00noise".to_vec();
        acc.extend_from_slice(&framed(b"abc"));
        assert_eq!(take_frame(&mut acc).as_deref(), Some(&b"abc"[..]));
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
        assert_eq!(take_frame(&mut acc).as_deref(), Some(&b"xy"[..]));
        assert!(take_frame(&mut acc).is_none());
        assert!(acc.len() <= 3, "padding collapses to at most a straddling magic");
    }

    #[test]
    fn two_frames_in_one_read() {
        let mut acc = framed(b"one");
        acc.extend_from_slice(&framed(b"two"));
        assert_eq!(take_frame(&mut acc).as_deref(), Some(&b"one"[..]));
        assert_eq!(take_frame(&mut acc).as_deref(), Some(&b"two"[..]));
    }

    #[test]
    fn an_absurd_length_is_refused_without_eating_the_next_frame() {
        let mut acc = Vec::new();
        acc.extend_from_slice(MAGIC_RSP);
        acc.extend_from_slice(&u32::MAX.to_be_bytes());
        acc.extend_from_slice(&framed(b"real"));
        assert_eq!(take_frame(&mut acc).as_deref(), Some(&b"real"[..]));
    }
}
