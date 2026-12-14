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
//!   host -> device   "EWH1"  0        a daemon is listening (twice a second)
//!   device -> host   "EWD1"  0        the device is listening (answering EWH1)
//!
//! EWD1 is an ANSWER, not an announcement: the device sends one when it hears
//! a heartbeat and has not replied in the last couple of seconds. A daemon
//! started after the app therefore still learns the device is there, within
//! half a second -- and, more useful than it sounds, a daemon that hears
//! nothing back knows the device-to-host direction is broken, without needing
//! a transaction to discover it with.
//!
//! The two heartbeats are not decoration. Without them a device cannot tell
//! "no daemon" from "a daemon that is slow", so every signature would pay the
//! full timeout before giving up -- and a daemon started after the app would
//! never be found. With them the device waits only when it has just heard
//! one, and the cost when nobody is listening is nothing at all.
//!
//! They also keep the pipe busy, which matters for a reason given below.
//!
//! Big-endian because every other length on this wire is, and a reader that
//! has to remember which way round each field goes gets one wrong eventually.
//!
//! A reader resynchronises by hunting for the magic, so stray bytes -- a
//! terminal that was connected earlier, the daemon's own trailing padding --
//! cost a few discarded bytes and nothing else.
//!
//! ## Why the daemon pads, and why it heartbeats
//!
//! The USB service hands a parked listener whatever has queued, but only when
//! the NEXT serial interrupt arrives: data that lands with nothing behind it
//! waits for something behind it. `serial_flush()` exists to force that, and
//! cannot be used -- its handler in xous-core copies into a zero-length Vec
//! with `copy_from_slice`, which panics the USB service rather than flushing
//! (the interrupt path next to it uses `extend_from_slice` and is correct).
//!
//! So the daemon writes a block of zeroes after each frame, which pushes the
//! real tail through and is itself discarded by the resynchroniser -- and the
//! heartbeat means there is almost always something behind anything anyway.

// AtomicU32, not U64: rv32 has no 64-bit atomics. Milliseconds in 32 bits
// wrap after 49 days, and `daemon_seen` compares a two-second window, so a
// wrap costs at worst one missed probe.
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Instant;

/// A witness bigger than this is refused rather than accumulated: a length
/// field is the one part of a frame an attacker controls for free, and the
/// device has no memory to lose to a made-up one. The largest real bundle
/// here is about 50 KB.
const MAX_BUNDLE: usize = 192 * 1024;

const MAGIC_REQ: &[u8; 4] = b"EWQ1";
const MAGIC_RSP: &[u8; 4] = b"EWR1";
const MAGIC_HELLO: &[u8; 4] = b"EWH1";
const MAGIC_HERE: &[u8; 4] = b"EWD1";

/// A heartbeat older than this does not count as a daemon. The daemon sends
/// one twice a second, so this tolerates three missed beats -- enough for a
/// daemon busy building a bundle, short enough that a daemon somebody killed
/// does not keep the device waiting for it.
const HELLO_FRESH_MS: u32 = 2000;

/// The receiving half. Requests go out through `UsbHid::serial_send` directly,
/// which does not block; only the reply needs a thread, because the service's
/// serial read parks until data arrives.
pub struct WitnessLink {
    rx: Receiver<Vec<u8>>,
    /// Milliseconds since this link was made, at the last heartbeat. Zero
    /// means never. Shared with the reader thread.
    last_hello: Arc<AtomicU32>,
    born: Instant,
}

impl WitnessLink {
    /// Start the reader. One thread, one job: turn a byte stream into whole
    /// bundles.
    pub fn spawn() -> Self {
        let (tx, rx) = channel::<Vec<u8>>();
        let last_hello = Arc::new(AtomicU32::new(0));
        let born = Instant::now();
        let hb = last_hello.clone();
        std::thread::spawn(move || {
            let usb = usb_bao1x::UsbHid::new();
            let mut hello = Vec::new();
            hello.extend_from_slice(MAGIC_HERE);
            hello.extend_from_slice(&0u32.to_be_bytes());
            // Once now, in case a daemon is already listening, and thereafter
            // in answer to its heartbeat.
            usb.serial_send(&hello).ok();
            let mut last_answer = Instant::now();

            let mut acc: Vec<u8> = Vec::new();
            // Progress, so a transfer that stops halfway says where. The
            // service hands a parked listener at most one page per serial
            // interrupt and only on the NEXT one, so a burst nobody paces
            // strands in its queue; without a count, that looks exactly like
            // a daemon that sent nothing at all.
            let mut total: usize = 0;
            let mut reported: usize = 0;
            loop {
                let chunk = usb.serial_wait_binary();
                if chunk.is_empty() {
                    continue;
                }
                total += chunk.len();
                acc.extend_from_slice(&chunk);
                if total >= reported + 8192 {
                    reported = total;
                    log::info!("witness: {total} bytes in from the serial so far \
                                ({} buffered, last read {})", acc.len(), chunk.len());
                }
                // Keep what cannot yet be a frame, emit what can.
                while let Some(frame) = take_frame(&mut acc) {
                    match frame {
                        Frame::Hello => {
                            hb.store(born.elapsed().as_millis() as u32 + 1,
                                     Ordering::Relaxed);
                            // Answer, but not to every beat: twice a second
                            // in each direction is traffic for nothing.
                            if last_answer.elapsed().as_millis() >= 2000 {
                                last_answer = Instant::now();
                                usb.serial_send(&hello).ok();
                            }
                        }
                        Frame::Bundle(b) => {
                            if tx.send(b).is_err() {
                                return; // the ledger thread is gone
                            }
                        }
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
        WitnessLink { rx, last_hello, born }
    }

    /// Has a daemon said it is listening, recently enough to be worth waiting
    /// for?
    ///
    /// This is the whole reason the heartbeat exists. Without it the device
    /// cannot tell an absent daemon from a slow one, so every signature pays
    /// the full timeout -- and a daemon started after the app is never found.
    pub fn daemon_seen(&self) -> bool {
        let at = self.last_hello.load(Ordering::Relaxed);
        if at == 0 {
            return false;
        }
        let now = self.born.elapsed().as_millis() as u32 + 1;
        now.saturating_sub(at) <= HELLO_FRESH_MS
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

/// What came off the wire.
#[derive(Debug, PartialEq)]
enum Frame {
    /// A daemon is listening.
    Hello,
    /// A witness bundle.
    Bundle(Vec<u8>),
}

/// Is this a magic the device accepts from the host?
fn inbound_magic(w: &[u8]) -> bool {
    w == MAGIC_RSP || w == MAGIC_HELLO
}

/// Pull one complete inbound frame off the front of `acc`, discarding anything
/// before its magic. Returns None when the front does not yet hold a whole
/// frame.
fn take_frame(acc: &mut Vec<u8>) -> Option<Frame> {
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
        let is_hello = &acc[..4] == MAGIC_HELLO;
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
        // A heartbeat carries nothing; anything that claims to be one and is
        // not empty is some other traffic that happens to start with those
        // four bytes, and is dropped rather than guessed at.
        if is_hello {
            return Some(Frame::Hello);
        }
        return Some(Frame::Bundle(body));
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

    fn bundle(b: &[u8]) -> Option<Frame> { Some(Frame::Bundle(b.to_vec())) }

    fn hello() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(MAGIC_HELLO);
        v.extend_from_slice(&0u32.to_be_bytes());
        v
    }

    #[test]
    fn whole_frame() {
        let mut acc = framed(b"hello");
        assert_eq!(take_frame(&mut acc), bundle(b"hello"));
        assert!(acc.is_empty());
    }

    #[test]
    fn leading_rubbish_is_skipped() {
        let mut acc = b"\x00\x00noise".to_vec();
        acc.extend_from_slice(&framed(b"abc"));
        assert_eq!(take_frame(&mut acc), bundle(b"abc"));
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
        assert_eq!(take_frame(&mut acc), bundle(b"xy"));
        assert!(take_frame(&mut acc).is_none());
        assert!(acc.len() <= 3, "padding collapses to at most a straddling magic");
    }

    #[test]
    fn a_heartbeat_between_two_bundles() {
        let mut acc = hello();
        acc.extend_from_slice(&framed(b"after"));
        assert_eq!(take_frame(&mut acc), Some(Frame::Hello));
        assert_eq!(take_frame(&mut acc), bundle(b"after"));
    }

    #[test]
    fn two_frames_in_one_read() {
        let mut acc = framed(b"one");
        acc.extend_from_slice(&framed(b"two"));
        assert_eq!(take_frame(&mut acc), bundle(b"one"));
        assert_eq!(take_frame(&mut acc), bundle(b"two"));
    }

    #[test]
    fn an_absurd_length_is_refused_without_eating_the_next_frame() {
        let mut acc = Vec::new();
        acc.extend_from_slice(MAGIC_RSP);
        acc.extend_from_slice(&u32::MAX.to_be_bytes());
        acc.extend_from_slice(&framed(b"real"));
        assert_eq!(take_frame(&mut acc), bundle(b"real"));
    }
}
