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
//! Every frame: a 4-byte magic, a 4-byte big-endian length, the payload.
//!
//!   device -> host   "EWQ1"  tx_len   the exact transaction bytes to be signed
//!   host -> device   "EWS1"  4        a bundle of this many bytes follows
//!   host -> device   "EWC1"  len      one piece of it
//!   device -> host   "EWA1"  4        how many bundle bytes the device holds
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
//! Big-endian because every other length on this wire is, and a reader that
//! has to remember which way round each field goes gets one wrong eventually.
//!
//! A reader resynchronises by hunting for the magic, so stray bytes -- a
//! terminal that was connected earlier, a chunk from a transfer that was
//! abandoned -- cost a few discarded bytes and nothing else.
//!
//! ## Why the bundle is chunked and acknowledged
//!
//! Because this channel loses data when two writes are in flight, and the
//! loss is in the USB service, not in the timing. In `services/usb-bao1x`,
//! the interrupt handler does:
//!
//! ```ignore
//! if let Ok(count) = serial.read(&mut usb.serial_rx) {
//!     xous::try_send_message(usb.conn, scalar(IrqSerialRx, count)).ok();
//! }
//! ```
//!
//! `usb.serial_rx` is ONE buffer, `[u8; SERIAL_MAX_PACKET_SIZE]`, shared with
//! the main loop, which copies `cu.serial_rx[..valid_bytes]` out when it gets
//! the message. Nothing synchronises the two. A second packet that arrives
//! before the main loop has copied the first overwrites it -- and the send is
//! `try_send_message(..).ok()`, which drops the notification outright when the
//! server's queue is full. So a burst does not arrive slowly; most of it does
//! not arrive at all.
//!
//! That is why an 8-byte heartbeat every 500 ms always worked while a 38 KB
//! bundle vanished completely, and why pacing the writes did not help: 512
//! bytes with a 4 ms gap is still eight packets back to back, and seven of
//! them land on top of each other.
//!
//! The fix that does not require changing the service is to have only one
//! write in flight at a time. The daemon announces a length, then sends one
//! chunk and waits for the device's receipt before sending the next. The
//! receipt is sent from this file, after `serial_wait_binary` has returned --
//! which is to say after the main loop has already copied the bytes out of
//! that shared buffer. So the acknowledgement does not merely pace the
//! sender; it proves the hazard has passed.
//!
//! A chunk may be up to a packet: `SERIAL_MAX_PACKET_SIZE` is 512 here, not
//! 64, so a 38 KB bundle is about 80 round trips rather than 600.
//!
//! The receipt carries a count rather than an index so that a daemon can tell
//! a lost chunk from a slow one and resume from exactly where the device got
//! to, without either side keeping a window.
//!
//! `serial_flush()` would be the honest way to push a tail through and cannot
//! be used: its handler in xous-core copies into a zero-length Vec with
//! `copy_from_slice`, which panics the USB service rather than flushing it
//! (the interrupt path next to it uses `extend_from_slice` and is correct).
//!
// AtomicU32, not U64: rv32 has no 64-bit atomics. Milliseconds in 32 bits
// wrap after 49 days, and `daemon_seen` compares a two-second window, so a
// wrap costs at worst one missed probe.
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Instant;

#[path = "witness_frame.rs"]
mod frame;
use frame::{take_frame, Frame, HELLO_FRESH_MS, MAGIC_ACK, MAGIC_HERE, MAGIC_REQ, MAX_BUNDLE};

/// A witness bigger than this is refused rather than accumulated: a length
/// field is the one part of a frame an attacker controls for free, and the
/// device has no memory to lose to a made-up one. The largest real bundle
/// here is about 50 KB.
/// The receiving half. Requests go out through `UsbHid::serial_send` directly,
/// which does not block; only the reply needs a thread, because the service's
/// serial read parks until data arrives.
pub struct WitnessLink {
    rx: Receiver<Vec<u8>>,
    /// Milliseconds since this link was made, at the last heartbeat. Zero
    /// means never. Shared with the reader thread.
    last_hello: Arc<AtomicU32>,
    born: Instant,
    stats: Arc<LinkStats>,
}

/// What the reader has seen, readable from another thread.
///
/// Not a convenience. Three evenings of this channel went into guessing what
/// the device received from what the daemon sent, with the UART log silent
/// whenever the app was started from the boot console -- which is to say
/// exactly when it mattered. These counters answer "how much arrived" over
/// HID, on demand, from the host that is already talking to the device.
#[derive(Default)]
pub struct LinkStats {
    /// Every byte the serial has handed up, since the link was made.
    pub total: AtomicU32,
    /// Bytes sitting in the reassembly buffer, not yet a frame.
    pub buffered: AtomicU32,
    /// Bytes of the bundle assembled so far, and how many are expected.
    pub assembled: AtomicU32,
    pub want: AtomicU32,
}

impl LinkStats {
    fn store_total(&self, total: usize, buffered: usize, assembled: usize, want: usize) {
        self.total.store(total as u32, Ordering::Relaxed);
        self.buffered.store(buffered as u32, Ordering::Relaxed);
        self.assembled.store(assembled as u32, Ordering::Relaxed);
        self.want.store(want as u32, Ordering::Relaxed);
    }
}

impl WitnessLink {
    /// Start the reader. One thread, one job: turn a byte stream into whole
    /// bundles.
    pub fn spawn() -> Self {
        let (tx, rx) = channel::<Vec<u8>>();
        let last_hello = Arc::new(AtomicU32::new(0));
        let born = Instant::now();
        let hb = last_hello.clone();
        let stats = Arc::new(LinkStats::default());
        let stats_r = stats.clone();
        std::thread::spawn(move || {
            let stats = stats_r;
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
            // The bundle being assembled, and how many bytes it will be.
            // `want == 0` means no transfer is in progress.
            let mut asm: Vec<u8> = Vec::new();
            let mut want: usize = 0;
            // When the buffer first held an incomplete frame, so one that
            // never completes can be stepped over rather than waited on.
            let mut stuck_since: Option<Instant> = None;
            loop {
                let chunk = usb.serial_wait_binary();
                if chunk.is_empty() {
                    continue;
                }
                total += chunk.len();
                stats.store_total(total, acc.len(), asm.len(), want);
                acc.extend_from_slice(&chunk);
                if total >= reported + 8192 {
                    reported = total;
                    log::info!("witness: {total} bytes in from the serial so far \
                                ({} of {} assembled)", asm.len(), want);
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
                        Frame::Start(n) => {
                            log::info!("witness: a daemon is about to send {n} bytes");
                            asm.clear();
                            want = n;
                            send_ack(&usb, 0);
                        }
                        Frame::Chunk(at, c) => {
                            if want == 0 {
                                // A chunk with no start before it: the daemon
                                // restarted mid-transfer, or this is the tail
                                // of one we gave up on. Acknowledge nothing
                                // and wait for a start.
                                send_ack(&usb, 0);
                                continue;
                            }
                            // The offset is what makes a retransmission safe.
                            // A receipt that goes missing makes the daemon
                            // send a chunk the device already has; without
                            // this check it would be appended twice and the
                            // bundle would be quietly wrong, which is far
                            // worse than a transfer that fails.
                            if at == asm.len() && asm.len() + c.len() <= want {
                                asm.extend_from_slice(&c);
                            }
                            send_ack(&usb, asm.len() as u32);
                            if asm.len() >= want {
                                let done = core::mem::take(&mut asm);
                                want = 0;
                                if tx.send(done).is_err() {
                                    return; // the ledger thread is gone
                                }
                            }
                        }
                    }
                }
                // An incomplete frame must not be able to wedge the channel.
                //
                // A header whose length is plausible but wrong -- a chunk
                // that arrived in pieces because the far side wrote more
                // than one packet, say -- makes `take_frame` wait for bytes
                // that are not coming, and EVERY heartbeat after it queues up
                // behind that frame where nothing can see it. The device
                // then looks dead to a daemon and refuses to ask for a
                // witness at all, because it has not heard a heartbeat.
                //
                // A real frame completes in milliseconds. One that has not
                // completed in seconds is not slow, it is wrong: step past
                // its magic and let the resynchroniser find the next.
                if acc.len() >= 8 {
                    match stuck_since {
                        None => stuck_since = Some(Instant::now()),
                        Some(t) if t.elapsed().as_millis() >= 3000 => {
                            log::warn!("witness: {} bytes have not completed a frame \
                                        in 3 s; resynchronising", acc.len());
                            acc.drain(..4);
                            stuck_since = None;
                            while let Some(frame) = take_frame(&mut acc) {
                                if let Frame::Hello = frame {
                                    hb.store(born.elapsed().as_millis() as u32 + 1,
                                             Ordering::Relaxed);
                                }
                            }
                        }
                        Some(_) => {}
                    }
                } else {
                    stuck_since = None;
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
        WitnessLink { rx, last_hello, born, stats }
    }

    /// `(total, buffered, assembled, want)` as the reader last saw them.
    pub fn counters(&self) -> (u32, u32, u32, u32) {
        (self.stats.total.load(Ordering::Relaxed),
         self.stats.buffered.load(Ordering::Relaxed),
         self.stats.assembled.load(Ordering::Relaxed),
         self.stats.want.load(Ordering::Relaxed))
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


/// Is this a magic the device accepts from the host?

/// Pull one complete inbound frame off the front of `acc`, discarding anything
/// before its magic. Returns None when the front does not yet hold a whole
/// frame.
/// Tell the daemon how many bundle bytes the device holds.
///
/// This is the whole flow control. It is sent after every chunk, including
/// the first, so a daemon never has more than one write in flight.
fn send_ack(usb: &usb_bao1x::UsbHid, have: u32) {
    let mut f = Vec::with_capacity(12);
    f.extend_from_slice(MAGIC_ACK);
    f.extend_from_slice(&4u32.to_be_bytes());
    f.extend_from_slice(&have.to_be_bytes());
    usb.serial_send(&f).ok();
}
