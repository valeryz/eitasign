//! The e-paper panel: the confirmation screen, on glass.
//!
//! Adapted from the bench app in micovi/dabao-epaper, which is where the
//! driver and the shim come from. What is kept verbatim is the construction,
//! because that part is not a style choice — see `boxed`.
//!
//! Refresh policy, from the driver's measurements:
//!
//! - `full` (~2 s) clears ghosting and pays back DC drive owed by preceding
//!   partials. The panel must see one before anything else: the driver's idea
//!   of what is on the glass starts as all-white.
//! - `partial` (~237 ms with the rails already on) is what paging through a
//!   transaction uses — fast enough that a button press feels answered.
//! - The rails must not stay on. `power_off` once updates stop.

use core::convert::Infallible;
use core::ptr;
use std::fmt;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use std::time::Instant;

use eita_screens::{draw_confirm, TxSummary};
use epd_3in7::{Epd3in7, Framebuffer};

use crate::hal::{self, Delay, Spim2, BUSY, DC, GPIO_PORT, RST};

/// Waveshare's own rate. The controller tolerates up to 20 MHz, but their FAQ
/// blames a fast clock for image offset, and 4 MHz is what has been measured
/// working on this board.
pub const SPI_HZ: u32 = 4_000_000;

type Driver = Epd3in7<Spim2, hal::Output, hal::Output, hal::Input, Delay>;
type Error = epd_3in7::Error<hal::SpiError, Infallible>;

struct Failure(Error);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            epd_3in7::Error::BusyTimeout => f.write_str(
                "BUSY stayed high for 10 s - check the BUSY wire (PB5), that the HAT has \
                 3V3 on pin 36, and that its BS switch is set to 0 (4-line SPI)",
            ),
            other => write!(f, "{other:?}"),
        }
    }
}

struct Panel {
    driver: Driver,
    /// Whether the panel has been shown a full refresh since power-on.
    primed: bool,
    /// Partial refreshes since the last full one.
    partials: u32,
}

impl Panel {
    /// Set up SPI and the three pins, and build the panel in a heap block.
    ///
    /// Field by field through a `MaybeUninit` box, with `#[inline(never)]`
    /// writers, because the frame buffer (33,600 bytes) and the driver's two
    /// images (16,800 each) are 66 KiB together. A Xous main thread's stack
    /// is 128 KiB and **an overflow is silent — the process dies before it
    /// prints anything**. Built by value and then boxed, a size-optimised
    /// build was measured carrying these arrays two and a half times over, a
    /// 164 KiB frame. This is not premature: it is the documented way this
    /// panel kills a process on this board.
    fn boxed() -> Result<Box<Self>, String> {
        let spi = Spim2::new(SPI_HZ)?;
        log::info!("panel: spim2 PC0 clk / PC1 din / PC3 cs, sck_hz={}", spi.sck_hz);

        let dc = hal::Output::new(GPIO_PORT, DC, true);
        let rst = hal::Output::new(GPIO_PORT, RST, true);
        // No pull. The pads offer pull-ups only and this panel's BUSY is
        // active HIGH, so a pull-up would read "busy" forever on an unplugged
        // wire rather than failing fast.
        let busy = hal::Input::new(GPIO_PORT, BUSY, false);
        log::info!("panel: dc PB3, rst PB4, busy PB5");

        let mut panel = Box::<Panel>::new_uninit();
        let at = panel.as_mut_ptr();
        // SAFETY: `at` is the box's block, sized and aligned for a Panel.
        // Each field is written exactly once, in place, and none is read
        // before `assume_init`.
        unsafe {
            write_driver(ptr::addr_of_mut!((*at).driver), spi, dc, rst, busy);
            ptr::addr_of_mut!((*at).primed).write(false);
            ptr::addr_of_mut!((*at).partials).write(0);
            Ok(panel.assume_init())
        }
    }


    /// Partial refreshes before one is forced to be full.
    ///
    /// A backstop for the incremental updates that may use `show(false)`
    /// later. Whole-screen changes do not rely on it — they are always full
    /// (see `show_confirm`), because a count-based policy still permits up to
    /// eight screens' worth of stale text to show through, and on a signing
    /// device one is too many.
    const PARTIALS_PER_FULL: u32 = 8;

    fn show(&mut self, frame: &Framebuffer, full: bool) {
        let full = full || self.partials >= Self::PARTIALS_PER_FULL;
        let started = Instant::now();
        let result = if full {
            self.driver.full(frame)
        } else {
            self.driver.partial_keep_power(frame)
        };
        let ms = started.elapsed().as_millis();
        match result {
            Ok(()) => {
                self.primed = true;
                self.partials = if full { 0 } else { self.partials + 1 };
                log::info!("panel: {} refresh in {ms} ms", if full { "full" } else { "partial" });
            }
            Err(e) => log::error!("panel: refresh failed after {ms} ms: {}", Failure(e)),
        }
    }






    /// Turn the high-voltage rails off. Call once updates stop: leaving the
    /// panel in a high-voltage state is what Waveshare warns can damage it.
    pub fn rest(&mut self) {
        if self.driver.is_powered() {
            if let Err(e) = self.driver.power_off() {
                log::error!("panel: power_off failed: {}", Failure(e));
            }
        }
    }

    /// Deep sleep. The next refresh wakes the panel with a reset and an init.
    pub fn sleep(&mut self) {
        if let Err(e) = self.driver.sleep() {
            log::error!("panel: sleep failed: {}", Failure(e));
        }
        // After a sleep the controller has forgotten both RAMs, so the next
        // screen needs a full refresh again.
        self.primed = false;
    }
}

/// One screen's work handed to the drawing thread.
struct Job {
    frame: Box<Framebuffer>,
    full: bool,
}

/// The panel, seen from the thread that serves USB.
///
/// A full refresh takes about 1.8 s, and for that whole time the e-paper
/// driver is blocked on the BUSY line. While the panel lived on the serving
/// thread, that was 1.8 s in which the host's `getAppAndVersion` heartbeat
/// went unanswered — and the Ledger device-management-kit, which both
/// MetaMask and Safe's web app use, gives up after 800 ms. Measured against
/// the real device: **2444 ms with no heartbeat answered** across one
/// confirmation, three times the host's budget. The session died while the
/// person was still reading the screen, and the signature arrived on a
/// connection the host had already torn down.
///
/// `pump` solved this only for the window where a person is deciding. The
/// refresh itself, and the outcome screen drawn after signing, were still
/// blocking — and the outcome screen blocked the REPLY, so the host waited
/// 1.8 s for a signature that was already computed.
///
/// So the refresh moves to its own thread. Drawing stays here: it is pure
/// CPU over a byte array and costs milliseconds. Only the push to glass is
/// slow, and only that is handed over.
///
/// There is exactly one framebuffer and it travels: sent with the job, sent
/// back when the screen is on glass. So the buffer coming back IS the
/// completion signal, and no screen can be drawn over one still being
/// pushed. `reclaim` is how the caller asks, without blocking, whether that
/// has happened — see `Ctx::await_panel`, which pumps the heartbeat while it
/// waits.
pub struct PanelLink {
    jobs: Sender<Job>,
    done: Receiver<Box<Framebuffer>>,
    /// The buffer to draw into; `None` while a refresh is in flight.
    spare: Option<Box<Framebuffer>>,
}

impl PanelLink {
    /// Start the thread that drives the panel, and wait for it to come up.
    ///
    /// The panel is built ON that thread rather than moved onto it: the SPI
    /// and GPIO handles hold raw register pointers and are not `Send`, so
    /// they must never cross. What crosses is the framebuffer, which is
    /// bytes. Construction still has to be reported back, because a board
    /// with no panel attached must refuse to serve a host rather than sign
    /// against a screen nobody can read.
    pub fn spawn() -> Result<Self, String> {
        let frame = alloc_frame();
        let (jobs, inbox) = channel::<Job>();
        let (outbox, done) = channel::<Box<Framebuffer>>();
        let (ready, started) = channel::<Result<(), String>>();

        thread::Builder::new()
            .name("panel".into())
            // No stack_size: the default is what the panel's own construction
            // was written against, and guessing lower risks the silent death
            // `boxed` documents. The big arrays are on the heap either way.
            .spawn(move || {
                let mut panel = match Panel::boxed() {
                    Ok(p) => {
                        let _ = ready.send(Ok(()));
                        p
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                while let Ok(job) = inbox.recv() {
                    panel.show(&job.frame, job.full);
                    // Returning the buffer is what tells the serving thread
                    // the screen is up. If that send fails the other end is
                    // gone and there is nothing left to draw for.
                    if outbox.send(job.frame).is_err() {
                        break;
                    }
                }
                log::info!("panel: the drawing thread stopped");
            })
            .map_err(|e| format!("could not start the panel thread: {e}"))?;

        match started.recv() {
            Ok(Ok(())) => Ok(PanelLink { jobs, done, spare: Some(frame) }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("the panel thread died before it reported".into()),
        }
    }

    /// Take the buffer back if the last screen has reached the glass.
    ///
    /// Never blocks: a caller that needs to wait must do so while still
    /// answering the host.
    pub fn reclaim(&mut self) -> bool {
        if self.spare.is_none() {
            if let Ok(frame) = self.done.try_recv() {
                self.spare = Some(frame);
            }
        }
        self.spare.is_some()
    }

    /// Draw, and hand the bytes over. Call `reclaim` until it is true first.
    fn draw(&mut self, full: bool, f: impl FnOnce(&mut Framebuffer)) {
        let Some(mut frame) = self.spare.take() else {
            // Dropping the screen beats drawing over one still being pushed:
            // a half-replaced e-paper image is a readable mixture of two
            // transactions, which is the thing the full-refresh policy exists
            // to prevent.
            log::error!("panel: a screen was dropped — the previous refresh is \
                         still in flight");
            return;
        };
        f(&mut frame);
        if self.jobs.send(Job { frame, full }).is_err() {
            log::error!("panel: the drawing thread is gone; nothing was shown");
        }
    }

    /// Draw a confirmation, with a FULL refresh.
    ///
    /// Every whole-screen change is full, at ~1.8 s, and that is a safety
    /// decision rather than a quality one.
    ///
    /// A partial refresh uses the DU waveform, which drives only the pixels
    /// the controller believes changed and does not fully reset them. Over a
    /// whole-screen change it leaves the previous screen legible underneath
    /// the new one — observed on this panel, with an entire prior
    /// confirmation readable beneath the outcome screen. On a signing device
    /// that is not cosmetic: two transactions overlaid means a person can
    /// read the wrong one and approve it.
    pub fn show_confirm(&mut self, tx: &TxSummary, dev_key: bool) {
        self.draw(true, |f| {
            // Infallible: the framebuffer's DrawTarget error is Infallible.
            let _ = draw_confirm(f, tx, dev_key);
        });
    }

    /// Ask the person to confirm an address the host wants to use.
    pub fn show_address(&mut self, address: &str, dev_key: bool) {
        self.draw(true, |f| { let _ = eita_screens::draw_address(f, address, dev_key); });
    }

    /// Typed data the host sent only as hashes.
    pub fn show_typed_hashes(&mut self, domain: &str, hash_struct: &str, dev_key: bool) {
        self.draw(true, |f| {
            let _ = eita_screens::draw_typed_hashes(f, domain, hash_struct, dev_key);
        });
    }

    /// A Safe transaction whose fields have been PROVED to be the preimage
    /// of the hash about to be signed. Drawn only after that proof: the
    /// alternative is `show_typed_hashes`, which promises nothing.
    pub fn show_safe_tx(&mut self, tx: &eita_screens::SafeTxSummary, dev_key: bool) {
        self.draw(true, |f| { let _ = eita_screens::draw_safe_tx(f, tx, dev_key); });
    }

    /// A signing request whose fields the device has not decoded.
    pub fn show_blind_tx(&mut self, hash: &str, byte_len: usize, dev_key: bool) {
        self.draw(true, |f| { let _ = eita_screens::draw_blind_tx(f, hash, byte_len, dev_key); });
    }

    /// The idle screen: the device's name and what it claims to do.
    ///
    /// Drawn once at startup. E-paper holds its last image through a power
    /// cycle, so without this the board wakes still showing the outcome of
    /// whatever it last signed, with nothing on it to say the sentence is old.
    pub fn show_splash(&mut self, dev_key: bool) {
        self.draw(true, |f| { let _ = eita_screens::draw_splash(f, dev_key); });
    }

    /// Draw the outcome of a decision.
    pub fn show_outcome(&mut self, outcome: eita_screens::Outcome, detail: &str) {
        self.draw(true, |f| { let _ = eita_screens::draw_outcome(f, outcome, detail); });
    }
}

/// A framebuffer on the heap, written in place.
///
/// 33,600 bytes. Built by value it would land on the stack first, and a Xous
/// stack overflow kills the process without printing anything — see `boxed`.
fn alloc_frame() -> Box<Framebuffer> {
    let mut frame = Box::<Framebuffer>::new_uninit();
    // SAFETY: the box is sized and aligned for a Framebuffer, written once,
    // and not read before `assume_init`.
    unsafe {
        write_frame(frame.as_mut_ptr());
        frame.assume_init()
    }
}

#[inline(never)]
unsafe fn write_driver(
    at: *mut Driver,
    spi: Spim2,
    dc: hal::Output,
    rst: hal::Output,
    busy: hal::Input,
) {
    // SAFETY: the caller's.
    unsafe { at.write(Epd3in7::new(spi, dc, rst, busy, Delay)) }
}

#[inline(never)]
unsafe fn write_frame(at: *mut Framebuffer) {
    // SAFETY: the caller's.
    unsafe { at.write(Framebuffer::new()) }
}
