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

pub struct Panel {
    driver: Driver,
    frame: Framebuffer,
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
    pub fn boxed() -> Result<Box<Self>, String> {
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
            write_frame(ptr::addr_of_mut!((*at).frame));
            ptr::addr_of_mut!((*at).primed).write(false);
            ptr::addr_of_mut!((*at).partials).write(0);
            Ok(panel.assume_init())
        }
    }

    /// Draw a confirmation and show it, with a FULL refresh.
    ///
    /// Every whole-screen change is full, at ~2.2 s, and that is a safety
    /// decision rather than a quality one.
    ///
    /// A partial refresh uses the DU waveform, which drives only the pixels
    /// the controller believes changed and does not fully reset them. Over a
    /// whole-screen change it leaves the previous screen legible underneath
    /// the new one — observed on this panel, with an entire prior
    /// confirmation readable beneath the outcome screen. On a signing device
    /// that is not cosmetic: two transactions overlaid means a person can
    /// read the wrong one and approve it. A screen that shows a transaction
    /// MUST show only that transaction.
    ///
    /// Partial refreshes are kept for incremental updates inside one screen
    /// — a hold indicator, a spinner — where no stale text can be exposed.
    pub fn show_confirm(&mut self, tx: &TxSummary, dev_key: bool) {
        // Infallible: the framebuffer's DrawTarget error is Infallible.
        let _ = draw_confirm(&mut self.frame, tx, dev_key);
        self.show(true);
    }

    /// Partial refreshes before one is forced to be full.
    ///
    /// A backstop for the incremental updates that may use `show(false)`
    /// later. Whole-screen changes do not rely on it — they are always full
    /// (see `show_confirm`), because a count-based policy still permits up to
    /// eight screens' worth of stale text to show through, and on a signing
    /// device one is too many.
    const PARTIALS_PER_FULL: u32 = 8;

    fn show(&mut self, full: bool) {
        let full = full || self.partials >= Self::PARTIALS_PER_FULL;
        let started = Instant::now();
        let result = if full {
            self.driver.full(&self.frame)
        } else {
            self.driver.partial_keep_power(&self.frame)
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

    /// Ask the person to confirm an address the host wants to use.
    pub fn show_address(&mut self, address: &str, dev_key: bool) {
        let _ = eita_screens::draw_address(&mut self.frame, address, dev_key);
        self.show(true);
    }

    /// Typed data the host sent only as hashes.
    pub fn show_typed_hashes(&mut self, domain: &str, hash_struct: &str, dev_key: bool) {
        let _ = eita_screens::draw_typed_hashes(&mut self.frame, domain, hash_struct, dev_key);
        self.show(true);
    }

    /// A Safe transaction whose fields have been PROVED to be the preimage
    /// of the hash about to be signed. Drawn only after that proof: the
    /// alternative is `show_typed_hashes`, which promises nothing.
    pub fn show_safe_tx(&mut self, tx: &eita_screens::SafeTxSummary, dev_key: bool) {
        let _ = eita_screens::draw_safe_tx(&mut self.frame, tx, dev_key);
        self.show(true);
    }

    /// A signing request whose fields the device has not decoded.
    pub fn show_blind_tx(&mut self, hash: &str, byte_len: usize, dev_key: bool) {
        let _ = eita_screens::draw_blind_tx(&mut self.frame, hash, byte_len, dev_key);
        self.show(true);
    }

    /// Draw the outcome of a decision and show it.
    pub fn show_outcome(&mut self, outcome: eita_screens::Outcome, detail: &str) {
        let _ = eita_screens::draw_outcome(&mut self.frame, outcome, detail);
        // Full, for the reason given on `show_confirm`: this screen replaces
        // a transaction, and the transaction must not remain readable under
        // the report of what was done with it.
        self.show(true);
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
