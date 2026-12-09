//! The two buttons: left rejects, right approves.
//!
//! Each switch connects its pin to ground, so the pins run with their internal
//! pull-ups and read LOW while pressed. PB1 (pin 29) is left, PB2 (pin 31) is
//! right, and both share ground on pin 28.
//!
//! Debouncing and the hold are done in a thread of their own, polling every
//! few milliseconds, because the main thread spends up to ~2 s inside a panel
//! refresh. Polling from the main loop would drop presses made while the
//! screen was drawing — and on a confirmation screen the press most likely to
//! be made early is the one that matters.
//!
//! # Why approval is a hold and rejection is a tap
//!
//! Rejecting costs nothing and should be easy. Approving moves money and
//! should take a deliberate act that a pocket, a desk edge or a cat cannot
//! perform. A one-second hold is the cheapest such act that needs no extra
//! hardware. It is also recoverable: let go early and nothing happens.

use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use embedded_hal::digital::InputPin;

use crate::hal::{self, GPIO_PORT, LEFT, RIGHT};

/// How often the pins are read. Each read is a message to the HAL service.
const POLL: Duration = Duration::from_millis(5);
/// How long a level must hold before it counts. A mechanical contact bounces
/// for a few milliseconds whenever it closes or opens.
const DEBOUNCE: Duration = Duration::from_millis(20);
/// How long the approve button must be held.
pub const HOLD: Duration = Duration::from_millis(1000);
/// The polling thread's stack: a HAL message and a channel send.
const STACK: usize = 32 * 1024;

/// What the user did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// The left button was tapped.
    Rejected,
    /// The right button was held for [`HOLD`].
    Approved,
}

#[derive(Clone, Copy)]
struct Debounce {
    pressed: bool,
    level: bool,
    since: Instant,
    /// Set while the pin has read pressed ever since the thread started, and
    /// has not yet been seen released.
    ///
    /// A button that is ALREADY down when the prompt appears is not a
    /// decision about that prompt. It is a stuck pin, a floating input, a
    /// wire shorted on the bench, or someone still holding the button from
    /// the previous screen. Accepting it means the device decides before the
    /// person has read anything — which is what it did: with no buttons
    /// wired at all it rejected the transaction on its own.
    ///
    /// So a press only counts after the pin has been seen released once.
    /// This is the same reason a terminal flushes pending input before it
    /// prompts.
    held_from_the_start: bool,
}

impl Debounce {
    fn new(now: Instant, level_now: bool) -> Self {
        Self {
            pressed: level_now,
            level: level_now,
            since: now,
            held_from_the_start: level_now,
        }
    }

    /// Feed one reading. Returns `Some(true)` on a debounced press and
    /// `Some(false)` on a debounced release.
    ///
    /// A press is suppressed while the pin has never been seen released; see
    /// `held_from_the_start`.
    fn update(&mut self, level: bool, now: Instant) -> Option<bool> {
        if level != self.level {
            self.level = level;
            self.since = now;
            return None;
        }
        if level != self.pressed && now.duration_since(self.since) >= DEBOUNCE {
            self.pressed = level;
            if !level {
                // A release clears the guard: from here on, presses count.
                self.held_from_the_start = false;
            } else if self.held_from_the_start {
                return None;
            }
            return Some(level);
        }
        None
    }
}

/// Start the polling thread. Decisions arrive on the returned receiver.
pub fn start() -> Result<Receiver<Decision>, String> {
    let (tx, rx) = channel();
    thread::Builder::new()
        .name("eita-buttons".into())
        .stack_size(STACK)
        .spawn(move || poll(tx))
        .map_err(|e| format!("buttons: cannot start the polling thread: {e}"))?;
    Ok(rx)
}

fn poll(tx: Sender<Decision>) {
    // Pull-ups on: the switch pulls the pin down, so pressed reads low.
    let mut left = hal::Input::new(GPIO_PORT, LEFT, true);
    let mut right = hal::Input::new(GPIO_PORT, RIGHT, true);
    log::info!("buttons: PB1 (pin 29) reject, PB2 (pin 31) approve, ground pin 28");

    let now = Instant::now();
    // The levels as found. Logged because a pin that reads pressed with
    // nothing wired to it is the difference between "the user decided" and
    // "the hardware decided", and that is not guessable from the outcome.
    let left_now = left.is_low().unwrap_or(false);
    let right_now = right.is_low().unwrap_or(false);
    log::info!(
        "buttons: at start PB1={} PB2={} (pressed = pin pulled to ground)",
        if left_now { "DOWN" } else { "up" },
        if right_now { "DOWN" } else { "up" },
    );
    if left_now || right_now {
        log::warn!(
            "buttons: a button reads DOWN with nothing pressed. If no switch is \
             wired, the pad's pull-up is not holding the pin high. Presses are \
             ignored until the pin is seen released, so this cannot decide for you."
        );
    }
    let mut l = Debounce::new(now, left_now);
    let mut r = Debounce::new(now, right_now);
    // When the approve button went down, if it is down.
    let mut holding: Option<Instant> = None;
    // Set once a hold has fired, so one long press cannot approve twice.
    let mut hold_fired = false;

    loop {
        let now = Instant::now();
        // `is_low` is the press: the pin is pulled to ground by the switch.
        // Infallible on this target.
        let left_down = left.is_low().unwrap_or(false);
        let right_down = right.is_low().unwrap_or(false);

        if let Some(true) = l.update(left_down, now) {
            // Rejection fires on the press, not the release: it is the safe
            // outcome, so it should feel immediate.
            log::info!("buttons: reject");
            let _ = tx.send(Decision::Rejected);
        }

        match r.update(right_down, now) {
            Some(true) => {
                holding = Some(now);
                hold_fired = false;
            }
            Some(false) => {
                if !hold_fired {
                    // Released early. Nothing happens, deliberately — but say
                    // so, or a user who let go at 900 ms has no idea why
                    // nothing did.
                    log::info!("buttons: approve released before the hold completed");
                }
                holding = None;
            }
            None => {}
        }

        if let Some(started) = holding {
            if !hold_fired && now.duration_since(started) >= HOLD {
                hold_fired = true;
                log::info!("buttons: approve");
                let _ = tx.send(Decision::Approved);
            }
        }

        thread::sleep(POLL);
    }
}
