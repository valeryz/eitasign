//! Runs the Eita EVM's self-test on a bao1x board and logs the result.
//!
//! The engine is the same source that runs on a workstation; `eita_selftest`
//! (c/rv32/selftest.c) is the same source too, and it passes against the ARM64
//! engine, which is the trusted reference. So the only question this app asks
//! is whether the **rv32 lowering** agrees — a cross-backend differential, on
//! hardware. A non-zero mask names the check that disagreed.
//!
//! The app supplies the six symbols the engine leaves undefined: the five
//! runtime hooks (c/rv32/README.md) and the gas-overflow trap.

mod buttons;
mod hal;
mod panel;
mod wallet;

use core::ffi::c_char;
use std::alloc::{alloc, dealloc, Layout};

extern "C" {
    /// Returns 0, or a bitmask of the checks that failed.
    fn eita_selftest(gas_add_out: *mut u64) -> u32;
    /// The signing core's own vectors, on the target. Same bitmask shape.
    fn wallet_selftest() -> u32;
    fn wallet_selftest_check(i: u32) -> *const c_char;
    /// The name of check `i`, or NULL past the last one.
    fn eita_selftest_check(i: u32) -> *const c_char;
}

/// The checks, in bit order, read from the engine rather than restated here.
///
/// This was a `const CHECKS: [&str; 10]`, which is one copy of a list the
/// engine and the QEMU runtime also held. When the mask grew to fifteen, two
/// of the three copies still printed ten lines — so a regression in a newly
/// lowered handler would have shown up only as a mask the eye had to decode.
fn checks() -> impl Iterator<Item = String> {
    (0u32..).map_while(|i| {
        let p = unsafe { eita_selftest_check(i) };
        // NULL is the end of the list, which is why this does not go through
        // `cstr`'s "(null)" — that would loop forever.
        (!p.is_null()).then(|| unsafe { cstr(p) })
    })
}

/* ---- the engine's runtime hooks ---------------------------------------- *
 * The engine's C owns no heap: it calls these. A header carries the size so
 * `free` can rebuild the layout Rust's deallocator needs — the one thing a C
 * allocator interface does not pass back.
 *
 * The self-test itself allocates nothing (every buffer in it is static), so on
 * a bring-up run these stay unused; they are here because the engine's state
 * and journal paths need them as soon as a real transaction runs. */

const HDR: usize = 16; // keeps the returned pointer 16-byte aligned

fn layout_for(total: usize) -> Layout {
    Layout::from_size_align(total, 16).expect("eita: bad allocation layout")
}

#[no_mangle]
pub unsafe extern "C" fn eita_rv32_malloc(n: usize) -> *mut u8 {
    let total = match n.checked_add(HDR) {
        Some(t) => t,
        None => return core::ptr::null_mut(),
    };
    let p = alloc(layout_for(total));
    if p.is_null() {
        return core::ptr::null_mut();
    }
    (p as *mut usize).write(total);
    p.add(HDR)
}

#[no_mangle]
pub unsafe extern "C" fn eita_rv32_free(q: *mut u8) {
    if q.is_null() {
        return;
    }
    let p = q.sub(HDR);
    let total = (p as *const usize).read();
    dealloc(p, layout_for(total));
}

#[no_mangle]
pub unsafe extern "C" fn eita_rv32_realloc(q: *mut u8, n: usize) -> *mut u8 {
    if q.is_null() {
        return eita_rv32_malloc(n);
    }
    let old_total = (q.sub(HDR) as *const usize).read();
    let old_n = old_total - HDR;
    let fresh = eita_rv32_malloc(n);
    if !fresh.is_null() {
        core::ptr::copy_nonoverlapping(q, fresh, core::cmp::min(old_n, n));
        eita_rv32_free(q);
    }
    fresh
}

unsafe fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        return "(null)".into();
    }
    let mut n = 0usize;
    while *p.add(n) != 0 && n < 256 {
        n += 1;
    }
    String::from_utf8_lossy(core::slice::from_raw_parts(p as *const u8, n)).into_owned()
}

#[no_mangle]
pub unsafe extern "C" fn eita_rv32_log(msg: *const c_char) {
    log::info!("eita: {}", cstr(msg));
}

#[no_mangle]
pub unsafe extern "C" fn eita_rv32_abort(why: *const c_char) -> ! {
    log::error!("eita aborted: {}", cstr(why));
    panic!("eita aborted");
}

/// The gas-formula overflow trap (c/generated/host.c). On a signing device
/// this is a refusal, not a crash: a value the formula cannot represent must
/// never be acted on.
#[no_mangle]
pub unsafe extern "C" fn eita_spec_overflow(where_: *const c_char) -> ! {
    log::error!("eita: gas formula overflowed in {} — refusing", cstr(where_));
    panic!("eita gas overflow");
}

fn main() {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);

    log::info!("eita: rv32 engine self-test starting");
    let mut gas: u64 = 0;
    let mask = unsafe { eita_selftest(&mut gas) };

    for (i, name) in checks().enumerate() {
        let ok = mask & (1u32 << i) == 0;
        log::info!("eita:   {:<13} {}", name, if ok { "ok" } else { "FAIL" });
    }
    if mask == 0 {
        log::info!("eita: SELFTEST PASS (ADD program gas_used = {})", gas);
    } else {
        log::error!("eita: SELFTEST FAIL mask=0x{:02x} (gas_used = {})", mask, gas);
    }

    run_wallet_selftest();
    let account = report_account();
    show_first_screen(account);

    // leave the result visible rather than exiting into the launcher
    loop {
        xous::yield_slice();
    }
}

/// The signing core's published vectors, on this silicon.
///
/// Worth running on the board specifically because libsecp256k1 uses an
/// entirely different arithmetic backend here — `field_10x26` and
/// `scalar_8x32` — than the 64-bit host's `field_5x52` / `scalar_4x64`. The
/// host suite cannot exercise that code at all, so these checks passing on a
/// workstation says nothing about whether they pass here.
fn run_wallet_selftest() {
    log::info!("eita: signing-core self-test");
    let mask = unsafe { wallet_selftest() };
    for i in 0.. {
        let p = unsafe { wallet_selftest_check(i) };
        if p.is_null() {
            break;
        }
        let name = unsafe { cstr(p) };
        let ok = mask & (1u32 << i) == 0;
        log::info!("eita:   {:<20} {}", name, if ok { "ok" } else { "FAIL" });
    }
    if mask == 0 {
        log::info!("eita: SIGNING SELFTEST PASS");
    } else {
        log::error!("eita: SIGNING SELFTEST FAIL mask=0x{:04x}", mask);
    }
}

/// Put a confirmation on the panel.
///
/// A fixed transaction for now: the engine is not yet wired to the APDU
/// layer's `confirm_tx` hook, so this proves the panel, the renderer and the
/// wiring rather than a real simulation. The screen says `NOT SIMULATED` for
/// exactly that reason — the one thing this must not do is look like a
/// confirmation it has not earned.
fn show_first_screen(account: Option<String>) {
    let mut panel = match panel::Panel::boxed() {
        Ok(p) => p,
        Err(e) => {
            log::error!("panel: not available: {e}");
            return;
        }
    };

    let from = account.unwrap_or_else(|| "0x (no account)".into());
    let tx = eita_screens::TxSummary {
        from: &from,
        to: Some("0x3535353535353535353535353535353535353535"),
        to_label: None,
        value: "1.5 ETH",
        network: "Ethereum (1)",
        max_fee: "0.00042 ETH",
        call: None,
        effect: eita_screens::Effect::Unsimulated {
            why: "engine not yet wired to the host",
        },
    };

    let rx = match buttons::start() {
        Ok(rx) => rx,
        Err(e) => {
            log::error!("{e}");
            // Still show the transaction: a device with no buttons can at
            // least be read. It just cannot be answered.
            panel.show_confirm(&tx, wallet::DEV_KEY);
            panel.rest();
            return;
        }
    };

    // A bench loop: review, decide, see the outcome, press L to review again.
    // Without the loop the device answers one question and then ignores every
    // button for ever, which on a bench means reaching for the power.
    loop {
        panel.show_confirm(&tx, wallet::DEV_KEY);
        log::info!("panel: waiting for a decision");

        // The rails stay on across the wait: the outcome screen is a partial
        // refresh, and the wait is bounded below by a human.
        let decision = match rx.recv() {
            Ok(d) => d,
            Err(_) => {
                log::error!("buttons: the polling thread stopped");
                break;
            }
        };

        match decision {
            buttons::Decision::Approved => panel.show_outcome(
                eita_screens::Outcome::ApprovedNothingToSign,
                "No transaction has arrived\nfrom a host yet, so there was\nnothing to sign.",
            ),
            buttons::Decision::Rejected => panel.show_outcome(
                eita_screens::Outcome::Rejected,
                "You rejected this transaction.",
            ),
        }

        // Wait for the way back. Any decision does it: the outcome screen
        // offers "L review again", and a hold on R should not strand someone
        // who reached for the wrong button.
        log::info!("panel: press a button to review again");
        if rx.recv().is_err() {
            log::error!("buttons: the polling thread stopped");
            break;
        }
    }

    // Do not leave the panel's high-voltage rails on.
    panel.rest();
}

/// Derive and log this device's account, if it has a seed to derive from.
fn report_account() -> Option<String> {
    let seed = match wallet::device_seed() {
        Ok(s) => s,
        Err(e) => {
            // Not an error to shout about: no seed is the correct state until
            // the keystore is wired up. It is only an error to sign anyway.
            log::info!(
                "eita: no device seed ({:?}) — no account. Build with \
                 --features dev-seed to exercise signing with a public key.",
                e
            );
            return None;
        }
    };

    match wallet::address(seed.as_slice(), &wallet::ETH_PATH) {
        Ok(addr) => {
            let text = wallet::format_address(&addr);
            log::info!("eita: account m/44'/60'/0'/0/0 = {text}");
            Some(text)
        }
        Err(e) => {
            log::error!("eita: address derivation failed: {:?}", e);
            None
        }
    }
}

