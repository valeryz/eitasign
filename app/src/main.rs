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
mod effect_choice;
mod hal;
mod ledger_link;
mod panel;
mod sim;
mod wallet;
mod witness_link;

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

    log::info!("eita: build {}", env!("EITA_BUILD"));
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

    // The simulation result crosses an FFI boundary by layout alone, and the
    // two width bugs this tree has paid for were both of exactly that shape:
    // right at 64 bits, wrong at 32, invisible to every host test. Checked
    // against the C's own view of its struct, here, at the width that ships.
    match sim::check_layout() {
        Ok(()) => log::info!("eita: SimResult layout agrees with the C"),
        Err((what, in_c, in_rust)) => log::error!(
            "eita: SIMRESULT LAYOUT MISMATCH -- {what} is {in_c} in C and {in_rust} in Rust;              simulation is disabled"),
    }

    run_wallet_selftest();
    report_account();
    serve_host();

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

/// Serve the USB link: this is the device acting as a hardware wallet.
///
/// Everything above this point is self-test. From here the device answers a
/// host — MetaMask, Safe, Rabby, anything that speaks to a Ledger — and the
/// panel is what the person uses to decide.
fn serve_host() {
    let seed = match wallet::device_seed() {
        Ok(s) => s,
        Err(e) => {
            log::error!(
                "eita: no device seed ({e:?}) — refusing to serve a host. \
                 A wallet with no key it can justify is worse than no wallet."
            );
            return;
        }
    };

    let mut panel = match panel::PanelLink::spawn() {
        Ok(p) => p,
        Err(e) => {
            // No screen means no informed consent, and signing without it is
            // precisely what this device exists not to do.
            log::error!("eita: no panel ({e}) — refusing to serve a host");
            return;
        }
    };

    // Clear the stale image before anything else can be mistaken for news.
    // The panel keeps its last picture with the power off, so until this runs
    // the board is displaying the outcome of a transaction nobody is looking
    // at any more.
    panel.show_splash(wallet::DEV_KEY);

    let buttons = match buttons::start() {
        Ok(rx) => rx,
        Err(e) => {
            log::error!("eita: no buttons ({e}) — refusing to serve a host");
            return;
        }
    };

    ledger_link::serve(seed, panel, buttons, wallet::DEV_KEY);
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

