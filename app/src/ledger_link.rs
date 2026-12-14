//! The Ledger-compatible USB link: what MetaMask, Safe and Rabby talk to.
//!
//! Reads 64-byte HID reports, reassembles APDUs (`app/ledger/apdu.c`), answers
//! them (`app/ledger/ethapp.c`), and frames the replies back. The protocol
//! layers are C and already tested on a workstation; this is the part that can
//! only be tested against a real host, so it is kept as thin as possible.
//!
//! The kernel must have been built with `cargo xtask dabao-ledger`, which
//! presents Ledger's USB identity and a vendor-defined HID usage page. Without
//! it the reports still flow, but no host's Ledger support will look for this
//! device — and a browser will refuse the FIDO usage page outright.

use core::ffi::c_void;
use std::time::{Duration, Instant};

use crate::{buttons, panel::PanelLink, wallet};

/// Mirrors `EthHooks` in app/ledger/ethapp.h. Field order and types must match
/// exactly; this is the one place where a mismatch is silent on a 64-bit host
/// and wrong on the device.
#[repr(C)]
struct EthHooks {
    address: extern "C" fn(*mut c_void, *mut u8, *const u32, u32) -> i32,
    sign: extern "C" fn(*mut c_void, *mut u8, *mut u8, *mut u8, *const u32, u32, *const u8) -> i32,
    pubkey: extern "C" fn(*mut c_void, *mut u8, *const u32, u32) -> i32,
    pubkey_chain: extern "C" fn(*mut c_void, *mut u8, *mut u8, *const u32, u32) -> i32,
    confirm_address: extern "C" fn(*mut c_void, *const u8) -> i32,
    confirm_typed_hashes: extern "C" fn(*mut c_void, *const u8, *const u8,
                                        *const u32, u32) -> i32,
    witness_chunk: extern "C" fn(*mut c_void, i32, *const u8, usize) -> i32,
    build_marker: extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> i32,
    link_stats: extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> i32,
    witness_verdict: extern "C" fn(*mut c_void, u8, *mut u8, usize, *mut usize) -> i32,
    witness_announce: extern "C" fn(*mut c_void),
    witness_wanted: extern "C" fn(*mut c_void, *const u8, usize) -> i32,
    confirm_tx: extern "C" fn(*mut c_void, *const u8, usize, *const u32, u32) -> i32,
    ctx: *mut c_void,
}

#[repr(C)]
struct ApduReasm {
    buf: [u8; 1024],
    channel: u16,
    declared: u16,
    have: u16,
    next_seq: u16,
    started: u8,
}

#[repr(C)]
struct EthSession {
    tx: [u8; 2048],
    tx_len: u16,
    path: [u32; 8],
    path_len: u8,
    in_progress: u8,
}

extern "C" {
    fn eita_keccak256(input: *const u8, len: usize, out: *mut u8);
    fn apdu_reasm_init(r: *mut ApduReasm);
    fn apdu_reasm_push(r: *mut ApduReasm, report: *const u8, len: usize) -> i32;
    fn apdu_frame(out: *mut u8, out_cap: usize, channel: u16,
                  apdu: *const u8, apdu_len: usize) -> usize;
    fn ethapp_session_init(s: *mut EthSession);
    fn ethapp_handle(s: *mut EthSession, h: *const EthHooks,
                     apdu: *const u8, len: usize,
                     out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32;
    fn ethapp_app_version_reply(out: *mut u8, out_cap: usize,
                                out_len: *mut usize) -> i32;
}

const APDU_DONE: i32 = 1;

/// Called from ethapp.c for any APDU it does not answer.
///
/// Instrumentation rather than decoration: Ledger's own sources for the
/// dashboard probe are not reachable, so what a host actually asks during
/// connection is established by watching it rather than by reading about it.
/// An unanswered probe shows up here instead of as an unexplained prompt on
/// the host's screen.
#[no_mangle]
pub extern "C" fn ethapp_log_unhandled(cla: u8, ins: u8, p1: u8, p2: u8) {
    log::warn!("ledger: unhandled APDU cla={cla:#04x} ins={ins:#04x} p1={p1:#04x} p2={p2:#04x}");
}

/// Everything the hooks need. Lives for the whole session; the raw pointer
/// handed to C points at this and nothing else.
struct Ctx {
    seed: wallet::Seed,
    /// The signing account, formatted once: the screen shows it on every
    /// confirmation, and deriving it per request would be work inside the
    /// window where the host is waiting.
    account: String,
    panel: PanelLink,
    buttons: std::sync::mpsc::Receiver<buttons::Decision>,
    dev_key: bool,
    /// A `SafeTx` preimage offered by a host-side helper on the side
    /// channel, waiting for the typed-data request it claims to describe.
    ///
    /// Untrusted, and taken rather than borrowed: it is consumed by the next
    /// typed-data request whether or not it proves out, so a preimage can
    /// never be shown beside a second, different signature.
    pending_safe_tx: Option<Vec<u8>>,
    /// A witness bundle the host pushed with 0xf0, waiting for the
    /// transaction it claims to describe.
    ///
    /// Untrusted in every sense: not verified yet, and not yet known to be
    /// about the transaction being signed. `eita_sim_run` settles both
    /// questions before anything from it reaches the screen. Heap, not
    /// `.bss`: a bundle is tens of kilobytes and most sessions never send
    /// one.
    witness: Vec<u8>,
    /// What the bundle's first chunk said its total length would be. A
    /// bundle that stops short is refused rather than verified as far as it
    /// goes -- a truncated proof is not a weaker proof, it is a different
    /// one.
    witness_want: usize,

    /// What the last simulation decided, in the fixed wire layout of
    /// `sim::encode_verdict`. Set when the effect is rendered and kept
    /// afterwards: it is the record of a screen the user has already seen,
    /// which is exactly why it outlives the bundle it came from.
    verdict: Option<[u8; crate::sim::VERDICT_LEN]>,

    /// The host has said it can serve witnesses, so the device may ask it for
    /// one instead of showing an unexamined transaction. Sticky for the life
    /// of the session: a host does not stop being able to serve witnesses
    /// between two transactions, and re-announcing before every signature
    /// would be a round trip for nothing.
    host_serves_witnesses: bool,

    /// Which transaction the device has been asking about, and how often.
    ///
    /// Keyed by hash so the count belongs to the BYTES, not to the session: a
    /// host that announces and then never delivers cannot keep the device
    /// asking forever, and a host that moves on to a different transaction
    /// gets a fresh count rather than inheriting the last one's exhaustion.
    /// Past the limit the device shows what it can prove from the bytes
    /// alone, which is the behaviour it had before any of this existed.
    asked_about: Option<([u8; 32], u32)>,

    /// The serial side-channel to a witness daemon, if one is listening.
    ///
    /// This is what lets MetaMask and Safe show a real effect: they hold the
    /// HID interface and do not speak the witness protocol, so the device
    /// fetches the witness itself over a pipe they are not using. See
    /// `witness_link`.
    wit_serial: Option<crate::witness_link::WitnessLink>,
    /// A second connection to the USB server, for answering the host's
    /// heartbeat from inside a confirmation. The serving loop keeps its own;
    /// sharing one would mean borrowing `Ctx` across `ethapp_handle`, which
    /// holds a raw pointer to it.
    usb: usb_bao1x::UsbHid,
    /// Reassembly for the reports that arrive WHILE a person is deciding.
    /// Separate from the serving loop's: that one holds the command being
    /// confirmed, and feeding heartbeat packets into it would destroy the
    /// very request on screen.
    ping_reasm: Box<ApduReasm>,
    ping_out: Vec<u8>,
    ping_reports: Vec<u8>,
}

impl Ctx {
    /// Wait for the person's decision WITHOUT going deaf to the host.
    ///
    /// The host polls `getAppAndVersion` every second and writes the device
    /// off if it does not answer within 800 ms
    /// (DEVICE_SESSION_REFRESHER_POLLING_INTERVAL / PINGER_TIMEOUT in
    /// @ledgerhq/device-management-kit, which is what both MetaMask and
    /// Safe's web app now use). A plain `buttons.recv()` here blocks the one
    /// thread that reads USB for as long as a person takes to read the
    /// screen — so every confirmation ended with the host deciding the
    /// device had been unplugged, which is what the reconnect cycles and the
    /// abandoned empty keyrings were.
    ///
    /// So: short waits on the buttons, and between them, answer anything the
    /// host asks that can be answered without touching the request under
    /// confirmation. That is the heartbeat and nothing else — see `pump`.
    /// Wait until the last screen is on glass, ANSWERING THE HOST meanwhile.
    ///
    /// There is one framebuffer, so a new screen cannot be drawn while the
    /// previous refresh is in flight. Waiting is therefore unavoidable — but
    /// waiting silently is what cost the session. This spends the wait in
    /// `pump`, so the host's heartbeat is answered throughout.
    fn await_panel(&mut self) {
        while !self.panel.reclaim() {
            self.pump();
        }
    }

    fn decide(&mut self) -> buttons::Decision {
        use std::sync::mpsc::RecvTimeoutError;
        // The screen must be ON GLASS before a press can mean anything, and
        // presses made before it appeared refer to whatever was showing
        // then. Treating those as consent would let a stray press approve a
        // transaction the person never saw.
        self.await_panel();
        while self.buttons.try_recv().is_ok() {}
        loop {
            match self.buttons.recv_timeout(Duration::from_millis(120)) {
                Ok(d) => return d,
                Err(RecvTimeoutError::Timeout) => self.pump(),
                Err(RecvTimeoutError::Disconnected) => {
                    // The button thread is gone. Refusing is the only safe
                    // reading: a decision that cannot be made is not consent.
                    log::error!("ledger: the button thread stopped; refusing");
                    return buttons::Decision::Rejected;
                }
            }
        }
    }

    /// Answer the host's heartbeat, if it asked, and nothing else.
    ///
    /// Deliberately narrow. `getAppAndVersion` reads no state and depends on
    /// no session, so answering it mid-confirmation is safe. Every other
    /// command is left unanswered rather than refused: a `0x6985` here would
    /// be indistinguishable from the person rejecting what is on screen, and
    /// the host is not supposed to be sending anything else while a device
    /// action is in flight. Unanswered is also what happened before this
    /// function existed, so nothing is made worse by it.
    fn pump(&mut self) {
        // A short read: this runs between button polls, and a long one would
        // just move the deafness rather than remove it.
        let report = match self.usb.u2f_wait_incoming_timeout(20) {
            Ok(r) => r,
            Err(_) => return,
        };
        let st = unsafe {
            apdu_reasm_push(&mut *self.ping_reasm,
                            report.packet.as_ptr(), report.packet.len())
        };
        if st != APDU_DONE {
            return;
        }
        let have = self.ping_reasm.have as usize;
        if have < 2 {
            return;
        }
        let (cla, ins) = (self.ping_reasm.buf[0], self.ping_reasm.buf[1]);
        if !(cla == 0xb0 && ins == 0x01) {
            log::info!("ledger: cla={cla:#04x} ins={ins:#04x} arrived during a \
                        confirmation and was left unanswered");
            return;
        }

        let mut out_len: usize = 0;
        let rc = unsafe {
            ethapp_app_version_reply(self.ping_out.as_mut_ptr(),
                                     self.ping_out.len(), &mut out_len)
        };
        if rc != 0 {
            return;
        }
        let n = unsafe {
            apdu_frame(self.ping_reports.as_mut_ptr(), self.ping_reports.len(),
                       self.ping_reasm.channel,
                       self.ping_out.as_ptr(), out_len)
        };
        for i in 0..n {
            let mut r = usb_bao1x::RawFidoReport::default();
            r.packet.copy_from_slice(&self.ping_reports[i * 64..(i + 1) * 64]);
            if self.usb.u2f_send(r).is_err() {
                return;
            }
        }
    }
}

/// The largest witness bundle the device will accumulate.
///
/// A Safe call takes about 37 KB. This leaves room for a deeper call without
/// letting a host grow the buffer until the allocator gives up in the middle
/// of a confirmation. Over it, the command is REFUSED: a bundle is not
/// something that can be usefully truncated.
const WITNESS_MAX: usize = 192 * 1024;

fn path_slice<'a>(path: *const u32, n: u32) -> &'a [u32] {
    // SAFETY: C passes a pointer to `n` indices it parsed from the APDU, and
    // ethapp.c bounds `n` by ETHAPP_MAX_PATH before calling.
    unsafe { core::slice::from_raw_parts(path, n as usize) }
}

extern "C" fn hook_address(ctx: *mut c_void, out: *mut u8, path: *const u32, n: u32) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let p = path_slice(path, n);
    match wallet::address(c.seed.as_slice(), p) {
        Ok(a) => {
            log::info!("ledger: address for {} -> {}",
                       wallet::format_path(p), wallet::format_address(&a));
            unsafe { core::ptr::copy_nonoverlapping(a.as_ptr(), out, 20) };
            0
        }
        Err(e) => {
            log::error!("ledger: address derivation failed: {e:?}");
            -1
        }
    }
}

extern "C" fn hook_pubkey(ctx: *mut c_void, out: *mut u8, path: *const u32, n: u32) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    match wallet::pubkey(c.seed.as_slice(), path_slice(path, n)) {
        Ok(p) => {
            unsafe { core::ptr::copy_nonoverlapping(p.as_ptr(), out, 65) };
            0
        }
        Err(e) => {
            log::error!("ledger: pubkey failed: {e:?}");
            -1
        }
    }
}

extern "C" fn hook_pubkey_chain(ctx: *mut c_void, out_pub: *mut u8, out_chain: *mut u8,
                               path: *const u32, n: u32) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let p = path_slice(path, n);
    match wallet::pubkey_chain(c.seed.as_slice(), p) {
        Ok((pk, chain)) => {
            // Log the path and the address AT that path, so what the device
            // answered can be compared with what the host then displays. A
            // host deriving different addresses from this is either using a
            // different path or showing a cached answer from an earlier,
            // broken reply — and those look identical from the outside.
            if let Ok(addr) = wallet::address(c.seed.as_slice(), p) {
                log::info!(
                    "ledger: xpub for {} -> {} chain={:02x}{:02x}{:02x}{:02x}..",
                    wallet::format_path(p),
                    wallet::format_address(&addr),
                    chain[0], chain[1], chain[2], chain[3]
                );
            }
            // The first address the host will LIST, computed the same way it
            // will: child 0 of this node. Printed so the device's answer and
            // the host's display can be compared directly, instead of through
            // an account path that is one level deeper and looks unrelated.
            let mut child: Vec<u32> = p.to_vec();
            child.push(0);
            if let Ok(a0) = wallet::address(c.seed.as_slice(), &child) {
                log::info!("ledger:   host should list first: {}",
                           wallet::format_address(&a0));
            }
            unsafe {
                core::ptr::copy_nonoverlapping(pk.as_ptr(), out_pub, 65);
                core::ptr::copy_nonoverlapping(chain.as_ptr(), out_chain, 32);
            }
            0
        }
        Err(e) => {
            log::error!("ledger: extended pubkey failed: {e:?}");
            -1
        }
    }
}

extern "C" fn hook_sign(ctx: *mut c_void, out_r: *mut u8, out_s: *mut u8,
                        out_recid: *mut u8, path: *const u32, n: u32,
                        hash: *const u8) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let h: [u8; 32] = unsafe { core::slice::from_raw_parts(hash, 32) }
        .try_into()
        .expect("32 bytes");
    match wallet::sign(c.seed.as_slice(), path_slice(path, n), &h) {
        Ok(sig) => {
            unsafe {
                core::ptr::copy_nonoverlapping(sig.r.as_ptr(), out_r, 32);
                core::ptr::copy_nonoverlapping(sig.s.as_ptr(), out_s, 32);
                *out_recid = sig.recid;
            }
            // Say so on the panel. The signature is produced AFTER the person
            // approved, so this is the first moment the device can honestly
            // report that something was signed — and without it the screen
            // sits on the request, leaving no way to tell a completed signing
            // from one that silently failed.
            log::info!("ledger: signed (recid {})", sig.recid);
            log_hex("signed-hash", &h);
            log_hex("sig-r", &sig.r);
            log_hex("sig-s", &sig.s);
            log::info!("ledger: path {}", wallet::format_path(path_slice(path, n)));
            c.await_panel();
        c.panel.show_outcome(
                eita_screens::Outcome::Signed,
                "The host now has the signature\nand can broadcast it.",
            );
            0
        }
        Err(e) => {
            log::error!("ledger: signing failed: {e:?}");
            c.await_panel();
        c.panel.show_outcome(
                eita_screens::Outcome::Rejected,
                "The device could not sign.\nNothing was returned to the host.",
            );
            -1
        }
    }
}

extern "C" fn hook_confirm_address(ctx: *mut c_void, addr: *const u8) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let a: [u8; 20] = unsafe { core::slice::from_raw_parts(addr, 20) }
        .try_into()
        .expect("20 bytes");
    let text = wallet::format_address(&a);
    log::info!("ledger: host asks to show {text}");
    c.await_panel();
    c.panel.show_address(&text, c.dev_key);
    let approved = matches!(c.decide(), buttons::Decision::Approved);
    log::info!("ledger: address {}", if approved { "approved" } else { "rejected" });
    approved as i32
}

/// Hex for a 32-byte hash, 0x-prefixed.
fn hex32(b: &[u8]) -> String {
    let mut s = String::with_capacity(66);
    s.push_str("0x");
    for x in b {
        s.push(core::char::from_digit((x >> 4) as u32, 16).unwrap());
        s.push(core::char::from_digit((x & 0xf) as u32, 16).unwrap());
    }
    s
}

/// Draw the Safe screen if — and only if — a supplied preimage proves out.
///
/// Returns `true` when it drew. A `false` means the caller must fall back to
/// the hashes screen: a preimage that does not match describes some other
/// transaction, and putting its fields in front of a person about to sign
/// would be a lie the device told, not one the host told.
fn try_safe_tx(c: &mut Ctx, domain: &[u8; 32], hash_struct: &[u8; 32]) -> bool {
    let packed = match c.pending_safe_tx.take() {
        Some(p) => p,
        None => return false,
    };
    let view = match wallet::verify_safe_tx(&packed, domain, hash_struct) {
        Ok(v) => v,
        Err(wallet::SafeTxRefusal::Mismatch) => {
            log::warn!("ledger: a SafeTx preimage was offered and does NOT hash                         to what is being signed; showing the hashes instead");
            return false;
        }
        Err(wallet::SafeTxRefusal::Malformed(st)) => {
            log::warn!("ledger: the SafeTx preimage did not parse (status {st})");
            return false;
        }
    };

    let value = wallet::format_ether(&view.value, 18);
    let call = view.selector_text();
    // Before the summary, which borrows `c.account`: waiting needs all of
    // `c`, and the screen call needs only `c.panel`.
    c.await_panel();
    let summary = eita_screens::SafeTxSummary {
        safe: &wallet::format_address(&view.safe),
        from: &c.account,
        to: &wallet::format_address(&view.to),
        value: &alloc_ether(&value),
        call: call.as_deref(),
        delegate: view.delegate(),
        network: &wallet::chain_name(view.chain_id),
        nonce: &dec256(&view.nonce),
        // Nothing has been simulated yet: the preimage proves WHAT is being
        // authorised, not what it would do. Claiming otherwise here is the
        // one mistake this whole file is arranged to avoid.
        effect: eita_screens::Effect::Unsimulated {
            why: "The inner call has not been executed. \
                  This approval authorises it.",
        },
    };
    log::info!("ledger: SafeTx PROVED against the signing hash: safe {} to {}                 value {} nonce {}",
               wallet::format_address(&view.safe),
               wallet::format_address(&view.to), value, dec256(&view.nonce));
    c.panel.show_safe_tx(&summary, c.dev_key);
    true
}

/// A 32-byte big-endian value as decimal. Used for the Safe nonce, which is
/// small in practice but is a uint256 in the struct and is not ours to
/// truncate.
fn dec256(be: &[u8; 32]) -> String {
    let mut digits: Vec<u8> = Vec::new();
    let mut n = *be;
    loop {
        let mut rem: u32 = 0;
        for b in n.iter_mut() {
            let cur = (rem << 8) | *b as u32;
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(rem as u8);
        if n.iter().all(|&x| x == 0) {
            break;
        }
    }
    let mut s = String::with_capacity(digits.len());
    for d in digits.iter().rev() {
        s.push((b'0' + d) as char);
    }
    s
}

/// `value` already carries the digits; this adds the unit the screen expects.
fn alloc_ether(value: &str) -> String {
    let mut s = String::with_capacity(value.len() + 4);
    s.push_str(value);
    s.push_str(" ETH");
    s
}

/// Dump bytes as hex over several log lines.
///
/// For getting a transaction OFF the device and into a script. When the host
/// takes a signature and then fails without broadcasting, the only way to
/// tell whose fault it is, is to check the signature against the bytes
/// independently — and that needs both, exactly.
fn log_hex(label: &str, bytes: &[u8]) {
    const PER_LINE: usize = 32;
    log::info!("ledger: {label} ({} bytes)", bytes.len());
    for (i, chunk) in bytes.chunks(PER_LINE).enumerate() {
        let mut line = String::with_capacity(PER_LINE * 2);
        for b in chunk {
            line.push(core::char::from_digit((b >> 4) as u32, 16).unwrap());
            line.push(core::char::from_digit((b & 0xf) as u32, 16).unwrap());
        }
        log::info!("ledger: {label}[{:04}] {line}", i * PER_LINE);
    }
}

extern "C" fn hook_confirm_typed_hashes(ctx: *mut c_void, domain: *const u8,
                                        hash_struct: *const u8,
                                        _path: *const u32, _n: u32) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let d = unsafe { core::slice::from_raw_parts(domain, 32) };
    let h = unsafe { core::slice::from_raw_parts(hash_struct, 32) };
    let mut da = [0u8; 32];
    let mut ha = [0u8; 32];
    da.copy_from_slice(d);
    ha.copy_from_slice(h);
    log::info!("ledger: typed data, hashes only: domain {} struct {}",
               hex32(d), hex32(h));
    if !try_safe_tx(c, &da, &ha) {
        c.await_panel();
        c.panel.show_typed_hashes(&hex32(d), &hex32(h), c.dev_key);
    }
    let approved = matches!(c.decide(), buttons::Decision::Approved);
    log::info!("ledger: typed data {}", if approved { "approved" } else { "rejected" });
    if !approved {
        c.await_panel();
        c.panel.show_outcome(
            eita_screens::Outcome::Rejected,
            "You rejected this message.\nNothing was signed.",
        );
    }
    approved as i32
}

/// 1219383 -> "1,219,383". Gas figures are the one number on these screens
/// that people compare against others they have seen, and an ungrouped
/// seven-digit number is read wrong at a glance.
/// An address as a screen shows it: enough of both ends to recognise, never
/// enough to confuse with another. Shortening is a RENDERING choice and the
/// full address is always on the screen above, so this is abbreviation, not
/// omission.
fn short_addr(a: &[u8; 20]) -> String {
    let h = hex20(a);
    format!("0x{}\u{2026}{}", &h[..4], &h[36..])
}

fn hex20(a: &[u8; 20]) -> String {
    let mut s = String::with_capacity(40);
    for b in a {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 15) as u32, 16).unwrap());
    }
    s
}

/// A 256-bit word for a screen: the whole thing when it is short, both ends
/// when it is not. A storage value has no units and no interpretation here —
/// writing one would mean guessing a contract's layout, and a guess on a
/// confirmation screen is worse than hex.
fn short_word(w: crate::sim::U256) -> String {
    let be = w.to_be_bytes();
    let first = be.iter().position(|b| *b != 0).unwrap_or(31);
    let sig = &be[first..];
    let mut h = String::from("0x");
    if sig.len() <= 6 {
        for b in sig {
            h.push(char::from_digit((b >> 4) as u32, 16).unwrap());
            h.push(char::from_digit((b & 15) as u32, 16).unwrap());
        }
    } else {
        for b in &sig[..3] {
            h.push(char::from_digit((b >> 4) as u32, 16).unwrap());
            h.push(char::from_digit((b & 15) as u32, 16).unwrap());
        }
        h.push('\u{2026}');
        for b in &sig[sig.len() - 3..] {
            h.push(char::from_digit((b >> 4) as u32, 16).unwrap());
            h.push(char::from_digit((b & 15) as u32, 16).unwrap());
        }
    }
    h
}

/// `|after - before|` and which way it went.
fn signed_delta(before: crate::sim::U256, after: crate::sim::U256)
    -> (crate::sim::U256, char)
{
    if after.lt(before) {
        (before.wrapping_sub(after).0, '-')
    } else {
        (after.wrapping_sub(before).0, '+')
    }
}

/// What the engine found, as the pairs of strings a screen draws.
///
/// Built as owned strings because `Change` borrows them and the panel holds
/// the borrow until the frame is composed. The sign convention is the one
/// `headline_from` reads: a leading '-' means value leaving, and the subject
/// "your ETH" means the account that is about to sign.
fn render_changes(sim: &crate::sim::SimResult, me: &[u8; 20]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for c in sim.changes() {
        let (mag, sign) = signed_delta(c.before, c.after);
        if c.kind == crate::sim::CH_BALANCE {
            let subject = if &c.account == me {
                String::from("your ETH")
            } else {
                format!("{} ETH", short_addr(&c.account))
            };
            out.push((subject,
                      format!("{}{}", sign,
                              wallet::format_ether(&mag.to_be_bytes(), 18))));
            continue;
        }
        match c.attr {
            // The device PROVED this slot is that holder's entry in a
            // mapping, by recomputing the key. The amount is reported in the
            // token's own units and said to be: the number of decimals lives
            // in the contract and has not been read, so dividing by 10^18
            // here would be a guess dressed as a figure.
            crate::sim::ATTR_BALANCE => {
                let subject = if &c.who == me {
                    format!("your {}", short_addr(&c.account))
                } else {
                    format!("{} of {}", short_addr(&c.account), short_addr(&c.who))
                };
                out.push((subject, format!("{}{} units", sign, group_u256(mag))));
            }
            crate::sim::ATTR_ALLOWANCE => {
                let owner = if &c.who == me { String::from("you") }
                            else { short_addr(&c.who) };
                out.push((format!("{} allow {}", owner, short_addr(&c.who2)),
                          format!("{}{} units", sign, group_u256(mag))));
            }
            // setApprovalForAll. The figure is a flag, not an amount, and
            // "+1 units" would be a worse description of handing someone every
            // token in a collection than no description at all.
            crate::sim::ATTR_OPERATOR => {
                let owner = if &c.who == me { String::from("you") }
                            else { short_addr(&c.who) };
                out.push((format!("{} allow ALL to {}", owner, short_addr(&c.who2)),
                          String::from(if c.after.is_zero() { "OFF" } else { "ON" })));
            }
            crate::sim::ATTR_NESTED => {
                out.push((format!("{} [{}][{}]", short_addr(&c.account),
                                  short_addr(&c.who), short_addr(&c.who2)),
                          format!("{} \u{2192} {}", short_word(c.before), short_word(c.after))));
            }
            _ => {
                out.push((format!("{} @{}", short_addr(&c.account), short_word(c.key)),
                          format!("{} \u{2192} {}", short_word(c.before), short_word(c.after))));
            }
        }
    }
    out
}

/// A 256-bit amount as grouped decimal digits.
///
/// No decimal point: the number of decimals is a property of the contract and
/// the device has not read it, so placing one would be inventing precision.
/// Grouping is the most a renderer may do to a figure it cannot interpret.
fn group_u256(v: crate::sim::U256) -> String {
    let mut limbs = v.limb;
    let mut digits = String::new();
    loop {
        // Divide the whole number by 10^9 and keep the remainder. Nine digits
        // at a time because 10^9 fits comfortably inside the 128-bit
        // intermediate that the shift below needs.
        let mut rem: u128 = 0;
        let mut zero = true;
        for i in (0..4).rev() {
            let cur = (rem << 64) | limbs[i] as u128;
            limbs[i] = (cur / 1_000_000_000) as u64;
            rem = cur % 1_000_000_000;
            if limbs[i] != 0 {
                zero = false;
            }
        }
        if zero {
            digits.insert_str(0, &alloc_fmt(rem as u64, false));
            break;
        }
        digits.insert_str(0, &alloc_fmt(rem as u64, true));
    }
    // Thousands separators, applied to the assembled digits.
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// A nine-digit group: zero-padded when more significant digits follow it,
/// bare when it is the leading group.
fn alloc_fmt(v: u64, pad: bool) -> String {
    if pad { format!("{v:09}") } else { format!("{v}") }
}

fn group_thousands(n: u64) -> String {
    let d = n.to_string();
    let mut out = String::with_capacity(d.len() + d.len() / 3);
    for (i, ch) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// The most times the device will ask one host for a witness for one
/// transaction before giving up and showing what it can prove unaided.
const WITNESS_ASK_LIMIT: u32 = 2;

/// Bytes of the verdict per page. Must equal ETHAPP_VERDICT_PAGE; the two are
/// a page size, not a protocol, so a disagreement only costs a round trip.
const VERDICT_PAGE: usize = 48;

/// The host says it can serve witnesses, from 0xf0 with P1=ANNOUNCE.
extern "C" fn hook_witness_announce(ctx: *mut c_void) {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    if !c.host_serves_witnesses {
        log::info!("ledger: the host says it can serve witnesses");
    }
    c.host_serves_witnesses = true;
}

/// Should 0x04 answer with a question instead of a signature?
///
/// Only when all of: the host offered, the device has no witness in hand, the
/// transaction is one a witness would actually tell us something about, and
/// we have not already asked about these bytes too many times.
///
/// Deliberately asks nothing of the user and changes no state the user can
/// see. It is a routing decision made before consent is sought, not a part of
/// consent.
/// How long to wait for a daemon on the serial side-channel.
///
/// Measured, not guessed: building a bundle from a public RPC took 1.6 s and
/// pushing 37 KB over HID took 2.1 s. Twelve seconds is deliberately generous
/// -- a public RPC having a slow minute should not turn a clear-signing
/// screen into a blind one -- and it costs nothing when no daemon is there,
/// because the heartbeat is checked first.
const WITNESS_SERIAL_MS: u32 = 12000;


/// Ask the serial daemon for a witness and wait for it, ANSWERING THE HOST
/// throughout.
///
/// The signing host's APDU is in flight while this runs, and its session
/// refresher writes the device off after 800 ms of silence -- the same
/// deafness that cost this project a day when the panel refresh blocked this
/// thread. So the wait is spent in `pump`, exactly as a button wait is.
///
/// Returns true when `c.witness` now holds a bundle for these bytes.
fn fetch_witness_over_serial(c: &mut Ctx, tx: &[u8]) -> bool {
    let link = match c.wit_serial.take() {
        Some(l) => l,
        None => return false,
    };
    // Costs nothing when nobody is listening, which is the common case. The
    // daemon heartbeats twice a second, so this is the difference between a
    // device that is unchanged without one and a device that pauses before
    // every signature on the chance that one appears.
    if !link.daemon_seen() {
        c.wit_serial = Some(link);
        return false;
    }
    // Anything already queued answers an older question. Mistaking a stale
    // reply for this one is how the device came to hold a confirmation for a
    // transaction nobody had asked about.
    link.drain();
    link.request(&c.usb, tx);
    log::info!("ledger: asked the serial daemon for a witness for {} bytes", tx.len());

    // A real clock, not a count of iterations.
    //
    // This loop used to add 20 to a counter per turn, on the grounds that
    // `pump` waits 20 ms for a report. It does not: `u2f_wait_incoming_timeout`
    // gives an error when nothing arrives and `pump` returns at once, so a
    // "12000 ms" budget was 600 quick turns and over in a moment. A daemon
    // needs about 1.4 s of RPC to build a bundle; the device gave up long
    // before, then reported waiting twelve seconds. Both halves of that were
    // wrong, and the log said the comfortable one.
    let began = Instant::now();
    let mut got: Option<Vec<u8>> = None;
    while began.elapsed().as_millis() < WITNESS_SERIAL_MS as u128 {
        if let Some(b) = link.poll() {
            got = Some(b);
            break;
        }
        // Listening for the signing host's heartbeat IS the wait: a session
        // that goes unanswered for a second is a session the host drops.
        c.pump();
    }
    let waited = began.elapsed().as_millis();

    match got {
        Some(b) => {
            log::info!("ledger: the serial daemon sent a {} byte witness in {} ms",
                       b.len(), waited);
            c.witness = b;
            c.wit_serial = Some(link);
            true
        }
        None => {
            // Keep the channel. A daemon that heartbeats is there, and one
            // slow answer is not a reason to stop believing in it -- the
            // heartbeat is what makes that safe, because a daemon that dies
            // stops being seen and costs nothing thereafter.
            log::info!("ledger: a daemon is listening but sent no witness in {waited} ms");
            c.wit_serial = Some(link);
            false
        }
    }
}

extern "C" fn hook_witness_wanted(ctx: *mut c_void, raw: *const u8, len: usize) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    if !c.witness.is_empty() {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(raw, len) };

    // A host that announced can serve witnesses itself, and asking it is one
    // round trip rather than a wait on a channel that may have nobody on it.
    // The serial side-channel is for the hosts that cannot be asked at all.
    if !c.host_serves_witnesses {
        // Fetching here rather than refusing the APDU is what keeps MetaMask
        // and Safe unchanged: they get a signature to the request they made,
        // with the transaction fully described on the device's screen, and
        // never meet a status word they would have to understand. It is the
        // only path by which those two can produce an effect screen, because
        // they hold the HID interface and will never speak the witness
        // protocol on our say-so.
        fetch_witness_over_serial(c, bytes);
        return 0;
    }
    let mut h = [0u8; 32];
    unsafe { eita_keccak256(bytes.as_ptr(), bytes.len(), h.as_mut_ptr()) };

    let asked = match c.asked_about {
        Some((seen, n)) if seen == h => n,
        _ => 0,
    };
    if asked >= WITNESS_ASK_LIMIT {
        log::warn!("ledger: asked for a witness {asked} times and got none; showing \
                    what can be proved from the bytes alone");
        return 0;
    }
    c.asked_about = Some((h, asked + 1));
    log::info!("ledger: no witness for this transaction; asking the host (attempt {})",
               asked + 1);
    1
}

/// Which image is on the board, from 0xf0 with P1=BUILD.
///
/// The marker is `git describe --always --dirty`, the same string the app
/// logs at startup. Readable over HID because the log is not always readable
/// at all: this project has twice reasoned at length about a device while
/// looking at output from a different build of it.
extern "C" fn hook_build_marker(_ctx: *mut c_void, out: *mut u8, cap: usize,
                                out_len: *mut usize) -> i32 {
    let m = env!("EITA_BUILD").as_bytes();
    if m.len() > cap {
        return -1;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(m.as_ptr(), out, m.len());
        *out_len = m.len();
    }
    0
}

/// What the serial reader has seen, from 0xf0 with P1=LINK.
///
/// Four big-endian u32s: total bytes in, bytes buffered without yet making a
/// frame, bundle bytes assembled, bundle bytes expected. A measurement, not a
/// control -- nothing here can start, stop or alter a transfer.
///
/// It exists because inferring what arrived from what was sent cost three
/// evenings. "The daemon wrote 38866 bytes and the device says it got none"
/// is one question; "the device received 64 and buffered 64" and "the device
/// received 38866 and buffered 38858" are different answers to it, and the
/// log that would have distinguished them is silent whenever the app was
/// started from the boot console.
extern "C" fn hook_link_stats(ctx: *mut c_void, out: *mut u8, cap: usize,
                              len: *mut usize) -> i32 {
    if cap < 28 {
        return -1;
    }
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let (total, buffered, assembled, want) = match &c.wit_serial {
        Some(l) => l.counters(),
        None => (0, 0, 0, 0),
    };
    // ... and whether the device is able to simulate at all. A layout
    // disagreement between this crate's mirror of SimResult and the C that
    // defines it makes every confirmation say "the device's own result
    // layout did not check out", and the detail only ever went to a log that
    // is silent whenever the app was started from the boot console.
    let (seen, bad, c_val, r_val) = crate::sim::layout_report();
    let mut b = [0u8; 28];
    b[0..4].copy_from_slice(&total.to_be_bytes());
    b[4..8].copy_from_slice(&buffered.to_be_bytes());
    b[8..12].copy_from_slice(&assembled.to_be_bytes());
    b[12..16].copy_from_slice(&want.to_be_bytes());
    b[16] = if seen { 1 } else { 0 };
    b[17] = bad as u8;
    b[20..24].copy_from_slice(&c_val.to_be_bytes());
    b[24..28].copy_from_slice(&r_val.to_be_bytes());
    unsafe {
        core::ptr::copy_nonoverlapping(b.as_ptr(), out, 28);
        *len = 28;
    }
    0
}

/// What the last simulation decided, from 0xf0 with P1=VERDICT.
///
/// Read-only and side-effect free: it reports a decision the device has
/// already made and already shown. A host cannot use it to ask for a
/// simulation, only to find out what one concluded -- which is the difference
/// between an observation and a second opinion.
extern "C" fn hook_witness_verdict(ctx: *mut c_void, page: u8, out: *mut u8,
                                   cap: usize, len: *mut usize) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let v = c.verdict.unwrap_or_else(|| {
        let mut none = [0u8; crate::sim::VERDICT_LEN];
        none[0] = crate::sim::VERDICT_NONE;
        none
    });
    // A page past the end answers with nothing, which is how a host knows it
    // has the whole thing without being told a length it would have to trust.
    let at = (page as usize) * VERDICT_PAGE;
    let n = if at >= v.len() { 0 } else { (v.len() - at).min(VERDICT_PAGE) };
    if cap < n {
        return -1;
    }
    unsafe {
        if n > 0 {
            core::ptr::copy_nonoverlapping(v[at..].as_ptr(), out, n);
        }
        *len = n;
    }
    0
}

/// One chunk of a witness bundle, from 0xf0.
///
/// Accumulates and nothing else. The bytes are not verified here and are not
/// yet known to be about any particular transaction; `eita_sim_run` settles
/// both before a single field of the result can reach the screen. What this
/// DOES enforce is that the host declared a total up front and then sent
/// exactly that many bytes, because a bundle that stops short is a different
/// bundle rather than a weaker one.
extern "C" fn hook_witness_chunk(ctx: *mut c_void, first: i32,
                                 data: *const u8, len: usize) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    // SAFETY: ethapp.c passes the APDU data field and its parsed length, and
    // has already checked that length against Lc.
    let chunk = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(data, len) } };

    if first != 0 {
        // The opening chunk declares the total, so the device can refuse a
        // short bundle instead of verifying a prefix of one.
        if chunk.len() < 4 {
            log::warn!("ledger: witness opening chunk has no length header");
            return -1;
        }
        let want = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as usize;
        if want == 0 || want > WITNESS_MAX {
            log::warn!("ledger: witness of {want} bytes refused (cap {WITNESS_MAX})");
            return -1;
        }
        c.witness.clear();
        c.witness.reserve(want);
        c.witness_want = want;
        c.witness.extend_from_slice(&chunk[4..]);
    } else {
        if c.witness_want == 0 {
            log::warn!("ledger: witness continuation with no opening chunk");
            return -1;
        }
        if c.witness.len() + chunk.len() > c.witness_want {
            log::warn!("ledger: witness overruns its declared {} bytes", c.witness_want);
            c.witness.clear();
            c.witness_want = 0;
            return -1;
        }
        c.witness.extend_from_slice(chunk);
    }

    if c.witness.len() == c.witness_want {
        log::info!("ledger: witness complete, {} bytes", c.witness.len());
    }
    0
}

extern "C" fn hook_confirm_tx(ctx: *mut c_void, raw: *const u8, len: usize,
                              path: *const u32, n: u32) -> i32 {
    let c = unsafe { &mut *(ctx as *mut Ctx) };
    let bytes = unsafe { core::slice::from_raw_parts(raw, len) };
    log::info!("ledger: host asks to sign {len} bytes");
    log_hex("tx", bytes);

    // Decode, and only show fields whose reading was proved by re-encoding to
    // the bytes that arrived. A decode that cannot be proved shows nothing
    // from the transaction — the device says it could not read it and offers
    // the hash instead, rather than a summary it cannot stand behind.
    match wallet::decode_tx(bytes) {
        Ok(view) => {
            let to = if view.has_to != 0 {
                wallet::format_address(&view.to)
            } else {
                String::from("NEW CONTRACT")
            };
            let value = format!("{} ETH", wallet::format_ether(&view.value, 18));
            // The worst case the fee can cost: the gas limit at the max fee.
            let max_fee = format!("{} ETH",
                wallet::format_ether(&wallet::mul_u64(&view.max_fee, view.gas_limit), 18));
            let network = wallet::chain_name(view.chain_id);
            let call = view.selector_text();

            log::info!(
                "ledger: decoded chain={} nonce={} gas={} to={} value={}",
                view.chain_id, view.nonce, view.gas_limit, to, value
            );

            // Run it. Only for a call: a transfer has no code, so there is
            // nothing to execute and `ValueTransfer` already says everything
            // true about it.
            //
            // The strings the effect borrows are built here, before the
            // summary, because the summary holds references into them.
            // Simulate whenever a witness is in hand, calldata or not. A
            // transfer to a CONTRACT runs its code and moves two balances,
            // and calling that "a plain transfer, nothing else happens" is
            // the one thing the ValueTransfer screen must never be wrong
            // about. With no witness there is nothing to run against, and a
            // transfer with no calldata is then exactly what it says.
            let sender = wallet::address(c.seed.as_slice(), path_slice(path, n))
                .unwrap_or([0u8; 20]);
            // No witness, nothing to run. Running the simulator on an empty
            // bundle produced "the witness bundle is malformed" on screen,
            // which accuses a daemon of sending something broken when in fact
            // it sent nothing -- the worst kind of error message, because it
            // points at the wrong half of the system.
            let sim = if c.witness.is_empty() {
                None
            } else {
                let (status, r) = crate::sim::run(&c.witness, bytes, &sender);
                log::info!(
                    "ledger: simulate -> {:?} (witness {} bytes, wit={} tx={})",
                    status, c.witness.len(), r.wit_status, r.tx_status);
                if status == crate::sim::SimStatus::Ok {
                    log::info!(
                        "ledger: {} gas {}, SLOAD {}, SSTORE {}, LOG {}, calls {} (depth {})",
                        if r.reverted != 0 { "REVERTED" } else { "success" },
                        r.gas_used, r.n_sload, r.n_sstore, r.n_logs, r.n_calls, r.max_depth);
                    log::info!("ledger: {} change(s), {} not shown",
                        r.n_changes, r.changes_dropped);
                }
                Some((status, r))
            };
            // The verdict records what ran, so it is derived from `sim` and
            // nothing else. Keyed off `view.data_len` instead, as it briefly
            // was, it reported "nothing has been simulated" for a transfer to
            // a contract that HAD been simulated -- the one case the data
            // length does not decide.
            c.verdict = sim.as_ref()
                .map(|(status, r)| crate::sim::encode_verdict(*status, r));
            // Used, so gone. A bundle must never be able to appear
            // beside a second, different signature -- the same reason
            // `pending_safe_tx` is taken rather than borrowed.
            c.witness.clear();
            c.witness_want = 0;
            let gas_used = sim.as_ref().map(|(_, r)| group_thousands(r.gas_used))
                .unwrap_or_default();
            // The strings first, then the borrows: `Change` holds &str into
            // `owned`, and the screen holds the `Change`s.
            let owned = sim.as_ref()
                .filter(|(st, _)| *st == crate::sim::SimStatus::Ok)
                .map(|(_, r)| render_changes(r, &sender))
                .unwrap_or_default();
            let changes: Vec<eita_screens::Change> = owned.iter()
                .map(|(subject, delta)| eita_screens::Change {
                    subject: subject.as_str(),
                    delta: delta.as_str(),
                })
                .collect();
            // What the screen may claim is decided in one pure place, and
            // tested there -- see app/src/effect_choice.rs for the screen
            // that made this necessary.
            let ran = match &sim {
                None => crate::effect_choice::Ran::No,
                Some((crate::sim::SimStatus::Ok, r)) if r.reverted != 0 =>
                    crate::effect_choice::Ran::Reverts,
                Some((crate::sim::SimStatus::Ok, _)) => crate::effect_choice::Ran::Ok,
                Some(_) => crate::effect_choice::Ran::Failed,
            };
            let why = match &sim {
                None => "no witness reached the device, so nothing was run",
                Some((status, _)) => status.why(),
            };
            let effect = match crate::effect_choice::choose(view.data_len as usize, ran) {
                crate::effect_choice::Shown::Transfer => eita_screens::Effect::ValueTransfer,
                crate::effect_choice::Shown::Unsimulated =>
                    eita_screens::Effect::Unsimulated { why },
                crate::effect_choice::Shown::Simulated =>
                    eita_screens::Effect::Simulated {
                        changes: &changes, gas_used: &gas_used,
                    },
                crate::effect_choice::Shown::Reverts =>
                    eita_screens::Effect::Reverts {
                        reason: "the transaction fails; the fee is still charged",
                    },
            };

            // Before the summary, for the reason given on the SafeTx one.
            c.await_panel();
            let tx = eita_screens::TxSummary {
                from: &c.account,
                to: if view.has_to != 0 { Some(&to) } else { None },
                to_label: None,
                value: &value,
                network: &network,
                max_fee: &max_fee,
                call: call.as_deref(),
                // Already decided, and decided once. Second-guessing it
                // here from the data length is what produced "A TRANSFER"
                // for a 68-byte contract call.
                effect,
            };
            c.panel.show_confirm(&tx, c.dev_key);
        }
        Err((reason, d)) => {
            log::warn!("ledger: could not read the transaction: {reason}");
            if d.reenc_len != 0 || d.first_diff != 0 {
                log::warn!(
                    "ledger: re-encoded to {} bytes (host sent {}), first difference at {}",
                    d.reenc_len, bytes.len(), d.first_diff);
            }
            let mut h = [0u8; 32];
            unsafe { eita_keccak256(bytes.as_ptr(), bytes.len(), h.as_mut_ptr()) };
            let mut hex = String::with_capacity(66);
            hex.push_str("0x");
            for b in h {
                hex.push(core::char::from_digit((b >> 4) as u32, 16).unwrap());
                hex.push(core::char::from_digit((b & 0xf) as u32, 16).unwrap());
            }
            c.await_panel();
            c.panel.show_blind_tx(&hex, len, c.dev_key);
        }
    }

    let approved = matches!(c.decide(), buttons::Decision::Approved);
    log::info!("ledger: transaction {}", if approved { "approved" } else { "rejected" });
    if !approved {
        c.await_panel();
        c.panel.show_outcome(
            eita_screens::Outcome::Rejected,
            "You rejected this transaction.\nThe host was told, and nothing\nwas signed.",
        );
    }
    approved as i32
}

/// Serve the USB link. Never returns while the device is up.
pub fn serve(seed: wallet::Seed, panel: PanelLink,
             buttons: std::sync::mpsc::Receiver<buttons::Decision>,
             dev_key: bool) {
    let usb = usb_bao1x::UsbHid::new();
    log::info!("ledger: serving APDUs on the 64-byte HID pipe");

    let account = wallet::address(seed.as_slice(), &wallet::ETH_PATH)
        .map(|a| wallet::format_address(&a))
        .unwrap_or_else(|_| String::from("0x (unknown)"));
    let mut ping_reasm: Box<ApduReasm> = unsafe { Box::new_zeroed().assume_init() };
    unsafe { apdu_reasm_init(&mut *ping_reasm) };
    let mut ctx = Ctx {
        seed, account, panel, buttons, dev_key,
        pending_safe_tx: None,
        witness: Vec::new(),
        witness_want: 0,
        verdict: None,
        host_serves_witnesses: false,
        asked_about: None,
        wit_serial: Some(crate::witness_link::WitnessLink::spawn()),
        usb: usb_bao1x::UsbHid::new(),
        ping_reasm,
        ping_out: vec![0u8; 64],
        ping_reports: vec![0u8; 64 * 2],
    };
    let hooks = EthHooks {
        address: hook_address,
        sign: hook_sign,
        pubkey: hook_pubkey,
        pubkey_chain: hook_pubkey_chain,
        confirm_address: hook_confirm_address,
        confirm_typed_hashes: hook_confirm_typed_hashes,
        witness_chunk: hook_witness_chunk,
        build_marker: hook_build_marker,
        link_stats: hook_link_stats,
        witness_verdict: hook_witness_verdict,
        witness_announce: hook_witness_announce,
        witness_wanted: hook_witness_wanted,
        confirm_tx: hook_confirm_tx,
        ctx: &mut ctx as *mut Ctx as *mut c_void,
    };

    // Both are large; neither belongs on a 128 KiB stack by value.
    let mut reasm: Box<ApduReasm> = unsafe { Box::new_zeroed().assume_init() };
    let mut session: Box<EthSession> = unsafe { Box::new_zeroed().assume_init() };
    unsafe {
        apdu_reasm_init(&mut *reasm);
        ethapp_session_init(&mut *session);
    }

    let mut apdu_out = vec![0u8; 1024];
    let mut reports = vec![0u8; 64 * 32];

    loop {
        let report = usb.u2f_wait_incoming();
        let report = match report {
            Ok(r) => r,
            Err(e) => {
                log::error!("ledger: USB read failed: {e:?}");
                continue;
            }
        };

        let st = unsafe {
            apdu_reasm_push(&mut *reasm, report.packet.as_ptr(), report.packet.len())
        };
        if st != APDU_DONE {
            if st < 0 {
                log::warn!("ledger: malformed report (status {st}), waiting for a fresh APDU");
            }
            continue;
        }

        if reasm.have >= 4 {
            let a = &reasm.buf[..reasm.have as usize];
            log::info!(
                "ledger: APDU cla={:#04x} ins={:#04x} p1={:#04x} p2={:#04x} len={}",
                a[0], a[1], a[2], a[3], reasm.have
            );
        }

        let mut out_len: usize = 0;
        let rc = unsafe {
            ethapp_handle(&mut *session, &hooks, reasm.buf.as_ptr(), reasm.have as usize,
                          apdu_out.as_mut_ptr(), apdu_out.len(), &mut out_len)
        };
        if rc != 0 {
            log::error!("ledger: no room for the response");
            continue;
        }

        // The reply, as bytes. When a host stops talking after a successful
        // exchange, the question is what it made of the answer — and that is
        // not visible from the request alone.
        {
            let show = out_len.min(12);
            let mut hex = String::with_capacity(show * 3);
            for b in &apdu_out[..show] {
                hex.push_str(&format!("{b:02x} "));
            }
            log::info!("ledger: -> {out_len} bytes: {hex}{}",
                       if out_len > show { ".." } else { "" });
        }

        let n = unsafe {
            apdu_frame(reports.as_mut_ptr(), reports.len(), reasm.channel,
                       apdu_out.as_ptr(), out_len)
        };
        for i in 0..n {
            let mut r = usb_bao1x::RawFidoReport::default();
            r.packet.copy_from_slice(&reports[i * 64..(i + 1) * 64]);
            if let Err(e) = usb.u2f_send(r) {
                log::error!("ledger: USB write failed: {e:?}");
                break;
            }
        }
    }
}
