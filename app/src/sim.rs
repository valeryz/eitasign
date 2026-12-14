//! The engine, reached from the confirmation flow.
//!
//! One call: hand over a witness bundle and the transaction the host asked to
//! sign, get back what executing it does. Everything interesting happens on
//! the other side of this boundary — `wit_verify` walks the bundle's Merkle
//! proofs against the block's state root, `wit_sim` requires the bundle's own
//! candidate transaction to be the SAME BYTES as the one being signed, and
//! only then does `eita_run` execute. Each of those is a refusal, not a
//! warning, so there is no state in which this module reports an effect for
//! bytes that were not checked.
//!
//! The memory the engine runs in is a static rig inside `wit_sim.c`, sized at
//! compile time. That is deliberate: a confirmation must not be able to fail
//! for want of an allocation at the moment the user is looking at it.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Set only by a successful `check_layout`. `run` refuses until it is, so the
/// default -- a layout never checked -- is "do not simulate" rather than
/// "simulate and hope". A screen drawn out of misread bytes is worse than no
/// screen, which is the whole reason this flag exists.
static LAYOUT_OK: AtomicBool = AtomicBool::new(false);
/// Whether the check has run at all, and if it failed, which field and with
/// what two values. Readable over HID (`hidtalk link`) because a device that
/// refuses to simulate should be able to say why without a log.
static LAYOUT_SEEN: AtomicBool = AtomicBool::new(false);
static LAYOUT_BAD: AtomicU32 = AtomicU32::new(0);
static LAYOUT_C: AtomicU32 = AtomicU32::new(0);
static LAYOUT_RUST: AtomicU32 = AtomicU32::new(0);

/// `(ran, failed_field_or_zero, c_value, rust_value)`.
pub fn layout_report() -> (bool, u32, u32, u32) {
    (LAYOUT_SEEN.load(Ordering::Acquire),
     LAYOUT_BAD.load(Ordering::Acquire),
     LAYOUT_C.load(Ordering::Acquire),
     LAYOUT_RUST.load(Ordering::Acquire))
}

/// Mirrors `SimStatus` in app/host/wit_sim.h.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum SimStatus {
    Ok = 0,
    Bundle = 1,
    Unverified = 2,
    TxMismatch = 3,
    TxUnreadable = 4,
    NoAccount = 5,
    Memory = 6,
    Refused = 7,
    Balance = 8,
    /// The device's own mirror of the C result does not match the C. Its own
    /// fault, not the host's and not the transaction's -- reporting it as
    /// "needs more room" or "malformed bundle" would point the finger at the
    /// wrong party, which is the one thing these statuses exist to avoid.
    Internal = 9,
}

impl SimStatus {
    fn from_raw(v: i32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::Bundle,
            2 => Self::Unverified,
            3 => Self::TxMismatch,
            4 => Self::TxUnreadable,
            5 => Self::NoAccount,
            6 => Self::Memory,
            8 => Self::Balance,
            9 => Self::Internal,
            _ => Self::Refused,
        }
    }

    /// What the screen says when there is no effect to show.
    ///
    /// Each of these is a different reason to distrust a different party, and
    /// flattening them into "simulation failed" would hide which. A host that
    /// sent a bundle for another transaction is behaving very differently
    /// from one whose proofs do not check out.
    pub fn why(self) -> &'static str {
        match self {
            Self::Ok => "simulated",
            Self::Bundle => "the witness bundle is malformed",
            Self::Unverified => "a proof in the witness did not check out",
            Self::TxMismatch => "the witness is for a different transaction",
            Self::TxUnreadable => "this transaction could not be read",
            Self::NoAccount => "the witness does not cover the recipient",
            Self::Memory => "this transaction needs more room than the device has",
            Self::Refused => "the engine stopped on something it cannot model",
            Self::Balance => "this account cannot afford what it is sending",
            Self::Internal => "the device's own result layout did not check out",
        }
    }
}

/// A 256-bit word, limbs least-significant first, as the engine holds it.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct U256 {
    pub limb: [u64; 4],
}

impl U256 {
    /// Big-endian bytes, which is the order every Ethereum quantity is read
    /// and written in.
    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[(3 - i) * 8..(4 - i) * 8].copy_from_slice(&self.limb[i].to_be_bytes());
        }
        out
    }

    pub fn is_zero(self) -> bool {
        self.limb == [0; 4]
    }

    /// `self - other`, and whether it underflowed. Used only to turn two
    /// proved-and-executed values into a delta for the screen.
    pub fn wrapping_sub(self, other: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (a, b1) = self.limb[i].overflowing_sub(other.limb[i]);
            let (c, b2) = a.overflowing_sub(borrow);
            out[i] = c;
            borrow = (b1 as u64) | (b2 as u64);
        }
        (U256 { limb: out }, borrow != 0)
    }

    pub fn lt(self, other: U256) -> bool {
        for i in (0..4).rev() {
            if self.limb[i] != other.limb[i] {
                return self.limb[i] < other.limb[i];
            }
        }
        false
    }
}

/// What the device will say moved. Mirrors `SimChange` in wit_sim.h.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SimChange {
    pub kind: u8,
    pub account: [u8; 20],
    pub key: U256,
    pub before: U256,
    pub after: U256,
    /// What the device PROVED the slot to be, by recomputing the mapping
    /// hash. Never a label from the host and never an inference from a
    /// selector: see `attribute_slot` in wit_sim.c.
    pub attr: u8,
    pub who: [u8; 20],
    pub who2: [u8; 20],
    pub slot_index: u8,
}

impl Default for SimChange {
    fn default() -> Self {
        Self { kind: 0, account: [0; 20], key: U256::default(),
               before: U256::default(), after: U256::default(),
               attr: 0, who: [0; 20], who2: [0; 20], slot_index: 0 }
    }
}

pub const CH_BALANCE: u8 = 0;
pub const CH_STORAGE: u8 = 1;
pub const ATTR_NONE: u8 = 0;
pub const ATTR_BALANCE: u8 = 1;
pub const ATTR_ALLOWANCE: u8 = 2;
pub const ATTR_OPERATOR: u8 = 3;
pub const ATTR_NESTED: u8 = 4;
pub const MAX_CHANGES: usize = 8;

/// Mirrors `SimResult` in app/host/wit_sim.h. Field order and types must
/// match exactly; a mismatch here is silent on a 64-bit host and wrong on the
/// device, which is a mistake this tree has already made once.
#[repr(C)]
pub struct SimResult {
    pub reverted: u32,
    pub gas_used: u64,
    pub n_sload: u64,
    pub n_sstore: u64,
    pub n_logs: u64,
    pub n_calls: u64,
    pub max_depth: u32,
    pub ret: [u8; 32],
    pub ret_len: u32,
    pub wit_status: i32,
    pub tx_status: i32,
    pub changes: [SimChange; MAX_CHANGES],
    pub n_changes: u32,
    pub changes_dropped: u32,
    /// Non-zero when events were not recorded on this build: `n_logs` is then
    /// 0 because nothing counted them, not because none fired. Mirrored here
    /// because the C has it -- a field missing from this side is a size
    /// disagreement, which is exactly what `check_layout` refuses to
    /// simulate through, and exactly what it caught.
    pub logs_unrecorded: u32,
}

impl Default for SimResult {
    fn default() -> Self {
        Self {
            reverted: 0, gas_used: 0, n_sload: 0, n_sstore: 0, n_logs: 0,
            n_calls: 0, max_depth: 0, ret: [0; 32], ret_len: 0,
            wit_status: 0, tx_status: 0,
            changes: [SimChange::default(); MAX_CHANGES],
            n_changes: 0, changes_dropped: 0, logs_unrecorded: 0,
        }
    }
}

/// Everything the device decided moved, as a slice. Bounded by the C's own
/// cap, not by the count it reports, so a wild count cannot walk off the end.
impl SimResult {
    pub fn changes(&self) -> &[SimChange] {
        &self.changes[..(self.n_changes as usize).min(MAX_CHANGES)]
    }
}

unsafe extern "C" {
    fn eita_sim_layout(out: *mut u32);
    fn eita_sim_run(bundle: *const u8, bundle_len: u32,
                    host_tx: *const u8, host_tx_len: u32,
                    sender: *const u8, out: *mut SimResult) -> i32;
}

/// Execute `tx` against `bundle`, as `sender`.
///
/// `bundle` is whatever the host pushed and is not trusted in any way. The
/// returned status is the only thing that licenses showing the result: on
/// anything but `Ok`, the `SimResult` is not an effect and must not be
/// rendered as one.
/// Check this module's mirror of `SimResult` against the C that defines it,
/// at the width the code is running at.
///
/// Called once at startup rather than asserted at compile time because the
/// authority is the C compiler's view of its own struct, which Rust cannot
/// see. Returns the disagreement, if any, so the caller can refuse to
/// simulate rather than render a screen read out of the wrong bytes -- the
/// two width bugs this tree has already paid for were both invisible to every
/// host test and would both have been caught here.
pub fn check_layout() -> Result<(), (&'static str, u32, u32)> {
    let mut c = [0u32; 7];
    LAYOUT_SEEN.store(true, Ordering::Release);
    unsafe { eita_sim_layout(c.as_mut_ptr()) };
    let want: [(&'static str, u32, u32); 7] = [
        ("sizeof(SimResult)", c[0], core::mem::size_of::<SimResult>() as u32),
        ("offsetof(changes)", c[1], core::mem::offset_of!(SimResult, changes) as u32),
        ("offsetof(n_changes)", c[2], core::mem::offset_of!(SimResult, n_changes) as u32),
        ("offsetof(changes_dropped)", c[3],
         core::mem::offset_of!(SimResult, changes_dropped) as u32),
        ("sizeof(SimChange)", c[4], core::mem::size_of::<SimChange>() as u32),
        ("offsetof(SimChange.before)", c[5],
         core::mem::offset_of!(SimChange, before) as u32),
        ("offsetof(SimChange.attr)", c[6],
         core::mem::offset_of!(SimChange, attr) as u32),
    ];
    for (i, (what, in_c, in_rust)) in want.iter().enumerate() {
        if in_c != in_rust {
            // Recorded, not just returned: the startup log is silent whenever
            // the app was started from the boot console, which is most of the
            // time on this board. `hidtalk link` reads this.
            LAYOUT_BAD.store(i as u32 + 1, Ordering::Release);
            LAYOUT_C.store(*in_c, Ordering::Release);
            LAYOUT_RUST.store(*in_rust, Ordering::Release);
            return Err((what, *in_c, *in_rust));
        }
    }
    LAYOUT_OK.store(true, Ordering::Release);
    Ok(())
}

pub fn run(bundle: &[u8], tx: &[u8], sender: &[u8; 20]) -> (SimStatus, SimResult) {
    let mut out = SimResult::default();
    // An empty bundle is the ordinary case — most hosts never send one — so
    // it is answered here rather than by the C, which would read the length
    // off a dangling pointer.
    if bundle.is_empty() {
        return (SimStatus::Bundle, out);
    }
    if !LAYOUT_OK.load(Ordering::Acquire) {
        return (SimStatus::Internal, out);
    }
    let rc = unsafe {
        eita_sim_run(bundle.as_ptr(), bundle.len() as u32,
                     tx.as_ptr(), tx.len() as u32,
                     sender.as_ptr(), &mut out as *mut SimResult)
    };
    (SimStatus::from_raw(rc), out)
}

/// The bytes 0xf0/P1=VERDICT answers with: what the last simulation decided.
///
/// Fixed layout, big-endian, so a host can read it without knowing the
/// struct. Deliberately NOT a copy of `SimResult` over the wire -- that would
/// put the 32-bit/64-bit field widths that have already bitten this tree once
/// onto the wire as well.
///
/// byte  0      status, as `SimStatus`, or 0xff if nothing has run
/// byte  1      1 if the call reverted
/// bytes 2..10  gas used
/// 10..18       SLOAD count
/// 18..26       SSTORE count
/// 26..34       LOG count
/// 34..42       CALL count
/// byte 42      deepest call frame
/// byte 43      length of the returned data
/// 44..76       the returned data, zero-padded
/// byte 76      how many changes follow
/// byte 77      how many MORE the device found and did not keep
/// 78..         each change: kind(1) account(20) key(32) before(32) after(32)
///              attr(1) who(20) who2(20) slot_index(1)
pub const CHANGE_WIRE: usize = 1 + 20 + 32 + 32 + 32 + 1 + 20 + 20 + 1;
pub const VERDICT_LEN: usize = 78 + MAX_CHANGES * CHANGE_WIRE;

/// The verdict is read a page at a time, so what has to fit in a reply is a
/// page, not the whole thing. What the whole thing has to fit is a `u8` page
/// index -- 256 pages is the hard ceiling, and exceeding it would silently
/// make the tail unreadable rather than fail to build.
///
/// The earlier form of this assertion checked `VERDICT_LEN + 2 <= 1024`,
/// which was right while the verdict came back in one reply and caught this
/// very change when it stopped being right.
const _: () = assert!(VERDICT_LEN.div_ceil(48) <= 255);

pub fn encode_verdict(status: SimStatus, r: &SimResult) -> [u8; VERDICT_LEN] {
    let mut v = [0u8; VERDICT_LEN];
    v[0] = status as i32 as u8;
    v[1] = if r.reverted != 0 { 1 } else { 0 };
    for (i, n) in [r.gas_used, r.n_sload, r.n_sstore, r.n_logs, r.n_calls]
        .iter()
        .enumerate()
    {
        v[2 + i * 8..10 + i * 8].copy_from_slice(&n.to_be_bytes());
    }
    v[42] = r.max_depth as u8;
    let n = (r.ret_len as usize).min(32);
    v[43] = n as u8;
    v[44..44 + n].copy_from_slice(&r.ret[..n]);

    let changes = r.changes();
    v[76] = changes.len() as u8;
    v[77] = r.changes_dropped.min(255) as u8;
    for (i, c) in changes.iter().enumerate() {
        let at = 78 + i * CHANGE_WIRE;
        v[at] = c.kind;
        v[at + 1..at + 21].copy_from_slice(&c.account);
        v[at + 21..at + 53].copy_from_slice(&c.key.to_be_bytes());
        v[at + 53..at + 85].copy_from_slice(&c.before.to_be_bytes());
        v[at + 85..at + 117].copy_from_slice(&c.after.to_be_bytes());
        v[at + 117] = c.attr;
        v[at + 118..at + 138].copy_from_slice(&c.who);
        v[at + 138..at + 158].copy_from_slice(&c.who2);
        v[at + 158] = c.slot_index;
    }
    v
}

/// What the device reports before anything has been simulated. A host must be
/// able to tell "nothing ran" from "it ran and came out at status 0".
pub const VERDICT_NONE: u8 = 0xff;

/// Keeps the unused-import lint quiet about `c_void` on builds that do not
/// reach the FFI. Costs nothing and documents that this module is a boundary.
#[allow(dead_code)]
const _: Option<*const c_void> = None;
