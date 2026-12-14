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
        }
    }
}

/// Mirrors `SimResult` in app/host/wit_sim.h. Field order and types must
/// match exactly; a mismatch here is silent on a 64-bit host and wrong on the
/// device, which is a mistake this tree has already made once.
#[repr(C)]
#[derive(Default)]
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
}

unsafe extern "C" {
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
pub fn run(bundle: &[u8], tx: &[u8], sender: &[u8; 20]) -> (SimStatus, SimResult) {
    let mut out = SimResult::default();
    // An empty bundle is the ordinary case — most hosts never send one — so
    // it is answered here rather than by the C, which would read the length
    // off a dangling pointer.
    if bundle.is_empty() {
        return (SimStatus::Bundle, out);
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
pub const VERDICT_LEN: usize = 76;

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
    v
}

/// What the device reports before anything has been simulated. A host must be
/// able to tell "nothing ran" from "it ran and came out at status 0".
pub const VERDICT_NONE: u8 = 0xff;

/// Keeps the unused-import lint quiet about `c_void` on builds that do not
/// reach the FFI. Costs nothing and documents that this module is a boundary.
#[allow(dead_code)]
const _: Option<*const c_void> = None;
