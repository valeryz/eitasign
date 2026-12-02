//! The signing core, as the firmware sees it.
//!
//! Two calls into C, and **no private key ever crosses this boundary**: both
//! `address` and `sign` take the seed and the path and do the whole job in one
//! call, so the key is derived, used and wiped inside C. It is never a Rust
//! `Vec`, never moved by the allocator, never left in a buffer this module
//! forgot about. See `../wallet/wallet.h`.
//!
//! The seed is **device-bound and stable**: the keystore wraps a fixed domain
//! constant with hardware-held key material. AES key wrapping is
//! deterministic, so the same board always produces the same seed — the
//! address survives a reboot with nothing stored on the device and nothing
//! extractable from it. A fresh random root per boot would change the address
//! on every reset, leaving no account that can hold a balance to simulate
//! against.
//!
//! What this is NOT: there is no mnemonic, so there is nothing to restore the
//! key from if the board dies. The confirmation UI has to say that out loud.

use core::ffi::c_int;

pub const MAX_PATH: usize = 8;
pub const HARDENED: u32 = 0x8000_0000;

/// `m/44'/60'/0'/0/0` — the path MetaMask asks a Ledger for first.
pub const ETH_PATH: [u32; 5] = [
    44 | HARDENED,
    60 | HARDENED,
    0 | HARDENED,
    0,
    0,
];

extern "C" {
    fn wallet_address(
        out: *mut u8,
        seed: *const u8,
        seed_len: u32,
        path: *const u32,
        path_len: u32,
    ) -> c_int;

    fn wallet_sign(
        out_r: *mut u8,
        out_s: *mut u8,
        out_recid: *mut u8,
        seed: *const u8,
        seed_len: u32,
        path: *const u32,
        path_len: u32,
        hash: *const u8,
    ) -> c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletError {
    /// The seed was outside BIP-32's 16..64 bytes.
    Seed,
    /// Too many path components, or a derivation that failed.
    Path,
    /// A child index BIP-32 says to skip. Vanishingly rare (~2^-127).
    Derive,
    /// Signing was refused.
    Sign,
    /// A status this build does not know.
    Unknown(c_int),
}

fn status(code: c_int) -> Result<(), WalletError> {
    match code {
        0 => Ok(()),
        1 => Err(WalletError::Seed),
        2 => Err(WalletError::Path),
        3 => Err(WalletError::Derive),
        4 => Err(WalletError::Sign),
        other => Err(WalletError::Unknown(other)),
    }
}

/// A signature, as the APDU layer needs it: r, s and the recovery id. Turning
/// the recovery id into `v` is the caller's job, because it depends on the
/// transaction type — EIP-155 for legacy, the bare y-parity for EIP-2718.
#[derive(Debug, Clone, Copy)]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub recid: u8,
}

/// The 20-byte Ethereum address at `path`.
pub fn address(seed: &[u8], path: &[u32]) -> Result<[u8; 20], WalletError> {
    if path.len() > MAX_PATH {
        return Err(WalletError::Path);
    }
    let mut out = [0u8; 20];
    let rc = unsafe {
        wallet_address(
            out.as_mut_ptr(),
            seed.as_ptr(),
            seed.len() as u32,
            path.as_ptr(),
            path.len() as u32,
        )
    };
    status(rc)?;
    Ok(out)
}

/// Sign a 32-byte hash with the key at `path`.
pub fn sign(seed: &[u8], path: &[u32], hash: &[u8; 32]) -> Result<Signature, WalletError> {
    if path.len() > MAX_PATH {
        return Err(WalletError::Path);
    }
    let mut sig = Signature { r: [0u8; 32], s: [0u8; 32], recid: 0 };
    let rc = unsafe {
        wallet_sign(
            sig.r.as_mut_ptr(),
            sig.s.as_mut_ptr(),
            &mut sig.recid as *mut u8,
            seed.as_ptr(),
            seed.len() as u32,
            path.as_ptr(),
            path.len() as u32,
            hash.as_ptr(),
        )
    };
    status(rc)?;
    Ok(sig)
}

/// Format an address the way a human checks it: all 40 hex digits, lowercase.
///
/// Deliberately not EIP-55 mixed case. A checksummed address is for catching
/// *typos* in software; the thing a person compares against their other screen
/// is the digits, and mixed case makes that comparison harder, not easier. If
/// the host's display is checksummed the digits still match case-insensitively.
pub fn format_address(addr: &[u8; 20]) -> String {
    let mut s = String::with_capacity(42);
    s.push_str("0x");
    for b in addr {
        s.push(core::char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(core::char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

/* ---- where the seed comes from ---------------------------------------- */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedError {
    /// The keystore could not seal, so there is no device-bound seed. The
    /// right response is to refuse to have a wallet, not to invent one.
    NotProvisioned,
}

/// The device-bound seed.
///
/// The real source is the keystore: wrapping a fixed domain constant with
/// hardware-held key material is deterministic, so the same board yields the
/// same seed, the address survives a reboot, and nothing is stored or
/// extractable. That is not wired up yet — the `keystore` crate is a path-only
/// dependency inside xous-core with its own pinned `xous-api-names`, and this
/// app pins its versions exactly because a one-patch skew here is a boot hang
/// rather than a build error.
///
/// Until it is, this returns `NotProvisioned` and the firmware says so. It
/// does NOT fall back to anything: a wallet that signs with a key it cannot
/// justify is worse than a wallet that refuses to exist, and a placeholder
/// that works is a placeholder that ships.
///
/// `--features dev-seed` supplies a FIXED, PUBLIC, WORTHLESS seed so the
/// signing path can be exercised on hardware before the keystore lands. Any
/// address it produces is known to everyone who reads this file.
pub fn device_seed() -> Result<[u8; 32], SeedError> {
    #[cfg(feature = "dev-seed")]
    {
        // Deliberately the ascending pattern the host tests use, so the board
        // and `make -C wallet test` derive the same address and can be
        // compared by eye.
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        log::warn!(
            "eita: DEV SEED — fixed, public, worthless. This key is in the \
             source tree; anything it signs is unprotected."
        );
        Ok(seed)
    }
    #[cfg(not(feature = "dev-seed"))]
    {
        Err(SeedError::NotProvisioned)
    }
}
