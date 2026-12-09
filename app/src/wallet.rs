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

    fn wallet_pubkey(
        out: *mut u8,
        seed: *const u8,
        seed_len: u32,
        path: *const u32,
        path_len: u32,
    ) -> c_int;

    fn wallet_pubkey_chain(
        out_pub: *mut u8,
        out_chain: *mut u8,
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

/// The uncompressed public key (65 bytes) at `path`.
pub fn pubkey(seed: &[u8], path: &[u32]) -> Result<[u8; 65], WalletError> {
    if path.len() > MAX_PATH {
        return Err(WalletError::Path);
    }
    let mut out = [0u8; 65];
    let rc = unsafe {
        wallet_pubkey(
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

/// The public key and chain code at `path` — an extended public key.
///
/// A host uses the pair to derive this account's addresses itself. That is a
/// linkability cost (one request lets it correlate every address of the
/// account) but not a key-compromise one: a chain code with a PUBLIC key
/// yields only child public keys.
pub fn pubkey_chain(seed: &[u8], path: &[u32]) -> Result<([u8; 65], [u8; 32]), WalletError> {
    if path.len() > MAX_PATH {
        return Err(WalletError::Path);
    }
    let mut pk = [0u8; 65];
    let mut chain = [0u8; 32];
    let rc = unsafe {
        wallet_pubkey_chain(
            pk.as_mut_ptr(),
            chain.as_mut_ptr(),
            seed.as_ptr(),
            seed.len() as u32,
            path.as_ptr(),
            path.len() as u32,
        )
    };
    status(rc)?;
    Ok((pk, chain))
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
    /// The name server would not give us the keystore. On a board whose
    /// keystore has not been provisioned this is the expected answer.
    NoKeystore,
    /// The keystore refused to wrap. Without a device-bound secret there is
    /// no wallet — inventing one is the failure this returns instead of.
    WrapFailed,
    /// The wrapped blob was not a length BIP-32 accepts (16..=64).
    BadLength,
}

/// A seed that clears itself.
///
/// The private keys never reach Rust — `wallet_sign` derives, uses and wipes
/// them inside C — but the SEED does, because the keystore hands it over as a
/// `Vec`. Anything that can regenerate every key is worth the same care, so
/// this zeroes on drop through a volatile write the optimiser may not elide.
pub struct Seed {
    bytes: [u8; 64],
    len: usize,
}

impl Seed {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        let p = self.bytes.as_mut_ptr();
        for i in 0..self.bytes.len() {
            unsafe { core::ptr::write_volatile(p.add(i), 0) };
        }
    }
}

/// The domain constant the device-bound seed is derived from.
///
/// Its CONTENT is not a secret and does not need to be: the secret is the
/// keystore's wrapping key, which never leaves the hardware. This string only
/// has to be stable and unique to this use, so that a future feature wrapping
/// something else cannot land on the same seed.
const SEED_DOMAIN: &[u8] = b"eita-wallet-root-v1";

/// The device-bound seed.
///
/// AES key wrapping is deterministic: the same wrapping key over the same
/// plaintext yields the same blob every time. So wrapping a fixed constant
/// gives a value that is stable across reboots, unique to this board, and
/// never stored anywhere — the device recomputes it at each boot and nothing
/// on the flash reveals it.
///
/// That is why this is NOT a fresh random value per boot, which the literal
/// reading of "a secret generated at boot" would give: the address would
/// change on every reset, so no account could ever hold a balance, and there
/// would be nothing to simulate a transfer against.
///
/// **What this does not yet give on the board in hand.** Its keystore is in
/// developer mode — the boot log reports `Chaff result is all-0` and
/// `KEYSTORE.ERASED` — so the wrapping key is not the secret a provisioned
/// part would hold. The mechanism is right; the hardening is not there, and
/// `docs/trusted-surface.md` says so.
#[cfg(not(feature = "dev-seed"))]
pub fn device_seed() -> Result<Seed, SeedError> {
    let xns = xous_names::XousNames::new().map_err(|_| SeedError::NoKeystore)?;
    let ks = keystore::Keystore::new_key(&xns, "eita-wallet-root-v1");
    let wrapped = ks.wrap_key(SEED_DOMAIN).map_err(|_| SeedError::WrapFailed)?;

    if wrapped.len() < 16 || wrapped.len() > 64 {
        return Err(SeedError::BadLength);
    }
    let mut seed = Seed { bytes: [0u8; 64], len: wrapped.len() };
    seed.bytes[..wrapped.len()].copy_from_slice(&wrapped);

    // The keystore handed this over in a heap Vec; clear it before it is
    // freed, or the seed stays in the allocator's free list.
    let mut wrapped = wrapped;
    let p = wrapped.as_mut_ptr();
    for i in 0..wrapped.len() {
        unsafe { core::ptr::write_volatile(p.add(i), 0) };
    }

    Ok(seed)
}

/// A FIXED, PUBLIC, WORTHLESS seed, so the signing path can be exercised
/// before a provisioned keystore exists. The key is in this file; anything it
/// signs is unprotected. Deliberately the ascending pattern the host tests
/// use, so the board and `make -C wallet test` derive the same address and
/// can be compared by eye.
#[cfg(feature = "dev-seed")]
pub fn device_seed() -> Result<Seed, SeedError> {
    let mut seed = Seed { bytes: [0u8; 64], len: 32 };
    for (i, b) in seed.bytes[..32].iter_mut().enumerate() {
        *b = (i + 1) as u8;
    }
    log::warn!(
        "eita: DEV SEED - fixed, public, worthless. This key is in the source \
         tree; anything it signs is unprotected."
    );
    Ok(seed)
}

/// Whether this build signs with the development key. Drives the on-screen
/// warning, so the screen cannot disagree with the build.
pub const DEV_KEY: bool = cfg!(feature = "dev-seed");

/// A derivation path as `m/44'/60'/0'/0`, for logs that have to be compared
/// against a host's idea of the same path.
pub fn format_path(path: &[u32]) -> String {
    let mut s = String::from("m");
    for &i in path {
        s.push('/');
        let hardened = i & HARDENED != 0;
        let n = i & !HARDENED;
        s.push_str(&n.to_string());
        if hardened {
            s.push('\'');
        }
    }
    s
}
