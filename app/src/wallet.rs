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

/* ---- reading a host's transaction ------------------------------------- */

/// Mirrors `EitaTxView` in wallet/txsign.h.
#[repr(C)]
#[derive(Default)]
pub struct TxView {
    pub to: [u8; 20],
    pub has_to: u8,
    pub value: [u8; 32],
    pub max_fee: [u8; 32],
    pub max_priority_fee: [u8; 32],
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub data_len: u32,
    pub selector: [u8; 4],
    pub has_selector: u8,
}

/// Where a re-encoding diverged. Mirrors `TxDecDiag` in `txdecode.h`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct TxDecDiag {
    pub reenc_len: u32,
    pub first_diff: u32,
}

extern "C" {
    fn eita_tx_decode_ex(raw: *const u8, len: u32, view: *mut TxView,
                         diag: *mut TxDecDiag) -> c_int;
    fn eita_tx_decode_reason(st: c_int) -> *const core::ffi::c_char;
}

/// Decode a transaction a host sent, with the re-encode cross-check.
///
/// `Err` carries the reason, already in words fit for the screen. A failure
/// here is not a decode that half-worked: nothing is displayed from a
/// transaction whose reading could not be proved.
/// The error also says where the re-encoding diverged. Only a mismatch fills
/// that in; for every other refusal it reads as zeroes. The caller logs it,
/// which is the difference between "re-encoding did not match" and a byte
/// offset to look at.
pub fn decode_tx(raw: &[u8]) -> Result<TxView, (&'static str, TxDecDiag)> {
    let mut v = TxView::default();
    let mut d = TxDecDiag::default();
    let rc = unsafe {
        eita_tx_decode_ex(raw.as_ptr(), raw.len() as u32, &mut v, &mut d)
    };
    if rc == 0 {
        return Ok(v);
    }
    let p = unsafe { eita_tx_decode_reason(rc) };
    // The strings are static literals in the C.
    let reason = unsafe { core::ffi::CStr::from_ptr(p) }
        .to_str()
        .unwrap_or("the transaction could not be read");
    Err((reason, d))
}

/* ---- a Safe transaction proved against the hash being signed ---------- */

/// Mirrors `SafeTxView` in wallet/safetx.h.
#[repr(C)]
#[derive(Default)]
pub struct SafeTxView {
    pub chain_id: u64,
    pub data_len: u32,
    pub safe: [u8; 20],
    pub to: [u8; 20],
    pub value: [u8; 32],
    pub nonce: [u8; 32],
    pub selector: [u8; 4],
    pub has_selector: u8,
    pub operation: u8,
}

impl SafeTxView {
    /// True for DELEGATECALL, which runs the target's code with the Safe's
    /// own storage and balance. Worth saying out loud on the screen: it is
    /// the difference between spending from the Safe and becoming it.
    pub fn delegate(&self) -> bool {
        self.operation == 1
    }

    pub fn selector_text(&self) -> Option<String> {
        if self.has_selector == 0 {
            return None;
        }
        let mut s = String::with_capacity(32);
        s.push_str("0x");
        for b in self.selector.iter() {
            s.push(core::char::from_digit((b >> 4) as u32, 16).unwrap());
            s.push(core::char::from_digit((b & 0xf) as u32, 16).unwrap());
        }
        s.push_str(" · ");
        push_u32(&mut s, self.data_len);
        s.push_str(" bytes");
        Some(s)
    }
}

fn push_u32(s: &mut String, mut v: u32) {
    if v == 0 {
        s.push('0');
        return;
    }
    let mut d = [0u8; 10];
    let mut n = 0;
    while v > 0 {
        d[n] = (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        s.push((b'0' + d[n]) as char);
    }
}

extern "C" {
    fn safetx_check(packed: *const u8, len: usize, domain: *const u8,
                    hash_struct: *const u8, out: *mut SafeTxView,
                    status: *mut c_int) -> c_int;
}

/// Why a supplied preimage could not be displayed.
pub enum SafeTxRefusal {
    /// It parsed and describes a DIFFERENT transaction from the one being
    /// signed. Nothing from it may be shown.
    Mismatch,
    /// It is not a preimage blob this build understands.
    Malformed(i32),
}

/// Prove a host-supplied `SafeTx` preimage against the two hashes the wallet
/// is being asked to sign.
///
/// The helper that supplied `packed` is not trusted and does not need to be:
/// `Ok` means the fields hash to exactly `domain` and `hash_struct`, so
/// signing those hashes signs these fields. On `Err` the caller must fall
/// back to the blind-signing screen rather than display anything from
/// `packed` — fields that do not match are fields from another transaction.
pub fn verify_safe_tx(packed: &[u8], domain: &[u8; 32], hash_struct: &[u8; 32])
    -> Result<SafeTxView, SafeTxRefusal>
{
    let mut v = SafeTxView::default();
    let mut st: c_int = 0;
    let rc = unsafe {
        safetx_check(packed.as_ptr(), packed.len(), domain.as_ptr(),
                     hash_struct.as_ptr(), &mut v, &mut st)
    };
    match rc {
        0 => Ok(v),
        1 => Err(SafeTxRefusal::Mismatch),
        _ => Err(SafeTxRefusal::Malformed(st as i32)),
    }
}

/// A 32-byte big-endian wei amount as ether, EXACTLY.
///
/// Fixed-point over the raw bytes rather than floating point: a wei value
/// does not fit an f64 without losing the low digits, and the low digits are
/// the ones a person is checking.
///
/// `dp` should be 18 — the full precision. Truncating to a conventional six
/// decimals understates what is being sent (0.000792762777683248 displays as
/// 0.000792), and a signing device that shows less than the amount is a
/// signing device that can be used to hide the difference. Trailing zeros are
/// stripped, so ordinary values stay short: "1", "0.01", "0.1".
pub fn format_ether(wei_be: &[u8; 32], dp: usize) -> String {
    // Repeated division of the big-endian value by ten, collecting
    // remainders: digits come out least-significant first, and the loop ends
    // when the quotient is zero.
    let mut digits: Vec<u8> = Vec::new();
    let mut n = *wei_be;
    loop {
        let mut rem: u32 = 0;
        for b in n.iter_mut() {
            let cur = (rem << 8) | *b as u32;
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(rem as u8);
        if n.iter().all(|&b| b == 0) {
            break;
        }
    }
    // Eighteen decimals in a wei value, so at least nineteen digits.
    while digits.len() < 19 {
        digits.push(0);
    }

    let int_part: String = digits[18..].iter().rev().map(|d| (b'0' + d) as char).collect();
    let int_part = int_part.trim_start_matches('0');
    let int_part = if int_part.is_empty() { "0" } else { int_part };

    let mut frac: String = digits[..18].iter().rev().map(|d| (b'0' + d) as char).collect();
    frac.truncate(dp);
    while frac.ends_with('0') {
        frac.pop();
    }
    if frac.is_empty() {
        int_part.to_string()
    } else {
        format!("{int_part}.{frac}")
    }
}

/// A 32-byte big-endian value times a u64, saturating. Used for the worst-case
/// fee — the gas limit at the maximum fee per gas — which is the number a
/// person needs, rather than the per-gas price they cannot multiply in their
/// head.
pub fn mul_u64(be: &[u8; 32], k: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry: u128 = 0;
    for i in (0..32).rev() {
        let v = be[i] as u128 * k as u128 + carry;
        out[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    if carry != 0 {
        // Overflowed 256 bits: saturate rather than wrap, so an absurd fee
        // reads as absurd instead of as a small number.
        out = [0xff; 32];
    }
    out
}

/// A chain's name, for the screen. Unknown ids show the number, which is
/// better than a name the device had to guess.
pub fn chain_name(id: u64) -> String {
    match id {
        1 => "Ethereum (1)".into(),
        10 => "OP Mainnet (10)".into(),
        56 => "BNB Chain (56)".into(),
        137 => "Polygon (137)".into(),
        8453 => "Base (8453)".into(),
        42161 => "Arbitrum One (42161)".into(),
        11155111 => "Sepolia TESTNET (11155111)".into(),
        other => format!("chain {other}"),
    }
}

impl TxView {
    /// The call's four-byte selector as text, or None for a plain transfer.
    ///
    /// Just the selector: the device does not know what function it names,
    /// and printing a guessed signature would be inventing the one thing a
    /// person most needs to be true.
    pub fn selector_text(&self) -> Option<String> {
        if self.has_selector == 0 {
            return None;
        }
        Some(format!(
            "0x{:02x}{:02x}{:02x}{:02x} ({} bytes)",
            self.selector[0], self.selector[1], self.selector[2], self.selector[3],
            self.data_len
        ))
    }
}
