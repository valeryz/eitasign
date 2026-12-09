/* wallet.h — the only surface the firmware calls.
 *
 * Two entry points, both taking a seed and a derivation path and doing the
 * whole job in one call. That shape is the point: **no private key ever
 * crosses this boundary**. The key is derived, used and wiped inside a single
 * C call, so it is never a Rust `Vec`, never moved by an allocator, never left
 * in a buffer the caller forgot, and never visible to a debugger stopped in
 * the firmware. The caller holds the seed and the path, which are the things
 * it legitimately needs.
 *
 * The cost is that a multi-signature flow re-derives per signature. At ~1 ms
 * on this part that is not a cost worth optimising away.
 *
 * The seed itself is device-bound: the keystore wraps a fixed domain constant
 * with hardware-held key material, which is deterministic, so the address is
 * stable across reboots without anything being stored. There is no mnemonic,
 * which means there is also nothing to restore the key from if the board dies
 * — the confirmation UI has to say that rather than imply it.
 */
#ifndef EITA_WALLET_H
#define EITA_WALLET_H
#include <stdint.h>

#define WALLET_MAX_PATH 8

typedef enum {
    WALLET_OK = 0,
    WALLET_E_SEED,        /* seed outside BIP-32's 16..64 bytes */
    WALLET_E_PATH,        /* too many components, or a derivation that failed */
    WALLET_E_DERIVE,      /* a child index BIP-32 says to skip (vanishingly rare) */
    WALLET_E_SIGN,        /* signing refused */
} WalletStatus;

/* The 20-byte Ethereum address at `path` under `seed`. */
WalletStatus wallet_address(uint8_t out[20],
                            const uint8_t *seed, uint32_t seed_len,
                            const uint32_t *path, uint32_t path_len);

/* The uncompressed public key (65 bytes, 0x04-prefixed) at `path`. A host
   asks for this when adding an account; it is not secret, but it is still
   derived and wiped inside one call like everything else here. */
WalletStatus wallet_pubkey(uint8_t out[65],
                           const uint8_t *seed, uint32_t seed_len,
                           const uint32_t *path, uint32_t path_len);

/* Sign `hash` with the key at `path`. `out_recid` receives the recovery id;
   the caller turns that into `v` — EIP-155 for legacy transactions, the bare
   y-parity for EIP-2718 typed ones. */
WalletStatus wallet_sign(uint8_t out_r[32], uint8_t out_s[32], uint8_t *out_recid,
                         const uint8_t *seed, uint32_t seed_len,
                         const uint32_t *path, uint32_t path_len,
                         const uint8_t hash[32]);

#endif
