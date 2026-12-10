/* safetx.h -- a Safe transaction's fields, supplied out of band and PROVED
 * against the hash the host asks the device to sign.
 *
 * Why this exists
 * ---------------
 * MetaMask hashes typed data on the host. Its Ledger bridge takes exactly
 * three things -- the derivation path, `domainSeparatorHex` and
 * `hashStructMessageHex` -- so no matter what this device implements, the
 * fields of a `SafeTx` never cross the USB cable. Implementing EIP-712's
 * streaming commands (0x1a / 0x1c) would not change that: MetaMask has no
 * code path that sends them.
 *
 * The device cannot invert a hash. It CAN check one. So the fields arrive on
 * a second channel -- the serial link, which Chrome is not holding -- from a
 * helper that is in no way trusted, and the device recomputes
 * `domainSeparator` and `hashStruct(SafeTx)` from them. If both match the
 * pair the host is asking it to sign, those fields ARE the preimage: not
 * because the helper said so, but because finding a second preimage of
 * keccak-256 is the thing nobody can do.
 *
 * What that buys, precisely
 * -------------------------
 * The displayed fields are DERIVED from the signed hash, in the same sense
 * the transaction decoder's are. A lying helper changes the hash and the
 * match fails; it cannot produce fields that differ from what is signed. So
 * this adds NO trusted surface: the helper's claims are checked, not
 * believed, and the check is a 32-byte equality against the value that goes
 * into the signature.
 *
 * What it does not buy: nothing here says the Safe will execute this, that
 * the other owners agree, or that `to` is a contract worth calling. Those
 * are the simulator's business.
 *
 * On a mismatch -- or with nothing supplied -- the caller must fall back to
 * the blind-signing screen. Showing stale or unproved fields next to a
 * signature would be worse than showing two hashes and saying so.
 *
 * Wire format of `packed`, big-endian, no padding:
 *
 *     u8[4]  magic "S712"
 *     u8     version (SAFETX_VERSION)
 *     u64    chain_id
 *     u8[20] safe              (the EIP-712 verifyingContract)
 *     u8[20] to
 *     u256   value
 *     u8     operation         (0 = CALL, 1 = DELEGATECALL)
 *     u256   safe_tx_gas
 *     u256   base_gas
 *     u256   gas_price
 *     u8[20] gas_token
 *     u8[20] refund_receiver
 *     u256   nonce
 *     u32    data_len
 *     u8[]   data
 */
#ifndef EITA_WALLET_SAFETX_H
#define EITA_WALLET_SAFETX_H
#include <stdint.h>
#include <stddef.h>
#include "eip712.h"

#define SAFETX_MAGIC_0 'S'
#define SAFETX_MAGIC_1 '7'
#define SAFETX_MAGIC_2 '1'
#define SAFETX_MAGIC_3 '2'
#define SAFETX_VERSION 1

#define SAFETX_HEADER_LEN (4 + 1 + 8 + 20 + 20 + 32 + 1 + 32 + 32 + 32 \
                           + 20 + 20 + 32 + 4)

/* Calldata beyond this is refused rather than truncated. A truncated
   preimage hashes to something else, so it would simply fail to match --
   but failing loudly at the boundary says why. */
#define SAFETX_MAX_DATA 2048u

typedef enum {
    SAFETX_OK = 0,
    SAFETX_E_SHORT,     /* fewer bytes than the header, or than data_len claims */
    SAFETX_E_MAGIC,     /* not a SafeTx preimage at all */
    SAFETX_E_VERSION,   /* a format this build does not know */
    SAFETX_E_TOO_BIG,   /* data_len over SAFETX_MAX_DATA */
    SAFETX_E_TRAILING,  /* bytes past the end: an ambiguous message is refused */
} SafeTxStatus;

/* Self-contained: no pointers into the caller's buffer, so copying one by
   value is safe. `Eip712SafeTx` holds a `data` pointer, which is why the
   fields live here and `safetx_fields` builds that view on demand. */
typedef struct {
    uint64_t chain_id;
    uint8_t  safe[20];
    uint8_t  to[20];
    uint8_t  value[32];
    uint8_t  operation;
    uint8_t  safe_tx_gas[32];
    uint8_t  base_gas[32];
    uint8_t  gas_price[32];
    uint8_t  gas_token[20];
    uint8_t  refund_receiver[20];
    uint8_t  nonce[32];
    uint32_t data_len;
    uint8_t  data[SAFETX_MAX_DATA];
} SafeTxPreimage;

SafeTxStatus safetx_parse(const uint8_t *packed, size_t len, SafeTxPreimage *out);

/* The EIP-712 view of `p`. `out->data` points into `p`, so `p` must outlive
   `out`. */
void safetx_fields(const SafeTxPreimage *p, Eip712SafeTx *out);

/* Non-zero when `p` is the preimage of this exact pair -- that is, when
   signing (domain, hash_struct) signs these fields and no others. */
int safetx_matches(const SafeTxPreimage *p,
                   const uint8_t domain[32], const uint8_t hash_struct[32]);

/* The safeTxHash: what `getTransactionHash` on the Safe returns, and what
   the signature is over. */
void safetx_hash(const SafeTxPreimage *p, uint8_t out[32]);

/* ---- the firmware's entry point -------------------------------------- */

/* A flat view for the screen. Only what gets displayed: the rest of the
   struct is in the hash and in the simulator's copy, and a field nobody
   renders has no business crossing the FFI boundary. */
typedef struct {
    uint64_t chain_id;
    uint32_t data_len;
    uint8_t  safe[20];
    uint8_t  to[20];
    uint8_t  value[32];
    uint8_t  nonce[32];
    /* The first four bytes of calldata, so a contract call is not drawn as
       if it were a bare transfer. Meaningless when data_len < 4. */
    uint8_t  selector[4];
    uint8_t  has_selector;
    uint8_t  operation;
} SafeTxView;

typedef enum {
    SAFETX_VERIFIED = 0,
    /* It parsed, but it is not the preimage of what is being signed. The
       caller must fall back to the blind screen; it must NOT display these
       fields, because they describe a different transaction. */
    SAFETX_MISMATCH = 1,
    /* It did not parse. `status` tells you why. */
    SAFETX_MALFORMED = 2,
} SafeTxCheck;

/* Parse `packed`, and prove it against the pair the host wants signed.
   Fills `*out` only on SAFETX_VERIFIED. Stateless on purpose: the firmware
   owns the buffer, and a cached preimage left over from a previous request
   is exactly the stale-display bug this is meant to prevent. */
SafeTxCheck safetx_check(const uint8_t *packed, size_t len,
                         const uint8_t domain[32],
                         const uint8_t hash_struct[32],
                         SafeTxView *out, SafeTxStatus *status);

#endif
