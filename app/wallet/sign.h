/* sign.h — ECDSA over secp256k1, for Ethereum transactions and messages.
 *
 * Deliberately small: this produces (r, s, recovery id) from a 32-byte hash
 * and a private key, and nothing else. It does not build the hash and it does
 * not assemble the signed transaction — app/host/wit_tx.c already owns both
 * (`wit_tx_sighash`, `wit_tx_signed`), and a second encoder here would be the
 * parallel copy CONTRIBUTING rule 4 is about.
 *
 * The nonce is RFC 6979 deterministic, which is libsecp256k1's default. That
 * matters for more than reproducibility: this device has no persistent entropy
 * pool it can be sure of across a reset, and a repeated random nonce leaks the
 * private key outright. Deterministic nonces make that failure unreachable.
 */
#ifndef EITA_WALLET_SIGN_H
#define EITA_WALLET_SIGN_H
#include <stdint.h>

typedef struct {
    uint8_t r[32];
    uint8_t s[32];
    uint8_t recid;      /* 0 or 1 in practice: the y-parity of the point */
} EthSig;

typedef enum {
    SIGN_OK = 0,
    SIGN_E_KEY,         /* not a valid secp256k1 private key */
    SIGN_E_FAILED,      /* libsecp256k1 refused to sign */
    SIGN_E_CONTEXT,     /* no signing context */
} SignStatus;

/* Sign `hash` (already keccak256'd) under `key`. `s` is always the canonical
   low value — libsecp256k1 normalises, and Ethereum rejects high-s since
   EIP-2, so a high-s signature would simply be invalid on chain. */
SignStatus eth_sign_hash(EthSig *out, const uint8_t hash[32], const uint8_t key[32]);

/* Legacy (pre-typed) transactions: v = recid + CHAIN_ID * 2 + 35 (EIP-155).
 *
 * ONLY for legacy transactions. EIP-2718 typed transactions — which is what
 * anything current signs — put the bare y-parity in the signature instead, so
 * for those pass `recid` straight to `wit_tx_signed` and do not call this. */
uint64_t eth_v_eip155(uint8_t recid, uint64_t chain_id);

#endif
