/* sign.c — recoverable ECDSA signatures over secp256k1. */
#include "sign.h"
#include <string.h>
#include "secp256k1.h"
#include "secp256k1_recovery.h"

/* The signing context. Signing needs SECP256K1_CONTEXT_SIGN's precomputed
   generator table, so this is not the same context bip32.c uses for public
   keys. Created once on first use. */
static secp256k1_context *sctx(void) {
    static secp256k1_context *c = 0;
    if (!c) c = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
    return c;
}

SignStatus eth_sign_hash(EthSig *out, const uint8_t hash[32], const uint8_t key[32]) {
    secp256k1_context *c = sctx();
    if (!c) return SIGN_E_CONTEXT;
    if (!secp256k1_ec_seckey_verify(c, key)) return SIGN_E_KEY;

    secp256k1_ecdsa_recoverable_signature sig;
    /* NULL nonce function => secp256k1_nonce_function_rfc6979, and NULL extra
       data. Passing anything else here would be a liability, not a feature. */
    if (!secp256k1_ecdsa_sign_recoverable(c, &sig, hash, key, NULL, NULL))
        return SIGN_E_FAILED;

    uint8_t compact[64];
    int recid = -1;
    if (!secp256k1_ecdsa_recoverable_signature_serialize_compact(c, compact, &recid, &sig))
        return SIGN_E_FAILED;

    memcpy(out->r, compact, 32);
    memcpy(out->s, compact + 32, 32);
    out->recid = (uint8_t)recid;
    memset(compact, 0, sizeof compact);
    memset(&sig, 0, sizeof sig);
    return SIGN_OK;
}

uint64_t eth_v_eip155(uint8_t recid, uint64_t chain_id) {
    return (uint64_t)recid + chain_id * 2 + 35;
}
