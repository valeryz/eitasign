/* wallet.c — derive-use-wipe, so no private key crosses the FFI boundary. */
#include "wallet.h"
#include "bip32.h"
#include "sign.h"
#include <string.h>

/* `memset` on a buffer that is dead afterwards is exactly what a compiler is
   allowed to delete. These keys are dead afterwards, which is the point, so
   the write has to be made observable. A volatile pointer is the portable way
   to say "this store happens"; `memset_s` is not available freestanding and
   `explicit_bzero` is not portable to this target. */
static void wipe(void *p, uint32_t n) {
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (n--) *q++ = 0;
}

/* Derive the key at `path`, hand it to `fn`, then wipe it whatever happened.
   One place owns the lifetime, so neither caller can forget. */
static WalletStatus with_key(const uint8_t *seed, uint32_t seed_len,
                             const uint32_t *path, uint32_t path_len,
                             WalletStatus (*fn)(const uint8_t key[32], void *ctx),
                             void *ctx) {
    if (path_len > WALLET_MAX_PATH) return WALLET_E_PATH;

    Bip32Key root, leaf;
    WalletStatus st;

    Bip32Status bs = bip32_master(&root, seed, seed_len);
    if (bs != BIP32_OK) {
        wipe(&root, sizeof root);
        return (bs == BIP32_E_SEED_LEN) ? WALLET_E_SEED : WALLET_E_DERIVE;
    }

    bs = bip32_derive(&leaf, &root, path, path_len);
    wipe(&root, sizeof root);
    if (bs != BIP32_OK) {
        wipe(&leaf, sizeof leaf);
        return (bs == BIP32_E_DEPTH) ? WALLET_E_PATH : WALLET_E_DERIVE;
    }

    st = fn(leaf.key, ctx);
    wipe(&leaf, sizeof leaf);
    return st;
}

static WalletStatus do_address(const uint8_t key[32], void *ctx) {
    return (bip32_eth_address((uint8_t *)ctx, key) == BIP32_OK)
             ? WALLET_OK : WALLET_E_DERIVE;
}

WalletStatus wallet_address(uint8_t out[20],
                            const uint8_t *seed, uint32_t seed_len,
                            const uint32_t *path, uint32_t path_len) {
    memset(out, 0, 20);
    return with_key(seed, seed_len, path, path_len, do_address, out);
}

static WalletStatus do_pubkey(const uint8_t key[32], void *ctx) {
    return (bip32_pubkey_uncompressed((uint8_t *)ctx, key) == BIP32_OK)
             ? WALLET_OK : WALLET_E_DERIVE;
}

WalletStatus wallet_pubkey(uint8_t out[65],
                           const uint8_t *seed, uint32_t seed_len,
                           const uint32_t *path, uint32_t path_len) {
    memset(out, 0, 65);
    return with_key(seed, seed_len, path, path_len, do_pubkey, out);
}

WalletStatus wallet_pubkey_chain(uint8_t out_pub[65], uint8_t out_chain[32],
                                 const uint8_t *seed, uint32_t seed_len,
                                 const uint32_t *path, uint32_t path_len) {
    memset(out_pub, 0, 65);
    memset(out_chain, 0, 32);
    if (path_len > WALLET_MAX_PATH) return WALLET_E_PATH;

    /* Not through `with_key`: that hands over the private key alone, and the
       chain code lives beside it in the derived node. The wipe discipline is
       the same — the node is cleared on every path out. */
    Bip32Key root, leaf;
    WalletStatus st = WALLET_OK;

    if (bip32_master(&root, seed, seed_len) != BIP32_OK) {
        wipe(&root, sizeof root);
        return WALLET_E_SEED;
    }
    if (bip32_derive(&leaf, &root, path, path_len) != BIP32_OK) {
        st = WALLET_E_DERIVE;
    } else if (bip32_pubkey_uncompressed(out_pub, leaf.key) != BIP32_OK) {
        st = WALLET_E_DERIVE;
    } else {
        memcpy(out_chain, leaf.chain, 32);
    }

    wipe(&root, sizeof root);
    wipe(&leaf, sizeof leaf);
    if (st != WALLET_OK) {
        memset(out_pub, 0, 65);
        memset(out_chain, 0, 32);
    }
    return st;
}

struct SignCtx {
    const uint8_t *hash;
    EthSig sig;
};

static WalletStatus do_sign(const uint8_t key[32], void *ctx) {
    struct SignCtx *s = (struct SignCtx *)ctx;
    return (eth_sign_hash(&s->sig, s->hash, key) == SIGN_OK) ? WALLET_OK : WALLET_E_SIGN;
}

WalletStatus wallet_sign(uint8_t out_r[32], uint8_t out_s[32], uint8_t *out_recid,
                         const uint8_t *seed, uint32_t seed_len,
                         const uint32_t *path, uint32_t path_len,
                         const uint8_t hash[32]) {
    struct SignCtx c;
    memset(&c, 0, sizeof c);
    c.hash = hash;

    /* Zero the outputs first. A caller that ignores the status and uses the
       buffers anyway then signs nothing, rather than signing with whatever was
       on its stack. */
    memset(out_r, 0, 32);
    memset(out_s, 0, 32);
    *out_recid = 0;

    WalletStatus st = with_key(seed, seed_len, path, path_len, do_sign, &c);
    if (st == WALLET_OK) {
        memcpy(out_r, c.sig.r, 32);
        memcpy(out_s, c.sig.s, 32);
        *out_recid = c.sig.recid;
    }
    wipe(&c, sizeof c);
    return st;
}
