/* bip32.h — BIP-32 private-key derivation, and the Ethereum address of a key.
 *
 * Only what a signing device needs. In particular there is no xprv/xpub
 * serialisation and no Base58: this device never exports an extended key, so
 * the code to format one would be a liability with no caller. (The tests
 * compare against the official vectors' xprv strings by decoding them on the
 * Python side instead — see check-bip32.py.)
 *
 * No BIP-39 either. The root is a device secret generated at first boot and
 * sealed by the keystore, never a mnemonic, so there is no seed phrase to
 * enter and none to leak. The cost is that the key cannot be restored
 * elsewhere, which the confirmation UI has to say out loud rather than imply.
 */
#ifndef EITA_WALLET_BIP32_H
#define EITA_WALLET_BIP32_H
#include <stdint.h>

#define BIP32_KEY_LEN   32
#define BIP32_CHAIN_LEN 32
#define BIP32_MAX_DEPTH 8          /* m/44'/60'/0'/0/0 is 5; 8 is slack */

/* The hardened-child flag: index | BIP32_HARDENED means i >= 2^31. */
#define BIP32_HARDENED 0x80000000u

typedef struct {
    uint8_t key[BIP32_KEY_LEN];      /* the private key, big-endian */
    uint8_t chain[BIP32_CHAIN_LEN];  /* the chain code */
    uint8_t depth;
} Bip32Key;

typedef enum {
    BIP32_OK = 0,
    BIP32_E_SEED_LEN,       /* a seed outside the 16..64 bytes BIP-32 allows */
    BIP32_E_INVALID_KEY,    /* IL >= n, or a child key of zero: derive the next
                               index instead (BIP-32 says so; probability ~2^-127) */
    BIP32_E_DEPTH,          /* a path deeper than BIP32_MAX_DEPTH */
    BIP32_E_PATH,           /* a path string this parser does not accept */
    BIP32_E_PUBKEY,         /* secp256k1 refused to make a public key */
} Bip32Status;

/* m: HMAC-SHA512(key="Bitcoin seed", msg=seed) split into key and chain code. */
Bip32Status bip32_master(Bip32Key *out, const uint8_t *seed, uint32_t seed_len);

/* One CKDpriv step. `index` carries BIP32_HARDENED for a hardened child. */
Bip32Status bip32_child(Bip32Key *out, const Bip32Key *parent, uint32_t index);

/* Walk a path of `n` indices from `root`. */
Bip32Status bip32_derive(Bip32Key *out, const Bip32Key *root,
                         const uint32_t *path, uint32_t n);

/* Parse "m/44'/60'/0'/0/0" (also accepts `h` for hardened) into indices. */
Bip32Status bip32_parse_path(const char *s, uint32_t *path, uint32_t cap, uint32_t *n);

/* The uncompressed public key (65 bytes, 0x04-prefixed) of a private key. */
Bip32Status bip32_pubkey_uncompressed(uint8_t out[65], const uint8_t key[32]);

/* keccak256(pubkey[1..65])[12..32] — the 20-byte Ethereum address. */
Bip32Status bip32_eth_address(uint8_t out[20], const uint8_t key[32]);

#endif
