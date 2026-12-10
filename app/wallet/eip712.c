/* eip712.c — typed-data hashing, derived from the fields that are displayed. */
#include "eip712.h"
#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* Filled on first use rather than written out as literals: a hand-copied
   32-byte constant is unverifiable by eye, and computing it from the type
   string keeps the string — which is what the standard actually specifies —
   as the thing in the source. */
static uint8_t g_domain_safe_th[32];
static uint8_t g_safe_tx_th[32];
static int g_ready;

static const char DOMAIN_TYPE[] =
    "EIP712Domain(uint256 chainId,address verifyingContract)";
static const char SAFE_TX_TYPE[] =
    "SafeTx(address to,uint256 value,bytes data,uint8 operation,"
    "uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,"
    "address refundReceiver,uint256 nonce)";

static void ensure(void) {
    if (g_ready) return;
    eita_keccak256((const uint8_t *)DOMAIN_TYPE, sizeof DOMAIN_TYPE - 1,
                   g_domain_safe_th);
    eita_keccak256((const uint8_t *)SAFE_TX_TYPE, sizeof SAFE_TX_TYPE - 1,
                   g_safe_tx_th);
    g_ready = 1;
}


/* Not `strlen`: the engine's freestanding <string.h> for this target supplies
   memcpy and memset but not strlen, and the host build hid that because
   macOS's header has it. Four lines here beats widening the shim for one
   call. */
static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

void eip712_type_hash(uint8_t out[32], const char *encoded_type) {
    eita_keccak256((const uint8_t *)encoded_type, cstr_len(encoded_type), out);
}

void eip712_hash_struct(uint8_t out[32], const uint8_t type_hash[32],
                        const uint8_t *encoded_data, size_t len) {
    /* keccak(typeHash ‖ encodeData). Hashed in one pass over a caller-sized
       buffer would need an allocator; instead the two parts go through a
       small staging buffer sized for the largest struct here. */
    static uint8_t buf[32 + 32 * 16];
    if (len > sizeof buf - 32) {
        memset(out, 0, 32);
        return;
    }
    memcpy(buf, type_hash, 32);
    memcpy(buf + 32, encoded_data, len);
    eita_keccak256(buf, 32 + len, out);
}

/* A 20-byte address as a left-padded 32-byte word. */
static void word_addr(uint8_t out[32], const uint8_t addr[20]) {
    memset(out, 0, 12);
    memcpy(out + 12, addr, 20);
}

static void word_u64(uint8_t out[32], uint64_t v) {
    memset(out, 0, 32);
    for (int i = 0; i < 8; i++) out[31 - i] = (uint8_t)(v >> (8 * i));
}

void eip712_domain_safe(uint8_t out[32], uint64_t chain_id,
                        const uint8_t verifying[20]) {
    ensure();
    uint8_t data[64];
    word_u64(data, chain_id);
    word_addr(data + 32, verifying);
    eip712_hash_struct(out, g_domain_safe_th, data, sizeof data);
}

void eip712_hash_safe_tx(uint8_t out[32], const Eip712SafeTx *t) {
    ensure();
    uint8_t data[32 * 10];
    uint8_t *p = data;

    word_addr(p, t->to);                       p += 32;
    memcpy(p, t->value, 32);                   p += 32;
    /* `bytes` is dynamic: EIP-712 encodes it as the keccak of its contents,
       so the device hashes the call data it was given rather than embedding
       it. An empty `data` hashes to keccak("") — not to zero. */
    eita_keccak256(t->data, t->data_len, p);   p += 32;
    word_u64(p, t->operation);                 p += 32;
    memcpy(p, t->safe_tx_gas, 32);             p += 32;
    memcpy(p, t->base_gas, 32);                p += 32;
    memcpy(p, t->gas_price, 32);               p += 32;
    word_addr(p, t->gas_token);                p += 32;
    word_addr(p, t->refund_receiver);          p += 32;
    memcpy(p, t->nonce, 32);                   p += 32;

    eip712_hash_struct(out, g_safe_tx_th, data, sizeof data);
}

void eip712_signing_hash(uint8_t out[32], const uint8_t domain[32],
                         const uint8_t hash_struct[32]) {
    uint8_t buf[2 + 32 + 32];
    buf[0] = 0x19;
    buf[1] = 0x01;
    memcpy(buf + 2, domain, 32);
    memcpy(buf + 34, hash_struct, 32);
    eita_keccak256(buf, sizeof buf, out);
}

/* The type hashes, for comparison against a streamed definition. */
const uint8_t *eip712_domain_safe_typehash(void) { ensure(); return g_domain_safe_th; }
const uint8_t *eip712_safe_tx_typehash(void) { ensure(); return g_safe_tx_th; }
