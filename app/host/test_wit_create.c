/* test_wit_create.c — the creation addresses, against EXTERNAL vectors.
 *
 * A derived address that is wrong by one bit names a different contract, and
 * the device would display a deployment to an address the chain will not use.
 * So neither derivation is tested against this repo's idea of what it should
 * be; both are tested against vectors nobody here produced:
 *
 *   CREATE2  the seven examples published in EIP-1014 itself
 *   CREATE   five real mainnet deployments, each a (sender, nonce) whose
 *            resulting contract address the chain recorded in a receipt
 *
 * The mainnet set is chosen for the RLP integer edges, which is where this
 * derivation actually goes wrong: nonce 0 encodes as the EMPTY STRING (0x80)
 * rather than a zero byte, nonce 218 is the first that needs the 0x81 prefix
 * (being above 0x7f), and nonce 1378 is the first that needs two bytes. A
 * derivation that mishandles any of those passes a naive test and fails here.
 *
 * Built and run by `make -C app/host create`.
 */
#include "wit_create.h"

#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
                   printf("\n"); failures++; } } while (0)

/* ---- hex helpers ------------------------------------------------------- */

static int nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* "0x…" to bytes. Returns the length, or -1. */
static int unhex(const char *s, uint8_t *out, int cap) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    int n = 0;
    while (*s) {
        int h = nib(s[0]), l = nib(s[1]);
        if (h < 0 || l < 0 || n >= cap) return -1;
        out[n++] = (uint8_t)((h << 4) | l);
        s += 2;
    }
    return n;
}

/* A hex address or 32-byte word into a u256 (right-aligned, big-endian). */
static int word_of(const char *hex, u256_t *v) {
    uint8_t b[32] = {0};
    uint8_t raw[32];
    int n = unhex(hex, raw, 32);
    if (n < 0) return 0;
    memcpy(b + (32 - n), raw, (size_t)n);
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = b + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        v->limb[i] = w;
    }
    return 1;
}

static void addr_str(const u256_t *a, char out[43]) {
    uint8_t b[20];
    uint64_t l0 = a->limb[0], l1 = a->limb[1], l2 = a->limb[2] & 0xFFFFFFFFu;
    for (int i = 0; i < 4; i++) b[i]      = (uint8_t)(l2 >> (24 - 8 * i));
    for (int i = 0; i < 8; i++) b[4 + i]  = (uint8_t)(l1 >> (56 - 8 * i));
    for (int i = 0; i < 8; i++) b[12 + i] = (uint8_t)(l0 >> (56 - 8 * i));
    out[0] = '0'; out[1] = 'x';
    for (int i = 0; i < 20; i++) {
        out[2 + 2 * i]     = "0123456789abcdef"[b[i] >> 4];
        out[2 + 2 * i + 1] = "0123456789abcdef"[b[i] & 0xf];
    }
    out[42] = 0;
}

static int same_addr(const u256_t *a, const char *expect) {
    u256_t want;
    if (!word_of(expect, &want)) return 0;
    return a->limb[0] == want.limb[0] && a->limb[1] == want.limb[1] &&
           (a->limb[2] & 0xFFFFFFFFu) == (want.limb[2] & 0xFFFFFFFFu) &&
           a->limb[3] == 0;
}

/* ---- EIP-1014's own examples ------------------------------------------ *
 * Transcribed from EIPS/eip-1014.md "Examples", which is the normative
 * statement of this derivation. All seven, in order, including the empty
 * init_code of example 6 — the case a `len ? ptr : ""` slip would break.  */
static const struct {
    const char *sender, *salt, *initcode, *expect;
} EIP1014[] = {
    { "0x0000000000000000000000000000000000000000",
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      "0x00", "0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38" },
    { "0xdeadbeef00000000000000000000000000000000",
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      "0x00", "0xB928f69Bb1D91Cd65274e3c79d8986362984fDA3" },
    { "0xdeadbeef00000000000000000000000000000000",
      "0x000000000000000000000000feed000000000000000000000000000000000000",
      "0x00", "0xD04116cDd17beBE565EB2422F2497E06cC1C9833" },
    { "0x0000000000000000000000000000000000000000",
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      "0xdeadbeef", "0x70f2b2914A2a4b783FaEFb75f459A580616Fcb5e" },
    { "0x00000000000000000000000000000000deadbeef",
      "0x00000000000000000000000000000000000000000000000000000000cafebabe",
      "0xdeadbeef", "0x60f3f640a8508fC6a86d45DF051962668E1e8AC7" },
    { "0x00000000000000000000000000000000deadbeef",
      "0x00000000000000000000000000000000000000000000000000000000cafebabe",
      "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
      "deadbeefdeadbeefdeadbeef", "0x1d8bfDC5D46DC4f61D6b6115972536eBE6A8854C" },
    { "0x0000000000000000000000000000000000000000",
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      "0x", "0xE33C0C7F7df4809055C3ebA6c09CFe4BaF1BD9e0" },
};

static void t_create2_eip1014(void) {
    for (unsigned i = 0; i < sizeof EIP1014 / sizeof EIP1014[0]; i++) {
        u256_t sender, salt, got;
        uint8_t ic[128];
        int icl = unhex(EIP1014[i].initcode, ic, (int)sizeof ic);
        CHECK(icl >= 0, "example %u: bad init_code hex", i);
        CHECK(word_of(EIP1014[i].sender, &sender) && word_of(EIP1014[i].salt, &salt),
              "example %u: bad hex", i);
        wit_create2_address(&sender, &salt, icl ? ic : NULL, (uint64_t)icl, &got);
        char s[43];
        addr_str(&got, s);
        CHECK(same_addr(&got, EIP1014[i].expect),
              "EIP-1014 example %u: got %s, want %s", i, s, EIP1014[i].expect);
    }
}

/* ---- real mainnet deployments ----------------------------------------- *
 * Each is a transaction with `to == null`, its sender and nonce from the
 * transaction and the resulting address from its RECEIPT — so the expected
 * value is the chain's, not ours. Collected 2026-11-25.                   */
static const struct {
    const char *sender;
    uint64_t    nonce;
    const char *expect;
    const char *provenance;
} MAINNET[] = {
    { "0x1627a8de3db58326fa366a2916525edbb3ef456e", 0ULL, "0xafb019b2fe4425080a0080ae41dd7cd565828d7c",
      "block 26494176, tx 0x553126f9c717ba1d…" },
    { "0xf4e92d705231652dd667343a4b47f0bd0ad56ad8", 220ULL, "0xd82bb550efbae262db603bb6d5ed95645edff059",
      "block 26494157, tx 0x3ce672abf182a530…" },
    { "0xf4e92d705231652dd667343a4b47f0bd0ad56ad8", 219ULL, "0xa05a48879deee77512c588ad1cae3464dcb33cd0",
      "block 26494156, tx 0x0f5a02920a386b8c…" },
    { "0xf4e92d705231652dd667343a4b47f0bd0ad56ad8", 218ULL, "0x453e116e9cff2229215b4cecbdc310c4a5407b77",
      "block 26494154, tx 0x815cb4c5079d5e75…" },
    { "0x9d61df64ad9d952a363c2aadf678f33ba66e2a6f", 1378ULL, "0x0643ef9bf7852530063133873a6daccfc3e2b7bb",
      "block 26494128, tx 0x258833899c6ced8a…" },
};

static void t_create_mainnet(void) {
    for (unsigned i = 0; i < sizeof MAINNET / sizeof MAINNET[0]; i++) {
        u256_t sender, got;
        CHECK(word_of(MAINNET[i].sender, &sender), "bad sender hex");
        wit_create_address(&sender, MAINNET[i].nonce, &got);
        char s[43];
        addr_str(&got, s);
        CHECK(same_addr(&got, MAINNET[i].expect),
              "nonce %llu (%s): got %s, want %s",
              (unsigned long long)MAINNET[i].nonce, MAINNET[i].provenance,
              s, MAINNET[i].expect);
    }
}

/* The RLP integer edges, stated as the boundaries rather than inferred from
 * whichever nonces happened to be on chain. Each pair must differ: if the
 * encoder collapsed 0 and 0x80, or 0x7f and 0x81-0x7f, these would collide. */
static void t_rlp_nonce_boundaries(void) {
    u256_t sender;
    CHECK(word_of("0x1627a8de3db58326fa366a2916525edbb3ef456e", &sender), "hex");
    static const uint64_t edges[] = { 0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000,
                                      0xffffffffULL, 0x100000000ULL, 0xffffffffffffffffULL };
    const unsigned n = sizeof edges / sizeof edges[0];
    u256_t got[sizeof edges / sizeof edges[0]];
    for (unsigned i = 0; i < n; i++) wit_create_address(&sender, edges[i], &got[i]);
    for (unsigned i = 0; i < n; i++)
        for (unsigned j = i + 1; j < n; j++)
            CHECK(!(got[i].limb[0] == got[j].limb[0] && got[i].limb[1] == got[j].limb[1] &&
                    got[i].limb[2] == got[j].limb[2]),
                  "nonce %llu and %llu derive the same address — the RLP integer "
                  "encoding is collapsing cases",
                  (unsigned long long)edges[i], (unsigned long long)edges[j]);
}

/* An address is the LOW 160 BITS of a word, and a word the device is handed
 * need not have clean high bits — the EVM only guarantees that where a handler
 * masks, and a raw stack slot does not. Both derivations must agree with the
 * clean case, or a caller passing an unmasked word derives a different
 * contract. (Mutation testing found this untested: every other vector here has
 * a 20-byte sender that is already clean.) */
static void t_dirty_high_bits(void) {
    u256_t clean, dirty, salt, a1, a2;
    CHECK(word_of("0xf4e92d705231652dd667343a4b47f0bd0ad56ad8", &clean), "hex");
    CHECK(word_of("0x0000000000000000000000000000000000000000000000000000000000000000", &salt), "hex");
    dirty = clean;
    dirty.limb[2] |= 0xdeadbeef00000000ULL;   /* above bit 159 */
    dirty.limb[3]  = 0xcafebabecafebabeULL;

    wit_create_address(&clean, 218, &a1);
    wit_create_address(&dirty, 218, &a2);
    CHECK(same_addr(&a2, "0x453e116e9cff2229215b4cecbdc310c4a5407b77"),
          "CREATE ignores bits above 159");
    CHECK(a1.limb[0] == a2.limb[0] && a1.limb[1] == a2.limb[1] && a1.limb[2] == a2.limb[2],
          "CREATE: a dirty sender word derives a different address");

    uint8_t ic[4] = { 0xde, 0xad, 0xbe, 0xef };
    wit_create2_address(&clean, &salt, ic, sizeof ic, &a1);
    wit_create2_address(&dirty, &salt, ic, sizeof ic, &a2);
    CHECK(a1.limb[0] == a2.limb[0] && a1.limb[1] == a2.limb[1] && a1.limb[2] == a2.limb[2],
          "CREATE2: a dirty sender word derives a different address");

    /* and the derived address itself must have clean high bits */
    CHECK(a1.limb[3] == 0 && (a1.limb[2] >> 32) == 0,
          "a derived address must be 160 bits wide");
}

/* The description itself: derived, and honest about what it does not know. */
static void t_describe(void) {
    u256_t deployer, salt, value;
    CHECK(word_of("0xf4e92d705231652dd667343a4b47f0bd0ad56ad8", &deployer), "hex");
    CHECK(word_of("0x00000000000000000000000000000000000000000000000000000000cafebabe", &salt), "hex");
    CHECK(word_of("0x0de0b6b3a7640000", &value), "hex");
    uint8_t ic[4] = { 0xde, 0xad, 0xbe, 0xef };

    WitDeployment d;
    CHECK(wit_describe_deployment(&d, WIT_CREATE, &deployer, 218, NULL, &value,
                                  ic, sizeof ic) == WIT_OK, "CREATE described");
    CHECK(same_addr(&d.address, "0x453e116e9cff2229215b4cecbdc310c4a5407b77"),
          "the description's address is the derived one");
    CHECK(d.initcode_len == 4 && d.nonce == 218, "fields carried");
    CHECK(d.constructor_evaluated == 0,
          "constructor_evaluated must be 0 — nothing here runs the initcode");

    u256_t s2 = salt;
    CHECK(wit_describe_deployment(&d, WIT_CREATE2, &deployer, 0, &s2, &value,
                                  ic, sizeof ic) == WIT_OK, "CREATE2 described");
    CHECK(d.constructor_evaluated == 0, "…for CREATE2 too");

    /* the initcode hash is keccak256 of the bytes, which EIP-1014 example 3
     * pins indirectly: deriving with that hash must give its published result */
    u256_t zero_sender, zero_salt, got;
    CHECK(word_of("0x0000000000000000000000000000000000000000", &zero_sender), "hex");
    CHECK(word_of("0x0000000000000000000000000000000000000000000000000000000000000000", &zero_salt), "hex");
    wit_create2_address(&zero_sender, &zero_salt, ic, sizeof ic, &got);
    CHECK(same_addr(&got, "0x70f2b2914A2a4b783FaEFb75f459A580616Fcb5e"),
          "the described initcode hashes as EIP-1014 example 3");

    /* an unknown kind is refused rather than guessed */
    CHECK(wit_describe_deployment(&d, 0, &deployer, 0, NULL, &value, ic, 4) != WIT_OK,
          "a non-creation kind must be refused");
}

int main(void) {
    printf("wit_create: CREATE and CREATE2 addresses\n");
    t_create2_eip1014();
    t_create_mainnet();
    t_rlp_nonce_boundaries();
    t_dirty_high_bits();
    t_describe();
    if (failures) { printf("\n%d FAILURE(S)\n", failures); return 1; }
    printf("EIP-1014 examples: %zu/%zu\n",
           sizeof EIP1014 / sizeof EIP1014[0], sizeof EIP1014 / sizeof EIP1014[0]);
    printf("real mainnet deployments: %zu/%zu  (nonces 0, 218, 219, 220, 1378)\n",
           sizeof MAINNET / sizeof MAINNET[0], sizeof MAINNET / sizeof MAINNET[0]);
    printf("wit_create: all checks pass\n");
    return 0;
}
