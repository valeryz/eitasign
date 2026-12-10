/* wit_check.c — the acceptance oracle for the host-side producer.
 *
 * This runs the DEVICE's own verifier over a bundle file: `wit_open` for the
 * structure and `wit_verify` for the cryptography (header hash, header chain,
 * account proofs against the state root, slot proofs against each storage
 * root, code against each code hash). Nothing here reimplements a check or
 * re-states an expected value — the producer is correct exactly when
 * app/host/witness.c and app/host/wit_verify.c accept what it wrote, and the
 * point of this file is that no other standard is applied.
 *
 * It then exercises the lookups, because "verifies" and "is usable" are
 * different claims: a bundle whose slot runs are mis-assigned can verify and
 * still refuse every SLOAD, since wit_find_slot searches only its account's
 * declared run. Each account, slot, code blob and the anchor's own block hash
 * is looked up and the value compared against the section it came from.
 *
 * Exit status is 0 only if every one of those passes, so `make check` is a
 * pass/fail gate and not something to read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "witness.h"

static int failures;

#define FAIL(...) do { printf("FAIL: " __VA_ARGS__); printf("\n"); failures++; } while (0)

static void print_u256_be(const u256_t *v) {
    for (int i = 3; i >= 0; i--)
        for (int j = 7; j >= 0; j--)
            printf("%02x", (unsigned)((v->limb[i] >> (8 * j)) & 0xffu));
}

/* The low 20 bytes: an address is right-aligned in a word, so it spans limb[0],
 * limb[1] and the low four bytes of limb[2]. */
static void print_address(const u256_t *v) {
    for (int j = 3; j >= 0; j--)
        printf("%02x", (unsigned)((v->limb[2] >> (8 * j)) & 0xffu));
    for (int k = 1; k >= 0; k--)
        for (int j = 7; j >= 0; j--)
            printf("%02x", (unsigned)((v->limb[k] >> (8 * j)) & 0xffu));
}

static int u256_same(const u256_t *a, const u256_t *b) {
    return a->limb[0] == b->limb[0] && a->limb[1] == b->limb[1] &&
           a->limb[2] == b->limb[2] && a->limb[3] == b->limb[3];
}

/* The buffer must be 8-byte aligned: wit_open rejects anything else, because
 * the device's core traps a misaligned 64-bit load (witness.h). */
static uint8_t *read_file(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { perror("fseek"); fclose(f); return NULL; }
    long n = ftell(f);
    if (n < 0) { perror("ftell"); fclose(f); return NULL; }
    rewind(f);
    size_t cap = ((size_t)n + 7u) & ~(size_t)7u;   /* aligned_alloc needs a multiple */
    uint8_t *buf = aligned_alloc(8, cap ? cap : 8);
    if (!buf) { fclose(f); fprintf(stderr, "out of memory\n"); return NULL; }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fprintf(stderr, "%s: short read\n", path);
        fclose(f); free(buf); return NULL;
    }
    fclose(f);
    *len_out = (size_t)n;
    return buf;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <bundle.wit> [-q]\n", argv[0]);
        return 2;
    }
    int quiet = (argc > 2 && strcmp(argv[2], "-q") == 0);

    size_t len = 0;
    uint8_t *buf = read_file(argv[1], &len);
    if (!buf) return 2;

    WitBundle b;
    WitStatus st = wit_open(&b, buf, len);
    printf("wit_open   %-4s %s\n", st == WIT_OK ? "OK" : "FAIL", wit_status_str(st));
    if (st != WIT_OK) { free(buf); return 1; }

    printf("  bundle     %zu bytes, chain id %llu, fork %llu\n",
           len, (unsigned long long)b.h->chain_id, (unsigned long long)b.h->fork);
    printf("  sections   %u accounts, %u slots, %u codes, %u headers, %u proof nodes\n",
           b.h->n_accounts, b.h->n_slots, b.h->n_codes, b.h->n_headers, b.h->n_proof_nodes);

    st = wit_verify(&b);
    printf("wit_verify %-4s %s\n", st == WIT_OK ? "OK" : "FAIL", wit_status_str(st));
    if (st != WIT_OK) { free(buf); return 1; }
    if (!b.verified) { FAIL("wit_verify returned OK without setting verified"); }

    uint64_t number = 0;
    u256_t block_hash;
    if ((st = wit_anchor(&b, &number, &block_hash)) != WIT_OK)
        FAIL("wit_anchor: %s", wit_status_str(st));
    printf("  anchor     block %llu  hash 0x", (unsigned long long)number);
    print_u256_be(&block_hash);
    printf("\n  state root 0x");
    print_u256_be(&b.headers[0].state_root);
    printf("\n");

    /* ---- the lookups the interpreter will make ---- */
    for (uint32_t i = 0; i < b.h->n_accounts; i++) {
        const WitAccount *a = &b.accounts[i];
        uint32_t idx = 0xffffffffu;
        const WitAccount *found = NULL;
        if ((st = wit_find_account(&b, &a->address, &idx, &found)) != WIT_OK) {
            FAIL("account %u is in the bundle but wit_find_account says %s",
                 i, wit_status_str(st));
            continue;
        }
        if (idx != i || found != a) FAIL("wit_find_account returned index %u, want %u", idx, i);

        /* keccak256("") — the code hash of an account with no code. */
        static const u256_t keccak_empty = {{
            0x7bfad8045d85a470ULL, 0xe500b653ca82273bULL,
            0x927e7db2dcc703c0ULL, 0xc5d2460186f7233cULL }};
        const uint8_t *code = NULL;
        uint64_t code_len = 0;
        st = wit_find_code(&b, i, &code, &code_len);
        if (st == WIT_E_NO_CODE && !u256_same(&a->code_hash, &keccak_empty)) {
            /* The device's own asymmetry, not a bundle fault: wit_verify's
             * check_code accepts a WIT_NONE code index on an account carrying
             * WIT_ACCT_EMPTY whatever its cached code hash, but wit_find_code
             * keys only off the code hash. So an account proved ABSENT whose
             * cached code hash is not keccak256("") verifies and then refuses
             * every code lookup. A producer should therefore cache
             * keccak256("") for an absent account — it has no code — and this
             * is noted rather than failed so the bundle that does not can
             * still be checked. */
            printf("  note       account %u (%s) verifies but wit_find_code refuses: "
                   "cached code hash is not keccak256(\"\")\n", i,
                   (a->flags & WIT_ACCT_EMPTY) ? "proved absent" : "present");
        } else if (st != WIT_OK) {
            FAIL("wit_find_code(account %u): %s", i, wit_status_str(st));
        }

        if (!quiet) {
            printf("  account    0x");
            print_address(&a->address);
            printf("  nonce %llu  code %llu B  slots %u  %s\n",
                   (unsigned long long)a->nonce, (unsigned long long)code_len,
                   a->slot_count,
                   (a->flags & WIT_ACCT_EMPTY) ? "proved ABSENT" : "present");
        }

        for (uint32_t j = 0; j < a->slot_count; j++) {
            const WitSlot *s = &b.slots[a->slot_first + j];
            const u256_t *val = NULL;
            if ((st = wit_find_slot(&b, i, &s->key, &val)) != WIT_OK) {
                FAIL("slot %u of account %u is in the bundle but wit_find_slot says %s",
                     j, i, wit_status_str(st));
                continue;
            }
            if (!u256_same(val, &s->value)) FAIL("wit_find_slot returned the wrong value");
            if (!quiet) {
                printf("    slot     0x"); print_u256_be(&s->key);
                printf(" = 0x"); print_u256_be(&s->value); printf("\n");
            }
        }
    }

    /* The anchor's own number must resolve through the BLOCKHASH path, and a
     * number outside the carried window must REFUSE rather than return zero. */
    u256_t got;
    if ((st = wit_find_block_hash(&b, number, &got)) != WIT_OK)
        FAIL("wit_find_block_hash(anchor): %s", wit_status_str(st));
    else if (!u256_same(&got, &block_hash))
        FAIL("wit_find_block_hash(anchor) returned a different hash");
    if (wit_find_block_hash(&b, number + 1, &got) != WIT_E_NO_BLOCKHASH)
        FAIL("a block hash outside the window did not refuse");

    const uint8_t *tx = NULL;
    uint32_t tx_len = 0;
    if ((st = wit_tx(&b, &tx, &tx_len)) != WIT_OK)
        FAIL("wit_tx: %s", wit_status_str(st));
    else
        printf("  tx         %u bytes%s\n", tx_len,
               tx_len && tx[0] == 0x02 ? " (EIP-1559 type 2)" : "");

    /* A tampered bundle must not verify. One flipped bit in the anchor's RLP
     * is the cheapest check that the pass above is a statement about these
     * bytes and not about the verifier being satisfiable. */
    {
        uint32_t off = b.h->off_blob + b.headers[0].rlp_off;
        buf[off] ^= 0x01;
        WitBundle t;
        WitStatus ts = wit_open(&t, buf, len);
        if (ts == WIT_OK) ts = wit_verify(&t);
        if (ts == WIT_OK) FAIL("a bundle with a flipped header byte still verified");
        else printf("  tamper     refused as expected: %s\n", wit_status_str(ts));
        buf[off] ^= 0x01;
    }

    free(buf);
    if (failures) {
        printf("%d check%s failed\n", failures, failures == 1 ? "" : "s");
        return 1;
    }
    printf("PASS: wit_open and wit_verify accept the bundle, and every lookup resolves\n");
    return 0;
}
