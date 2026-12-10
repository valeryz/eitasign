/* test_safetx.c -- the preimage check, against hashes a real Safe produced.
 *
 * The vectors in safetx_vectors.h are not a second implementation's opinion:
 * they come from `getTransactionHash` on a deployed v1.3.0 Safe, which is
 * the contract that will accept or reject a signature over them. See
 * gen-safetx-vectors.py.
 *
 * The property this file exists for is the last one: no corruption of the
 * packed preimage can both parse AND still match the pair it was made for.
 * That is what makes it safe to display fields a host never sent.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "safetx.h"
#include "safetx_vectors.h"

static int failures;

static void fail(const char *what, const char *detail) {
    printf("FAIL %s: %s\n", what, detail);
    failures++;
}

static void hex_bytes(const char *hex, uint8_t *out, size_t n) {
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    for (size_t i = 0; i < n; i++) {
        char b[3] = { hex[2 * i], hex[2 * i + 1], 0 };
        out[i] = (uint8_t)strtoul(b, NULL, 16);
    }
}

static void show(const char *label, const uint8_t *b, size_t n) {
    printf("  %s ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

/* Build the packed wire form, so the parser is exercised by the same vectors
   that check the hashing rather than by a separate made-up input. */
static size_t pack(const SafeTxVector *v, const uint8_t safe[20],
                   uint8_t *buf) {
    uint8_t *p = buf;
    *p++ = SAFETX_MAGIC_0; *p++ = SAFETX_MAGIC_1;
    *p++ = SAFETX_MAGIC_2; *p++ = SAFETX_MAGIC_3;
    *p++ = SAFETX_VERSION;
    for (int i = 7; i >= 0; i--) *p++ = (uint8_t)(SAFETX_VEC_CHAIN_ID >> (8 * i));
    memcpy(p, safe, 20);                  p += 20;
    memcpy(p, v->to, 20);                 p += 20;
    memcpy(p, v->value, 32);              p += 32;
    *p++ = v->operation;
    memcpy(p, v->safe_tx_gas, 32);        p += 32;
    memcpy(p, v->base_gas, 32);           p += 32;
    memcpy(p, v->gas_price, 32);          p += 32;
    memcpy(p, v->gas_token, 20);          p += 20;
    memcpy(p, v->refund_receiver, 20);    p += 20;
    memcpy(p, v->nonce, 32);              p += 32;
    *p++ = (uint8_t)(v->data_len >> 24); *p++ = (uint8_t)(v->data_len >> 16);
    *p++ = (uint8_t)(v->data_len >> 8);  *p++ = (uint8_t)(v->data_len);
    if (v->data_len) memcpy(p, v->data, v->data_len);
    p += v->data_len;
    return (size_t)(p - buf);
}

int main(void) {
    uint8_t safe[20];
    hex_bytes(SAFETX_VEC_SAFE_ADDR, safe, 20);

    /* The domain the contract reports, from the chain id and its own
       address. Wrong here and every vector below would be wrong together,
       which is why it is checked on its own first. */
    uint8_t domain[32];
    eip712_domain_safe(domain, SAFETX_VEC_CHAIN_ID, safe);
    if (memcmp(domain, safetx_vec_domain, 32) != 0) {
        fail("domainSeparator", "does not match the Safe's own");
        show("want", safetx_vec_domain, 32);
        show("got ", domain, 32);
    }

    static uint8_t buf[SAFETX_HEADER_LEN + SAFETX_MAX_DATA];
    static uint8_t mut[SAFETX_HEADER_LEN + SAFETX_MAX_DATA];

    for (size_t i = 0; i < SAFETX_VECTOR_COUNT; i++) {
        const SafeTxVector *v = &safetx_vectors[i];
        size_t len = pack(v, safe, buf);

        SafeTxPreimage p;
        SafeTxStatus st = safetx_parse(buf, len, &p);
        if (st != SAFETX_OK) {
            printf("FAIL %s: parse status %d\n", v->name, (int)st);
            failures++;
            continue;
        }

        uint8_t h[32];
        safetx_hash(&p, h);
        if (memcmp(h, v->expected, 32) != 0) {
            fail(v->name, "safeTxHash differs from the Safe's");
            show("want", v->expected, 32);
            show("got ", h, 32);
            continue;
        }

        /* The two halves the host actually sends. */
        uint8_t hs[32];
        Eip712SafeTx t;
        safetx_fields(&p, &t);
        eip712_hash_safe_tx(hs, &t);

        if (!safetx_matches(&p, domain, hs))
            fail(v->name, "does not match its own hashes");

        /* A different Safe, same fields: must NOT match. This is the half a
           struct-hash-only check would miss. */
        uint8_t other_safe[20], other_domain[32];
        memcpy(other_safe, safe, 20);
        other_safe[19] ^= 1;
        eip712_domain_safe(other_domain, SAFETX_VEC_CHAIN_ID, other_safe);
        if (safetx_matches(&p, other_domain, hs))
            fail(v->name, "matched a different verifyingContract");

        /* Same Safe, different chain. */
        uint8_t other_chain[32];
        eip712_domain_safe(other_chain, SAFETX_VEC_CHAIN_ID + 1, safe);
        if (safetx_matches(&p, other_chain, hs))
            fail(v->name, "matched a different chain id");

        uint8_t bad_hs[32];
        memcpy(bad_hs, hs, 32);
        bad_hs[31] ^= 1;
        if (safetx_matches(&p, domain, bad_hs))
            fail(v->name, "matched an altered struct hash");

        printf("ok   %-20s %u bytes of calldata\n", v->name, v->data_len);
    }

    /* Malformed inputs. Each is refused for its own reason, so a parser that
       happens to refuse everything would not pass this. */
    {
        const SafeTxVector *v = &safetx_vectors[0];
        size_t len = pack(v, safe, buf);
        SafeTxPreimage p;

        memcpy(mut, buf, len); mut[0] ^= 0xFF;
        if (safetx_parse(mut, len, &p) != SAFETX_E_MAGIC)
            fail("malformed", "bad magic not reported as such");

        memcpy(mut, buf, len); mut[4] = SAFETX_VERSION + 1;
        if (safetx_parse(mut, len, &p) != SAFETX_E_VERSION)
            fail("malformed", "unknown version not reported as such");

        if (safetx_parse(buf, SAFETX_HEADER_LEN - 1, &p) != SAFETX_E_SHORT)
            fail("malformed", "truncated header not reported as short");

        memcpy(mut, buf, len);
        if (safetx_parse(mut, len + 1, &p) != SAFETX_E_TRAILING)
            fail("malformed", "trailing byte not refused");

        /* data_len larger than the cap. */
        memcpy(mut, buf, len);
        mut[SAFETX_HEADER_LEN - 4] = 0xFF;
        if (safetx_parse(mut, len, &p) != SAFETX_E_TOO_BIG)
            fail("malformed", "oversized data_len not refused");

        printf("ok   malformed          five refusals, each for its own reason\n");
    }

    /* The property. Flip every bit of a packed preimage; whatever parses must
       no longer match the hashes the original was built for. A corruption
       that parsed AND still matched would mean the device could display one
       transaction while signing another -- which is the entire thing this
       file is here to rule out. */
    {
        const SafeTxVector *v = &safetx_vectors[2];   /* all fields distinct */
        size_t len = pack(v, safe, buf);
        SafeTxPreimage p0;
        if (safetx_parse(buf, len, &p0) != SAFETX_OK) {
            fail("mutation", "the unmutated vector did not parse");
        } else {
            uint8_t hs0[32];
            Eip712SafeTx t0;
            safetx_fields(&p0, &t0);
            eip712_hash_safe_tx(hs0, &t0);

            unsigned long parsed = 0, refused = 0;
            for (size_t byte = 0; byte < len; byte++) {
                for (int bit = 0; bit < 8; bit++) {
                    memcpy(mut, buf, len);
                    mut[byte] ^= (uint8_t)(1 << bit);
                    SafeTxPreimage p;
                    if (safetx_parse(mut, len, &p) != SAFETX_OK) {
                        refused++;
                        continue;
                    }
                    parsed++;
                    if (safetx_matches(&p, domain, hs0)) {
                        char d[96];
                        snprintf(d, sizeof d,
                                 "bit %d of byte %zu parsed and still matched",
                                 bit, byte);
                        fail("mutation", d);
                        byte = len;   /* one report is enough */
                        break;
                    }
                }
            }
            printf("ok   mutation            %lu flips parsed, %lu refused, "
                   "none matched\n", parsed, refused);
        }
    }

    /* safetx_check: the firmware's entry point, and the one place where a
       wrong answer becomes a wrong screen. The three outcomes are checked
       separately -- a function that returned MISMATCH for everything would
       be safe and useless, and one that returned VERIFIED for everything
       would be the bug. */
    {
        const SafeTxVector *v = &safetx_vectors[1];   /* erc20_transfer */
        size_t len = pack(v, safe, buf);
        SafeTxPreimage p;
        uint8_t hs[32];
        Eip712SafeTx t;
        safetx_parse(buf, len, &p);
        safetx_fields(&p, &t);
        eip712_hash_safe_tx(hs, &t);

        SafeTxView view;
        SafeTxStatus st;
        if (safetx_check(buf, len, domain, hs, &view, &st) != SAFETX_VERIFIED) {
            fail("safetx_check", "refused a preimage of the hashes it was given");
        } else {
            if (memcmp(view.to, v->to, 20) != 0)
                fail("safetx_check", "view.to is not the vector's to");
            if (memcmp(view.safe, safe, 20) != 0)
                fail("safetx_check", "view.safe is not the verifyingContract");
            if (memcmp(view.value, v->value, 32) != 0)
                fail("safetx_check", "view.value differs");
            if (memcmp(view.nonce, v->nonce, 32) != 0)
                fail("safetx_check", "view.nonce differs");
            if (view.chain_id != SAFETX_VEC_CHAIN_ID)
                fail("safetx_check", "view.chain_id differs");
            if (view.data_len != v->data_len)
                fail("safetx_check", "view.data_len differs");
            if (!view.has_selector || memcmp(view.selector, v->data, 4) != 0)
                fail("safetx_check", "view.selector is not the first four bytes");
            if (view.operation != v->operation)
                fail("safetx_check", "view.operation differs");
        }

        uint8_t bad[32];
        memcpy(bad, hs, 32);
        bad[0] ^= 0x80;
        if (safetx_check(buf, len, domain, bad, &view, &st) != SAFETX_MISMATCH)
            fail("safetx_check", "a non-preimage was not reported as a mismatch");

        memcpy(mut, buf, len);
        mut[4] = SAFETX_VERSION + 7;
        if (safetx_check(mut, len, domain, hs, &view, &st) != SAFETX_MALFORMED ||
            st != SAFETX_E_VERSION)
            fail("safetx_check", "a malformed blob was not reported as malformed");

        /* A preimage with NO calldata must not claim a selector: that is how
           a plain ETH transfer gets drawn as a contract call. */
        const SafeTxVector *v0 = &safetx_vectors[0];
        size_t len0 = pack(v0, safe, buf);
        SafeTxPreimage p0b;
        uint8_t hs0b[32];
        Eip712SafeTx t0b;
        safetx_parse(buf, len0, &p0b);
        safetx_fields(&p0b, &t0b);
        eip712_hash_safe_tx(hs0b, &t0b);
        if (safetx_check(buf, len0, domain, hs0b, &view, &st) != SAFETX_VERIFIED)
            fail("safetx_check", "refused the empty-calldata vector");
        else if (view.has_selector)
            fail("safetx_check", "claimed a selector with no calldata");

        printf("ok   safetx_check        verified, mismatch and malformed "
               "each reported\n");
    }

    if (failures) {
        printf("\n%d failure(s)\n", failures);
        return 1;
    }
    printf("\nall safetx checks passed\n");
    return 0;
}
