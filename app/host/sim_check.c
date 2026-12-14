/* sim_check.c — run a real bundle through the device's own simulator.
 *
 * The same code path the firmware takes, on a workstation, against a bundle
 * `host/make_witness.py` built from a live node. It exists so the engine,
 * the witness layer and the join between them can be exercised without a
 * board in the loop — and so a failure can be told apart from a flashing
 * mistake.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wit_sim.h"
#include "txdecode.h"

/* The gas-formula overflow trap the generated host calls. The firmware
   refuses rather than crashes (app/src/main.rs); here, dying loudly is the
   right answer, because a value the formula cannot represent reaching this
   harness means a test is wrong. */
void eita_spec_overflow(const char *where);
void eita_spec_overflow(const char *where) {
    fprintf(stderr, "eita: gas formula overflowed in %s\n", where ? where : "?");
    abort();
}

static uint8_t *slurp(const char *path, uint32_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *p = malloc((size_t)n);
    if (!p || fread(p, 1, (size_t)n, f) != (size_t)n) { perror("read"); exit(2); }
    fclose(f);
    *len = (uint32_t)n;
    return p;
}

static void parse_addr(const char *s, uint8_t out[20]) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (int i = 0; i < 20; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) { fprintf(stderr, "bad address\n"); exit(2); }
        out[i] = (uint8_t)v;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: sim_check <bundle.wit> [sender]\n");
        return 2;
    }
    uint32_t blen = 0;
    uint8_t *bundle = slurp(argv[1], &blen);

    uint8_t sender[20];
    parse_addr(argc > 2 ? argv[2] : "0x401df6a92be71fd51e3246774bf6d113cc808921", sender);

    /* The transaction the device would be asked to sign is the one the bundle
       was built for; a real host sends it separately over the wire. */
    WitBundle b;
    memset(&b, 0, sizeof b);
    if (wit_open(&b, bundle, blen) != WIT_OK) {
        printf("the bundle will not open\n");
        return 1;
    }
    const uint8_t *tx = NULL;
    uint32_t tx_len = 0;
    if (wit_tx(&b, &tx, &tx_len) != WIT_OK) {
        printf("the bundle carries no candidate transaction\n");
        return 1;
    }
    printf("bundle %u bytes, candidate transaction %u bytes\n", blen, tx_len);

    SimResult r;
    SimStatus st = eita_sim_run(bundle, blen, tx, tx_len, sender, &r);
    printf("\nstatus: %s", eita_sim_status_str(st));
    if (st != SIM_OK) {
        if (st == SIM_E_TX_UNREADABLE)
            printf(" (%s)\n", eita_tx_decode_reason((TxDecStatus)r.tx_status));
        else
            printf(" (wit: %s)\n", wit_status_str((WitStatus)r.wit_status));
        return 1;
    }
    printf("\n");
    printf("  outcome     %s\n", r.reverted ? "REVERTED" : "success");
    printf("  gas used    %llu\n", (unsigned long long)r.gas_used);
    printf("  SLOAD       %llu\n", (unsigned long long)r.n_sload);
    printf("  SSTORE      %llu\n", (unsigned long long)r.n_sstore);
    printf("  LOG         %llu\n", (unsigned long long)r.n_logs);
    printf("  calls       %llu (max depth %u)\n",
           (unsigned long long)r.n_calls, r.max_depth);
    printf("  returned    %u bytes", r.ret_len);
    if (r.ret_len) {
        printf(": 0x");
        for (uint32_t i = 0; i < (r.ret_len > 32 ? 32 : r.ret_len); i++)
            printf("%02x", r.ret[i]);
    }
    printf("\n");

    /* What moved. Printed as before -> after so the claim is CHECKABLE: the
     * before side must equal what eth_getBalance or eth_getStorageAt says at
     * the bundle's block, and nothing in this program computed it. */
    printf("  changes     %u", r.n_changes);
    if (r.changes_dropped) printf(" (+%u not kept)", r.changes_dropped);
    printf("\n");
    for (uint32_t i = 0; i < r.n_changes; i++) {
        const SimChange *c = &r.changes[i];
        printf("    0x");
        for (int j = 0; j < 20; j++) printf("%02x", c->account[j]);
        if (c->kind == SIM_CH_STORAGE) {
            if (c->attr == SIM_ATTR_BALANCE) {
                printf("  balanceOf[0x");
                for (int j = 0; j < 20; j++) printf("%02x", c->who[j]);
                printf("] (mapping at slot %u)", c->slot_index);
            } else if (c->attr == SIM_ATTR_ALLOWANCE ||
                       c->attr == SIM_ATTR_OPERATOR ||
                       c->attr == SIM_ATTR_NESTED) {
                printf("  %s[0x", c->attr == SIM_ATTR_ALLOWANCE ? "allowance"
                                : c->attr == SIM_ATTR_OPERATOR  ? "approval-for-all"
                                                                : "map");
                for (int j = 0; j < 20; j++) printf("%02x", c->who[j]);
                printf("][0x");
                for (int j = 0; j < 20; j++) printf("%02x", c->who2[j]);
                printf("] (slot %u)", c->slot_index);
            } else {
                printf("  slot 0x");
                for (int j = 3; j >= 0; j--)
                    printf("%016llx", (unsigned long long)c->key.limb[j]);
            }
        } else {
            printf("  ETH balance");
        }
        printf("\n      0x");
        for (int j = 3; j >= 0; j--)
            printf("%016llx", (unsigned long long)c->before.limb[j]);
        printf("\n   -> 0x");
        for (int j = 3; j >= 0; j--)
            printf("%016llx", (unsigned long long)c->after.limb[j]);
        printf("\n");
    }
    return 0;
}
