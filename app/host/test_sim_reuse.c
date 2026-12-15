/* The rig is reused: a second confirmation must answer like the first.
 *
 * The firmware keeps one static `SimRig` and runs every confirmation through
 * it. Every other test here — sim_check, the QEMU harness, compare.sh — runs
 * ONE bundle per process, so for months nothing ever exercised the second
 * run. It was wrong, and wrong in the worst available way: the device showed
 * a confident REVERTED, with all gas consumed and no execution, for every
 * transaction after the first since boot.
 *
 * So this runs the whole sample set twice in one process and requires the
 * second answer to equal the first, byte for byte. Order matters too — a
 * carried-over access set makes a repeat LOOK cheaper rather than failing —
 * so the second pass follows a different bundle each time.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wit_sim.h"

void eita_spec_overflow(const char *where);
void eita_spec_overflow(const char *where) {
    fprintf(stderr, "eita: gas formula overflowed in %s\n", where ? where : "?");
    abort();
}

static uint8_t *slurp(const char *path, uint32_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *p = malloc((size_t)n);
    if (!p || fread(p, 1, (size_t)n, f) != (size_t)n) { perror("read"); exit(1); }
    fclose(f); *len = (uint32_t)n; return p;
}

typedef struct {
    SimStatus st;
    uint8_t   reverted;
    uint64_t  gas_used;
    uint32_t  n_sload, n_sstore, n_calls, n_changes;
} Answer;

static Answer run_one(const char *path) {
    static const uint8_t sender[20] = {
        0x40,0x1d,0xf6,0xa9,0x2b,0xe7,0x1f,0xd5,0x1e,0x32,
        0x46,0x77,0x4b,0xf6,0xd1,0x13,0xcc,0x80,0x89,0x21 };
    uint32_t blen; uint8_t *bundle = slurp(path, &blen);
    WitBundle b; memset(&b, 0, sizeof b);
    if (wit_open(&b, bundle, blen) != WIT_OK) { printf("%s: will not open\n", path); exit(1); }
    const uint8_t *tx = NULL; uint32_t tx_len = 0;
    if (wit_tx(&b, &tx, &tx_len) != WIT_OK) { printf("%s: no candidate tx\n", path); exit(1); }
    SimResult r;
    SimStatus st = eita_sim_run(bundle, blen, tx, tx_len, sender, &r);
    free(bundle);
    Answer a = { st, r.reverted, r.gas_used, r.n_sload, r.n_sstore, r.n_calls, r.n_changes };
    return a;
}

static int same(const Answer *x, const Answer *y) {
    return x->st == y->st && x->reverted == y->reverted && x->gas_used == y->gas_used
        && x->n_sload == y->n_sload && x->n_sstore == y->n_sstore
        && x->n_calls == y->n_calls && x->n_changes == y->n_changes;
}

static void show(const char *tag, const char *path, const Answer *a) {
    printf("  %-6s %-34s %-8s %-9s gas %-8llu SLOAD %u SSTORE %u calls %u changes %u\n",
           tag, path, eita_sim_status_str(a->st),
           a->st == SIM_OK ? (a->reverted ? "REVERTED" : "success") : "-",
           (unsigned long long)a->gas_used, a->n_sload, a->n_sstore, a->n_calls, a->n_changes);
}

int main(int argc, char **argv) {
    int n = argc - 1;
    if (n < 2) { printf("usage: test_sim_reuse <bundle.wit> <bundle.wit> ...\n"); return 2; }

    Answer *first = calloc((size_t)n, sizeof *first);
    for (int i = 0; i < n; i++) first[i] = run_one(argv[i + 1]);

    /* The second pass runs them rotated, so every bundle is preceded by a
       different one than it was the first time. A rig that carries state
       forward fails here even when a straight repeat would pass. */
    int bad = 0;
    for (int k = 0; k < n; k++) {
        int i = (k + 1) % n;
        Answer again = run_one(argv[i + 1]);
        if (!same(&first[i], &again)) {
            printf("DIFFERS on a reused rig: %s\n", argv[i + 1]);
            show("first", argv[i + 1], &first[i]);
            show("again", argv[i + 1], &again);
            bad++;
        }
    }
    printf("sim reuse: %s (%d bundles, %d differed)\n",
           bad ? "FAIL" : "PASS", n, bad);
    free(first);
    return bad ? 1 : 0;
}
