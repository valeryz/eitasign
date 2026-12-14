/* qemu/sim_rv32.c — run the simulation at the device's width.
 *
 * The same `eita_sim_run` the firmware calls, on the same bundle, compiled
 * for rv32imac and executed by qemu-system-riscv32. The point is the width:
 * `sim_check` on a laptop proves the logic, and proves nothing about ILP32,
 * where a pointer is four bytes and `EITA_PTR` fields are eight.
 *
 * What this harness CANNOT see: the bao1x core traps misaligned loads and
 * stores, QEMU does not. An alignment fault will pass here and fail there.
 * Width bugs it does see, which is why it was built.
 */
#include <stdint.h>
#include <stddef.h>
#include "wit_sim.h"

/* runtime.c provides these; the freestanding stdio.h shim does not declare
   them, and this harness deliberately does not pull in a real libc. */
int printf(const char *fmt, ...);

extern const unsigned char bundle_bytes[];
extern const unsigned int  bundle_len;
extern const char           bundle_name[];
unsigned long eita_qemu_malloc_calls(void);

/* The account the firmware derives from its keystore. Not a secret, and not
 * a key: only the sender the execution runs as. */
static const uint8_t SENDER[20] = {
    0x40,0x1d,0xf6,0xa9,0x2b,0xe7,0x1f,0xd5,0x1e,0x32,
    0x46,0x77,0x4b,0xf6,0xd1,0x13,0xcc,0x80,0x89,0x21,
};

static const char *sim_name(SimStatus s)
{
    switch (s) {
    case SIM_OK:             return "ok";
    case SIM_E_BUNDLE:       return "the bundle is malformed";
    case SIM_E_UNVERIFIED:   return "a proof did not check out";
    case SIM_E_TX_MISMATCH:  return "the bundle is for a different transaction";
    case SIM_E_TX_UNREADABLE:return "the transaction could not be read";
    case SIM_E_NO_ACCOUNT:   return "the recipient is not in the bundle";
    case SIM_E_MEMORY:       return "no room to run";
    case SIM_E_REFUSED:      return "the engine stopped on something it cannot model";
    case SIM_E_BALANCE:      return "the sender cannot afford this transaction";
    }
    return "?";
}

/* Pull the candidate transaction out of the bundle, exactly as wit_sim does
 * for its cross-check. Offsets are WitHeaderBlock's, and off_tx is
 * blob-relative. */
static const uint8_t *candidate_tx(const uint8_t *b, uint32_t n, uint32_t *out_len)
{
    if (n < 88) return 0;
    uint32_t off_blob, off_tx, tx_len;
    __builtin_memcpy(&off_blob, b + 64, 4);
    __builtin_memcpy(&off_tx,   b + 72, 4);
    __builtin_memcpy(&tx_len,   b + 76, 4);
    if (!tx_len || (uint64_t)off_blob + off_tx + tx_len > n) return 0;
    *out_len = tx_len;
    return b + off_blob + off_tx;
}

int main(void)
{
#ifdef EITA_WDT_SELFTEST
    /* Does the watchdog work at all? Report the interrupt state and then spin
     * on purpose. If "*** TRAP: interrupt 7" does not follow, the instrument
     * is broken and nothing measured with it means anything. */
    {
        unsigned ms, mi, mp;
        __asm__ volatile("csrr %0, mstatus" : "=r"(ms));
        __asm__ volatile("csrr %0, mie"     : "=r"(mi));
        __asm__ volatile("csrr %0, mip"     : "=r"(mp));
        printf("[wdt] mstatus %x mie %x mip %x  mtimecmp %x:%x  mtime %x\n",
               ms, mi, mp,
               *(volatile unsigned *)0x2004004u, *(volatile unsigned *)0x2004000u,
               *(volatile unsigned *)0x200bff8u);
        for (;;) { }
    }
#endif
    printf("eitasign rv32 harness -- %u-bit pointers, %u-byte EvmState slots\n",
           (unsigned)(sizeof(void *) * 8), (unsigned)sizeof(uint64_t));
    printf("bundle %s, %u bytes\n", bundle_name, bundle_len);

    uint32_t tx_len = 0;
    const uint8_t *tx = candidate_tx(bundle_bytes, bundle_len, &tx_len);
    if (!tx) {
        printf("the bundle carries no candidate transaction\n");
        return 1;
    }
    printf("candidate transaction %u bytes\n\n", tx_len);

    SimResult r;
    SimStatus s = eita_sim_run(bundle_bytes, bundle_len, tx, tx_len, SENDER, &r);

    printf("status: %s\n", sim_name(s));
    if (s != SIM_OK) {
        printf("  wit_status %d, tx_status %d\n", (int)r.wit_status, (int)r.tx_status);
        printf("  malloc calls %lu (the device's path allocates nothing)\n",
               eita_qemu_malloc_calls());
        return 2;
    }

    printf("  outcome     %s\n", r.reverted ? "REVERTED" : "success");
    printf("  gas used    %llu\n", (unsigned long long)r.gas_used);
    printf("  SLOAD       %llu\n", (unsigned long long)r.n_sload);
    printf("  SSTORE      %llu\n", (unsigned long long)r.n_sstore);
    printf("  LOG         %llu\n", (unsigned long long)r.n_logs);
    printf("  calls       %llu (max depth %u)\n",
           (unsigned long long)r.n_calls, (unsigned)r.max_depth);
    printf("  returned    %u bytes: 0x", (unsigned)r.ret_len);
    for (unsigned i = 0; i < (r.ret_len > 32 ? 32 : r.ret_len); i++)
        printf("%02x", r.ret[i]);
    printf("\n  changes     %u", (unsigned)r.n_changes);
    if (r.changes_dropped)
        printf(" (+%u dropped)", (unsigned)r.changes_dropped);
    printf("\n");
    for (unsigned i = 0; i < r.n_changes; i++) {
        const SimChange *c = &r.changes[i];
        printf("    %s 0x", c->kind == SIM_CH_BALANCE ? "balance" : "storage");
        for (int j = 0; j < 20; j++) printf("%02x", c->account[j]);
        if (c->kind == SIM_CH_STORAGE && c->attr == SIM_ATTR_BALANCE) {
            printf(" balanceOf[0x");
            for (int j = 0; j < 20; j++) printf("%02x", c->who[j]);
            printf("] slot %u", c->slot_index);
        } else if (c->kind == SIM_CH_STORAGE &&
                   (c->attr == SIM_ATTR_ALLOWANCE ||
                    c->attr == SIM_ATTR_OPERATOR ||
                    c->attr == SIM_ATTR_NESTED)) {
            printf(" %s[0x", c->attr == SIM_ATTR_ALLOWANCE ? "allowance"
                           : c->attr == SIM_ATTR_OPERATOR  ? "approval-for-all"
                                                           : "map");
            for (int j = 0; j < 20; j++) printf("%02x", c->who[j]);
            printf("][0x");
            for (int j = 0; j < 20; j++) printf("%02x", c->who2[j]);
            printf("] slot %u", c->slot_index);
        } else if (c->kind == SIM_CH_STORAGE) {
            printf(" slot %016llx%016llx%016llx%016llx",
                   (unsigned long long)c->key.limb[3], (unsigned long long)c->key.limb[2],
                   (unsigned long long)c->key.limb[1], (unsigned long long)c->key.limb[0]);
        }
        printf("\n      %016llx%016llx%016llx%016llx ->",
               (unsigned long long)c->before.limb[3], (unsigned long long)c->before.limb[2],
               (unsigned long long)c->before.limb[1], (unsigned long long)c->before.limb[0]);
        printf(" %016llx%016llx%016llx%016llx\n",
               (unsigned long long)c->after.limb[3], (unsigned long long)c->after.limb[2],
               (unsigned long long)c->after.limb[1], (unsigned long long)c->after.limb[0]);
    }
    printf("  malloc calls %lu\n", eita_qemu_malloc_calls());

#ifdef EXPECT_THRESHOLD_1
    /* The answer this bundle must give: the Safe's threshold is 1. A harness
     * that printed a result without checking it would pass on a wrong one. */
    if (r.reverted || r.ret_len != 32 || r.ret[31] != 1) {
        printf("\nFAIL: expected a successful return of 1\n");
        return 3;
    }
    for (unsigned i = 0; i < 31; i++) {
        if (r.ret[i] != 0) { printf("\nFAIL: returned value is not 1\n"); return 3; }
    }
    printf("\nPASS: rv32 agrees with the host and with eth_call\n");
#else
    /* A bundle this harness has no expected answer for. Printing PASS on an
     * unexamined result is the failure mode this branch exists to prevent, so
     * it reports instead -- and `make run` greps for PASS, so a bundle with
     * no expectation cannot be mistaken for a passing one. */
    printf("\nREPORTED (no expected answer compiled in for this bundle)\n");
#endif
    return 0;
}
