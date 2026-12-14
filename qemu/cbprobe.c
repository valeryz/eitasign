/* cbprobe.c — do the host callbacks with non-pointer arguments arrive intact?
 *
 * Three of the fifteen callbacks in evm_state.h take arguments that are not
 * pointers: log_n has a uint8_t and a uint64_t, keccak256 a uint64_t, and
 * ext_code_copy two uint64_t. The other twelve are pointers only.
 *
 * That distinction matters because the rv32 backend consumes the X86-64
 * instruction selection, where every argument -- pointer or not -- occupies
 * exactly one register. On rv32's ilp32 ABI a pointer is one register and a
 * uint64_t is an aligned PAIR, so a callback that mixes the two has a
 * different argument layout on the two targets. An all-pointer callback does
 * not, which is why twelve of them work and this file exists to ask about the
 * other three.
 *
 * The same source compiles for the host and for rv32. The host is the oracle:
 * its ARM64/x86-64 engine is the one with 30k GeneralStateTests behind it.
 */
#include <stdint.h>
#include <string.h>
#include "evm_state.h"

void eita_run(EvmState *state);
void eita_set_fork(uint64_t ord);
void eita_jumpdest_map(const uint8_t *code, uint64_t len, uint8_t *out);
int printf(const char *fmt, ...);

#define STACK_WORDS 1024
#define MEM_BYTES   4096
#define CODE_BYTES  256

static EvmState     g_st;
static u256_t       g_stack[STACK_WORDS];
static uint8_t      g_mem[MEM_BYTES];
static uint8_t      g_code[CODE_BYTES];
static uint8_t      g_jumpdests[CODE_BYTES];
static EvmCallbacks g_cb;
static uint8_t      g_arena[4096] __attribute__((aligned(8)));

/* What log_n was actually handed. */
static struct {
    int      calls;
    uint8_t  n_topics;
    int      topics_null;
    uint64_t topic0_low;
    int      data_null;
    uint64_t len;
} g_log;

static void probe_log_n(void *ctx, const u256_t *self_addr, uint8_t n_topics,
                        const u256_t *topics, const uint8_t *data, uint64_t len) {
    (void)ctx; (void)self_addr;
    g_log.calls++;
    g_log.n_topics = n_topics;
    g_log.topics_null = (topics == 0);
    g_log.topic0_low = (topics && n_topics) ? topics[0].limb[0] : 0;
    g_log.data_null = (data == 0);
    g_log.len = len;
}

static struct { int calls; uint64_t len; int out_null; } g_keccak;

static void probe_keccak(const uint8_t *data, uint64_t len, u256_t *out) {
    (void)data;
    g_keccak.calls++;
    g_keccak.len = len;
    g_keccak.out_null = (out == 0);
    /* A recognisable answer, so the engine's use of it is visible too. */
    if (out) { out->limb[0] = 0xAAAA; out->limb[1] = 0; out->limb[2] = 0; out->limb[3] = 0; }
}

static uint64_t run_prog(const uint8_t *code, uint32_t len) {
    const uint64_t gas0 = 1000000;
    memset(&g_st, 0, sizeof g_st);
    memset(g_stack, 0, sizeof g_stack);
    memset(g_mem, 0, sizeof g_mem);
    memset(g_code, 0, sizeof g_code);
    memset(g_jumpdests, 0, sizeof g_jumpdests);
    memcpy(g_code, code, len);
    eita_jumpdest_map(g_code, len, g_jumpdests);

    g_st.gas_left = gas0;
    g_st.stack = g_stack;
    g_st.memory = g_mem;
    g_st.memory_cap = MEM_BYTES;
    g_st.code = g_code;
    g_st.code_size = len;
    g_st.jumpdests = g_jumpdests;
    g_st.cb = &g_cb;
    g_st.cb_ctx = g_arena;
    eita_run(&g_st);
    return gas0 - g_st.gas_left;
}

/* PUSH1 0x42 (topic)  PUSH1 0x20 (size)  PUSH1 0x00 (offset)  LOG1  STOP
 * LOG1 pops offset, then size, then the topic, so they are pushed in
 * reverse. 0x20 bytes of zeroed memory is the data. */
static const uint8_t p_log1[] = {
    0x60, 0x42, 0x60, 0x20, 0x60, 0x00, 0xa1, 0x00
};

/* PUSH1 0x20 (size)  PUSH1 0x00 (offset)  SHA3  PUSH1 0 MSTORE
 * PUSH1 0x20 PUSH1 0 RETURN */
static const uint8_t p_sha3[] = {
    0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x00, 0x52,
    0x60, 0x20, 0x60, 0x00, 0xf3
};

int eita_cbprobe(void) {
    int bad = 0;
    eita_set_fork(12);                 /* the fork wit_sim runs at */

    memset(&g_cb, 0, sizeof g_cb);
    memset(&g_log, 0, sizeof g_log);
    g_cb.log_n = probe_log_n;
    uint64_t gas = run_prog(p_log1, sizeof p_log1);
    printf("LOG1: gas %lu, calls %d, n_topics %u, topics %s, topic0 0x%lx, "
           "data %s, len %lu\n",
           (unsigned long)gas, g_log.calls, (unsigned)g_log.n_topics,
           g_log.topics_null ? "NULL" : "ok", (unsigned long)g_log.topic0_low,
           g_log.data_null ? "NULL" : "ok", (unsigned long)g_log.len);
    if (g_log.calls != 1)        { printf("  BAD: log_n called %d times, want 1\n", g_log.calls); bad++; }
    if (g_log.n_topics != 1)     { printf("  BAD: n_topics %u, want 1\n", (unsigned)g_log.n_topics); bad++; }
    if (g_log.topics_null)       { printf("  BAD: topics pointer is NULL\n"); bad++; }
    else if (g_log.topic0_low != 0x42) { printf("  BAD: topic0 0x%lx, want 0x42\n", (unsigned long)g_log.topic0_low); bad++; }
    if (g_log.len != 0x20)       { printf("  BAD: len %lu, want 32\n", (unsigned long)g_log.len); bad++; }

    memset(&g_cb, 0, sizeof g_cb);
    memset(&g_keccak, 0, sizeof g_keccak);
    g_cb.keccak256 = probe_keccak;
    gas = run_prog(p_sha3, sizeof p_sha3);
    printf("SHA3: gas %lu, calls %d, len %lu, out %s\n",
           (unsigned long)gas, g_keccak.calls, (unsigned long)g_keccak.len,
           g_keccak.out_null ? "NULL" : "ok");
    if (g_keccak.calls != 1)  { printf("  BAD: keccak256 called %d times, want 1\n", g_keccak.calls); bad++; }
    if (g_keccak.len != 0x20) { printf("  BAD: len %lu, want 32\n", (unsigned long)g_keccak.len); bad++; }
    if (g_keccak.out_null)    { printf("  BAD: out pointer is NULL\n"); bad++; }

    return bad;
}
