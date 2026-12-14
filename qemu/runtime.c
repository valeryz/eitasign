/* qemu/runtime.c — the libc the engine needs, and not one function more.
 *
 * Every byte here exists because an object in the simulation path refers to
 * it. Nothing is a convenience: a harness whose runtime is richer than the
 * device's starts passing tests the device would fail.
 *
 * Two deliberate choices:
 *   - printf is reimplemented rather than linked, because newlib is not
 *     installed for this toolchain and because the formats actually used are
 *     a handful. %llu matters: gas is a uint64_t, and a printf that silently
 *     printed its low half would hide exactly the class of bug this harness
 *     exists to find.
 *   - malloc is a bump allocator that never frees. The simulation path
 *     allocates nothing on the device (the rig is static), so anything that
 *     does reach malloc here is a finding, not a workload.
 */
#include <stdint.h>
#include <stddef.h>

/* ---- the virt machine's 16550 ------------------------------------------ */

#define UART0 ((volatile uint8_t *)0x10000000)
#define UART_THR 0
#define UART_LSR 5
#define UART_LSR_THRE 0x20

static void putc_raw(char c)
{
    while (!(UART0[UART_LSR] & UART_LSR_THRE)) { }
    UART0[UART_THR] = (uint8_t)c;
}

static void puts_raw(const char *s) { while (*s) putc_raw(*s++); }

/* ---- the formats this tree actually uses ------------------------------- */

static void put_u64_w(uint64_t v, unsigned base, int upper, int width, int pad0)
{
    char buf[24];
    int i = 0;
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    if (v == 0) buf[i++] = '0';
    while (v) { buf[i++] = digits[v % base]; v /= base; }
    for (int k = i; k < width; k++) putc_raw(pad0 ? '0' : ' ');
    while (i) putc_raw(buf[--i]);
}

static void put_u64(uint64_t v, unsigned base, int upper)
{
    put_u64_w(v, base, upper, 0, 0);
}

static void put_i64(int64_t v)
{
    if (v < 0) { putc_raw('-'); put_u64((uint64_t)(-v), 10, 0); }
    else put_u64((uint64_t)v, 10, 0);
}

/* A printf with no padding and no floats. Padding is omitted on purpose:
 * aligned columns would be a reason to trust the output's appearance, and
 * this harness is read for its numbers. */
static void vprint(const char *f, __builtin_va_list ap)
{
    for (; *f; f++) {
        if (*f != '%') { putc_raw(*f); continue; }
        f++;
        /* Zero-padded widths, because %02x is how bytes are printed and a
         * printf that ignored it turned the one line worth reading -- the
         * 32 returned bytes -- into a row of literal %02x. */
        int pad0 = 0, width = 0;
        if (*f == '0') { pad0 = 1; f++; }
        while (*f >= '1' && *f <= '9') { width = width * 10 + (*f - '0'); f++; }
        int lng = 0;
        while (*f == 'l') { lng++; f++; }
        if (*f == 'z') { lng = 1; f++; }
        switch (*f) {
        case 'd': case 'i':
            if (lng >= 2) put_i64(__builtin_va_arg(ap, long long));
            else          put_i64(__builtin_va_arg(ap, int));
            break;
        case 'u':
            if (lng >= 2) put_u64_w(__builtin_va_arg(ap, unsigned long long), 10, 0, width, pad0);
            else          put_u64_w(__builtin_va_arg(ap, unsigned), 10, 0, width, pad0);
            break;
        case 'x':
            if (lng >= 2) put_u64_w(__builtin_va_arg(ap, unsigned long long), 16, 0, width, pad0);
            else          put_u64_w(__builtin_va_arg(ap, unsigned), 16, 0, width, pad0);
            break;
        case 'X':
            if (lng >= 2) put_u64(__builtin_va_arg(ap, unsigned long long), 16, 1);
            else          put_u64(__builtin_va_arg(ap, unsigned), 16, 1);
            break;
        case 'p':
            puts_raw("0x");
            put_u64((uint64_t)(uintptr_t)__builtin_va_arg(ap, void *), 16, 0);
            break;
        case 's': {
            const char *s = __builtin_va_arg(ap, const char *);
            puts_raw(s ? s : "(null)");
            break;
        }
        case 'c': putc_raw((char)__builtin_va_arg(ap, int)); break;
        case '%': putc_raw('%'); break;
        default:  putc_raw('%'); putc_raw(*f); break;
        }
    }
}

int printf(const char *f, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, f);
    vprint(f, ap);
    __builtin_va_end(ap);
    return 0;
}

/* stderr is a token: there is one output here and both streams reach it. */
void *stderr = (void *)1;
void *stdout = (void *)2;

int fprintf(void *stream, const char *f, ...)
{
    (void)stream;
    __builtin_va_list ap;
    __builtin_va_start(ap, f);
    vprint(f, ap);
    __builtin_va_end(ap);
    return 0;
}

int fputs(const char *s, void *stream) { (void)stream; puts_raw(s); return 0; }
int puts(const char *s) { puts_raw(s); putc_raw('\n'); return 0; }
int putchar(int c) { putc_raw((char)c); return c; }
int fflush(void *stream) { (void)stream; return 0; }

/* ---- memory ------------------------------------------------------------ */

void *memset(void *d, int c, size_t n)
{
    unsigned char *p = d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, size_t n)
{
    unsigned char *a = d;
    const unsigned char *b = s;
    while (n--) *a++ = *b++;
    return d;
}

void *memmove(void *d, const void *s, size_t n)
{
    unsigned char *a = d;
    const unsigned char *b = s;
    if (a == b || n == 0) return d;
    if (a < b) { while (n--) *a++ = *b++; }
    else { a += n; b += n; while (n--) *--a = *--b; }
    return d;
}

int memcmp(const void *x, const void *y, size_t n)
{
    const unsigned char *a = x, *b = y;
    for (; n--; a++, b++) if (*a != *b) return (int)*a - (int)*b;
    return 0;
}

size_t strlen(const char *s) { const char *p = s; while (*p) p++; return (size_t)(p - s); }

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

/* A bump allocator. Reaching it at all is news -- see the file comment. */
extern char __heap_start[], __heap_end[];
static char *g_brk = 0;
static unsigned long g_malloc_calls = 0;

unsigned long eita_qemu_malloc_calls(void) { return g_malloc_calls; }

void *malloc(size_t n)
{
    if (!g_brk) g_brk = __heap_start;
    n = (n + 15u) & ~(size_t)15u;          /* keep 16-byte alignment */
    if (g_brk + n > __heap_end) return 0;
    void *p = g_brk;
    g_brk += n;
    g_malloc_calls++;
    return p;
}

void *calloc(size_t a, size_t b)
{
    size_t n = a * b;
    if (a && n / a != b) return 0;
    void *p = malloc(n);
    if (p) memset(p, 0, n);
    return p;
}

void free(void *p) { (void)p; }

void *realloc(void *p, size_t n)
{
    void *q = malloc(n);
    if (q && p) memcpy(q, p, n);          /* over-copies; nothing here frees */
    return q;
}

/* ---- stopping ---------------------------------------------------------- */

__attribute__((noreturn)) static void finish(int code)
{
    puts_raw("\n");
    *(volatile uint32_t *)0x100000 = (uint32_t)((code << 16) | (code ? 0x3333 : 0x5555));
    for (;;) { }
}

__attribute__((noreturn)) void abort(void)
{
    puts_raw("\n*** abort() ***\n");
    finish(70);
}

__attribute__((noreturn)) void exit(int code) { finish(code); }

/* The engine's refusal hook. On the device this is a Rust panic; here it must
 * say WHICH overflow, because a harness that aborts anonymously tells you only
 * that something went wrong. */
__attribute__((noreturn)) void eita_spec_overflow(const char *what)
{
    printf("\n*** eita_spec_overflow: %s ***\n", what ? what : "(no reason given)");
    finish(71);
}

void eita_rv32_abort(const char *why)
{
    printf("\n*** eita_rv32_abort: %s ***\n", why ? why : "(no reason given)");
    finish(72);
}

void eita_rv32_log(const char *msg) { puts_raw(msg); putc_raw('\n'); }
void *eita_rv32_malloc(size_t n) { return malloc(n); }
void *eita_rv32_realloc(void *p, size_t n) { return realloc(p, n); }
void  eita_rv32_free(void *p) { free(p); }

/* Reached from trap_entry in start.S. Names the fault rather than leaving a
 * hang to be guessed at -- on rv32 a misaligned load, an illegal instruction
 * and a wild jump all present as "it stopped answering", and they call for
 * completely different fixes. */
__attribute__((noreturn)) void eita_qemu_trap(uint32_t cause, uint32_t epc, uint32_t tval,
                                              uint32_t s1, uint32_t s2, uint32_t s5)
{
    static const char *names[16] = {
        "instruction address misaligned", "instruction access fault",
        "illegal instruction", "breakpoint",
        "load address MISALIGNED", "load access fault",
        "store address MISALIGNED", "store access fault",
        "ecall from U", "ecall from S", "(reserved)", "ecall from M",
        "instruction page fault", "load page fault", "(reserved)",
        "store page fault",
    };
    printf("\n*** TRAP: ");
    if (cause & 0x80000000u) printf("interrupt %u", (unsigned)(cause & 0x7fffffffu));
    else printf("%s (mcause %u)", cause < 16 ? names[cause] : "?", (unsigned)cause);
    printf("\n    mepc  0x%x\n    mtval 0x%x\n", (unsigned)epc, (unsigned)tval);
    /* Interrupt 7 is the watchdog: nothing else enables a timer here. */
    if (cause == 0x80000007u)
        printf("    WATCHDOG -- the run did not come back.\n");
    printf("    engine, if the trap came from the interpreter:"
           " pc %u  sp %u  gas %u\n",
           (unsigned)s1, (unsigned)(s2 >> 5), (unsigned)s5);
    finish(73);
}

int __errno;
int *__errno_location(void) { return &__errno; }
