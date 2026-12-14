/* The rv32 half of the cbprobe differential. The host half is /tmp-built from
 * the same cbprobe.c against the ARM64 engine, which is the oracle. */
int printf(const char *fmt, ...);
int eita_cbprobe(void);

int main(void) {
    int bad = eita_cbprobe();
    printf("--- rv32: %s (%d bad)\n", bad ? "FAIL" : "PASS", bad);
    return bad != 0;
}
