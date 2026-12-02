/* test_wallet_selftest.c — run the ON-TARGET vector set on the host.
 *
 * wallet_selftest.c carries its vectors as byte arrays so the board can check
 * itself. Those arrays are hand-entered, which makes them exactly the kind of
 * constant that is wrong without anyone noticing — so they are run here first,
 * where the full suite (check-bip32.py against the official xprv strings) has
 * already established what the right answers are.
 *
 * A failure here means a typo in wallet_selftest.c's tables. A failure on the
 * board with this passing means the 32-bit backend disagrees, which is the
 * thing the board run is for.
 */
#include <stdio.h>
#include <stdint.h>
uint32_t wallet_selftest(void);
const char *wallet_selftest_check(unsigned i);
int main(void) {
    uint32_t bad = wallet_selftest();
    for (unsigned i = 0; wallet_selftest_check(i); i++)
        printf("  %-20s %s\n", wallet_selftest_check(i), (bad & (1u << i)) ? "FAIL" : "ok");
    printf("---\nwallet_selftest: %s (mask 0x%04x)\n", bad ? "FAIL" : "PASS", bad);
    return bad != 0;
}
