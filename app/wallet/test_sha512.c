/* test_sha512.c — SHA-512 against FIPS 180-4 / NIST examples, and
 * HMAC-SHA512 against RFC 4231's test cases.
 *
 * These are published vectors, not self-generated: the point of a KDF's hash
 * is that it agrees with everyone else's, so a vector someone else computed
 * is the only kind that can catch a consistent misreading of the spec.
 */
#include <stdio.h>
#include <string.h>
#include "sha512.h"

static int fails = 0;

static void hex(const uint8_t *p, int n, char *out) {
    for (int i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static void check(const char *name, const uint8_t *got, int n, const char *want) {
    char buf[257];
    hex(got, n, buf);
    if (strcmp(buf, want) != 0) {
        printf("  FAIL %s\n    got  %s\n    want %s\n", name, buf, want);
        fails++;
    } else printf("  ok   %s\n", name);
}

int main(int argc, char **argv) {
    uint8_t d[SHA512_DIGEST];

    /* `--sweep`: every message length 0..256 of a fixed pattern, as
       "<len> <hexdigest>" lines, for an independent implementation to check. */
    if (argc > 1 && strcmp(argv[1], "--sweep") == 0) {
        uint8_t m[257];
        char buf[129];
        for (int i = 0; i < 257; i++) m[i] = (uint8_t)(i * 7 + 13);
        for (int n = 0; n <= 256; n++) {
            sha512(m, (uint64_t)n, d);
            hex(d, 64, buf);
            printf("%d %s\n", n, buf);
        }
        return 0;
    }

    /* FIPS 180-4, "abc" */
    sha512((const uint8_t *)"abc", 3, d);
    check("sha512(\"abc\")", d, 64,
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea2"
      "0a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
      "454d4423643ce80e2a9ac94fa54ca49f");

    /* the empty string */
    sha512((const uint8_t *)"", 0, d);
    check("sha512(\"\")", d, 64,
      "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc"
      "83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f"
      "63b931bd47417a81a538327af927da3e");

    /* FIPS 180-4 two-block message: exercises the multi-block path */
    sha512((const uint8_t *)
      "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
      "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112, d);
    check("sha512(112-byte msg)", d, 64,
      "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa1"
      "7299aeadb6889018501d289e4900f7e4331b99dec4b5433a"
      "c7d329eeb6dd26545e96e55b874be909");

    /* The padding boundaries are covered by the sweep below rather than by a
       single hand-written vector: 0x80 at offset 111 leaves no room for the
       16-byte length, so the padding must spill into a second block, and 112,
       119, 120, 127 and 128 each sit on a different edge of that logic. A
       vector for one of them proves little, and a vector I computed with this
       same code proves nothing at all. `--sweep` prints every length 0..256
       for check-sha512.py to compare against Python's hashlib, which is an
       independent implementation. */

    /* RFC 4231 test case 1: key = 20 x 0x0b, data = "Hi There" */
    {
        uint8_t key[20];
        memset(key, 0x0b, sizeof key);
        hmac_sha512(key, sizeof key, (const uint8_t *)"Hi There", 8, d);
        check("hmac-sha512 RFC4231 #1", d, 64,
          "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec278"
          "7ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4"
          "be9d914eeb61f1702e696c203a126854");
    }

    /* RFC 4231 test case 2: key = "Jefe", data = "what do ya want for nothing?" */
    hmac_sha512((const uint8_t *)"Jefe", 4,
                (const uint8_t *)"what do ya want for nothing?", 28, d);
    check("hmac-sha512 RFC4231 #2", d, 64,
      "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd6"
      "10270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fd"
      "caeab1a34d4a6b4b636e070a38bce737");

    /* RFC 4231 test case 3: key = 131 x 0xaa — LONGER than the 128-byte block,
       so the key must be hashed first. This is the case a naive HMAC gets
       wrong, which is why it is here. */
    {
        uint8_t key[131];
        memset(key, 0xaa, sizeof key);
        hmac_sha512(key, sizeof key,
          (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54, d);
        check("hmac-sha512 RFC4231 #6 [131-byte key]", d, 64,
          "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1"
          "121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e52"
          "95e64f73f63f0aec8b915a985d786598");
    }

    printf("---\nsha512: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
