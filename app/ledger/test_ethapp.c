/* test_ethapp.c — the command layer, with stub hooks.
 *
 * Pure protocol, so the hooks are stubs that record what they were asked and
 * answer predictably. That makes the interesting questions decidable here:
 * does a refused confirmation produce 0x6985 and no signature, does a chunked
 * transaction reassemble into exactly the bytes the host sent, and does a
 * malformed length get refused rather than read past.
 */
#include <stdio.h>
#include <string.h>
#include "ethapp.h"

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* Supplied by the firmware on the device; a stub here that records the last
   refusal, so the tests can assert WHICH command was turned away rather than
   only that something was. */
static uint8_t last_cla, last_ins;
static int unhandled_calls;
void ethapp_log_unhandled(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2) {
    (void)p1; (void)p2;
    last_cla = cla; last_ins = ins; unhandled_calls++;
}

static int fails = 0;
#define CHECK(cond, ...) do { if (!(cond)) { \
    printf("  FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- stub hooks -------------------------------------------------------- */

struct Stub {
    int approve_address;
    int approve_tx;
    int confirm_tx_calls;
    uint8_t  seen_tx[ETHAPP_MAX_TX];
    size_t   seen_len;
    uint32_t seen_path[ETHAPP_MAX_PATH];
    uint32_t seen_path_len;
    int sign_calls;
    uint8_t wit[256];
    size_t  wit_len;
    int     wit_chunks;
    int     verdict_calls;
    uint8_t verdict_page;
};

static int s_address(void *ctx, uint8_t out[20], const uint32_t *path, uint32_t n) {
    (void)ctx;
    /* Deterministic in the path, so a wrong path shows up as a wrong address. */
    memset(out, 0, 20);
    for (uint32_t i = 0; i < n; i++) out[i % 20] ^= (uint8_t)(path[i] ^ (path[i] >> 24));
    out[19] = (uint8_t)n;
    return 0;
}
static int s_pubkey(void *ctx, uint8_t out[65], const uint32_t *path, uint32_t n) {
    (void)ctx; (void)path;
    memset(out, 0xab, 65);
    out[0] = 0x04;
    out[64] = (uint8_t)n;
    return 0;
}
static int s_sign(void *ctx, uint8_t r[32], uint8_t s[32], uint8_t *recid,
                  const uint32_t *path, uint32_t n, const uint8_t hash[32]) {
    struct Stub *st = (struct Stub *)ctx;
    st->sign_calls++;
    (void)path; (void)n;
    memcpy(r, hash, 32);                 /* so the test can see which hash */
    memset(s, 0x5c, 32);
    *recid = 1;
    return 0;
}
static int s_confirm_address(void *ctx, const uint8_t addr[20]) {
    (void)addr;
    return ((struct Stub *)ctx)->approve_address;
}
static int s_confirm_tx(void *ctx, const uint8_t *raw, size_t len,
                        const uint32_t *path, uint32_t n) {
    struct Stub *st = (struct Stub *)ctx;
    st->confirm_tx_calls++;
    st->seen_len = len > sizeof st->seen_tx ? sizeof st->seen_tx : len;
    memcpy(st->seen_tx, raw, st->seen_len);
    st->seen_path_len = n;
    for (uint32_t i = 0; i < n && i < ETHAPP_MAX_PATH; i++) st->seen_path[i] = path[i];
    return st->approve_tx;
}

static int s_pubkey_chain(void *ctx, uint8_t out_pub[65], uint8_t out_chain[32],
                          const uint32_t *path, uint32_t n) {
    (void)ctx; (void)path;
    memset(out_pub, 0xab, 65);
    out_pub[0] = 0x04;
    out_pub[64] = (uint8_t)n;
    memset(out_chain, 0xcd, 32);
    return 0;
}

static int s_confirm_typed(void *ctx, const uint8_t domain[32],
                           const uint8_t hs[32], const uint32_t *path, uint32_t n) {
    (void)domain; (void)hs; (void)path; (void)n;
    return ((struct Stub *)ctx)->approve_tx;
}

static void hooks_init(EthHooks *h, struct Stub *st) {
    /* Every hook the test does not set must be NULL, not stack garbage: the
       optional ones are specified as "null means the command is unsupported",
       and a garbage pointer there is a call into nothing. */
    memset(h, 0, sizeof *h);
    memset(st, 0, sizeof *st);
    st->approve_address = 1;
    st->approve_tx = 1;
    h->address = s_address;
    h->pubkey = s_pubkey;
    h->pubkey_chain = s_pubkey_chain;
    h->sign = s_sign;
    h->confirm_address = s_confirm_address;
    h->confirm_typed_hashes = s_confirm_typed;
    h->confirm_tx = s_confirm_tx;
    h->ctx = st;
}

static int s_witness_chunk(void *ctx, int first, const uint8_t *data, size_t len) {
    struct Stub *st = ctx;
    if (first)
        st->wit_len = 0;
    if (st->wit_len + len > sizeof st->wit)
        return -1;
    memcpy(st->wit + st->wit_len, data, len);
    st->wit_len += len;
    st->wit_chunks++;
    return 0;
}

/* Answers with a recognisable body so the test can tell a real answer from a
   zeroed buffer. */
static int s_link_stats(void *ctx, uint8_t *out, size_t cap, size_t *out_len)
{
    (void)ctx;
    if (cap < 16)
        return -1;
    /* total 38866, buffered 64, assembled 0, want 38866 -- the shape of the
       answer, not a real one. */
    static const uint8_t B[16] = {
        0x00, 0x00, 0x97, 0xd2,  0x00, 0x00, 0x00, 0x40,
        0x00, 0x00, 0x00, 0x00,  0x00, 0x00, 0x97, 0xd2,
    };
    memcpy(out, B, sizeof B);
    *out_len = sizeof B;
    return 0;
}

static int s_build_marker(void *ctx, uint8_t *out, size_t cap, size_t *out_len) {
    (void)ctx;
    static const char m[] = "deadbeef1234";
    if (sizeof m - 1 > cap) return -1;
    memcpy(out, m, sizeof m - 1);
    *out_len = sizeof m - 1;
    return 0;
}

static int s_witness_verdict(void *ctx, uint8_t page, uint8_t *out, size_t cap,
                             size_t *len) {
    struct Stub *st = ctx;
    st->verdict_calls++;
    st->verdict_page = page;
    /* Two pages of 48, then nothing -- the shape a real verdict has. */
    size_t total = 96, at = (size_t)page * ETHAPP_VERDICT_PAGE;
    size_t n = at >= total ? 0 : total - at;
    if (n > ETHAPP_VERDICT_PAGE) n = ETHAPP_VERDICT_PAGE;
    if (cap < n)
        return -1;
    memset(out, 0, n);
    if (n && page == 0) { out[0] = 0; out[9] = 0x42; }
    if (n && page == 1) out[0] = 0x5a;
    *len = n;
    return 0;
}

static uint16_t sw_of(const uint8_t *out, size_t len) {
    return (uint16_t)((out[len - 2] << 8) | out[len - 1]);
}

/* EIP-155's example transaction: 0xec + 44 payload bytes = 46 total. */
static const uint8_t TX[] = {
    0xec,0x09,0x85,0x04,0xa8,0x17,0xc8,0x00,0x82,0x52,0x08,0x94,
    0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,
    0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,
    0x88,0x0d,0xe0,0xb6,0xb3,0xa7,0x64,0x00,0x00,0x80,0x01,0x80,0x80
};

/* path m/44'/60'/0'/0/0 serialised: count then 4-byte BE indices */
static const uint8_t PATH[] = {
    5,
    0x80,0,0,44, 0x80,0,0,60, 0x80,0,0,0, 0,0,0,0, 0,0,0,0
};

static size_t build_p2(uint8_t *apdu, uint8_t ins, uint8_t p1, uint8_t p2,
                       const uint8_t *data, size_t dlen) {
    apdu[0] = ETHAPP_CLA; apdu[1] = ins; apdu[2] = p1; apdu[3] = p2;
    apdu[4] = (uint8_t)dlen;
    if (dlen) memcpy(apdu + 5, data, dlen);
    return 5 + dlen;
}

/* Most commands here leave P2 at zero. 0x0c does not -- see the P2 cases
   below -- which is why the parameter exists at all. */
static size_t build(uint8_t *apdu, uint8_t ins, uint8_t p1,
                    const uint8_t *data, size_t dlen) {
    return build_p2(apdu, ins, p1, 0x00, data, dlen);
}

int main(void) {
    EthHooks h; struct Stub st;
    EthSession sess;
    uint8_t out[512]; size_t olen = 0;
    uint8_t apdu[512];

    /* ---- GET_APP_CONFIGURATION ---------------------------------------- */
    printf("GET_APP_CONFIGURATION:\n");
    hooks_init(&h, &st); ethapp_session_init(&sess);
    {
        size_t n = build(apdu, ETHAPP_INS_GET_CONFIG, 0, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(olen == 6, "4 body bytes + status, got %zu", olen);
        CHECK(sw_of(out, olen) == SW_OK, "0x9000, got 0x%04x", sw_of(out, olen));
        /* arbitraryDataEnabled is SET, and that is the accurate answer while
           the device still signs transactions whose fields it has not
           decoded. An earlier version of this test asserted the opposite,
           on the reasoning that the device "does not blind sign" — which
           described an intention rather than the device. Reporting it clear
           left MetaMask telling the user to enable a setting this device does
           not have, with no way forward. The screen is the consent surface;
           this bit only says which requests the host may send. */
        CHECK((out[0] & 0x01) == 1,
              "arbitraryDataEnabled must be SET while the device blind signs");
        /* The version must be a plausible modern one: a host uses it to pick
           a code path, and 1.0.0 is older than any shipped Ethereum app. */
        CHECK(out[1] == 1 && out[2] == 10,
              "version should be 1.10.x, got %u.%u.%u", out[1], out[2], out[3]);
        printf("  ok   version %u.%u.%u, blind signing advertised\n",
               out[1], out[2], out[3]);
    }

    /* ---- GET_PUBLIC_ADDRESS ------------------------------------------- */
    printf("GET_PUBLIC_ADDRESS:\n");
    {
        size_t n = build(apdu, ETHAPP_INS_GET_ADDRESS, 0x00, PATH, sizeof PATH);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_OK, "0x9000, got 0x%04x", sw_of(out, olen));
        CHECK(out[0] == 65, "pubkey length byte is 65, got %u", out[0]);
        CHECK(out[66] == 40, "address length byte is 40, got %u", out[66]);
        CHECK(olen == 1 + 65 + 1 + 40 + 2, "body layout, got %zu", olen);
        /* the address field is lowercase hex ASCII, no 0x */
        int ascii = 1;
        for (int i = 0; i < 40; i++) {
            char c = (char)out[67 + i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) ascii = 0;
        }
        CHECK(ascii, "address is lowercase hex ASCII without 0x");
        printf("  ok   65-byte pubkey, 40-char ASCII address\n");
    }
    {
        /* P1=0x01 asks the human. A refusal must be 0x6985 with no address. */
        st.approve_address = 0;
        size_t n = build(apdu, ETHAPP_INS_GET_ADDRESS, 0x01, PATH, sizeof PATH);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_DENIED, "refusal is 0x6985, got 0x%04x",
              sw_of(out, olen));
        CHECK(olen == 2, "a refusal carries no address, got %zu bytes", olen);
        printf("  ok   P1=0x01 asks, and a refusal returns 0x6985 with no data\n");
        st.approve_address = 1;
    }
    {
        /* A path claiming more components than the data holds. */
        uint8_t bad[] = { 5, 0x80,0,0,44 };     /* says 5, carries 1 */
        size_t n = build(apdu, ETHAPP_INS_GET_ADDRESS, 0x00, bad, sizeof bad);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_DATA, "truncated path refused, got 0x%04x",
              sw_of(out, olen));
        printf("  ok   a path longer than its data is refused\n");
    }

    /* ---- SIGN_TRANSACTION, one chunk ---------------------------------- */
    printf("SIGN_TRANSACTION:\n");
    hooks_init(&h, &st); ethapp_session_init(&sess);
    {
        uint8_t data[sizeof PATH + sizeof TX];
        memcpy(data, PATH, sizeof PATH);
        memcpy(data + sizeof PATH, TX, sizeof TX);
        size_t n = build(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST, data, sizeof data);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_OK, "0x9000, got 0x%04x", sw_of(out, olen));
        CHECK(olen == 65 + 2, "v + r + s, got %zu", olen);
        CHECK(st.confirm_tx_calls == 1, "the human was asked exactly once, %d",
              st.confirm_tx_calls);
        CHECK(st.seen_len == sizeof TX && memcmp(st.seen_tx, TX, sizeof TX) == 0,
              "confirm saw the transaction exactly as sent");
        CHECK(st.seen_path_len == 5 && st.seen_path[0] == (0x80000000u | 44),
              "confirm saw the derivation path");
        /* the stub returns the hash as r, so this checks WHAT was signed */
        uint8_t want[32];
        eita_keccak256(TX, sizeof TX, want);
        CHECK(memcmp(out + 1, want, 32) == 0,
              "the signed hash is keccak256 of the transaction as sent");
        printf("  ok   one chunk: signed keccak(tx), asked once, path seen\n");
    }

    /* ---- store / start -------------------------------------------------
       0x04 has three modes in P2, and the one we implemented first is only
       one of them. A client that STOREs the transaction, sends its context,
       and then STARTs must not be asked to approve anything until START --
       and the signature it gets must be over what it stored. Getting this
       wrong looks exactly like: the device signs, and then the host says the
       operation failed. */
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        uint8_t data[sizeof PATH + sizeof TX];
        memcpy(data, PATH, sizeof PATH);
        memcpy(data + sizeof PATH, TX, sizeof TX);

        size_t n = build_p2(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST,
                            ETHAPP_P2_TX_STORE, data, sizeof data);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK, "store -> 0x9000, got 0x%04x",
              sw_of(out, olen));
        CHECK(olen == 2, "store returns NO signature, got %zu bytes", olen);
        CHECK(st.confirm_tx_calls == 0,
              "store does not put a confirmation on screen, %d calls",
              st.confirm_tx_calls);

        n = build_p2(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST,
                     ETHAPP_P2_TX_START, NULL, 0);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK, "start -> 0x9000, got 0x%04x",
              sw_of(out, olen));
        CHECK(olen == 67, "start returns v + r + s, got %zu", olen);
        CHECK(st.confirm_tx_calls == 1, "asked once, at start, %d",
              st.confirm_tx_calls);
        uint8_t want[32];
        eita_keccak256(TX, sizeof TX, want);
        CHECK(memcmp(out + 1, want, 32) == 0,
              "start signed the transaction STORE accumulated");
        printf("  ok   store accumulates without signing; start signs it\n");

        /* A second start has nothing to sign: the session was cleared. A
           device that signed again here would produce a signature nobody
           approved. */
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_DATA,
              "start with nothing stored -> 0x6a80, got 0x%04x",
              sw_of(out, olen));
        CHECK(st.confirm_tx_calls == 1, "and nothing was asked, %d",
              st.confirm_tx_calls);
        printf("  ok   start with nothing stored is refused, not re-signed\n");
    }

    /* A store that is only partly delivered must not be signable by start. */
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        uint8_t first[sizeof PATH + 20];
        memcpy(first, PATH, sizeof PATH);
        memcpy(first + sizeof PATH, TX, 20);
        size_t n = build_p2(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST,
                            ETHAPP_P2_TX_STORE, first, sizeof first);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK && olen == 2, "partial store accepted");

        n = build_p2(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST,
                     ETHAPP_P2_TX_START, NULL, 0);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_DATA,
              "start on a partial transaction -> 0x6a80, got 0x%04x",
              sw_of(out, olen));
        CHECK(st.confirm_tx_calls == 0, "and nothing was shown");
        printf("  ok   a half-delivered transaction cannot be started\n");
    }

    /* An unknown mode is refused rather than taken for a signing request. */
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        uint8_t data[sizeof PATH + sizeof TX];
        memcpy(data, PATH, sizeof PATH);
        memcpy(data + sizeof PATH, TX, sizeof TX);
        size_t n = build_p2(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST,
                            0x7f, data, sizeof data);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_DATA,
              "an unknown P2 -> 0x6a80, got 0x%04x", sw_of(out, olen));
        CHECK(st.confirm_tx_calls == 0, "and nothing was signed");
        printf("  ok   an unknown transaction mode is refused\n");
    }

    /* ---- chunked ------------------------------------------------------- */
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        /* first chunk: path + 20 bytes of tx; then the rest */
        uint8_t first[sizeof PATH + 20];
        memcpy(first, PATH, sizeof PATH);
        memcpy(first + sizeof PATH, TX, 20);
        size_t n = build(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST, first, sizeof first);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK && olen == 2,
              "an incomplete transaction gets a bare 0x9000, got %zu bytes 0x%04x",
              olen, sw_of(out, olen));
        CHECK(st.confirm_tx_calls == 0, "the human is not asked until it is complete");

        n = build(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_MORE,
                  TX + 20, sizeof TX - 20);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK, "the last chunk signs, got 0x%04x",
              sw_of(out, olen));
        CHECK(olen == 67, "v + r + s");
        CHECK(st.confirm_tx_calls == 1, "asked once, after the last chunk");
        CHECK(st.seen_len == sizeof TX && memcmp(st.seen_tx, TX, sizeof TX) == 0,
              "the reassembled transaction equals what was sent");
        printf("  ok   two chunks reassemble, and only the complete tx is confirmed\n");
    }

    /* ---- refusal ------------------------------------------------------- */
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        st.approve_tx = 0;
        uint8_t data[sizeof PATH + sizeof TX];
        memcpy(data, PATH, sizeof PATH);
        memcpy(data + sizeof PATH, TX, sizeof TX);
        size_t n = build(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_FIRST, data, sizeof data);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_DENIED, "0x6985, got 0x%04x", sw_of(out, olen));
        CHECK(olen == 2, "no signature bytes on refusal, got %zu", olen);
        CHECK(st.sign_calls == 0, "SIGNING MUST NOT HAPPEN when refused, %d calls",
              st.sign_calls);
        printf("  ok   a refusal returns 0x6985 and never calls sign\n");
    }

    /* ---- a continuation with no first chunk ---------------------------- */
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        size_t n = build(apdu, ETHAPP_INS_SIGN_TX, ETHAPP_P1_MORE, TX, sizeof TX);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_DATA, "orphan continuation refused, got 0x%04x",
              sw_of(out, olen));
        CHECK(st.sign_calls == 0, "and nothing was signed");
        printf("  ok   a continuation with no first chunk is refused\n");
    }

    /* ---- CLA / INS / Lc ------------------------------------------------ */
    printf("malformed:\n");
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        size_t n = build(apdu, ETHAPP_INS_GET_CONFIG, 0, NULL, 0);
        /* 0xa0, not 0xb0: 0xb0 was this test's example of "a class we do not
           serve" until the dashboard probe made it one we do. A constant
           chosen because it meant nothing is a constant that can start
           meaning something. */
        apdu[0] = 0xa0;
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_CLA_UNSUPPORTED, "wrong CLA -> 0x6e00, got 0x%04x",
              sw_of(out, olen));

        n = build(apdu, 0x42, 0, NULL, 0);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_INS_UNSUPPORTED, "unknown INS -> 0x6d00");

        n = build(apdu, ETHAPP_INS_SIGN_MSG, 0, NULL, 0);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_INS_UNSUPPORTED,
              "SIGN_PERSONAL_MESSAGE is refused, not faked");

        /* Lc disagreeing with the real length must not be trusted. */
        n = build(apdu, ETHAPP_INS_GET_ADDRESS, 0x00, PATH, sizeof PATH);
        apdu[4] = 0x60;                       /* claims 96 bytes */
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_LENGTH, "a lying Lc -> 0x6700, got 0x%04x",
              sw_of(out, olen));

        n = 3;                                 /* shorter than a header */
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_LENGTH, "a 3-byte APDU -> 0x6700");
        printf("  ok   CLA, INS, lying Lc and a short APDU all refused\n");
    }

    /* ---- the dashboard probe ------------------------------------------- */
    printf("dashboard probe:\n");
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        uint8_t probe[5] = { ETHAPP_CLA_DASHBOARD, ETHAPP_INS_APP_VERSION, 0, 0, 0 };
        unhandled_calls = 0;
        ethapp_handle(&sess, &h, probe, 5, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK, "0x9000, got 0x%04x", sw_of(out, olen));
        CHECK(unhandled_calls == 0, "the probe must not be logged as unhandled");
        /* format, then length-prefixed name */
        CHECK(olen > 2 && out[0] == 1, "format byte is 1");
        CHECK(out[1] == 8 && memcmp(out + 2, "Ethereum", 8) == 0,
              "the app name is length-prefixed ASCII \"Ethereum\"");
        printf("  ok   CLA 0xB0 INS 0x01 answers with the app name\n");

        /* An unknown command must be REPORTED, not silently refused: a host
           probe nobody anticipated is findable from the device log only if
           the device says what it was asked. */
        uint8_t odd[5] = { ETHAPP_CLA_DASHBOARD, 0x77, 0, 0, 0 };
        unhandled_calls = 0;
        ethapp_handle(&sess, &h, odd, 5, out, sizeof out, &olen);
        CHECK(unhandled_calls == 1 && last_cla == ETHAPP_CLA_DASHBOARD && last_ins == 0x77,
              "an unknown dashboard command is logged");
        printf("  ok   an unknown command is reported, not silently refused\n");
    }

    /* ---- the chain code ------------------------------------------------ */
    printf("extended public key:\n");
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        /* P2=1: the host wants the chain code so it can derive addresses. */
        size_t n = build(apdu, ETHAPP_INS_GET_ADDRESS, 0x00, PATH, sizeof PATH);
        apdu[3] = 0x01;
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK, "0x9000, got 0x%04x", sw_of(out, olen));
        CHECK(olen == 1 + 65 + 1 + 40 + 32 + 2,
              "the body must carry 32 more bytes of chain code, got %zu", olen);
        printf("  ok   P2=1 appends the chain code\n");

        /* P2=0 must NOT, or a host reads 32 bytes that are not there. */
        n = build(apdu, ETHAPP_INS_GET_ADDRESS, 0x00, PATH, sizeof PATH);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(olen == 1 + 65 + 1 + 40 + 2, "P2=0 omits it, got %zu", olen);
        printf("  ok   P2=0 omits it\n");
    }

    /* ---- EIP-712 from hashes ------------------------------------------- */
    printf("typed data, hashes only:\n");
    {
        hooks_init(&h, &st); ethapp_session_init(&sess);
        uint8_t data[sizeof PATH + 64];
        memcpy(data, PATH, sizeof PATH);
        memset(data + sizeof PATH, 0xd0, 32);       /* domain separator */
        memset(data + sizeof PATH + 32, 0x5a, 32);  /* hashStruct */
        size_t n = build_p2(apdu, ETHAPP_INS_SIGN_712, 0x00,
                            ETHAPP_P2_712_LEGACY, data, sizeof data);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_OK, "0x9000, got 0x%04x", sw_of(out, olen));
        CHECK(olen == 65 + 2, "v + r + s, got %zu", olen);
        /* `v` for a message is the parity plus 27, not a transaction's form. */
        CHECK(out[0] == 27 || out[0] == 28, "v is 27/28, got %u", out[0]);
        /* The stub returns the hash it was given as r, so this checks that
           what was signed is keccak(0x19 0x01 || domain || struct) and not
           one of the two hashes on its own. */
        uint8_t pre[66], want[32];
        pre[0] = 0x19; pre[1] = 0x01;
        memset(pre + 2, 0xd0, 32);
        memset(pre + 34, 0x5a, 32);
        eita_keccak256(pre, sizeof pre, want);
        CHECK(memcmp(out + 1, want, 32) == 0,
              "the signed hash is the EIP-712 0x1901 hash");
        printf("  ok   signs keccak(0x19 0x01 || domain || struct), v = 27+parity\n");

        /* A refusal must not sign. */
        st.approve_tx = 0;
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_DENIED, "refusal is 0x6985");
        CHECK(st.sign_calls == 1, "and no second signature was made");
        printf("  ok   a refusal returns 0x6985 and does not sign\n");
        st.approve_tx = 1;

        /* The wrong payload length must be refused, not padded or truncated:
           these are two 32-byte hashes and anything else is a different
           request. */
        n = build_p2(apdu, ETHAPP_INS_SIGN_712, 0x00, ETHAPP_P2_712_LEGACY,
                  data, sizeof PATH + 63);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_WRONG_LENGTH, "63 bytes of hash -> 0x6700");
        printf("  ok   a payload that is not exactly two hashes is refused\n");

        /* Full mode is selected by P2, and a full-mode request carries ONLY
           the path -- no hashes. Keying the variant off P1 made this look
           like a legacy request with a short payload, so the host got
           0x6700 ("wrong length", i.e. a broken device) where it needed
           0x6d00 ("command not supported", i.e. fall back). */
        unhandled_calls = 0;
        n = build_p2(apdu, ETHAPP_INS_SIGN_712, 0x00, ETHAPP_P2_712_FULL,
                     PATH, sizeof PATH);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(sw_of(out, olen) == SW_INS_UNSUPPORTED,
              "full mode -> 0x6d00, got 0x%04x", sw_of(out, olen));
        CHECK(unhandled_calls == 1, "full mode is logged");
        printf("  ok   full mode (P2=1) is refused as unsupported, not as "
               "a length error\n");

        /* The streaming commands are refused AND reported, so a host that
           uses them shows up in the log instead of failing silently. */
        unhandled_calls = 0;
        n = build(apdu, 0x1a, 0x00, NULL, 0);
        ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen);
        CHECK(unhandled_calls == 1 && last_ins == 0x1a,
              "the struct-definition command is logged");
        printf("  ok   the streaming commands are refused and reported\n");
    }

    /* ---- the RLP completeness probe ------------------------------------ */
    printf("tx completeness:\n");
    {
        CHECK(ethapp_tx_complete(TX, sizeof TX) == 1, "the full legacy tx is complete");
        for (size_t i = 1; i < sizeof TX; i++)
            CHECK(ethapp_tx_complete(TX, i) == 0, "a %zu-byte prefix is incomplete", i);
        uint8_t over[sizeof TX + 1];
        memcpy(over, TX, sizeof TX); over[sizeof TX] = 0x00;
        CHECK(ethapp_tx_complete(over, sizeof over) == -1,
              "trailing bytes past the encoding are malformed, not complete");
        /* a typed (EIP-2718) envelope: type byte then a list */
        uint8_t typed[4] = { 0x02, 0xc2, 0x01, 0x02 };
        CHECK(ethapp_tx_complete(typed, 4) == 1, "a typed envelope completes");
        CHECK(ethapp_tx_complete(typed, 3) == 0, "...and is incomplete one byte short");
        /* an RLP string is not a transaction */
        uint8_t str[2] = { 0x82, 0x01 };
        CHECK(ethapp_tx_complete(str, 2) == -1, "an RLP string is refused");
        /* a non-canonical long form: declares 1 byte via the long encoding */
        uint8_t noncanon[3] = { 0xf8, 0x01, 0x00 };
        CHECK(ethapp_tx_complete(noncanon, 3) == -1,
              "a long form declaring under 56 bytes is refused");
        printf("  ok   prefixes, trailing bytes, typed envelopes, non-canonical forms\n");
    }

    /* ---- WITNESS (0xf0) ----------------------------------------------- */
    printf("WITNESS:\n");
    {
        /* Without the hooks, 0xf0 must say so rather than crash. This is the
           case a stock Ledger host hits, and it is also what the test's own
           hook table used to contain by accident: stack garbage. */
        hooks_init(&h, &st); ethapp_session_init(&sess);
        size_t n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_FIRST, TX, 8);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_INS_UNSUPPORTED,
              "no hook means unsupported, got 0x%04x", sw_of(out, olen));
        n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_VERDICT, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_INS_UNSUPPORTED,
              "and so does the verdict, got 0x%04x", sw_of(out, olen));
        n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_BUILD, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_INS_UNSUPPORTED,
              "and so does the build query, got 0x%04x", sw_of(out, olen));
        n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_LINK, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_INS_UNSUPPORTED,
              "and so does the link query, got 0x%04x", sw_of(out, olen));
        printf("  ok   0xf0 is unsupported, not undefined, without its hooks\n");
    }
    {
        hooks_init(&h, &st);
        h.witness_chunk = s_witness_chunk;
        h.witness_verdict = s_witness_verdict;
        h.build_marker = s_build_marker;
        h.link_stats = s_link_stats;
        ethapp_session_init(&sess);

        /* The serial reader's counters, over the wire. A measurement, and
           read-only: nothing here may start or alter a transfer. */
        {
            size_t ln = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_LINK, NULL, 0);
            CHECK(ethapp_handle(&sess, &h, apdu, ln, out, sizeof out, &olen) == 0, "handled");
            CHECK(sw_of(out, olen) == SW_OK, "the link query answers, got 0x%04x",
                  sw_of(out, olen));
            CHECK(olen == 18, "four big-endian u32s and a status, got %zu", olen);
            CHECK(((unsigned)out[0] << 24 | (unsigned)out[1] << 16
                   | (unsigned)out[2] << 8 | out[3]) == 38866u,
                  "with the total first");
            /* A query that carries a payload is refused rather than ignored:
               it is not the instruction this is. */
            ln = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_LINK, TX, 4);
            CHECK(ethapp_handle(&sess, &h, apdu, ln, out, sizeof out, &olen) == 0, "handled");
            CHECK(sw_of(out, olen) == SW_WRONG_LENGTH,
                  "a link query with a payload is refused, got 0x%04x",
                  sw_of(out, olen));
            printf("  ok   the serial counters are readable over HID\n");
        }

        /* Which image is on the board, asked over the wire. The log is not
           always readable, and a diagnosis aimed at the wrong build is worse
           than no diagnosis. */
        size_t n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_BUILD, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_OK, "the build query answers, got 0x%04x",
              sw_of(out, olen));
        CHECK(olen == 14 && memcmp(out, "deadbeef1234", 12) == 0,
              "with the marker and nothing else, got %zu bytes", olen);
        printf("  ok   the build marker is readable over HID\n");

        n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_FIRST, TX, 8);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_OK, "a chunk is accepted, got 0x%04x",
              sw_of(out, olen));
        CHECK(olen == 2, "and carries no body, got %zu", olen);
        n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_MORE, TX + 8, 8);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(st.wit_chunks == 2 && st.wit_len == 16,
              "both chunks reached the hook, %d chunks %zu bytes",
              st.wit_chunks, st.wit_len);
        CHECK(memcmp(st.wit, TX, 16) == 0, "in order and unaltered");

        /* An undefined P1 must not be read as FIRST. A host that invents one
           would otherwise silently restart the bundle. */
        n = build(apdu, ETHAPP_INS_WITNESS, 0x7f, TX, 8);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_WRONG_DATA,
              "an unknown P1 is refused, got 0x%04x", sw_of(out, olen));
        CHECK(st.wit_chunks == 2, "and reached no hook, %d", st.wit_chunks);
        printf("  ok   chunks accumulate in order; an unknown P1 is refused\n");

        /* The verdict: a body, then the status, and nothing simulated by it. */
        n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_VERDICT, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_OK, "answered, got 0x%04x", sw_of(out, olen));
        CHECK(olen == 50, "48 body bytes + status, got %zu", olen);
        CHECK(out[0] == 0 && out[9] == 0x42, "the body is the hook's, not zeros");
        CHECK(st.verdict_calls == 1, "asked once, %d", st.verdict_calls);
        CHECK(st.wit_chunks == 2,
              "and asking does not feed the accumulator, %d", st.wit_chunks);

        /* P2 selects the page, and a page past the end is EMPTY rather than
           an error: that is how a host knows it has the whole verdict without
           being told a length it would have to trust. */
        n = build_p2(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_VERDICT, 1, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(st.verdict_page == 1, "P2 selected page 1, got %u", st.verdict_page);
        CHECK(olen == 50 && out[0] == 0x5a, "page 1 is page 1, %zu bytes", olen);
        n = build_p2(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_VERDICT, 9, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, out, sizeof out, &olen) == 0, "handled");
        CHECK(sw_of(out, olen) == SW_OK, "a page past the end is not an error");
        CHECK(olen == 2, "and is empty, got %zu", olen);
        printf("  ok   the verdict pages, ends with an empty page, and does \
not accumulate\n");

        /* A buffer too small for the body must fail as a refusal, not a
           partial answer a host would read as a verdict. */
        uint8_t tiny[40];
        n = build(apdu, ETHAPP_INS_WITNESS, ETHAPP_P1_VERDICT, NULL, 0);
        CHECK(ethapp_handle(&sess, &h, apdu, n, tiny, sizeof tiny, &olen) == 0,
              "handled");
        CHECK(sw_of(tiny, olen) == SW_WRONG_DATA,
              "too small to answer is a refusal, got 0x%04x", sw_of(tiny, olen));
        CHECK(olen == 2, "with no body, got %zu", olen);
        printf("  ok   an answer that does not fit is refused, not truncated\n");
    }

    printf("---\nethapp: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
