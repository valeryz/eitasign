/* test_apdu.c — the HID framing, in both directions.
 *
 * The strongest check here is the round trip: frame an APDU of every length
 * across the packet boundaries, feed the reports back through the
 * reassembler, and require the bytes out to equal the bytes in. Boundaries are
 * where framing goes wrong — 57 is the last APDU that fits one packet, 58 the
 * first that does not, 116 the last that fits two — so every length from 0 to
 * 400 is swept rather than a few chosen by hand.
 */
#include <stdio.h>
#include <string.h>
#include "apdu.h"

static int fails = 0;

#define CHECK(cond, ...) do { if (!(cond)) { printf("  FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

int main(void) {
    /* ---- the layout the client expects ------------------------------- */
    printf("packet layout:\n");
    {
        uint8_t apdu[3] = { 0xe0, 0x06, 0x00 };
        uint8_t out[APDU_REPORT_LEN * 2];
        size_t n = apdu_frame(out, sizeof out, 0x0101, apdu, sizeof apdu);
        CHECK(n == 1, "3 bytes should be one report, got %zu", n);
        CHECK(out[0] == 0x01 && out[1] == 0x01, "channel big-endian at 0..1");
        CHECK(out[2] == 0x05, "tag 0x05 at offset 2, got 0x%02x", out[2]);
        CHECK(out[3] == 0 && out[4] == 0, "sequence 0 at 3..4");
        CHECK(out[5] == 0 && out[6] == 3, "length big-endian at 5..6, got %02x%02x",
              out[5], out[6]);
        CHECK(memcmp(out + 7, apdu, 3) == 0, "APDU starts at offset 7");
        /* padding */
        int padded = 1;
        for (size_t i = 10; i < APDU_REPORT_LEN; i++) if (out[i]) padded = 0;
        CHECK(padded, "the rest of the report is zero-padded");
        printf("  ok   channel/tag/seq/length offsets and padding\n");
    }

    /* ---- the channel is echoed, not assumed -------------------------- */
    printf("channel handling:\n");
    {
        /* A host that picks a random channel — webhid does — must get its own
           channel back, or its reader throws "Invalid channel". */
        uint8_t req[APDU_REPORT_LEN] = {0};
        req[0] = 0xbe; req[1] = 0xef; req[2] = APDU_TAG;
        req[5] = 0; req[6] = 2; req[7] = 0xe0; req[8] = 0x06;
        ApduReasm r;
        apdu_reasm_init(&r);
        CHECK(apdu_reasm_push(&r, req, sizeof req) == APDU_DONE, "2-byte APDU completes");
        CHECK(r.channel == 0xbeef, "channel recorded, got 0x%04x", r.channel);

        uint8_t resp[APDU_REPORT_LEN];
        uint8_t body[2] = { 0x90, 0x00 };
        apdu_frame(resp, sizeof resp, r.channel, body, 2);
        CHECK(resp[0] == 0xbe && resp[1] == 0xef, "the reply echoes 0xbeef");
        printf("  ok   an arbitrary channel is recorded and echoed\n");
    }

    /* ---- round trip over every length across the boundaries ---------- */
    printf("round trip, lengths 0..400:\n");
    {
        int bad = 0;
        for (size_t len = 0; len <= 400; len++) {
            uint8_t apdu[400];
            for (size_t i = 0; i < len; i++) apdu[i] = (uint8_t)(i * 31 + 7);

            uint8_t reports[APDU_REPORT_LEN * 16];
            size_t n = apdu_frame(reports, sizeof reports, 0x1234, apdu, len);
            if (n != apdu_frame_count(len)) { bad++; continue; }

            ApduReasm r;
            apdu_reasm_init(&r);
            ApduStatus st = APDU_MORE;
            for (size_t i = 0; i < n; i++)
                st = apdu_reasm_push(&r, reports + i * APDU_REPORT_LEN, APDU_REPORT_LEN);

            if (st != APDU_DONE) { printf("  len %zu: status %d\n", len, st); bad++; continue; }
            if (r.have != len)   { printf("  len %zu: have %u\n", len, r.have); bad++; continue; }
            if (len && memcmp(r.buf, apdu, len) != 0) {
                printf("  len %zu: payload differs\n", len); bad++; continue;
            }
        }
        if (bad) { printf("  FAIL %d lengths failed\n", bad); fails++; }
        else printf("  ok   401 lengths frame and reassemble identically\n");
    }

    /* ---- the boundaries, named -------------------------------------- */
    printf("packet counts:\n");
    CHECK(apdu_frame_count(0) == 1, "an empty APDU is still one report");
    CHECK(apdu_frame_count(57) == 1, "57 is the last that fits one report");
    CHECK(apdu_frame_count(58) == 2, "58 needs two");
    CHECK(apdu_frame_count(57 + 59) == 2, "116 is the last that fits two");
    CHECK(apdu_frame_count(57 + 59 + 1) == 3, "117 needs three");
    printf("  ok   57/58/116/117\n");

    /* ---- malformed input -------------------------------------------- */
    printf("refusals:\n");
    {
        ApduReasm r;
        uint8_t p[APDU_REPORT_LEN] = {0};

        apdu_reasm_init(&r);
        p[2] = 0x04;                                    /* not an APDU tag */
        CHECK(apdu_reasm_push(&r, p, sizeof p) == APDU_E_TAG, "a wrong tag is refused");

        apdu_reasm_init(&r);
        memset(p, 0, sizeof p);
        p[2] = APDU_TAG;
        CHECK(apdu_reasm_push(&r, p, 4) == APDU_E_SHORT_PACKET,
              "a report shorter than the header is refused");

        /* A declared length over the buffer must be refused, not truncated. A
           signer that signs a prefix of what it was sent is the worst case. */
        apdu_reasm_init(&r);
        memset(p, 0, sizeof p);
        p[2] = APDU_TAG;
        p[5] = 0xff; p[6] = 0xff;                       /* 65535 */
        CHECK(apdu_reasm_push(&r, p, sizeof p) == APDU_E_TOO_LONG,
              "an over-long declared length is refused");

        /* A continuation with no first packet. */
        apdu_reasm_init(&r);
        memset(p, 0, sizeof p);
        p[2] = APDU_TAG; p[3] = 0; p[4] = 1;            /* sequence 1 */
        CHECK(apdu_reasm_push(&r, p, sizeof p) == APDU_E_SEQUENCE,
              "a continuation with no start is refused");

        /* A skipped sequence number — a dropped report. */
        {
            uint8_t apdu[200];
            for (size_t i = 0; i < sizeof apdu; i++) apdu[i] = (uint8_t)i;
            uint8_t reports[APDU_REPORT_LEN * 8];
            size_t n = apdu_frame(reports, sizeof reports, 0x0101, apdu, sizeof apdu);
            CHECK(n >= 3, "200 bytes spans at least 3 reports");
            apdu_reasm_init(&r);
            apdu_reasm_push(&r, reports, APDU_REPORT_LEN);
            /* skip report 1, feed report 2 */
            CHECK(apdu_reasm_push(&r, reports + 2 * APDU_REPORT_LEN, APDU_REPORT_LEN)
                    == APDU_E_SEQUENCE, "a skipped sequence index is refused");
        }

        /* A continuation whose channel changed mid-APDU. */
        {
            uint8_t apdu[100];
            memset(apdu, 0xa5, sizeof apdu);
            uint8_t reports[APDU_REPORT_LEN * 4];
            apdu_frame(reports, sizeof reports, 0x0101, apdu, sizeof apdu);
            apdu_reasm_init(&r);
            apdu_reasm_push(&r, reports, APDU_REPORT_LEN);
            uint8_t *second = reports + APDU_REPORT_LEN;
            second[0] = 0x02;                            /* different channel */
            CHECK(apdu_reasm_push(&r, second, APDU_REPORT_LEN) == APDU_E_CHANNEL,
                  "a channel change mid-APDU is refused");
        }
        printf("  ok   tag, short report, over-long, orphan, gap, channel change\n");
    }

    /* ---- recovery after an abandoned exchange ------------------------ */
    printf("recovery:\n");
    {
        /* A host that gives up halfway must not wedge the device: the next
           sequence-0 packet starts a fresh APDU. */
        uint8_t apdu[200];
        memset(apdu, 0x5a, sizeof apdu);
        uint8_t reports[APDU_REPORT_LEN * 8];
        apdu_frame(reports, sizeof reports, 0x0101, apdu, sizeof apdu);

        ApduReasm r;
        apdu_reasm_init(&r);
        apdu_reasm_push(&r, reports, APDU_REPORT_LEN);   /* start, then abandon */

        uint8_t fresh[APDU_REPORT_LEN] = {0};
        fresh[0] = 0x01; fresh[1] = 0x01; fresh[2] = APDU_TAG;
        fresh[5] = 0; fresh[6] = 2; fresh[7] = 0xe0; fresh[8] = 0x06;
        CHECK(apdu_reasm_push(&r, fresh, sizeof fresh) == APDU_DONE,
              "a new sequence-0 packet starts over");
        CHECK(r.have == 2 && r.buf[0] == 0xe0 && r.buf[1] == 0x06,
              "and carries only the new APDU");
        printf("  ok   an abandoned exchange does not wedge the reassembler\n");
    }

    printf("---\napdu: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
