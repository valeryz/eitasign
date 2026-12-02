/* apdu.c — Ledger's APDU-over-HID framing. */
#include "apdu.h"
#include <string.h>

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}

void apdu_reasm_init(ApduReasm *r) {
    memset(r, 0, sizeof *r);
}

ApduStatus apdu_reasm_push(ApduReasm *r, const uint8_t *report, size_t len) {
    if (len < APDU_HEADER_LEN) return APDU_E_SHORT_PACKET;

    uint16_t chan = be16(report);
    uint8_t  tag  = report[2];
    uint16_t seq  = be16(report + 3);

    if (tag != APDU_TAG) return APDU_E_TAG;

    if (seq == 0) {
        /* A sequence-0 packet starts a new APDU. Starting fresh rather than
           refusing matters: if a previous exchange was abandoned halfway — the
           host gave up, or a report was lost — the next request must still be
           answerable. The device would otherwise wedge until power-cycled. */
        if (len < APDU_HEADER_LEN + 2) return APDU_E_SHORT_PACKET;
        uint16_t declared = be16(report + 5);
        if (declared > APDU_MAX_LEN) return APDU_E_TOO_LONG;

        apdu_reasm_init(r);
        r->channel  = chan;
        r->declared = declared;
        r->next_seq = 1;
        r->started  = 1;

        size_t avail = len - (APDU_HEADER_LEN + 2);
        size_t take  = (declared < avail) ? declared : avail;
        memcpy(r->buf, report + APDU_HEADER_LEN + 2, take);
        r->have = (uint16_t)take;
    } else {
        if (!r->started)            return APDU_E_SEQUENCE;
        if (chan != r->channel)     return APDU_E_CHANNEL;
        if (seq != r->next_seq)     return APDU_E_SEQUENCE;
        r->next_seq++;

        size_t avail = len - APDU_HEADER_LEN;
        size_t want  = (size_t)(r->declared - r->have);
        size_t take  = (want < avail) ? want : avail;
        memcpy(r->buf + r->have, report + APDU_HEADER_LEN, take);
        r->have = (uint16_t)(r->have + take);
    }

    return (r->have >= r->declared) ? APDU_DONE : APDU_MORE;
}

size_t apdu_frame_count(size_t apdu_len) {
    if (apdu_len <= APDU_FIRST_CAP) return 1;
    size_t rest = apdu_len - APDU_FIRST_CAP;
    return 1 + (rest + APDU_CONT_CAP - 1) / APDU_CONT_CAP;
}

size_t apdu_frame(uint8_t *out, size_t out_cap, uint16_t channel,
                  const uint8_t *apdu, size_t apdu_len) {
    size_t n = apdu_frame_count(apdu_len);
    if (out_cap < n * APDU_REPORT_LEN) return 0;

    memset(out, 0, n * APDU_REPORT_LEN);
    size_t sent = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t *p = out + i * APDU_REPORT_LEN;
        put_be16(p, channel);
        p[2] = APDU_TAG;
        put_be16(p + 3, (uint16_t)i);

        size_t off, cap;
        if (i == 0) {
            put_be16(p + 5, (uint16_t)apdu_len);
            off = APDU_HEADER_LEN + 2;
            cap = APDU_FIRST_CAP;
        } else {
            off = APDU_HEADER_LEN;
            cap = APDU_CONT_CAP;
        }
        size_t take = apdu_len - sent;
        if (take > cap) take = cap;
        memcpy(p + off, apdu + sent, take);
        sent += take;
    }
    return n;
}
