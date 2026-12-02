/* apdu.h — Ledger's APDU-over-HID framing.
 *
 * The transport a Ledger speaks over USB HID: an APDU is length-prefixed and
 * cut into fixed-size reports, each carrying a 5-byte header. This is the
 * layer MetaMask's `@ledgerhq/devices` talks, so it is the layer we have to
 * reproduce byte for byte.
 *
 * Taken from the client implementation (ledgerjs `hid-framing.ts`) rather than
 * from a specification: Ledger's own `ethapp.adoc` is gone from its repository
 * and the published transport docs carry none of this. The client code is the
 * better authority anyway — it is what will actually be talking to us.
 *
 *   offset 0..1   channel id, big-endian
 *   offset 2      tag, 0x05 for an APDU
 *   offset 3..4   sequence index, big-endian, from 0
 *   offset 5..6   total APDU length, big-endian — FIRST PACKET ONLY
 *   offset 7..    APDU bytes                     (first packet: 57 of them)
 *   offset 5..    APDU bytes                     (continuations: 59)
 *
 * The length prefix does not count itself. The stream is zero-padded out to a
 * whole number of blocks.
 *
 * **The channel id is echoed, never assumed.** It is not a constant in the
 * framing code: the transport picks it and the client REJECTS any reply whose
 * first two bytes do not match what it sent ("Invalid channel"). A device that
 * hardcoded the 0x0101 one often sees in examples would work with some hosts
 * and silently fail with others. So `apdu_reasm` records the channel from the
 * request and `apdu_frame` writes that value back.
 */
#ifndef EITA_LEDGER_APDU_H
#define EITA_LEDGER_APDU_H
#include <stdint.h>
#include <stddef.h>

#define APDU_REPORT_LEN   64          /* one USB HID report */
#define APDU_HEADER_LEN    5
#define APDU_TAG        0x05

/* First packet gives up two more bytes to the length prefix. */
#define APDU_FIRST_CAP   (APDU_REPORT_LEN - APDU_HEADER_LEN - 2)   /* 57 */
#define APDU_CONT_CAP    (APDU_REPORT_LEN - APDU_HEADER_LEN)       /* 59 */

/* The largest APDU we will assemble. A Ledger's own limit is far smaller, but
   a transaction's RLP arrives in chunks of ~255 bytes and this bounds one
   chunk plus its header, not the whole transaction. Anything larger is
   REFUSED rather than truncated: a signer that silently signs a prefix of
   what it was sent is the worst possible outcome here. */
#define APDU_MAX_LEN     1024

typedef enum {
    APDU_MORE = 0,        /* packet accepted, APDU not yet complete */
    APDU_DONE,            /* a complete APDU is in the buffer */
    APDU_E_CHANNEL,       /* a packet from a different channel mid-APDU */
    APDU_E_TAG,           /* not 0x05 */
    APDU_E_SEQUENCE,      /* out of order — a dropped or duplicated report */
    APDU_E_TOO_LONG,      /* declared length over APDU_MAX_LEN */
    APDU_E_SHORT_PACKET,  /* a report shorter than the header */
} ApduStatus;

typedef struct {
    uint8_t  buf[APDU_MAX_LEN];
    uint16_t channel;      /* echoed back in replies */
    uint16_t declared;     /* total APDU length, from the first packet */
    uint16_t have;         /* bytes accumulated */
    uint16_t next_seq;     /* the sequence index expected next */
    uint8_t  started;      /* a first packet has been seen */
} ApduReasm;

void apdu_reasm_init(ApduReasm *r);

/* Feed one HID report. `len` is the report length (64 in practice; a shorter
   one is refused rather than read past). */
ApduStatus apdu_reasm_push(ApduReasm *r, const uint8_t *report, size_t len);

/* Frame `apdu` into `APDU_REPORT_LEN`-byte reports written back to back into
   `out`, using the channel recorded by the reassembler. Returns the number of
   reports, or 0 if `out_cap` is too small. Each report is zero-padded. */
size_t apdu_frame(uint8_t *out, size_t out_cap, uint16_t channel,
                  const uint8_t *apdu, size_t apdu_len);

/* How many reports `apdu_len` bytes will take. */
size_t apdu_frame_count(size_t apdu_len);

#endif
