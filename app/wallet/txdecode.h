/* txdecode.h — read a host's transaction, and PROVE the reading faithful.
 *
 * A host sends an EIP-1559 transaction as encoded bytes. To say what it does,
 * the device must decode it — and a decoder is the one thing this project has
 * avoided everywhere else, because a field read into the wrong slot produces
 * a plausible screen and a signature over something else.
 *
 * The resolution is not to trust the decode but to CHECK it: decode to
 * fields, re-encode those fields with the same encoder that builds what is
 * signed, and require the result to equal the bytes that arrived, byte for
 * byte. A decode that survives that cannot have misread a field — any
 * misreading changes the encoding. So the displayed fields are not trusted
 * output, they are output with a proof attached.
 *
 * That is also why this uses `wit_tx_crosscheck` rather than its own
 * comparison: the re-encoding has to come from the encoder that produces the
 * signing payload, or the check would be against a second encoder and prove
 * only that two of them agree.
 *
 * What it refuses, rather than approximates:
 *
 *   - anything that is not an EIP-1559 (type 2) transaction
 *   - a non-empty access list (the encoder supports one, this reader does
 *     not build it; the cross-check would fail anyway, but a named refusal
 *     beats a mismatch)
 *   - calldata beyond TXSIGN_MAX_DATA
 *   - any encoding whose re-encoding differs
 */
#ifndef EITA_WALLET_TXDECODE_H
#define EITA_WALLET_TXDECODE_H
#include <stdint.h>
#include "txsign.h"

typedef enum {
    TXDEC_OK = 0,
    TXDEC_E_TYPE,         /* not 0x02 */
    TXDEC_E_RLP,          /* malformed, truncated, or not nine fields */
    TXDEC_E_ACCESS_LIST,  /* a non-empty access list */
    TXDEC_E_TOO_BIG,      /* calldata over the cap */
    TXDEC_E_MISMATCH,     /* re-encoding did not reproduce the input */
} TxDecStatus;

/* Decode the SIGNING PAYLOAD a host sends (`0x02 || rlp([...9 fields...])`),
   check it by re-encoding, and fill `view` with what it says. `view` is
   meaningful only on TXDEC_OK. */
TxDecStatus eita_tx_decode(const uint8_t *raw, uint32_t len, EitaTxView *view);

/* A human-readable reason, for the screen. */
const char *eita_tx_decode_reason(TxDecStatus st);

#endif
