/* txsign.h — one parser, from the host's bytes to a signed transaction.
 *
 * The device receives a packed description of an EIP-1559 transaction, shows
 * it, and — if the person approves — returns the complete signed RLP.
 *
 * **The device returns the whole signed transaction, not a signature.** The
 * host then only broadcasts. That is the point: what goes on chain is exactly
 * what this device encoded from the fields it displayed, rather than the
 * host's own encoding with a signature pasted on. Two encoders that agree
 * today are two encoders that can disagree later, and the disagreement would
 * be a signature over something nobody saw.
 *
 * The same reason there is ONE parser here rather than one in C and one in
 * Rust for the display: `eita_tx_prepare` fills a view of the fields it
 * actually hashed, and the screen is drawn from that view. A second parser
 * would make "what was shown" and "what was signed" two paths that can drift.
 *
 * Wire format of `packed` — big-endian throughout, no padding:
 *
 *     u64   chain_id
 *     u64   nonce
 *     u256  max_priority_fee        (32 bytes)
 *     u256  max_fee                 (32 bytes)
 *     u64   gas_limit
 *     u8    has_to                  (0 = contract creation)
 *     u8[20] to
 *     u256  value                   (32 bytes)
 *     u32   data_len
 *     u8[]  data
 *
 * No access list: the field exists in the encoder, and a transaction that
 * needs one is refused rather than silently signed without it, which would
 * change the hash.
 */
#ifndef EITA_WALLET_TXSIGN_H
#define EITA_WALLET_TXSIGN_H
#include <stdint.h>
#include <stddef.h>

/* The fixed part: everything up to and including data_len. */
#define TXSIGN_HEADER_LEN (8 + 8 + 32 + 32 + 8 + 1 + 20 + 32 + 4)
/* The largest transaction this will accept. Calldata beyond this is refused,
   not truncated: a truncated transaction is a different transaction. */
#define TXSIGN_MAX_DATA   4096u
#define TXSIGN_MAX_RAW    8192u

typedef enum {
    TXSIGN_OK = 0,
    TXSIGN_E_SHORT,        /* the packed blob is shorter than it claims */
    TXSIGN_E_TOO_BIG,      /* calldata, or the encoding, over the caps */
    TXSIGN_E_ENCODE,       /* the encoder refused */
    TXSIGN_E_SIGN,         /* signing refused */
} TxSignStatus;

/* What was hashed, for the screen to render. Big-endian byte strings so the
   caller formats without needing 256-bit arithmetic. */
typedef struct {
    uint8_t  to[20];
    uint8_t  has_to;
    uint8_t  value[32];
    uint8_t  max_fee[32];
    uint8_t  max_priority_fee[32];
    uint64_t chain_id;
    uint64_t nonce;
    uint64_t gas_limit;
    uint32_t data_len;
    /* The first four bytes of calldata — the function selector — or zero when
       there is no calldata. Shown so a contract call is not displayed as if
       it were a bare transfer. */
    uint8_t  selector[4];
    uint8_t  has_selector;
} EitaTxView;

/* Parse, encode the signing payload, and keccak it. Fills `view` with the
   fields that were hashed and `out_hash` with what must be signed. */
TxSignStatus eita_tx_prepare(const uint8_t *packed, uint32_t packed_len,
                             EitaTxView *view, uint8_t out_hash[32]);

/* The signed transaction, ready to broadcast. Re-parses the SAME packed bytes
   and re-encodes, so the signature and the payload come from one description;
   `r`, `s` and `recid` must be over the hash `eita_tx_prepare` produced from
   these same bytes. */
TxSignStatus eita_tx_assemble(const uint8_t *packed, uint32_t packed_len,
                              const uint8_t r[32], const uint8_t s[32],
                              uint8_t recid,
                              uint8_t *out_raw, uint32_t out_cap,
                              uint32_t *out_len);

#endif
