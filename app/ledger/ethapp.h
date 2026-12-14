/* ethapp.h — the Ledger Ethereum app's APDU commands, as a device.
 *
 * Sits on apdu.c's framing and answers what MetaMask asks. The commands and
 * their field layouts come from the client implementation (ledgerjs
 * `hw-app-eth`), because Ledger's own `ethapp.adoc` is 404 on its repository
 * and the published docs carry none of it.
 *
 * Everything the device can actually DO arrives through `EthHooks`, so this
 * file is pure protocol: it parses, it refuses, it formats, and it never
 * touches a key or a screen. That is what makes it testable on a workstation
 * with stub hooks, which is where protocol bugs are cheap to find.
 *
 * WHERE I AM GUESSING, AND WHY IT IS MARKED
 * -----------------------------------------
 * Two details live in hw-app-eth's `utils` module, which I could not read:
 *
 *   1. SIGN_TRANSACTION's first chunk — whether the derivation path precedes
 *      the transaction bytes. Implemented as path-then-RLP, which is what
 *      every other command in the set does and what the response layout
 *      implies. `ETHAPP_ASSUMES_PATH_FIRST` marks it.
 *   2. The `v` byte for typed (EIP-2718) transactions. A legacy transaction
 *      gets EIP-155's recid + chainid*2 + 35; a typed one is believed to want
 *      the bare parity. Getting this wrong yields a signature that verifies
 *      locally and is REJECTED on chain, so `eth_v_for_tx` is one function
 *      with the rule in one place, to be checked against a real MetaMask.
 */
#ifndef EITA_LEDGER_ETHAPP_H
#define EITA_LEDGER_ETHAPP_H
#include <stdint.h>
#include <stddef.h>

/* The BOLOS dashboard class. A host asks the dashboard which application is
   running before it will talk to one, and treats a refusal as "the device is
   locked, or the wrong app is open" — which is the prompt a user then sees. */
#define ETHAPP_CLA_DASHBOARD    0xb0
#define ETHAPP_INS_APP_VERSION  0x01

#define ETHAPP_CLA              0xe0
#define ETHAPP_INS_GET_ADDRESS  0x02
#define ETHAPP_INS_SIGN_TX      0x04
#define ETHAPP_INS_GET_CONFIG   0x06
#define ETHAPP_INS_SIGN_MSG     0x08
/* EIP-712. 0x0C is the one a host reaches for first: it sends only the two
   32-byte hashes and asks for a signature, which is blind signing by
   construction — there is nothing to display. 0x1A and 0x1C stream the struct
   definitions and values for a device that can hash them itself; this device
   can (eip712.h), so whether a host uses them is worth knowing, and they are
   logged if they arrive. */
#define ETHAPP_INS_SIGN_712      0x0c
#define ETHAPP_INS_712_STRUCT_DEF  0x1a
#define ETHAPP_INS_712_STRUCT_IMPL 0x1c

/* A WITNESS BUNDLE, in chunks. Not a Ledger instruction -- no stock client
   sends it -- so it sits at 0xf0, well clear of the range their app uses, and
   a host that never sends it simply gets no simulation.

   P1 is ETHAPP_P1_FIRST for the opening chunk and ETHAPP_P1_MORE after, the
   same convention as 0x04. The bundle can be tens of kilobytes (37 KB for one
   Safe call), so it cannot ride along with the transaction: APDU_MAX_LEN is
   1024 and the transaction's own cap is smaller still.

   The device accepts these bytes without believing any of them. wit_verify
   walks every proof in the bundle against the block's state root before a
   single opcode runs, and wit_sim additionally requires that the transaction
   inside the bundle be the SAME BYTES as the one being signed. A bundle for
   a different transaction would otherwise render a true effect for something
   nobody is signing, which is worse than showing no effect at all. */
#define ETHAPP_INS_WITNESS       0xf0

/* P1 for 0xf0. FIRST/MORE carry bundle bytes; VERDICT carries none and asks
   instead what the LAST simulation decided -- the status the screen was drawn
   from, and the counts behind it.

   This exists because the screen is the only place that answer appears, and a
   screen cannot be read by a test. Without it, "the device simulated this"
   rests on a photograph. It reports, it does not decide: the bytes come from
   a SimResult the device has already finished acting on, so a host that lies
   about them changes nothing the user saw. */
#define ETHAPP_P1_VERDICT   0x40
/* P1 = 0x60: which build is on the board, as the ASCII marker the app logs.
 *
 * Not a nicety. Most of a day was lost to reading a log file that had stopped
 * being written hours earlier, and so to not knowing which image was running
 * while reasoning about why it misbehaved. A device that cannot be asked what
 * it is forces every answer to be inferred. */
#define ETHAPP_P1_BUILD     0x60
/* What the serial side-channel's reader has seen: four big-endian u32s --
 * bytes in total, bytes buffered but not yet a frame, bundle bytes
 * assembled, bundle bytes expected. Read-only, and a measurement rather
 * than a control: three evenings of this channel went into inferring what
 * the device received from what the host sent. */
#define ETHAPP_P1_LINK      0x70
/* Bytes of the verdict per page. One HID report carries 57 in its first
   frame; 48 leaves room and keeps the arithmetic obvious. */
#define ETHAPP_VERDICT_PAGE 48

/* "I can serve witnesses." Sent once, with no data.
 *
 * The device cannot call a host: USB HID is polled by the host, and the
 * Ledger transport is strictly request/response, so there is no frame the
 * device may send unbidden. A callback therefore has to be a REFUSAL the host
 * knows how to answer -- the device replies SW_WITNESS_NEEDED to a signing
 * request it has no witness for, the host fetches a witness for exactly those
 * bytes, pushes it, and asks again.
 *
 * Gated on this announcement so a stock Ledger host never meets the new
 * status. MetaMask and the Safe UI send 0x04 and expect a signature or a
 * refusal; answering them with a question would break them, and a device that
 * breaks every existing host in order to be more honest with one is not more
 * honest, just unusable. Without the announcement the device falls back to
 * what it did before: show what it can prove from the bytes alone, and say
 * on-screen that nothing was simulated. */
#define ETHAPP_P1_ANNOUNCE  0x20

/* P1 for 0x0C. */
/* 0x0c selects its variant with P2; P1 is always zero. Named for what they
   are rather than for P1, because getting this backwards turns a
   "command not supported" into a "wrong length". */
#define ETHAPP_P2_712_LEGACY    0x00   /* the two hashes follow the path */
#define ETHAPP_P2_712_FULL      0x01   /* sign what 0x1a / 0x1c streamed */

/* P1 for SIGN_TRANSACTION. */
#define ETHAPP_P1_FIRST     0x00
#define ETHAPP_P1_MORE      0x80

/* 0x04 has THREE modes, selected by P2, and the difference is whether the
   device signs:
     SIGN  — chunks arrive and the last one signs. One round trip.
     STORE — chunks arrive and the device signs NOTHING; the client expects
             an empty success. Signing here would put a confirmation on
             screen for a transaction the host has not asked to sign yet,
             and the signature would be thrown away.
     START — an empty command that signs what STORE accumulated.
   The store/start pair exists so a client can push the transaction, send
   whatever context it has (token names, plugins, descriptors), and only
   then ask for a signature. Treating all three as SIGN means approving on
   the last stored chunk and then failing START, which is exactly what it
   looks like: it signs, and then the host reports an error. */
#define ETHAPP_P2_TX_SIGN   0x00
#define ETHAPP_P2_TX_STORE  0x01
#define ETHAPP_P2_TX_START  0x02

/* Status words. 0x9000 and the 0x6xxx shapes below are the ISO 7816 values
   the client recognises; only 0x9000, 0x6a80 and 0x6d00 were visible in the
   client source I read, the rest are the standard meanings. */
#define SW_OK               0x9000
#define SW_DENIED           0x6985   /* the user refused */
#define SW_WRONG_DATA       0x6a80
#define SW_WRONG_LENGTH     0x6700
#define SW_INS_UNSUPPORTED  0x6d00
#define SW_CLA_UNSUPPORTED  0x6e00
#define SW_DEVICE_FAILURE   0x6f00
/* The device wants a witness for THIS transaction before it will show anyone
   a screen about it. Not an error: the host is being asked a question.
   See ETHAPP_P1_ANNOUNCE for why a stock host never receives it. */
#define SW_WITNESS_NEEDED   0x6e10

#define ETHAPP_MAX_PATH   8
/* A whole transaction, accumulated across chunks. Legacy transfers are ~110
   bytes and an ERC-20 call ~180; this holds a large contract call without
   pretending to hold an arbitrary one. Over this, the exchange is REFUSED —
   never truncated, because a signature over a prefix of a transaction is a
   signature over a different transaction. */
#define ETHAPP_MAX_TX     2048

typedef struct {
    /* Derive the address at `path`. Return 0 on success. */
    int (*address)(void *ctx, uint8_t out[20], const uint32_t *path, uint32_t n);
    /* Sign `hash` with the key at `path`. Return 0 on success. */
    int (*sign)(void *ctx, uint8_t r[32], uint8_t s[32], uint8_t *recid,
                const uint32_t *path, uint32_t n, const uint8_t hash[32]);
    /* The uncompressed public key (65 bytes) at `path`. Return 0 on success. */
    int (*pubkey)(void *ctx, uint8_t out[65], const uint32_t *path, uint32_t n);
    /* The public key and the chain code, for P2=1. Return 0 on success. */
    int (*pubkey_chain)(void *ctx, uint8_t out_pub[65], uint8_t out_chain[32],
                        const uint32_t *path, uint32_t n);

    /* Ask the user to approve showing this address. Return non-zero to
       approve. Called only when the host sets P1=0x01, which is what MetaMask
       does when a human is adding an account. */
    int (*confirm_address)(void *ctx, const uint8_t addr[20]);

    /* Ask the user to approve signing typed data given only its two hashes.
       Return non-zero to approve. The device cannot say what the message
       means here — see ETHAPP_INS_SIGN_712 — so this hook's screen has to be
       honest about that rather than dress two hashes up as a summary. */
    int (*confirm_typed_hashes)(void *ctx, const uint8_t domain[32],
                                const uint8_t hash_struct[32],
                                const uint32_t *path, uint32_t n);

    /* Take one chunk of a witness bundle. `first` resets the accumulator.
       Return 0 to accept. The buffer lives on the other side of this hook so
       the firmware is not carrying a worst-case bundle in .bss for the sake
       of a command most hosts never send. Optional: a null pointer here makes
       0xf0 report "instruction not supported", which is the truth. */
    int (*witness_chunk)(void *ctx, int first, const uint8_t *data, size_t len);

    /* One PAGE of what the last simulation decided, selected by P2. Writes at
       most `cap` bytes and sets `*len`; returns 0 on success, and an empty
       page for an index past the end, which is how a host knows to stop.
       Optional, like witness_chunk.

       Paged because the device drops reports beyond about five in a single
       reply -- the bao1x HID transmit path, not this layer -- and a verdict
       carrying eight changes is eighteen. One report per page is a size the
       transport is known to carry, and costs a round trip of about ten
       milliseconds each on a command nobody is waiting on. */
    /* The build marker, ASCII, no terminator. Optional: NULL means the host
     * is told the instruction is unsupported, which is the honest answer. */
    int (*build_marker)(void *ctx, uint8_t *out, size_t cap, size_t *out_len);
    /* Optional, like the rest: null means the host is told the instruction
     * is unsupported rather than given a made-up answer. */
    int (*link_stats)(void *ctx, uint8_t *out, size_t cap, size_t *out_len);
    int (*witness_verdict)(void *ctx, uint8_t page, uint8_t *out, size_t cap,
                           size_t *len);

    /* The host says it can serve witnesses. Optional. */
    void (*witness_announce)(void *ctx);

    /* Does this transaction need a witness the device does not have?
       Non-zero means confirm_tx would have to show an unsimulated screen and
       the host has announced it can do better, so 0x04 answers
       SW_WITNESS_NEEDED instead of asking the user. Optional: without it, the
       device never asks for anything. */
    int (*witness_wanted)(void *ctx, const uint8_t *raw, size_t len);

    /* Ask the user to approve signing. `raw` is the complete transaction as
       the host sent it. Return non-zero to approve.
       This is where the engine runs: simulate against the witness, render the
       effect, wait for the buttons. A hook that returns 1 without asking is a
       blind signer, which is the thing this project exists not to be. */
    int (*confirm_tx)(void *ctx, const uint8_t *raw, size_t len,
                      const uint32_t *path, uint32_t n);

    void *ctx;
} EthHooks;

/* Per-connection state: the transaction accumulated across chunks. */
typedef struct {
    uint8_t  tx[ETHAPP_MAX_TX];
    uint16_t tx_len;
    uint32_t path[ETHAPP_MAX_PATH];
    uint8_t  path_len;
    uint8_t  in_progress;
    /* Set once STORE has accumulated a complete transaction, so START knows
       there is something to sign and does not sign a partial one. */
    uint8_t  stored;
} EthSession;

void ethapp_session_init(EthSession *s);

/* Handle one complete APDU. Writes the response body followed by the two
   status bytes into `out`, and sets `*out_len`. Always produces a response —
   a refusal is a status word, never silence, because a host left waiting
   cannot tell a refusal from a broken device.
   Returns 0 if a response was written, -1 if `out_cap` was too small. */
int ethapp_handle(EthSession *s, const EthHooks *h,
                  const uint8_t *apdu, size_t len,
                  uint8_t *out, size_t out_cap, size_t *out_len);

/* The reply to CLA 0xb0 INS 0x01 on its own, with no session and no hooks.
 *
 * The host POLLS that command once a second and gives the device 800 ms to
 * answer; miss it and the device is taken for disconnected, mid-operation.
 * Meanwhile a confirmation screen holds this device for as long as a person
 * takes to decide. So the firmware has to answer the heartbeat from inside
 * that wait, and it must not re-enter `ethapp_handle` to do it — the session
 * is borrowed and a hook is on the stack.
 *
 * Hence this: the same bytes, from the same code, reachable on its own. It
 * reads nothing and writes nothing but `out`, so calling it during a
 * confirmation is safe. */
int ethapp_app_version_reply(uint8_t *out, size_t out_cap, size_t *out_len);

/* Is `buf` a complete RLP item (or EIP-2718 typed envelope)? Returns 1 when
   the declared length is present, 0 when more bytes are needed, -1 when the
   encoding is malformed. How the device knows a chunked transaction has
   finished arriving: the host does not say. */
int ethapp_tx_complete(const uint8_t *buf, size_t len);

/* The `v` byte to report. `type` is 0 for legacy, else the EIP-2718 type. */
uint64_t eth_v_for_tx(uint8_t recid, uint64_t chain_id, uint8_t type);

#endif
