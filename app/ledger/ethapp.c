/* ethapp.c — the Ledger Ethereum app's commands, as a device. */
#include "ethapp.h"
#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);
/* eip712.h — the 0x19 0x01 ‖ domain ‖ struct hash. */
void eip712_signing_hash(uint8_t out[32], const uint8_t domain[32],
                         const uint8_t hash_struct[32]);

/* Supplied by the firmware: records an APDU this file does not answer, so an
   unknown host probe shows up in the device log instead of as an unexplained
   refusal on the host's screen. */
void ethapp_log_unhandled(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2);

void ethapp_session_init(EthSession *s) {
    memset(s, 0, sizeof *s);
}

/* ---- small helpers ----------------------------------------------------- */

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}

/* Write a body plus status word. Returns 0, or -1 if it would not fit. */
static int reply(uint8_t *out, size_t out_cap, size_t *out_len,
                 const uint8_t *body, size_t body_len, uint16_t sw) {
    if (out_cap < body_len + 2) return -1;
    if (body_len) memcpy(out, body, body_len);
    put_be16(out + body_len, sw);
    *out_len = body_len + 2;
    return 0;
}

static int status_only(uint8_t *out, size_t out_cap, size_t *out_len, uint16_t sw) {
    return reply(out, out_cap, out_len, NULL, 0, sw);
}

/* The derivation path: one count byte then that many 4-byte big-endian
   indices, hardened indices carrying the high bit. Same encoding every
   command in the set uses. */
static int parse_path(const uint8_t *p, size_t len, uint32_t *path, uint8_t *n,
                      size_t *consumed) {
    if (len < 1) return -1;
    uint8_t count = p[0];
    if (count == 0 || count > ETHAPP_MAX_PATH) return -1;
    if (len < (size_t)1 + 4u * count) return -1;
    for (uint8_t i = 0; i < count; i++) {
        const uint8_t *q = p + 1 + 4 * i;
        path[i] = ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16)
                | ((uint32_t)q[2] << 8)  |  (uint32_t)q[3];
    }
    *n = count;
    *consumed = 1 + 4u * count;
    return 0;
}

/* Lowercase hex ASCII, no 0x — the form the client expects and then prefixes
   itself. Not EIP-55 checksummed: the client does not ask for it, and a
   checksum this device computed would be checking its own arithmetic. */
static void hex_ascii(char *out, const uint8_t *p, size_t n) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = d[p[i] >> 4];
        out[2 * i + 1] = d[p[i] & 0x0f];
    }
}

/* ---- RLP: has the whole transaction arrived? --------------------------- */

int ethapp_tx_complete(const uint8_t *buf, size_t len) {
    if (len == 0) return 0;

    size_t off = 0;
    /* EIP-2718: a leading byte below 0x80 is a transaction type, and the RLP
       list follows it. 0xc0 and up is a legacy RLP list. Between them (0x80
       to 0xbf) is an RLP string, which no transaction starts with. */
    if (buf[0] <= 0x7f) {
        off = 1;
        if (len < 2) return 0;
    }

    uint8_t b = buf[off];
    if (b < 0xc0) return -1;            /* not a list: malformed */

    size_t total;
    if (b <= 0xf7) {
        total = off + 1 + (size_t)(b - 0xc0);
    } else {
        size_t nlen = (size_t)(b - 0xf7);
        if (nlen > 4) return -1;        /* a length over 2^32: not a real tx */
        if (len < off + 1 + nlen) return 0;
        size_t payload = 0;
        for (size_t i = 0; i < nlen; i++) payload = (payload << 8) | buf[off + 1 + i];
        /* A canonical long form never encodes a length under 56. */
        if (payload < 56) return -1;
        total = off + 1 + nlen + payload;
    }
    if (len < total) return 0;
    /* More bytes than the encoding declares means the host sent something we
       do not understand; refusing beats signing the prefix we do. */
    return (len == total) ? 1 : -1;
}

uint64_t eth_v_for_tx(uint8_t recid, uint64_t chain_id, uint8_t type) {
    /* Legacy: EIP-155. Typed (EIP-2718): the bare parity — the chain id is
       already inside the signed payload, so replay protection does not ride
       on v. MARKED AS AN ASSUMPTION in ethapp.h: it comes from hw-app-eth's
       `getV`, which I could not read. One function, one rule, one place to
       correct it. */
    return (type == 0) ? ((uint64_t)recid + chain_id * 2 + 35) : (uint64_t)recid;
}

/* ---- the commands ------------------------------------------------------ */

/* "Which app is running?" — the dashboard probe.
 *
 * VERIFIED against @ledgerhq/device-management-kit's GetAppAndVersionCommand,
 * which is what both MetaMask and Safe now use to talk to this device. Its
 * parser reads: a format byte that must be 1, then name and version as
 * length-prefixed ASCII, then an OPTIONAL length-prefixed flags field — it
 * stops cleanly if nothing follows the version. The layout below matches.
 *
 * This is also the command the host POLLS. The device session refresher fires
 * every 1000 ms and gives the device 800 ms to answer (PINGER_TIMEOUT); miss
 * that and the host decides the device is gone. Anything that blocks this
 * loop for longer — a 2.2 s full e-paper refresh, a wait for a button —
 * therefore looks like a disconnection, which is a property of the UI code
 * and not of this reply.
 */
static int cmd_app_version(uint8_t *out, size_t out_cap, size_t *out_len) {
    static const char NAME[] = "Ethereum";
    static const char VERSION[] = "1.10.4";
    uint8_t body[1 + 1 + sizeof NAME + 1 + sizeof VERSION + 1 + 1];
    size_t n = 0;
    body[n++] = 1;                                   /* format */
    body[n++] = (uint8_t)(sizeof NAME - 1);
    memcpy(body + n, NAME, sizeof NAME - 1);
    n += sizeof NAME - 1;
    body[n++] = (uint8_t)(sizeof VERSION - 1);
    memcpy(body + n, VERSION, sizeof VERSION - 1);
    n += sizeof VERSION - 1;
    body[n++] = 1;                                   /* flags length */
    body[n++] = 0;                                   /* flags */
    return reply(out, out_cap, out_len, body, n, SW_OK);
}

int ethapp_app_version_reply(uint8_t *out, size_t out_cap, size_t *out_len) {
    return cmd_app_version(out, out_cap, out_len);
}

static int cmd_get_config(uint8_t *out, size_t out_cap, size_t *out_len) {
    /* flags, then major.minor.patch as three decimal bytes.
     *
     * The VERSION has to be a plausible modern one. A host compares it to
     * decide which features it may use, and the 1.0.0 this first reported is
     * older than any shipped Ethereum app — enough for a host to take a
     * legacy path or refuse outright. It also disagreed with the 1.10.4 the
     * dashboard reply gives, and a device that answers two different versions
     * to two questions is a device a host cannot reason about.
     *
     * Bit 0 is arbitraryDataEnabled — MetaMask's "blind signing". It is set,
     * and that is the accurate answer TODAY: this device will currently sign
     * a transaction whose fields it has not decoded, saying so on its own
     * screen. Reporting it clear would be a claim about a capability the
     * device does not yet have, and would leave a host telling the user to
     * enable a setting that does not exist here — stuck, with no screen to
     * decide at.
     *
     * The screen is the consent surface, not this bit. When the decoder and
     * its re-encode cross-check land, the warning goes away because the
     * fields are shown; this flag stays set, because the device still signs
     * contract calls. */
    const uint8_t body[4] = { 0x01, 1, 10, 4 };
    return reply(out, out_cap, out_len, body, sizeof body, SW_OK);
}

static int cmd_get_address(const EthHooks *h, uint8_t p1, uint8_t p2,
                           const uint8_t *data, size_t dlen,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    uint32_t path[ETHAPP_MAX_PATH];
    uint8_t n = 0;
    size_t used = 0;
    if (parse_path(data, dlen, path, &n, &used) != 0)
        return status_only(out, out_cap, out_len, SW_WRONG_DATA);

    /* P2=1 asks for the chain code as well. A host needs it to derive the
       account's addresses itself — it is how MetaMask enumerates accounts,
       and it asks for the ACCOUNT-level node (four path components) rather
       than a single address. Refusing it, as this did at first, leaves the
       host reading 32 bytes that are not there. */
    const int want_chain = (p2 == 0x01);
    uint8_t pub[65];
    uint8_t chain[32];
    uint8_t addr[20];
    memset(chain, 0, sizeof chain);

    if (want_chain) {
        if (!h->pubkey_chain ||
            h->pubkey_chain(h->ctx, pub, chain, path, n) != 0)
            return status_only(out, out_cap, out_len, SW_DEVICE_FAILURE);
    } else if (h->pubkey(h->ctx, pub, path, n) != 0) {
        return status_only(out, out_cap, out_len, SW_DEVICE_FAILURE);
    }
    if (h->address(h->ctx, addr, path, n) != 0)
        return status_only(out, out_cap, out_len, SW_DEVICE_FAILURE);

    /* P1=0x01 means the host wants the human to see it before it is used. */
    if (p1 == 0x01 && h->confirm_address &&
        !h->confirm_address(h->ctx, addr))
        return status_only(out, out_cap, out_len, SW_DENIED);

    uint8_t body[1 + 65 + 1 + 40 + 32];
    size_t n_body = 0;
    body[n_body++] = 65;
    memcpy(body + n_body, pub, 65);
    n_body += 65;
    body[n_body++] = 40;
    hex_ascii((char *)body + n_body, addr, 20);
    n_body += 40;
    if (want_chain) {
        memcpy(body + n_body, chain, 32);
        n_body += 32;
    }
    return reply(out, out_cap, out_len, body, n_body, SW_OK);
}

/* EIP-712 from its two hashes.
 *
 * The host sends the derivation path, then domainSeparator and hashStruct.
 * Those are all it sends: the device receives no field, no type and no
 * value, so it CANNOT say what is being signed. That is a property of this
 * command, not a shortcoming of this implementation, and the only honest
 * response is a screen that says so and shows the hashes.
 *
 * It is supported because refusing it means refusing every typed-data
 * signature a host asks for this way — including every Safe transaction —
 * and a wallet that cannot sign is not safer, it is unused. The device warns;
 * the person decides.
 */
/* 0xf0 -- one chunk of a witness bundle.

   Deliberately thin: it checks P1, hands the bytes to the hook, and says
   nothing about whether they are true. Verification happens later, all at
   once, against the block's state root -- there is nothing useful a chunk
   boundary could check, and a per-chunk check would only create the
   impression that accepted chunks were believed.

   The reply is a bare status word. A client sends N of these and then signs;
   if it never sends them, confirm_tx finds no bundle and says the effect is
   unexamined, which is what a wallet should say. */
static int cmd_witness(const EthHooks *h, uint8_t p1, uint8_t p2,
                       const uint8_t *data, uint16_t dlen,
                       uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (p1 == ETHAPP_P1_ANNOUNCE) {
        if (!h->witness_announce)
            return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
        if (dlen != 0)
            return status_only(out, out_cap, out_len, SW_WRONG_LENGTH);
        h->witness_announce(h->ctx);
        return status_only(out, out_cap, out_len, SW_OK);
    }
    if (p1 == ETHAPP_P1_BUILD) {
        size_t n = 0;
        if (!h->build_marker)
            return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
        if (out_cap < 2 || h->build_marker(h->ctx, out, out_cap - 2, &n) != 0)
            return status_only(out, out_cap, out_len, SW_WRONG_DATA);
        out[n] = (uint8_t)(SW_OK >> 8);
        out[n + 1] = (uint8_t)(SW_OK & 0xff);
        *out_len = n + 2;
        return 0;
    }
    if (p1 == ETHAPP_P1_LINK) {
        size_t n = 0;
        if (!h->link_stats)
            return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
        if (dlen != 0)
            return status_only(out, out_cap, out_len, SW_WRONG_LENGTH);
        if (out_cap < 2 || h->link_stats(h->ctx, out, out_cap - 2, &n) != 0)
            return status_only(out, out_cap, out_len, SW_WRONG_DATA);
        out[n] = (uint8_t)(SW_OK >> 8);
        out[n + 1] = (uint8_t)(SW_OK & 0xff);
        *out_len = n + 2;
        return 0;
    }
    if (p1 == ETHAPP_P1_VERDICT) {
        size_t n = 0;
        if (!h->witness_verdict)
            return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
        if (out_cap < 2 || h->witness_verdict(h->ctx, p2, out, out_cap - 2, &n) != 0)
            return status_only(out, out_cap, out_len, SW_WRONG_DATA);
        out[n] = (uint8_t)(SW_OK >> 8);
        out[n + 1] = (uint8_t)(SW_OK & 0xff);
        *out_len = n + 2;
        return 0;
    }
    if (!h->witness_chunk)
        return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
    if (p1 != ETHAPP_P1_FIRST && p1 != ETHAPP_P1_MORE)
        return status_only(out, out_cap, out_len, SW_WRONG_DATA);
    if (h->witness_chunk(h->ctx, p1 == ETHAPP_P1_FIRST, data, dlen) != 0)
        return status_only(out, out_cap, out_len, SW_WRONG_DATA);
    return status_only(out, out_cap, out_len, SW_OK);
}

static int cmd_sign_712_hashes(const EthHooks *h,
                               const uint8_t *data, size_t dlen,
                               uint8_t *out, size_t out_cap, size_t *out_len) {
    uint32_t path[ETHAPP_MAX_PATH];
    uint8_t n = 0;
    size_t used = 0;
    if (parse_path(data, dlen, path, &n, &used) != 0)
        return status_only(out, out_cap, out_len, SW_WRONG_DATA);
    data += used;
    dlen -= used;

    if (dlen != 64)
        return status_only(out, out_cap, out_len, SW_WRONG_LENGTH);

    const uint8_t *domain = data;
    const uint8_t *hs = data + 32;

    if (!h->confirm_typed_hashes ||
        !h->confirm_typed_hashes(h->ctx, domain, hs, path, n))
        return status_only(out, out_cap, out_len, SW_DENIED);

    uint8_t hash[32];
    eip712_signing_hash(hash, domain, hs);

    uint8_t r[32], sg[32], recid = 0;
    if (h->sign(h->ctx, r, sg, &recid, path, n, hash) != 0)
        return status_only(out, out_cap, out_len, SW_DEVICE_FAILURE);

    /* Same shape as a transaction signature: v, r, s. For a message `v` is
       the parity plus 27, which is what a host expects here. */
    uint8_t body[65];
    body[0] = (uint8_t)(recid + 27);
    memcpy(body + 1, r, 32);
    memcpy(body + 33, sg, 32);
    return reply(out, out_cap, out_len, body, sizeof body, SW_OK);
}

/* Confirm and sign whatever the session holds, then clear it. Shared by the
   one-shot SIGN path and by START, so there is one place where a signature
   is produced and one place that asks the person first. */
static int sign_accumulated(EthSession *s, const EthHooks *h,
                            uint8_t *out, size_t out_cap, size_t *out_len) {
    /* The callback. Before anyone is shown anything: a host that said it can
       serve witnesses is asked for one rather than being handed a signature
       over bytes nobody could examine.

       The session is KEPT, not cleared -- the host is expected to come back
       with a witness and ask again, and making it re-send a transaction it
       already sent would be a worse protocol for no gain. Nothing has been
       shown and nothing signed, so there is no consent to invalidate. */
    if (h->witness_wanted && h->witness_wanted(h->ctx, s->tx, s->tx_len))
        return status_only(out, out_cap, out_len, SW_WITNESS_NEEDED);

    if (!h->confirm_tx || !h->confirm_tx(h->ctx, s->tx, s->tx_len,
                                         s->path, s->path_len)) {
        ethapp_session_init(s);
        return status_only(out, out_cap, out_len, SW_DENIED);
    }

    /* The signing hash: keccak over the transaction exactly as sent. For a
       typed transaction that includes the type byte, which is already the
       first byte of what we hold. */
    uint8_t hash[32];
    eita_keccak256(s->tx, s->tx_len, hash);

    uint8_t r[32], sg[32], recid = 0;
    int rc = h->sign(h->ctx, r, sg, &recid, s->path, s->path_len, hash);

    /* The chain id lives inside the transaction; deriving `v` needs it, and
       this layer does not parse RLP fields. So report the recovery id and let
       the caller apply eth_v_for_tx — the client recomputes `v` from the
       chain id it already knows anyway. */
    uint8_t body[65];
    body[0] = recid;
    memcpy(body + 1, r, 32);
    memcpy(body + 33, sg, 32);

    ethapp_session_init(s);
    if (rc != 0) return status_only(out, out_cap, out_len, SW_DEVICE_FAILURE);
    return reply(out, out_cap, out_len, body, sizeof body, SW_OK);
}

static int cmd_sign_tx(EthSession *s, const EthHooks *h, uint8_t p1, uint8_t p2,
                       const uint8_t *data, size_t dlen,
                       uint8_t *out, size_t out_cap, size_t *out_len) {
    /* START carries no transaction: it signs what STORE left behind. */
    if (p2 == ETHAPP_P2_TX_START) {
        if (!s->stored || s->tx_len == 0)
            return status_only(out, out_cap, out_len, SW_WRONG_DATA);
        return sign_accumulated(s, h, out, out_cap, out_len);
    }

    if (p2 != ETHAPP_P2_TX_SIGN && p2 != ETHAPP_P2_TX_STORE)
        return status_only(out, out_cap, out_len, SW_WRONG_DATA);

    if (p1 == ETHAPP_P1_FIRST) {
        ethapp_session_init(s);
        size_t used = 0;
        /* ETHAPP_ASSUMES_PATH_FIRST: the path precedes the transaction bytes
           in the first chunk. See ethapp.h. */
        if (parse_path(data, dlen, s->path, &s->path_len, &used) != 0)
            return status_only(out, out_cap, out_len, SW_WRONG_DATA);
        data += used;
        dlen -= used;
        s->in_progress = 1;
    } else if (p1 == ETHAPP_P1_MORE) {
        if (!s->in_progress)
            return status_only(out, out_cap, out_len, SW_WRONG_DATA);
    } else {
        return status_only(out, out_cap, out_len, SW_WRONG_DATA);
    }

    if ((size_t)s->tx_len + dlen > ETHAPP_MAX_TX) {
        /* Refuse and forget: a half-accumulated transaction must not be
           signable by a later chunk. */
        ethapp_session_init(s);
        return status_only(out, out_cap, out_len, SW_WRONG_LENGTH);
    }
    memcpy(s->tx + s->tx_len, data, dlen);
    s->tx_len = (uint16_t)(s->tx_len + dlen);

    int done = ethapp_tx_complete(s->tx, s->tx_len);
    if (done < 0) {
        ethapp_session_init(s);
        return status_only(out, out_cap, out_len, SW_WRONG_DATA);
    }
    if (done == 0) {
        /* More to come. An empty success is how the client's loop continues. */
        return status_only(out, out_cap, out_len, SW_OK);
    }

    if (p2 == ETHAPP_P2_TX_STORE) {
        /* Complete, and NOT to be signed. The client will send context and
           then START. Nothing goes on screen here: a confirmation for a
           signature nobody asked for teaches a person to approve screens
           that do not correspond to anything. */
        s->stored = 1;
        return status_only(out, out_cap, out_len, SW_OK);
    }

    /* Complete. Ask the human — this is where the engine simulates and the
       screen shows the effect. */
    return sign_accumulated(s, h, out, out_cap, out_len);
}

int ethapp_handle(EthSession *s, const EthHooks *h,
                  const uint8_t *apdu, size_t len,
                  uint8_t *out, size_t out_cap, size_t *out_len) {
    if (len < 4) return status_only(out, out_cap, out_len, SW_WRONG_LENGTH);

    uint8_t cla = apdu[0], ins = apdu[1], p1 = apdu[2];
    uint8_t lc = (len >= 5) ? apdu[4] : 0;
    const uint8_t *data = apdu + 5;
    size_t dlen = (len >= 5) ? (len - 5) : 0;

    /* Lc must agree with what actually arrived. A disagreement means a framing
       bug or a crafted packet, and trusting Lc over the real length is how a
       parser reads past its buffer. */
    if (len >= 5 && lc != dlen)
        return status_only(out, out_cap, out_len, SW_WRONG_LENGTH);

    if (cla == ETHAPP_CLA_DASHBOARD) {
        if (ins == ETHAPP_INS_APP_VERSION)
            return cmd_app_version(out, out_cap, out_len);
        ethapp_log_unhandled(cla, ins, p1, apdu[3]);
        return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
    }

    if (cla != ETHAPP_CLA) {
        ethapp_log_unhandled(cla, ins, p1, apdu[3]);
        return status_only(out, out_cap, out_len, SW_CLA_UNSUPPORTED);
    }

    switch (ins) {
    case ETHAPP_INS_GET_CONFIG:
        return cmd_get_config(out, out_cap, out_len);
    case ETHAPP_INS_GET_ADDRESS:
        return cmd_get_address(h, p1, apdu[3], data, dlen, out, out_cap, out_len);
    case ETHAPP_INS_SIGN_TX:
        return cmd_sign_tx(s, h, p1, apdu[3], data, dlen, out, out_cap, out_len);
    case ETHAPP_INS_SIGN_712:
        /* The variant is in P2, not P1 -- P1 is always zero here. Ledger's
           own client builds this APDU as
               { cla: 0xe0, ins: 0x0c, p1: 0, p2: legacy ? 0 : 1 }
           so keying off P1 made every request look like the legacy one, and
           a full-mode request (which carries only the path) then failed the
           64-byte length check and came back 0x6700 instead of 0x6d00. The
           host reads that as a broken device rather than an old app. */
        if (apdu[3] == ETHAPP_P2_712_LEGACY)
            return cmd_sign_712_hashes(h, data, dlen, out, out_cap, out_len);
        /* P2=0x01 signs what was streamed by 0x1a / 0x1c. Refused until
           those are implemented: the alternative is a signature over a
           struct the device never saw. */
        ethapp_log_unhandled(cla, ins, p1, apdu[3]);
        return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
    case ETHAPP_INS_WITNESS:
        return cmd_witness(h, p1, apdu[3], data, dlen, out, out_cap, out_len);
    case ETHAPP_INS_712_STRUCT_DEF:
    case ETHAPP_INS_712_STRUCT_IMPL:
        /* The streaming protocol. Refused for now, but LOGGED: whether a host
           uses it, and with what parameters, is the thing to learn before
           implementing it — the published description of these commands is
           not reachable, and every previous guess about this protocol has
           been settled by watching rather than reading. */
        ethapp_log_unhandled(cla, ins, p1, apdu[3]);
        return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
    default:
        ethapp_log_unhandled(cla, ins, p1, apdu[3]);
        /* SIGN_PERSONAL_MESSAGE (0x08) is deliberately not here yet: signing
           a message this device cannot render is blind signing with extra
           steps. 0x6d00 is what the client reads as "older app", and it
           degrades rather than hanging. */
        return status_only(out, out_cap, out_len, SW_INS_UNSUPPORTED);
    }
}
