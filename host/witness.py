"""Serialising a witness bundle exactly as app/host/witness.h specifies it.

Every rule enforced here is from that header, not from taste:

* magic WIT_MAGIC / version 1, `total_len` equal to the buffer length exactly;
* sections 8-byte aligned, because bao1x's core TRAPS a misaligned 64-bit load
  and `wit_open` rejects the bundle rather than finding out;
* accounts strictly ascending by address, slots ascending by (account, key),
  no duplicates — `wit_open` checks this, so an unsorted bundle is not "slow",
  it is refused;
* each account's slots a CONTIGUOUS run in the slots section, and each slot
  pointing back at its own account;
* code blobs followed by at least WIT_CODE_PAD zero bytes, because the engine
  reads a full 32-byte word at `code + pc` for PUSH<n>;
* u256 as four little-endian limbs, least significant first, matching
  `be_to_u256` in app/wallet/txsign.c and `u256_cmp` in app/host/witness.c.

`build()` refuses to emit anything it cannot build correctly. A bundle that is
wrong in any of these ways is not a bundle that works most of the time; it is
one the device declines to evaluate, after a USB transfer and a user waiting.
"""

import struct

from keccak256 import KECCAK_EMPTY, EMPTY_TRIE_ROOT

WIT_MAGIC = 0x31425745
WIT_VERSION = 1
WIT_NONE = 0xFFFFFFFF

WIT_MAX_ACCOUNTS = 1024
WIT_MAX_SLOTS = 8192
WIT_MAX_CODES = 1024
WIT_MAX_HEADERS = 256
WIT_CODE_PAD = 31

WIT_ACCT_EXISTS = 1 << 0
WIT_ACCT_EMPTY = 1 << 1

HEADER_BLOCK_LEN = 88
ACCOUNT_LEN = 160
SLOT_LEN = 80
CODE_LEN = 16
BLOCK_HEADER_LEN = 120
BLOB_REF_LEN = 8


class BundleError(Exception):
    """The bundle cannot be built correctly, so none is emitted."""


def u256(be32):
    """A 32-byte big-endian value as the engine's four little-endian limbs."""
    if len(be32) != 32:
        raise BundleError("u256 needs 32 bytes, got %d" % len(be32))
    # limb[0] is the LEAST significant, i.e. the last eight bytes.
    return struct.pack("<4Q", *(int.from_bytes(be32[24 - 8 * i:32 - 8 * i], "big")
                                for i in range(4)))


def u256_from_int(v):
    if v < 0 or v >= 1 << 256:
        raise BundleError("value does not fit in 256 bits: %d" % v)
    return u256(v.to_bytes(32, "big"))


def addr_word(addr20):
    """An address as EvmState wants it: 20 bytes right-aligned in a word."""
    if len(addr20) != 20:
        raise BundleError("address needs 20 bytes, got %d" % len(addr20))
    return b"\x00" * 12 + addr20


class Account:
    def __init__(self, address, nonce, balance, code_hash, storage_root,
                 exists, code=None, proof=(), slots=()):
        self.address = address            # 20 bytes
        self.nonce = nonce                # int
        self.balance = balance            # int
        self.code_hash = code_hash        # 32 bytes
        self.storage_root = storage_root  # 32 bytes
        self.exists = exists              # False => proved ABSENT
        self.code = code                  # bytes, or None when there is none
        self.proof = list(proof)          # root-to-leaf node encodings
        self.slots = list(slots)          # Slot


class Slot:
    def __init__(self, key, value, proof=()):
        self.key = key                    # 32 bytes
        self.value = value                # int
        self.proof = list(proof)


class BlockHeader:
    def __init__(self, rlp_bytes, block_hash, state_root, parent_hash,
                 number, timestamp):
        self.rlp = rlp_bytes
        self.block_hash = block_hash
        self.state_root = state_root
        self.parent_hash = parent_hash
        self.number = number
        self.timestamp = timestamp


def build(chain_id, fork, headers, accounts, tx=b"", flags=0):
    """Serialise one bundle. Returns bytes, or raises BundleError."""
    if not headers:
        raise BundleError("a bundle with no anchor header proves nothing")
    if len(headers) > WIT_MAX_HEADERS:
        raise BundleError("%d headers exceeds WIT_MAX_HEADERS (%d)"
                          % (len(headers), WIT_MAX_HEADERS))
    if len(accounts) > WIT_MAX_ACCOUNTS:
        raise BundleError("%d accounts exceeds WIT_MAX_ACCOUNTS (%d)"
                          % (len(accounts), WIT_MAX_ACCOUNTS))

    accounts = sorted(accounts, key=lambda a: int.from_bytes(a.address, "big"))
    for i in range(1, len(accounts)):
        if accounts[i].address == accounts[i - 1].address:
            raise BundleError("two entries for account 0x%s"
                              % accounts[i].address.hex())

    n_slots = sum(len(a.slots) for a in accounts)
    if n_slots > WIT_MAX_SLOTS:
        raise BundleError("%d slots exceeds WIT_MAX_SLOTS (%d)"
                          % (n_slots, WIT_MAX_SLOTS))

    blob = bytearray()
    blob_at = {}        # bytes -> offset, so a node shared by two proofs is
                        # stored once; the device indexes by offset anyway

    def put(data):
        off = blob_at.get(data)
        if off is None:
            off = len(blob)
            blob.extend(data)
            blob_at[data] = off
        return off

    # ---- codes. Identical code under two addresses (a proxy pattern, or two
    # instances of one contract) is one entry: the code index is per account,
    # the bytes need not be.
    codes = []          # (blob_off, len, pad_len)
    code_index = {}     # code bytes -> index
    for a in accounts:
        if a.code is None:
            continue
        if a.code_hash == KECCAK_EMPTY:
            raise BundleError("0x%s carries code but has the empty code hash"
                              % a.address.hex())
        if a.code not in code_index:
            # Pad past code_size so the engine's 32-byte read at `code + pc`
            # stays inside the blob; the zeros are what PUSH masks away.
            pad = WIT_CODE_PAD + 1
            off = put(bytes(a.code) + b"\x00" * pad)
            code_index[a.code] = len(codes)
            codes.append((off, len(a.code), pad))
    if len(codes) > WIT_MAX_CODES:
        raise BundleError("%d code blobs exceeds WIT_MAX_CODES (%d)"
                          % (len(codes), WIT_MAX_CODES))

    # ---- proof nodes. Each account's and each slot's nodes are a contiguous
    # run, in root-to-leaf order: the device hashes node i+1 against the
    # reference it just followed, so order is part of the format.
    proof_refs = []     # (blob_off, len)

    def put_proof(nodes):
        first = len(proof_refs)
        for n in nodes:
            proof_refs.append((put(bytes(n)), len(n)))
        return first, len(nodes)

    acct_rows = []
    slot_rows = []
    for ai, a in enumerate(accounts):
        a_first, a_count = put_proof(a.proof)

        slots = sorted(a.slots, key=lambda s: int.from_bytes(s.key, "big"))
        for i in range(1, len(slots)):
            if slots[i].key == slots[i - 1].key:
                raise BundleError("two entries for slot 0x%s of 0x%s"
                                  % (slots[i].key.hex(), a.address.hex()))
        slot_first = len(slot_rows)
        for s in slots:
            if len(s.key) != 32:
                raise BundleError("slot key is %d bytes" % len(s.key))
            s_first, s_count = put_proof(s.proof)
            slot_rows.append(struct.pack("<32s32sIIII",
                                         u256(s.key), u256_from_int(s.value),
                                         ai, s_first, s_count, 0))

        if a.exists:
            acct_flags = WIT_ACCT_EXISTS
        else:
            # Proved ABSENT. wit_mpt_account requires nonce and balance zero in
            # this case, so that nothing downstream can read a balance out of
            # an account the trie does not contain.
            acct_flags = WIT_ACCT_EMPTY
            if a.nonce or a.balance:
                raise BundleError("0x%s is proved absent but carries a nonce "
                                  "or balance" % a.address.hex())
            if a.code is not None:
                raise BundleError("0x%s is proved absent but carries code"
                                  % a.address.hex())
        ci = WIT_NONE if a.code is None else code_index[a.code]
        if ci == WIT_NONE and a.exists and a.code_hash != KECCAK_EMPTY:
            # wit_find_code refuses this at execution time; refusing to build
            # it is the same decision taken where it can still be fixed.
            raise BundleError("0x%s has code hash %s but no code bytes"
                              % (a.address.hex(), a.code_hash.hex()))
        acct_rows.append(struct.pack("<32s32s32s32sQIIIIII",
                                     u256(addr_word(a.address)),
                                     u256_from_int(a.balance),
                                     u256(a.code_hash),
                                     u256(a.storage_root),
                                     a.nonce, ci,
                                     slot_first, len(slots),
                                     a_first, a_count, acct_flags))

    # ---- headers. [0] is the anchor; increasing index is older.
    hdr_rows = []
    for h in headers:
        off = put(bytes(h.rlp))
        hdr_rows.append(struct.pack("<32s32s32sQQII",
                                    u256(h.block_hash), u256(h.state_root),
                                    u256(h.parent_hash),
                                    h.number, h.timestamp, off, len(h.rlp)))

    off_tx = put(bytes(tx)) if tx else 0

    # ---- lay the sections out. Every section length is a multiple of 8, so
    # starting at 88 keeps all of them 8-aligned without any padding.
    off_accounts = HEADER_BLOCK_LEN
    off_slots = off_accounts + ACCOUNT_LEN * len(acct_rows)
    off_codes = off_slots + SLOT_LEN * len(slot_rows)
    off_headers = off_codes + CODE_LEN * len(codes)
    off_proofs = off_headers + BLOCK_HEADER_LEN * len(hdr_rows)
    off_blob = off_proofs + BLOB_REF_LEN * len(proof_refs)
    for name, off in (("accounts", off_accounts), ("slots", off_slots),
                      ("codes", off_codes), ("headers", off_headers),
                      ("proof_nodes", off_proofs), ("blob", off_blob)):
        if off % 8:
            raise BundleError("internal: %s section at %d is not 8-aligned"
                              % (name, off))

    total = off_blob + len(blob)
    out = bytearray(struct.pack(
        "<IHHQQ16I", WIT_MAGIC, WIT_VERSION, flags, chain_id, fork,
        len(acct_rows), len(slot_rows), len(codes), len(hdr_rows),
        len(proof_refs), off_accounts, off_slots, off_codes, off_headers,
        off_proofs, off_blob, len(blob), off_tx, len(tx), total, 0))
    out += b"".join(acct_rows)
    out += b"".join(slot_rows)
    out += b"".join(struct.pack("<IIII", o, n, p, 0) for (o, n, p) in codes)
    out += b"".join(hdr_rows)
    out += b"".join(struct.pack("<II", o, n) for (o, n) in proof_refs)
    out += blob
    if len(out) != total:
        raise BundleError("internal: wrote %d bytes, header says %d"
                          % (len(out), total))
    return bytes(out)


# ---- reading a bundle back ------------------------------------------------
#
# Used by selftest.py to walk a bundle this tree did not produce (the known-good
# vector in app/host/test_mpt_vectors.h), which is what makes the layout above a
# claim about the FORMAT rather than about this file agreeing with itself.

def _u256_be(buf, off):
    limbs = struct.unpack_from("<4Q", buf, off)
    return b"".join(limbs[3 - i].to_bytes(8, "big") for i in range(4))


def parse(buf):
    f = struct.unpack_from("<IHHQQ16I", buf, 0)
    (magic, version, flags, chain_id, fork, n_accounts, n_slots, n_codes,
     n_headers, n_proofs, off_accounts, off_slots, off_codes, off_headers,
     off_proofs, off_blob, blob_len, off_tx, tx_len, total_len, _res) = f
    if magic != WIT_MAGIC or version != WIT_VERSION:
        raise BundleError("not a version-1 witness bundle")
    if total_len != len(buf):
        raise BundleError("total_len %d but buffer is %d bytes"
                          % (total_len, len(buf)))
    blob = buf[off_blob:off_blob + blob_len]

    def ref(i):
        o, n = struct.unpack_from("<II", buf, off_proofs + BLOB_REF_LEN * i)
        return bytes(blob[o:o + n])

    accounts = []
    for i in range(n_accounts):
        o = off_accounts + ACCOUNT_LEN * i
        nonce, ci, sf, sc, pf, pc, aflags = struct.unpack_from("<QIIIIII", buf, o + 128)
        accounts.append({
            "address": _u256_be(buf, o)[12:],
            "balance": int.from_bytes(_u256_be(buf, o + 32), "big"),
            "code_hash": _u256_be(buf, o + 64),
            "storage_root": _u256_be(buf, o + 96),
            "nonce": nonce, "code_index": ci, "slot_first": sf,
            "slot_count": sc, "flags": aflags,
            "proof": [ref(pf + k) for k in range(pc)],
        })
    slots = []
    for i in range(n_slots):
        o = off_slots + SLOT_LEN * i
        acct, pf, pc, sflags = struct.unpack_from("<IIII", buf, o + 64)
        slots.append({
            "key": _u256_be(buf, o),
            "value": int.from_bytes(_u256_be(buf, o + 32), "big"),
            "account": acct, "flags": sflags,
            "proof": [ref(pf + k) for k in range(pc)],
        })
    codes = []
    for i in range(n_codes):
        bo, n, pad, _ = struct.unpack_from("<IIII", buf, off_codes + CODE_LEN * i)
        codes.append({"code": bytes(blob[bo:bo + n]),
                      "pad": bytes(blob[bo + n:bo + n + pad])})
    hdrs = []
    for i in range(n_headers):
        o = off_headers + BLOCK_HEADER_LEN * i
        number, timestamp, ro, rn = struct.unpack_from("<QQII", buf, o + 96)
        hdrs.append({"block_hash": _u256_be(buf, o),
                     "state_root": _u256_be(buf, o + 32),
                     "parent_hash": _u256_be(buf, o + 64),
                     "number": number, "timestamp": timestamp,
                     "rlp": bytes(blob[ro:ro + rn])})
    return {"chain_id": chain_id, "fork": fork, "flags": flags,
            "accounts": accounts, "slots": slots, "codes": codes,
            "headers": hdrs, "tx": bytes(blob[off_tx:off_tx + tx_len]),
            "sections": {"accounts": off_accounts, "slots": off_slots,
                         "codes": off_codes, "headers": off_headers,
                         "proof_nodes": off_proofs, "blob": off_blob},
            "empty_trie_root": EMPTY_TRIE_ROOT}
