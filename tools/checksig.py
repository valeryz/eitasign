#!/usr/bin/env python3
"""Check a device signature against the transaction the host asked us to sign.

Input is a device log containing the hex dumps that `log_hex` emits:

    ledger: tx (626 bytes)
    ledger: tx[0000] 02f9...
    ledger: signed-hash[0000] ...
    ledger: sig-r[0000] ...
    ledger: sig-s[0000] ...
    ledger: signed (recid 0)

What it answers, in order, so a failure localises:

  1. is the hash we signed keccak256 of the bytes the host sent?
  2. does (hash, r, s, recid) recover to the address we told the host we had?
  3. does the unsigned transaction decode as canonical RLP, and what is in it?
  4. what does the assembled signed transaction look like, and what is its hash?

(1) and (3) are about our own code.  (2) is about the key and the signer.  (4)
is what the host would have broadcast: if it is well formed, the failure is on
the host side of the wire.

No dependencies: secp256k1 recovery is done here, so the check does not share a
library with anything that produced the signature.
"""

import re
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "host"))
from keccak256 import keccak256  # noqa: E402
import rlp  # noqa: E402

# --- secp256k1, affine, no library ------------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = 3 * x1 * x1 % P * pow(2 * y1 % P, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def _mul(k, pt):
    r = None
    k %= N
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def recover(digest, r, s, recid):
    """Public key point from a signature, or None if there is no such point."""
    if not (1 <= r < N and 1 <= s < N and 0 <= recid <= 3):
        return None
    x = r + (recid >> 1) * N
    if x >= P:
        return None
    alpha = (pow(x, 3, P) + 7) % P
    y = pow(alpha, (P + 1) // 4, P)
    if pow(y, 2, P) != alpha:
        return None
    if (y & 1) != (recid & 1):
        y = P - y
    rinv = pow(r, N - 2, N)
    e = int.from_bytes(digest, "big")
    # Q = r^-1 (sR - eG)
    return _add(_mul(s * rinv % N, (x, y)), _mul(N - e * rinv % N, (GX, GY)))


def address_of(point):
    x, y = point
    return keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:]


# --- log parsing ------------------------------------------------------------

DUMP = re.compile(r"\b(?P<label>[a-z0-9-]+)\[(?P<off>\d+)\]\s+(?P<hex>[0-9a-f]+)\s*$")
RECID = re.compile(r"signed \(recid (?P<recid>\d+)\)")
PATH = re.compile(r"ledger: path (?P<path>\S+)")


def parse_log(text):
    dumps, recid, path = {}, None, None
    for line in text.splitlines():
        m = DUMP.search(line)
        if m:
            dumps.setdefault(m["label"], {})[int(m["off"])] = bytes.fromhex(m["hex"])
            continue
        m = RECID.search(line)
        if m:
            recid = int(m["recid"])
            continue
        m = PATH.search(line)
        if m:
            path = m["path"]
    out = {}
    for label, chunks in dumps.items():
        out[label] = b"".join(chunks[off] for off in sorted(chunks))
    return out, recid, path


# --- transaction shape ------------------------------------------------------

TYPE2 = ["chain_id", "nonce", "max_priority_fee", "max_fee", "gas", "to",
         "value", "data", "access_list"]
TYPE1 = ["chain_id", "nonce", "gas_price", "gas", "to", "value", "data",
         "access_list"]
LEGACY = ["nonce", "gas_price", "gas", "to", "value", "data"]


def decode_unsigned(tx):
    """-> (tx_type, field names, items) or raises."""
    if tx and tx[0] < 0x80:
        ty, body = tx[0], tx[1:]
        names = {1: TYPE1, 2: TYPE2}.get(ty)
        if names is None:
            raise ValueError("unknown typed transaction 0x%02x" % ty)
        items = rlp.decode(body)
    else:
        ty, names, items = 0, LEGACY, rlp.decode(tx)
        # EIP-155 unsigned legacy carries chain_id, 0, 0 as well
        if isinstance(items, list) and len(items) == 9:
            names = LEGACY + ["chain_id", "r_zero", "s_zero"]
    if not isinstance(items, list):
        raise ValueError("transaction is not an RLP list")
    if len(items) != len(names):
        raise ValueError("expected %d fields, got %d" % (len(names), len(items)))
    return ty, names, items


def show(name, raw):
    if isinstance(raw, list):
        return "[%d entries]" % len(raw)
    if name in ("to",):
        return "0x" + raw.hex() if raw else "(creation)"
    if name == "data":
        head = raw[:32].hex()
        return "%d bytes%s" % (len(raw), (" " + head + ("..." if len(raw) > 32 else "")) if raw else "")
    n = int.from_bytes(raw, "big")
    return "%d (0x%s)" % (n, raw.hex() or "0")


def main(argv):
    src = argv[1] if len(argv) > 1 else "-"
    text = sys.stdin.read() if src == "-" else open(src).read()
    dumps, recid, path = parse_log(text)
    expect = argv[2].lower().removeprefix("0x") if len(argv) > 2 else None

    missing = [k for k in ("tx", "sig-r", "sig-s") if k not in dumps]
    if missing or recid is None:
        print("input is missing %s" % ", ".join(missing + ([] if recid is not None else ["recid"])))
        return 2

    tx = dumps["tx"]
    # A device log reports the hash it actually signed, so we can check it.  A
    # dump from the HID console does not, and there is nothing to check: we
    # take keccak256(tx) as given and only the signer is under test.
    digest = dumps.get("signed-hash")
    r_b, s_b = dumps["sig-r"], dumps["sig-s"]
    r, s = int.from_bytes(r_b, "big"), int.from_bytes(s_b, "big")
    print("path   %s" % (path or "(not logged)"))
    print("tx     %d bytes" % len(tx))

    # 1. the hash
    ours = keccak256(tx)
    ok_hash = digest is None or ours == digest
    if digest is None:
        digest = ours
        print("hash   %s  (keccak256(tx); the input did not report one)" % digest.hex())
    else:
        print("hash   %s  %s" % (digest.hex(), "= keccak256(tx)" if ok_hash else
                                 "!= keccak256(tx) = " + ours.hex()))

    # 2. the signer
    pt = recover(digest, r, s, recid)
    if pt is None:
        print("signer unrecoverable from (hash, r, s, recid=%d)" % recid)
        addr = None
    else:
        addr = address_of(pt)
        verdict = ""
        if expect:
            verdict = "  == expected" if addr.hex() == expect else "  != expected 0x" + expect
        print("signer 0x%s%s" % (addr.hex(), verdict))
    print("r      %s" % r_b.hex())
    print("s      %s   %s" % (s_b.hex(), "low-s" if s * 2 <= N else "HIGH-S (many hosts reject)"))
    print("recid  %d" % recid)

    # 3. the transaction
    try:
        ty, names, items = decode_unsigned(tx)
    except Exception as exc:                                  # noqa: BLE001
        print("\nunsigned tx does not decode: %s" % exc)
        return 1
    print("\ntype   %d" % ty)
    for name, raw in zip(names, items):
        print("  %-17s %s" % (name, show(name, raw)))

    # 4. what the host would broadcast
    y_parity = recid & 1
    if ty:
        signed = bytes([ty]) + rlp.encode(items + [y_parity, r_b.lstrip(b"\0"), s_b.lstrip(b"\0")])
    else:
        chain = int.from_bytes(items[6], "big") if len(items) == 9 else 0
        v = recid + (35 + 2 * chain if chain else 27)
        signed = rlp.encode(items[:6] + [v, r_b.lstrip(b"\0"), s_b.lstrip(b"\0")])
    print("\nsigned %d bytes, hash 0x%s" % (len(signed), keccak256(signed).hex()))
    print("raw    0x%s" % signed.hex())
    return 0 if ok_hash and (addr is not None) and (not expect or addr.hex() == expect) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
