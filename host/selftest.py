"""Offline tests for the producer's primitives, against outside vectors.

Three layers, in the order a failure would be worth knowing about:

1. **keccak256 against published digests.** If this is wrong every hash in the
   bundle is wrong and nothing downstream reports anything useful, so it is
   checked first and the test refuses to run the rest if it fails. The two
   named vectors are the ones in the task; the empty-trie root is a third,
   independent one (keccak256(rlp(b"")) is a constant the Ethereum spec
   publishes), and hashlib.sha3_256 is checked to DIFFER, because the whole
   trap here is that it looks like a drop-in.
2. **RLP against published encodings** from the Ethereum wiki/yellow paper
   examples, plus the non-canonical forms a decoder must reject.
3. **The serialiser against a bundle this tree did not produce.** The
   conformance vector in app/host/test_mpt_vectors.h is a real mainnet
   eth_getProof assembled into a bundle "by a script OUTSIDE this tree". It is
   parsed here, every proof in it is walked by host/mpt.py, and its contents
   are re-serialised by host/witness.py and handed to the C verifier. That
   makes the layout in witness.py a claim about the FORMAT — an outside bundle
   decodes under it and a bundle it writes verifies — rather than this
   directory agreeing with itself. It needs no network.
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mpt
import rlp
import witness
from keccak256 import KECCAK_EMPTY, EMPTY_TRIE_ROOT, keccak256

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "app", "host", "test_mpt_vectors.h")

failures = []


def check(cond, what):
    if cond:
        print("  ok   %s" % what)
    else:
        print("  FAIL %s" % what)
        failures.append(what)
    return cond


def test_keccak():
    print("keccak256")
    ok = True
    ok &= check(keccak256(b"").hex() ==
                "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
                'keccak256("") matches the published digest')
    ok &= check(keccak256(b"abc").hex() ==
                "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
                'keccak256("abc") matches the published digest')
    ok &= check(keccak256(rlp.encode(b"")) == EMPTY_TRIE_ROOT,
                "keccak256(rlp(b'')) is the canonical empty-trie root")
    ok &= check(keccak256(b"") == KECCAK_EMPTY, "KECCAK_EMPTY is that digest")
    ok &= check(hashlib.sha3_256(b"").digest() != keccak256(b""),
                "sha3_256 differs from keccak256 (different padding)")
    # A message spanning the rate boundary exercises the multi-block path; 136
    # is the rate, so these three are the last short block, an exact block and
    # a one-byte second block.
    for n in (135, 136, 137, 200):
        d = keccak256(b"a" * n)
        ok &= check(len(d) == 32 and d != keccak256(b"a" * (n + 1)),
                    "keccak256 of %d bytes is a distinct 32-byte digest" % n)
    return ok


def test_rlp():
    print("RLP")
    cases = [
        (b"dog", "83646f67"),
        ([b"cat", b"dog"], "c88363617483646f67"),
        (b"", "80"),
        ([], "c0"),
        (0, "80"),
        (15, "0f"),
        (1024, "820400"),
        ([[], [[]], [[], [[]]]], "c7c0c1c0c3c0c1c0"),
    ]
    for item, want in cases:
        got = rlp.encode(item).hex()
        check(got == want, "rlp(%.30r) = %s" % (item, want))
        check(rlp.decode(bytes.fromhex(want)) == _norm(item),
              "rlp decode round-trips %s" % want)
    # The spec's long-string example: 56 bytes, so the length moves out of the
    # prefix into its own byte (0xb7 + 1, then 0x38). Stated as the prefix plus
    # the bytes rather than as a hex blob, because that IS the published claim.
    lorem = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit"
    check(len(lorem) == 56 and rlp.encode(lorem) == b"\xb8\x38" + lorem,
          "rlp of a 56-byte string uses the one-byte long form")
    check(rlp.decode(rlp.encode(lorem)) == lorem, "and decodes back")

    # Non-canonical input must be refused, not guessed at: a decoder that
    # accepts these produces bundles whose bytes and fields disagree.
    for bad, why in [("8105", "single byte in string form"),
                     ("b800", "long form for a short string"),
                     ("b90001ff", "length with a leading zero"),
                     ("83646f6700", "trailing bytes"),
                     ("83646f", "truncated string")]:
        try:
            rlp.decode(bytes.fromhex(bad))
            check(False, "rejects %s (%s)" % (bad, why))
        except ValueError:
            check(True, "rejects %s (%s)" % (bad, why))


def _norm(item):
    if isinstance(item, int):
        return rlp.to_minimal_be(item)
    if isinstance(item, list):
        return [_norm(x) for x in item]
    return item


def _load_vector_bundle():
    """The mainnet bundle hex out of app/host/test_mpt_vectors.h."""
    with open(VECTORS, "r") as f:
        text = f.read()
    m = re.search(r"static const char mainnet_bundle_hex\[\] =\s*(.*?);",
                  text, re.S)
    if not m:
        raise SystemExit("could not find mainnet_bundle_hex in %s" % VECTORS)
    hexstr = "".join(re.findall(r'"([0-9a-fA-F]*)"', m.group(1)))
    want_len = int(re.search(r"#define MAINNET_BUNDLE_LEN\s+(\d+)", text).group(1))
    buf = bytes.fromhex(hexstr)
    if len(buf) != want_len:
        raise SystemExit("vector is %d bytes, MAINNET_BUNDLE_LEN says %d"
                         % (len(buf), want_len))
    meta = {k: re.search(r"#define MAINNET_%s\s+(\S+)" % k, text).group(1).strip('"')
            for k in ("BLOCK_NUMBER", "BLOCK_HASH", "STATE_ROOT", "STORAGE_ROOT",
                      "CODE_HASH", "WETH_ADDR")}
    return buf, meta


def test_external_bundle(wit_check):
    print("the external conformance bundle (app/host/test_mpt_vectors.h)")
    buf, meta = _load_vector_bundle()
    b = witness.parse(buf)

    anchor = b["headers"][0]
    check(anchor["number"] == int(meta["BLOCK_NUMBER"].rstrip("UL")),
          "anchor number decodes to the block the vector names")
    check("0x" + anchor["block_hash"].hex() == meta["BLOCK_HASH"],
          "anchor block hash decodes to the one the vector names")
    check(keccak256(anchor["rlp"]) == anchor["block_hash"],
          "keccak256(anchor header RLP) is that block hash")
    check("0x" + anchor["state_root"].hex() == meta["STATE_ROOT"],
          "state root decodes to the one the vector names")
    # The state root must come OUT of the header bytes, which is the whole
    # trust argument; field 3 of the header list.
    fields = rlp.decode(anchor["rlp"])
    check(fields[3] == anchor["state_root"],
          "field 3 of the header RLP is that state root")

    # Every account and slot proof in an outside bundle walks under our walker.
    for a in b["accounts"]:
        absent = bool(a["flags"] & witness.WIT_ACCT_EMPTY)
        key = keccak256(a["address"])
        outcome, val = mpt.walk(anchor["state_root"], key, a["proof"])
        if absent:
            check(outcome == mpt.EXCLUDED,
                  "0x%s proves ABSENT against the state root" % a["address"].hex())
            continue
        if not check(outcome == mpt.INCLUDED,
                     "0x%s proves present against the state root" % a["address"].hex()):
            continue
        nonce, balance, sroot, chash = mpt.account_leaf(val)
        check((nonce, balance, sroot, chash) ==
              (a["nonce"], a["balance"], a["storage_root"], a["code_hash"]),
              "0x%s's leaf agrees with the bundle's decomposed fields"
              % a["address"].hex())
        if a["code_index"] != witness.WIT_NONE:
            code = b["codes"][a["code_index"]]
            check(keccak256(code["code"]) == a["code_hash"],
                  "keccak256(code) is 0x%s's code hash" % a["address"].hex())
            check(len(code["pad"]) >= witness.WIT_CODE_PAD and
                  code["pad"] == b"\x00" * len(code["pad"]),
                  "the code blob carries its zero padding")

    for s in b["slots"]:
        a = b["accounts"][s["account"]]
        outcome, val = mpt.walk(a["storage_root"], keccak256(s["key"]), s["proof"])
        if s["value"] == 0:
            check(outcome == mpt.EXCLUDED,
                  "slot 0x%s proves ZERO by absence" % s["key"].hex()[:16])
        elif check(outcome == mpt.INCLUDED,
                   "slot 0x%s proves present" % s["key"].hex()[:16]):
            check(val == rlp.encode(s["value"]),
                  "slot 0x%s's leaf is the RLP of the bundle's value"
                  % s["key"].hex()[:16])

    # ---- the round trip: rebuild that content with OUR serialiser and hand it
    # to the C verifier. A layout error anywhere above shows up here.
    accounts = []
    for ai, a in enumerate(b["accounts"]):
        slots = [witness.Slot(s["key"], s["value"], s["proof"])
                 for s in b["slots"] if s["account"] == ai]
        code = (b["codes"][a["code_index"]]["code"]
                if a["code_index"] != witness.WIT_NONE else None)
        accounts.append(witness.Account(
            a["address"], a["nonce"], a["balance"], a["code_hash"],
            a["storage_root"], not (a["flags"] & witness.WIT_ACCT_EMPTY),
            code=code, proof=a["proof"], slots=slots))
    hdrs = [witness.BlockHeader(h["rlp"], h["block_hash"], h["state_root"],
                                h["parent_hash"], h["number"], h["timestamp"])
            for h in b["headers"]]
    rebuilt = witness.build(b["chain_id"], b["fork"], hdrs, accounts, tx=b["tx"],
                            flags=b["flags"])
    check(len(rebuilt) >= witness.HEADER_BLOCK_LEN, "the rebuilt bundle is non-empty")

    if not wit_check:
        print("  (skipping the C verifier: pass --wit-check <path>)")
        return
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "roundtrip.wit")
        with open(path, "wb") as f:
            f.write(rebuilt)
        r = subprocess.run([wit_check, path, "-q"], capture_output=True, text=True)
        ok = check(r.returncode == 0,
                   "the C wit_open + wit_verify accept the re-serialised bundle")
        if not ok:
            print(r.stdout)
            print(r.stderr)

        # A bundle whose accounts are NOT in canonical order must be refused;
        # otherwise the pass above says nothing about the ordering rules.
        swapped = bytearray(rebuilt)
        off = b["sections"]["accounts"]
        n = len(b["accounts"])
        if n >= 2:
            a0 = bytes(swapped[off:off + witness.ACCOUNT_LEN])
            a1 = bytes(swapped[off + witness.ACCOUNT_LEN:off + 2 * witness.ACCOUNT_LEN])
            swapped[off:off + 2 * witness.ACCOUNT_LEN] = a1 + a0
            bad = os.path.join(d, "unsorted.wit")
            with open(bad, "wb") as f:
                f.write(bytes(swapped))
            r = subprocess.run([wit_check, bad, "-q"], capture_output=True, text=True)
            check(r.returncode != 0, "the C verifier refuses an unsorted bundle")


def test_negative_controls():
    """The walker and the builder must REFUSE, or the passes above say nothing.

    A proof verifier that accepts honest input and forgeries equally is the
    failure mode worth testing for; app/host/wit_mpt.c's own comment makes the
    same point about its mutation tests.
    """
    print("negative controls")
    buf, _ = _load_vector_bundle()
    b = witness.parse(buf)
    root = b["headers"][0]["state_root"]
    acct = next(a for a in b["accounts"]
                if not (a["flags"] & witness.WIT_ACCT_EMPTY))
    key = keccak256(acct["address"])

    def refuses(what, fn):
        try:
            fn()
            check(False, "refuses %s" % what)
        except (mpt.ProofError, witness.BundleError, ValueError):
            check(True, "refuses %s" % what)

    bad_last = list(acct["proof"])
    bad_last[-1] = bad_last[-1][:-1] + bytes([bad_last[-1][-1] ^ 0x01])
    refuses("a flipped byte in the last proof node",
            lambda: mpt.walk(root, key, bad_last))
    refuses("a flipped byte in the first proof node",
            lambda: mpt.walk(root, key,
                             [bytes([acct["proof"][0][0] ^ 0x01]) +
                              acct["proof"][0][1:]] + acct["proof"][1:]))
    refuses("a proof truncated before the leaf",
            lambda: mpt.walk(root, key, acct["proof"][:-1]))
    refuses("a proof with an extra node appended",
            lambda: mpt.walk(root, key, acct["proof"] + [acct["proof"][0]]))
    refuses("a proof against a different state root",
            lambda: mpt.walk(bytes(32), key, acct["proof"]))
    refuses("nodes in the wrong order",
            lambda: mpt.walk(root, key, list(reversed(acct["proof"]))))

    # "Absent" must be PROVED, never assumed from a missing proof: that is the
    # collapse witness.h exists to prevent.
    refuses("an empty proof against a non-empty root",
            lambda: mpt.walk(root, key, []))
    # And a present account's proof must not read as absence.
    check(mpt.walk(root, key, acct["proof"])[0] == mpt.INCLUDED,
          "the same proof still reads as INCLUDED")

    hdr = [witness.BlockHeader(b["headers"][0]["rlp"],
                               b["headers"][0]["block_hash"],
                               b["headers"][0]["state_root"],
                               b["headers"][0]["parent_hash"],
                               b["headers"][0]["number"],
                               b["headers"][0]["timestamp"])]

    def acc(**kw):
        d = dict(address=bytes(range(20)), nonce=0, balance=0,
                 code_hash=KECCAK_EMPTY, storage_root=EMPTY_TRIE_ROOT,
                 exists=True)
        d.update(kw)
        return witness.Account(**d)

    refuses("two accounts with one address",
            lambda: witness.build(1, 16, hdr, [acc(), acc()]))
    refuses("an absent account carrying a balance",
            lambda: witness.build(1, 16, hdr, [acc(exists=False, balance=1)]))
    refuses("an account with a code hash but no code",
            lambda: witness.build(1, 16, hdr,
                                  [acc(code_hash=bytes(range(32)))]))
    refuses("two entries for one slot",
            lambda: witness.build(1, 16, hdr, [acc(slots=[
                witness.Slot(bytes(32), 1), witness.Slot(bytes(32), 2)])]))
    refuses("a bundle with no anchor header",
            lambda: witness.build(1, 16, [], [acc()]))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--wit-check", help="path to the compiled wit_check driver")
    args = ap.parse_args()

    if not test_keccak():
        print("\nkeccak256 is wrong; everything downstream would be silently "
              "wrong, so the rest is not run")
        return 1
    test_rlp()
    test_external_bundle(args.wit_check)
    test_negative_controls()

    print()
    if failures:
        print("%d check%s failed" % (len(failures), "" if len(failures) == 1 else "s"))
        return 1
    print("all offline checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
