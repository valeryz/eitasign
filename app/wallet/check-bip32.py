#!/usr/bin/env python3
"""check-bip32.py — hold bip32.c to the OFFICIAL BIP-32 test vectors.

    ./test_bip32 --derive | python3 -I check-bip32.py

The vectors below are quoted from BIP-32 itself, as the xprv strings the spec
publishes. They are decoded here rather than in C because this device never
serialises an extended key: adding Base58 and SHA-256d to the firmware tree to
read a test fixture would be code with no caller in the product.

An xprv decodes to 78 bytes: version(4) depth(1) fingerprint(4) childnum(4)
chaincode(32) 0x00 key(32), followed by a 4-byte SHA-256d checksum. Only the
chain code and the key are compared; the fingerprint and child number are
serialisation concerns this device does not have.
"""
import hashlib, sys

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58decode_check(s):
    v = 0
    for ch in s:
        v = v * 58 + B58.index(ch)
    raw = v.to_bytes(82, "big")
    # leading '1's are leading zero bytes; strip to the 82-byte payload
    pad = len(s) - len(s.lstrip("1"))
    raw = raw[len(raw) - 82:]
    body, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != checksum:
        raise ValueError("bad base58 checksum: " + s)
    return body

def key_and_chain(xprv):
    b = b58decode_check(xprv)
    assert len(b) == 78, len(b)
    chain = b[13:45]
    assert b[45] == 0, "xprv key must be 0x00-prefixed"
    return b[46:78].hex(), chain.hex()

V1 = "000102030405060708090a0b0c0d0e0f"
V2 = ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
      "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542")
V3 = ("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4ac"
      "ba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be")

# BIP-32 "Test vectors" section, the xprv of each chain.
VECTORS = {
 (V1, "m"): "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
 (V1, "m/0'"): "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
 (V1, "m/0'/1"): "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
 (V1, "m/0'/1/2'"): "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
 (V1, "m/0'/1/2'/2"): "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
 (V1, "m/0'/1/2'/2/1000000000"): "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
 (V2, "m"): "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
 (V2, "m/0"): "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
 (V2, "m/0/2147483647'"): "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
 (V2, "m/0/2147483647'/1"): "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
 (V3, "m"): "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
 (V3, "m/0'"): "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
}

bad = total = 0
seen = set()
for line in sys.stdin:
    f = line.split()
    if len(f) != 4:
        if line.startswith("#"):
            print("generator error:", line.strip()); bad += 1
        continue
    seed, path, key, chain = f
    if (seed, path) not in VECTORS:
        continue                        # e.g. the Ethereum path, no BIP-32 vector
    want_key, want_chain = key_and_chain(VECTORS[(seed, path)])
    total += 1
    seen.add((seed, path))
    if key != want_key or chain != want_chain:
        bad += 1
        print(f"MISMATCH {path} (seed {seed[:16]}...)")
        if key != want_key:     print(f"  key   got {key}\n        want {want_key}")
        if chain != want_chain: print(f"  chain got {chain}\n        want {want_chain}")

missing = set(VECTORS) - seen
if missing:
    print("NOT EXERCISED: " + ", ".join(sorted(p for _, p in missing)))
    bad += len(missing)

if total == 0:
    sys.exit("check-bip32: nothing on stdin (did --derive run?)")
print(f"bip32: {total} official vectors checked, {bad} failures")
sys.exit(1 if bad else 0)
