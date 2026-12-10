#!/usr/bin/env python3
"""Generate SafeTx hash vectors by ASKING A REAL SAFE.

Every Safe exposes `getTransactionHash(...)` and `domainSeparator()` as view
functions, and those are the authoritative answers: the hash this returns is
the hash the deployed contract will check a signature against. So the oracle
here is not a second implementation of EIP-712 written by the same hands that
wrote the first one -- it is the contract that will accept or reject what the
device signs.

That matters more than it sounds. Archived Safe transactions make poor vectors
because real Safes leave `safeTxGas`, `baseGas`, `gasPrice`, `gasToken` and
`refundReceiver` at zero almost without exception, so a vector set drawn from
history exercises five of the ten fields and silently passes an encoder that
puts the other five in the wrong order. eth_call lets every field carry a
distinct, recognisable value, which is what catches a transposition.

Writes safetx_vectors.h. Run it when the vector set changes, not during the
build: the test must not depend on a network.

  python3 -I gen-safetx-vectors.py > safetx_vectors.h
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "host"))
from keccak256 import keccak256          # noqa: E402
from rpc import Rpc                       # noqa: E402

MAINNET = "https://ethereum-rpc.publicnode.com"

# A real Safe, v1.3.0 or later -- the version whose domain carries chainId and
# whose SafeTx type is the one in eip712.c. Checked below rather than assumed,
# because a v1.0 Safe answers the same calls with a DIFFERENT domain type and
# would produce vectors that quietly disagree with the standard we implement.
SAFE = "0x8CF60B289f8d31F737049B590b5E4285Ff0Bd1D1"
CHAIN_ID = 1

GET_TX_HASH = ("getTransactionHash(address,uint256,bytes,uint8,uint256,"
               "uint256,uint256,address,address,uint256)")


def sel(sig):
    return keccak256(sig.encode())[:4]


def word(v):
    return v.to_bytes(32, "big")


def addr_word(a):
    return bytes(12) + bytes.fromhex(a[2:])


def encode_call(to, value, data, operation, safe_tx_gas, base_gas,
                gas_price, gas_token, refund_receiver, nonce):
    """ABI-encode getTransactionHash. One dynamic argument, `data`, at the
    third position, so its offset is past all ten head words."""
    head = [addr_word(to), word(value), word(10 * 32), word(operation),
            word(safe_tx_gas), word(base_gas), word(gas_price),
            addr_word(gas_token), addr_word(refund_receiver), word(nonce)]
    pad = (-len(data)) % 32
    tail = word(len(data)) + data + bytes(pad)
    return sel(GET_TX_HASH) + b"".join(head) + tail


# Field values chosen to be mutually distinct and non-trivial. A vector where
# two fields share a value cannot detect them being swapped.
VECTORS = [
    # name, to, value, data, operation, safeTxGas, baseGas, gasPrice,
    #       gasToken, refundReceiver, nonce
    ("plain_transfer",
     "0x1111111111111111111111111111111111111111",
     10**18, b"", 0, 0, 0, 0,
     "0x0000000000000000000000000000000000000000",
     "0x0000000000000000000000000000000000000000", 0),

    ("erc20_transfer",
     "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
     0,
     bytes.fromhex("a9059cbb"
                   "000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045"
                   "00000000000000000000000000000000000000000000000000000000000f4240"),
     0, 0, 0, 0,
     "0x0000000000000000000000000000000000000000",
     "0x0000000000000000000000000000000000000000", 42),

    # Every field distinct. This is the transposition detector: swap any two
    # encoded words and the hash changes.
    ("all_fields_distinct",
     "0x2222222222222222222222222222222222222222",
     0x1234567890abcdef,
     bytes(range(1, 65)),
     1,
     0x1111, 0x2222, 0x3333,
     "0x3333333333333333333333333333333333333333",
     "0x4444444444444444444444444444444444444444",
     0x5555),

    # Maximal 256-bit values: catches a field truncated to 64 bits, which a
    # small-number vector cannot see.
    ("max_words",
     "0xffffffffffffffffffffffffffffffffffffffff",
     (1 << 256) - 1, b"\xff" * 3, 1,
     (1 << 256) - 1, (1 << 256) - 2, (1 << 256) - 3,
     "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
     "0xdddddddddddddddddddddddddddddddddddddddd",
     (1 << 256) - 4),

    # Calldata longer than one keccak block, and not a multiple of 32: the
    # dynamic field is hashed, so its padding must NOT enter the hash.
    ("long_odd_data",
     "0x5555555555555555555555555555555555555555",
     1, bytes((i * 7 + 3) & 0xFF for i in range(333)), 0,
     7, 8, 9,
     "0x6666666666666666666666666666666666666666",
     "0x7777777777777777777777777777777777777777",
     999),
]


def c_bytes(b):
    return ", ".join("0x%02x" % x for x in b)


def main():
    rpc = Rpc(url=os.environ.get("ETH_RPC_URL") or MAINNET)

    raw = bytes.fromhex(rpc.call("eth_call",
                                 [{"to": SAFE, "data": "0x" + sel("VERSION()").hex()},
                                  "latest"])[2:])
    off = int.from_bytes(raw[0:32], "big")
    ln = int.from_bytes(raw[off:off + 32], "big")
    version = raw[off + 32:off + 32 + ln].decode()
    major, minor = (int(x) for x in version.split(".")[:2])
    if (major, minor) < (1, 3):
        sys.exit("Safe %s is version %s; the chainId domain arrived in 1.3.0, "
                 "so its vectors would not match eip712.c" % (SAFE, version))

    domain = rpc.call("eth_call",
                      [{"to": SAFE, "data": "0x" + sel("domainSeparator()").hex()},
                       "latest"])

    out = []
    w = out.append
    w("/* safetx_vectors.h -- GENERATED by gen-safetx-vectors.py. Do not edit.")
    w(" *")
    w(" * Source: Safe %s on mainnet (version %s)," % (SAFE, version))
    w(" * read through eth_call getTransactionHash(...). These are the hashes")
    w(" * that contract will verify signatures against, not a second opinion")
    w(" * from another EIP-712 implementation.")
    w(" */")
    w("#ifndef EITA_WALLET_SAFETX_VECTORS_H")
    w("#define EITA_WALLET_SAFETX_VECTORS_H")
    w("#include <stdint.h>")
    w("")
    w("#define SAFETX_VEC_SAFE_ADDR \"%s\"" % SAFE)
    w("#define SAFETX_VEC_CHAIN_ID  UINT64_C(%d)" % CHAIN_ID)
    w("")
    w("/* domainSeparator() as the contract reports it. */")
    w("static const uint8_t safetx_vec_domain[32] = { %s };"
      % c_bytes(bytes.fromhex(domain[2:])))
    w("")
    w("typedef struct {")
    w("    const char *name;")
    w("    uint8_t  to[20];")
    w("    uint8_t  value[32];")
    w("    const uint8_t *data;")
    w("    uint32_t data_len;")
    w("    uint8_t  operation;")
    w("    uint8_t  safe_tx_gas[32];")
    w("    uint8_t  base_gas[32];")
    w("    uint8_t  gas_price[32];")
    w("    uint8_t  gas_token[20];")
    w("    uint8_t  refund_receiver[20];")
    w("    uint8_t  nonce[32];")
    w("    /* keccak(0x19 0x01 || domain || hashStruct) -- the safeTxHash. */")
    w("    uint8_t  expected[32];")
    w("} SafeTxVector;")
    w("")

    entries = []
    for (name, to, value, data, op, stg, bg, gp, tok, rr, nonce) in VECTORS:
        call = encode_call(to, value, data, op, stg, bg, gp, tok, rr, nonce)
        got = rpc.call("eth_call",
                       [{"to": SAFE, "data": "0x" + call.hex()}, "latest"])
        h = bytes.fromhex(got[2:])
        if len(h) != 32:
            sys.exit("getTransactionHash returned %d bytes for %s" % (len(h), name))
        if data:
            w("static const uint8_t safetx_data_%s[] = { %s };" % (name, c_bytes(data)))
        entries.append(
            "    { \"%s\",\n"
            "      { %s },\n"
            "      { %s },\n"
            "      %s, %du, %d,\n"
            "      { %s },\n"
            "      { %s },\n"
            "      { %s },\n"
            "      { %s },\n"
            "      { %s },\n"
            "      { %s },\n"
            "      { %s } },"
            % (name,
               c_bytes(bytes.fromhex(to[2:])),
               c_bytes(word(value)),
               ("safetx_data_%s" % name) if data else "0", len(data), op,
               c_bytes(word(stg)), c_bytes(word(bg)), c_bytes(word(gp)),
               c_bytes(bytes.fromhex(tok[2:])),
               c_bytes(bytes.fromhex(rr[2:])),
               c_bytes(word(nonce)),
               c_bytes(h)))

    w("")
    w("static const SafeTxVector safetx_vectors[] = {")
    out.extend(entries)
    w("};")
    w("#define SAFETX_VECTOR_COUNT "
      "(sizeof safetx_vectors / sizeof safetx_vectors[0])")
    w("")
    w("#endif")
    print("\n".join(out))


if __name__ == "__main__":
    main()
