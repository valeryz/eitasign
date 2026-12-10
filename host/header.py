"""Re-encoding a block header into the bytes whose keccak is the block hash.

The device is shown a block number and a block hash, and everything else in the
bundle hangs off `keccak256(header RLP) == that hash`. So the header RLP is the
one thing in the bundle that CANNOT be taken on trust from the node: the node
reports the hash and the fields separately, and only re-encoding proves they
are the same object. `encode_header` therefore ends with that comparison and
raises if it fails — a wrong field order or a fork's new field missing is
caught here, in one keccak, instead of on the device as WIT_E_HEADER_HASH after
a USB transfer.

The field list is append-only by consensus-rule convention: every fork since
London has added trailing fields and never reordered, which is also why the
device's own parser can read field 3 as the state root regardless of fork.
`OPTIONAL` below is that tail in order. A header must present a PREFIX of it:
if a field is missing while a later one is present we do not know where it
belonged, and guessing would produce a bundle that fails the hash check anyway.
"""

import rlp
from keccak256 import keccak256
from rpc import RpcError, hex_bytes, hex_int

# (json key, kind) in consensus order. "int" is an RLP integer (minimal
# big-endian), "bytes" is a byte string of whatever length the node reports,
# and a number means a byte string of exactly that length — `nonce` is eight
# bytes INCLUDING leading zeros, which an integer encoding would strip.
MANDATORY = [
    ("parentHash", 32), ("sha3Uncles", 32), ("miner", 20), ("stateRoot", 32),
    ("transactionsRoot", 32), ("receiptsRoot", 32), ("logsBloom", 256),
    ("difficulty", "int"), ("number", "int"), ("gasLimit", "int"),
    ("gasUsed", "int"), ("timestamp", "int"), ("extraData", "bytes"),
    ("mixHash", 32), ("nonce", 8),
]

OPTIONAL = [
    ("baseFeePerGas", "int"),            # EIP-1559, London
    ("withdrawalsRoot", 32),             # EIP-4895, Shanghai
    ("blobGasUsed", "int"),              # EIP-4844, Cancun
    ("excessBlobGas", "int"),            # EIP-4844, Cancun
    ("parentBeaconBlockRoot", 32),       # EIP-4788, Cancun
    ("requestsHash", 32),                # EIP-7685, Prague
    ("blockAccessListHash", 32),         # EIP-7928, after Prague
    ("slotNumber", "int"),               # after Prague
]

# How many trailing fields a header carries -> the fork ordinal the device's
# `eita_set_fork` takes (the ordinals are in eita-evm/lean/Evm/*/Fork.lean).
#
# This is a FLOOR derived from the header's shape, not knowledge of any chain's
# schedule: forks that change no header field are indistinguishable here
# (Paris from London, Osaka from Prague), so each entry names the oldest fork
# whose header looks like this and `--fork` overrides it. The last two entries
# are a header newer than Prague, for which the newest fork this tree knows is
# Amsterdam.
FORK_BY_TAIL = {
    0: (10, "Berlin"),
    1: (11, "London"),
    2: (15, "Shanghai"),
    5: (16, "Cancun"),
    6: (17, "Prague"),
    7: (21, "Amsterdam"),
    8: (21, "Amsterdam"),
}


def _field(block, key, kind):
    if key not in block:
        raise RpcError("block header has no %s" % key)
    raw = block[key]
    if kind == "int":
        return hex_int(raw, key)
    if kind == "bytes":
        return hex_bytes(raw, key)
    return hex_bytes(raw, key, size=kind)


def encode_header(block):
    """(rlp_bytes, n_optional_fields) for a block as eth_getBlockByNumber gives it.

    Raises if keccak256(rlp_bytes) is not the hash the node reported, naming
    the fields used, because that is the one error worth catching precisely.
    """
    items = [_field(block, k, kind) for (k, kind) in MANDATORY]

    present = [k for (k, _) in OPTIONAL if k in block]
    tail = []
    for i, (k, kind) in enumerate(OPTIONAL):
        if k in block:
            if len(tail) != i:
                raise RpcError(
                    "block header carries %s but not %s; the consensus field "
                    "order for this fork is unknown to this producer, so the "
                    "header cannot be re-encoded (fields present: %s)"
                    % (k, OPTIONAL[len(tail)][0], ", ".join(present)))
            tail.append(_field(block, k, kind))
    items += tail

    enc = rlp.encode(items)
    got = keccak256(enc)
    want = hex_bytes(block["hash"], "block hash", size=32)
    if got != want:
        raise RpcError(
            "re-encoded header hashes to 0x%s but the node reports block hash "
            "0x%s. The field list used was: %s. A fork has probably added or "
            "changed a header field; no bundle is written, because the device "
            "anchors everything on this hash."
            % (got.hex(), want.hex(),
               ", ".join([k for (k, _) in MANDATORY] + present)))
    return enc, len(tail)


def fork_for(n_optional):
    try:
        return FORK_BY_TAIL[n_optional]
    except KeyError:
        raise RpcError(
            "a header with %d optional fields matches no fork this producer "
            "knows; pass --fork <ordinal> to say which fork the device should "
            "use" % n_optional) from None
