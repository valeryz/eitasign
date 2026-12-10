"""Keccak-256, the pre-standardisation padding Ethereum uses.

hashlib.sha3_256 is NOT this function: SHA3 appends the domain-separation bits
0x06 before padding, original Keccak appends 0x01. Same permutation, same rate,
different digest for every input, including the empty string. Using sha3_256
here would make every hash in the bundle wrong in a way that only shows up as
"the device refuses" with no hint why, so this is implemented from the
permutation and checked against published vectors in selftest.py.
"""

_RHO = (
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
)

# Round constants of Keccak-f[1600]: iota's contribution per round.
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_MASK = (1 << 64) - 1


def _rotl(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK


def _keccak_f1600(a):
    """In-place permutation on a 25-element list of 64-bit lanes, a[x + 5*y]."""
    for rnd in range(24):
        # theta
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        # rho and pi, combined: lane (x,y) rotates then moves to (y, 2x+3y)
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(a[x + 5 * y], _RHO[x + 5 * y])
        # chi
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & _MASK
                                               & b[(x + 2) % 5 + 5 * y])
        # iota
        a[0] ^= _RC[rnd]
    return a


def keccak256(data):
    """keccak256(bytes) -> 32 bytes."""
    if isinstance(data, str):
        raise TypeError("keccak256 takes bytes, not str: the encoding must be explicit")
    rate = 136  # 1088 bits, the rate for a 256-bit digest
    # Keccak (not SHA3) pads with 0x01 .. 0x80; for a one-byte final block the
    # two pad bits land in the same byte, hence the |= rather than a second byte.
    block = bytearray(data)
    block.append(0x01)
    while len(block) % rate != 0:
        block.append(0x00)
    block[-1] |= 0x80

    a = [0] * 25
    for off in range(0, len(block), rate):
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(block[off + 8 * i:off + 8 * i + 8], "little")
        _keccak_f1600(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))


# keccak256(b"") — the codeHash of an account with no code, and the value the
# format's WIT_NONE code index is only legal for.
KECCAK_EMPTY = bytes.fromhex(
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

# keccak256(rlp(b"")) = the root of an empty trie.
EMPTY_TRIE_ROOT = bytes.fromhex(
    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")
