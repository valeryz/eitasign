"""RLP, encoder and decoder, canonical only.

Encoding is used for the block header (whose keccak must equal the block hash
the node reports) and for the candidate transaction. Decoding is used on proof
nodes and on the account leaf, which are ATTACKER-SHAPED here in the same sense
they are on the device: if the host mis-decodes a leaf it builds a bundle whose
fields disagree with the bytes, and the device refuses. So the decoder rejects
non-canonical input (leading zeros in a length, long form where short would do,
trailing bytes) rather than guessing: a producer that accepts sloppy RLP
silently produces bundles that fail on the device.
"""


def encode(item):
    """item is bytes, an int (>= 0), or a list/tuple of items."""
    if isinstance(item, bool):
        raise TypeError("bool is not an RLP item")
    if isinstance(item, int):
        return encode(to_minimal_be(item))
    if isinstance(item, (bytes, bytearray)):
        b = bytes(item)
        if len(b) == 1 and b[0] <= 0x7F:
            return b
        return _len_prefix(len(b), 0x80) + b
    if isinstance(item, (list, tuple)):
        body = b"".join(encode(x) for x in item)
        return _len_prefix(len(body), 0xC0) + body
    raise TypeError("cannot RLP-encode %r" % (type(item),))


def _len_prefix(n, offset):
    if n <= 55:
        return bytes([offset + n])
    be = to_minimal_be(n)
    return bytes([offset + 55 + len(be)]) + be


def to_minimal_be(n):
    """An integer as a minimal-length big-endian string; 0 is the empty string.

    The trie stores nonces, balances and storage values this way, and a leading
    zero byte would change the leaf bytes without changing the value, so the
    comparison the device makes (re-encode, compare) requires exactly this.
    """
    if n < 0:
        raise ValueError("RLP integers are non-negative")
    if n == 0:
        return b""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def decode(data):
    """Decode one canonical RLP item that occupies all of `data`."""
    item, rest = _decode_one(memoryview(data).toreadonly(), 0, len(data))
    if rest != len(data):
        raise ValueError("trailing bytes after RLP item")
    return item


def decode_list_items(payload):
    """Decode the items of a list, given the list's PAYLOAD (header stripped).

    Returns a list of (value, is_list) pairs, where `value` is bytes for a
    string item and the raw payload bytes for a list item. The proof walk needs
    to tell a 32-byte hash reference from an embedded node, which is exactly
    this distinction, so it cannot be flattened away.
    """
    out = []
    pos = 0
    mv = memoryview(payload).toreadonly()
    while pos < len(payload):
        kind, start, end, nxt = _header(mv, pos, len(payload))
        out.append((bytes(mv[start:end]), kind == "list"))
        pos = nxt
    return out


def _header(mv, pos, end):
    """(kind, payload_start, payload_end, next_pos) for the item at pos."""
    if pos >= end:
        raise ValueError("RLP item runs past the end")
    b = mv[pos]
    if b <= 0x7F:
        return ("str", pos, pos + 1, pos + 1)
    if b <= 0xB7:
        n = b - 0x80
        if n == 1 and pos + 1 < end and mv[pos + 1] <= 0x7F:
            raise ValueError("non-canonical RLP: single byte in string form")
        _bound(pos + 1 + n, end)
        return ("str", pos + 1, pos + 1 + n, pos + 1 + n)
    if b <= 0xBF:
        return _long(mv, pos, end, b - 0xB7, "str")
    if b <= 0xF7:
        n = b - 0xC0
        _bound(pos + 1 + n, end)
        return ("list", pos + 1, pos + 1 + n, pos + 1 + n)
    return _long(mv, pos, end, b - 0xF7, "list")


def _long(mv, pos, end, nlen, kind):
    _bound(pos + 1 + nlen, end)
    raw = bytes(mv[pos + 1:pos + 1 + nlen])
    if raw[0] == 0:
        raise ValueError("non-canonical RLP: length has a leading zero")
    n = int.from_bytes(raw, "big")
    if n <= 55:
        raise ValueError("non-canonical RLP: long form for a short item")
    start = pos + 1 + nlen
    _bound(start + n, end)
    return (kind, start, start + n, start + n)


def _bound(need, end):
    if need > end:
        raise ValueError("RLP item runs past the end")


def _decode_one(mv, pos, end):
    kind, start, stop, nxt = _header(mv, pos, end)
    if kind == "str":
        return (bytes(mv[start:stop]), nxt)
    items = []
    p = start
    while p < stop:
        item, p = _decode_one(mv, p, stop)
        items.append(item)
    return (items, nxt)
