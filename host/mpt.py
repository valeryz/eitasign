"""The Merkle-Patricia proof walk, host side.

Why a producer verifies the proofs it is about to ship:

* **It has to decide "absent" versus "present".** The bundle must say which,
  and the two are different claims: `WIT_ACCT_EMPTY` means the device accepts
  nonce and balance zero WITHOUT a leaf, so getting it wrong either way is a
  refusal at best. Nothing in an `eth_getProof` response states it — an
  all-zero account and a non-existent one look identical in the JSON — and the
  proof itself is the only place the answer actually lives.
* **It turns a device-side refusal into a host-side error message.** A bundle
  whose proofs do not walk is unbuildable, and saying so here, naming the
  account or slot, is the difference between a fixable report and "the device
  says WIT_E_SLOT_PROOF".
* **It pins the node's own numbers.** The fields that go into the bundle are
  cross-checked against the account leaf the proof produces, so a node that
  reports a balance inconsistent with its own proof is caught here.

This mirrors `app/host/wit_mpt.c` in structure on purpose — same root-to-leaf
ordering rule, same treatment of embedded nodes, same exclusion outcomes —
because its job is to predict exactly what that file will decide. It is not an
independent reimplementation of the trie and is not a substitute for the C
verifier being the acceptance oracle.
"""

from keccak256 import keccak256, EMPTY_TRIE_ROOT
import rlp


class ProofError(Exception):
    """The proof does not establish anything about the key: refuse."""


INCLUDED = "included"
EXCLUDED = "excluded"


def _nibble(key, i):
    return (key[i >> 1] & 0x0F) if (i & 1) else (key[i >> 1] >> 4)


def _hp_decode(path):
    """Compact ("hex prefix") encoding -> (is_leaf, nibbles list)."""
    if not path:
        raise ProofError("empty hex-prefix path")
    flags = path[0] >> 4
    if flags > 3:
        raise ProofError("bad hex-prefix flags 0x%x" % flags)
    is_leaf = bool(flags & 2)
    odd = bool(flags & 1)
    if not odd and (path[0] & 0x0F):
        raise ProofError("even-length path is not zero-padded")
    first = 1 if odd else 2
    nibs = [(path[j >> 1] & 0x0F) if (j & 1) else (path[j >> 1] >> 4)
            for j in range(first, len(path) * 2)]
    return is_leaf, nibs


def _node_items(node_bytes):
    """A node that arrived as its own proof entry, as a list of items.

    The node must be a canonical RLP list filling exactly its own bytes: the
    hash commits to every byte, so a node with anything after the list is a
    different node from the one that was hashed. rlp.decode rejects both
    non-canonical encodings and trailing bytes, which is why it is used here
    first and the payload is split out afterwards.
    """
    if not isinstance(rlp.decode(node_bytes), list):
        raise ProofError("proof node is not an RLP list")
    b = node_bytes[0]
    hdr = 1 if b <= 0xF7 else 1 + (b - 0xF7)
    return rlp.decode_list_items(node_bytes[hdr:])


def walk(root, key, nodes):
    """Walk `key` (32 bytes) from `root` (32 bytes) through ordered `nodes`.

    Returns (INCLUDED, value_bytes) or (EXCLUDED, None). `value_bytes` is the
    leaf item's payload, which for an account is the account list's RLP and for
    a storage slot is the RLP of the value.

    Raises ProofError on anything else: a node that does not hash to the
    reference that led to it, a malformed node, leftover nodes, a proof that
    ends mid-path. Nodes must be root-to-leaf and must not include nodes small
    enough to be embedded in their parent — that is what `eth_getProof`
    returns and what the device requires.
    """
    if len(root) != 32 or len(key) != 32:
        raise ProofError("root and key must be 32 bytes")

    if root == EMPTY_TRIE_ROOT:
        # Nothing can hash to the empty root, so a proof against it can only be
        # the empty proof, and it proves absence.
        if nodes:
            raise ProofError("proof offered against the empty trie root")
        return (EXCLUDED, None)

    expect = root
    consumed = 0
    idx = 0
    items = None          # the current node's items, when embedded

    while True:
        if items is None:
            if idx >= len(nodes):
                raise ProofError("proof ends after %d nodes with %d of 64 "
                                 "nibbles matched" % (len(nodes), consumed))
            node = nodes[idx]
            idx += 1
            got = keccak256(node)
            if got != expect:
                raise ProofError("proof node %d hashes to %s, expected %s"
                                 % (idx - 1, got.hex(), expect.hex()))
            items = _node_items(node)

        if len(items) == 17:
            if consumed == 64:
                _no_leftovers(idx, nodes)
                val, is_list = items[16]
                if is_list:
                    raise ProofError("branch value is a list")
                return (EXCLUDED, None) if not val else (INCLUDED, val)
            child, child_is_list = items[_nibble(key, consumed)]
            consumed += 1
        elif len(items) == 2:
            path, path_is_list = items[0]
            if path_is_list:
                raise ProofError("node path is a list")
            is_leaf, nibs = _hp_decode(path)
            if consumed + len(nibs) > 64:
                raise ProofError("node path runs past the end of the key")
            for i, n in enumerate(nibs):
                if n != _nibble(key, consumed + i):
                    # The path diverges, so the key is nowhere under this node.
                    # That IS the proof of absence.
                    _no_leftovers(idx, nodes)
                    return (EXCLUDED, None)
            consumed += len(nibs)
            if is_leaf:
                if consumed != 64:
                    raise ProofError("leaf ends the path at %d nibbles" % consumed)
                _no_leftovers(idx, nodes)
                val, is_list = items[1]
                if is_list:
                    raise ProofError("leaf value is a list")
                return (INCLUDED, val)
            child, child_is_list = items[1]
        else:
            raise ProofError("proof node has %d items, not 2 or 17" % len(items))

        if not child:
            _no_leftovers(idx, nodes)
            return (EXCLUDED, None)
        if not child_is_list:
            if len(child) != 32:
                raise ProofError("node reference is %d bytes, not 32" % len(child))
            expect = child
            items = None
            continue
        # An embedded node: under 32 bytes encoded, so it lives inside its
        # parent, consumes no proof entry and has no hash of its own.
        items = rlp.decode_list_items(child)


def _no_leftovers(idx, nodes):
    if idx != len(nodes):
        raise ProofError("%d proof nodes left unused after the answer"
                         % (len(nodes) - idx))


def account_leaf(value_bytes):
    """Decode RLP[nonce, balance, storageRoot, codeHash] from a state leaf."""
    item = rlp.decode(value_bytes)
    if not isinstance(item, list) or len(item) != 4:
        raise ProofError("account leaf is not a 4-item list")
    nonce, balance, sroot, chash = item
    for name, h in (("storageRoot", sroot), ("codeHash", chash)):
        if len(h) != 32:
            raise ProofError("account leaf %s is %d bytes" % (name, len(h)))
    for name, n in (("nonce", nonce), ("balance", balance)):
        if n[:1] == b"\x00":
            raise ProofError("account leaf %s has a leading zero byte" % name)
    return (int.from_bytes(nonce, "big"), int.from_bytes(balance, "big"),
            sroot, chash)
