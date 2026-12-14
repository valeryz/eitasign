#!/usr/bin/env python3
"""Build a witness bundle for one candidate transaction, from a real node.

    ETH_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com \
    python3 -I make_witness.py --from 0x... --to 0x... --value 0.001eth \
                               --data 0x... --block latest --out b.wit

What it does, and why in this order (app/host/witness.h is the format's
authority; this file only has to satisfy it):

1. **Pin the block.** "latest" is resolved by the call that fetches the header,
   and every subsequent call names that NUMBER. Asking the node for an access
   list at one block and proofs at another would produce a bundle whose parts
   are each correct and whose whole proves nothing.
2. **eth_createAccessList** to find out what the transaction touches. Knowing
   that requires executing it, which is why the node is asked rather than the
   calldata guessed at. The sender, the recipient and the block's coinbase are
   added explicitly: the access list may omit all three, and the device needs
   the sender's nonce and balance to evaluate anything at all.
3. **eth_getProof per account**, with its slots, at that block.
4. **eth_getCode** for every account whose code hash is not keccak256("").
5. **Verify everything before writing anything.** Each proof is walked here
   (host/mpt.py), each account leaf is compared against the fields the node
   reported separately, each code blob is hashed against its code hash, and
   the header is re-encoded and hashed against the block hash. A bundle that
   cannot be built correctly is not written at all: the device would refuse it,
   and a partial bundle costs a USB transfer and a user's attention to learn
   that.

What it does NOT do: choose values for the device. Gas, fees and nonce come
from the node or from the command line; a field that can be neither fetched nor
given is an error, not a default.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import header as header_mod
import mpt
import rlp
import witness
from keccak256 import KECCAK_EMPTY, EMPTY_TRIE_ROOT, keccak256
from rpc import (DEFAULT_URL, SEPOLIA_CHAIN_ID, Rpc, RpcError, hex_addr,
                 hex_bytes, hex_int, hex_word)


class Refusal(Exception):
    """Something cannot be established, so no bundle is emitted."""


def log(msg):
    print(msg, file=sys.stderr)


# ---------------------------------------------------------------- arguments --

def parse_value(s):
    """A wei amount: decimal, 0x-hex, or a suffixed amount like 0.01eth."""
    s = s.strip().lower().replace("_", "")
    for suffix, scale in (("eth", 10 ** 18), ("gwei", 10 ** 9), ("wei", 1)):
        if s.endswith(suffix):
            num = s[:-len(suffix)].strip()
            if "." in num:
                whole, frac = num.split(".", 1)
                digits = len(str(scale)) - 1
                if len(frac) > digits:
                    raise Refusal("%s has more precision than 1 wei" % s)
                return int(whole or "0") * scale + int(frac.ljust(digits, "0"))
            return int(num) * scale
    return int(s, 16) if s.startswith("0x") else int(s)


def parse_args(argv):
    ap = argparse.ArgumentParser(
        description="Produce a witness bundle for a hardware wallet.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="The RPC endpoint comes from --rpc, else $ETH_RPC_URL, else\n"
               "%s (Sepolia, chain id %d).\n"
               "The endpoint must serve eth_createAccessList and eth_getProof;\n"
               "proofs for an old block need an archive node."
               % (DEFAULT_URL, SEPOLIA_CHAIN_ID))
    ap.add_argument("--rpc", help="JSON-RPC URL (default $ETH_RPC_URL)")
    ap.add_argument("--chain-id", type=int, default=SEPOLIA_CHAIN_ID,
                    help="the chain the bundle is for; the node must agree "
                         "(default %d, Sepolia)" % SEPOLIA_CHAIN_ID)
    ap.add_argument("--block",
                    help="block number, 0x-hex, or 'latest' (default latest; "
                         "with --from-tx, the transaction's parent block)")
    ap.add_argument("--from", dest="sender", help="sender address")
    ap.add_argument("--to", help="recipient address; omit for a creation")
    ap.add_argument("--value", default="0", help="wei, or e.g. 0.01eth")
    ap.add_argument("--data", default="0x", help="calldata, hex")
    ap.add_argument("--tx", dest="tx_raw", metavar="HEX",
                    help="build a witness for EXACTLY these transaction bytes "
                         "(a type-2 envelope, as a device was asked to sign "
                         "them). The bytes go into the bundle verbatim, so "
                         "the device's byte-equality check cannot fail for a "
                         "re-encoding difference -- which is the whole point "
                         "of taking them rather than rebuilding them from "
                         "fields.")
    ap.add_argument("--from-tx", metavar="HASH",
                    help="take from/to/value/data from an existing "
                         "transaction, and anchor at its parent block")
    ap.add_argument("--nonce", type=lambda s: int(s, 0),
                    help="override the sender nonce the node reports")
    ap.add_argument("--gas", type=lambda s: int(s, 0), help="gas limit")
    ap.add_argument("--max-fee", help="maxFeePerGas (wei)")
    ap.add_argument("--priority-fee", help="maxPriorityFeePerGas (wei)")
    ap.add_argument("--fork", type=int,
                    help="fork ordinal for eita_set_fork; derived from the "
                         "header's shape when omitted")
    ap.add_argument("--extra-headers", type=int, default=0, metavar="N",
                    help="also carry the N parent headers, so BLOCKHASH can "
                         "reach back that far (default 0)")
    ap.add_argument("--slot", action="append", default=[], metavar="ADDR:KEY",
                    help="an extra storage slot to include, repeatable")
    ap.add_argument("--account", action="append", default=[], metavar="ADDR",
                    help="an extra account to include, repeatable")
    ap.add_argument("--attempts", type=int, default=3, metavar="N",
                    help="with --block latest, restart at a fresh block this "
                         "many times if the node's state window closes while "
                         "fetching (default 3)")
    ap.add_argument("--no-access-list", action="store_true",
                    help="build the candidate transaction with an EMPTY access "
                         "list. The discovered list is still used to fetch "
                         "proofs; it is only left out of the transaction "
                         "itself. The device's decoder refuses a non-empty "
                         "one (app/wallet/txdecode.h), and most wallets do not "
                         "send one, so this is the shape a device actually "
                         "meets. It changes gas: access-list entries are "
                         "pre-warmed, so a simulation of this transaction "
                         "charges cold prices for the first touch of each.")
    ap.add_argument("--out", required=True, help="bundle file to write")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap.parse_args(argv)


# ----------------------------------------------------------------- fetching --

def fetch_header(rpc, spec):
    """The anchor block, its header RLP, and how many optional fields it has.

    A tag like 'latest' is resolved by this very call, so the block we pin is
    the one the node that answered actually had. Every later call names that
    NUMBER: asking for an access list at one block and proofs at another would
    give a bundle whose parts are each correct and whose whole proves nothing.

    'pending' is refused — it has no state root, so nothing can be proved
    against it.
    """
    if spec == "pending":
        raise Refusal("a pending block has no state root; nothing can be "
                      "proved against it")
    if not str(spec).startswith("0x") and str(spec) not in (
            "latest", "earliest", "safe", "finalized"):
        spec = hex(int(spec))
    block = rpc.call("eth_getBlockByNumber", [spec, False])
    if block is None:
        raise Refusal("the node has no block %s" % spec)
    enc, n_optional = header_mod.encode_header(block)
    return block, enc, n_optional


def header_record(block, enc):
    return witness.BlockHeader(
        enc,
        hex_bytes(block["hash"], "block hash", 32),
        hex_bytes(block["stateRoot"], "state root", 32),
        hex_bytes(block["parentHash"], "parent hash", 32),
        hex_int(block["number"], "number"),
        hex_int(block["timestamp"], "timestamp"))


def access_list(rpc, call_obj, number_hex):
    r = rpc.call("eth_createAccessList", [call_obj, number_hex])
    if "error" in r:
        # The simulated call reverted. The access list is still what THAT
        # execution touched, which is what the device will replay, so the
        # bundle is buildable — but a revert often means a shorter path than a
        # successful call would take, so it is said out loud.
        log("warning: eth_createAccessList reports %r; the access list covers "
            "the reverting path only, so the device may still refuse on a "
            "witness miss" % r["error"])
    out = {}
    for entry in r.get("accessList", []):
        addr = hex_addr(entry["address"])
        keys = out.setdefault(addr, set())
        for k in entry.get("storageKeys", []):
            keys.add(hex_word(k, "storage key"))
    return out, r


def fetch_account(rpc, addr, keys, number_hex, state_root, verbose):
    """One account, with its slots, proved against `state_root`.

    Everything the node says about the account is cross-checked against the
    account leaf its own proof produces, so a node whose fields and proof
    disagree is caught here rather than making a bundle the device refuses.
    """
    keys = sorted(keys, key=lambda k: int.from_bytes(k, "big"))
    r = rpc.call("eth_getProof", ["0x" + addr.hex(),
                                  ["0x" + k.hex() for k in keys], number_hex])
    nonce = hex_int(r["nonce"], "nonce")
    balance = hex_int(r["balance"], "balance")
    code_hash = hex_bytes(r["codeHash"], "codeHash", 32)
    storage_root = hex_bytes(r["storageHash"], "storageHash", 32)
    proof = [hex_bytes(n, "proof node") for n in r["accountProof"]]

    try:
        outcome, leaf = mpt.walk(state_root, keccak256(addr), proof)
    except mpt.ProofError as e:
        raise Refusal("the account proof for 0x%s does not walk against the "
                      "state root: %s" % (addr.hex(), e)) from None

    exists = outcome == mpt.INCLUDED
    if exists:
        l_nonce, l_balance, l_sroot, l_chash = mpt.account_leaf(leaf)
        if (l_nonce, l_balance, l_sroot, l_chash) != (nonce, balance,
                                                      storage_root, code_hash):
            raise Refusal(
                "the node's fields for 0x%s disagree with its own proof: "
                "reported nonce %d balance %d storageRoot 0x%s codeHash 0x%s, "
                "proved nonce %d balance %d storageRoot 0x%s codeHash 0x%s"
                % (addr.hex(), nonce, balance, storage_root.hex(),
                   code_hash.hex(), l_nonce, l_balance, l_sroot.hex(),
                   l_chash.hex()))
    else:
        # Proved ABSENT. The trie says this account does not exist, so its
        # nonce, balance, code and storage are all empty by definition — and
        # the bundle must say so, because wit_mpt_account checks nonce and
        # balance are zero for an absent account and rejects it otherwise.
        if nonce or balance:
            raise Refusal("0x%s proves ABSENT from the state trie but the node "
                          "reports nonce %d balance %d"
                          % (addr.hex(), nonce, balance))
        nonce, balance = 0, 0
        # keccak256("") rather than the zero hash the node may report for a
        # missing account: the device's wit_find_code decides "this account has
        # no code" by comparing the code hash against keccak256(""), and would
        # otherwise refuse every code lookup on an account it just verified.
        code_hash = KECCAK_EMPTY
        storage_root = EMPTY_TRIE_ROOT

    code = None
    if code_hash != KECCAK_EMPTY:
        raw = hex_bytes(rpc.call("eth_getCode", ["0x" + addr.hex(), number_hex]),
                        "code")
        got = keccak256(raw)
        if got != code_hash:
            raise Refusal("keccak256(eth_getCode(0x%s)) is 0x%s but the account's "
                          "code hash is 0x%s" % (addr.hex(), got.hex(),
                                                 code_hash.hex()))
        code = raw

    slots = []
    by_key = {hex_word(sp["key"], "storage key"): sp
              for sp in r.get("storageProof", [])}
    for k in keys:
        sp = by_key.get(k)
        if sp is None:
            raise Refusal("the node returned no storage proof for slot 0x%s of "
                          "0x%s" % (k.hex(), addr.hex()))
        value = hex_int(sp["value"], "slot value")
        nodes = [hex_bytes(n, "storage proof node") for n in sp["proof"]]
        if storage_root == EMPTY_TRIE_ROOT and nodes:
            # Nothing can hash to the empty-trie root, so such a proof cannot
            # establish anything; the device requires an empty proof here.
            raise Refusal("0x%s has an empty storage trie but the node sent %d "
                          "proof nodes for slot 0x%s"
                          % (addr.hex(), len(nodes), k.hex()))
        try:
            outcome, leaf = mpt.walk(storage_root, keccak256(k), nodes)
        except mpt.ProofError as e:
            raise Refusal("the storage proof for slot 0x%s of 0x%s does not "
                          "walk against its storage root: %s"
                          % (k.hex(), addr.hex(), e)) from None
        if value == 0:
            if outcome != mpt.EXCLUDED:
                raise Refusal("slot 0x%s of 0x%s is reported zero but the proof "
                              "shows it present" % (k.hex(), addr.hex()))
        else:
            if outcome != mpt.INCLUDED:
                raise Refusal("slot 0x%s of 0x%s is reported 0x%x but proves "
                              "ABSENT" % (k.hex(), addr.hex(), value))
            if leaf != rlp.encode(value):
                raise Refusal("slot 0x%s of 0x%s: the leaf holds %s, not the "
                              "RLP of the reported value 0x%x"
                              % (k.hex(), addr.hex(), leaf.hex(), value))
        slots.append(witness.Slot(k, value, nodes))

    if verbose:
        log("  0x%s %s nonce %d balance %d code %s slots %d"
            % (addr.hex(), "present" if exists else "ABSENT", nonce, balance,
               "%d B" % len(code) if code else "none", len(slots)))
    return witness.Account(addr, nonce, balance, code_hash, storage_root,
                           exists, code=code, proof=proof, slots=slots)


# ------------------------------------------------------- the candidate tx ----

def parse_type2(hexstr):
    """The fields of a type-2 envelope, as the device will read them.

    Not a decoder for the device's benefit -- the device has its own, which
    proves its reading by re-encoding. This one exists so the producer knows
    which accounts to fetch proofs for, and so the fee and nonce fields do not
    have to be guessed when the exact bytes are already in hand.
    """
    raw = bytes.fromhex(hexstr[2:] if hexstr.startswith("0x") else hexstr)
    if not raw or raw[0] != 0x02:
        raise Refusal("only a type-2 (EIP-1559) envelope can be carried; "
                      "these bytes start with 0x%02x" % (raw[0] if raw else 0))
    f = rlp.decode(raw[1:])
    if not isinstance(f, list) or len(f) < 9:
        raise Refusal("a type-2 payload is a list of at least 9 items, got %r"
                      % (type(f).__name__,))
    n = lambda b: int.from_bytes(b, "big") if b else 0
    return {
        "raw": raw,
        "chain_id": n(f[0]), "nonce": n(f[1]),
        "priority": n(f[2]), "max_fee": n(f[3]), "gas": n(f[4]),
        "to": "0x" + f[5].hex() if f[5] else None,
        "value": n(f[6]), "data": "0x" + f[7].hex(),
        "acl": [(e[0], list(e[1])) for e in f[8]],
    }


def tx_bytes(chain_id, nonce, priority_fee, max_fee, gas, to, value, data,
             acl):
    """0x02 ‖ rlp([...]) — the EIP-1559 signing payload.

    This is the bundle's `off_tx`/`tx_len` copy. witness.h and wit_tx.h are
    emphatic that it is NOT what the device signs: the device encodes the
    payload from the fields it displayed, and may use this copy only to
    cross-check (wit_tx_crosscheck). It is written in exactly the canonical
    form that encoder produces so that the cross-check is a real comparison.
    """
    items = tx_items(chain_id, nonce, priority_fee, max_fee, gas, to, value,
                     data, acl)
    return bytes([0x02]) + rlp.encode(items)


def tx_items(chain_id, nonce, priority_fee, max_fee, gas, to, value, data, acl):
    # A contract creation has NO `to`, and that is the empty string, not twenty
    # zero bytes; wit_tx.h calls this out because it changes the hash.
    return [chain_id, nonce, priority_fee, max_fee, gas,
            to if to is not None else b"", value, data,
            [[a, list(ks)] for a, ks in acl]]


def check_tx_encoder(tx, items):
    """Re-encode a real signed type-2 transaction and demand its own hash.

    The signing payload's keccak is not published anywhere, but the SIGNED
    form's is: it is the transaction hash the chain recorded. So appending the
    chain's own y_parity, r and s to our nine fields and hashing gives a check
    of the field order, the integer minimality and the access-list shape
    against consensus, using a value we did not choose. This is the only way
    to know the bytes at `off_tx` are the ones the device's own encoder will
    produce when it cross-checks them.
    """
    y = hex_int(tx.get("yParity", tx.get("v", "0x0")), "yParity")
    r = hex_int(tx["r"], "r")
    s = hex_int(tx["s"], "s")
    signed = bytes([0x02]) + rlp.encode(items + [y, r, s])
    got = keccak256(signed)
    want = hex_bytes(tx["hash"], "transaction hash", 32)
    if got != want:
        raise Refusal(
            "re-encoding transaction %s from its own fields gives hash 0x%s, "
            "not the 0x%s the chain recorded: this producer's transaction "
            "encoding disagrees with consensus, so the bytes it would put at "
            "off_tx cannot be trusted as a cross-check"
            % (tx["hash"], got.hex(), want.hex()))
    return len(signed)


def tx_params(rpc, args, block, sender_account, acl_result):
    # The sender's nonce comes from its own account entry, which was PROVED
    # against the state root a moment ago. eth_getTransactionCount would be a
    # second, unproved source for the same number, and one more call inside the
    # window the proofs have to be fetched in.
    nonce = args.nonce if args.nonce is not None else sender_account.nonce

    base_fee = hex_int(block["baseFeePerGas"], "baseFeePerGas") \
        if "baseFeePerGas" in block else 0
    if args.priority_fee is not None:
        priority = parse_value(args.priority_fee)
    else:
        try:
            priority = hex_int(rpc.call("eth_maxPriorityFeePerGas", []),
                               "maxPriorityFeePerGas")
        except RpcError as e:
            raise Refusal("the node will not suggest a priority fee (%s); pass "
                          "--priority-fee" % e) from None
    if args.max_fee is not None:
        max_fee = parse_value(args.max_fee)
    else:
        # Room for one base-fee doubling, which is the usual wallet choice;
        # it is a transaction parameter, not a fact about the chain, so it is
        # overridable and reported.
        max_fee = 2 * base_fee + priority
    if max_fee < priority:
        raise Refusal("maxFeePerGas %d is below maxPriorityFeePerGas %d"
                      % (max_fee, priority))

    gas = args.gas
    if gas is None:
        gas = acl_result.get("gasUsed")
        if gas is None:
            raise Refusal("no gas limit: the node reported no gasUsed for the "
                          "access list; pass --gas")
        gas = hex_int(gas, "gasUsed")
        if "error" in acl_result:
            raise Refusal("the simulated call failed (%r), so the node's gas "
                          "figure is the gas the FAILURE used; pass --gas to "
                          "say what the transaction should carry"
                          % acl_result["error"])
    return nonce, priority, max_fee, gas


# ------------------------------------------------------------------- driver --

def produce(args):
    rpc = Rpc(args.rpc, verbose=args.verbose)
    log("rpc %s" % rpc.url)

    chain_id = hex_int(rpc.call("eth_chainId", []), "chainId")
    if chain_id != args.chain_id:
        raise Refusal("the node is on chain %d, not the %d this bundle is for. "
                      "A bundle carries its chain id and the device signs for "
                      "it, so this is never a warning."
                      % (chain_id, args.chain_id))

    sender, to, value, data = args.sender, args.to, args.value, args.data
    given = None
    if args.tx_raw:
        given = parse_type2(args.tx_raw)
        if given["chain_id"] != chain_id:
            raise Refusal("these bytes are for chain %d, the node is on %d"
                          % (given["chain_id"], chain_id))
        to, value, data = given["to"], given["value"], given["data"]
        if not sender:
            raise Refusal("--tx needs --from: a transaction names its sender "
                          "only through the signature, so the bytes cannot "
                          "say who will sign them")
    block_spec = args.block or "latest"
    chain_tx = None
    if args.from_tx:
        chain_tx = rpc.call("eth_getTransactionByHash", [args.from_tx])
        if chain_tx is None:
            raise Refusal("the node does not know transaction %s" % args.from_tx)
        if chain_tx.get("blockNumber") is None:
            raise Refusal("transaction %s is not in a block yet" % args.from_tx)
        sender, to = chain_tx["from"], chain_tx["to"]
        value, data = chain_tx["value"], chain_tx["input"]
        if args.block is None:
            # The state the transaction actually saw is the state its own block
            # started from, so the parent is the honest anchor. (Mid-block
            # state, after earlier transactions in the same block, is not
            # available through any standard RPC method.) An explicit --block
            # overrides this, which is what makes the path usable on a node
            # whose proof window is only a block or two wide.
            block_spec = hex(hex_int(chain_tx["blockNumber"], "blockNumber") - 1)
        log("transaction %s: from %s to %s value %s data %d B, type %s"
            % (args.from_tx, sender, to, value, len(data) // 2 - 1,
               chain_tx.get("type")))

    if not sender:
        raise Refusal("no sender: pass --from or --from-tx")
    sender = hex_addr(sender, "sender")
    to_addr = hex_addr(to, "recipient") if to else None
    value = parse_value(value) if isinstance(value, str) else value
    data = hex_bytes(data, "calldata")

    # Everything from here to the last eth_getProof has to describe ONE block,
    # and a public endpoint serves proofs for only a few blocks around its head
    # (publicnode's Sepolia window is about one block). So the window-sensitive
    # calls — the block, the access list, the proofs — are kept together and
    # nothing else is done between them; main() re-anchors at a fresh block if
    # the window closes mid-run, because mixing two blocks is not an option.
    block, hdr_rlp, n_optional = fetch_header(rpc, block_spec)
    number = hex_int(block["number"], "block number")
    number_hex = hex(number)
    log("anchoring at block %d (%s)" % (number, number_hex))
    log("header re-encoded: %d bytes, keccak matches the reported block hash %s"
        % (len(hdr_rlp), block["hash"]))

    if args.fork is not None:
        fork, fork_name = args.fork, "given on the command line"
    else:
        fork, fork_name = header_mod.fork_for(n_optional)
        log("fork %d (%s), derived from the header's %d optional fields; pass "
            "--fork to override" % (fork, fork_name, n_optional))

    call_obj = {"from": "0x" + sender.hex(), "value": hex(value),
                "data": "0x" + data.hex()}
    if to_addr is not None:
        call_obj["to"] = "0x" + to_addr.hex()
    acl, acl_result = access_list(rpc, call_obj, number_hex)
    log("access list: %d account(s), %d slot(s)"
        % (len(acl), sum(len(v) for v in acl.values())))

    # The access list says what the CODE touched. The sender is always touched
    # (nonce and balance), the recipient is always touched (code and balance),
    # and the coinbase is touched by fee payment and by EIP-3651's warm access
    # — a node has no reason to list any of them, and the device cannot invent
    # them.
    wanted = dict(acl)
    for a in [sender] + ([to_addr] if to_addr else []) + \
             [hex_addr(block["miner"], "coinbase")]:
        wanted.setdefault(a, set())
    for a in args.account:
        wanted.setdefault(hex_addr(a, "extra account"), set())
    for spec in args.slot:
        if ":" not in spec:
            raise Refusal("--slot wants ADDR:KEY, got %r" % spec)
        a, k = spec.split(":", 1)
        wanted.setdefault(hex_addr(a, "slot account"), set()).add(
            hex_word(k, "slot key"))

    state_root = hex_bytes(block["stateRoot"], "state root", 32)
    accounts = []
    for addr in sorted(wanted, key=lambda a: int.from_bytes(a, "big")):
        accounts.append(fetch_account(rpc, addr, wanted[addr], number_hex,
                                      state_root, True))

    headers = [header_record(block, hdr_rlp)]
    for i in range(args.extra_headers):
        n = number - 1 - i
        if n < 0:
            raise Refusal("cannot carry %d parent headers below block 0"
                          % args.extra_headers)
        pb, penc, _ = fetch_header(rpc, hex(n))
        rec = header_record(pb, penc)
        if rec.block_hash != headers[-1].parent_hash:
            raise Refusal("block %d is not the parent of block %d: the chain "
                          "the node served does not link" % (n, n + 1))
        headers.append(rec)
    if args.extra_headers:
        log("carrying %d headers, chained back to block %d"
            % (len(headers), headers[-1].number))

    sender_account = next(a for a in accounts if a.address == sender)
    tx_acl = sorted(((a, sorted(ks)) for a, ks in acl.items()),
                    key=lambda t: int.from_bytes(t[0], "big"))
    encoder_checked = False
    if chain_tx is not None and chain_tx.get("type") == "0x2":
        # A real transaction's own fields, in its own order: its access list is
        # part of what was signed, so it cannot be replaced with the one the
        # access-list call just produced.
        nonce = hex_int(chain_tx["nonce"], "nonce")
        gas = hex_int(chain_tx["gas"], "gas")
        max_fee = hex_int(chain_tx["maxFeePerGas"], "maxFeePerGas")
        priority = hex_int(chain_tx["maxPriorityFeePerGas"],
                           "maxPriorityFeePerGas")
        tx_acl = [(hex_addr(e["address"]),
                   [hex_word(k, "access key") for k in e.get("storageKeys", [])])
                  for e in chain_tx.get("accessList", [])]
        items = tx_items(chain_id, nonce, priority, max_fee, gas, to_addr,
                         value, data, tx_acl)
        signed_len = check_tx_encoder(chain_tx, items)
        encoder_checked = True
        log("transaction encoder checked against consensus: the %d-byte signed "
            "form of these fields hashes to %s" % (signed_len, chain_tx["hash"]))
    else:
        if chain_tx is not None:
            # wit_tx.h implements type 2 only, so a legacy or 2930 or blob
            # transaction cannot be carried as itself. What goes in off_tx is a
            # type-2 payload for the same from/to/value/data, with fresh fee
            # and nonce fields — a different transaction, and said so.
            log("note: transaction %s is type %s, which wit_tx.h does not "
                "encode; off_tx carries a type-2 payload for the same "
                "from/to/value/data and the encoder check is skipped"
                % (args.from_tx, chain_tx.get("type")))
        nonce, priority, max_fee, gas = tx_params(rpc, args, block,
                                                  sender_account, acl_result)
    if args.no_access_list and tx_acl:
        log("candidate transaction built with an EMPTY access list (%d entries "
            "dropped); the proofs still cover them" % len(tx_acl))
        tx_acl = []
    if given is not None:
        # Verbatim. The device compares the bundle's candidate transaction to
        # the bytes it was asked to sign BYTE FOR BYTE, so rebuilding them
        # from fields here would put a re-encoding difference between the two
        # and turn a correct witness into a refusal.
        raw_tx = given["raw"]
        nonce, priority = given["nonce"], given["priority"]
        max_fee, gas = given["max_fee"], given["gas"]
    else:
        raw_tx = tx_bytes(chain_id, nonce, priority, max_fee, gas, to_addr, value,
                          data, tx_acl)
    # The device re-encodes from fields and compares (wit_tx_crosscheck), so
    # these bytes are only useful if they are canonical: anything a decoder
    # would normalise would show up there as a mismatch.
    body = raw_tx[1:]
    if rlp.encode(rlp.decode(body)) != body:
        raise Refusal("internal: the transaction payload is not canonical RLP")
    log("candidate tx: nonce %d gas %d maxFee %d priority %d value %d, %d bytes"
        % (nonce, gas, max_fee, priority, value, len(raw_tx)))

    bundle = witness.build(chain_id, fork, headers, accounts, tx=raw_tx)
    log("bundle: %d bytes, %d accounts, %d slots, %d headers"
        % (len(bundle), len(accounts), sum(len(a.slots) for a in accounts),
           len(headers)))
    return bundle, {
        "rpc": rpc.url, "rpc_calls": rpc.calls, "chain_id": chain_id,
        "fork": fork, "fork_source": fork_name, "block": number,
        "block_hash": block["hash"], "state_root": block["stateRoot"],
        "accounts": [{"address": "0x" + a.address.hex(),
                      "exists": a.exists, "nonce": a.nonce,
                      "balance": a.balance,
                      "code_len": len(a.code) if a.code else 0,
                      "slots": len(a.slots),
                      "proof_nodes": len(a.proof)} for a in accounts],
        "tx_len": len(raw_tx), "bundle_len": len(bundle),
        "tx_encoder_checked_against_chain": encoder_checked,
        "from_tx": args.from_tx,
    }


# A node drops out of its proof window while we are still fetching: the block
# we pinned stops being servable. The only correct response is to start over at
# a newer block, because a bundle whose accounts come from two state roots
# proves nothing about either.
_WINDOW_GONE = ("proof window", "missing trie node", "block not found",
                "header not found", "unknown block")


def _window_closed(exc):
    msg = str(exc).lower()
    return any(p in msg for p in _WINDOW_GONE)


def main(argv):
    args = parse_args(argv)
    bundle = meta = None
    for attempt in range(1, args.attempts + 1):
        try:
            bundle, meta = produce(args)
            break
        except (Refusal, RpcError, witness.BundleError, mpt.ProofError) as e:
            if _window_closed(e) and attempt < args.attempts and \
                    args.block in (None, "latest"):
                log("the node's state window closed while fetching (%s); "
                    "re-anchoring at a fresh block (attempt %d of %d)"
                    % (e, attempt + 1, args.attempts))
                continue
            log("REFUSED: %s" % e)
            log("no bundle written")
            return 1
    with open(args.out, "wb") as f:
        f.write(bundle)
    log("wrote %s" % args.out)
    with open(args.out + ".json", "w") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
