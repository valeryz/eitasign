# host/ — the witness-bundle producer

The device has no network. Before it will display what a transaction does, it
needs the state that transaction reads — accounts, storage slots, code, block
headers — each with a Merkle-Patricia proof against the block's state root,
packed in the format `app/host/witness.h` specifies. This directory builds that
bundle from a real node.

`app/host/witness.h` is the contract. Nothing here invents a field, a default
or a tolerance it does not state.

## Running it

```sh
# any JSON-RPC endpoint that serves eth_createAccessList and eth_getProof
export ETH_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com   # the default

python3 -I make_witness.py \
    --from 0xc2c8ea7679b5119fe934bc20262ac99d9497517c \
    --to   0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14 \
    --data 0xd0e30db0 --value 0.001eth \
    --out build/sepolia.wit

./build/wit_check build/sepolia.wit        # the acceptance test
```

or, for an existing transaction (its own fields, including its access list):

```sh
python3 -I make_witness.py --from-tx 0x637ba4…140c --block latest \
    --out build/fromtx.wit
```

The URL comes from `--rpc`, else `$ETH_RPC_URL`, else
`https://ethereum-sepolia-rpc.publicnode.com` (Sepolia, chain id 11155111).
The node's own `eth_chainId` must match `--chain-id` or nothing is written: a
bundle carries the chain id the device signs for, so that is never a warning.

Python 3, standard library only — `urllib`, `json`, `struct`. Keccak-256 is
implemented here (`keccak256.py`), because `hashlib.sha3_256` is a *different
function*: same permutation, different padding, different digest for every
input. `make selftest` checks it against published digests before anything
else runs.

Alongside the bundle, `--out X` also writes `X.json`: the endpoint, the block,
the state root, and what each account contributed. It is provenance for a
bundle, not input to anything.

## The acceptance test

```sh
make selftest        # offline: keccak, RLP, and the serialiser end to end
make demo ARGS="--from 0x… --to 0x… --value 0.001eth"   # fetch, then verify
make check BUNDLE=build/sepolia.wit                     # verify a bundle file
```

`wit_check` compiles `app/host/witness.c`, `wit_verify.c` and `wit_mpt.c`
**unmodified** and runs `wit_open` then `wit_verify` over a bundle file, then
looks up every account, slot, code blob and the anchor's own block hash through
the device's accessors, then flips a byte in the anchor header and requires a
refusal. The producer is correct exactly when that passes; no check in this
directory is the standard.

`make selftest` needs no network. Besides keccak and RLP vectors it takes the
conformance bundle in `app/host/test_mpt_vectors.h` — a real mainnet
`eth_getProof` assembled "by a script OUTSIDE this tree" — walks every proof in
it with `mpt.py`, re-serialises its contents with `witness.py`, and hands the
result to `wit_check`. An outside bundle decoding under our layout and a bundle
written from it verifying is what makes `witness.py` a claim about the format
rather than about this directory agreeing with itself. It then runs negative
controls: a flipped proof byte, a truncated proof, a reordered proof, a
duplicate account, an absent account carrying a balance.

## What the producer actually does

1. **Pins the block.** `latest` is resolved by the `eth_getBlockByNumber` call
   that fetches the header, and every later call names that number. An access
   list from one block and proofs from another would give a bundle whose parts
   are each correct and whose whole proves nothing.
2. **Re-encodes the header** and requires `keccak256(rlp) == ` the block hash
   the node reported. This is the whole trust argument — the user is shown a
   number and a hash, everything else hangs off those bytes — so a wrong field
   order or a fork's new field missing stops the run here, in one keccak,
   rather than on the device.
3. **`eth_createAccessList`** to learn what the transaction touches, because
   knowing that requires executing it. The sender, the recipient and the
   block's coinbase are added explicitly: the access list lists none of them,
   and the device cannot invent an account.
4. **`eth_getProof` per account**, with its slots, and **`eth_getCode`** for
   every account whose code hash is not `keccak256("")`.
5. **Verifies everything before writing anything.** Every proof is walked here
   (`mpt.py`), every account leaf is compared against the fields the node
   reported separately, every code blob is hashed against its code hash. A
   bundle that cannot be built correctly is not written: the device would
   refuse it, and a partial bundle costs a USB transfer and a user's attention
   to find that out.

With `--from-tx` on a type-2 transaction there is one more check, and it is the
useful one for the transaction encoding: the nine signed fields plus the
chain's own `y_parity, r, s` are re-encoded and hashed, and the result must
equal the transaction hash the chain recorded. That pins field order, integer
minimality and the access-list shape against consensus rather than against
anything chosen here.

### Files

| | |
|---|---|
| `keccak256.py` | Keccak-f[1600], the Ethereum padding |
| `rlp.py` | RLP encoder, and a canonical-only decoder |
| `rpc.py` | JSON-RPC over `urllib`, with TLS verification kept on |
| `header.py` | the header field list, and the re-encode-and-hash check |
| `mpt.py` | the proof walk: inclusion, exclusion, or a refusal |
| `witness.py` | the on-the-wire format: `build()` and `parse()` |
| `make_witness.py` | the CLI that fetches, verifies and serialises |
| `selftest.py` | the offline tests |
| `wit_check.c` | the device's verifier, run over a bundle file |

## Things worth knowing before you debug something

**A public endpoint's proof window is narrow.** `publicnode`'s Sepolia node
serves `eth_getProof` for roughly its head block only; anything older gives
`distance to target block exceeds maximum proof window`. Two consequences:

* `--from-tx` without `--block` anchors at the transaction's *parent* block,
  which such an endpoint will usually refuse. Pass `--block latest` to anchor
  at the head instead (the state is then later than the one the transaction
  really saw), or point `--rpc` at an archive node.
* The window can close mid-run. Since mixing two blocks is not an option, the
  producer starts over at a fresh block, up to `--attempts` times (default 3).

**Public endpoints are load balancers.** A block the head reports can be absent
from whichever backend answers the next call. `rpc.py` retries that class of
error — `block not found`, `missing trie node`, rate limits — and reports
everything else exactly as the node said it.

**TLS.** A python.org framework build on macOS may ship with no CA bundle, in
which case `rpc.py` loads the system one from `/etc/ssl/cert.pem`.
Verification is never disabled: the node is not trusted for *state*, since
every value is proved against a root the user checks, but it is trusted for
which block is `latest`.

**The simulated call may revert.** The access list then covers the reverting
path only, which may be shorter than a successful run's. The producer says so
and continues — the bundle is a correct witness for that execution — but the
device may still refuse on a witness miss, and `--gas` is then required because
the node's gas figure is the gas the failure used.

## Where this had to make a judgement call

`witness.h` is specific about structure, and silent on a few things a producer
must nonetheless choose. Each of these is a decision, not a reading:

* **`fork`** (`Fork.ord`, the argument to `eita_set_fork`) is derived from the
  *shape* of the header — how many optional trailing fields it carries — and
  `header.py` names the oldest fork whose header looks like that. Forks that
  change no header field are indistinguishable this way (Paris from London,
  Osaka from Prague), so the value is a floor, and `--fork` overrides it.
  Sepolia today serves a header with `blockAccessListHash` and `slotNumber`
  past `requestsHash`, which is newer than Prague; for that shape the producer
  emits 21 (Amsterdam), the newest fork this tree knows.
* **`WitHeaderBlock.flags`** has no documented bits, so it is written as 0.
* **`off_tx`/`tx_len`** get the canonical `0x02 ‖ rlp([…])` signing payload.
  `witness.h` and `wit_tx.h` are emphatic that these bytes are *not* what the
  device signs and may only feed `wit_tx_crosscheck`; they are written in
  exactly the form that encoder produces so the cross-check is a real
  comparison, and the payload is re-decoded and re-encoded before it goes in to
  be sure it is canonical.
* **An account proved ABSENT** gets `code_hash = keccak256("")` and
  `storage_root` = the empty-trie root rather than whatever the node reported
  for a missing account (geth reports zero hashes). Both are true of an account
  that does not exist, and the device needs them: `wit_verify`'s `check_code`
  tolerates any cached code hash on an account flagged `WIT_ACCT_EMPTY`, but
  `wit_find_code` decides "this account has no code" by comparing against
  `keccak256("")` — so an absent account cached with a zero code hash verifies
  and then refuses every code lookup. `wit_check` reports that case as a note
  if it ever sees it.
* **Slot ordering** is by key as a 256-bit number, matching `u256_cmp` in
  `app/host/witness.c`; `eth_getProof` is asked for the keys in that order too,
  so the response maps onto the bundle without a resort.
* **Shared blob bytes are stored once.** Two accounts with identical code, or
  two proofs sharing a node, reference one copy. `witness.h` indexes the blob
  by offset and says nothing requiring distinct copies.
