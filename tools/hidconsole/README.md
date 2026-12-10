# eita HID console

Drives the device over WebHID with Ledger's APDU framing and **no Ledger library
in between**, so the wire is ours to choose. It exists because the Safe web app
signs successfully and then fails with nothing broadcast: to find out whose side
that is on, we need to send the same transaction ourselves and look at the
answer without a host interpreting it for us.

WebHID needs a secure context, and `file://` is not one:

    cd tools/hidconsole && python3 -m http.server 8731
    # then open http://localhost:8731/

Everything is on `window`, so the page's buttons and the devtools console are
interchangeable:

| call | what it does |
| --- | --- |
| `connect()` | HID chooser filtered to Ledger's vendor id `0x2c97` |
| `exchange("b0010000")` | one raw APDU; returns `{sw, data}` |
| `appVersion()` | `B0 01` and parses the length-value reply |
| `getAddress(path, display)` | `E0 02`; prints the address the device claims for the path |
| `signTx(hex)` | `E0 04` with P2 sign; chunks the body at 255 bytes |
| `signTx(hex, true)` | the store/start pair instead (P2 `0x01` then `0x02`) |
| `dmkOpen()` | replays the four APDUs the Ledger DMK sends when a session opens |
| `heartbeat(n)` | `B0 01` once a second, timing each; shows starvation directly |
| `dump()` | the last signature in `checksig.py`'s input format |

## Checking a signature

The browser does the wire, Python does the arithmetic — they share no code:

    # in the page, after signTx(...)
    dump()                       # also copies to the clipboard

    # in a shell
    pbpaste | python3 -I ../checksig.py - 0x401df6a92be71fd51e3246774bf6d113cc808921

`checksig.py` recomputes `keccak256(tx)`, recovers the signer from
`(hash, r, s, recid)`, decodes the unsigned transaction field by field, and
prints the signed transaction a host would broadcast along with its hash. It is
validated against the published EIP-155 example vector, which it reproduces byte
for byte.

Give it the address `getAddress()` reported, not one you remember: the question
being asked is whether the key that signs is the key we advertise.

## Reproducing the Safe failure

Get the transaction from Safe rather than inventing one — a hand-made transfer
is 100-odd bytes and a Safe deployment is 600-odd, and size is a suspect. In
devtools on the Safe tab, break on the `E0 04` that goes out (or read it off the
device log) and copy the body after the 21-byte path prefix.

For the Safe side itself, the error message is caught, not thrown to the
console: turn on **Pause on caught exceptions** in the Sources panel before
clicking through, and the stack says which check rejected us. That is cheaper
than guessing from the wire.
