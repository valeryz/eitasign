# Running the demo

Nine transactions are already prepared. **You do not supply a `tx` for any of
them** — each witness bundle in `samples/` carries its own candidate
transaction, and the device checks that the bytes it is asked to sign are
byte-for-byte the ones the bundle was built around. That check is the point:
a witness for a different transaction would let the device show a true effect
for something nobody is signing.

```sh
python3 -I tools/hidtalk.py simulate samples/nft-approve-all.wit
```

That pushes the bundle, the device verifies the Merkle proofs against the
block's state root, executes the transaction, shows the effect, and signs when
you press the button. `tools/hidtalk.py verdict` then reads back the status and
counts the device drew that screen from — a screen cannot be read by a test, so
without it "the device simulated this" rests on a photograph.

`witnessd.py sign <tx-hex>` is the other path, and it is the one that takes raw
hex: it builds a witness for a transaction that does not have one yet, by
asking an RPC. Use it for something new, not for the prepared examples.

## The reverting example goes over HID, not the daemon

`witnessd --prewarm` cannot build a bundle for a transaction that reverts:

    REFUSED: the simulated call failed ('execution reverted: ERC20: transfer
    amount exceeds balance'), so the node's gas figure is the gas the FAILURE
    used; pass --gas to say what the transaction should carry

That is the producer being careful rather than failing. `eth_estimateGas` on a
reverting call reports what the revert consumed, and adopting that as the
transaction's gas limit would build a witness for a transaction nobody asked
to sign. So for `erc20-transfer-that-fails`, push the saved bundle instead:

    python3 -I tools/hidtalk.py simulate samples/erc20-transfer-that-fails.wit

Same bytes, same screen; only the delivery differs.

## Consecutive confirmations

Until `e8f7bfab` only the FIRST simulation after boot was right — see
`app/host/test_sim_reuse.c`. If you are ever reading a verdict that looks
wrong, check `hidtalk build` against the marker that carries the fix before
suspecting anything else.

## The nine

Run `python3 -I samples/make_examples.py --recipes` for the current list. It
prints, for each example, the Etherscan page for the contract, the `cast`
command that produces the calldata, and the command that runs it on the device
— and it **checks** that `cast` reproduces the calldata the bundle was built
from, byte for byte. A recipe nobody runs drifts from what it describes; this
one fails rather than drifts.

| example | what it is | what the screen shows |
|---|---|---|
| `nft-approve-all` | `setApprovalForAll` on a real ERC-721 | `you allow ALL to 0xc4c5…c815  ON` |
| `erc20-approve` | approve 100 USDC to a spender | `allowance[you][0xc4c5…]  +100000000` |
| `weth-deposit` | wrap 0.005 ETH — a DeFi deposit | two balances move, `balanceOf[you]` appears |
| `eth-to-safe` | 0.01 ETH to a Safe | two balances move |
| `erc20-transfer-that-fails` | send USDC this account lacks | **REVERTS** — before you pay |
| `wrong-contract` | an NFT method at a non-NFT address | **REVERTS** — the paste-the-wrong-address mistake |
| `safe-getthreshold` | read a Safe's threshold | no changes, and the returned value |

The two that revert are worth as much camera time as the ones that succeed.
Telling you a transaction will fail *before* you pay for it is most of the
value, and it is exactly what a blind signer cannot give you.

`nft-approve-all` is the strongest single shot: it is the approval a drainer
asks for, it has the same storage shape as an ERC-20 allowance, and the device
distinguishes them — see below.

## Showing where the calldata comes from

Two ways, both camera-friendly:

* **Etherscan.** The recipes print `…/address/<contract>#writeContract` for
  each example. The verified source and the function signature are on that
  page, so you can show that `setApprovalForAll(address,bool)` is what the
  contract actually declares.
* **`cast`.** `cast calldata 'setApprovalForAll(address,bool)' 0xc4c5… true`
  prints the exact 68 bytes in the bundle. `cast 4byte 0xa22cb465` resolves the
  selector back to the signature, which is the same derivation the device's own
  attribution uses to pick the word on the screen.

That chain — a human-readable call, an independently derived selector, the
bytes, the device's screen — is the whole claim in four steps, and every link
is checkable on camera.

## MetaMask and Safe, with a real effect screen

They hold the HID interface in a browser and do not speak the witness
protocol, so they cannot be asked for a witness. The device therefore asks
somebody else, on a pipe no signing host uses — its USB CDC serial.

```sh
python3 -I tools/witnessd.py listen     # parks on serial, touches no HID
```

Then sign from MetaMask or Safe as usual. The device, finding it has no
witness and no witness-serving host, writes the transaction bytes on the
serial; the daemon builds a bundle for exactly those bytes and streams it
back; the device verifies the proofs, executes, shows the effect, and returns
the signature the browser asked for. The browser never learns any of this
happened — the only difference it can observe is that the signature took a
couple of seconds longer.

`listen` asks the device for its address once at startup and then **releases
the HID interface**, which is the thing it exists not to hold. If a browser
already has it, pass `--from 0x…`.

Three things worth knowing:

* If no daemon is listening the device does not wait at all. It waits only
  when it has heard a heartbeat in the last two seconds, so a signature with
  nobody on the channel costs nothing, and a daemon started *after* the app is
  still found, within half a second.
* A host that announced (`witnessd serve`, `witnessd sign`) is asked over HID
  instead — one round trip beats a wait on a channel that may have nobody on
  it. Serial is the fallback for hosts that cannot be asked at all.
* **The bundle is sent one acknowledged chunk at a time, and that is not
  politeness — this channel loses bursts.** `services/usb-bao1x`'s interrupt
  handler reads each packet into `usb.serial_rx`, *one* buffer shared with the
  main loop, and notifies it with `try_send_message(..).ok()`. Nothing
  synchronises the two, and the notification is dropped outright when the
  server's queue is full, so a second packet arriving before the main loop has
  copied the first overwrites it. An 8-byte heartbeat every 500 ms always
  worked while a 38 KB bundle vanished entirely; writing it in 512-byte pieces
  4 ms apart changed nothing, because each piece is still eight packets back
  to back.

  So the daemon announces a length (`EWS1`), sends one chunk (`EWC1`) and
  waits for the device's receipt (`EWA1`) before the next. The receipt is sent
  after `serial_wait_binary` has returned — after the main loop has copied the
  bytes out of that shared buffer — so it proves the hazard has passed rather
  than merely pacing the sender. A chunk may be a whole packet, and
  `SERIAL_MAX_PACKET_SIZE` here is 512, so a 38 KB bundle is about 80 round
  trips.

  The receipt carries a **count**, not an index, so a sender resumes from
  exactly where the device got to with no window on either side. Every chunk
  carries its **offset**, because a lost receipt makes the daemon resend a
  chunk the device already has — without the offset it would be appended twice
  and the bundle would be quietly wrong, which is much worse than a transfer
  that fails.

  `serial_flush()` would be the honest fix and still cannot be used: its
  handler copies into a zero-length `Vec` with `copy_from_slice` while the
  interrupt path beside it correctly uses `extend_from_slice`, so it panics
  the USB service rather than flushing it. Both are upstream bugs, worked
  around rather than relied on.

The framing is tested on both sides, because two framers that disagree by one
byte fail as a hang:

```sh
rustc --test --edition 2021 -o /tmp/witness_frame app/src/witness_frame.rs
/tmp/witness_frame                      # 14 checks, the device's half
python3 -I tools/test_framing.py        # 23 checks, the daemon's half
```

## Why this needed a second channel at all

They sign fine. The device decodes the transaction and shows chain, nonce, gas,
recipient and value, exactly as before. What they cannot do is produce the
**effect** screen, and the reason is structural rather than a missing feature:

1. The effect needs a witness — account and storage proofs against a block's
   state root. A wallet host has to fetch and send one.
2. The device asks for it with a new status (`0x6e10`), and it asks **only**
   hosts that opened with `0xf0/ANNOUNCE`. MetaMask and Safe never announce, so
   they are never asked and never see a status they would not understand. That
   is deliberate: it is why they keep working unchanged.
3. Only one process can hold the device's HID interface. During a MetaMask
   signature the browser holds it, so a daemon cannot answer on its behalf.

Hence `listen`: the device asks on a channel the browser is not using. The
signing host stays exactly as it was, which is the only version of this that
can work with a wallet nobody is going to modify for us.

## If the board goes quiet

`Boot bypassed because bootwait was enabled` plus `Console moved to USB serial`
in the log means **the app is not running** — no HID, and any tool will hang on
a device that is not there. Send `boot` on the CDC console to start it. That
route also silences the app's own log on UART2, so for a session where you want
the log, power-cycle instead.

An **empty `BAOCHIP` volume after copying the UF2 means it worked** — the
bootloader consumed the image. It still needs a replug.
