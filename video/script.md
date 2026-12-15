# EitaSign — video script and shot list

Target: **2 min 50 s**. Two sources only — the animated explainer
(`explainer.html`, screen-recorded) and phone footage of the board. No
voice-over actor needed; read it yourself, one take per scene, and don't
re-record a scene you only slightly fluffed.

## Before you film

The e-paper panel is **reflective** — there is no backlight, so it films like
a sheet of paper. That means:

- **Light it, don't brighten it.** A window to the side, or a lamp bounced off
  a wall. A phone torch pointed at it will give you one hot specular blob.
- **Shoot slightly off-axis** (15–20° above and to one side). Straight on, the
  glass mirrors the phone.
- **Lock exposure and focus** before you start — tap and hold on the panel.
  Otherwise the refresh flash (black→white) will make the phone hunt.
- **A full refresh takes 1.8 s** and looks like a glitch mid-cut. Either hold
  through the whole flash or cut after it settles. Don't cut during it.
- Film **horizontally**, 4K if you have it, and keep the board still — prop the
  phone rather than hand-holding.

## Shots to film

| # | What | Length | Notes |
|---|------|--------|-------|
| A | The board, whole, on a desk. Slow push or static. | 6 s | Establishes it's a bare dev board, not a product. The USB cable in frame is good — it says "this is real". |
| B | The panel showing the **decoded transaction** — chain, nonce, to, value, gas. | 8 s | The money shot. Make sure the text is legible when you watch it back at phone size. |
| C | A finger pressing the approve button, panel in frame. | 5 s | Press deliberately. Let the refresh finish before you stop recording. |
| D | The panel showing the **simulated effect** — `you allow ALL to 0xc4c5…c815  ON`, gas used 24,802. | 8 s | **The shot the project exists for.** Get this one even if you get nothing else: it is the only frame in the film that a blind signer cannot produce. Rig below. |
| E | Close-up of the panel at a shallow angle, out of focus, as a texture. | 5 s | Useful filler under narration if a scene runs long. |
| F | The panel showing a transaction that **REVERTS**. | 6 s | Optional second effect shot. `samples/erc20-transfer-that-fails.wit`. Warning you before you pay is the other thing blind signing structurally cannot do. |

Shots A–E all work on the firmware that is on the board. If you are short of
time, **D and C** are the two that carry the argument.

## The cut

Timings are cumulative. Scene numbers refer to the explainer; press the right
arrow to advance, or load `explainer.html?auto` and let it run.

| Time | Picture | Words |
|------|---------|-------|
| 0:00 | **Shot A**, held | — (silence, 3 s, let the board speak) |
| 0:03 | Explainer **1** (title) | "This is a ten-dollar RISC-V board. It's a hardware wallet that reads your transaction before you sign it — because it runs it." |
| 0:12 | Explainer **2** (blind signing) | "Here's what a hardware wallet shows you today. The key is safe on the device, so it can't be stolen. But the device signs whatever your laptop hands it, and your laptop decides what the screen says. You're approving a number nobody can read." |
| 0:26 | Explainer **3** (decode) + cut to **Shot B** at 0:33 | "The first move is obvious: decode the bytes on the device itself. Don't take the host's word for what the transaction is — read it, re-encode it, and check it matches byte for byte." |
| 0:40 | Explainer **4** (hatched calldata) | "But decoding isn't understanding. Four hundred and eighty-eight bytes of calldata don't tell you what they do. A contract call's meaning is in the contract, not the call." |
| 0:52 | Explainer **5** (Lean → RV32, with a real lowering) | "So the EVM goes on the chip. This one is specified in Lean 4 — the semantics written down and machine-checked — and the handlers are generated from that spec, then compiled for RISC-V. Here is what that costs. The spec says ISZERO pops a 256-bit word and pushes one if it is zero. A 256-bit word is eight registers on a 32-bit chip, so on this core that is six ORs and a branch — one line of meaning, eighteen of machine. Then do it a hundred and forty-nine more times. That step, from what an opcode means to how this chip does it, is what lowering is." |
| 1:08 | Explainer **6** (witness) | "Executing needs chain state, and the device has no chain. So the host sends the state it needs — accounts, storage slots, contract code — and the device refuses to believe any of it. Every byte is walked back through a Merkle-Patricia proof to a block hash the device checks itself. Lie about one storage slot and the root doesn't match, and it refuses instead of showing you a confident wrong answer." |
| 1:30 | Explainer **7** (effect) + cut to **Shot D** at 1:38 | "Then it executes — on the chip. Thirty-eight kilobytes of verified witness in, the contract's real bytecode run on the board's own RISC-V core, and the effect on the screen. This one is a blanket NFT approval: it says you allow this address to move all of them. Twenty-four thousand eight hundred and two gas, one storage slot written. The laptop ran the same transaction and got the same numbers." |
| 1:46 | **Shot C** (the press) | "What you approve is what it does." |
| 1:52 | Explainer **8** (what is proven, what is not) | "Here is where the proving actually stands. Forty theorems hold over the lowering, with no gaps left open. Every opcode has a handler and the set that doesn't is empty — decided by the compiler, not asserted in a comment. Register homes, carry hazards, code size, the same way. What is left is four things, and two of them are decidable: that both backends agree on every stack displacement, and that arguments are staged per the thirty-two-bit ABI. The third is the real work — proving each of the hundred and fifty handlers refines the spec it was generated from. The fourth does not close: the host callbacks are hand-written C, outside the machine we model. Everything is tested at both widths on every bundle. Tested is not proved." |
| 2:22 | Explainer **9** (close) | "A six-hundred-and-twenty-six-byte transaction decodes on the device. Thirty-seven kilobytes of witness verified before a single opcode runs. It's all open." |
| 2:40 | **Shot E** under the URL, fade | — |

## What was filmed, and what the device said

Every one of these was checked against the host simulator at the time, so the
figures on screen can be quoted. `tools/checksig.py` recovers the signer of
the approval take independently, with its own secp256k1.

| take | the screen | device = host |
|---|---|---|
| idle | `EITASIGN` + what it does | — |
| NFT approval | `you allow ALL to 0xc4c5…c815  ON` | gas 24,802 |
| Safe transfer | two balances moving, yours down and the Safe's up | gas 6,320 |
| WETH deposit | three changes, including `balanceOf[0x401d…8921] 0 → 5000000000000000` | gas 23,974 |
| failing transfer | **REVERTED**, `changes 0`, rejected on camera | gas 14,580 |

Those four are approval, transfer, DeFi and refusal — the kinds of thing a
person actually signs. The WETH one is the best single frame for explaining
what clear signing *is*: nothing in the transaction says `balanceOf`, it says
`d0e30db0`, and the device worked out that slot `keccak(addr ‖ 3)` is your
token balance by executing the contract.

## The rig for shots B, C and D

These three are one take of one transaction: the device decodes it (B), shows
what it does (D), and you press (C). Set this up once and you can shoot it as
many times as you like — nothing is broadcast, and the transaction can be
signed over and over.

**Terminal 1 — the witness daemon.** Leave it running for the whole session.

```sh
cd ~/shift/eita-dabao
TX=$(python3 -I -c 'import sys; sys.path.insert(0,"tools"); import hidtalk;
print(hidtalk.bundle_tx(open("samples/nft-approve-all.wit","rb").read()).hex())')
echo "$TX" > /tmp/nfttx.hex

python3 -I -u tools/witnessd.py listen \
    --rpc https://ethereum-sepolia-rpc.publicnode.com \
    --from 0x401df6a92be71fd51e3246774bf6d113cc808921 \
    --prewarm "$TX"
```

Wait for `the device answered -- both directions work` and `built a bundle`.
**`--prewarm` matters on camera**: it builds the bundle before you start, so
the device gets it from cache in ~115 ms instead of waiting 1.4 s on an RPC.
Without it there is a dead pause mid-take.

**Check before each take** — one command, no button press, and it tells you the
device can actually simulate:

```sh
python3 -I tools/hidtalk.py link     # expect: layout ok (the device can simulate)
```

**Terminal 2 — ask for a signature.** This is the host that knows nothing about
witnesses; it is the MetaMask path, not a special demo mode.

```sh
python3 -I tools/hidtalk.py sign "$(cat /tmp/nfttx.hex)"
```

Roughly two seconds later the panel draws. Then:

- **Shot B** — hold on the top half: `Call 0xa22cb465`, the contract address,
  `Sepolia TESTNET`.
- **Shot D** — hold on the EFFECT panel: `you allow ALL to 0xc4c5…c815  ON`,
  `Gas used 24,802`.
- **Shot C** — hold the right button to sign. Let the refresh finish.

**Afterwards, on camera or not**, the device's own account of what it did:

```sh
python3 -I tools/hidtalk.py verdict
```

If something goes wrong mid-take: a stale confirmation makes the device ignore
HID entirely — press the left button to reject, and `link` will answer again.
If the board has gone quiet after a reflash it is probably sitting in the
bootloader; replug it.

### For shot F (the revert)

Same rig, different transaction:

```sh
python3 -I -c 'import sys; sys.path.insert(0,"tools"); import hidtalk;
print(hidtalk.bundle_tx(open("samples/erc20-transfer-that-fails.wit","rb").read()).hex())' > /tmp/revert.hex
# restart the daemon with --prewarm "$(cat /tmp/revert.hex)", then:
python3 -I tools/hidtalk.py sign "$(cat /tmp/revert.hex)"
```

## If you only have ten minutes

Record scenes 1, 2, 5, 6, 7 of the explainer and shots **D and C**. That's the
whole argument — you are approving a number nobody can read, so the device runs
the transaction and tells you what it does — in about ninety seconds, and
ninety good seconds beats three padded minutes.

## Screen-recording the explainer

Open `explainer.html` in a browser, make the window as close to 16:9 as you
can (the stage scales to fit, so it is always pixel-exact), press **H** to hide
the hint, then record. **A** autoplays with per-scene timings roughly matched
to the narration above; arrows or clicks step it by hand, which is easier to
edit to.
