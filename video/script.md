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
| D | The panel showing the **simulated effect** — outcome, gas, returns. | 8 s | NOT FILMABLE YET: on-device simulation crashes the app (see docs/trusted-surface.md). Cut this shot; scene 7 of the explainer carries the claim, and the narration below says it runs beside the device rather than on it. |
| E | Close-up of the panel at a shallow angle, out of focus, as a texture. | 5 s | Useful filler under narration if a scene runs long. |

If a shot doesn't exist yet because the firmware isn't there, film **B and C**
anyway — those work today.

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
| 0:52 | Explainer **5** (Lean → C → RV32) | "So the EVM goes on the chip. This one is specified in Lean 4 — the semantics are written down and machine-checked — and the handlers are generated from that spec, then compiled for RISC-V. It runs on a 350 megahertz core with two megabytes of RAM." |
| 1:08 | Explainer **6** (witness) | "Executing needs chain state, and the device has no chain. So the host sends the state it needs — accounts, storage slots, contract code — and the device refuses to believe any of it. Every byte is walked back through a Merkle-Patricia proof to a block hash the device checks itself. Lie about one storage slot and the root doesn't match, and it refuses instead of showing you a confident wrong answer." |
| 1:30 | Explainer **7** (effect) + cut to **Shot B** at 1:38 | "Then it executes. Thirty-seven kilobytes of verified witness in, real execution, and the effect on the screen. Today that execution runs in the firmware's own code on a laptop rather than on the board — carrying the witness to the device works, running it there does not yet. The answer is cross-checked against the chain's own eth_call: the same thirty-two bytes." |
| 1:46 | **Shot C** (the press) | "What you approve is what it does." |
| 1:52 | Explainer **8** (proved / not proved) | "And the honest version, because a wallet that overstates what it knows is the thing we're trying to replace. Proved: the EVM semantics in Lean. Checked on device: the proofs, and the re-encode of every transaction. Confirmed: execution agrees with consensus byte for byte. Not proved: that the compiled RISC-V refines the spec. Trusted, not proved: secp256k1, and the hand-written SHA-512 and BIP-32, which are held only to published vectors. And the keystore is still in developer mode, so this key must not hold value." |
| 2:22 | Explainer **9** (close) | "A six-hundred-and-twenty-six-byte transaction decodes on the device. Thirty-seven kilobytes of witness verified before a single opcode runs. It's all open." |
| 2:40 | **Shot E** under the URL, fade | — |

## If you only have ten minutes

Record scenes 1, 2, 5, 6, 7 of the explainer and shots B and C. That's the
whole argument — problem, the EVM on-chip, verified state, the effect on
glass — in about ninety seconds, and ninety good seconds beats three
padded minutes.

## Screen-recording the explainer

Open `explainer.html` in a browser, make the window as close to 16:9 as you
can (the stage scales to fit, so it is always pixel-exact), press **H** to hide
the hint, then record. **A** autoplays with per-scene timings roughly matched
to the narration above; arrows or clicks step it by hand, which is easier to
edit to.
