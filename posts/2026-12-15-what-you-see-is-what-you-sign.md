# A wallet that runs your transaction before you sign it

Here is a transaction a hardware wallet showed me this week:

    Send 0 ETH
    To    0x1238536071e1c677a632429e3655c799b22cda52
    Call  0xa22cb465 (68 bytes)

Everything there is true. It is also useless. `0xa22cb465` is
`setApprovalForAll`, and what that transaction actually does is hand one
address permission to move **every NFT in that collection** out of your
wallet, for as long as you leave it in place. The screen is not lying. It just
has nothing to say about what you are agreeing to.

This is the gap every hardware wallet lives in. The key is safe on the device,
which is the problem they were built to solve and they solve it. But the device
signs whatever your laptop hands it, and your laptop decides what the screen
says. A contract call's meaning is in the contract, not in the call — so no
amount of decoding the transaction will tell you what it does.

The only way to know what a transaction does is to run it.

## So we put an EVM on the wallet

EitaSign is a bao1x dev board — a 350 MHz RISC-V core with 2 MB of SRAM, an
e-paper panel and two buttons — running an EVM specified in Lean 4, with the
interpreter's handlers generated from that spec.

Executing needs chain state, and the device has no chain. So the host sends the
state the transaction touches: accounts, storage slots, contract code. And the
device refuses to believe any of it. Every byte is walked back through a
Merkle-Patricia proof to a block hash the device checks itself. Lie about one
storage slot and the root does not match, and it refuses rather than showing a
confident wrong answer.

Then it executes the real contract bytecode on its own core and draws what
happened, before you press anything. Four, run this week, each checked against
the same engine on a laptop:

**`setApprovalForAll` on a Uniswap V3 Positions contract.** The screen read
`you allow ALL to 0xc4c5…c815  ON`. 24,802 gas, one storage slot written.

**0.01 ETH to a Safe.** Two balances moving — mine down, the Safe's up. 6,320 gas.

**`deposit()` on WETH.** Three changes, the third being
`balanceOf[0x401d…8921]  0 → 5000000000000000`. 23,974 gas.

**An ERC-20 transfer for more than the balance.** `REVERTED`, nothing moves,
14,580 gas.

The last row is the point as much as the first. The device knew the transfer
would fail *before* any gas was spent, by running it. A wallet that only decodes
fields cannot do that, structurally.

The third row is the clearest picture of what clear signing is. Nothing in those
bytes says `balanceOf`. They say `d0e30db0` and 0.005 ether. The device worked
out that storage slot `keccak(addr ‖ 3)` is a token balance by executing the
contract that owns it.

## What is proven, and what is not

Forty theorems hold over the lowering — the translation from the spec to RISC-V
instructions — with no gaps left open. Every opcode has a handler and the set
that does not is empty. Registers do not collide, carries do not clobber each
other, the code stays inside a size bound.

What none of them say is that the emitted instructions compute what the spec
means. That proof does not exist, for any of the 150 handlers. The honest
sentence is: **we have proved the translation is well-formed. We have not proved
it is right.**

Worth being precise about, because that gap is not theoretical. One of the
theorems proves that argument registers land in `a0`–`a3`. It is true. And a
callback that passes a 64-bit value — which on a 32-bit chip needs a register
*pair* — was broken the whole time, in the space the theorem does not describe.

## Three bugs, one shape

The useful part of a week like this is not the demo. It is which bugs got through.

**An undefined shift.** The RLP encoder shifted a `size_t` by up to 56 bits —
correct on a 64-bit laptop, undefined at 32. RISC-V's `srli` uses the low five
bits of the shift amount, so `n >> 32` reads back as `n >> 0`. Every length
header over 55 bytes was corrupt on the device and perfect on the host.

**A frame save that was not there.** The RISC-V backend consumed the x86-64
instruction selection, where saving the frame pointer lowers to *nothing* —
x86's `call` pushes the return address below the stack pointer. The RISC-V
printer honoured the empty item anyway and moved the stack pointer, so 49
stack-relative addresses were 16 bytes off. Two lines fixed it.

**A rig that was never reset.** The firmware keeps one static simulation rig and
runs every confirmation through it. Only the first was right. From the second
onwards the device reported `REVERTED`, whole gas limit consumed, nothing
executed — for transactions that plainly succeed.

Each of these produced a **confident wrong answer** rather than a crash. That is
the failure mode this project exists to prevent, and it kept arriving from
inside.

And none of them were found by the test suite, for one reason each: the host
cannot see a width it does not have; a theorem about registers cannot see a
property of memory; and a test that runs one transaction per process never calls
the function twice. All three are now checked — including a test that runs every
sample bundle twice, rotated, and requires the second answer to equal the first.
Without the fix, six of nine differ.

---

Everything is open: [github.com/valeryz/eitasign](https://github.com/valeryz/eitasign),
and the engine is [eita-evm](https://github.com/valeryz/eita-evm). The keystore is
in developer mode, so the key on these boards must not hold value.

More at [eita.run](https://eita.run) · X [@valeryz](https://x.com/valeryz) · Telegram @valery_zzz
