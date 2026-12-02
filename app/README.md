# eita-selftest — the engine's self-test, on a bao1x board

A Xous application that runs the Eita EVM's self-test on the chip and logs the
result. It is the first thing to run on hardware: the same `eita_selftest`
source passes against the ARM64 engine (the trusted reference), so the only
question this app asks is whether the **rv32 lowering agrees** — a
cross-backend differential, on silicon.

## Build

Needs a RISC-V cross-compiler (`brew install riscv64-elf-gcc`; set `CC` to
override) and the `riscv32imac-unknown-xous-elf` target, which ships with the
stable toolchain here.

```sh
cargo build --release            # engine C + handlers-rv32.S + this app
```

The engine comes from `../eita-evm` and needs no Lean or Lisp: `build.rs`
compiles its C and assembles the committed `c/handlers-rv32.S`.

## Package and flash

The detached-app packer lives in xous-core (v0.10.0 — the revision this app's
dependencies target):

```sh
cd <xous-core>                   # a checkout at v0.10.0
cargo run --release -p xous-tools --bin xous-app-uf2 -- \
    --elf <this-dir>/target/riscv32imac-unknown-xous-elf/release/eita-selftest
```

That writes `apps.uf2`. Put the board in bootloader mode, which presents a mass
storage volume labelled `BAOCHIP`, and copy the file onto it.

**The app must match the kernel on the board.** These dependencies are pinned
to xous-core v0.10.0; a board running a kernel built from another revision may
not have the same ABI, in which case flash that revision's `loader.uf2` and
`xous.uf2` too, or repin this app to the kernel you are running.

## What it prints

One line per check, then a verdict:

```
eita:   ADD           ok
eita:   ADD-carry     ok
eita:   SUB-borrow    ok
eita:   MUL           ok
eita:   DIV           ok
eita:   MUL-wide      ok
eita:   gas(ADD)==24  ok
eita:   JUMPI-loop    ok
eita:   JUMP          ok
eita:   sstore-gas    ok
eita:   SLT-signed    ok
eita:   SGT-signed    ok
eita:   EXP           ok
eita:   gas(EXP)==81  ok
eita:   CLZ           ok
eita: SELFTEST PASS (ADD program gas_used = 24)
```

That is the real output of a bao1x board on 2026-12-02 — 15 checks over 33
programs, agreeing with the ARM64 reference and with `qemu-system-riscv32`
line for line. It matters that this ran on silicon rather than only under
QEMU: the core traps misaligned loads and stores and QEMU emulates them, so a
green QEMU run says nothing about the failure class that killed the first
board run.

The list is not written out here or in this app: `eita_selftest_check(i)` in
the engine owns the names and returns NULL past the last one, so adding a
check cannot leave the firmware printing a short list — which is what happened
when the mask grew from ten entries to fifteen.

A failing check names the piece of the lowering that disagrees with the
reference: the carry chain, the borrow chain, the helper-call argument staging,
the portable 128-bit layer, or the gas accounting. `c/rv32/selftest.c` says
what each one covers and why it was chosen.

## `tls-last.x`

A linker fragment that moves `.tbss` after `.bss`. The packer states its
assumption in `tools/src/elf.rs` — "this works so long as the nocopy sections
are at the end of the MiniElf" — and with `std` the linker puts `.tbss`
between `.text` and `.data`, so the packer advances its flash offset by a
section that occupies no file space and the IniF page-offset assertion fails by
`.tbss size mod 4096`. Putting TLS last satisfies the assumption as written.
The better fix is in the reader (it should not advance the offset for a section
with no file data) and this fragment can go when that lands.
