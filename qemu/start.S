// qemu/start.S — the smallest entry that can run the engine.
//
// qemu-system-riscv32 -machine virt loads a -kernel ELF at 0x80000000 and
// enters at its first instruction with no runtime whatever: no stack, no
// zeroed .bss, no way to exit. This provides those three things and nothing
// else, which is the point -- the harness must not bring along behaviour the
// device does not have.
    .section .text.init, "ax"
    .globl _start
_start:
    // Smoke: one byte straight at the 16550's THR, no status poll. If this
    // does not appear, nothing about the C runtime is worth debugging yet.
    li      t0, 0x10000000
    li      t1, 'A'
    sb      t1, 0(t0)
    # One hart only. Park the others before they race us to the stack.
    csrr    t0, mhartid
    bnez    t0, park

    la      sp, __stack_top

    // Direct mode: every trap enters trap_entry.
    la      t0, trap_entry
    csrw    mtvec, t0

    # .bss is not zeroed by the loader, and the simulation rig lives there.
    # On the board Xous zeroes it; a harness that skipped this would be
    # testing different memory from the device.
    la      t0, __bss_start
    la      t1, __bss_end
1:  bgeu    t0, t1, 2f
    sw      zero, 0(t0)
    addi    t0, t0, 4
    j       1b

    // The .bss loop above exits by branching to 2, so the label has to come
    // BEFORE the watchdog, not after it: with it on `call main` the setup
    // below was fall-through-only and never ran.
2:  // Watchdog. A simulation that does not come back used to leave the
    // machine spinning with nothing to ask: `-d exec` logs about 6k blocks a
    // second, so a trace covers the startup and never reaches the loop, and
    // the monitor reports a running vCPU's pc as zero. The machine timer can
    // say where it was. -machine virt's CLINT is 10 MHz.
    //
    // This fires ONCE. The handler reports and halts, so there is no second
    // deadline to arm and no interaction with the finisher.
    li      t0, 0x200bff8           // CLINT mtime
    lw      t1, 0(t0)
    lw      t2, 4(t0)
    li      t3, WATCHDOG_TICKS
    add     t4, t1, t3
    sltu    t5, t4, t1
    add     t5, t5, t2
    li      t0, 0x2004000           // CLINT mtimecmp, hart 0
    li      t6, -1                  // raise the low half first, so writing
    sw      t6, 0(t0)               // the high half cannot fire a stale match
    sw      t5, 4(t0)
    sw      t4, 0(t0)
    li      t0, 0x80                // mie.MTIE
    csrs    mie, t0
    li      t0, 0x8                 // mstatus.MIE
    csrs    mstatus, t0

    call    main

    // Disarm before reporting: a result that printed is not a runaway.
    li      t0, 0x80
    csrc    mie, t0

    # SiFive test finisher: 0x5555 is "pass", and the low half-word carries
    # main's return code so a failing run is a failing exit status.
    slli    a0, a0, 16
    li      t0, 0x3333          # FINISHER_FAIL
    bnez    a0, 3f
    li      t0, 0x5555          # FINISHER_PASS
3:  or      a0, a0, t0
    li      t1, 0x100000
    sw      a0, 0(t1)

    // mtvec's low two bits are MODE, so the base has to be 4-byte aligned.
    // Without this the label landed on an odd half-word (0x800000aa), mtvec
    // read back as base 0x800000a8 with MODE=2 -- reserved -- and a trap went
    // somewhere between instructions instead of here. Every fault then became
    // a wander rather than a report, which is what "the simulation hangs"
    // looked like.
    .p2align 2
trap_entry:
    // No nesting and no return: this reports and stops. Using the same stack
    // is safe because we never come back.
    //
    // s1, s2 and s5 are the engine's own live state inside eita_next (pc,
    // sp<<5 and the low word of gas_left; see handlers-rv32.S). They are
    // callee-saved, so if the trap came from engine code they still hold it,
    // and if it came from anywhere else they hold whatever that frame saved
    // -- which is why the report prints them as "engine, if the trap came
    // from the interpreter" and not as fact.
    csrr    a0, mcause
    csrr    a1, mepc
    csrr    a2, mtval
    mv      a3, s1
    mv      a4, s2
    mv      a5, s5
    call    eita_qemu_trap
1:  wfi
    j       1b

park:
    wfi
    j       park
