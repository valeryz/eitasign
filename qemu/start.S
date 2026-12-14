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

2:  call    main

    # SiFive test finisher: 0x5555 is "pass", and the low half-word carries
    # main's return code so a failing run is a failing exit status.
    slli    a0, a0, 16
    li      t0, 0x3333          # FINISHER_FAIL
    bnez    a0, 3f
    li      t0, 0x5555          # FINISHER_PASS
3:  or      a0, a0, t0
    li      t1, 0x100000
    sw      a0, 0(t1)

trap_entry:
    // No nesting and no return: this reports and stops. Using the same stack
    // is safe because we never come back.
    csrr    a0, mcause
    csrr    a1, mepc
    csrr    a2, mtval
    call    eita_qemu_trap
1:  wfi
    j       1b

park:
    wfi
    j       park
