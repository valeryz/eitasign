//! Builds the Eita engine for rv32imac and links it into this app.
//!
//! The engine is plain freestanding C plus one emitted assembly file
//! (`c/handlers-rv32.S`, a committed artifact like `handlers.S` and
//! `handlers-x86-elf.S`), so this needs no Lean and no Lisp — just a RISC-V
//! cross-compiler. The `cc`-crate + `CC` override is the pattern xous-core
//! already uses for C in `services/ffi-test/sys/build.rs`.

use std::path::PathBuf;

fn main() {
    let engine = PathBuf::from("../eita-evm");
    let c = engine.join("c");
    let lean_c = engine.join("lean/c");

    // Homebrew installs the cross compiler as `riscv64-elf-gcc`; xous-core's
    // ffi-test expects `riscv64-unknown-elf-gcc`. Either works — it is the
    // same compiler with a different packaging name.
    if std::env::var("CC").is_err() {
        std::env::set_var("CC", "riscv64-elf-gcc");
    }
    // The `cc` crate otherwise reaches for the HOST archiver, and Apple's
    // ranlib writes an index a RISC-V archive cannot use ("table of contents
    // is empty"). Use the cross tools.
    if std::env::var("AR").is_err() {
        std::env::set_var("AR", "riscv64-elf-ar");
    }
    if std::env::var("RANLIB").is_err() {
        std::env::set_var("RANLIB", "riscv64-elf-ranlib");
    }

    let mut b = cc::Build::new();
    // the `cc` crate does not know the xous triple; the ISA and ABI are what matter
    b.target("riscv32imac-unknown-none-elf")
        .flag("-march=rv32imac")
        .flag("-mabi=ilp32")
        .flag("-ffreestanding")
        .opt_level(2)
        .define("EITA_RV32", None)
        .define("EITA_NO_LEAN_WRAPPER", None)
        .include(&c)
        .include(c.join("rv32/include"))
        .include(&lean_c)
        // the emitted threaded interpreter: frame, dispatch, fork tables, handlers
        .file(c.join("handlers-rv32.S"))
        // the freestanding runtime and the one gap that must fail loudly
        .file(c.join("rv32/shim.c"))
        .file(c.join("rv32/unlowered.c"))
        .file(c.join("rv32/selftest.c"))
        // the engine's own C
        .file(c.join("eita_compute.c"))
        .file(c.join("tx_state.c"))
        .file(c.join("world_slots.c"))
        .file(c.join("storage_host.c"))
        .file(c.join("generated/storage_effect.c"))
        .file(c.join("generated/host.c"))
        // the five SSTORE gas schedules as C (Evm.CL.SstoreGasC), linked for
        // rv32 IN PLACE OF the emitted assembly a 32-bit target cannot enter
        .file(c.join("generated/sstore_gas.c"))
        // hashes (self-contained)
        .file(lean_c.join("keccak.c"))
        .file(lean_c.join("sha256.c"))
        .file(lean_c.join("ripemd160.c"))
        .file(lean_c.join("blake2f.c"));
    b.compile("eita");

    println!("cargo:rerun-if-changed={}", c.join("handlers-rv32.S").display());
    println!("cargo:rerun-if-changed={}", c.join("rv32/selftest.c").display());
}
