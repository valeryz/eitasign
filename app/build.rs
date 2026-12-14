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

    build_wallet(&engine, &c, &lean_c);
}

/// The signing core (`../wallet`) plus libsecp256k1, as a SECOND library.
///
/// Separate from the engine's build because libsecp256k1 needs its own
/// configuration, and one of those knobs matters a great deal:
/// `ECMULT_WINDOW_SIZE`. At the library's DEFAULT of 15 the
/// `precomputed_ecmult` table is 1,048,576 bytes — a quarter of this part's
/// 4 MiB RRAM. That table serves variable-base multiplication, i.e.
/// verification; signing is k*G and touches only `ecmult_gen`. At window 4 the
/// table is 512 bytes and signing loses nothing.
///
/// `ECMULT_GEN_PREC_BITS` is deliberately absent: it has no references in
/// libsecp256k1 v0.8.0, so passing it would look like tuning while doing
/// nothing.
fn build_wallet(engine: &PathBuf, c: &PathBuf, lean_c: &PathBuf) {
    let wallet = PathBuf::from("wallet");
    let secp = engine.join("vendor/secp256k1");

    // libsecp256k1's util.h calls printf in a debug helper that is compiled
    // even when unused, and the engine's freestanding stdio.h shim does not
    // declare it. One declaration, force-included, rather than editing either.
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let decl = out.join("secp_printf.h");
    std::fs::write(&decl, "int printf(const char *, ...);\n").expect("write secp_printf.h");

    let mut b = cc::Build::new();
    b.target("riscv32imac-unknown-none-elf")
        .flag("-march=rv32imac")
        .flag("-mabi=ilp32")
        .flag("-ffreestanding")
        .opt_level(2)
        .define("EITA_RV32", None)
        .define("EITA_NO_LEAN_WRAPPER", None)
        .define("ENABLE_MODULE_RECOVERY", "1")
        .define("USE_FORCE_WIDEMUL_INT64", "1")
        .define("ECMULT_WINDOW_SIZE", "4")
        .flag(&format!("-include{}", decl.display()))
        .include(&wallet)
        .include("ledger")
        .include("host")
        .include(c)
        .include(c.join("rv32/include"))
        .include(lean_c)
        .include(&secp)
        .include(secp.join("src"))
        .include(secp.join("include"))
        .file(wallet.join("sha512.c"))
        .file(wallet.join("bip32.c"))
        .file(wallet.join("sign.c"))
        .file(wallet.join("wallet.c"))
        .file(wallet.join("wallet_selftest.c"))
        .file(wallet.join("txsign.c"))
        .file(wallet.join("txdecode.c"))
        .file(wallet.join("eip712.c"))
        .file(wallet.join("safetx.c"))
        // The Ledger-compatible host interface: framing and commands.
        .file(PathBuf::from("ledger").join("apdu.c"))
        .file(PathBuf::from("ledger").join("ethapp.c"))
        // The transaction encoder the signing path shares with the witness
        // layer: one encoder, so what is displayed and what is signed cannot
        // come from two.
        .file(PathBuf::from("host").join("wit_tx.c"))
        // The witness layer: a bundle the device CHECKS rather than trusts
        // (wit_verify walks every Merkle proof against the block's state
        // root), and the host interface the engine reads state through.
        .file(PathBuf::from("host").join("witness.c"))
        .file(PathBuf::from("host").join("wit_verify.c"))
        .file(PathBuf::from("host").join("wit_mpt.c"))
        .file(PathBuf::from("host").join("wit_host.c"))
        .file(PathBuf::from("host").join("wit_create.c"))
        // The join: verify the bundle, require it to be FOR the transaction
        // being signed, then execute. Orchestration only -- every decision it
        // makes is a refusal.
        .file(PathBuf::from("host").join("wit_sim.c"))
        .file(secp.join("src/secp256k1.c"))
        .file(secp.join("src/precomputed_ecmult.c"))
        .file(secp.join("src/precomputed_ecmult_gen.c"));
    b.compile("eitawallet");

    // Every C source and header this library compiles, so an edit to any of
    // them rebuilds it.
    //
    // This was a hand-written list of the `wallet/` files only, and edits to
    // `ledger/ethapp.c` therefore did not rebuild anything: the device kept
    // answering a host with a stale object file, and the fix looked like it
    // had failed. A list that has to be extended whenever a file is added is
    // a list that will be wrong again, so the directories are walked.
    // A marker the running image prints at boot.
    //
    // "Did that flash take?" is otherwise unanswerable, and getting it wrong
    // has cost hours twice: once packaging a stale ELF after a failed build,
    // once reading the USB product name — which lives in the KERNEL image —
    // as evidence about which application was on the board. A line the app
    // itself prints is evidence about the app and nothing else.
    //
    // It is the commit plus whether the tree was dirty, not a timestamp: two
    // builds of the same source should be the same marker, and a timestamp
    // would say "fresh" about an image that is identical to the old one.
    let build = std::process::Command::new("git")
        .args(["describe", "--always", "--dirty", "--abbrev=12"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| String::from("unknown"));
    println!("cargo:rustc-env=EITA_BUILD={build}");
    // So a commit changes the marker. Not a guarantee — a build.rs that does
    // not rerun prints the previous commit — but the source edits below are
    // what usually move first, and they do force a rerun.
    for p in [".git/HEAD", ".git/index"] {
        let p = PathBuf::from("..").join(p);
        if p.exists() {
            println!("cargo:rerun-if-changed={}", p.display());
        }
    }

    for dir in ["wallet", "ledger", "host"] {
        let d = PathBuf::from(dir);
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match path.extension().and_then(|e| e.to_str()) {
                Some("c") | Some("h") => {
                    println!("cargo:rerun-if-changed={}", path.display());
                }
                _ => {}
            }
        }
    }
}
