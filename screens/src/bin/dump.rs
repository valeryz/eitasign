//! Render the confirmation screens to PGM files, to be looked at.
//!
//!     cargo run --features std --bin dump -- /tmp/screens
//!
//! The point is review by eye. Layout bugs — a field pushed off the bottom, a
//! warning band that does not stand out, an address that wraps mid-digit —
//! are obvious in an image and invisible in an assertion.

use eita_screens::{host::Canvas, model::*, draw_confirm, draw_safe_tx, draw_splash,
                   draw_typed_hashes, HEIGHT, WIDTH};

fn write(dir: &str, name: &str, tx: &TxSummary, dev_key: bool) {
    let mut c = Canvas::new(WIDTH, HEIGHT);
    draw_confirm(&mut c, tx, dev_key).unwrap();
    let path = format!("{dir}/{name}.pgm");
    std::fs::write(&path, c.to_pgm()).expect("write pgm");
    println!("{path}  ({} px inked)", c.inked());
}

fn write_safe(dir: &str, name: &str, tx: &SafeTxSummary, dev_key: bool) {
    let mut c = Canvas::new(WIDTH, HEIGHT);
    draw_safe_tx(&mut c, tx, dev_key).unwrap();
    let path = format!("{dir}/{name}.pgm");
    std::fs::write(&path, c.to_pgm()).expect("write pgm");
    println!("{path}  ({} px inked)", c.inked());
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "/tmp/screens".into());
    std::fs::create_dir_all(&dir).expect("mkdir");

    {
        let mut c = Canvas::new(WIDTH, HEIGHT);
        draw_splash(&mut c, true).unwrap();
        let path = format!("{dir}/0-splash.pgm");
        std::fs::write(&path, c.to_pgm()).expect("write pgm");
        println!("{path}  ({} px inked)", c.inked());
    }

    // The transfer this device actually signed on Sepolia, nonce 2.
    write(&dir, "00-transfer-proved", &TxSummary {
        from: "0x401df6a92be71fd51e3246774bf6d113cc808921",
        to: Some("0xc4c5a64b8dcd62360aa5a44ab411793f175cc815"),
        to_label: None,
        value: "0.1 ETH",
        network: "Sepolia TESTNET (11155111)",
        max_fee: "0.00004725494235 ETH",
        call: None,
        effect: Effect::ValueTransfer,
    }, false);

    // A Safe transaction, simulated: the case this whole project is for.
    write_safe(&dir, "10-safe-simulated", &SafeTxSummary {
        safe: "0x1c2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c",
        from: "0x401df6a92be71fd51e3246774bf6d113cc808921",
        to: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        value: "0 ETH",
        call: Some("0xa9059cbb (68 bytes)"),
        delegate: false,
        network: "Ethereum (1)",
        nonce: "42",
        effect: Effect::Simulated {
            changes: &[
                Change { subject: "Safe USDC", delta: "-250.00" },
                Change { subject: "0x7a25..1d0f", delta: "+250.00" },
            ],
            gas_used: "51000",
        },
    }, false);

    // The same, as a delegatecall and unsimulated: the dangerous shape.
    write_safe(&dir, "11-safe-delegatecall", &SafeTxSummary {
        safe: "0x1c2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c",
        from: "0x401df6a92be71fd51e3246774bf6d113cc808921",
        to: "0x40a2accbd92bca938b02010e17a5b8929b49130d",
        value: "0 ETH",
        call: Some("0x8d80ff0a (612 bytes)"),
        delegate: true,
        network: "Ethereum (1)",
        nonce: "43",
        effect: Effect::Unsimulated { why: "no witness for this transaction" },
    }, true);

    // Typed data with only its hashes: what a host sends today.
    {
        let mut c = Canvas::new(WIDTH, HEIGHT);
        draw_typed_hashes(&mut c,
            "0x1b3b9b1a7e2f6a8d4c5e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e",
            "0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e",
            true).unwrap();
        std::fs::write(format!("{dir}/12-typed-hashes.pgm"), c.to_pgm()).unwrap();
        println!("{dir}/12-typed-hashes.pgm  ({} px inked)", c.inked());
    }

    // A plain transfer, simulated: the case the device is for.
    write(&dir, "01-transfer-simulated", &TxSummary {
        from: "0x250cd076687dbdb7b6b88e83af5a5d8eba850f6e",
        to: Some("0x3535353535353535353535353535353535353535"),
        to_label: None,
        value: "1.5 ETH",
        network: "Ethereum (1)",
        max_fee: "0.00042 ETH",
        call: None,
        effect: Effect::Simulated {
            changes: &[
                Change { subject: "your ETH", delta: "-1.50042" },
                Change { subject: "0x3535..3535", delta: "+1.50000" },
            ],
            gas_used: "21000",
        },
    }, false);

    // An ERC-20 transfer: the case where the fields lie and the effect does not.
    // value is 0 ETH, and what actually moves is in the call data.
    write(&dir, "02-erc20-simulated", &TxSummary {
        from: "0x250cd076687dbdb7b6b88e83af5a5d8eba850f6e",
        to: Some("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
        to_label: Some("To (USDC)"),
        value: "0 ETH",
        network: "Ethereum (1)",
        max_fee: "0.00118 ETH",
        call: Some("transfer(address,uint256)"),
        effect: Effect::Simulated {
            changes: &[
                Change { subject: "your USDC", delta: "-250.00" },
                Change { subject: "0x7a25..1d0f", delta: "+250.00" },
                Change { subject: "your ETH", delta: "-0.00118" },
            ],
            gas_used: "51000",
        },
    }, false);

    // Reverting: the fee is still spent, which the screen says.
    write(&dir, "03-reverts", &TxSummary {
        from: "0x250cd076687dbdb7b6b88e83af5a5d8eba850f6e",
        to: Some("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
        to_label: Some("To (USDC)"),
        value: "0 ETH",
        network: "Ethereum (1)",
        max_fee: "0.00118 ETH",
        call: Some("transfer(address,uint256)"),
        effect: Effect::Reverts { reason: "ERC20: balance too low" },
    }, false);

    // No witness: the degraded mode. This must look obviously different.
    write(&dir, "04-unsimulated", &TxSummary {
        from: "0x250cd076687dbdb7b6b88e83af5a5d8eba850f6e",
        to: Some("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
        to_label: None,
        value: "0 ETH",
        network: "Ethereum (1)",
        max_fee: "0.00118 ETH",
        call: Some("swapExactTokensForTokens"),
        effect: Effect::Unsimulated { why: "precompile 0x04 not supported" },
    }, true);

    // A deployment, which the device refuses to execute today.
    write(&dir, "05-deployment", &TxSummary {
        from: "0x250cd076687dbdb7b6b88e83af5a5d8eba850f6e",
        to: None,
        to_label: None,
        value: "0 ETH",
        network: "Ethereum (1)",
        max_fee: "0.0091 ETH",
        call: None,
        effect: Effect::Unsimulated { why: "CREATE: no writable code space" },
    }, true);
}
