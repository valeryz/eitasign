//! Layout checks that do not need eyes.
//!
//! Review by eye catches what these cannot (whether it reads well), and these
//! catch what the eye does not (whether a field silently fell off the bottom
//! on a case nobody dumped).

use crate::{host::Canvas, model::*, draw_confirm, HEIGHT, WIDTH, ADDR_CHARS_PER_LINE};
use embedded_graphics::{mono_font::ascii::FONT_6X10, prelude::*};

fn sample(effect: Effect<'static>) -> TxSummary<'static> {
    TxSummary {
        from: "0x250cd076687dbdb7b6b88e83af5a5d8eba850f6e",
        to: Some("0x3535353535353535353535353535353535353535"),
        to_label: None,
        value: "1.5 ETH",
        network: "Ethereum (1)",
        max_fee: "0.00042 ETH",
        call: None,
        effect,
    }
}

/// A 42-character address must fit one line, or a person comparing it against
/// another screen has to track a wrap.
#[test]
fn address_fits_on_one_line() {
    let w = FONT_6X10.character_size.width * ADDR_CHARS_PER_LINE as u32;
    assert!(w + 12 <= WIDTH, "42 chars is {w} px, too wide for {WIDTH}");
}

#[test]
fn every_case_draws_something() {
    for effect in [
        Effect::Simulated {
            changes: &[Change { subject: "your ETH", delta: "-1.5" }],
            gas_used: "21000",
        },
        Effect::Reverts { reason: "balance too low" },
        Effect::Unsimulated { why: "no witness" },
    ] {
        let mut c = Canvas::new(WIDTH, HEIGHT);
        draw_confirm(&mut c, &sample(effect), false).unwrap();
        assert!(c.inked() > 2000, "only {} px inked", c.inked());
    }
}

/// The degraded screen must be visibly different from a confirmed one, not
/// merely missing a block. Inverse-video warning bands are the mechanism, so
/// the unsimulated screen should ink substantially MORE than the simulated one.
#[test]
fn the_unsimulated_screen_is_louder_than_the_simulated_one() {
    let mut ok = Canvas::new(WIDTH, HEIGHT);
    draw_confirm(&mut ok, &sample(Effect::Simulated {
        changes: &[Change { subject: "your ETH", delta: "-1.5" }],
        gas_used: "21000",
    }), false).unwrap();

    let mut bad = Canvas::new(WIDTH, HEIGHT);
    draw_confirm(&mut bad, &sample(Effect::Unsimulated { why: "no witness" }), false).unwrap();

    assert!(
        bad.inked() > ok.inked() + 1500,
        "unsimulated inked {} vs simulated {} — the warning does not stand out",
        bad.inked(), ok.inked()
    );
}

/// Only black and white. A partial refresh renders levels 0/1 as black and
/// 2/3 as white, so a gray would appear on a full refresh and vanish on the
/// next partial — a screen that changes while being read.
#[test]
fn only_black_and_white_are_used() {
    let mut c = Canvas::new(WIDTH, HEIGHT);
    draw_confirm(&mut c, &sample(Effect::Unsimulated { why: "x" }), true).unwrap();
    for (i, &v) in c.pixels.iter().enumerate() {
        assert!(v == 0 || v == 3, "pixel {i} is gray level {v}");
    }
}

/// Warnings are derived from the content, so a caller cannot forget one.
#[test]
fn warnings_follow_the_effect() {
    let w = crate::warnings_for(&sample(Effect::Unsimulated { why: "x" }), false);
    assert_eq!(w[0], Some(Warning::NotSimulated));
    let w = crate::warnings_for(&sample(Effect::Reverts { reason: "x" }), false);
    assert_eq!(w[0], Some(Warning::Reverts));
    let w = crate::warnings_for(&sample(Effect::Simulated {
        changes: &[], gas_used: "0",
    }), true);
    assert_eq!(w[0], Some(Warning::DevKey), "a dev key always warns");
}

/// The headline must come from the EFFECT, not the value field. An ERC-20
/// transfer has value 0 ETH while tokens move; a screen headlining "0 ETH"
/// tells the person the opposite of what is happening.
#[test]
fn an_erc20_transfer_does_not_headline_zero_eth() {
    let tx = TxSummary {
        from: "0x250cd076687dbdb7b6b88e83af5a5d8eba850f6e",
        to: Some("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
        to_label: None,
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
    };
    let (label, value, unit) = crate::headline(&tx);
    assert_eq!((label, value, unit), ("You send", "-250.00", "USDC"),
               "the headline must be the token leaving, not the value field");
}

/// The bug from the bench, as a test: a blanket NFT approval moves no ether,
/// so headlining its value field put "Send 0 ETH" in the biggest type on the
/// screen over `setApprovalForAll(operator, true)`.
#[test]
fn an_approval_is_not_headlined_as_sending_ether() {
    let tx = TxSummary {
        from: "0x401df6a92be71fd51e3246774bf6d113cc808921",
        to: Some("0x1238536071e1c677a632429e3655c799b22cda52"),
        to_label: None,
        value: "0 ETH",
        network: "Sepolia TESTNET (11155111)",
        max_fee: "0.00000029 ETH",
        call: Some("0xa22cb465 (68 bytes)"),
        effect: Effect::Simulated {
            changes: &[Change { subject: "you allow ALL to 0xc4c5..c815", delta: "ON" }],
            gas_used: "24,802",
        },
    };
    let (label, value, unit) = crate::headline(&tx);
    assert_ne!(label, "Send", "an approval is not a send");
    assert_eq!((label, value, unit), ("Call", "0xa22cb465", ""));
}

/// The same for a call nothing was executed for: no effect to headline and
/// still no ether moving, so still not a send.
#[test]
fn an_unsimulated_call_is_not_headlined_as_sending_ether() {
    let tx = TxSummary {
        from: "0x401df6a92be71fd51e3246774bf6d113cc808921",
        to: Some("0x1238536071e1c677a632429e3655c799b22cda52"),
        to_label: None,
        value: "0 ETH",
        network: "Sepolia TESTNET (11155111)",
        max_fee: "0.00000029 ETH",
        call: Some("0xa22cb465 (68 bytes)"),
        effect: Effect::Unsimulated { why: "no witness reached the device" },
    };
    assert_eq!(crate::headline(&tx), ("Call", "0xa22cb465", ""));
}

/// A call that DOES send ether still headlines the ether: the rule is about
/// what is true, not about the presence of calldata.
#[test]
fn a_call_that_sends_ether_still_headlines_it() {
    let tx = TxSummary {
        from: "0x401df6a92be71fd51e3246774bf6d113cc808921",
        to: Some("0xb4fbf271143f4fbf7b91a5ded31805e42b2208d6"),
        to_label: None,
        value: "1.5 ETH",
        network: "Sepolia TESTNET (11155111)",
        max_fee: "0.00000029 ETH",
        call: Some("0xd0e30db0 (4 bytes)"),
        effect: Effect::Unsimulated { why: "no witness reached the device" },
    };
    assert_eq!(crate::headline(&tx), ("Send", "1.5 ETH", ""));
}

/// A plain ETH transfer still headlines the value, and does not mistake the
/// single outgoing ETH change for a fee.
#[test]
fn a_plain_transfer_headlines_the_ether() {
    let tx = sample(Effect::Simulated {
        changes: &[
            Change { subject: "your ETH", delta: "-1.50042" },
            Change { subject: "0x3535..3535", delta: "+1.50000" },
        ],
        gas_used: "21000",
    });
    let (label, value, _) = crate::headline(&tx);
    assert_eq!((label, value), ("Send", "1.5 ETH"),
               "a transfer whose value field is real should use it");
}

/// With no simulation there is nothing better than the value field, and the
/// warning band is what carries the doubt.
#[test]
fn an_unsimulated_screen_falls_back_to_the_value_field() {
    let tx = sample(Effect::Unsimulated { why: "no witness" });
    let (label, value, _) = crate::headline(&tx);
    assert_eq!((label, value), ("Send", "1.5 ETH"));
}
