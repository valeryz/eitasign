//! What the signing device puts on its screen.
//!
//! Generic over an embedded-graphics `DrawTarget<Color = Gray2>`, so the same
//! code draws into the panel's framebuffer on the device and into an image
//! file on a workstation (`cargo run --features std --bin dump`). Reviewing a
//! confirmation screen means looking at it, and that should not require
//! hardware.
//!
//! # The layout's one job
//!
//! A person holding this device is deciding whether to sign. The screen has to
//! make three things unmissable, in this order:
//!
//!   1. whether the device knows what the transaction does,
//!   2. what it does,
//!   3. what it costs.
//!
//! So the effect block is given the most room and the warning band sits above
//! everything, in inverse video, where it cannot be scrolled past. A screen
//! that showed the fields prettily and buried "I could not simulate this"
//! would be worse than no screen, because it would look like confirmation.
//!
//! # Gray levels
//!
//! `Gray2` has four levels but a partial refresh only renders two: levels 2
//! and 3 show white, 0 and 1 black (epd-3in7's framebuffer docs). Everything
//! here therefore uses only `BLACK` and `WHITE`, so a confirmation drawn with
//! a fast partial refresh looks the same as one drawn with a full refresh.
//! Grays would appear during review and vanish on the next page.

#![cfg_attr(not(feature = "std"), no_std)]

use embedded_graphics::{
    mono_font::{ascii::FONT_6X10, ascii::FONT_8X13_BOLD, ascii::FONT_9X15_BOLD,
               ascii::FONT_9X18_BOLD, MonoTextStyle},
    pixelcolor::{Gray2, GrayColor},
    prelude::*,
    primitives::{Line, PrimitiveStyle, Rectangle},
    text::{Alignment, Baseline, Text},
};

pub mod model;
pub use model::{Change, Effect, SafeTxSummary, TxSummary, Warning};

#[cfg(feature = "std")]
pub mod host;

/// The panel this is laid out for. Not imported from the driver: the renderer
/// stays free of it, and a different panel changes these two numbers.
pub const WIDTH: u32 = 280;
pub const HEIGHT: u32 = 480;

const MARGIN: i32 = 6;
/// An address at FONT_6X10 is 42 x 6 = 252 px, which fits 280 minus margins.
/// Checked by `address_fits_on_one_line` rather than asserted in a comment.
pub(crate) const ADDR_CHARS_PER_LINE: usize = 42;

fn black() -> Gray2 { Gray2::BLACK }
fn white() -> Gray2 { Gray2::WHITE }

/// A band of inverse video: filled black with white text. Returns the y below it.
fn band<D>(d: &mut D, y: i32, h: i32, text: &str) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    Rectangle::new(Point::new(0, y), Size::new(WIDTH, h as u32))
        .into_styled(PrimitiveStyle::with_fill(black()))
        .draw(d)?;
    Text::with_alignment(
        text,
        Point::new(WIDTH as i32 / 2, y + h / 2),
        MonoTextStyle::new(&FONT_8X13_BOLD, white()),
        Alignment::Center,
    )
    .draw(d)?;
    Ok(y + h)
}

/// A label above a value, the value in a larger face. Returns the y below.
fn field<D>(d: &mut D, y: i32, label: &str, value: &str) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    Text::with_baseline(
        label,
        Point::new(MARGIN, y),
        MonoTextStyle::new(&FONT_6X10, black()),
        Baseline::Top,
    )
    .draw(d)?;
    Text::with_baseline(
        value,
        Point::new(MARGIN, y + 11),
        MonoTextStyle::new(&FONT_9X15_BOLD, black()),
        Baseline::Top,
    )
    .draw(d)?;
    Ok(y + 11 + 16)
}

/// A label and value on one line, value right-aligned. Returns the y below.
fn row<D>(d: &mut D, y: i32, label: &str, value: &str) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    let style = MonoTextStyle::new(&FONT_6X10, black());
    Text::with_baseline(label, Point::new(MARGIN, y), style, Baseline::Top).draw(d)?;
    Text::with_alignment(
        value,
        Point::new(WIDTH as i32 - MARGIN, y + 7),
        style,
        Alignment::Right,
    )
    .draw(d)?;
    Ok(y + 11)
}

/// An address, wrapped. Monospace and unbroken: a person compares these digit
/// by digit against another screen, and inserted spaces or ellipses in the
/// middle are exactly what an attacker substituting a lookalike address wants.
fn address<D>(d: &mut D, y: i32, addr: &str) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    let style = MonoTextStyle::new(&FONT_6X10, black());
    let mut y = y;
    let bytes = addr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let end = core::cmp::min(i + ADDR_CHARS_PER_LINE, bytes.len());
        // Safe: addresses are ASCII hex, so every split is a char boundary.
        let line = core::str::from_utf8(&bytes[i..end]).unwrap_or("?");
        Text::with_baseline(line, Point::new(MARGIN, y), style, Baseline::Top).draw(d)?;
        y += 11;
        i = end;
    }
    Ok(y)
}

/// One left-aligned line of small text. Returns the y below it.
fn label_line<D>(d: &mut D, y: i32, text: &str) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    Text::with_baseline(
        text,
        Point::new(MARGIN, y),
        MonoTextStyle::new(&FONT_6X10, black()),
        Baseline::Top,
    )
    .draw(d)?;
    Ok(y + 11)
}

fn rule<D>(d: &mut D, y: i32) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    Line::new(Point::new(MARGIN, y), Point::new(WIDTH as i32 - MARGIN, y))
        .into_styled(PrimitiveStyle::with_stroke(black(), 1))
        .draw(d)?;
    Ok(y + 4)
}

/// The label and value for the largest text on the screen.
///
/// **Not simply `tx.value`.** On an ERC-20 transfer the value field is `0 ETH`
/// while 250 USDC moves, so a screen headlining the value field says "0 ETH"
/// in its biggest type and tells the person the opposite of what is
/// happening. That is the classic hardware-wallet failure and the thing this
/// device exists to avoid — so when the engine simulated the transaction, the
/// headline is the first thing the signer GIVES UP, and the value field is
/// demoted to an ordinary row.
///
/// Derived here rather than passed in, so no caller can choose a flattering
/// headline for a transaction that does something else.
pub fn headline<'a>(tx: &'a TxSummary<'a>) -> (&'a str, &'a str, &'a str) {
    headline_from(&tx.effect, tx.value, tx.call, "You send", "Send")
}

/// The headline for any screen with an effect and a declared value.
///
/// Shared, because this was written once for transactions and then NOT used
/// by the Safe screen, which promptly headlined "The Safe sends 0 ETH" over a
/// transfer of 250 USDC — the exact bug it exists to prevent, reintroduced by
/// writing a second screen. One function, both callers.
/// `verb_effect` labels a headline taken from the simulated effect — what is
/// actually parted with. `verb_declared` labels the fallback, the value field
/// the host declared. They differ on purpose: "You send 250 USDC" is a
/// statement about the outcome, "Send 0 ETH" about the request.
pub fn headline_from<'a>(effect: &'a Effect<'a>, value: &'a str,
                         call: Option<&'a str>,
                         verb_effect: &'a str, verb_declared: &'a str)
    -> (&'a str, &'a str, &'a str) {
    if let Effect::Simulated { changes, .. } = effect {
        for c in changes.iter() {
            // "yours" and outgoing: what the person is parting with.
            // "your …" on a transaction screen, "Safe …" on a Safe one:
            // both name the account the value leaves.
            let mine = c.subject.starts_with("your") || c.subject.starts_with("Safe");
            let out = c.delta.starts_with('-');
            // Skip a pure fee line: it is shown as Max fee already, and
            // headlining the fee would bury the transfer underneath it.
            let fee_only = (c.subject.eq_ignore_ascii_case("your ETH")
                    || c.subject.eq_ignore_ascii_case("safe ETH"))
                && changes.len() > 1
                && !value.starts_with('0');
            if mine && out && !fee_only {
                // The unit lives in the subject ("your USDC"); carried
                // separately and drawn after the number, because building
                // "-250.00 USDC" would need an allocator this does not have.
                let unit = c.subject
                    .strip_prefix("your ")
                    .or_else(|| c.subject.strip_prefix("Safe "))
                    .unwrap_or("");
                return (verb_effect, c.delta, unit);
            }
        }
    }
    // The declared value is the headline only when the transaction IS a
    // value transfer. A `setApprovalForAll` carries no ether, so headlining
    // its value field put "Send 0 ETH" in the largest type on the screen
    // over a blanket NFT approval -- true about the ether and wrong about
    // the transaction, which is the same failure the effect panel was just
    // fixed for. A call with no value is a CALL, and says so.
    if let Some(c) = call {
        if is_zero_amount(value) {
            return ("Call", selector_of(c), "");
        }
    }
    // The fallback already carries its unit: "1.5 ETH".
    (verb_declared, value, "")
}

/// Is this pre-formatted amount zero? "0 ETH", "0.000000 ETH", "0".
///
/// Conservative: anything it cannot read as zero counts as non-zero, so an
/// unfamiliar format keeps the value headline rather than losing it.
fn is_zero_amount(value: &str) -> bool {
    let n = value.split(' ').next().unwrap_or("");
    !n.is_empty() && n.chars().all(|c| c == '0' || c == '.')
}

/// The selector out of "0xa22cb465 (68 bytes)" -- the byte count is already
/// its own row, and a headline is for the one thing that fits.
fn selector_of(call: &str) -> &str {
    call.split(' ').next().unwrap_or(call)
}

/// Which warnings a summary earns. Derived from the content rather than passed
/// in, so a caller cannot forget one.
pub fn warnings_for(tx: &TxSummary, dev_key: bool) -> [Option<Warning>; 4] {
    let mut out = [None; 4];
    let mut n = 0;
    let mut push = |w: Warning, out: &mut [Option<Warning>; 4], n: &mut usize| {
        if *n < out.len() {
            out[*n] = Some(w);
            *n += 1;
        }
    };
    match tx.effect {
        Effect::Unsimulated { .. } => push(Warning::NotSimulated, &mut out, &mut n),
        Effect::Reverts { .. } => push(Warning::Reverts, &mut out, &mut n),
        // A proved transfer and a simulated transaction both earn no warning:
        // in each case the screen says what will happen.
        Effect::Simulated { .. } | Effect::ValueTransfer => {}
    }
    if dev_key {
        push(Warning::DevKey, &mut out, &mut n);
    }
    out
}

/// Draw a confirmation screen. `dev_key` adds the development-key warning —
/// passed in because only the firmware knows how its seed was obtained.
pub fn draw_confirm<D>(d: &mut D, tx: &TxSummary, dev_key: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    d.clear(white())?;

    let mut y = band(d, 0, 18, "REVIEW TRANSACTION")?;

    // Warnings first, above everything, in inverse video. Anything that makes
    // the signature mean less than it appears to belongs here.
    for w in warnings_for(tx, dev_key).iter().flatten() {
        y = band(d, y, 16, w.text())?;
    }
    y += 4;

    let (hl_label, hl_value, hl_unit) = headline(tx);
    let after = field(d, y, hl_label, hl_value)?;
    if !hl_unit.is_empty() {
        // Same baseline as the value, one space past it.
        let x = MARGIN + (hl_value.len() as i32 + 1) * 9;
        Text::with_baseline(
            hl_unit,
            Point::new(x, y + 11),
            MonoTextStyle::new(&FONT_9X15_BOLD, black()),
            Baseline::Top,
        )
        .draw(d)?;
    }
    y = after;
    y += 2;
    // When the headline came from the effect, the raw value field still has
    // to be visible — it is what the host asked for, and a mismatch between
    // the two is itself information.
    if hl_value != tx.value {
        y = row(d, y, "Value field", tx.value)?;
        y += 2;
    }

    match tx.to {
        Some(to) => {
            let label = match tx.to_label {
                Some(name) => name,
                None => "To",
            };
            Text::with_baseline(
                label,
                Point::new(MARGIN, y),
                MonoTextStyle::new(&FONT_6X10, black()),
                Baseline::Top,
            )
            .draw(d)?;
            y = address(d, y + 11, to)?;
        }
        None => {
            y = field(d, y, "To", "NEW CONTRACT")?;
        }
    }
    y += 2;

    if let Some(call) = tx.call {
        y = row(d, y, "Call", call)?;
    }
    y = row(d, y, "Network", tx.network)?;
    y = row(d, y, "Max fee", tx.max_fee)?;
    y = rule(d, y + 2)?;

    // The effect: the reason this device exists.
    match &tx.effect {
        Effect::Simulated { changes, gas_used } => {
            Text::with_baseline(
                "EFFECT (simulated on device)",
                Point::new(MARGIN, y),
                MonoTextStyle::new(&FONT_6X10, black()),
                Baseline::Top,
            )
            .draw(d)?;
            y += 13;
            for c in changes.iter() {
                y = row(d, y, c.subject, c.delta)?;
            }
            y += 2;
            y = row(d, y, "Gas used", gas_used)?;
        }
        Effect::ValueTransfer => {
            y = field(d, y, "EFFECT", "A TRANSFER")?;
            y += 2;
            // Not "there is no contract code to run". Reaching this screen
            // means nothing was executed, so whether the destination holds
            // code is precisely what the device does NOT know. Saying it
            // anyway is the failure this whole project is against.
            for line in [
                "The amount above moves to the",
                "address above, and no calldata",
                "is sent. If that address is a",
                "contract its code also runs;",
                "that was not checked here.",
            ] {
                y = label_line(d, y, line)?;
            }
        }
        Effect::Reverts { reason } => {
            y = field(d, y, "EFFECT", "REVERTS")?;
            y = row(d, y, "Reason", reason)?;
            y = row(d, y, "", "The fee is still charged.")?;
        }
        Effect::Unsimulated { why } => {
            y = field(d, y, "EFFECT", "NOT KNOWN")?;
            // The reason is a sentence, not a value: left-aligned under its
            // own label. Through `row` it right-aligned to the screen edge,
            // which on the panel reads as a column that lost its table.
            y = label_line(d, y, "Why")?;
            y = label_line(d, y, why)?;
            y += 2;
            // Said plainly rather than left for the user to infer from the
            // absence of an effect block. Left-aligned: a right-aligned
            // sentence reads as a value belonging to the row above it.
            // Short enough to fit: 280 px at six pixels per character is 45
            // columns, and the first version of this ran off the right edge
            // of the panel where nobody could read the end of it.
            for line in ["The fields above were read and",
                         "checked, but what this call DOES",
                         "is not known to the device."] {
                y = label_line(d, y, line)?;
            }
        }
    }

    // The signing account, after the effect rather than pinned to the bottom:
    // pinning it left a band of empty screen in the middle, which reads as
    // "nothing more to see" exactly where more might have been.
    y = rule(d, y + 6)?;
    Text::with_baseline(
        "Signing as",
        Point::new(MARGIN, y + 2),
        MonoTextStyle::new(&FONT_6X10, black()),
        Baseline::Top,
    )
    .draw(d)?;
    let _ = address(d, y + 13, tx.from)?;

    // The footer names the two buttons in the positions they physically have:
    // left rejects, right approves (docs/hat-and-buttons.md).
    band(d, HEIGHT as i32 - 16, 16, "L reject      hold R sign")?;
    Ok(())
}

#[cfg(test)]
mod tests;

/// What the device did, as the screen must report it.
///
/// Not a `bool`. The first version of this took `approved: bool`, and the
/// firmware passed `false` for BOTH "you rejected it" and "you approved it
/// but there was nothing to sign" — so a device that had just been approved
/// displayed REJECTED. Two outcomes that differ collapsed onto one word
/// because the type let them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// A transaction was signed and the signature handed back.
    Signed,
    /// The user rejected it. Nothing was signed.
    Rejected,
    /// The user approved, but there was nothing to sign — no transaction had
    /// arrived from a host. Distinct from both: the user said yes, and the
    /// device still did nothing, which it has to admit rather than imply.
    ApprovedNothingToSign,
}

impl Outcome {
    fn banner(self) -> &'static str {
        match self {
            Outcome::Signed => "SIGNED",
            Outcome::Rejected => "REJECTED",
            Outcome::ApprovedNothingToSign => "APPROVED - BUT NOT SIGNED",
        }
    }

    fn headline(self) -> &'static str {
        match self {
            Outcome::Signed => "The device signed it",
            Outcome::Rejected => "Nothing was signed",
            Outcome::ApprovedNothingToSign => "Nothing was signed",
        }
    }
}

/// The screen shown after a decision.
///
/// A confirmation device has to close the loop: the person pressed something
/// and the screen must say what it did, or the only feedback is whether money
/// moved. Deliberately plain and large — read at a glance, not studied.
/// The name, letter-spaced to span the panel.
///
/// The largest face available here is 9x18. Set as a plain word, `EITASIGN`
/// occupies 72 of 280 px and reads as a label; spending the width on tracking
/// makes it read as a title without needing a bigger font.
fn letter_spaced<D>(d: &mut D, text: &str, y: i32, pitch: i32,
                    style: MonoTextStyle<'_, Gray2>) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    let n = text.chars().count() as i32;
    let glyph = style.font.character_size.width as i32;
    let mut x = (WIDTH as i32 - ((n - 1) * pitch + glyph)) / 2;
    let mut buf = [0u8; 4];
    for c in text.chars() {
        Text::with_baseline(c.encode_utf8(&mut buf), Point::new(x, y), style, Baseline::Top)
            .draw(d)?;
        x += pitch;
    }
    Ok(())
}

/// What the device shows when it is idle: its name, and what it claims to do.
///
/// Drawn at startup for a reason that is not only cosmetic. E-paper holds its
/// last image through a power cycle, so without this the board comes up still
/// showing the outcome of whatever it was last asked to sign — "The device has
/// signed it", over a transaction from days ago. A stale screen on a signing
/// device is not neutral: it is a sentence about a transaction, sitting above
/// buttons, with nothing to say it is out of date.
///
/// So this screen is also the device saying it is idle, and the claims on it
/// are kept to ones the firmware actually makes good on elsewhere.
pub fn draw_splash<D>(d: &mut D, dev_key: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    d.clear(white())?;

    Rectangle::new(Point::new(0, 0), Size::new(WIDTH, 58))
        .into_styled(PrimitiveStyle::with_fill(black()))
        .draw(d)?;
    letter_spaced(d, "EITASIGN", 20, 29, MonoTextStyle::new(&FONT_9X18_BOLD, white()))?;

    let mut y = 58 + 26;
    for line in ["Clear signing your", "transactions with",
                 "on-device EVM", "simulation"] {
        Text::with_baseline(line, Point::new(MARGIN, y),
                            MonoTextStyle::new(&FONT_9X15_BOLD, black()), Baseline::Top)
            .draw(d)?;
        y += 19;
    }

    y = rule(d, y + 12)?;
    y += 8;
    for line in [
        "The host sends the state this",
        "transaction touches. The device proves",
        "every byte of it back to a block hash,",
        "then runs the contract's own bytecode",
        "on its own core, and shows what it does.",
    ] {
        y = label_line(d, y, line)?;
    }

    // The claims sit at the foot rather than flowing on from the paragraph.
    // Three blocks with air between them read as a title card; the same text
    // stacked at the top leaves a third of the panel blank and reads as a
    // screen that failed to finish drawing.
    let mut y = rule(d, HEIGHT as i32 - 118)?;
    y += 8;
    for line in [
        "- decoded here, then re-encoded and",
        "  checked against the host's bytes",
        "- executed here, against proved state",
        "- the signing key never leaves the chip",
    ] {
        y = label_line(d, y, line)?;
    }
    let _ = y;

    if dev_key {
        label_line(d, HEIGHT as i32 - 30, "Developer keystore - not for real value.")?;
    }
    band(d, HEIGHT as i32 - 16, 16, "WAITING FOR A HOST")?;
    Ok(())
}

pub fn draw_outcome<D>(d: &mut D, outcome: Outcome, detail: &str) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    d.clear(white())?;
    let mut y = band(d, 0, 18, outcome.banner())?;
    y += 8;

    y = field(d, y, "", outcome.headline())?;
    y += 4;

    for line in detail.split('\n') {
        y = label_line(d, y, line)?;
    }

    // The way back. Without it the device is a dead end after one decision:
    // the screen reports what happened and then answers nothing, which on a
    // bench means reaching for the power.
    band(d, HEIGHT as i32 - 16, 16, "L review again")?;
    Ok(())
}

/// Show an address for the host to use, and ask the person to confirm it.
///
/// The host asks for this when a wallet adds an account. Confirming on the
/// device is the whole defence against a host that displays one address and
/// uses another, so the digits are the content and everything else is
/// furniture.
pub fn draw_address<D>(d: &mut D, address: &str, dev_key: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    d.clear(white())?;
    let mut y = band(d, 0, 18, "USE THIS ACCOUNT?")?;
    if dev_key {
        y = band(d, y, 16, Warning::DevKey.text())?;
    }
    y += 10;

    y = label_line(d, y, "The host wants to use")?;
    y += 4;
    y = address_block(d, y, address)?;
    y += 10;

    for line in [
        "Check these digits against",
        "the ones on the host's screen.",
        "They must match exactly.",
    ] {
        y = label_line(d, y, line)?;
    }

    band(d, HEIGHT as i32 - 16, 16, "L reject      hold R use")?;
    Ok(())
}

/// A transaction the device received but did not read.
///
/// The honest screen for raw bytes. A host's signing request arrives as
/// encoded transaction data; until the device decodes it AND proves the decode
/// faithful by re-encoding to the same bytes, it cannot say what the
/// transaction does — and must not imply that it can.
///
/// What it shows instead is the one thing it does know: the hash that is about
/// to be signed. That is checkable against the host, and it is what a careful
/// person compares.
pub fn draw_blind_tx<D>(d: &mut D, hash: &str, byte_len: usize, dev_key: bool)
    -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    d.clear(white())?;
    let mut y = band(d, 0, 18, "SIGN REQUEST")?;
    y = band(d, y, 16, "FIELDS NOT READ - BLIND SIGN")?;
    if dev_key {
        y = band(d, y, 16, Warning::DevKey.text())?;
    }
    y += 8;

    y = label_line(d, y, "This device received a transaction")?;
    y = label_line(d, y, "but has not decoded its fields.")?;
    y = label_line(d, y, "It cannot tell you what it does.")?;
    y += 6;

    y = rule(d, y)?;
    y = label_line(d, y, "Hash to be signed")?;
    y = address_block(d, y, hash)?;
    y += 6;

    let mut buf = [0u8; 24];
    y = label_line(d, y, "Length")?;
    y = label_line(d, y, usize_str(byte_len, &mut buf))?;

    band(d, HEIGHT as i32 - 16, 16, "L reject      hold R sign")?;
    Ok(())
}

/// Wrap a long hex string over as many lines as it needs.
fn address_block<D>(d: &mut D, y: i32, text: &str) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    let mut y = y;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let end = core::cmp::min(i + ADDR_CHARS_PER_LINE, bytes.len());
        let line = core::str::from_utf8(&bytes[i..end]).unwrap_or("?");
        y = label_line(d, y, line)?;
        i = end;
    }
    Ok(y)
}

/// Decimal, without an allocator.
fn usize_str(mut v: usize, buf: &mut [u8; 24]) -> &str {
    if v == 0 {
        buf[0] = b'0';
        return core::str::from_utf8(&buf[..1]).unwrap_or("0");
    }
    let mut i = buf.len();
    while v > 0 && i > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("?")
}

/// A Safe transaction, from its EIP-712 struct.
///
/// Two things this says that a transaction screen does not, both because a
/// Safe signature is an authorisation rather than a send:
///
/// * it names the SAFE as the sender, since the Safe's address is what the
///   recipient will see and what the value leaves — not the signer's;
/// * it says the signature is an approval that someone else will submit,
///   because the gap between approving and executing is where a Safe
///   signature stops being re-read.
pub fn draw_safe_tx<D>(d: &mut D, tx: &SafeTxSummary, dev_key: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    d.clear(white())?;
    let mut y = band(d, 0, 18, "SAFE TRANSACTION")?;

    // DELEGATECALL gets a band of its own, above everything, whatever the
    // effect block says. It makes the Safe run another contract's code AS
    // ITSELF: the consequences are not bounded by what the target appears to
    // do, and a simulation of today's code says nothing about the code that
    // will be there when this is finally executed.
    if tx.delegate {
        y = band(d, y, 16, "DELEGATECALL - RUNS AS THE SAFE")?;
    }
    for w in warnings_for_effect(&tx.effect, dev_key).iter().flatten() {
        y = band(d, y, 16, w.text())?;
    }
    y += 4;

    let (hl_label, hl_value, hl_unit) =
        headline_from(&tx.effect, tx.value, tx.call, "The Safe sends",
                      "The Safe sends");
    let after = field(d, y, hl_label, hl_value)?;
    if !hl_unit.is_empty() {
        let x = MARGIN + (hl_value.len() as i32 + 1) * 9;
        Text::with_baseline(hl_unit, Point::new(x, y + 11),
                            MonoTextStyle::new(&FONT_9X15_BOLD, black()), Baseline::Top)
            .draw(d)?;
    }
    y = after;
    y += 2;
    // The declared value stays visible when the headline came from the
    // effect: a transaction that says 0 ETH while moving tokens is telling
    // you something, and hiding the field would hide it.
    if hl_value != tx.value {
        y = row(d, y, "Value field", tx.value)?;
        y += 2;
    }

    y = label_line(d, y, "To")?;
    y = address_block(d, y, tx.to)?;
    y += 2;

    if let Some(call) = tx.call {
        y = row(d, y, "Call", call)?;
    }
    y = row(d, y, "Network", tx.network)?;
    y = row(d, y, "Safe nonce", tx.nonce)?;
    y = rule(d, y + 2)?;

    match &tx.effect {
        Effect::Simulated { changes, gas_used } => {
            y = label_line(d, y, "EFFECT (simulated on device)")?;
            y += 2;
            for c in changes.iter() {
                y = row(d, y, c.subject, c.delta)?;
            }
            y += 2;
            y = row(d, y, "Gas used", gas_used)?;
        }
        Effect::ValueTransfer => {
            y = field(d, y, "EFFECT", "A TRANSFER")?;
            y += 2;
            y = label_line(d, y, "The Safe sends the amount above")?;
            y = label_line(d, y, "with no calldata. If the recipient")?;
            y = label_line(d, y, "is a contract its code also runs;")?;
            y = label_line(d, y, "that was not checked here.")?;
        }
        Effect::Reverts { reason } => {
            y = field(d, y, "EFFECT", "REVERTS")?;
            y = row(d, y, "Reason", reason)?;
        }
        Effect::Unsimulated { why } => {
            y = field(d, y, "EFFECT", "NOT KNOWN")?;
            y = label_line(d, y, "Why")?;
            y = label_line(d, y, why)?;
        }
    }

    y = rule(d, y + 4)?;
    // The Safe, not the signer, is what the recipient sees and what the money
    // leaves. Naming only the signer would describe the wrong account.
    y = label_line(d, y, "From the Safe")?;
    y = address_block(d, y, tx.safe)?;
    y += 4;
    y = label_line(d, y, "You are APPROVING, not sending.")?;
    y = label_line(d, y, "Another owner submits this later.")?;
    y += 4;
    y = label_line(d, y, "Approving as")?;
    let _ = address_block(d, y, tx.from)?;

    band(d, HEIGHT as i32 - 16, 16, "L reject    hold R approve")?;
    Ok(())
}

/// The warnings an effect earns, without needing a whole TxSummary.
fn warnings_for_effect(effect: &Effect, dev_key: bool) -> [Option<Warning>; 4] {
    let mut out = [None; 4];
    let mut n = 0;
    match effect {
        Effect::Unsimulated { .. } => { out[n] = Some(Warning::NotSimulated); n += 1; }
        Effect::Reverts { .. } => { out[n] = Some(Warning::Reverts); n += 1; }
        Effect::Simulated { .. } | Effect::ValueTransfer => {}
    }
    if dev_key && n < out.len() {
        out[n] = Some(Warning::DevKey);
    }
    out
}

/// Typed data the device was given only as two hashes.
///
/// The honest screen for `signEIP712HashedMessage`. The host sends the domain
/// separator and the struct hash and nothing else — no type, no field, no
/// value — so there is nothing to decode and nothing to show but the hashes
/// themselves.
///
/// This matters more than a blind transaction, and the screen says so. A
/// typed-data signature is OFF-CHAIN: it does not appear anywhere until
/// someone exercises it, which may be never or may be months later. A
/// `Permit` is an unlimited token approval; a marketplace order can sell an
/// asset for nothing. There is no mempool to watch and no transaction to
/// cancel.
pub fn draw_typed_hashes<D>(d: &mut D, domain: &str, hash_struct: &str,
                            dev_key: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray2>,
{
    d.clear(white())?;
    let mut y = band(d, 0, 18, "SIGN TYPED DATA")?;
    y = band(d, y, 16, "CONTENTS NOT SENT - BLIND")?;
    if dev_key {
        y = band(d, y, 16, Warning::DevKey.text())?;
    }
    y += 6;

    for line in [
        "The host sent only two hashes,",
        "not the message. This device",
        "cannot show what you are signing.",
    ] {
        y = label_line(d, y, line)?;
    }
    y += 6;
    y = rule(d, y)?;

    y = label_line(d, y, "Domain separator")?;
    y = address_block(d, y, domain)?;
    y += 4;
    y = label_line(d, y, "Message hash")?;
    y = address_block(d, y, hash_struct)?;
    y += 6;
    y = rule(d, y)?;

    // The thing that makes this worse than a blind transaction, said plainly.
    for line in [
        "A signature like this is",
        "OFF-CHAIN. It can be used later,",
        "by anyone holding it, and there",
        "is nothing to cancel.",
    ] {
        y = label_line(d, y, line)?;
    }

    band(d, HEIGHT as i32 - 16, 16, "L reject      hold R sign")?;
    Ok(())
}
