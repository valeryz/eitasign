//! What the screen is given to show.
//!
//! Borrowed strings and fixed arrays, no allocation: this is built on the
//! device from the engine's result and the witness, in a stack frame.
//!
//! The important type here is [`Effect`], and the important thing about it is
//! that [`Effect::Unsimulated`] exists. A device that cannot say what a
//! transaction does must say *that*, visibly, rather than fall back to showing
//! the fields and letting the screen look the same as a confirmed one.

/// One line of a balance or storage change, already formatted for display.
#[derive(Clone, Copy)]
pub struct Change<'a> {
    /// Whose balance: "your ETH", a token symbol, a shortened address.
    pub subject: &'a str,
    /// The signed delta, pre-formatted: "-1.50042", "+250.00 USDC".
    pub delta: &'a str,
}

/// What the engine concluded.
pub enum Effect<'a> {
    /// A plain value transfer, whose fields were decoded and PROVED by
    /// re-encoding to the bytes the host sent.
    ///
    /// Its own case because for a transfer the fields are the entire
    /// transaction: there is no code to run and nothing an execution could
    /// add. Rendering this as "not simulated" would warn about a transaction
    /// the device fully understands, and a device that cries wolf on the
    /// cases it has got right teaches people to click through the cases it
    /// has not.
    ValueTransfer,
    /// The transaction was executed against a verified witness and this is
    /// what it does.
    Simulated {
        changes: &'a [Change<'a>],
        /// Gas the execution actually used, formatted.
        gas_used: &'a str,
    },
    /// The transaction reverts. Worth its own case: a user about to pay for a
    /// failure should be told, not shown an empty change list.
    Reverts { reason: &'a str },
    /// No simulation was possible, and why. The screen renders this
    /// differently and says the signature covers something unexamined.
    Unsimulated { why: &'a str },
}

/// The fields of the transaction itself, as the host sent them.
pub struct TxSummary<'a> {
    /// The account that will sign, as 0x-prefixed hex.
    pub from: &'a str,
    /// The recipient, as 0x-prefixed hex. `None` for a deployment.
    pub to: Option<&'a str>,
    /// A known name for the recipient, if the device is sure of one.
    pub to_label: Option<&'a str>,
    /// The value moved, formatted with its unit: "1.5 ETH".
    pub value: &'a str,
    /// Chain name and id: "Ethereum (1)".
    pub network: &'a str,
    /// The worst-case fee, formatted.
    pub max_fee: &'a str,
    /// A decoded call, when the device recognised one: "transfer(address,uint256)".
    pub call: Option<&'a str>,
    pub effect: Effect<'a>,
}

/// A warning band at the top of the screen. Order is severity order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Warning {
    /// The signature would cover something the device could not evaluate.
    NotSimulated,
    /// The transaction reverts as given.
    Reverts,
    /// The recipient has no code and no history the device knows of.
    UnknownRecipient,
    /// The device's key is a development key with no protection.
    DevKey,
}

impl Warning {
    pub fn text(self) -> &'static str {
        match self {
            // Phrased as what it means for the person, not as a status. "Not
            // simulated" tells them nothing; "effect unknown" tells them what
            // they are being asked to accept.
            Warning::NotSimulated => "EFFECT UNKNOWN - NOT SIMULATED",
            Warning::Reverts => "THIS TRANSACTION WILL FAIL",
            Warning::UnknownRecipient => "RECIPIENT UNKNOWN TO DEVICE",
            Warning::DevKey => "DEVELOPMENT KEY - NOT SECURE",
        }
    }
}

/// A Safe transaction, as its EIP-712 struct carries it.
///
/// Signing one is **not** sending a transaction, and the screen has to say so.
/// The signature is one of several the Safe requires; somebody else submits
/// it, possibly days later, and by then nobody re-reads what was approved.
/// That delay is exactly why this screen matters more than a transfer's.
pub struct SafeTxSummary<'a> {
    /// The Safe itself — the EIP-712 verifying contract.
    pub safe: &'a str,
    /// The account signing this approval.
    pub from: &'a str,
    /// Where the Safe will send.
    pub to: &'a str,
    /// Pre-formatted with its unit.
    pub value: &'a str,
    /// The call's selector and length, or None for a plain transfer.
    pub call: Option<&'a str>,
    /// True for DELEGATECALL.
    pub delegate: bool,
    pub network: &'a str,
    pub nonce: &'a str,
    pub effect: Effect<'a>,
}
