//! Which EFFECT a transaction screen is allowed to claim.
//!
//! Separate, pure, and dependency-free so it can be built and tested on its
//! own -- the device crate does not compile for the host, so a test that
//! lives next to the USB and panel calls is a test that never runs:
//!
//!     rustc --test --edition 2021 -o /tmp/effect_choice \
//!         app/src/effect_choice.rs && /tmp/effect_choice
//!
//! The rule this file exists to enforce: **the device may not describe an
//! execution it did not perform.** On 2026-12-14 a `setApprovalForAll` with
//! 68 bytes of calldata and no witness was shown as
//!
//!     EFFECT  A TRANSFER
//!     The amount above moves to the address above. Nothing else
//!     happens: there is no contract code to run.
//!
//! every word of which was false, about precisely the transaction a hardware
//! wallet exists to make legible -- a blanket NFT approval. Nothing crashed
//! and no test failed. The screen was simply confident and wrong, which is
//! the only failure mode this project treats as unacceptable.

/// What the simulator came back with, if it ran at all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ran {
    /// No witness, so nothing was executed.
    No,
    /// It ran and the transaction would succeed.
    Ok,
    /// It ran and the transaction would revert.
    Reverts,
    /// It was asked to run and could not (bad proof, wrong transaction, ...).
    Failed,
}

/// Which effect the screen may show.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shown {
    /// "A TRANSFER": the balance moves and no calldata is sent. Note that
    /// this is NOT a claim that the destination holds no code -- without an
    /// execution the device cannot know that, and the screen says so.
    Transfer,
    /// "NOT KNOWN": nothing ran, or running it failed.
    Unsimulated,
    /// The changes an execution produced.
    Simulated,
    /// It would revert.
    Reverts,
}

/// `data_len` is the transaction's calldata length; `ran` is what the
/// simulator did.
pub fn choose(data_len: usize, ran: Ran) -> Shown {
    match (data_len, ran) {
        // An execution always wins. A transfer with no calldata to a
        // CONTRACT runs its fallback and moves two balances; overriding that
        // with "a transfer, nothing else" would be the same lie in the other
        // direction.
        (_, Ran::Ok) => Shown::Simulated,
        (_, Ran::Reverts) => Shown::Reverts,
        // Nothing ran. Only the absence of calldata supports any claim at
        // all, and only the narrow one the Transfer screen now makes.
        (0, _) => Shown::Transfer,
        _ => Shown::Unsimulated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bug, as a test. Calldata plus no execution may never read as a
    /// transfer.
    #[test]
    fn a_call_that_did_not_run_is_not_a_transfer() {
        for ran in [Ran::No, Ran::Failed] {
            assert_eq!(choose(68, ran), Shown::Unsimulated,
                       "setApprovalForAll with no witness ({ran:?})");
            assert_eq!(choose(4, ran), Shown::Unsimulated);
            assert_eq!(choose(1, ran), Shown::Unsimulated);
        }
    }

    #[test]
    fn no_amount_of_calldata_is_a_transfer_without_an_execution() {
        for n in 1..600 {
            assert_ne!(choose(n, Ran::No), Shown::Transfer, "{n} bytes");
            assert_ne!(choose(n, Ran::Failed), Shown::Transfer, "{n} bytes");
        }
    }

    #[test]
    fn a_bare_transfer_that_did_not_run_is_a_transfer() {
        assert_eq!(choose(0, Ran::No), Shown::Transfer);
        assert_eq!(choose(0, Ran::Failed), Shown::Transfer);
    }

    /// The same mistake in the other direction: a zero-calldata transfer to a
    /// contract DOES run code, and an execution that says so must not be
    /// overridden by the calldata length.
    #[test]
    fn an_execution_beats_an_empty_calldata() {
        assert_eq!(choose(0, Ran::Ok), Shown::Simulated);
        assert_eq!(choose(0, Ran::Reverts), Shown::Reverts);
    }

    #[test]
    fn an_execution_is_shown_whatever_the_calldata() {
        for n in [0usize, 4, 68, 488] {
            assert_eq!(choose(n, Ran::Ok), Shown::Simulated);
            assert_eq!(choose(n, Ran::Reverts), Shown::Reverts);
        }
    }

    /// The property, stated once: `Transfer` is reachable only with no
    /// calldata, and `Simulated`/`Reverts` only when something ran.
    #[test]
    fn the_claim_never_exceeds_the_evidence() {
        for n in [0usize, 1, 68, 1024] {
            for ran in [Ran::No, Ran::Ok, Ran::Reverts, Ran::Failed] {
                match choose(n, ran) {
                    Shown::Transfer => assert_eq!(n, 0, "transfer with calldata"),
                    Shown::Simulated => assert_eq!(ran, Ran::Ok),
                    Shown::Reverts => assert_eq!(ran, Ran::Reverts),
                    Shown::Unsimulated => {
                        assert!(ran == Ran::No || ran == Ran::Failed);
                        assert_ne!(n, 0);
                    }
                }
            }
        }
    }
}
