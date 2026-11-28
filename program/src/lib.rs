#![no_std]

//! One shielded pool on Solana.
//!
//! The pool is a single account holding the note commitment tree, a ring of
//! recent roots, the minted supply and the pool's authorities. Nullifiers
//! are one account each, so a spent note cannot be spent twice because its
//! account already exists.
//!
//! The pool wraps one SPL Token mint: `Mint` is a shield (the depositor's
//! tokens move into the pool's vault and a note is created), `Transfer`
//! moves value between notes inside the pool, and `Burn` is an unshield or
//! a forfeiture (the vault pays the destination the proof was made for).
//!
//! Proofs are not verified here. Every instruction that takes one calls the
//! Groth16 verifier program with the circuit's verifying-key account, whose
//! address the pool pins at initialization. This program only decides which
//! public inputs the proof must open to and what to do once it does.
//!
//! The account layouts, instruction formats and public inputs are defined
//! in [`private_tx_pool_interface`]; see [`processor`] for what each
//! instruction checks.

mod entrypoint;
pub mod processor;

pub use private_tx_pool_interface::{ID, VERIFIER_ID};

/// `Burn` takes eleven accounts; nothing takes more.
pub const MAX_ACCOUNTS: usize = 11;
