#![no_std]

//! Interface of the private transaction pool program.
//!
//! A pool holds tokens on behalf of its users without showing who owns how
//! much. What a user owns is a set of *notes*. The words used throughout:
//!
//! - **Note**: a private record "this owner holds this amount". Notes never
//!   appear on-chain.
//! - **Commitment**: a hash of a note. It is published when the note is
//!   created and reveals nothing about it.
//! - **Commitment tree**: the Merkle tree of every commitment so far, kept
//!   in the pool account ([`state`]). Its **root** is one hash standing for
//!   the whole set.
//! - **Nullifier**: a second hash of a note, published when the note is
//!   spent. Only the owner can compute it, and it cannot be linked to the
//!   commitment. The program records every nullifier it has seen, which is
//!   what stops a note from being spent twice.
//! - **Proof**: a zero-knowledge proof that the published values were
//!   derived honestly, for example that a nullifier belongs to some note in
//!   the tree. The program does not check proofs itself: it hands them to
//!   the Groth16 verifier program ([`VERIFIER_ID`]).

pub mod error;
pub mod hash;
pub mod instruction;
pub mod state;
pub mod statement;

use solana_address::Address;

/// The pool program. A placeholder: generate your own before deploying.
pub const ID: Address = Address::from_str_const("3sDoL7Tan84VmueUVRp1NRkhfPRF2z54ccf4J4LMHXdT");

/// The Groth16 verifier program every proof goes through.
pub const VERIFIER_ID: Address =
    Address::from_str_const("GrPeAM83MtRfR8NvbW3tMMSBzQ9BsmQrgLjLCQNwZW4P");

/// The system program.
pub const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0u8; 32]);
