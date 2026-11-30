//! Known-answer vectors for every hash the circuits must compute the same
//! way: the domain tags, the tree's node hash and empty root, and one full
//! statement per circuit.
//!
//! The circuits and their prover are a separate implementation of the same
//! encodings, so they should check themselves against these same numbers.
//! Only `poseidon_matches_circomlib` comes from outside this crate; the
//! rest were produced by this crate and pin its encodings against drift.

#![allow(clippy::arithmetic_side_effects)]

use {
    private_tx_pool_interface::{
        hash::{domain, hash2, poseidon},
        state::{Pool, PoolConfig, POOL_ACCOUNT_LEN},
        statement::{
            blob, burn_public_inputs, mint_public_inputs, transfer_public_inputs, Circuit,
        },
    },
    solana_address::Address,
};

/// A 64-digit big-endian hex string as a field element.
fn fe(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn small(i: u64) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[24..].copy_from_slice(&i.to_be_bytes());
    e
}

/// The audit key used below: `x = 1, y = 2`.
fn audit_pk() -> [u8; 64] {
    let mut k = [0u8; 64];
    k[31] = 1;
    k[63] = 2;
    k
}

/// An audit blob whose element `j` is the integer `32 j + 31`.
fn audit_blob<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| if i % 32 == 31 { i as u8 } else { 0 })
}

/// Recipient blobs whose byte `i` is `i`.
fn enc_blob<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| i as u8)
}

/// The circom Poseidon reference value `Poseidon([1, 2])` (circomlib's own
/// test vector), so the parameters are circom's.
#[test]
fn poseidon_matches_circomlib() {
    assert_eq!(
        poseidon(&[&small(1), &small(2)]).unwrap(),
        fe("115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a")
    );
}

/// Each tag is its ASCII name read as a big-endian integer.
#[test]
fn domain_tags() {
    for (tag, hex) in [
        (
            domain::NODE,
            "0000000000000000000000000000000000000000007072697674782f6e6f6465",
        ),
        (
            domain::SIGHASH,
            "0000000000000000000000000000000000007072697674782f73696768617368",
        ),
        (
            domain::TSIGHASH,
            "00000000000000000000000000000000007072697674782f7473696768617368",
        ),
        (
            domain::AUDIT,
            "00000000000000000000000000000000000000007072697674782f6175646974",
        ),
        (
            domain::ENCH,
            "0000000000000000000000000000000000000000007072697674782f656e6368",
        ),
    ] {
        assert_eq!(tag, fe(hex));
    }
}

fn new_pool(data: &mut [u8]) -> Pool<'_> {
    let a = Address::new_from_array([7; 32]);
    let config = PoolConfig {
        custodian: a,
        issuer: a,
        mint_key: a,
        burn_key: a,
        transfer_key: a,
        token_program: a,
        token_mint: a,
        vault: a,
        audit_pk: [0; 64],
    };
    Pool::initialize(data, &config, 255).unwrap()
}

#[test]
fn commitment_tree() {
    assert_eq!(
        hash2(&small(1), &small(2)).unwrap(),
        fe("21e624942c6f5ded64c9d184bdaa62f8802b9bc6286fa7dd701d2195f5ebfb6d")
    );

    let mut data = [0u8; POOL_ACCOUNT_LEN];
    let mut pool = new_pool(&mut data);
    // The root of 2^32 zero leaves.
    assert_eq!(
        *pool.current_root(),
        fe("1b869020ab741074354cd4147e619923d3c9950f69bf8b17a3855ae7f8b974e3")
    );
    pool.append(&[small(1), small(2), small(3)]).unwrap();
    assert_eq!(
        *pool.current_root(),
        fe("021dedce825eee1be08a32676caa90519306c2417bb79082a7c6a8dac4da22bf")
    );
}

#[test]
fn mint_statement() {
    let inputs = mint_public_inputs(
        &audit_pk(),
        &small(9),
        1000,
        &audit_blob::<{ blob::audit_len(1) }>(),
        &enc_blob::<{ blob::RECIPIENT_LEN }>(),
    )
    .unwrap();
    assert_eq!(inputs.len(), Circuit::Mint.num_public_inputs());
    assert_eq!(
        inputs,
        [
            small(9),
            small(1000),
            fe("270694b3406ada56be36b5e031379b4c853ce523cb582c0bac328092de1f6a7a"),
        ]
    );
}

#[test]
fn burn_statement() {
    let inputs = burn_public_inputs(&[1; 32], &[2; 32], &small(4), &small(5), 1000, false).unwrap();
    assert_eq!(inputs.len(), Circuit::Burn.num_public_inputs());
    assert_eq!(
        inputs,
        [
            small(4),
            small(5),
            small(1000),
            small(0),
            fe("205bd5ce44711de05fef8b8bba544399bd10bcb06085fe56c449acc82e4bd9b7"),
        ]
    );
}

#[test]
fn transfer_statement() {
    let inputs = transfer_public_inputs(
        &[1; 32],
        &audit_pk(),
        &small(4),
        &[small(5), small(6)],
        &[small(7), small(8)],
        &audit_blob::<{ blob::audit_len(2) }>(),
        &enc_blob::<{ 2 * blob::RECIPIENT_LEN }>(),
    )
    .unwrap();
    assert_eq!(inputs.len(), Circuit::Transfer.num_public_inputs());
    assert_eq!(
        inputs,
        [
            small(4),
            small(5),
            small(6),
            small(7),
            small(8),
            fe("0a8111f82835a0e0de0bfaa0d1918f6769bf24b5734640aad2058cbc94e6de85"),
            fe("09fd730432731608de6a35646280d5e35da54bd5a17ee3759802c98a13ca397a"),
        ]
    );
}
