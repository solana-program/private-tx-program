//! What the pool refuses, and why each refusal matters.
//!
//! The proofs are mock proofs, but the verifier is the real one, so "the
//! proof does not match" is a real pairing check failing.

use {
    private_tx_e2e::{assert_err, assert_ok, TestPool, VERIFIER_PROOF_INVALID},
    private_tx_pool_interface::{
        error::PoolError, instruction::find_nullifier_address, statement::PROOF_SIZE,
    },
    solana_account::Account,
    solana_program_error::ProgramError,
};

/// A pool with one 100-token note shielded.
fn funded_pool() -> TestPool {
    let mut pool = TestPool::new();
    let note = pool.fresh_element();
    let mint = pool.mint_instruction(100, &note);
    assert_ok(&pool.process(&mint));
    pool
}

/// Offset of `value` in `Mint` data: after the tag, proof and commitment.
const MINT_VALUE_OFFSET: usize = 1 + PROOF_SIZE + 32;

/// Shielding more than the proof was made for.
#[test]
fn mint_with_a_changed_amount() {
    let mut pool = TestPool::new();
    let note = pool.fresh_element();
    let mut mint = pool.mint_instruction(100, &note);
    mint.data[MINT_VALUE_OFFSET..MINT_VALUE_OFFSET + 8].copy_from_slice(&101u64.to_le_bytes());

    assert_err(
        &pool.process(&mint),
        ProgramError::Custom(VERIFIER_PROOF_INVALID),
    );
    assert_eq!(pool.supply(), 0);
    assert_eq!(pool.next_index(), 0);
}

/// Swapping a ciphertext after the proof was made, so the recipient or the
/// auditor could not read the note.
#[test]
fn mint_with_a_changed_ciphertext() {
    let mut pool = TestPool::new();
    let note = pool.fresh_element();
    let mut mint = pool.mint_instruction(100, &note);
    *mint.data.last_mut().unwrap() ^= 1;

    assert_err(
        &pool.process(&mint),
        ProgramError::Custom(VERIFIER_PROOF_INVALID),
    );
}

/// Who may shield into a pool is up to its issuer.
#[test]
fn mint_without_the_issuer() {
    let mut pool = TestPool::new();
    let note = pool.fresh_element();
    let mut mint = pool.mint_instruction(100, &note);
    assert_eq!(mint.accounts[1].pubkey, pool.config.issuer);
    mint.accounts[1].is_signer = false;

    assert_err(&pool.process(&mint), ProgramError::MissingRequiredSignature);
}

/// A proof checked against another circuit's key proves nothing about
/// this instruction.
#[test]
fn mint_against_another_circuits_key() {
    let mut pool = TestPool::new();
    let note = pool.fresh_element();
    let mut mint = pool.mint_instruction(100, &note);
    assert_eq!(mint.accounts[3].pubkey, pool.config.mint_key);
    mint.accounts[3].pubkey = pool.config.burn_key;

    assert_err(&pool.process(&mint), PoolError::WrongVerifyingKey);
}

/// Spending the same note twice.
#[test]
fn burn_twice() {
    let mut pool = funded_pool();
    let destination = pool.destination;
    let nullifier = pool.fresh_element();
    let root = pool.current_root();
    let burn = pool.burn_instruction(&root, &nullifier, 60, false, &destination);
    assert_ok(&pool.process(&burn));

    assert_err(&pool.process(&burn), PoolError::NullifierAlreadySpent);
    assert_eq!(pool.token_balance(&destination), 60);
    assert_eq!(pool.supply(), 40);
}

/// Redirecting someone's withdrawal: the proof names its destination.
#[test]
fn burn_to_another_destination() {
    let mut pool = funded_pool();
    let destination = pool.destination;
    let nullifier = pool.fresh_element();
    let root = pool.current_root();
    let mut burn = pool.burn_instruction(&root, &nullifier, 100, false, &destination);

    // Another token account of the same mint.
    let thief = solana_address::Address::new_unique();
    pool.set_account(thief, pool.account(&destination));
    assert_eq!(burn.accounts[8].pubkey, destination);
    burn.accounts[8].pubkey = thief;

    assert_err(
        &pool.process(&burn),
        ProgramError::Custom(VERIFIER_PROOF_INVALID),
    );
    assert_eq!(pool.token_balance(&thief), 0);
}

/// A proof about a tree the pool never had.
#[test]
fn burn_against_an_unknown_root() {
    let mut pool = funded_pool();
    let destination = pool.destination;
    let nullifier = pool.fresh_element();
    let made_up_root = pool.fresh_element();
    let burn = pool.burn_instruction(&made_up_root, &nullifier, 100, false, &destination);

    assert_err(&pool.process(&burn), PoolError::UnknownRoot);
}

/// A forfeiture needs the custodian's signature, since the proof then
/// carries no owner's.
#[test]
fn forced_burn_without_the_custodian() {
    let mut pool = funded_pool();
    let destination = pool.destination;
    let nullifier = pool.fresh_element();
    let root = pool.current_root();
    let mut burn = pool.burn_instruction(&root, &nullifier, 100, true, &destination);
    assert_eq!(burn.accounts[6].pubkey, pool.config.custodian);
    burn.accounts[6].is_signer = false;

    assert_err(&pool.process(&burn), ProgramError::MissingRequiredSignature);
}

/// Sending a lamport to a nullifier's address must not lock the note:
/// only an account this program owns counts as spent.
#[test]
fn a_prefunded_nullifier_address_does_not_block_the_spend() {
    let mut pool = funded_pool();
    let destination = pool.destination;
    let nullifier = pool.fresh_element();
    pool.set_account(
        find_nullifier_address(&pool.pool, &nullifier).0,
        Account {
            lamports: 1,
            ..Account::default()
        },
    );
    let root = pool.current_root();
    let burn = pool.burn_instruction(&root, &nullifier, 100, false, &destination);

    assert_ok(&pool.process(&burn));
    assert_eq!(pool.token_balance(&destination), 100);
}

/// One note spent as both inputs of a transfer would double its value.
#[test]
fn transfer_spending_one_note_twice() {
    let mut pool = funded_pool();
    let nullifier = pool.fresh_element();
    let outputs = [pool.fresh_element(), pool.fresh_element()];
    let transfer = pool.transfer_instruction(&[nullifier, nullifier], &outputs);

    assert_err(&pool.process(&transfer), PoolError::DuplicateNullifier);
}

/// A note spent by a transfer cannot be spent again by a burn.
#[test]
fn burn_after_transfer_of_the_same_note() {
    let mut pool = funded_pool();
    let destination = pool.destination;
    let spent = pool.fresh_element();
    let other = pool.fresh_element();
    let outputs = [pool.fresh_element(), pool.fresh_element()];
    let transfer = pool.transfer_instruction(&[spent, other], &outputs);
    assert_ok(&pool.process(&transfer));

    let root = pool.current_root();
    let burn = pool.burn_instruction(&root, &spent, 100, false, &destination);
    assert_err(&pool.process(&burn), PoolError::NullifierAlreadySpent);
}

/// Changing an output commitment of a transfer after the proof was made.
#[test]
fn transfer_with_a_changed_commitment() {
    let mut pool = funded_pool();
    let nullifiers = [pool.fresh_element(), pool.fresh_element()];
    let outputs = [pool.fresh_element(), pool.fresh_element()];
    let mut transfer = pool.transfer_instruction(&nullifiers, &outputs);
    // tag ‖ proof ‖ root slot ‖ nf_0 ‖ nf_1 ‖ cm_0: the last byte of cm_0.
    let offset = 1 + PROOF_SIZE + 1 + 3 * 32 - 1;
    transfer.data[offset] ^= 1;

    assert_err(
        &pool.process(&transfer),
        ProgramError::Custom(VERIFIER_PROOF_INVALID),
    );
    assert_eq!(pool.next_index(), 1);
}
