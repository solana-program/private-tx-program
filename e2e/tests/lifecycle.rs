//! A pool's life from the first deposit to a withdrawal, on the built
//! programs: the pool, the real Groth16 verifier and SPL Token.

use {
    private_tx_e2e::{assert_ok, TestPool, DEPOSITOR_BALANCE},
    private_tx_pool_interface::{
        instruction::find_nullifier_address,
        state::{NULLIFIER_ACCOUNT_LEN, NULLIFIER_DISCRIMINATOR},
        ID,
    },
};

#[test]
fn a_new_pool_is_empty() {
    let pool = TestPool::new();
    assert_eq!(pool.supply(), 0);
    assert_eq!(pool.next_index(), 0);
    assert_eq!(pool.token_balance(&pool.config.vault), 0);
    pool.pool_state(|p| {
        assert_eq!(p.issuer(), pool.config.issuer.as_array());
        assert_eq!(p.custodian(), pool.config.custodian.as_array());
        assert_eq!(p.vault(), pool.config.vault.as_array());
        // The empty tree's root is the only one in the history.
        assert_eq!(p.find_root(p.current_root()), Some(0));
    });
}

/// Shield twice, move the value inside the pool, unshield part of it.
#[test]
fn shield_transfer_unshield() {
    let mut pool = TestPool::new();
    let vault = pool.config.vault;
    let deposit_account = pool.deposit_account;
    let destination = pool.destination;

    // Shield: the depositor's tokens go into the vault and two notes exist.
    let note_a = pool.fresh_element();
    let note_b = pool.fresh_element();
    let mint_a = pool.mint_instruction(100, &note_a);
    assert_ok(&pool.process(&mint_a));
    let mint_b = pool.mint_instruction(50, &note_b);
    assert_ok(&pool.process(&mint_b));

    assert_eq!(pool.token_balance(&vault), 150);
    assert_eq!(
        pool.token_balance(&deposit_account),
        DEPOSITOR_BALANCE - 150
    );
    assert_eq!(pool.supply(), 150);
    assert_eq!(pool.next_index(), 2);

    // Transfer: both notes are spent and two new ones created. No tokens
    // move, and nothing on-chain says how the 150 was split.
    let nullifier_a = pool.fresh_element();
    let nullifier_b = pool.fresh_element();
    let note_c = pool.fresh_element();
    let note_d = pool.fresh_element();
    let root_before = pool.current_root();
    let transfer = pool.transfer_instruction(&[nullifier_a, nullifier_b], &[note_c, note_d]);
    assert_ok(&pool.process(&transfer));

    assert_eq!(pool.token_balance(&vault), 150);
    assert_eq!(pool.supply(), 150);
    assert_eq!(pool.next_index(), 4);
    assert_ne!(pool.current_root(), root_before);
    for nullifier in [nullifier_a, nullifier_b] {
        let account = pool.account(&find_nullifier_address(&pool.pool, &nullifier).0);
        assert_eq!(account.owner, ID);
        assert_eq!(
            account.data,
            [NULLIFIER_DISCRIMINATOR; NULLIFIER_ACCOUNT_LEN]
        );
    }

    // Unshield: one of the new notes is spent for 30 tokens.
    let nullifier_c = pool.fresh_element();
    let root = pool.current_root();
    let burn = pool.burn_instruction(&root, &nullifier_c, 30, false, &destination);
    assert_ok(&pool.process(&burn));

    assert_eq!(pool.token_balance(&destination), 30);
    assert_eq!(pool.token_balance(&vault), 120);
    assert_eq!(pool.supply(), 120);
    // A burn creates no note.
    assert_eq!(pool.next_index(), 4);
}

/// A proof made against an earlier root is still good while that root is
/// in the pool's history, so a transaction does not fail just because
/// someone else's landed first.
#[test]
fn a_recent_root_is_still_accepted() {
    let mut pool = TestPool::new();
    let destination = pool.destination;
    let note = pool.fresh_element();
    let mint = pool.mint_instruction(100, &note);
    assert_ok(&pool.process(&mint));
    let old_root = pool.current_root();

    let other_note = pool.fresh_element();
    let other_mint = pool.mint_instruction(1, &other_note);
    assert_ok(&pool.process(&other_mint));
    assert_ne!(pool.current_root(), old_root);

    let nullifier = pool.fresh_element();
    let burn = pool.burn_instruction(&old_root, &nullifier, 100, false, &destination);
    assert_ok(&pool.process(&burn));
    assert_eq!(pool.token_balance(&destination), 100);
}

/// The custodian can burn a note without its owner, by signing.
#[test]
fn forfeiture_is_signed_by_the_custodian() {
    let mut pool = TestPool::new();
    let destination = pool.destination;
    let note = pool.fresh_element();
    let mint = pool.mint_instruction(100, &note);
    assert_ok(&pool.process(&mint));

    let nullifier = pool.fresh_element();
    let root = pool.current_root();
    let burn = pool.burn_instruction(&root, &nullifier, 100, true, &destination);
    assert!(burn.accounts[6].is_signer);
    assert_ok(&pool.process(&burn));
    assert_eq!(pool.token_balance(&destination), 100);
    assert_eq!(pool.supply(), 0);
}
