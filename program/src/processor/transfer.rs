//! `Transfer`: an in-pool shielded transfer, two notes in, two out.
//!
//! Accounts: `[pool (w), payer (s, w), nullifier PDA 0 (w), nullifier PDA 1
//! (w), system program, verifier program, transfer key]`.
//! Data: `proof (256) ‖ root slot (1) ‖ nf_0 (32) ‖ nf_1 (32) ‖ cm_0 (32) ‖ cm_1 (32)
//! ‖ audit blob (256) ‖ recipient blobs (2 × 83)`.
//!
//! The root is named by its slot in the pool's root history rather than
//! spelled out: the proof binds the root itself, and the 31 bytes saved
//! are what keep a `Transfer` with its compute-budget instruction inside
//! one legacy transaction (1,217 of 1,232 bytes).
//!
//! The proof is the transfer circuit's, with the public inputs
//! [`transfer_public_inputs`] rebuilds: `(root, nf_0, nf_1, cm_0, cm_1,
//! audit_hash, sighash)`. `audit_hash` comes from the audit blob and the
//! pool's audit key, and the sighash, which both input owners signed inside
//! the proof, covers the pool, the nullifiers, the commitments and the
//! hashes of both sets of ciphertexts.
//! So the whole instruction is covered: nothing in it can change without
//! the proof failing. The root must be in the history; the two nullifiers
//! must differ and their PDAs are created; the two commitments are
//! appended, pushing one root. No tokens move and the supply is unchanged:
//! value only changes hands inside the pool.

use {
    super::{
        expect_owned_by, expect_signer, expect_verifier, expect_writable, record_nullifier, take,
        verify_proof,
    },
    pinocchio::{error::ProgramError, AccountView, Address, ProgramResult},
    private_tx_pool_interface::{
        error::PoolError,
        state::Pool,
        statement::{blob, transfer_public_inputs, PROOF_SIZE},
        SYSTEM_PROGRAM_ID,
    },
};

pub fn process(
    program_id: &Address,
    accounts: &mut [AccountView],
    payload: &[u8],
) -> ProgramResult {
    let [pool, payer, nullifier_account_0, nullifier_account_1, system_program, verifier, key] =
        accounts
    else {
        return Err(ProgramError::InvalidArgument);
    };
    expect_owned_by(pool, program_id)?;
    expect_writable(pool)?;
    expect_signer(payer)?;
    expect_writable(payer)?;
    expect_writable(nullifier_account_0)?;
    expect_writable(nullifier_account_1)?;
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    let (proof, rest) = take::<PROOF_SIZE>(payload)?;
    let (root_slot, rest) = take::<1>(rest)?;
    let (nf0, rest) = take::<32>(rest)?;
    let (nf1, rest) = take::<32>(rest)?;
    let (cm0, rest) = take::<32>(rest)?;
    let (cm1, rest) = take::<32>(rest)?;
    let (audit_blob, rest) = take::<{ blob::audit_len(2) }>(rest)?;
    let (enc_blobs, rest) = take::<{ 2 * blob::RECIPIENT_LEN }>(rest)?;
    if !rest.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    if nf0 == nf1 {
        return Err(PoolError::DuplicateNullifier.into());
    }

    let pool_address = *pool.address();
    let public_inputs = {
        let mut data = pool.try_borrow_mut()?;
        let p = Pool::from_bytes(&mut data)?;
        expect_verifier(verifier, key, p.transfer_key())?;
        let root = p
            .root_at(root_slot[0] as usize)
            .ok_or(PoolError::UnknownRoot)?;
        transfer_public_inputs(
            pool_address.as_array(),
            p.audit_pk(),
            &root,
            &[*nf0, *nf1],
            &[*cm0, *cm1],
            audit_blob,
            enc_blobs,
        )?
    };

    verify_proof(key, proof, &public_inputs)?;

    record_nullifier(program_id, pool, payer, nullifier_account_0, nf0)?;
    record_nullifier(program_id, pool, payer, nullifier_account_1, nf1)?;

    let mut data = pool.try_borrow_mut()?;
    let mut p = Pool::from_bytes(&mut data)?;
    p.append(&[*cm0, *cm1])
}
