//! One module per instruction, plus the checks they share.
//!
//! Instruction data is `tag ‖ payload`, the tag a
//! [`PoolInstruction`].

use {
    pinocchio::{
        cpi::{invoke, invoke_signed, Signer},
        error::ProgramError,
        instruction::{InstructionAccount, InstructionView},
        AccountView, Address, ProgramResult,
    },
    private_tx_pool_interface::{
        error::PoolError,
        hash::FIELD_SIZE,
        instruction::PoolInstruction,
        statement::{MAX_PUBLIC_INPUTS, PROOF_SIZE},
        VERIFIER_ID,
    },
    solana_groth16_verify::Tag,
};

pub mod initialize;
pub mod mint;

// The interface spells the proof size out; it must be the verifier's.
const _: () = assert!(PROOF_SIZE == solana_groth16_verify::constants::PROOF_SIZE);

/// The entrypoint: splits `tag ‖ payload` and dispatches on the tag.
#[inline(never)]
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let (&tag, payload) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match PoolInstruction::from_u8(tag).ok_or(ProgramError::InvalidInstructionData)? {
        PoolInstruction::InitializePool => initialize::process(program_id, accounts, payload),
        PoolInstruction::Mint => mint::process(program_id, accounts, payload),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

#[inline(always)]
pub(crate) fn expect_signer(account: &AccountView) -> Result<(), ProgramError> {
    if !account.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Ok(())
}

#[inline(always)]
pub(crate) fn expect_writable(account: &AccountView) -> Result<(), ProgramError> {
    if !account.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    Ok(())
}

#[inline(always)]
pub(crate) fn expect_owned_by(account: &AccountView, owner: &Address) -> Result<(), ProgramError> {
    if !account.owned_by(owner) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    Ok(())
}

/// The verifier program account must be the Groth16 verifier, and the key
/// account the one the pool pinned for this circuit.
#[inline(always)]
pub(crate) fn expect_verifier(
    verifier: &AccountView,
    key: &AccountView,
    pinned_key: &[u8; 32],
) -> Result<(), ProgramError> {
    if verifier.address() != &VERIFIER_ID {
        return Err(PoolError::WrongVerifierProgram.into());
    }
    if key.address().as_ref() != pinned_key {
        return Err(PoolError::WrongVerifyingKey.into());
    }
    Ok(())
}

/// Calls `Verify` on the Groth16 verifier: `[3, proof, inputs…]` with the
/// key account as the only account. The verifier rejects a wrong count of
/// inputs, non-canonical scalars and invalid proofs, and the CPI error
/// propagates.
pub(crate) fn verify_proof(
    key: &AccountView,
    proof: &[u8],
    public_inputs: &[[u8; FIELD_SIZE]],
) -> ProgramResult {
    if proof.len() != PROOF_SIZE || public_inputs.len() > MAX_PUBLIC_INPUTS {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut data = [0u8; 1 + PROOF_SIZE + MAX_PUBLIC_INPUTS * FIELD_SIZE];
    data[0] = Tag::Verify as u8;
    data[1..1 + PROOF_SIZE].copy_from_slice(proof);
    let (inputs, _) = data[1 + PROOF_SIZE..].as_chunks_mut::<FIELD_SIZE>();
    for (slot, input) in inputs.iter_mut().zip(public_inputs) {
        *slot = *input;
    }
    let end = 1usize
        .saturating_add(PROOF_SIZE)
        .saturating_add(public_inputs.len().saturating_mul(FIELD_SIZE));
    let accounts = [InstructionAccount::readonly(key.address())];
    let instruction = InstructionView {
        program_id: &VERIFIER_ID,
        accounts: &accounts,
        data: &data[..end],
    };
    invoke::<1, _>(&instruction, &[key])
}

/// SPL Token `Transfer` (instruction 3) of `amount` from `source` to
/// `destination`, authorized by `authority`, through `token_program`, which
/// must be the one the pool pinned. `signers` carries the vault authority's
/// seeds when the pool itself is the authority.
pub(crate) fn token_transfer(
    token_program: &AccountView,
    pinned_token_program: &[u8; 32],
    source: &AccountView,
    destination: &AccountView,
    authority: &AccountView,
    amount: u64,
    signers: &[Signer],
) -> ProgramResult {
    if token_program.address().as_ref() != pinned_token_program {
        return Err(PoolError::WrongTokenProgram.into());
    }
    let mut data = [0u8; 9];
    data[0] = 3;
    data[1..].copy_from_slice(&amount.to_le_bytes());
    let accounts = [
        InstructionAccount::writable(source.address()),
        InstructionAccount::writable(destination.address()),
        InstructionAccount::readonly_signer(authority.address()),
    ];
    let instruction = InstructionView {
        program_id: token_program.address(),
        accounts: &accounts,
        data: &data,
    };
    invoke_signed::<3, _>(&instruction, &[source, destination, authority], signers)
}

/// Splits a fixed-size prefix off `payload`.
#[inline(always)]
pub(crate) fn take<const N: usize>(payload: &[u8]) -> Result<(&[u8; N], &[u8]), ProgramError> {
    let (head, rest) = payload
        .split_first_chunk::<N>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    Ok((head, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_and_unknown_tags() {
        for data in [&[][..], &[4], &[255, 0, 0]] {
            assert_eq!(
                process_instruction(&crate::ID, &mut [], data),
                Err(ProgramError::InvalidInstructionData)
            );
        }
    }

    #[test]
    fn take_splits_or_rejects() {
        assert_eq!(take::<2>(&[1, 2, 3]), Ok((&[1, 2], &[3][..])));
        assert_eq!(
            take::<4>(&[1, 2, 3]),
            Err(ProgramError::InvalidInstructionData)
        );
    }
}
