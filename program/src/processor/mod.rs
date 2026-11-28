//! One module per instruction, plus the checks they share.
//!
//! Instruction data is `tag ‖ payload`, the tag a
//! [`PoolInstruction`].

use {
    pinocchio::{error::ProgramError, AccountView, Address, ProgramResult},
    private_tx_pool_interface::instruction::PoolInstruction,
};

pub mod initialize;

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
