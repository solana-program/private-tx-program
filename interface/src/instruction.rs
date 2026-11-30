//! The pool's instructions: their tags, and builders for callers.
//!
//! Instruction data is `tag ‖ payload`, with the tag one of
//! [`PoolInstruction`]:
//!
//! | tag | instruction      | what it does                                   |
//! | --- | ---------------- | ---------------------------------------------- |
//! | 0   | `InitializePool` | sets up a pool account over a token vault      |
//! | 1   | `Mint`           | shield: tokens go into the vault, a note is created |
//! | 2   | `Burn`           | unshield or forfeiture: a note is spent, the vault pays out |
//! | 3   | `Transfer`       | two notes are spent and two created; no tokens move |
//!
//! `Mint`, `Burn` and `Transfer` each carry a proof, checked against the
//! public inputs in [`statement`](crate::statement).
//!
//! The builders need an allocator and are behind the `client` feature, which
//! the on-chain program leaves off.

/// The first byte of every instruction's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PoolInstruction {
    InitializePool = 0,
    Mint = 1,
    Burn = 2,
    Transfer = 3,
}

impl PoolInstruction {
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::InitializePool),
            1 => Some(Self::Mint),
            2 => Some(Self::Burn),
            3 => Some(Self::Transfer),
            _ => None,
        }
    }
}

/// Length of each instruction's data, the tag included.
pub mod data_len {
    use crate::statement::{blob, PROOF_SIZE};

    /// `tag ‖ custodian ‖ issuer ‖ mint_key ‖ burn_key ‖ transfer_key ‖ token_mint ‖ audit_pk`.
    pub const INITIALIZE_POOL: usize = 1 + 6 * 32 + 64;
    /// `tag ‖ proof ‖ commitment ‖ value ‖ audit blob ‖ recipient blob`.
    pub const MINT: usize = 1 + PROOF_SIZE + 32 + 8 + blob::audit_len(1) + blob::RECIPIENT_LEN;
    /// `tag ‖ proof ‖ root ‖ nullifier ‖ value ‖ forced`.
    pub const BURN: usize = 1 + PROOF_SIZE + 32 + 32 + 8 + 1;
    /// `tag ‖ proof ‖ root slot ‖ nf_0 ‖ nf_1 ‖ cm_0 ‖ cm_1 ‖ audit blob ‖ recipient blobs`.
    pub const TRANSFER: usize =
        1 + PROOF_SIZE + 1 + 4 * 32 + blob::audit_len(2) + 2 * blob::RECIPIENT_LEN;
}

#[cfg(feature = "client")]
pub use builders::*;

#[cfg(feature = "client")]
mod builders {
    extern crate alloc;

    use {
        super::{data_len, PoolInstruction},
        crate::{
            state::{PoolConfig, NULLIFIER_SEED, POOL_ACCOUNT_LEN, VAULT_SEED},
            statement::{blob, PROOF_SIZE},
            ID, SYSTEM_PROGRAM_ID, VERIFIER_ID,
        },
        alloc::{vec, vec::Vec},
        solana_address::Address,
        solana_instruction::{AccountMeta, Instruction},
    };

    /// The nullifier PDA for `nullifier` in `pool`.
    pub fn find_nullifier_address(pool: &Address, nullifier: &[u8; 32]) -> (Address, u8) {
        Address::find_program_address(&[NULLIFIER_SEED, pool.as_ref(), nullifier], &ID)
    }

    /// The vault authority PDA of `pool`: the owner of its vault token account.
    pub fn find_vault_authority(pool: &Address) -> (Address, u8) {
        Address::find_program_address(&[VAULT_SEED, pool.as_ref()], &ID)
    }

    /// System-program `CreateAccount` for a pool account, followed by
    /// `InitializePool`. Submit both in one transaction; `pool` signs both.
    /// `lamports` is the rent-exempt minimum for [`POOL_ACCOUNT_LEN`] bytes.
    pub fn create_pool(
        payer: &Address,
        pool: &Address,
        lamports: u64,
        config: &PoolConfig,
    ) -> [Instruction; 2] {
        // SystemInstruction::CreateAccount { lamports, space, owner }, bincode.
        let mut data = Vec::with_capacity(4 + 8 + 8 + 32);
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&lamports.to_le_bytes());
        data.extend_from_slice(&(POOL_ACCOUNT_LEN as u64).to_le_bytes());
        data.extend_from_slice(ID.as_ref());
        let create = Instruction {
            program_id: SYSTEM_PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(*pool, true),
            ],
            data,
        };
        [create, initialize_pool(pool, config)]
    }

    /// Data `[0, custodian, issuer, mint_key, burn_key, transfer_key, token_mint,
    /// audit_pk]`. Accounts: pool (s, w), vault, token program.
    pub fn initialize_pool(pool: &Address, config: &PoolConfig) -> Instruction {
        let mut data = Vec::with_capacity(data_len::INITIALIZE_POOL);
        data.push(PoolInstruction::InitializePool as u8);
        for a in [
            &config.custodian,
            &config.issuer,
            &config.mint_key,
            &config.burn_key,
            &config.transfer_key,
            &config.token_mint,
        ] {
            data.extend_from_slice(a.as_ref());
        }
        data.extend_from_slice(&config.audit_pk);
        Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(*pool, true),
                AccountMeta::new_readonly(config.vault, false),
                AccountMeta::new_readonly(config.token_program, false),
            ],
            data,
        }
    }

    /// Data `[1, proof, commitment, value LE, audit blob, recipient blob]`.
    /// Accounts: pool (w), issuer (s), verifier program, mint key, source token
    /// account (w), source owner (s), vault (w), token program.
    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        pool: &Address,
        config: &PoolConfig,
        source: &Address,
        source_owner: &Address,
        proof: &[u8; PROOF_SIZE],
        commitment: &[u8; 32],
        value: u64,
        audit_blob: &[u8; blob::audit_len(1)],
        enc_blob: &[u8; blob::RECIPIENT_LEN],
    ) -> Instruction {
        let mut data = Vec::with_capacity(data_len::MINT);
        data.push(PoolInstruction::Mint as u8);
        data.extend_from_slice(proof);
        data.extend_from_slice(commitment);
        data.extend_from_slice(&value.to_le_bytes());
        data.extend_from_slice(audit_blob);
        data.extend_from_slice(enc_blob);
        Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(*pool, false),
                AccountMeta::new_readonly(config.issuer, true),
                AccountMeta::new_readonly(VERIFIER_ID, false),
                AccountMeta::new_readonly(config.mint_key, false),
                AccountMeta::new(*source, false),
                AccountMeta::new_readonly(*source_owner, true),
                AccountMeta::new(config.vault, false),
                AccountMeta::new_readonly(config.token_program, false),
            ],
            data,
        }
    }

    /// Data `[2, proof, root, nullifier, value LE, forced]`. Accounts: pool (w),
    /// payer (s, w), nullifier PDA (w), system program, verifier program, burn
    /// key, custodian (s iff forced), vault (w), destination token account (w),
    /// vault authority, token program.
    #[allow(clippy::too_many_arguments)]
    pub fn burn(
        pool: &Address,
        config: &PoolConfig,
        payer: &Address,
        proof: &[u8; PROOF_SIZE],
        root: &[u8; 32],
        nullifier: &[u8; 32],
        value: u64,
        forced: bool,
        destination: &Address,
    ) -> Instruction {
        let mut data = Vec::with_capacity(data_len::BURN);
        data.push(PoolInstruction::Burn as u8);
        data.extend_from_slice(proof);
        data.extend_from_slice(root);
        data.extend_from_slice(nullifier);
        data.extend_from_slice(&value.to_le_bytes());
        data.push(forced as u8);
        Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(*pool, false),
                AccountMeta::new(*payer, true),
                AccountMeta::new(find_nullifier_address(pool, nullifier).0, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
                AccountMeta::new_readonly(VERIFIER_ID, false),
                AccountMeta::new_readonly(config.burn_key, false),
                AccountMeta::new_readonly(config.custodian, forced),
                AccountMeta::new(config.vault, false),
                AccountMeta::new(*destination, false),
                AccountMeta::new_readonly(find_vault_authority(pool).0, false),
                AccountMeta::new_readonly(config.token_program, false),
            ],
            data,
        }
    }

    /// Data `[3, proof, root slot, nf_0, nf_1, cm_0, cm_1, audit blob, recipient
    /// blobs]`. `root_slot` is the root's position in the pool's history
    /// ([`Pool::find_root`](crate::state::Pool::find_root)). Accounts: pool (w), payer (s, w), nullifier PDA 0 (w),
    /// nullifier PDA 1 (w), system program, verifier program, transfer key.
    ///
    /// `payer` must also be the transaction's fee payer. With compute-budget
    /// instructions the transfer only just fits a legacy transaction; a
    /// separate fee payer adds a signature and an account and
    /// pushes it past the 1232-byte limit.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer(
        pool: &Address,
        config: &PoolConfig,
        payer: &Address,
        proof: &[u8; PROOF_SIZE],
        root_slot: u8,
        nullifiers: &[[u8; 32]; 2],
        commitments: &[[u8; 32]; 2],
        audit_blob: &[u8; blob::audit_len(2)],
        enc_blobs: &[u8; 2 * blob::RECIPIENT_LEN],
    ) -> Instruction {
        let mut data = Vec::with_capacity(data_len::TRANSFER);
        data.push(PoolInstruction::Transfer as u8);
        data.extend_from_slice(proof);
        data.push(root_slot);
        data.extend_from_slice(&nullifiers[0]);
        data.extend_from_slice(&nullifiers[1]);
        data.extend_from_slice(&commitments[0]);
        data.extend_from_slice(&commitments[1]);
        data.extend_from_slice(audit_blob);
        data.extend_from_slice(enc_blobs);
        Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(*pool, false),
                AccountMeta::new(*payer, true),
                AccountMeta::new(find_nullifier_address(pool, &nullifiers[0]).0, false),
                AccountMeta::new(find_nullifier_address(pool, &nullifiers[1]).0, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
                AccountMeta::new_readonly(VERIFIER_ID, false),
                AccountMeta::new_readonly(config.transfer_key, false),
            ],
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_round_trip_and_reject_unknown() {
        for tag in [
            PoolInstruction::InitializePool,
            PoolInstruction::Mint,
            PoolInstruction::Burn,
            PoolInstruction::Transfer,
        ] {
            assert_eq!(PoolInstruction::from_u8(tag as u8), Some(tag));
        }
        assert_eq!(PoolInstruction::from_u8(4), None);
    }

    #[cfg(feature = "client")]
    mod builders {
        extern crate alloc;

        use {
            super::*,
            crate::{
                state::PoolConfig,
                statement::{blob, PROOF_SIZE},
            },
            alloc::vec,
            solana_address::Address,
            solana_instruction::Instruction,
        };

        fn config() -> PoolConfig {
            let a = |i| Address::new_from_array([i; 32]);
            PoolConfig {
                custodian: a(1),
                issuer: a(2),
                mint_key: a(3),
                burn_key: a(4),
                transfer_key: a(5),
                token_program: a(6),
                token_mint: a(7),
                vault: a(8),
                audit_pk: [0u8; 64],
            }
        }

        /// Instruction data lengths. A transfer names its root by slot,
        /// not by value, to fit one legacy transaction (see
        /// `transfer_fits_a_legacy_transaction`).
        #[test]
        fn data_lengths() {
            assert_eq!(data_len::TRANSFER, 808);
            let pool = Address::new_from_array([9; 32]);
            let c = config();
            let proof = [0u8; PROOF_SIZE];
            let e = [0u8; 32];
            let mint = mint(
                &pool,
                &c,
                &pool,
                &pool,
                &proof,
                &e,
                1,
                &[0; 160],
                &[0; blob::RECIPIENT_LEN],
            );
            let burn = burn(&pool, &c, &pool, &proof, &e, &e, 1, false, &pool);
            let transfer = transfer(
                &pool,
                &c,
                &pool,
                &proof,
                0,
                &[e, e],
                &[e, e],
                &[0; 256],
                &[0; 2 * blob::RECIPIENT_LEN],
            );
            assert_eq!(
                initialize_pool(&pool, &c).data.len(),
                data_len::INITIALIZE_POOL
            );
            assert_eq!((mint.data.len(), mint.accounts.len()), (data_len::MINT, 8));
            assert_eq!((burn.data.len(), burn.accounts.len()), (data_len::BURN, 11));
            assert_eq!(
                (transfer.data.len(), transfer.accounts.len()),
                (data_len::TRANSFER, 7)
            );
        }

        /// Legacy transaction size limit.
        const PACKET_DATA_SIZE: usize = 1232;

        /// Size of a signed legacy transaction carrying `ixs`, paid by `payer`.
        #[allow(clippy::arithmetic_side_effects)]
        fn tx_size(ixs: &[Instruction], payer: &Address) -> usize {
            let message = solana_message::Message::new(ixs, Some(payer));
            let sigs = message.header.num_required_signatures as usize;
            // Signature count (one-byte short_vec below 128), signatures, message.
            1 + 64 * sigs + message.serialize().len()
        }

        /// `SetComputeUnitLimit` and `SetComputeUnitPrice`, which a
        /// transfer needs: its Poseidon calls exceed the default budget.
        fn compute_budget() -> [Instruction; 2] {
            let program_id = Address::from_str_const("ComputeBudget111111111111111111111111111111");
            let mut limit = vec![2u8];
            limit.extend_from_slice(&1_400_000u32.to_le_bytes());
            let mut price = vec![3u8];
            price.extend_from_slice(&1u64.to_le_bytes());
            [limit, price].map(|data| Instruction {
                program_id,
                accounts: vec![],
                data,
            })
        }

        fn sample_transfer(payer: &Address) -> Instruction {
            let pool = Address::new_from_array([9; 32]);
            let e = [0u8; 32];
            transfer(
                &pool,
                &config(),
                payer,
                &[0; PROOF_SIZE],
                0,
                &[e, [1; 32]],
                &[e, e],
                &[0; 256],
                &[0; 2 * blob::RECIPIENT_LEN],
            )
        }

        /// A transfer plus compute-budget instructions fits one legacy
        /// transaction when its `payer` also pays the fee.
        #[test]
        fn transfer_fits_a_legacy_transaction() {
            let payer = Address::new_from_array([10; 32]);
            let [limit, price] = compute_budget();
            let size = tx_size(&[limit, price, sample_transfer(&payer)], &payer);
            assert!(size <= PACKET_DATA_SIZE, "{size} bytes");
        }

        /// A separate fee payer adds a signature and an account
        /// and pushes it over: `payer` must be the fee payer.
        #[test]
        fn transfer_with_a_separate_fee_payer_does_not_fit() {
            let payer = Address::new_from_array([10; 32]);
            let relayer = Address::new_from_array([11; 32]);
            let [limit, price] = compute_budget();
            let size = tx_size(&[limit, price, sample_transfer(&payer)], &relayer);
            assert!(size > PACKET_DATA_SIZE, "{size} bytes");
        }

        /// The custodian signs a burn only when it is forced.
        #[test]
        fn custodian_signs_only_forced_burns() {
            let pool = Address::new_from_array([9; 32]);
            let c = config();
            let e = [0u8; 32];
            for forced in [false, true] {
                let ix = burn(&pool, &c, &pool, &[0; PROOF_SIZE], &e, &e, 1, forced, &pool);
                assert_eq!(ix.accounts[6].pubkey, c.custodian);
                assert_eq!(ix.accounts[6].is_signer, forced);
            }
        }
    }
}
