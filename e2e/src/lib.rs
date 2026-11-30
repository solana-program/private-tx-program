//! A pool running in Mollusk, for end-to-end tests.
//!
//! [`TestPool`] loads three SBF programs (the pool, the Groth16 verifier and
//! SPL Token), registers the mock verifying keys with the verifier exactly
//! as a deployment would register real ones, and creates a pool over a
//! token vault. Tests then send it instructions and look at the accounts.
//!
//! The proofs come from the mock prover, so nothing here needs a circuit.
//! In place of real notes, tests use arbitrary field elements for
//! commitments and nullifiers ([`TestPool::fresh_element`]) and filler bytes
//! for ciphertexts: the program cannot tell the difference, because telling
//! the difference is the circuits' job.
//!
//! The programs must be built first:
//!
//! ```sh
//! make build-sbf-program
//! make build-sbf-verifier
//! ```

use {
    mollusk_svm::{
        program::{create_program_account_loader_v3, keyed_account_for_system_program},
        result::{InstructionResult, ProgramResult},
        Mollusk,
    },
    private_tx_mock_prover::{prove, verifying_key},
    private_tx_pool_interface::{
        instruction::{self, find_vault_authority},
        state::{token_account, Pool, PoolConfig, POOL_ACCOUNT_LEN},
        statement::{
            blob, burn_public_inputs, mint_public_inputs, transfer_public_inputs, Circuit,
        },
        ID, SYSTEM_PROGRAM_ID, VERIFIER_ID,
    },
    sha2::{Digest, Sha256},
    solana_account::Account,
    solana_address::Address,
    solana_groth16_verify::{
        instruction::{self as verifier, find_key_address},
        state::staging_account_len,
    },
    solana_instruction::Instruction,
    solana_program_error::ProgramError,
    spl_token_interface::state::{Account as TokenAccount, AccountState, Mint},
    std::{collections::HashMap, path::PathBuf},
};

/// File names of the SBF artifacts under `SBF_OUT_DIR`, without `.so`.
pub const POOL_SO: &str = "private_tx_pool";
pub const VERIFIER_SO: &str = "solana_groth16_program";

/// Tokens the depositor starts with.
pub const DEPOSITOR_BALANCE: u64 = 1_000_000;

/// The verifier program's error for a proof that does not verify.
pub const VERIFIER_PROOF_INVALID: u32 = 6;

/// A pool and everything around it, with the accounts kept between
/// instructions.
pub struct TestPool {
    mollusk: Mollusk,
    accounts: HashMap<Address, Account>,
    counter: u64,
    /// The pool account.
    pub pool: Address,
    /// What the pool was created with: authorities, keys and the vault.
    pub config: PoolConfig,
    /// Pays rent for nullifier accounts.
    pub payer: Address,
    /// Owns [`deposit_account`](Self::deposit_account).
    pub depositor: Address,
    /// A token account holding [`DEPOSITOR_BALANCE`], to shield from.
    pub deposit_account: Address,
    /// An empty token account, to unshield to.
    pub destination: Address,
}

impl Default for TestPool {
    fn default() -> Self {
        Self::new()
    }
}

impl TestPool {
    /// Loads the programs, registers the mock keys and initializes a pool.
    pub fn new() -> Self {
        require_artifact(POOL_SO);
        require_artifact(VERIFIER_SO);
        let mut mollusk = Mollusk::default();
        mollusk.add_program(&ID, POOL_SO);
        mollusk.add_program(&VERIFIER_ID, VERIFIER_SO);
        mollusk_svm_programs_token::token::add_program(&mut mollusk);

        let (system_program, system_account) = keyed_account_for_system_program();
        assert_eq!(system_program, SYSTEM_PROGRAM_ID);
        let (token_program, token_program_account) =
            mollusk_svm_programs_token::token::keyed_account();
        let mut accounts = HashMap::from([
            (system_program, system_account),
            (token_program, token_program_account),
            (ID, create_program_account_loader_v3(&ID)),
            (VERIFIER_ID, create_program_account_loader_v3(&VERIFIER_ID)),
        ]);

        let payer = Address::new_unique();
        let depositor = Address::new_unique();
        let custodian = Address::new_unique();
        let issuer = Address::new_unique();
        for wallet in [payer, depositor, custodian, issuer] {
            accounts.insert(wallet, wallet_account());
        }

        // The asset, the vault that will back the notes, and two ordinary
        // token accounts.
        let pool = Address::new_unique();
        let token_mint = Address::new_unique();
        let vault = Address::new_unique();
        let deposit_account = Address::new_unique();
        let destination = Address::new_unique();
        accounts.insert(
            token_mint,
            mollusk_svm_programs_token::token::create_account_for_mint(Mint {
                supply: DEPOSITOR_BALANCE,
                decimals: 6,
                is_initialized: true,
                ..Mint::default()
            }),
        );
        for (address, owner, amount) in [
            (vault, find_vault_authority(&pool).0, 0),
            (deposit_account, depositor, DEPOSITOR_BALANCE),
            (destination, Address::new_unique(), 0),
        ] {
            accounts.insert(
                address,
                mollusk_svm_programs_token::token::create_account_for_token_account(TokenAccount {
                    mint: token_mint,
                    owner,
                    amount,
                    state: AccountState::Initialized,
                    ..TokenAccount::default()
                }),
            );
        }

        let mut this = Self {
            mollusk,
            accounts,
            counter: 0,
            pool,
            config: PoolConfig {
                custodian,
                issuer,
                // Filled in below, once the keys are registered.
                mint_key: Address::default(),
                burn_key: Address::default(),
                transfer_key: Address::default(),
                token_program,
                token_mint,
                vault,
                audit_pk: [0u8; 64],
            },
            payer,
            depositor,
            deposit_account,
            destination,
        };
        this.config.mint_key = this.register_key(Circuit::Mint);
        this.config.burn_key = this.register_key(Circuit::Burn);
        this.config.transfer_key = this.register_key(Circuit::Transfer);
        let audit_pk = [this.fresh_element(), this.fresh_element()].concat();
        this.config.audit_pk.copy_from_slice(&audit_pk);

        let lamports = this.rent_exempt(POOL_ACCOUNT_LEN);
        for ix in instruction::create_pool(&payer, &pool, lamports, &this.config) {
            assert_ok(&this.process(&ix));
        }
        this
    }

    /// Publishes a circuit's mock verifying key through the verifier
    /// program and returns its key account.
    fn register_key(&mut self, circuit: Circuit) -> Address {
        let key = verifying_key(circuit);
        let n = key.num_public_inputs();
        let authority = self.payer;
        let staging = Address::new_unique();
        let key_account = find_key_address(&VERIFIER_ID, &key.hash()).0;

        let mut instructions = verifier::create_staging(
            &VERIFIER_ID,
            &authority,
            &authority,
            &staging,
            n as u16,
            self.rent_exempt(staging_account_len(n)),
        )
        .to_vec();
        instructions.extend(verifier::write_body(
            &VERIFIER_ID,
            &authority,
            &staging,
            key.body(),
            800,
        ));
        instructions.push(verifier::publish(
            &VERIFIER_ID,
            &authority,
            &authority,
            &staging,
            &key_account,
        ));
        for ix in &instructions {
            assert_ok(&self.process(ix));
        }
        assert_eq!(self.account(&key_account).owner, VERIFIER_ID);
        key_account
    }

    /// Runs one instruction against the current accounts. The accounts are
    /// updated only if it succeeds, as on-chain.
    pub fn process(&mut self, ix: &Instruction) -> InstructionResult {
        let accounts: Vec<(Address, Account)> = ix
            .accounts
            .iter()
            .map(|meta| (meta.pubkey, self.account(&meta.pubkey)))
            .collect();
        let result = self.mollusk.process_instruction(ix, &accounts);
        if result.program_result.is_ok() {
            self.accounts
                .extend(result.resulting_accounts.iter().cloned());
        }
        result
    }

    /// An account as it stands. One nobody has touched is empty and owned
    /// by the system program.
    pub fn account(&self, address: &Address) -> Account {
        self.accounts.get(address).cloned().unwrap_or_default()
    }

    /// Replaces an account, to set up a situation a test needs.
    pub fn set_account(&mut self, address: Address, account: Account) {
        self.accounts.insert(address, account);
    }

    /// The balance of a token account.
    pub fn token_balance(&self, address: &Address) -> u64 {
        let data = self.account(address).data;
        u64::from_le_bytes(data[token_account::AMOUNT_RANGE].try_into().unwrap())
    }

    /// Reads the pool account through the interface's view.
    pub fn pool_state<R>(&self, read: impl FnOnce(&Pool) -> R) -> R {
        let mut data = self.account(&self.pool).data;
        read(&Pool::from_bytes(&mut data).expect("initialized pool"))
    }

    /// The pool's supply: shielded minus unshielded.
    pub fn supply(&self) -> u64 {
        self.pool_state(|p| p.supply())
    }

    /// How many commitments the tree holds.
    pub fn next_index(&self) -> u64 {
        self.pool_state(|p| p.next_index())
    }

    /// The tree's latest root.
    pub fn current_root(&self) -> [u8; 32] {
        self.pool_state(|p| *p.current_root())
    }

    /// The minimum balance for an account of `len` bytes.
    pub fn rent_exempt(&self, len: usize) -> u64 {
        self.mollusk.sysvars.rent.minimum_balance(len)
    }

    /// A field element no earlier call returned: a stand-in for a
    /// commitment, a nullifier or a ciphertext element.
    pub fn fresh_element(&mut self) -> [u8; 32] {
        self.counter = self.counter.checked_add(1).expect("counter");
        let mut element: [u8; 32] = Sha256::new()
            .chain_update(b"private-tx e2e element")
            .chain_update(self.counter.to_be_bytes())
            .finalize()
            .into();
        // Below 2^248, so below the field modulus.
        element[0] = 0;
        element
    }

    /// Filler for an audit blob: field elements, since the program hashes
    /// it element by element.
    fn audit_blob<const N: usize>(&mut self) -> [u8; N] {
        let mut blob = [0u8; N];
        for element in blob.as_chunks_mut::<32>().0 {
            *element = self.fresh_element();
        }
        blob
    }

    /// Filler for recipient blobs: any bytes will do.
    fn recipient_blob<const N: usize>(&mut self) -> [u8; N] {
        let mut blob = [0u8; N];
        for chunk in blob.chunks_mut(32) {
            chunk.copy_from_slice(&self.fresh_element()[..chunk.len()]);
        }
        blob
    }

    /// A `Mint` (shield) of `value` tokens from the depositor into a note
    /// with this commitment, with a proof that verifies.
    pub fn mint_instruction(&mut self, value: u64, commitment: &[u8; 32]) -> Instruction {
        let audit_blob = self.audit_blob::<{ blob::audit_len(1) }>();
        let enc_blob = self.recipient_blob::<{ blob::RECIPIENT_LEN }>();
        let public_inputs = mint_public_inputs(
            &self.config.audit_pk,
            commitment,
            value,
            &audit_blob,
            &enc_blob,
        )
        .expect("mint statement");
        let proof = prove(Circuit::Mint, &public_inputs).expect("mint proof");
        instruction::mint(
            &self.pool,
            &self.config,
            &self.deposit_account,
            &self.depositor,
            &proof,
            commitment,
            value,
            &audit_blob,
            &enc_blob,
        )
    }

    /// A `Burn` of the note with this nullifier for `value` tokens, paid to
    /// `destination`, with a proof that verifies. `forced` makes it a
    /// forfeiture, which the custodian signs.
    pub fn burn_instruction(
        &self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        value: u64,
        forced: bool,
        destination: &Address,
    ) -> Instruction {
        let public_inputs = burn_public_inputs(
            self.pool.as_array(),
            destination.as_array(),
            root,
            nullifier,
            value,
            forced,
        )
        .expect("burn statement");
        let proof = prove(Circuit::Burn, &public_inputs).expect("burn proof");
        instruction::burn(
            &self.pool,
            &self.config,
            &self.payer,
            &proof,
            root,
            nullifier,
            value,
            forced,
            destination,
        )
    }

    /// A `Transfer` spending the notes with these nullifiers into notes
    /// with these commitments, against the pool's current root, with a
    /// proof that verifies.
    pub fn transfer_instruction(
        &mut self,
        nullifiers: &[[u8; 32]; 2],
        commitments: &[[u8; 32]; 2],
    ) -> Instruction {
        let root = self.current_root();
        let root_slot = self
            .pool_state(|p| p.find_root(&root))
            .expect("current root is in the history") as u8;
        let audit_blob = self.audit_blob::<{ blob::audit_len(2) }>();
        let enc_blobs = self.recipient_blob::<{ 2 * blob::RECIPIENT_LEN }>();
        let public_inputs = transfer_public_inputs(
            self.pool.as_array(),
            &self.config.audit_pk,
            &root,
            nullifiers,
            commitments,
            &audit_blob,
            &enc_blobs,
        )
        .expect("transfer statement");
        let proof = prove(Circuit::Transfer, &public_inputs).expect("transfer proof");
        instruction::transfer(
            &self.pool,
            &self.config,
            &self.payer,
            &proof,
            root_slot,
            nullifiers,
            commitments,
            &audit_blob,
            &enc_blobs,
        )
    }
}

/// A funded system account.
fn wallet_account() -> Account {
    Account {
        lamports: 10_000_000_000,
        ..Account::default()
    }
}

/// Fails with what to run when an SBF artifact has not been built.
fn require_artifact(name: &str) {
    let dir = std::env::var_os("SBF_OUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("SBF_OUT_DIR is not set: run the tests with `make test-e2e`"));
    let path = dir.join(format!("{name}.so"));
    assert!(
        path.exists(),
        "{} not found: run `make build-sbf-program` and `make build-sbf-verifier` first",
        path.display()
    );
}

/// Asserts the instruction succeeded.
#[track_caller]
pub fn assert_ok(result: &InstructionResult) {
    assert!(
        result.program_result.is_ok(),
        "expected success, got {:?}",
        result.program_result
    );
}

/// Asserts the instruction failed with exactly this error.
#[track_caller]
pub fn assert_err(result: &InstructionResult, expected: impl Into<ProgramError>) {
    let expected = expected.into();
    match &result.program_result {
        ProgramResult::Failure(e) if *e == expected => {}
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}
