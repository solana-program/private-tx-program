//! The pool account: layout, a zero-copy view, and the incremental Merkle
//! tree it carries.
//!
//! ```text
//! [0    ..    1]  discriminator (1 = pool)
//! [1    ..    2]  vault_bump       bump of the vault authority PDA
//! [2    ..    8]  reserved
//! [8    ..   40]  custodian        signs forced burns (forfeiture)
//! [40   ..   72]  issuer           signs mints
//! [72   ..  104]  mint_key         verifier key account of C_mint
//! [104  ..  136]  burn_key         verifier key account of C_burn
//! [136  ..  168]  transfer_key     verifier key account of C_transfer
//! [168  ..  200]  token_program    SPL Token program the vault lives under
//! [200  ..  232]  token_mint       the pool's asset
//! [232  ..  264]  vault            token account holding the backing
//! [264  ..  328]  audit_pk         custodian's audit key (x ‖ y), outputs are encrypted to it
//! [328  ..  336]  supply           u64 LE, minted minus burned
//! [336  ..  344]  next_index       u64 LE, leaves appended so far
//! [344  ..  352]  root_pos         u64 LE, next root-history slot
//! [352  .. 1376]  filled[DEPTH]    rightmost filled node per height
//! [1376 .. 2400]  zeros[DEPTH]     empty subtree per height (zeros[0] = 0)
//! [2400 .. 4448]  roots[ROOT_HISTORY]  ring of recent roots, BE field elements
//! ```
//!
//! The offsets are for a [`DEPTH`] of 32 and a [`ROOT_HISTORY`] of 64. Everything
//! from `filled` on moves with those two; the code derives every offset from
//! them, and a compile-time check fails if this table falls out of date.
//!
//! The vault is an SPL Token account owned by the vault authority PDA
//! `["vault", pool]`, so only this program can move its balance. `supply`
//! equals the vault balance as long as nothing else deposits into it.
//!
//! # The commitment tree
//!
//! The tree has `2^DEPTH` leaves ([`DEPTH`] is 32) but the account stores
//! none of them, only `2 * DEPTH` hashes. That works because leaves are only ever appended, left to right.
//! Appending a leaf changes just the nodes on its path to the root, and
//! each of those is the hash of the path node below it and a sibling. Every
//! sibling on that path is one of two kinds:
//!
//! - to the **left**, a subtree that is already full. Nothing will be added
//!   to it again, so its hash is final: `filled[h]`.
//! - to the **right**, a subtree with nothing in it yet. Its hash depends
//!   only on its height: `zeros[0] = 0`, `zeros[h] = H(zeros[h-1],
//!   zeros[h-1])`, computed once at initialization.
//!
//! ```text
//!                  root
//!             /            \
//!         N(A..D)         N(E,0..)    appending E (index 4 = 0b100):
//!         /    \          /     \       h = 2: sibling on the left, full
//!     N(AB)  N(CD)    N(E,0)   N(0,0)   h = 1: sibling on the right, empty
//!     / \    / \      / \      / \      h = 0: sibling on the right, empty
//!    A   B  C   D    E   0    0   0
//! ```
//!
//! Bit `h` of the leaf index picks the side at height `h` (1: the sibling is
//! `filled[h]`, 0: it is `zeros[h]`), exactly as the circuits define the
//! path, so the roots agree with theirs.
//!
//! `filled[h]` stays correct because every append walks all heights: where
//! its node is a left child it overwrites `filled[h]` with that node, where
//! it is a right child it reads it. While leaves fill a left subtree, each
//! append overwrites `filled[h]` with that subtree's latest hash; the last
//! one writes its final hash, and the next append, the first in the right
//! subtree, reads it. Above, `filled[2]` was last written when `D` went in,
//! as `N(A..D)`.
//!
//! So an append costs `DEPTH` Poseidon calls and the account stays a fixed
//! size. What this gives up:
//!
//! - **No Merkle paths on-chain.** A spender needs the siblings along their
//!   own leaf's path, including leaves appended after it. Clients rebuild
//!   the tree off-chain from the commitments published in `Mint` and
//!   `Transfer` instruction data.
//! - **No updating or removing a leaf**: that would change a subtree
//!   `filled` treats as final. Spending a note never needs it. The note
//!   stays in the tree and its nullifier PDA marks it spent.
//! - **Only the latest root is computed.** Older roots exist only because
//!   [`Pool::append`] records each new one in the `roots` ring, which keeps
//!   the last [`ROOT_HISTORY`].

// Every offset and index below is bounded by the layout constants, and the
// supply counter uses checked arithmetic.
#![allow(clippy::arithmetic_side_effects)]

use {
    crate::{
        error::PoolError,
        hash::{hash2, FIELD_SIZE},
    },
    solana_address::Address,
    solana_program_error::ProgramError,
};

pub const DEPTH: usize = 32;
/// Roots a proof may be made against: the current one and the 63 before it.
/// Every `Mint` and `Transfer` pushes exactly one, so a client has 63 of
/// those instructions between reading the tree and landing its spend.
pub const ROOT_HISTORY: usize = 64;

pub const POOL_DISCRIMINATOR: u8 = 1;
pub const NULLIFIER_DISCRIMINATOR: u8 = 2;

pub const DISCRIMINATOR_OFFSET: usize = 0;
pub const VAULT_BUMP_OFFSET: usize = 1;
pub const CUSTODIAN_OFFSET: usize = 8;
pub const ISSUER_OFFSET: usize = CUSTODIAN_OFFSET + 32;
pub const MINT_KEY_OFFSET: usize = ISSUER_OFFSET + 32;
pub const BURN_KEY_OFFSET: usize = MINT_KEY_OFFSET + 32;
pub const TRANSFER_KEY_OFFSET: usize = BURN_KEY_OFFSET + 32;
pub const TOKEN_PROGRAM_OFFSET: usize = TRANSFER_KEY_OFFSET + 32;
pub const TOKEN_MINT_OFFSET: usize = TOKEN_PROGRAM_OFFSET + 32;
pub const VAULT_OFFSET: usize = TOKEN_MINT_OFFSET + 32;
pub const AUDIT_PK_OFFSET: usize = VAULT_OFFSET + 32;
pub const SUPPLY_OFFSET: usize = AUDIT_PK_OFFSET + 64;
pub const NEXT_INDEX_OFFSET: usize = SUPPLY_OFFSET + 8;
pub const ROOT_POS_OFFSET: usize = NEXT_INDEX_OFFSET + 8;
pub const FILLED_OFFSET: usize = ROOT_POS_OFFSET + 8;
pub const ZEROS_OFFSET: usize = FILLED_OFFSET + DEPTH * FIELD_SIZE;
pub const ROOTS_OFFSET: usize = ZEROS_OFFSET + DEPTH * FIELD_SIZE;
pub const POOL_ACCOUNT_LEN: usize = ROOTS_OFFSET + ROOT_HISTORY * FIELD_SIZE;

// The layout table in the module docs, checked: change `DEPTH` or
// `ROOT_HISTORY` and these fail until the table is updated.
const _: () = {
    assert!(SUPPLY_OFFSET == 328);
    assert!(FILLED_OFFSET == 352);
    assert!(ZEROS_OFFSET == 1376);
    assert!(ROOTS_OFFSET == 2400);
    assert!(POOL_ACCOUNT_LEN == 4448);
};

/// A nullifier account holds its discriminator and nothing else.
pub const NULLIFIER_ACCOUNT_LEN: usize = 1;
/// PDA seeds: `[NULLIFIER_SEED, pool address, nullifier]`.
pub const NULLIFIER_SEED: &[u8] = b"nullifier";
/// Vault authority PDA seeds: `[VAULT_SEED, pool address]`.
pub const VAULT_SEED: &[u8] = b"vault";
/// The only token program a pool may be created over for now.
///
/// TODO(next phase): support Token-2022, which is what the pool is meant to
/// interoperate with. Planned shape: the pool PDA is the mint authority of
/// the institution's own Token-2022 mint, shield burns public tokens and
/// unshield mints them, so there is no vault and transfer-fee /
/// transfer-hook extensions never apply. Until then it is refused: with a
/// vault, those extensions would make it receive less than the note
/// minted, breaking `supply == vault balance`.
pub const TOKEN_PROGRAM_ID: Address =
    Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");

/// SPL Token account layout, the parts read here.
pub mod token_account {
    pub const MINT_RANGE: core::ops::Range<usize> = 0..32;
    pub const OWNER_RANGE: core::ops::Range<usize> = 32..64;
    pub const AMOUNT_RANGE: core::ops::Range<usize> = 64..72;
    pub const STATE_OFFSET: usize = 108;
    pub const STATE_INITIALIZED: u8 = 1;
    /// The classic layout; Token-2022 accounts are at least this long.
    pub const LEN: usize = 165;
}

/// What a pool is created with and keeps for its lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    /// Signs forced burns (forfeiture).
    pub custodian: Address,
    /// Signs mints.
    pub issuer: Address,
    /// The verifier's key account for the mint circuit.
    pub mint_key: Address,
    /// The verifier's key account for the burn circuit.
    pub burn_key: Address,
    /// The verifier's key account for the transfer circuit.
    pub transfer_key: Address,
    /// The token program the vault lives under.
    pub token_program: Address,
    /// The pool's asset.
    pub token_mint: Address,
    /// The token account holding the backing.
    pub vault: Address,
    /// The custodian's audit key, `x ‖ y`. Output notes are encrypted to it.
    pub audit_pk: [u8; 64],
}

/// Mutable view over a pool account's data.
///
/// A pool is an account. It holds:
///
/// - its configuration, fixed at creation ([`PoolConfig`]): who signs
///   mints and forced burns, the three verifying keys, the token mint and
///   vault, and the audit key;
/// - the `supply` counter, minted minus burned;
/// - the commitment tree's frontier: `filled` and `zeros`, enough to append
///   the next leaf and compute the new root ([`Pool::append`]);
/// - the last [`ROOT_HISTORY`] roots, a ring a proof may name any root from
///   ([`Pool::knows_root`], [`Pool::find_root`]).
///
/// What it does not hold:
///
/// - the tree's leaves. Commitments are published in `Mint` and `Transfer`
///   instruction data; clients rebuild the tree from them off-chain to get
///   their Merkle paths.
/// - the nullifiers. Each spent note's nullifier is its own PDA,
///   `[NULLIFIER_SEED, pool, nullifier]`, created by the program; the
///   account existing is what marks the note spent.
/// - the tokens. They sit in the vault, an SPL Token account owned by the
///   PDA `[VAULT_SEED, pool]`.
///
/// The view reads and writes fields at fixed offsets in the borrowed bytes,
/// without deserializing them, so the program works on the account in place.
pub struct Pool<'a> {
    data: &'a mut [u8],
}

impl<'a> Pool<'a> {
    /// Wraps initialized pool data, checking length and discriminator.
    pub fn from_bytes(data: &'a mut [u8]) -> Result<Self, ProgramError> {
        if data.len() != POOL_ACCOUNT_LEN || data[DISCRIMINATOR_OFFSET] != POOL_DISCRIMINATOR {
            return Err(PoolError::InvalidPoolAccount.into());
        }
        Ok(Self { data })
    }

    /// Initializes zeroed pool data: authorities, keys, the empty tree and
    /// its root as the first history entry. Costs `DEPTH` Poseidon calls.
    pub fn initialize(
        data: &'a mut [u8],
        config: &PoolConfig,
        vault_bump: u8,
    ) -> Result<Self, ProgramError> {
        if data.len() != POOL_ACCOUNT_LEN {
            return Err(PoolError::InvalidPoolAccount.into());
        }
        if data[DISCRIMINATOR_OFFSET] != 0 {
            return Err(PoolError::AlreadyInitialized.into());
        }
        data[DISCRIMINATOR_OFFSET] = POOL_DISCRIMINATOR;
        data[VAULT_BUMP_OFFSET] = vault_bump;
        for (offset, a) in [
            (CUSTODIAN_OFFSET, &config.custodian),
            (ISSUER_OFFSET, &config.issuer),
            (MINT_KEY_OFFSET, &config.mint_key),
            (BURN_KEY_OFFSET, &config.burn_key),
            (TRANSFER_KEY_OFFSET, &config.transfer_key),
            (TOKEN_PROGRAM_OFFSET, &config.token_program),
            (TOKEN_MINT_OFFSET, &config.token_mint),
            (VAULT_OFFSET, &config.vault),
        ] {
            data[offset..offset + 32].copy_from_slice(a.as_ref());
        }
        data[AUDIT_PK_OFFSET..AUDIT_PK_OFFSET + 64].copy_from_slice(&config.audit_pk);

        let mut pool = Self { data };
        // zeros[0] is the empty leaf, 0, already there. Each height hashes the
        // one below with itself; the last one is the empty tree's root.
        let mut z = [0u8; FIELD_SIZE];
        for h in 1..DEPTH {
            z = hash2(&z, &z)?;
            pool.field_mut(ZEROS_OFFSET, h).copy_from_slice(&z);
        }
        let empty_root = hash2(&z, &z)?;
        pool.push_root(&empty_root);
        Ok(pool)
    }

    pub fn custodian(&self) -> &[u8; 32] {
        self.addr(CUSTODIAN_OFFSET)
    }
    pub fn issuer(&self) -> &[u8; 32] {
        self.addr(ISSUER_OFFSET)
    }
    pub fn mint_key(&self) -> &[u8; 32] {
        self.addr(MINT_KEY_OFFSET)
    }
    pub fn burn_key(&self) -> &[u8; 32] {
        self.addr(BURN_KEY_OFFSET)
    }
    pub fn transfer_key(&self) -> &[u8; 32] {
        self.addr(TRANSFER_KEY_OFFSET)
    }
    pub fn token_program(&self) -> &[u8; 32] {
        self.addr(TOKEN_PROGRAM_OFFSET)
    }
    /// The custodian's audit key, `x ‖ y`.
    pub fn audit_pk(&self) -> &[u8; 64] {
        self.data[AUDIT_PK_OFFSET..AUDIT_PK_OFFSET + 64]
            .try_into()
            .unwrap()
    }
    pub fn token_mint(&self) -> &[u8; 32] {
        self.addr(TOKEN_MINT_OFFSET)
    }
    pub fn vault(&self) -> &[u8; 32] {
        self.addr(VAULT_OFFSET)
    }
    pub fn vault_bump(&self) -> u8 {
        self.data[VAULT_BUMP_OFFSET]
    }
    pub fn supply(&self) -> u64 {
        self.u64_at(SUPPLY_OFFSET)
    }
    pub fn next_index(&self) -> u64 {
        self.u64_at(NEXT_INDEX_OFFSET)
    }
    pub fn root_pos(&self) -> u64 {
        self.u64_at(ROOT_POS_OFFSET)
    }

    /// The most recently pushed root.
    pub fn current_root(&self) -> &[u8; 32] {
        let last = (self.root_pos() as usize + ROOT_HISTORY - 1) % ROOT_HISTORY;
        self.field(ROOTS_OFFSET, last)
    }

    /// The root in history slot `slot`, if the slot is in range and filled.
    pub fn root_at(&self, slot: usize) -> Option<[u8; 32]> {
        if slot >= ROOT_HISTORY {
            return None;
        }
        let r = *self.field(ROOTS_OFFSET, slot);
        (r != [0u8; 32]).then_some(r)
    }

    /// The history slot holding `root`, if any.
    pub fn find_root(&self, root: &[u8; 32]) -> Option<usize> {
        (0..ROOT_HISTORY).find(|&i| self.root_at(i) == Some(*root))
    }

    /// Whether `root` is one of the last `ROOT_HISTORY` roots.
    pub fn knows_root(&self, root: &[u8; 32]) -> bool {
        // Unused slots are zero, and zero is not a root of this tree (the
        // empty root is a Poseidon output), so one comparison serves.
        if root.iter().all(|b| *b == 0) {
            return false;
        }
        (0..ROOT_HISTORY).any(|i| self.field(ROOTS_OFFSET, i) == root)
    }

    pub fn add_supply(&mut self, value: u64) -> Result<(), ProgramError> {
        let s = self
            .supply()
            .checked_add(value)
            .ok_or(PoolError::SupplyOutOfRange)?;
        self.set_u64(SUPPLY_OFFSET, s);
        Ok(())
    }

    pub fn sub_supply(&mut self, value: u64) -> Result<(), ProgramError> {
        let s = self
            .supply()
            .checked_sub(value)
            .ok_or(PoolError::SupplyOutOfRange)?;
        self.set_u64(SUPPLY_OFFSET, s);
        Ok(())
    }

    /// Appends `leaves` in order and pushes one root, the root after the
    /// last of them: an instruction takes one history slot however many
    /// notes it creates, since no proof is ever made against the tree as it
    /// stood between two leaves of one instruction. Costs `DEPTH` Poseidon
    /// calls per leaf.
    pub fn append(&mut self, leaves: &[[u8; 32]]) -> Result<(), ProgramError> {
        let mut root = None;
        for leaf in leaves {
            root = Some(self.insert(leaf)?);
        }
        if let Some(root) = root {
            self.push_root(&root);
        }
        Ok(())
    }

    /// Inserts one leaf and returns the new root, without recording it.
    fn insert(&mut self, leaf: &[u8; 32]) -> Result<[u8; 32], ProgramError> {
        let index = self.next_index();
        if index >= 1u64 << DEPTH {
            return Err(PoolError::TreeFull.into());
        }
        let mut cur = *leaf;
        let mut i = index;
        for h in 0..DEPTH {
            if i & 1 == 0 {
                self.field_mut(FILLED_OFFSET, h).copy_from_slice(&cur);
                let zero = *self.field(ZEROS_OFFSET, h);
                cur = hash2(&cur, &zero)?;
            } else {
                let left = *self.field(FILLED_OFFSET, h);
                cur = hash2(&left, &cur)?;
            }
            i >>= 1;
        }
        self.set_u64(NEXT_INDEX_OFFSET, index + 1);
        Ok(cur)
    }

    fn push_root(&mut self, root: &[u8; 32]) {
        let pos = self.root_pos() as usize % ROOT_HISTORY;
        self.field_mut(ROOTS_OFFSET, pos).copy_from_slice(root);
        self.set_u64(ROOT_POS_OFFSET, ((pos + 1) % ROOT_HISTORY) as u64);
    }

    fn addr(&self, offset: usize) -> &[u8; 32] {
        self.data[offset..offset + 32].try_into().unwrap()
    }

    fn field(&self, base: usize, i: usize) -> &[u8; 32] {
        let o = base + i * FIELD_SIZE;
        self.data[o..o + FIELD_SIZE].try_into().unwrap()
    }

    fn field_mut(&mut self, base: usize, i: usize) -> &mut [u8; 32] {
        let o = base + i * FIELD_SIZE;
        (&mut self.data[o..o + FIELD_SIZE]).try_into().unwrap()
    }

    fn u64_at(&self, offset: usize) -> u64 {
        u64::from_le_bytes(self.data[offset..offset + 8].try_into().unwrap())
    }

    fn set_u64(&mut self, offset: usize, v: u64) {
        self.data[offset..offset + 8].copy_from_slice(&v.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_pool(data: &mut [u8]) -> Pool<'_> {
        let a = Address::new_from_array([7u8; 32]);
        let config = PoolConfig {
            custodian: a,
            issuer: a,
            mint_key: a,
            burn_key: a,
            transfer_key: a,
            token_program: a,
            token_mint: a,
            vault: a,
            audit_pk: [0u8; 64],
        };
        Pool::initialize(data, &config, 255).unwrap()
    }

    fn leaf(i: u8) -> [u8; 32] {
        let mut l = [0u8; 32];
        l[31] = i;
        l
    }

    /// Two leaves in one `append` take one history slot, and the root they
    /// leave is the one two single appends reach.
    #[test]
    fn append_pushes_one_root_per_call() {
        let mut together = [0u8; POOL_ACCOUNT_LEN];
        let mut p = new_pool(&mut together);
        assert_eq!(p.root_pos(), 1);
        p.append(&[leaf(1), leaf(2)]).unwrap();
        assert_eq!(p.root_pos(), 2);
        assert_eq!(p.next_index(), 2);
        assert_eq!(p.root_at(2), None);
        let root = *p.current_root();

        let mut apart = [0u8; POOL_ACCOUNT_LEN];
        let mut q = new_pool(&mut apart);
        q.append(&[leaf(1)]).unwrap();
        let between = *q.current_root();
        q.append(&[leaf(2)]).unwrap();
        assert_eq!(q.root_pos(), 3);
        assert_eq!(*q.current_root(), root);

        // The root between the two leaves was never recorded.
        assert!(q.knows_root(&between));
        assert!(!p.knows_root(&between));
    }

    /// A root stays provable for `ROOT_HISTORY - 1` later appends.
    #[test]
    fn root_goes_stale_after_the_ring_wraps() {
        let mut data = [0u8; POOL_ACCOUNT_LEN];
        let mut p = new_pool(&mut data);
        p.append(&[leaf(1), leaf(2)]).unwrap();
        let root = *p.current_root();
        for i in 0..ROOT_HISTORY - 1 {
            assert!(p.knows_root(&root));
            p.append(&[leaf(3 + i as u8), leaf(3 + i as u8)]).unwrap();
        }
        assert!(p.knows_root(&root));
        p.append(&[leaf(3)]).unwrap();
        assert!(!p.knows_root(&root));
    }
}
