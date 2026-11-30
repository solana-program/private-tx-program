//! What each proof claims: the public inputs of the three circuits.
//!
//! A proof is checked against a list of *public inputs*, the values both
//! the prover and the verifier see. The program never takes that list from
//! the caller. It rebuilds it here from the instruction data, the accounts
//! and the pool's own state, so a proof is only accepted for the exact
//! instruction it was made for: change the amount, the destination or a
//! ciphertext and the list changes, and the proof no longer verifies.
//!
//! Whoever makes a proof builds the same list with the same functions.

use {
    crate::hash::{
        address_halves, check_canonical, domain, poseidon, u64_to_field, FIELD_SIZE, MAX_INPUTS,
    },
    solana_program_error::ProgramError,
};

/// Size of a Groth16 proof as the verifier takes it: `A (64) ‖ B (128) ‖ C (64)`.
pub const PROOF_SIZE: usize = 256;

/// Most public inputs any circuit has ([`Circuit::Transfer`]).
pub const MAX_PUBLIC_INPUTS: usize = 7;

/// The three circuits, one per instruction that takes a proof. A pool pins
/// one verifying key for each when it is created. Why three rather than one
/// transfer circuit is covered in the crate's README.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Circuit {
    /// A new note holds exactly the deposited amount.
    Mint,
    /// A note in the tree is spent for a public amount.
    Burn,
    /// Two notes in the tree are spent and two new ones hold the same total.
    Transfer,
}

impl Circuit {
    pub const ALL: [Self; 3] = [Self::Mint, Self::Burn, Self::Transfer];

    /// How many public inputs the circuit has.
    ///
    /// A public input is one field element the verifier checks the proof
    /// against. Everything else the proof is about (amounts, owner keys,
    /// Merkle paths, randomness) stays in the private witness. The count is
    /// not a count of notes: each spent note adds a nullifier and each new
    /// note a commitment, but the root, the public amount and the hashes
    /// that bind larger data (`audit_hash`, `sighash`) take one each:
    ///
    /// | circuit  | n | inputs                                              |
    /// | -------- | - | --------------------------------------------------- |
    /// | Mint     | 3 | `cm, value, audit_hash`                             |
    /// | Burn     | 5 | `root, nf, value, forced, sighash`                  |
    /// | Transfer | 7 | `root, nf_0, nf_1, cm_0, cm_1, audit_hash, sighash` |
    ///
    /// The circuit's verifying key fixes this count, so the lists the
    /// `*_public_inputs` functions build must be exactly this long. Each
    /// input also costs one scalar multiplication in the verifier, which is
    /// why larger data is hashed into one input rather than passed piece by
    /// piece.
    pub const fn num_public_inputs(self) -> usize {
        match self {
            Self::Mint => 3,
            Self::Burn => 5,
            Self::Transfer => MAX_PUBLIC_INPUTS,
        }
    }
}

/// Sizes of the ciphertexts an instruction carries.
///
/// Every output note travels with two ciphertexts: one only its recipient
/// can open, and one only the custodian's audit key can open. The program
/// does not decrypt either. It hashes them into the public inputs, so the
/// proof covers exactly the bytes that were published.
pub mod blob {
    /// Recipient blob: `compressed ephemeral key (32) ‖ ciphertext (51)`.
    ///
    /// The ciphertext encrypts the note plaintext, laid out as in Zcash:
    ///
    /// | bytes | field       | what it is                                      |
    /// | ----- | ----------- | ----------------------------------------------- |
    /// | 8     | value       | the note's amount, `u64`                        |
    /// | 11    | diversifier | picks which of the recipient's addresses it is  |
    /// | 32    | rseed       | seed of the note's commitment randomness        |
    ///
    /// TODO: explain the diversifier (one spending key, many unlinkable
    /// addresses) once the circuits define the address scheme, or drop
    /// those 11 bytes if the note commitment does not use diversified
    /// addresses.
    pub const RECIPIENT_LEN: usize = 32 + 8 + 11 + 32;
    /// Ciphertext field elements per note in the audit blob.
    pub const AUDIT_ELEMENTS: usize = 3;
    /// Audit blob for `n` notes: `ephemeral key (64) ‖ 3·n elements (32 each)`.
    #[allow(clippy::arithmetic_side_effects)]
    pub const fn audit_len(notes: usize) -> usize {
        64 + 32 * AUDIT_ELEMENTS * notes
    }
    /// Bytes of recipient blobs per field element of `enc_hash`.
    pub const CHUNK: usize = 31;
}

/// `enc_hash` of the recipient blobs: `Poseidon(ENCH, len, chunks...)`,
/// where `len` is the byte length of the concatenated blobs and the chunks
/// are those bytes cut into 31-byte pieces, each left-aligned in its 31
/// bytes, zero-padded on the right, and read as a big-endian integer.
///
/// `len` is what keeps the padding unambiguous: without it `b` and
/// `b ‖ 00` would hash alike whenever they need the same number of
/// chunks. At most 10 chunks (310 bytes), the hash's width less the tag and
/// `len`.
#[allow(clippy::arithmetic_side_effects)]
pub fn enc_hash(blobs: &[u8]) -> Result<[u8; FIELD_SIZE], ProgramError> {
    const MAX_CHUNKS: usize = MAX_INPUTS - 2;
    let n = blobs.len().div_ceil(blob::CHUNK);
    if n > MAX_CHUNKS {
        return Err(ProgramError::InvalidInstructionData);
    }
    let len = u64_to_field(blobs.len() as u64);
    let mut chunks = [[0u8; FIELD_SIZE]; MAX_CHUNKS];
    for (chunk, bytes) in chunks.iter_mut().zip(blobs.chunks(blob::CHUNK)) {
        chunk[1..1 + bytes.len()].copy_from_slice(bytes);
    }
    let mut inputs: [&[u8]; MAX_INPUTS] = [&[]; MAX_INPUTS];
    inputs[0] = &domain::ENCH;
    inputs[1] = &len;
    for (input, chunk) in inputs[2..].iter_mut().zip(&chunks) {
        *input = chunk;
    }
    poseidon(&inputs[..2 + n])
}

/// `audit_hash`: `Poseidon(AUDIT, apk.x, apk.y, epk.x, epk.y, c..., enc_hash)`
/// over the pool's audit key, an audit blob (`epk ‖ c...`, 32-byte
/// elements) and the [`enc_hash`] of the recipient blobs.
///
/// Every circuit binds its ciphertexts the same way: this one hash covers
/// both the audit and the recipient ciphertexts. The blob holds at most 8
/// elements, which leaves the hash at 12 inputs.
#[allow(clippy::arithmetic_side_effects)]
pub fn audit_hash(
    audit_pk: &[u8; 64],
    audit_blob: &[u8],
    enc_hash: &[u8; FIELD_SIZE],
) -> Result<[u8; FIELD_SIZE], ProgramError> {
    if audit_blob.len() < 64 || !audit_blob.len().is_multiple_of(FIELD_SIZE) {
        return Err(ProgramError::InvalidInstructionData);
    }
    let elements = audit_blob.len() / FIELD_SIZE;
    let n = 1 + 2 + elements + 1;
    if n > MAX_INPUTS {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut inputs: [&[u8]; MAX_INPUTS] = [&[]; MAX_INPUTS];
    inputs[0] = &domain::AUDIT;
    inputs[1] = &audit_pk[..32];
    inputs[2] = &audit_pk[32..];
    for (input, element) in inputs[3..].iter_mut().zip(audit_blob.chunks(FIELD_SIZE)) {
        *input = element;
    }
    inputs[n - 1] = enc_hash;
    poseidon(&inputs[..n])
}

/// The burn sighash, which the note's owner signs inside the proof:
///
/// ```text
/// Poseidon(SIGHASH, pool[0:16], pool[16:32], destination[0:16], destination[16:32], nullifier, value)
/// ```
pub fn burn_sighash(
    pool: &[u8; 32],
    destination: &[u8; 32],
    nullifier: &[u8; FIELD_SIZE],
    value: u64,
) -> Result<[u8; FIELD_SIZE], ProgramError> {
    let [p0, p1] = address_halves(pool);
    let [d0, d1] = address_halves(destination);
    let v = u64_to_field(value);
    poseidon(&[&domain::SIGHASH, &p0, &p1, &d0, &d1, nullifier, &v])
}

/// The transfer sighash, which both input notes' owners sign inside the
/// proof: `Poseidon(TSIGHASH, pool halves, nf_0, nf_1, cm_0, cm_1, audit_hash)`.
/// `audit_hash` covers both sets of ciphertexts ([`audit_hash`]).
pub fn transfer_sighash(
    pool: &[u8; 32],
    nullifiers: &[[u8; FIELD_SIZE]; 2],
    commitments: &[[u8; FIELD_SIZE]; 2],
    audit_hash: &[u8; FIELD_SIZE],
) -> Result<[u8; FIELD_SIZE], ProgramError> {
    let [p0, p1] = address_halves(pool);
    poseidon(&[
        &domain::TSIGHASH,
        &p0,
        &p1,
        &nullifiers[0],
        &nullifiers[1],
        &commitments[0],
        &commitments[1],
        audit_hash,
    ])
}

/// Public inputs of [`Circuit::Mint`]: `(commitment, value, audit_hash)`.
///
/// `audit_hash` covers the audit blob, the pool's audit key and the hash of
/// the recipient blob, so both ciphertexts are the ones the proof was made
/// over.
///
/// Unlike burn and transfer, the statement does not name the pool (only its
/// audit key, which pools may share), so a mint proof could be replayed
/// into another pool. That is harmless: a mint needs the issuer's signature
/// and moves the tokens of whoever replays it into the vault, and the proof only
/// says the new note holds exactly what was deposited.
pub fn mint_public_inputs(
    audit_pk: &[u8; 64],
    commitment: &[u8; FIELD_SIZE],
    value: u64,
    audit_blob: &[u8; blob::audit_len(1)],
    enc_blob: &[u8; blob::RECIPIENT_LEN],
) -> Result<[[u8; FIELD_SIZE]; 3], ProgramError> {
    check_canonical(&[commitment])?;
    let enc = enc_hash(enc_blob)?;
    let audit = audit_hash(audit_pk, audit_blob, &enc)?;
    Ok([*commitment, u64_to_field(value), audit])
}

/// Public inputs of [`Circuit::Burn`]:
/// `(root, nullifier, value, forced, sighash)`.
///
/// The sighash names the pool and the destination token account, so the
/// proof is only good for this pool and this destination.
pub fn burn_public_inputs(
    pool: &[u8; 32],
    destination: &[u8; 32],
    root: &[u8; FIELD_SIZE],
    nullifier: &[u8; FIELD_SIZE],
    value: u64,
    forced: bool,
) -> Result<[[u8; FIELD_SIZE]; 5], ProgramError> {
    check_canonical(&[root, nullifier])?;
    let sighash = burn_sighash(pool, destination, nullifier, value)?;
    Ok([
        *root,
        *nullifier,
        u64_to_field(value),
        u64_to_field(forced as u64),
        sighash,
    ])
}

/// Public inputs of [`Circuit::Transfer`]:
/// `(root, nf_0, nf_1, cm_0, cm_1, audit_hash, sighash)`.
///
/// The sighash covers the pool, the nullifiers, the commitments and, through
/// `audit_hash`, both sets of ciphertexts, so nothing in the instruction can
/// change without the proof failing.
pub fn transfer_public_inputs(
    pool: &[u8; 32],
    audit_pk: &[u8; 64],
    root: &[u8; FIELD_SIZE],
    nullifiers: &[[u8; FIELD_SIZE]; 2],
    commitments: &[[u8; FIELD_SIZE]; 2],
    audit_blob: &[u8; blob::audit_len(2)],
    enc_blobs: &[u8; 2 * blob::RECIPIENT_LEN],
) -> Result<[[u8; FIELD_SIZE]; 7], ProgramError> {
    check_canonical(&[
        root,
        &nullifiers[0],
        &nullifiers[1],
        &commitments[0],
        &commitments[1],
    ])?;
    let enc = enc_hash(enc_blobs)?;
    let audit = audit_hash(audit_pk, audit_blob, &enc)?;
    let sighash = transfer_sighash(pool, nullifiers, commitments, &audit)?;
    Ok([
        *root,
        nullifiers[0],
        nullifiers[1],
        commitments[0],
        commitments[1],
        audit,
        sighash,
    ])
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{error::PoolError, hash::MODULUS},
    };

    fn element(i: u8) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[31] = i;
        e
    }

    #[test]
    fn input_counts_match_the_circuits() {
        let pool = [1u8; 32];
        let apk = [0u8; 64];
        let mint =
            mint_public_inputs(&apk, &element(1), 5, &[0; 160], &[0; blob::RECIPIENT_LEN]).unwrap();
        let burn = burn_public_inputs(&pool, &[2; 32], &element(1), &element(2), 5, false).unwrap();
        let transfer = transfer_public_inputs(
            &pool,
            &apk,
            &element(1),
            &[element(2), element(3)],
            &[element(4), element(5)],
            &[0; 256],
            &[0; 2 * blob::RECIPIENT_LEN],
        )
        .unwrap();
        assert_eq!(mint.len(), Circuit::Mint.num_public_inputs());
        assert_eq!(burn.len(), Circuit::Burn.num_public_inputs());
        assert_eq!(transfer.len(), Circuit::Transfer.num_public_inputs());
    }

    /// A burn proof is tied to its pool, destination, nullifier and value.
    #[test]
    fn burn_sighash_binds_every_field() {
        let base = burn_sighash(&[1; 32], &[2; 32], &element(3), 4).unwrap();
        assert_ne!(
            base,
            burn_sighash(&[9; 32], &[2; 32], &element(3), 4).unwrap()
        );
        assert_ne!(
            base,
            burn_sighash(&[1; 32], &[9; 32], &element(3), 4).unwrap()
        );
        assert_ne!(
            base,
            burn_sighash(&[1; 32], &[2; 32], &element(9), 4).unwrap()
        );
        assert_ne!(
            base,
            burn_sighash(&[1; 32], &[2; 32], &element(3), 9).unwrap()
        );
    }

    /// One flipped ciphertext byte changes the mint statement.
    #[test]
    fn mint_statement_covers_both_ciphertexts() {
        let apk = [0u8; 64];
        let audit = [0u8; 160];
        let enc = [0u8; blob::RECIPIENT_LEN];
        let base = mint_public_inputs(&apk, &element(1), 5, &audit, &enc).unwrap();

        let mut audit2 = audit;
        audit2[159] = 1;
        assert_ne!(
            base,
            mint_public_inputs(&apk, &element(1), 5, &audit2, &enc).unwrap()
        );

        let mut enc2 = enc;
        enc2[0] = 1;
        assert_ne!(
            base,
            mint_public_inputs(&apk, &element(1), 5, &audit, &enc2).unwrap()
        );
    }

    #[test]
    fn enc_hash_takes_at_most_ten_chunks() {
        assert!(enc_hash(&[0u8; 10 * blob::CHUNK]).is_ok());
        assert_eq!(
            enc_hash(&[0u8; 10 * blob::CHUNK + 1]),
            Err(ProgramError::InvalidInstructionData)
        );
    }

    /// Trailing zero bytes that fit in the last chunk's padding still
    /// change the hash: the length is hashed in.
    #[test]
    fn enc_hash_binds_the_length() {
        let b = [7u8; 40];
        assert_ne!(enc_hash(&b[..39]).unwrap(), {
            let mut c = [0u8; 40];
            c[..39].copy_from_slice(&b[..39]);
            enc_hash(&c).unwrap()
        });
    }

    #[test]
    fn audit_hash_rejects_ragged_and_oversized_blobs() {
        let apk = [0u8; 64];
        let enc = [0u8; 32];
        assert_eq!(
            audit_hash(&apk, &[0u8; 65], &enc),
            Err(ProgramError::InvalidInstructionData)
        );
        assert_eq!(
            audit_hash(&apk, &[0u8; 32], &enc),
            Err(ProgramError::InvalidInstructionData)
        );
        // 3 fixed inputs + 8 elements + enc_hash is the limit, and the
        // transfer's two-note blob is exactly 8 elements.
        assert_eq!(blob::audit_len(2), 8 * 32);
        assert!(audit_hash(&apk, &[0u8; 8 * 32], &enc).is_ok());
        assert_eq!(
            audit_hash(&apk, &[0u8; 9 * 32], &enc),
            Err(ProgramError::InvalidInstructionData)
        );
    }

    /// `x + r` is the same field element as `x` but other bytes; as a
    /// nullifier it would be a second PDA for the same note.
    #[allow(clippy::arithmetic_side_effects)]
    fn plus_modulus(x: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let s = x[i] as u16 + MODULUS[i] as u16 + carry;
            out[i] = s as u8;
            carry = s >> 8;
        }
        assert_eq!(carry, 0);
        out
    }

    #[test]
    fn statements_reject_non_canonical_elements() {
        let bad = ProgramError::from(PoolError::NonCanonicalFieldElement);
        let pool = [1u8; 32];
        let apk = [0u8; 64];
        let (root, nf, cm) = (element(1), element(2), element(3));
        let big = |x: &[u8; 32]| plus_modulus(x);

        assert_eq!(
            mint_public_inputs(&apk, &big(&cm), 5, &[0; 160], &[0; blob::RECIPIENT_LEN])
                .unwrap_err(),
            bad
        );

        assert!(burn_public_inputs(&pool, &[2; 32], &root, &nf, 5, false).is_ok());
        assert_eq!(
            burn_public_inputs(&pool, &[2; 32], &big(&root), &nf, 5, false).unwrap_err(),
            bad
        );
        assert_eq!(
            burn_public_inputs(&pool, &[2; 32], &root, &big(&nf), 5, false).unwrap_err(),
            bad
        );

        let transfer = |root: [u8; 32], nfs: [[u8; 32]; 2], cms: [[u8; 32]; 2]| {
            transfer_public_inputs(
                &pool,
                &apk,
                &root,
                &nfs,
                &cms,
                &[0; 256],
                &[0; 2 * blob::RECIPIENT_LEN],
            )
        };
        assert!(transfer(root, [nf, nf], [cm, cm]).is_ok());
        assert_eq!(transfer(big(&root), [nf, nf], [cm, cm]).unwrap_err(), bad);
        assert_eq!(transfer(root, [nf, big(&nf)], [cm, cm]).unwrap_err(), bad);
        assert_eq!(transfer(root, [nf, nf], [big(&cm), cm]).unwrap_err(), bad);
    }
}
