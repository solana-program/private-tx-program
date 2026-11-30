//! The one hash function of the protocol: Poseidon over the BN254 scalar
//! field, with the circom parameters.
//!
//! On-chain it is the `sol_poseidon` syscall; off-chain the same function
//! computed in software, so both sides of this interface agree. Inputs and
//! outputs are *field elements*: 32-byte big-endian integers below the field
//! modulus. An input at or above the modulus is rejected
//! ([`PoolError::PoseidonFailed`]).
//!
//! Values that are used *as bytes* as well as field elements (a nullifier is
//! a PDA seed, a root is compared byte for byte) must also be checked with
//! [`is_canonical`]: `x` and `x + r` are the same field element but different
//! bytes, so without the check one note would have two nullifier PDAs.
//!
//! Every call is domain-separated: its first input is a constant tag
//! ([`domain`]), so a hash made for one purpose can never be passed off as a
//! hash made for another.

use {
    crate::error::PoolError,
    solana_poseidon::{hashv, Endianness, Parameters},
    solana_program_error::ProgramError,
};

/// Size of a field element in bytes.
pub const FIELD_SIZE: usize = 32;

/// The BN254 scalar field modulus `r`, big-endian.
pub const MODULUS: [u8; FIELD_SIZE] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Whether `x`, read big-endian, is below [`MODULUS`]: the one encoding of
/// its field element.
pub fn is_canonical(x: &[u8; FIELD_SIZE]) -> bool {
    // Arrays compare lexicographically, which for big-endian bytes is
    // numeric order.
    *x < MODULUS
}

/// Errors with [`PoolError::NonCanonicalFieldElement`] unless every one of
/// `xs` is canonical.
pub fn check_canonical(xs: &[&[u8; FIELD_SIZE]]) -> Result<(), ProgramError> {
    if xs.iter().all(|x| is_canonical(x)) {
        Ok(())
    } else {
        Err(PoolError::NonCanonicalFieldElement.into())
    }
}

/// Most inputs one Poseidon call takes, the tag included.
pub const MAX_INPUTS: usize = 12;

/// Domain tags: a short ASCII name as a big-endian field element. The
/// circuits spell the same strings.
pub mod domain {
    /// Commitment tree node: `Poseidon(NODE, left, right)`.
    pub const NODE: [u8; 32] = tag(b"privtx/node");
    /// Burn sighash: `Poseidon(SIGHASH, pool halves, destination halves, nullifier, value)`.
    pub const SIGHASH: [u8; 32] = tag(b"privtx/sighash");
    /// Transfer sighash: `Poseidon(TSIGHASH, pool halves, nf_0, nf_1, cm_0, cm_1, audit_hash, enc_hash)`.
    pub const TSIGHASH: [u8; 32] = tag(b"privtx/tsighash");
    /// Audit statement: `Poseidon(AUDIT, apk, epk, ciphertext elements..., extra...)`.
    pub const AUDIT: [u8; 32] = tag(b"privtx/audit");
    /// Recipient ciphertext binding: `Poseidon(ENCH, 31-byte chunks of the blobs)`.
    pub const ENCH: [u8; 32] = tag(b"privtx/ench");

    /// The name right-aligned in 32 bytes: its big-endian integer.
    #[allow(clippy::arithmetic_side_effects)]
    pub const fn tag<const N: usize>(name: &[u8; N]) -> [u8; 32] {
        assert!(N < 32);
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < N {
            out[32 - N + i] = name[i];
            i += 1;
        }
        out
    }
}

/// Poseidon of 1 to [`MAX_INPUTS`] field elements.
pub fn poseidon(inputs: &[&[u8]]) -> Result<[u8; FIELD_SIZE], ProgramError> {
    hashv(Parameters::Bn254X5, Endianness::BigEndian, inputs)
        .map(|h| h.to_bytes())
        .map_err(|_| PoolError::PoseidonFailed.into())
}

/// `Poseidon(NODE, left, right)`: the commitment tree's node hash.
pub fn hash2(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], ProgramError> {
    poseidon(&[&domain::NODE, left, right])
}

/// A `u64` as a field element.
pub fn u64_to_field(v: u64) -> [u8; FIELD_SIZE] {
    let mut out = [0u8; FIELD_SIZE];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

/// A 32-byte address as two field elements, its 128-bit big-endian halves:
/// an address does not fit one field element.
pub fn address_halves(a: &[u8; 32]) -> [[u8; FIELD_SIZE]; 2] {
    let mut hi = [0u8; FIELD_SIZE];
    let mut lo = [0u8; FIELD_SIZE];
    hi[16..].copy_from_slice(&a[..16]);
    lo[16..].copy_from_slice(&a[16..]);
    [hi, lo]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_is_the_name_right_aligned() {
        let t = domain::tag(b"ab");
        assert_eq!(t[..30], [0u8; 30]);
        assert_eq!(t[30..], *b"ab");
    }

    #[test]
    fn rejects_an_input_above_the_modulus() {
        assert_eq!(
            hash2(&[0xff; 32], &[0; 32]),
            Err(PoolError::PoseidonFailed.into())
        );
    }

    #[test]
    fn address_halves_are_in_order() {
        let mut a = [0u8; 32];
        a[0] = 1;
        a[31] = 2;
        let [hi, lo] = address_halves(&a);
        assert_eq!((hi[16], lo[31]), (1, 2));
        assert_eq!(hi[..16], [0u8; 16]);
    }
}
