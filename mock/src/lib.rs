//! Mock Groth16 keys and proofs for the pool's three circuits.
//!
//! **For tests only.** The proofs made here are accepted by the real
//! Groth16 verifier, but they prove nothing: the keys' trapdoor is public,
//! so [`prove`] can make a proof for any public inputs at all.
//!
//! A Groth16 verifying key hides five kinds of secret scalars: `α`, `β`,
//! `γ`, `δ`, and one `kᵢ` per public input slot (`ICᵢ = [kᵢ]G₁`). The
//! verifier accepts a proof `(A, B, C)` for inputs `x₁..xₙ` when
//!
//! ```text
//! e(A, B) = e([α]G₁, [β]G₂) · e(IC₀ + Σ xᵢ·ICᵢ, [γ]G₂) · e(C, [δ]G₂)
//! ```
//!
//! With the scalars in hand that is one equation in the exponent, and any
//! `a`, `b` solve it: `A = [a]G₁`, `B = [b]G₂` and
//! `C = [(a·b − α·β − γ·(k₀ + Σ xᵢ·kᵢ)) / δ]G₁`. A real setup destroys the
//! scalars so that nobody can do this. Here they are hashes of a fixed
//! string.

// The arithmetic here is on field and curve elements, which cannot overflow.
#![allow(clippy::arithmetic_side_effects)]

use {
    ark_bn254::{Bn254, Fr, G1Affine, G1Projective, G2Affine, G2Projective},
    ark_ec::{CurveGroup, PrimeGroup},
    ark_ff::{BigInteger, Field, PrimeField},
    ark_groth16::{Proof, VerifyingKey},
    private_tx_pool_interface::statement::{Circuit, PROOF_SIZE},
    sha2::{Digest, Sha256},
};

pub use groth16_convert::OnChainKey;

/// Why [`prove`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockProofError {
    /// The circuit takes a different number of public inputs.
    WrongInputCount { expected: usize, got: usize },
    /// The input at this position is not below the field modulus. The
    /// verifier would reject it too.
    NonCanonicalInput(usize),
}

impl core::fmt::Display for MockProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongInputCount { expected, got } => {
                write!(f, "circuit takes {expected} public inputs, got {got}")
            }
            Self::NonCanonicalInput(i) => {
                write!(f, "public input {i} is not below the field modulus")
            }
        }
    }
}

impl std::error::Error for MockProofError {}

/// The secret scalars behind a circuit's mock key. Public on purpose.
struct Trapdoor {
    alpha: Fr,
    beta: Fr,
    gamma: Fr,
    delta: Fr,
    /// `k₀..kₙ`, one more than the circuit has public inputs.
    ic: Vec<Fr>,
}

impl Trapdoor {
    fn of(circuit: Circuit) -> Self {
        let name = match circuit {
            Circuit::Mint => "mint",
            Circuit::Burn => "burn",
            Circuit::Transfer => "transfer",
        };
        let scalar = |label: &str| {
            let s = hash_to_scalar(&[
                b"private-tx mock trapdoor",
                name.as_bytes(),
                label.as_bytes(),
            ]);
            // γ and δ must be invertible, and a zero anywhere would make a
            // degenerate key. A hash is zero with negligible probability.
            assert!(s != Fr::from(0u64));
            s
        };
        Self {
            alpha: scalar("alpha"),
            beta: scalar("beta"),
            gamma: scalar("gamma"),
            delta: scalar("delta"),
            ic: (0..=circuit.num_public_inputs())
                .map(|i| scalar(&format!("ic{i}")))
                .collect(),
        }
    }

    fn key(&self) -> VerifyingKey<Bn254> {
        VerifyingKey {
            alpha_g1: g1(self.alpha),
            beta_g2: g2(self.beta),
            gamma_g2: g2(self.gamma),
            delta_g2: g2(self.delta),
            gamma_abc_g1: self.ic.iter().map(|k| g1(*k)).collect(),
        }
    }
}

/// The mock verifying key of `circuit`, in the verifier program's on-chain
/// format. Register it with the verifier and pin its account in the pool.
pub fn verifying_key(circuit: Circuit) -> OnChainKey {
    groth16_convert::arkworks::key(&arkworks_verifying_key(circuit))
        .expect("a mock key has at most seven public inputs")
}

/// The same key as arkworks sees it.
pub fn arkworks_verifying_key(circuit: Circuit) -> VerifyingKey<Bn254> {
    Trapdoor::of(circuit).key()
}

/// A proof that the verifier accepts for `circuit`'s mock key and exactly
/// these public inputs, in the on-chain format `A ‖ B ‖ C`.
///
/// `public_inputs` are 32-byte big-endian field elements in circuit order,
/// as the functions in
/// [`statement`](private_tx_pool_interface::statement) return them. The
/// same inputs always give the same proof.
pub fn prove(
    circuit: Circuit,
    public_inputs: &[[u8; 32]],
) -> Result<[u8; PROOF_SIZE], MockProofError> {
    let proof = arkworks_prove(circuit, public_inputs)?;
    Ok(groth16_convert::arkworks::proof(&proof).0)
}

/// [`prove`], as an arkworks proof.
pub fn arkworks_prove(
    circuit: Circuit,
    public_inputs: &[[u8; 32]],
) -> Result<Proof<Bn254>, MockProofError> {
    let expected = circuit.num_public_inputs();
    if public_inputs.len() != expected {
        return Err(MockProofError::WrongInputCount {
            expected,
            got: public_inputs.len(),
        });
    }
    let trapdoor = Trapdoor::of(circuit);

    // k₀ + Σ xᵢ·kᵢ: the exponent of the point the verifier pairs with γ.
    let mut inputs_term = trapdoor.ic[0];
    for (i, (bytes, k)) in public_inputs.iter().zip(&trapdoor.ic[1..]).enumerate() {
        let x = Fr::from_be_bytes_mod_order(bytes);
        if x.into_bigint().to_bytes_be() != bytes {
            return Err(MockProofError::NonCanonicalInput(i));
        }
        inputs_term += x * k;
    }

    // Any nonzero a and b work. Deriving them from the inputs keeps the
    // proof a function of the statement, which makes test failures
    // reproducible.
    let flat = public_inputs.concat();
    let a = hash_to_scalar(&[b"private-tx mock proof a", &flat]);
    let b = hash_to_scalar(&[b"private-tx mock proof b", &flat]);
    let delta_inverse = trapdoor
        .delta
        .inverse()
        .expect("delta is nonzero by construction");
    let c = (a * b - trapdoor.alpha * trapdoor.beta - trapdoor.gamma * inputs_term) * delta_inverse;

    Ok(Proof {
        a: g1(a),
        b: g2(b),
        c: g1(c),
    })
}

fn g1(scalar: Fr) -> G1Affine {
    (G1Projective::generator() * scalar).into_affine()
}

fn g2(scalar: Fr) -> G2Affine {
    (G2Projective::generator() * scalar).into_affine()
}

/// SHA-256 of the length-prefixed parts, reduced into the scalar field.
fn hash_to_scalar(parts: &[&[u8]]) -> Fr {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    Fr::from_be_bytes_mod_order(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        ark_groth16::{prepare_verifying_key, Groth16},
    };

    fn inputs(circuit: Circuit) -> Vec<[u8; 32]> {
        (0..circuit.num_public_inputs())
            .map(|i| {
                let mut x = [0u8; 32];
                x[31] = i as u8 + 1;
                x[1] = 0xab;
                x
            })
            .collect()
    }

    fn to_scalars(inputs: &[[u8; 32]]) -> Vec<Fr> {
        inputs
            .iter()
            .map(|x| Fr::from_be_bytes_mod_order(x))
            .collect()
    }

    /// arkworks, an independent Groth16 implementation, accepts the proof
    /// for its inputs and for nothing else.
    #[test]
    fn arkworks_accepts_only_the_proved_inputs() {
        for circuit in Circuit::ALL {
            let key = prepare_verifying_key(&arkworks_verifying_key(circuit));
            let mut x = inputs(circuit);
            let proof = arkworks_prove(circuit, &x).unwrap();
            assert!(Groth16::<Bn254>::verify_proof(&key, &proof, &to_scalars(&x)).unwrap());

            x[0][31] ^= 1;
            assert!(!Groth16::<Bn254>::verify_proof(&key, &proof, &to_scalars(&x)).unwrap());
        }
    }

    /// The verifier program's own library accepts the on-chain bytes.
    #[test]
    fn verifier_library_accepts_the_on_chain_format() {
        for circuit in Circuit::ALL {
            let key = verifying_key(circuit);
            assert_eq!(key.num_public_inputs(), circuit.num_public_inputs());
            key.validate_for_publish().unwrap();
            let vk = solana_groth16_verify::VerifyingKey::from_body(key.body()).unwrap();

            let x = inputs(circuit);
            let bytes = prove(circuit, &x).unwrap();
            let proof = solana_groth16_verify::Proof::from_bytes(&bytes).unwrap();
            solana_groth16_verify::verify(&vk, &proof, &x.concat()).unwrap();

            let mut wrong = x.clone();
            wrong[0][31] ^= 1;
            assert!(solana_groth16_verify::verify(&vk, &proof, &wrong.concat()).is_err());
        }
    }

    /// Each circuit has its own key, so a proof for one is useless for the others.
    #[test]
    fn keys_differ_per_circuit() {
        let mint = verifying_key(Circuit::Mint);
        let burn = verifying_key(Circuit::Burn);
        let transfer = verifying_key(Circuit::Transfer);
        assert_ne!(mint.hash(), burn.hash());
        assert_ne!(burn.hash(), transfer.hash());
    }

    #[test]
    fn proofs_are_deterministic() {
        let x = inputs(Circuit::Burn);
        assert_eq!(prove(Circuit::Burn, &x), prove(Circuit::Burn, &x));
    }

    #[test]
    fn refuses_bad_inputs() {
        let mut x = inputs(Circuit::Mint);
        assert_eq!(
            prove(Circuit::Mint, &x[..2]),
            Err(MockProofError::WrongInputCount {
                expected: 3,
                got: 2
            })
        );
        x[1] = [0xff; 32];
        assert_eq!(
            prove(Circuit::Mint, &x),
            Err(MockProofError::NonCanonicalInput(1))
        );
    }
}
