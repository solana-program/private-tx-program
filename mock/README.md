# Mock prover

Verifying keys and proofs for the pool's three circuits that the real
Groth16 verifier program accepts, made without any circuit.

**For tests only.** The secret behind these keys is published in this
crate, so anyone can make a proof of anything against them. A pool created
with these keys has no security at all.

## Why this exists

The real circuits, and the prover that runs them, are a large piece of
cryptography that most work on the pool program does not need. With this
crate a test can drive the whole program, verifier included, by asking for
a proof of whatever public inputs it likes:

```rust
use {
    private_tx_mock_prover::{prove, verifying_key},
    private_tx_pool_interface::statement::Circuit,
};

let key = verifying_key(Circuit::Mint); // register this with the verifier
let proof = prove(Circuit::Mint, &public_inputs)?;
```

The proof passes exactly when the verifier is given the same public
inputs, so the program's own checks (does it rebuild the right inputs, does
it reject a replay, a tampered amount, a stale root) are tested for real.
What is not tested is what a circuit would enforce: that a commitment
really opens to the amount, or that a nullifier really belongs to a note
in the tree.

## How it works

A Groth16 verifying key is derived from a few secret numbers that are
meant to be destroyed after setup. Whoever knows them can produce an
accepting proof for any public inputs, without a witness. Here those
numbers are derived from a fixed public string, so the "prover" is that
shortcut.
