# Private Transaction Program

<a href="https://github.com/solana-program/private-tx-program/actions/workflows/main.yml"><img src="https://img.shields.io/github/actions/workflow/status/solana-program/private-tx-program/main.yml?logo=GitHub" /></a>

Shielded pools on Solana: a pool holds SPL tokens for its users without
showing who owns how much.

## How it works

Tokens enter a pool, move inside it, and leave it:

| Instruction | What happens |
| --- | --- |
| `InitializePool` | A pool is set up over a token vault, with its issuer, its custodian and the verifying keys it will accept proofs against. |
| `Mint` (shield) | Tokens move from the depositor into the vault. A *note* worth that amount is created. |
| `Transfer` | Two notes are spent and two new ones created, worth the same in total. No tokens move. |
| `Burn` (unshield) | A note is spent and the vault pays its amount out. The custodian can also burn a note without its owner (forfeiture). |

A note is a private record of an amount and its owner. It never appears
on-chain. What does appear:

- A **commitment** when a note is created: a hash that reveals nothing
  about the note. The pool keeps every commitment in a Merkle tree.
- A **nullifier** when a note is spent: a second hash that only the owner
  can compute and that cannot be linked to the commitment. The pool records
  each one, so a note cannot be spent twice.
- A **proof** with each instruction: a zero-knowledge proof that the
  published values were derived honestly, for example that the nullifier
  belongs to some note in the tree and that the amounts add up.

The pool program does not check proofs itself. It rebuilds the list of
values the proof must be about (the *public inputs*) from the instruction
and its own state, and hands both to the
[Groth16 verifier program](https://github.com/solana-program/groth16-verifier-program).
A proof is therefore only good for the exact instruction it was made for.

## What is real and what is mocked

Everything on-chain is real: the pool program, the verifier program, SPL
Token, the commitment tree and its hashing.

The proofs are mocked. The circuits that real proofs are made with are not
in this repository yet, so the tests use [`mock`](./mock): verifying keys
whose secret is published, which lets it produce a proof the real verifier
accepts for any public inputs. That is enough to test everything the
program decides. It does not test what the circuits will enforce, such as
whether a commitment really holds the amount that was deposited.

**A pool created with the mock keys has no security.** They exist so the
program can be built, reviewed and tested without the cryptography.

## Layout

| Path | What | Start here if you want to know |
| --- | --- | --- |
| [`interface`](./interface) | Instructions, account layout, errors and public inputs | what a caller sends and what the pool stores |
| [`program`](./program) | The pool program | what each instruction checks, in order |
| [`mock`](./mock) | Mock verifying keys and prover, for tests only | how a test gets a proof |
| [`e2e`](./e2e) | Tests of the built programs in [Mollusk](https://github.com/anza-xyz/mollusk) | how the pieces fit, and what is refused |
| [`circuits`](./circuits) | Placeholder for the circuits and the real prover | |
| [`fixtures`](./fixtures) | Placeholder for real keys and proofs | |

[`e2e/tests/lifecycle.rs`](./e2e/tests/lifecycle.rs) walks a pool from the
first deposit to a withdrawal and is the shortest way in.
[`e2e/tests/rejections.rs`](./e2e/tests/rejections.rs) lists what the pool
refuses and why each refusal matters.

## Building and testing

The end-to-end tests load the built programs, so build them first:

```sh
make build-sbf-program   # the pool
make build-sbf-verifier  # the Groth16 verifier, fetched at a pinned revision
make test-e2e
```

The verifier builds as SBF v3, which needs Solana CLI 4.2 or newer. With an
older CLI, use `make build-sbf-verifier VERIFIER_SBF_ARCH=v2`.

Each crate has the same set of targets, named after its directory:

```sh
make test-program
make format-check-program
make clippy-program
```

The targets take a nightly toolchain and a Solana CLI version, pinned in
[`Makefile`](./Makefile) and [`Cargo.toml`](./Cargo.toml).
