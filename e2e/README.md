# End-to-end tests

The pool program, the Groth16 verifier program and SPL Token, all as built
SBF programs, running in [Mollusk](https://github.com/anza-xyz/mollusk).
The proofs come from the [mock prover](../mock).

- [`tests/lifecycle.rs`](./tests/lifecycle.rs): shield, transfer, unshield
  and forfeiture.
- [`tests/rejections.rs`](./tests/rejections.rs): what the pool refuses.
- [`src/lib.rs`](./src/lib.rs): `TestPool`, the harness both use.

```sh
make build-sbf-program
make build-sbf-verifier
make test-e2e
```
