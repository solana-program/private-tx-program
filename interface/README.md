# Private transaction pool interface

Everything a caller of the pool program needs and the program itself
agrees on: the program IDs, the pool account's layout, the errors, and the
hashes both sides compute.

The crate is `no_std` and has no allocator requirement, so the on-chain
program depends on it directly.

## Design choice: three circuits vs one circuits

A common alternative (Zcash's JoinSplit, Tornado Nova) has a single
transfer circuit with a public value in and out: a mint is a transfer with
dummy (zero-value) inputs and a public value in, a burn is one with a dummy
output and a public value out. This pool uses three separate circuits
instead: `Mint`, `Burn` and `Transfer` (see `Circuit` in
[`src/statement.rs`](./src/statement.rs)).

What one circuit would give:

- One verifying key, one trusted setup and one circuit to audit, instead of
  three. The pool would pin one key rather than `mint_key`, `burn_key` and
  `transfer_key`.
- Change and merging for free. `Burn` has no output note, so it spends a
  whole note; a partial unshield needs a `Transfer` to split the note
  first. A unified burn could pay out part and keep the rest as change in
  one instruction, and a mint could add to an existing note.
- One statement builder and one instruction path in the program.

What it would cost:

- Every mint and burn pays for a full transfer. Proving does two Merkle
  paths and two spend authorizations even when they are dummies, and the
  statement grows to carry the public value: `Mint` goes from 3 public
  inputs to at least 8 (`Transfer`'s 7 plus a signed value), and each
  input is a scalar multiplication in the verifier.
- On-chain work for dummies. Unless the circuit flags dummy slots and the
  program skips them, a mint creates two nullifier PDAs (rent paid) and a
  burn appends two commitments, at `DEPTH` Poseidon calls each, filling the
  tree with notes nobody owns.
- Dummy handling is a classic source of soundness bugs: an input whose
  Merkle check is switched off by `value == 0` must be shown to really
  contribute nothing.
- The authorization models differ, and one circuit has to carry the union.
  Mints are approved by the issuer outside the proof; burns bind a
  destination account in their sighash and have the custodian's `forced`
  path; transfers bind both outputs' ciphertexts. Folding `forced` into the
  circuit every transfer goes through puts the forfeiture path in the
  most-used statement, where it must be shown never to apply to a plain
  transfer.
- Little privacy gain. Making mints and burns look like transfers hides
  nothing here: they move tokens into or out of the vault in the same
  transaction, so the amount and the instruction kind are public either
  way.
- Size. A transfer's data is already 808 bytes of the 1232-byte legacy
  transaction limit; a burn carrying dummy output ciphertexts and a
  destination would have far less room.
