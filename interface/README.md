# Private transaction pool interface

Everything a caller of the pool program needs and the program itself
agrees on: the program IDs, the pool account's layout, the errors, and the
hashes both sides compute.

The crate is `no_std` and has no allocator requirement, so the on-chain
program depends on it directly.

## Recent roots and simultaneous transactions

A spend proof shows that its input notes belong to a commitment tree with
a particular root. Producing the proof takes time: other transactions may
append notes before it lands. Requiring the latest root would reject the
proof after those unrelated appends. Instead, the pool accepts any root
still in its ring of recent roots (see [`Pool`](./src/state.rs)).

For example, Alice and Bob prepare transfers at the same time, spending
different notes already included in root `R0`:

| Step | Root used by the proof | Current tree root | Result |
| --- | --- | --- | --- |
| Both prepare their proofs | `R0` | `R0` | Both prove membership in the same tree. |
| Alice's transfer executes first | `R0` | `R1` after her outputs are appended | `R0` stays in history. |
| Bob's transfer executes next | `R0` | `R2` after his outputs are appended | His proof still works while `R0` is retained and his notes are unspent. |

Both transactions request write access to the same pool account, so their
execution is serialized even though their proofs can be prepared
concurrently. Bob's outputs are appended to the latest tree, including
Alice's outputs; his older proof root does not roll the tree back or create
a separate branch.

The proof establishes membership in a retained tree, while nullifier
accounts prevent double spending. If the two transfers spend the same
note, the first successful one records its nullifier and the second is
rejected, even though `R0` is still accepted. An old root does not make a
spent note spendable again.

### How the ring advances

The pool stores `ROOT_HISTORY = 64` roots in fixed slots. Initialization
records the empty tree's root in slot 0 and sets `root_pos` to 1, the next
slot to write. Each successful `Mint` or `Transfer` records its final root
at `root_pos`, then advances that position modulo 64. A transfer appends
two commitments but records only the root after both, consuming one slot.
A `Burn` adds no commitments and does not advance the ring. Once the ring
is full, each new root overwrites the oldest one; existing entries do not
move between slots.

A newly recorded root survives 63 subsequent root insertions; the 64th
overwrites it. This window counts successful `Mint` and `Transfer`
instructions, not seconds, blocks, or transactions. Multiple such
instructions in one transaction each consume a slot. Reading a root does
not extend its lifetime, and choosing an older root leaves less time.

### Selecting a root and handling expiry

Clients need a retained root that includes their input notes, together
with the Merkle paths for that root. A `Burn` carries the full root, which
the program checks against history. A `Transfer` saves transaction space
by carrying its one-byte history slot, obtained with `Pool::find_root`;
the program uses `Pool::root_at` to recover the root for verification.
The proof binds the actual root, not the slot number. If that slot has
been overwritten, it supplies a different public input and the old proof
fails verification.

If a root expires before execution, the client must update its Merkle
paths and generate a new proof against a retained root, provided its notes
are still unspent. Resending the old proof or changing only its root slot
does not refresh it. The ring tolerates unrelated appends during proof
generation and submission; it does not guarantee inclusion before expiry.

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
