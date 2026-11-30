# Private transaction pool program

The on-chain program: one shielded pool per pool account, over one SPL
Token mint.

Each instruction has its own module under [`src/processor`](./src/processor),
and its module documentation lists the accounts, the data and every check
in order. The formats themselves are in [`interface`](../interface).

Proofs are verified by the Groth16 verifier program, which this program
calls with the verifying-key account the pool pinned when it was created.

```sh
make build-sbf-program
make test-program
```
