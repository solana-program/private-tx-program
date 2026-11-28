# Private transaction pool interface

Everything a caller of the pool program needs and the program itself
agrees on: the program IDs, the pool account's layout, the errors, and the
hashes both sides compute.

The crate is `no_std` and has no allocator requirement, so the on-chain
program depends on it directly.
