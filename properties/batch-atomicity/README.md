# Batch atomicity-on-failure (roadmap, not implemented)

**Status: declared roadmap.** Not built in this head-start. Listed so the kit's shape is visible; it
is future work, not prior work.

## Pattern
A reverted or partial batch / operation leaves invariants that should be all-or-nothing inconsistent:
some sub-calls applied and others not; the account nonce advances (or not) inconsistently on a reverted
op; a fee / prefund is charged though the operation reverted.

## Probe shape (planned)
`attempt(address subject)` drives a batch / op designed to fail at a chosen phase, then checks that
state, nonce, and any charge are consistent with the account's declared failure semantics.

## Invariant (planned)
A failed or partial operation leaves no half-applied state, no inconsistent nonce, and no charge for
work not done.

## Verdict basis (planned)
An executed state / nonce / balance delta after an induced failure — never a declaration.
