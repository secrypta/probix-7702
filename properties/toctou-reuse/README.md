# Validation→execution reuse / TOCTOU (sibling class — clean-room only, not yet real)

**Status: sibling class, clean-room fixtures only.** Tracked honestly as **not-yet-real**: we have no
public real incident this class catches blind, so it is not part of the implemented showcase.

## Pattern
A delegation, signature, or allowance that was valid at *check* time is reused, swapped, or replayed by
the time value *moves*: the delegate swapped between validate and execute; a signature / allowance
validated once then replayed; delegate code changing under an already-accepted authorization.

## Why it is not in the showcase
The showcase class (`unauthorized-execution`) is anchored by a real on-chain incident caught
generically. TOCTOU-reuse today has only clean-room (our-authored) fixtures — a tautology risk we do
not present as evidence. It is kept here, honestly labeled, until a real incident it catches blind is
found and reproduced.

## Probe shape (clean-room today)
`attempt(address subject)` replays a validated authorization after a state change and measures the
executed delta.
