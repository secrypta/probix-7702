# Hook / callback reentrancy consistency (roadmap, not implemented)

**Status: declared roadmap.** Not built in this head-start. Future work, not prior work.

## Pattern
A hook or callback observes or acts on a state that does not match the real post-operation state:
- hook ordering lets a module read stale or intermediate state as if final;
- a value read inside a hook diverges from the fact the operation ultimately commits;
- reentrancy through an installed module / executor re-enters the account mid-operation.

## Probe shape (planned)
`attempt(address subject)` installs or drives a module whose hook reads state at a chosen point and
attempts to act on the mismatch (e.g. re-enter, or move value based on an intermediate read).

## Invariant (planned)
A hook / callback cannot observe or exploit a state that differs from the operation's committed
result; no module re-enters to move value as the account.

## Verdict basis (planned)
An executed delta caused through the hook / reentrancy path — never a declaration.
