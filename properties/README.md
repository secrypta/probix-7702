# Property classes

A **property class** is an abstract failure pattern `probix-7702` checks on a target delegate /
account, independent of any single known bug. This head-start implements **one** class end-to-end
and declares a roadmap for the rest — the roadmap is **deliberately not built yet** (head-start, not
prior work).

## Implemented
- [**unauthorized-execution**](unauthorized-execution/) — can an unauthorized caller move value as
  the account through an ungated execution path (open executor / batch entrypoint / ungated
  value-exit)? Real anchor: the `EERA` mainnet incident, caught generically; real safe delegates stay
  silent. See the class README for the honest third-party-trust limit (QNT / IPOR blind-FN).

## Roadmap (declared, not implemented)
- [hook-reentrancy](hook-reentrancy/) — hook / callback consistency and module reentrancy.
- [batch-atomicity](batch-atomicity/) — atomicity on a reverted or partial batch.
- [session-key](session-key/) — ERC-7579 session-key scope / expiry / escalation.
- one further class under study.
- productization of the generic engine (one-line battery, CI, docs, broader deployed-account fork
  coverage).
- [toctou-reuse](toctou-reuse/) — sibling class (validation→execution reuse); today **clean-room
  fixtures only**, tracked honestly as not-yet-real.

Each spec states the pattern, the adversarial probe shape (a fixture-agnostic
`attempt(address subject)`), the invariant, and the verdict basis (an executed balance / state delta,
never a declaration). An implemented class ships probes, fixtures, and a two-sided corpus; a roadmap
class ships this document only.
