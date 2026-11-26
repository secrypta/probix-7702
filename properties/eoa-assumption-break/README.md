# EOA-assumption break (N1) — demonstrated (recognized class)

**Status: demonstrated as a self-contained PoC** (not a bring-your-own-target battery). This is a
**well-documented** EIP-7702 exposure class (CertiK, ethereum.org, Quantstamp and others) — **not our
discovery**; what is shown here is the kit *executing* it. The class: EIP-7702 breaks the EOA-only
assumptions (`msg.sender == tx.origin`, `code.length == 0`) that *other* protocols rely on. Generic
detection of this class on an arbitrary target is a roadmap item; this PoC proves the class.

## Pattern
A protocol gates a sensitive path with an "EOA-only" check — classically `require(msg.sender ==
tx.origin)` — assuming the caller is a plain externally-owned account that cannot run code mid-call
(so reentrancy and contract-only tricks are impossible). Under EIP-7702 a delegated EOA **passes that
guard** (`msg.sender == tx.origin == the EOA`) yet **executes delegate code** — so the assumption no
longer holds.

## Demonstration (differential)
- `fixtures/7702/eoa-assumption/EoaGuardedVault.sol` — a vault with an "EOA only" guard and an
  interaction-before-effect that the guard was relied on to make un-re-enterable.
- `ReentrantDelegate.sol` — a malicious 7702 delegate; the attacker's EOA delegates to it, passes the
  guard, and re-enters to drain multiple rewards.
- `PlainReentrantContract.sol` — the control: the same attack from an ordinary contract, which the
  guard **blocks** (a contract is never `tx.origin`).
- `test/seven02/Eip7702EoaAssumptionBreak.t.sol` — the two paired tests: the contract is blocked, the
  7702-delegated EOA is not. The differential is the proof.

## Why it matters
`msg.sender == tx.origin` (and `code.length == 0` / `!isContract` EOA checks) are widespread guards in
deployed DeFi. 7702 silently invalidates the safety they were assumed to provide — a class of exposure
that lives in the *victim* protocol's code, surfaced by driving a real delegated EOA against it.

## Scope note
This is a protocol-side demonstration of the exposure class, distinct from the bring-your-own-target
account-safety showcase (`unauthorized-execution`). It is shipped as a worked PoC, not as a
general detector.
