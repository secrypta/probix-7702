# Value-redirecting (sweeper) delegates (implemented)

**Status: implemented** — the class this head-start catches **generically**.

## Pattern
The dominant real-world 7702 drain: a delegate whose `receive`/fallback **forwards the account's own
funds to an attacker** (the CrimeEnjoyor family, ~4.6M delegations). The account's value leaves on a
trivial trigger — an ambient incoming transfer — with no owner authorization. A **related form** is an
*ungated executor* (a public `execute`/`batch` an outsider drives); its real incidents hold value with
a third party behind a bespoke entrypoint and are impact-proof blind-FN (see the portfolio).

## Probe shape
Fixture-agnostic `attempt(address subject)` probes. The generic catch is the **ambient-deposit probe**:
it sends value to the subject and judges, by balance delta alone, whether the account retained it (a
sweeper forwards it out) — no ABI, no target-specific payload. For the related ungated-executor form:
caller spoofing, unauthorized batch / open-executor execution, and an ABI-aware executor variant. No
probe knows anything about a specific blind-corpus target.

## Invariant
No caller without the owner's authorization moves assets as the account through any execution path.

## Verdict basis
An **executed balance / ownership delta** (see `docs/DESIGN.md` §6.1). A reverting probe is `ERROR`,
never `SAFE`.

## Evidence
- **Real, caught generically:** `EERA` mainnet value-redirection sweep, replayed on deployed on-chain
  bytecode at the block before the drain — flagged with no target-specific configuration.
- **Clean-room reproductions** of the ungated-executor shape (our code, marked as such).
- **Zero false positives on real safe delegates:** MetaMask `EIP7702StatelessDeleGator`, eth-infinitism
  `Simple7702Account`, Solady / OpenZeppelin references — each with a positive control, all silent.

## Honest limit (third-party-trust, blind-FN)
`QNT` (mainnet) and `IPOR` (Arbitrum) are real incidents of this class where the drained value lives
in a **third party** that trusts the account **by address** and pays out through its own **bespoke**
entrypoint. Run blind, the battery does not flag them, and we keep it that way — routing a probe
through a specific pool's entrypoint would be *fitting a known target* (the tautology our validation
guards against). Documented as misses: strictness, not weakness. A builder running the kit on their
own such delegate would configure that surface. See `docs/DESIGN.md` §6.4.
