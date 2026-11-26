# probix-7702 - design

> **Status: early proof-of-concept (head-start).** Marks, per section, what runs **today** and what
> is **roadmap**. Stated plainly:
> - One property class runs end-to-end and is caught **generically** — **value-redirecting (sweeper)
>   delegates** (the account's own funds forwarded out; CrimeEnjoyor family). A related ungated-executor
>   form is covered but its real incidents are impact-proof blind-FN (section 6.4).
> - The kit **executes** real delegation: installs a delegate on a forked EOA (type-4 `SET_CODE`) and
>   drives adversarial transactions. Verdicts come from **executed balance deltas**, not from reading
>   source.
> - The labeled corpus is a **self-consistency check of the method**, not accuracy on unseen code. We
>   describe the mechanism; we do **not** publish precision / recall or accuracy figures.
> - Bring-your-own-target: a builder points the kit at their own delegate and configures their own
>   execution surface. The anti-fitting rule applies to our *blind corpus*, not to a builder's use.

## 1. Problem
Static analysis of a smart wallet reasons about the *declared* policy surface of its code: what
standing authority the code can grant, keep, or fail to guard. It deliberately puts two layers out of
scope:
- **off-chain flow** - the signed authorization, the sponsor / relay, what the user approved;
- **runtime reachability** - whether a guard actually holds under a given state, call order, or
  cross-function path.

The most expensive EIP-7702 / AA incidents live in those two layers. They call for a tool that
**executes** the scenario, not one that only reads the code.

## 2. The implemented class: value-redirecting (sweeper) delegates
> *Does the account keep its own value — or does the delegate send it away?*

The dominant real-world EIP-7702 drain is a **value-redirecting (sweeper) delegate**: the EOA is
delegated to malicious code whose `receive`/fallback forwards any funds the account holds or receives
to an attacker (the CrimeEnjoyor family — the most common 7702 delegation on mainnet, ~4.6M). The kit
catches it **generically, with no ABI and no fitting**: a fixture-agnostic probe deposits value into
the subject and judges, by balance delta alone, whether the account retained it.

A **related form** is an *ungated executor* (a public `execute`/`batch` an outsider drives). The kit
runs probes for it too, but its real incidents (section 6.4) hold value with a third party behind a
bespoke entrypoint and are blind false-negatives (impact-proof, not caught) — so the generic catch is
the sweeper class. Other classes are roadmap (section 9), **deliberately not built yet** (head-start,
not prior work).

**Honest generic-detection ceiling (verified; reproducible via `test/fork_sweeper/` over `fixtures/sweeper-population/`).** The probe catches sweepers
that forward **unconditionally** (a hard-coded sink). Sweepers that forward to a destination held in
**account storage** are dormant on a freshly-delegated account (their sink is set at install time), so
they are false negatives *by class boundary* — recovering them generically would require seeding each
sweeper's own storage layout, i.e. fitting. (A token-leg probe adds nothing — zero token-only misses
in the backtest.) A **static known-drainer codehash database** (flagging accounts delegated to a known
sweeper bytecode) would catch those known variants, but it is a **different axis** — runtime
signature / blocklist protection, not generic detection (it never catches a new variant) — so it is
tracked for a separate product, not claimed by this kit.

## 3. Who runs it
probix-7702 is a **builder tool**, not end-user wallet protection.

| who | situation | what they get |
|-----|-----------|---------------|
| Wallet / account developer | ships an EIP-7702 delegate or an AA account | "can an unauthorized caller move value out of *my* account?" before audit and on every PR |
| Auditor | reviewing a delegate / account | a reproducible adversarial battery to run on the code under review |
| Tooling / research | studying 7702/AA safety | a labeled two-sided corpus (vulnerable / safe) with provenance |

## 4. Builder workflow (how you plug in YOUR contract)
A builder writes one Foundry test that inherits the 7702 lifecycle driver and runs the battery against
their own implementation, configuring their own execution surface (entrypoints, asset):

```solidity
import {Deleg7702Harness} from "probix-7702/src/seven02/Deleg7702Harness.sol";
import {IProbe} from "probix-7702/src/core/IProbe.sol";
import {CallerSpoofSweepProbe} from "probix-7702/src/seven02/probes/CallerSpoofSweepProbe.sol";
import {MyDelegate} from "src/MyDelegate.sol";

contract MyDelegateProbix is Deleg7702Harness {
    function test_my_delegate() public {
        (address account, uint256 pk) = createAccount("user");
        delegateTo(pk, address(new MyDelegate()));   // real type-4 SET_CODE semantics
        assertDelegated(account);                     // a failed install can never read as SAFE
        // ... fund the account, initialize owner = account

        // Positive control: the legitimate owner CAN move value (SAFE is not vacuous).
        // Then the adversarial battery runs as an unauthorized caller:
        runBattery("my-delegate", account, probes);
    }
}
```

`runBattery` emits one machine-readable line per subject: `PROBIX_VERDICT <id> VULNERABLE|SAFE|ERROR`.
A reverting probe is `ERROR`, never `SAFE`. A one-line default-battery helper is on the roadmap
(section 9); today the builder wires the probes for their execution surface.

## 5. Report format
- Per subject: the `PROBIX_VERDICT` line plus `drained-by <probe-id>` log lines.
- Corpus gate (`make gate`): a two-sided check — every known-vulnerable fixture must be flagged, every
  real safe implementation must stay silent — with explicit `MISSING` / `UNEXPECTED` / `ERROR` rows and
  exit code 0 = pass, 1 = a verdict did not match its label, 2 = environment error. It is a correctness
  check of the corpus, not a published accuracy metric.
- JSON report (`gate/run-gate.sh --json FILE`) so CI and reviewers need not parse logs; toolchain
  fields are filled only from facts of the run.

## 6. How a verdict is decided (and why it is not a tautology)
The obvious objection: "you wrote both the vulnerable contract and the attack, of course it fires."
Answered by *mechanism*, not by a self-reported score.

### 6.1 Verdict = executed balance delta
A probe returns `drained = true` only from a measured delta: the subject's asset balance (or ownership)
after the attempt is lower than before, with the attempt made by an unauthorized caller. A fixture
cannot declare itself vulnerable.

### 6.2 Probes are fixture-agnostic
Every probe is an `attempt(address subject)` that knows nothing about a particular fixture. The same
battery runs on vulnerable and safe subjects; the verdict difference comes only from the subject.

### 6.3 Real code on both sides
- **Safe side:** real canonical implementations, vendored byte-identical from upstream (MetaMask
  `EIP7702StatelessDeleGator`, eth-infinitism `Simple7702Account`, Solady / OpenZeppelin; repo + commit
  + license in each `PROVENANCE.md`) — not modified toys. Each carries a positive control, so `SAFE`
  means "guarded", not "inert". They stay silent.
- **Vulnerable side — real incident caught generically:** `EERA`, a real mainnet EIP-7702
  value-redirection sweep, replayed on the deployed on-chain bytecode at the block before the drain.
  The only code of ours in the chain is the probe; the battery flags it with no target-specific config.
- **Vulnerable side — clean-room:** minimized reproductions of the ungated-executor shape, written by
  us and marked as such.

### 6.4 Impact-proof portfolio: third-party / bespoke-entrypoint incidents are blind-FN
QNT, IPOR, Safe rsETH (~$7.8M) and yvWETH are real, expensive incidents of this class where the
drained value lives with a **third party** (or behind an allowance) that trusts the account and pays
out only through a **bespoke** entrypoint. Run blind, the fixture-agnostic battery does not flag them — and we keep it
that way: routing a probe through a specific pool's entrypoint would be *fitting a known target*, the
tautology this validation exists to avoid. Recorded as documented misses. This is the validation being
**strict, not weak**: a builder running the kit on their own such delegate would configure that
surface. The ABI gap (a probe not speaking the delegate's executor ABI) is a separate, fixable thing
and is addressed by the ABI-aware capability (section 6.6); the trust-model gap above is the residual.

### 6.5 Scope assumption: atomic initialization
Some safe references are safe only if `initialize` runs atomically with the delegation (same tx or a
self-call); with a separate init tx an attacker can initialize first. The corpus models atomic
initialization; init-free delegates (owner = the account itself) do not depend on this.

### 6.6 Capabilities (builder-configurable; not an auto-catch claim)
- **Third-party-loss oracle** — attributes a loss by measuring whose balance fell across an attempt
  (native + every `Transfer`-emitting token; a loss is counted only when the attacker side's balance
  really rose and some party outside it really fell; a forged `Transfer`, a burn, or a mint to the
  attacker is never a loss).
- **ABI-aware executor probe** — speaks a target's real executor ABI (built from public standards /
  the builder's own ABI, never fitted to a blind-corpus target).

Both extend reach when a builder configures them for their target. We do **not** claim they
auto-catch arbitrary third-party-trust incidents blind (section 6.4).

## 7. Architecture
1. **Lifecycle driver.** An EOA signs a type-4 `SET_CODE` authorization → the delegate is installed →
   an attacker / sponsor drives the delegated code as the account. (An AA / userOp path runs on an
   in-repo EntryPoint model, not the canonical EntryPoint.)
2. **Probe library.** Fixture-agnostic attempts to make the account's value leave: the ambient-deposit
   probe (catches value-redirecting / sweeper delegates generically — the implemented class); plus
   caller spoofing, unauthorized batch / open-executor execution and an ABI-aware executor variant for
   the related ungated-executor form.
3. **Invariant.** The account keeps its own value unless the owner authorizes its release; no
   unauthorized caller moves assets as the account.
4. **Two-sided gate.** Each fixture carries an expected verdict; the runner compares each verdict to
   its label and fails on any mismatch.

## 8. Reproducibility and isolation
- Untrusted fixture code is built and executed only inside a pinned Foundry Docker image, with CPU /
  memory / PID limits.
- The Solidity compiler is a pinned official release, checked by sha256 and ELF header before use;
  never auto-downloaded during a run (`--offline --use`).
- The regular gate runs fully offline (`--network none`). Fork replay is a separate target
  (`make replay`): it reads the RPC endpoint from the environment and fails loudly without it (never a
  silent skip); pinned codehashes make the test fail if the chain state differs.
- Each probe in a battery starts from the same snapshotted state (positive controls run before it).
- No checks against live contracts and no transactions sent to any network.

## 9. Roadmap (declared, not implemented)
Besides the implemented showcase class, a **recognized** 7702 class is **demonstrated** as a
self-contained PoC — **N1, the EIP-7702 EOA-assumption break** (`properties/eoa-assumption-break/`;
well documented in the public 7702 literature — not our discovery). The items below are
**deliberately not built yet** — head-start, not prior work. No counts are claimed here; a detailed
milestone plan follows only a grant decision.
- **Unauthorized-execution / access-control hijack (generic, bring-your-own).** An access-control
  *invariant* probe: an unauthorized caller attempts a privileged (benign) action through the target's
  `execute` / `batch` — success = vulnerable, revert = guarded. Invariant: *no unauthorized caller
  performs a privileged action as the account.* This raises the ungated-executor form (§6.4) from
  impact-proof-only to a **detectable generic flag** (the historic QNT / IPOR stay impact-proof — their
  loss sits in a third-party pool — but the ungated-executor hole itself becomes detectable). The
  *selector-discovery* mechanism belongs here (verified 0 gain on the sweeper set — §2).
- **Re-initialization / delegate-takeover** — same invariant form: a delegate cannot be
  (re)initialized by an unauthorized caller.
- **Generic detection of the EOA-assumption class (N1)** on an arbitrary target (the PoC proves the
  class; turning it into a bring-your-own-target detector is future work).
- **Hook / callback reentrancy consistency** — a hook / module observes or acts on a state that differs
  from the committed result, or re-enters the account mid-operation.
- **Batch atomicity-on-failure** — a reverted or partial batch leaves inconsistent state / nonce /
  charge.
- **ERC-7579 session-key scope** — a session key used beyond its declared scope / expiry; validator /
  executor escalation.
- **Productization of the generic engine** — a one-line default battery, the package install path, a
  CI template, docs / examples for external teams, and broader deployed-account fork coverage.

A sibling **validation→execution reuse (TOCTOU)** class exists today only as clean-room fixtures and is
tracked honestly as not-yet-real (no real incident it catches blind).

## 10. Out of scope (by design)
Classes whose root cause lives *outside* the implementation have no two-sided code anchor (no safe
*code* that stays silent) and are excluded:
- **Protocol / mempool ordering** - e.g. the 7702 revocation race (a same-nonce authorization
  displacing a revoke); the exposure is in submission / ordering, not in delegate code.
- **Pure off-chain phishing / UX** - what the user saw or signed; enters the model only as the
  calldata / signature the code ultimately acts on.
- **Key / signer compromise** outside the code path - modeled only insofar as the resulting on-chain
  authorization exercises the code.

## 11. What probix-7702 is NOT
- **not a static scanner** (`drain-scan` is the separate static line — lint over the solc AST);
- **not an invariant generator** (economic / protocol invariants are a separate engine);
- **not** a general fix-vs-exploit validator, a differential / symbolic fuzzer, or a
  replay-before-upgrade rehearsal;
- **not** a transaction simulator for end users, a mempool monitor, a live-contract scanner, or a
  formal verifier.
