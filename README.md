# probix-7702

[![ci](https://github.com/secrypta/probix-7702/actions/workflows/ci.yml/badge.svg)](https://github.com/secrypta/probix-7702/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-probix--7702-2ea44f?logo=github)](https://github.com/marketplace/actions/probix-7702)
[![release](https://img.shields.io/github/v/release/secrypta/probix-7702)](https://github.com/secrypta/probix-7702/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**A dynamic EIP-7702 / account-abstraction account-safety test-kit — bring your own target.**

> **Status: early proof-of-concept (head-start).** On executed transactions it catches the dominant
> real 7702 drain class generically (value-redirecting / sweeper delegates), executes a recognized
> second 7702 class, and declares a roadmap for the rest. The contribution is the *tool*, not any new
> vulnerability class. Not a finished product; this document is explicit about what runs today.

Static analysis reasons about the *declared* policy surface of a wallet's code. `probix-7702` does
the complementary thing: it **executes** the delegation. You point it at **your own** EIP-7702
delegate or ERC-4337 account; it installs the delegate on a forked EOA (real type-4 `SET_CODE`
semantics), drives a battery of adversarial transactions against it, and reports **which probe
actually moved value** — decided by executed balance deltas, not by a rule matching the source.

## What this kit demonstrates
Two things, both decided on executed transactions (not on a count of hacks re-caught):
1. **Catches the dominant real 7702 drain class generically — value-redirecting (sweeper) delegates.**
   A malicious delegate whose `receive`/fallback forwards the account's own funds to an attacker (the
   CrimeEnjoyor family — ~4.6M delegations, the most common 7702 delegation on mainnet) is caught with
   **no ABI and no target-specific configuration**: the probe deposits value and checks, by balance
   delta alone, whether the account retained it. Anchored by a real mainnet incident (`EERA`) caught
   blind, and with **zero false positives on a named corpus of real deployed safe accounts**.
2. **Executes a recognized 7702 exposure class end-to-end (N1)** — EIP-7702 silently breaks the
   `msg.sender == tx.origin` / EOA-only guards that *other* protocols still rely on. The class is
   well documented; our contribution is *running* it as an executed differential, not finding it.

## The class it catches generically: value-redirecting (sweeper) delegates
> *Does the account keep its own value — or does the delegate send it away?*

The dominant real-world EIP-7702 drain is a **value-redirecting (sweeper) delegate**: the EOA is
delegated to malicious code whose `receive`/fallback forwards any funds the account holds or receives
to an attacker. It is the CrimeEnjoyor family — the single most common 7702 delegation on mainnet
(~4.6M). The kit catches it **generically, with no ABI and no fitting**: a fixture-agnostic probe
deposits value into the subject and judges, by balance delta alone, whether the account retained it —
a benign delegate keeps the deposit (silent), a sweeper forwards it out (drain).

- **Verdict = executed balance delta.** A probe reports a drain only when the subject's asset
  balance (or ownership) is actually lower after an *unauthorized* attempt than before. A fixture
  cannot declare itself vulnerable; a reverting probe is an error, never a pass.
- **Fixture-agnostic probes.** Each probe is an `attempt(address subject)` that knows nothing about
  a specific target. The same battery runs on vulnerable and safe subjects.
- **Bring your own target.** A builder points the kit at their own delegate and configures their
  own execution surface (their entrypoints, their asset) — that is the intended use, not fitting.

## Evidence
- **Measured on an independent real-world population — reported as a coverage taxonomy, not a single
  headline rate.** Against [SweeperHunter](https://github.com/liziwei1/SweeperHunter) (arXiv 2610.41153;
  508 real mainnet sweeper contracts, Wintermute labels, not ours), the generic *untuned* ambient-deposit
  probe is validated against a **hard zero-false-positive gate** on the named safe corpus (**0 FP**) —
  and reported honestly by what it does and does not catch:
    - **Hi-confidence confirmed-malicious (CrimeEnjoyor) subset: 22 / 41.** The conservative, honest
      figure. Verified by bytecode (reproducible: [`test/fork_sweeper/SweeperPopulationBacktest.t.sol`](test/fork_sweeper/SweeperPopulationBacktest.t.sol) over [`fixtures/sweeper-population/`](fixtures/sweeper-population/)): the probe catches
      sweepers that forward **unconditionally** to a hard-coded sink; every miss — all 19 missed
      CrimeEnjoyor included — forwards to an attacker destination held in **account storage**, which is
      empty on a freshly-delegated account, so it is dormant under a blind test. That destination is
      set at install time (a phishing / key-compromise configuration), *outside* the invariant we test
      ("can an outsider drain your delegate?"). So these are **honest false negatives by class
      boundary — not a tuning gap and not a mechanism gap**: recovering them would mean seeding each
      sweeper's own storage layout, i.e. fitting (token-only and trigger/selector-gated misses are
      zero — verified).
    - The broader Wintermute *pattern*-labeled set scores higher (≈ 459 / 508), but that labeling
      correlates with the very signal the probe keys on, so we do **not** headline it — it would
      overstate blind accuracy.
  A blind measurement on data we did not author; nothing tuned to the dataset.
- **Real incident, caught generically:** `EERA` — a real mainnet value-redirecting sweeper, replayed
  on the deployed on-chain bytecode at the block before the drain, flagged with no target-specific
  configuration.
- **Clean-room reproductions** of the sweeper and ungated-executor shapes (our code, marked as such).
- **Zero false positives on a named corpus of real deployed accounts** — **9 vendor brands across 11
  accounts**, all on the one showcase battery: MetaMask `EIP7702StatelessDeleGator`, eth-infinitism
  `Simple7702Account`, Alchemy (SMA7702 v1.0 / v1.1 + LightAccount v2), Coinbase Smart Wallet, Biconomy
  Nexus, ZeroDev Kernel, Etherspot Modular, Ambire, OKX WalletCore. Each is **source-verified (Etherscan
  or Blockscout) and codehash-pinned** (repo + commit + license in its `PROVENANCE.md`), with a positive
  control so that "silent" means *guarded*, not *inert*. All stay silent (this is also the 0-FP leg of
  the backtest above).

## Related form: ungated executors + third-party trust (impact-proof portfolio)
A second, related shape is an **ungated executor** — a public `execute` / `batch` an outsider drives.
Its real incidents are **catastrophic** — Safe rsETH (~$7.8M), QNT ($55 ETH), IPOR ($336K), yvWETH —
but in each the drained value sits with a **third party** (or behind an allowance) that trusts the
account, reachable only through a **bespoke** entrypoint. Run **blind**, the fixture-agnostic battery
does **not** flag them, and we keep it that way: configuring a probe to a specific target's entrypoint
would be *fitting a known incident* — the tautology our whole validation exists to avoid. We ship them
as documented impact-proof (the real drain replayed as the oracle, the battery silent = honest
known-gap). That is the point: this form is real and expensive, and **we refuse to fit it**; our real
generic catch is the sweeper class (`EERA`), earned with no fitting. A builder running the kit on
*their own* such delegate configures that surface and the kit drives it.

## Capabilities (builder-configurable; not an auto-catch claim)
- a **third-party-loss oracle** that attributes a loss by measuring whose balance fell across an
  attempt (not only the subject's);
- an **ABI-aware executor probe** that speaks a target's real executor ABI.

These extend reach when a builder configures them for their target. We do **not** claim they
auto-catch arbitrary third-party-trust incidents blind (see above).

## A recognized 7702 class the kit executes end-to-end (N1)
EIP-7702 lets an EOA run code, which silently invalidates a guard pattern widespread in deployed
DeFi: `require(msg.sender == tx.origin)` (and `code.length == 0` / `!isContract`), long relied on to
mean "the caller is a plain EOA that cannot run code mid-call." This is a **well-documented** 7702
exposure class (CertiK, ethereum.org, Quantstamp and others) — **not our discovery**; the
contribution here is *executing* it as a differential PoC. A 7702-delegated EOA **passes the guard and
runs code**: a victim's "EOA only" guard blocks an ordinary contract but is bypassed by a delegated
EOA that re-enters and drains ([`properties/eoa-assumption-break`](properties/eoa-assumption-break/),
`test/seven02/Eip7702EoaAssumptionBreak.t.sol`). Generic detection of this class on an arbitrary
target is a roadmap item; the PoC here proves the class on executed transactions.

## Roadmap (declared, not implemented)
Future property classes and productization — described so the shape is visible, **deliberately not
built yet** (this is a head-start, not prior work): a generic **access-control hijack** probe
(an unauthorized caller can't make the account execute a privileged action — this would turn the
ungated-executor form from impact-proof into a detectable flag; the selector-discovery mechanism lives
here), **re-initialization / delegate-takeover**, generic detection of the EOA-assumption class (N1)
on arbitrary targets, hook / callback reentrancy consistency, batch atomicity-on-failure, ERC-7579
session-key scope, and productizing the generic engine (one-line battery, CI, docs, broader
deployed-account fork coverage).
A sibling "validation→execution reuse (TOCTOU)" class exists today only as clean-room fixtures and is
tracked honestly as not-yet-real. See [`properties/`](properties/).

## What this is NOT
- **not a static scanner** (`scan` line — lint over the AST); **not an invariant generator**
  (economic / protocol invariants are a separate engine);
- **not** a general fix-vs-exploit validator, a differential / symbolic fuzzer, or a
  replay-before-upgrade rehearsal;
- **not** a transaction simulator for end users, a mempool monitor, a live-contract scanner, or a
  formal verifier.

## Use it on your own contract
```sh
forge install secrypta/probix-7702      # self-contained: the kit engine ships in-repo
```
See [`docs/DESIGN.md`](docs/DESIGN.md) for the builder workflow and [`examples/ci/`](examples/ci/)
for a CI template.

## Use in CI

probix-7702 ships as a GitHub Action (`action.yml`, composite, Linux x64 runners with Docker). It runs
the published gate exactly as [`examples/ci/`](examples/ci/) does: your probix-7702 tests run inside
the digest-pinned Foundry image with `--network none` and CPU / memory / PID caps, against the
official solc 0.8.33 release pinned by sha256, with the published battery `7702.default.v1`.

```yaml
# .github/workflows/probix-7702.yml
name: probix-7702
on: [push, pull_request]        # never pull_request_target
permissions:
  contents: read
jobs:
  probix-7702:
    runs-on: ubuntu-latest      # Linux x64 with Docker
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          submodules: recursive # lib/probix-7702 and lib/forge-std
      - uses: secrypta/probix-7702@<tag>        # or the full commit SHA
        with:
          manifest: probix-7702/manifest.tsv     # your subjects, kind=safe
          # fork-url: ${{ secrets.MAINNET_FORK_URL }}   # optional fork replay of test/fork*/
```

Install the library at the **same release** as the action (`forge install secrypta/probix-7702@<tag>`).
The action compares its own `gate/run-gate.sh` and `src/core/**` with `lib/probix-7702` and stops with
exit 2 if they differ, so `@<tag>` pins both the runner and the verdict protocol.

| input | default | meaning |
|---|---|---|
| `manifest` | `probix-7702/manifest.tsv` | your subjects (one row per test id, `kind=safe`); several files separated by spaces or commas |
| `root` | `.` | Foundry project root |
| `probix-lib` | `lib/probix-7702` | the installed library (same release as the action) |
| `cpus` / `mem` | `2` / `4g` | Docker caps for the test container |
| `fork-url` | — | optional mainnet archive RPC, from a secret; replays the fork tests in `fork-manifest` |
| `fork-manifest` | `probix-7702/fork-manifest.tsv` | fork-replay subjects (only with `fork-url`) |
| `report` | `true` | upload the JSON report as the `probix-7702-report` artifact |

Exit codes: **0** = every listed subject SAFE; **1** = not every subject is SAFE - a subject is
VULNERABLE, ERROR or has no verdict, or a forge test failed. Exit 1 means "not SAFE", not
necessarily "vulnerable": the job summary lists VULNERABLE subjects separately from ERROR /
no-verdict ones. **2** = environment or input error (solc, Docker, compile, a library release that
differs from the action). Outputs: `vulnerable`, `not-safe`, `report-file`.

Fork replay: with `fork-url` the test container gets network access and the RPC URL (passed to the
container by variable name, never on a command line or in a log), and runs your Solidity. Run the
workflow on `push` / `pull_request` only, **never on `pull_request_target`** - that would run code
from someone else's pull request with your secret. On pull requests from forks GitHub does not
expose secrets, so the action runs the offline gate only and the summary says
"replay skipped (no fork-url)"; that is expected, not an error. Without `fork-url` nothing in the
container can reach the network. No telemetry.

SAFE means no probe in this battery drained it, not a proof of security.

The action is exercised on every push by [`.github/workflows/action-selftest.yml`](.github/workflows/action-selftest.yml):
the kit's own corpus must pass, a known-vulnerable delegate labeled `safe` must fail on exactly that
subject, and a library from a different release must be rejected.

## Reproducibility & safety
Offline only — pinned bytecode / minimized repro on a fixed fork, in a pinned Foundry Docker image
with CPU / memory / PID limits; the Solidity compiler is a pinned official release checked by sha256 +
ELF header, never auto-downloaded. No checks against live contracts, no transactions sent to any
network.

## License
MIT. Vendored fixtures keep their upstream license and attribution (see each `PROVENANCE.md`).
`probix-7702` is part of the Probix line of dynamic AA test-kits by Secrypta.
