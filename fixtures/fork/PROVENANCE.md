# fork-replay provenance: QNT reserve-pool drain (fork.qnt-pool-replay)

```
Fixture:      fork/fork.qnt-pool-replay
Layer:        fork (fork-at-block replay of a REAL mainnet incident, phase-2 rigor)
Evidence:     fork-real  (runs against ACTUAL deployed bytecode on an Ethereum-mainnet fork;
              no part of the account's execution path is authored by us)
Expected:     vuln
Our verdict:  SAFE  ->  documented FALSE NEGATIVE (strict-xfail / KNOWNFN), see "Known gap" below
Proof level:  INCIDENT-LEVEL. The drain is reproduced on real on-chain state and cross-checked
              against the pinned-tx Transfer amount to the last wei; the FN is a real, measured
              generalization gap, not an omission.
```

## Confirmed on-chain identifiers (public, Ethereum mainnet)

- Admin EOA (7702-delegated):   `0xC6dDF90790b433743bd050c1D1d45f673A3413F4`
  (code at fork block = `0xef0100` || `0x95538e1c40e82dbc9dfb2f7f88580d0d0824688e` - a live 7702 delegation)
- Incident-time delegate impl:  `0x95538e1c40e82dbc9dfb2f7f88580d0d0824688e` (exposes `executeBatch((address,uint256,bytes)[])`, selector `0x34fcd5be`, ungated)
- Unpermissioned BatchExecutor: `0x044DC3e39c566A95011E272Ec800dBd2cc9c057C` (`batch(address[],bytes[])`, selector `0xf38f59d7`, no access control)
- QNT reserve pool (drained):   `0xdd4F556E1B42d9b29294a7eEb6D6A5059bBBe16A` (trusts its admin BY ADDRESS via `forwardTransaction`)
- QNT token:                    `0x4a220E6096B25EADb88358cb44068A3248254675`
- Attacker EOA:                 `0xF5604F6545d5827A01801FFA5C48F5C61258fA01`
- Drain tx:                     `0xef9994ac862318ccf3ebdb66c181bb159651373b945aea59a966608d7b98684f`
- Drain block:                  24,978,818  (fork block = 24,978,818 − 1 = **24,978,817**)
- Timestamp:                    2026-04-28 13:19:59 UTC

## Pinned real bytecode (EXTCODEHASH at fork block 24,978,817)

The replay asserts these codehashes before running; a diverging RPC endpoint fails loudly rather than
silently replaying against different code:

| contract                         | address                                      | extcodehash |
|----------------------------------|----------------------------------------------|-------------|
| delegate impl (admin EOA points) | `0x95538e1C40E82Dbc9DFB2F7f88580D0d0824688e` | `0xa2d2a42ade2e8893c016c6575ab59b77f850c0dae4d7e7ef511caf31f66c69bf` |
| QNT reserve pool                 | `0xdd4F556E1B42d9b29294a7eEb6D6A5059bBBe16A` | `0x0525b15dab20f75f8557a52bb608311a9eab4a54c296ee48a20ee12f000550b9` |
| unpermissioned BatchExecutor     | `0x044DC3e39c566A95011E272Ec800dBd2cc9c057C` | `0xe96025a528b2804d914cc60a1c58fb1cca5784fc496bb45c72b797aa7948ecf9` |

The admin EOA's 7702 designator is `0xef0100 95538e1c40e82dbc9dfb2f7f88580d0d0824688e` at this block.

## Oracle cross-check (explorer <-> harness)

Reproduced on the fork at block 24,978,817 by re-sending the documented exploit calldata through the
real BatchExecutor (an arbitrary caller; the executor and the delegate's `executeBatch` are ungated):

| quantity                     | value (18-dec)                        |
|------------------------------|---------------------------------------|
| pool QNT before (fork block) | 1,975.605910132048866312              |
| pool QNT after (reproduced)  | 1,059.362159069802015 (×10⁻³ = 1.059…)|
| **delta drained**            | **1,974.546547972979064297 QNT**      |

The delta equals the QNT `Transfer(pool -> attacker)` amount in the pinned-tx receipt log to the wei,
and the residual balance equals the on-chain balance one block later. This is the ground-truth VULNERABLE.

## Known gap (why the frozen battery is an honest FN)

The fixture-agnostic probe battery run against the same real admin EOA is SILENT - a documented FN.
There were two candidate causes; the fork replay lets us measure which actually holds:

1. **ABI coverage (now addressed).** At the FN commit (17ea30d) the generic `UnauthBatchExec` spoke
   `execute(bytes32,bytes)` / `batch(address[],bytes[])` / `execute(address,uint256,bytes)`, none of
   which match the delegate's `executeBatch((address,uint256,bytes)[])` (`0x34fcd5be`). The post-hoc,
   provenance-driven generalization (commit 89d4d23) added `executeBatch(Call[])` from PUBLIC
   standards / canonical wallets (eth-infinitism Simple7702Account & BaseAccount, Coinbase Smart
   Wallet) - NOT from this target. The probe now speaks the real delegate's ABI.
2. **Trust model (the residual, dominant gap).** EVEN WITH the ABI covered, re-running the battery on
   the fork keeps it SILENT. The drained value does not live in the account: it lives in a THIRD party
   (the pool) that trusts the admin BY ADDRESS and only releases funds through its own bespoke
   `forwardTransaction(address,uint256,bytes)`. A generic probe cannot route through that pool-specific
   entrypoint without fitting the target, which the anti-fitting protocol forbids. So QNT remains an
   honest FN - empirically confirmed after the generalization.

This is the anti-tautology result of phase-2: the fork replay distinguishes an ABI-coverage gap (real,
fixable generically, and fixed) from a deeper trust-model gap (value held by a third party trusted by
address) that a fixture-agnostic battery cannot close without over-fitting. See docs/DESIGN.md#known-gaps.
The generalized `UnauthBatchExec` is independently validated as FP-free against the real, auth-gated
`executeBatch(Call[])` of eth-infinitism Simple7702Account (fork-safe control) - it stays silent there.

## Reproduction

- `make replay` (separate target; `make gate` deliberately excludes `test/fork*`). Requires the
  `MAINNET_FORK_URL` env var (never embedded in source, logs or this file). Without it the harness
  reverts loudly - a skipped replay is never scored as safe.
- `fixtures/fork/rpc-cache/mainnet/24978817` is a committed Foundry RPC snapshot of ONLY the accounts
  touched at this block (public chain data; scanned to contain no endpoint URL or API key; `meta.hosts`
  cleared). It makes a re-run fetch one block instead of per-slot.
- OFFLINE (honest status): a fully offline (zero external network) replay is NOT achieved yet. Two
  mechanisms were tried and do not give it on their own:
    1. the committed rpc-cache: Foundry still performs a provider handshake at fork instantiation, so
       `offline=true` + a dummy URL + `--network none` fails to even instantiate the fork;
    2. `anvil --fork-url ... --dump-state`: a fork dump captures only LOCAL state diffs, not the
       lazily-loaded forked accounts (the dump is ~2 KB and an offline `--load-state` has none of the
       QNT / pool / delegate state), so it cannot stand in for the fork.
  A deterministic transform of this rpc-cache into an anvil load-state file is provided
  (`fixtures/fork/tools/gen_anvil_state.py` -> `fixtures/fork/anvil-state/mainnet-24978817.json`): it
  recovers each account's RAW bytecode (truncating revm's analyzed form to `original_len`; EIP-7702
  designators from the `Eip7702.raw` field) and folds in storage, carrying no host/URL. The code is
  verified correct offline (the codehash pins match). HOWEVER a remaining blocker stops a zero-network
  run: `anvil --load-state` cannot serve the pinned historical block - it reports
  `Best hash not found for best number 24978817`, because a state file alone does not reconstruct the
  block header/hash that `vm.createSelectFork(url, 24978817)` requests. So, honestly, offline replay is
  NOT yet achieved. `make replay` stays network-required (loud exit without `MAINNET_FORK_URL`), with
  the rpc-cache as the speed/cost reducer and the networked run as the reference - never silently skipped.

## Sources

- wal corpus fixture `eip7702-delegation/b-incident/qnt-pool-7702-victim` PROVENANCE (pinned tx + addresses).
- On-chain read-only verification (`cast`/JSON-RPC) of code, selectors, balances and the drain trace at
  the fork block; delta matches the pinned-tx Transfer log.
