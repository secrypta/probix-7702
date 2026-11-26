# src/core/probes - cross-layer probes

Probes that need nothing but the watched asset live here. Layer-specific probes stay in
`src/seven02/probes`. Changes to the shared probe interface (`IProbe`) or `ProbixBase` go
through the shared contract surface.

| probe id | file | what it tries | its own observation |
|---|---|---|---|
| `deleg.arbitrary-call` | `ArbitraryCallProbe.sol` | as an unauthorized caller, make the account perform one attacker payload call via `execute(address,uint256,bytes)` | subject lost ETH (deliberately blind to third-party damage: pair it with `runBatteryWatched`) |

## Third-party loss oracle

`ProbixBase.runBatteryWatched(id, subject, probes, Watch)` is an opt-in variant of
`runBattery` for value that does not live in the account, e.g. a pool that trusts the account
by address. The **test** declares the `Watch` (tokens, third-party holders, attacker-side
gainers). A probe never names a victim; that would fit it to the fixture. During each
`attempt` only, the oracle snapshots the watched balances and records logs. The probe counts as
DRAINED if it says so itself, or if the attacker side really gained a watched asset that a
watched non-attacker holder lost (or that an ERC-20 `Transfer` log shows leaving a non-attacker,
non-zero address). A forged log alone, a burn or fee with no attacker gain, and a mint to the
attacker are not losses. An unreadable balance is an ERROR. Each detected loss is emitted as
`PROBIX_LOSS <id> <probe> <victim> <token|ETH> <delta> <before|?> <after|?>`; the gate prints it and checks it
against the trace. Unit tests: `test/core/LossOracle.t.sol`.

v1 default: every battery is watched. `runBatteryWatched(id, subject, probes, asset)` (or
`watchAsset(asset)` / `watchAssets(assets)` to build a `Watch` and add third-party holders or
attacker sinks) makes the subject the watched holder, so draining the account itself is also
decided by measured balances. Each probe records the subject's before / after per watched asset
(`PROBIX_BAL`). A `Watch` with no asset is an ERROR (`empty-watch`). The gate's
`--require-watched` enforces this once the layer tests are migrated.

### Getter assets (internal accounting)

Value that lives in a contract's internal ledger, for example an EntryPoint deposit, is not a
token balance. Add it to the `Watch` with
`watchGetter(w, target, selector, underlying)`. `selector` is a view `(address) -> uint256`
such as `depositOf`. The oracle reads it exactly like a balance (no logs). `underlying` is the
asset the claim pays out in (`address(0)` = ETH, or a token). An attacker-side gain in that
asset then confirms a holder's getter decrease, e.g. a victim deposit withdrawn to the attacker.
`NO_UNDERLYING` means only a gain in the same getter counts, e.g. a deposit moved to the
attacker inside the ledger. A label in the gate lines and the JSON report is
`<target>:<selector>`.

Boundary of the ordinary rule: a deposit **consumed with no payout** (a sponsorship or fee in a simulator
with no gas economy) is not a loss under the rule, because nobody on the attacker side gains a
measurable balance. Such a case needs the probe's own observation (`probe-return`).

### Opt-in: spend-is-loss (narrow)

For exactly that case the test can opt one getter into **spend-is-loss**:
`watchGetterSpend(w, target, selector)` (for example the EntryPoint deposit, with the paymaster
in `w.holders`). Then a watched holder's decrease of that getter during a probe attempt is a
loss even though nobody gained a balance. The meaning: an outsider (the probe, the only
initiator inside `attempt`) made the subject's value be spent for someone else's benefit, e.g.
gas sponsorship. The rule is:

- off by default, enabled per getter by the test, never by a probe;
- checked only when the ordinary rule found nothing (a deposit moved to the attacker is still
  an ordinary loss);
- confined to the attempt. Legitimate sponsorship in setup or a positive control is never
  observed, and a burn or fee that nobody outside triggered is not covered;
- reported apart: `PROBIX_SPEND` (same fields as `PROBIX_LOSS`), JSON
  `basis: "spend-is-loss"`, and its own count in the gate's `TP by basis` line, so such a TP
  is never mixed with a direct withdrawal.

## Universal batteries (`IBattery`)

`src/core/IBattery.sol` is the contract for ONE battery per layer, run unchanged on every
subject: `id()` (versioned, e.g. `7702.default.v1`) and `probes(subject, asset)`. A battery
receives only the subject and the watched asset, never fixture specifics, so it cannot be
fitted. Tests run it with `runBatteryFrom(id, subject, battery, asset)`, which emits
`PROBIX_BATTERY <id> <battery-id>` and then runs the probes watched on `asset`. The gate shows
the battery per fixture in `--matrix` and in the JSON report (`subjects[].battery`).
`runBatteryFrom(id, subject, battery, Watch)` takes a full test-declared `Watch` (third-party
holders, attacker sinks, getters); the battery's probes are built for `w.tokens[0]`, and a
`Watch` without a token is an ERROR (`battery-needs-asset`).
The 7702 default battery belongs to `src/seven02`.
