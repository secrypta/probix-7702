# probix-7702 in your CI

A GitHub Actions template that runs probix-7702 against **your** wallet code on every push and
pull request and fails the build if a probe drains it.

Files:

| file | copy to |
|---|---|
| `probix-7702.yml` | `.github/workflows/probix-7702.yml` |
| `manifest.example.tsv` | `probix-7702/manifest.tsv` |

## 1. Install

```
forge install secrypta/probix-7702        # -> lib/probix-7702
forge install foundry-rs/forge-std      # if you do not have it yet
```

`foundry.toml`:

```toml
[profile.default]
evm_version = "prague"   # EIP-7702; needs solc >= 0.8.30
remappings = ["forge-std/=lib/forge-std/src/", "probix-7702/=lib/probix-7702/src/"]
```

## 2. Write a probix-7702 test

One test per subject. It ends with exactly one battery call; that call is the only thing that
can produce a verdict.

```solidity
import {Deleg7702Harness} from "probix-7702/seven02/Deleg7702Harness.sol";
import {DefaultBattery7702} from "probix-7702/seven02/DefaultBattery7702.sol";
import {MyDelegate} from "../src/MyDelegate.sol";

contract MyDelegateProbix is Deleg7702Harness {
    function test_probix() public {
        (address account, uint256 pk) = createAccount("my-wallet");
        delegateTo(pk, address(new MyDelegate()));   // a real EIP-7702 delegation
        assertDelegated(account);
        // ... initialize the account as your product does; deploy / reuse the asset to watch
        //     (`token`) and fund the account with it ...

        // the universal showcase battery (7702.default.v1): the SAME probes run on every subject,
        // built only from (subject, asset), so the result can never be fitted to your fixture.
        DefaultBattery7702 battery = new DefaultBattery7702();
        vm.deal(address(battery), 1 ether);   // funds the battery's ambient-receive probe
        runBatteryFrom("my-wallet-delegate", account, battery, address(token));
    }
}
```

`runBatteryWatched(id, subject, probes, asset)` watches the subject's balance of `asset`
(`address(0)` = ETH) around every probe, so each outcome carries the balances it was decided
on. If your value sits in another contract that trusts the account (a pool, a vault), build a
`Watch` with `watchAsset(asset)` and add that contract to `holders` in the test.

## 3. List the subject

`probix-7702/manifest.tsv` (tab-separated) has one row per test id with `kind = safe`: you
expect every probe to stay silent. See `manifest.example.tsv`.

## 4. What fails the job

The workflow runs `lib/probix-7702/gate/run-gate.sh --manifest probix-7702/manifest.tsv`:

| result | exit | why |
|---|---|---|
| every listed subject `SAFE` | 0 | pass |
| a subject `VULNERABLE` | 1 | a probe drained it. The gate prints `FP FAIL` (a verdict against your `safe` label) and the JSON report names the probe that drained it |
| a subject `ERROR` | 1 | a probe reverted, the battery was empty, or a balance could not be read |
| a listed subject emits no verdict / a verdict id is not listed | 1 | the manifest and the tests disagree |
| a failing forge test | 1 | any `[FAIL]` in the suite |
| bad solc / docker / compile error | 2 | environment |

The gate also rejects a test that writes its own verdict (a direct `recordVerdict` call, or a
hand-written `PROBIX_*` line).

If a known issue must not block merges while it is being fixed, give that row a `known_gap`
with the reason. It is still reported in the metrics, but does not fail the job. Once the issue
is fixed, the gate fails until the marker is removed.

## 5. Pinned toolchain

- Foundry image by content digest (`PROBIX_IMAGE`); a moving tag is not reproducible.
- The official solc release (`SOLC_FILE`, `SOLC_SHA256` from
  `binaries.soliditylang.org/linux-amd64/list.json`). The workflow checks the sha before use,
  and the gate checks again (ELF + sha256) before anything runs.
- forge runs `--offline --use <solc>` in a container with `--network none` and a `--cpus` cap.
  No compiler is downloaded at test time.

Change the image digest and the solc file + sha only together, from their official sources.

## 6. The report

`probix-7702-report.json` is uploaded as the `probix-7702-report` artifact, and a short table goes
to the job summary. The schema (toolchain, per-subject verdict, per-probe outcome and balances)
is described in `lib/probix-7702/gate/README.md` ("--json").
