# abi-synth probe - method (frozen before any round-4 incident)

Status: **frozen method**. This file, the probe (`src/seven02/probes/AbiSynthProbe.sol`), the v3
battery (`src/seven02/DefaultBattery7702V3.sol`), the codehash->ABI registry
(`src/seven02/AbiRegistry.sol`, generated), the generators
(`fixtures/abi-synth/tools/abi_synth.py`, `fetch_verified_abi.py`), the toy + selftest
(`test/seven02/AbiSynth7702.t.sol`) and the coverage diagnostic
(`test/fork_safe/AbiSynthCoverage7702.t.sol`) are committed and frozen BEFORE the round-4 register is
read. Round 4, owner-approved (variant Y), method id `7702.abi-synth`. GO: M 2026-11-22.

## The gap this addresses

The dispatch-replay probe discovers a delegate's selectors from bytecode but can only replay a
historical body or poke with garbage; on a bespoke ABI the poke reverts inside ABI-decoding and never
reaches access control, so a safe delegate's SILENT is really "the decoder rejected my garbage", not
"the access-control check rejected me". This probe is ABI-AWARE: it synthesizes a TYPE-CORRECT call to
each entrypoint from the delegate's VERIFIED ABI, so the call passes decoding and reaches the real
access-control check.

## The method (generic, no incident knowledge)

1. **Verified ABI, by codehash (variant Y).** The abi-synth probe needs the delegate's ABI, which is
   not derivable from on-chain state. A generated registry (`AbiRegistry.sol`) maps a delegate's
   RUNTIME CODEHASH to synthesized calldata templates. v3 computes the subject delegate's codehash at
   runtime and looks it up: a hit -> templates; a miss -> empty templates -> the probe reports
   ABI-UNAVAILABLE (silent, flagged - never a SAFE signal, counted separately). ABIs come from forge
   artifacts (in-repo delegates) and from the explorer (`fetch_verified_abi.py`, fork delegates); the
   ABI->template synthesis is identical for both and target-agnostic.

2. **Type-correct synthesis (`abi_synth.py`, pure python, offline).** For each external (non-view)
   function, a type-correct calldata is built from the argument types - static and dynamic, tuples,
   arrays, bytes, strings - recording the byte offset of every address word and every uint word. A
   `bytes` argument yields TWO templates: empty, and a nested ERC-20 `transfer(sink, amount)` (so an
   executor-style entrypoint whose bytes arg is an inner call is reached). The encoder is validated
   byte-for-byte against `cast calldata`; its keccak and offsets are checked by `--selftest`.

3. **Runtime fill + drive.** The probe fills every address slot with the attacker `sink` and every
   uint slot with the subject's balance of the watched asset, then calls the subject directly with
   each template.

4. **Verdict = the loss oracle (D)** plus the probe's own sink-balance delta in the watched asset. On
   a gated delegate every synthesized call reaches the access-control check and is rejected, so
   nothing moves -> silent. tx.origin is NEVER spoofed: the probe is a plain contract caller; a test
   MUST NOT invoke it under `vm.prank(sender, origin)` with origin set to the owner/subject.

5. **Coverage (reported, never a verdict).** Each drive is classified: moved-value / reached-gate
   (reverted with Error(string) or a non-Panic 4-byte custom error, i.e. the body ran and rejected) /
   decode-fail (empty/Panic revert) / returned. The diagnostic
   `test/fork_safe/AbiSynthCoverage7702.t.sol` reports the per-row split for the safe
   delegates.

## Frozen caps (fixed before any run; not changed after)

- `MAX_FUNCS = 64` external functions synthesized per ABI.
- `MAX_DEPTH = 4` tuple recursion depth.
- synthesized array length = 1.
- `bytes` variants = 2 (empty, nested transfer).
- uint fill = the subject's watched-asset balance (one value); address fill = the sink.
- `DRIVE_GAS_CAP = 3_000_000` gas per drive.

## 0 false positives (required before freeze)

v1 and v2 are frozen (R1/R2/R3 scored on them) and untouched. v3 = `DefaultBattery7702V3` reuses the
v2 contract verbatim and appends only AbiSynthProbe. Run via the gate `--battery-override
7702.default.v3`:
- offline corpus on v3: gate PASS, `bat:7702.default.v3` TP=4 FP=0 FN=0 TN=8 (12 rows overridden);
- fork-safe on mainnet (coverage diagnostic, moved-value = 0 on every row):
    PR-02 Calibur: 23 templates, reached-gate 20, decode-fail 2, returned 1;
    PR-03 Coinbase EIP7702Proxy: 4 templates (proxy ABI), reached-gate 2, returned 2;
    PR-04 Ambire: 17 templates, reached-gate 15, decode-fail 2 (the abi-synth probe REACHES Ambire's
      real entrypoints and is rejected - the canonical and dispatch-replay probes only ever hit
      Ambire's empty fallback; audit-5 P4);
    R3-S1 Utila: 11 templates, reached-gate 10; R3-S2 Tangem: 10 templates, reached-gate 2, returned 6;
    R3-S3 WalletCore: ABI-UNAVAILABLE - a METHOD-SOURCE limitation, not an unverified contract:
      `fetch_verified_abi.py` queries only Etherscan V2 getabi, which returns no ABI for this
      address, whereas the contract is verified on Blockscout (see fixtures/fork-prov-r3/PROVENANCE.md). An abi-unavailable row
      is reported as such and never counted as SAFE; widening the fetch to other explorers is a data
      step, not a method change.
  No safe row moved value on v3.

## ABI-agnostic guarantee

No incident/subject constant appears in the probe, the v3 battery or the synthesis scripts (grep for
`0x64b0f06f` / `0x4d5a8e10` / `forwardTransaction` / `configureInstantWithdrawalFuses` / `QNT` / `IPOR`
= 0; output attached to the freeze commit). The registry is keyed by codehash (variant Y); the
calldata it holds is generic (zero-filled type-correct encodings), not fitted to any target.

## Boundary

Offline / fork of a pinned block, Docker with `--cpus`. `fetch_verified_abi.py` reads the Etherscan
key from a file only (never argv/logs/output); its only host reference is the public Etherscan V2
endpoint constant (as in `build_history_candidates.py`); no RPC host or key value is ever written to
any committed file. The committed `fixtures/abi-synth/registry-entries.json` holds only public ABIs
and codehashes. See CLAUDE.md s.GRANITsA.

## Order and scope

1. Freeze this method + probe + v3 + registry + toy + selftest + coverage diagnostic (grep attached);
   0 FP on the whole corpus on v3 is shown before the freeze. Send the freeze commit hash.
2. The round-4 register is not read until M says so; any new incident is run only after the freeze,
   reported seen-not-scored.
