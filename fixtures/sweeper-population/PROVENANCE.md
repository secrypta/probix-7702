Fixture:      sweeper-population (INDEPENDENT ground-truth population for the real-world backtest of
              the generic ambient-deposit sweeper detector). This is NOT our own clean-room corpus:
              the sweeper/legit labels come from a third-party dataset, so a detection rate measured
              here is an independent blind metric, not a self-scored tautology.
Layer:        7702-fork backtest (mainnet fork-at-block; run via `forge test` over test/fork_sweeper/
              with env PROBIX_SWEEPER_BACKTEST=1, NOT the gate).
Tier:         independent real-world population (nothing authored by us in the detection path).

Malicious ground truth (508 EIP-7702 ETH-sweeper implementation contracts):
  Source:     liziwei1/SweeperHunter, file dataset/ETH_sweeper_contracts.csv
              (https://github.com/liziwei1/SweeperHunter), the artifact of the paper
              "Who Swept My ETH? Uncovering EIP-7702-Based Ether Redirection Attacks on Ethereum",
              arXiv:2610.41153 (2026-10-30). Dataset window: May 2025 - Feb 2026.
  Fetched:    via `gh api` (public repo). The derived, redistributed `sweepers.tsv` (addresses +
              labels only, below) has SHA256 6c722aa319594cb1bf7c9cd4dab4e23879fc5f803b3eaffa76575ed703ba4ff3.
  Columns kept here (sweepers.tsv): `address` (the on-chain implementation), `wintermute_label`
              (Wintermute's label: "Crime" = the CrimeEnjoyor family, 41; "unknown", 467), `pattern`
              (the dataset's sweep shape: "value" = forwards msg.value, 236; "balance" = sweeps
              address(this).balance, 272).
  NOT redistributed: the dataset's decompiled `sweep_code` column and all raw bytecode. We keep only
              public on-chain facts (addresses) + the dataset's labels; the bytecode is executed on
              the fork, never committed. The repo has no LICENSE file, so we treat the authored
              artifacts (decompilation, code) as all-rights-reserved and do not vendor them; the
              addresses and the counts are facts, cited to the source.

Legit ground truth (0-FP control, legit-named.tsv): named, attested-safe 7702 delegate
              implementations whose per-address provenance (verified source, license, bytecode pin)
              is carried by track A's fixtures/fork-safe/<id>/PROVENANCE.md. Listed here by address
              only. The generic ambient-deposit probe MUST stay silent on all of them.

Method (reproduce via `test/fork_sweeper/SweeperPopulationBacktest.t.sol`, env PROBIX_SWEEPER_BACKTEST=1):
  - Fork Ethereum mainnet at block 26,467,632 (every dataset impl and every named-legit delegate has
    code at this block; shared with track A's fork-safe block + 1).
  - For each population address: a FRESH, code-free EOA is delegated to the real deployed bytecode
    via the type-4 cheat (Deleg7702Harness.delegateTo), and the UNCHANGED generic
    AmbientReceiveRedirectProbe is run: it deposits 1 ETH with empty calldata and FLAGS iff the
    account does not retain it (pure balance delta - no ABI, no address/selector knowledge, nothing
    fitted to this dataset). Dedup by runtime codehash is reported alongside the per-address count.
  - A sweeper the probe misses is reported as an honest FN (e.g. a "balance"-pattern sweeper that
    acts only on an explicit call, not on an ambient empty-calldata receive). A named-legit delegate
    the probe flags would be an FP (or a real finding -> stop + report to M); the control asserts 0.

Honesty / boundary: labels are the dataset's, never assigned by us. Only the public dataset + public
              on-chain state are used (no live contracts, no private data). RPC endpoint only from env
              MAINNET_FORK_URL, never printed/committed. Results (flagged N of M) are honest to publish
              because the population is independent; the sampling (all 508 rows of the dataset, no
              cherry-pick) and the misses are reported in full.
