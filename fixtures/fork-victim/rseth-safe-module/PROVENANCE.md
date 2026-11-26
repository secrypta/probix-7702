Fixture:      fork-victim/rseth-safe-module (REAL mainnet Gnosis Safe rsETH drain, 2026-09-15;
              victim = a Safe whose aEthrsETH position was mobilised out by an unauthorized caller
              through a custom router MODULE enabled on the Safe). Scope note: this is an AA /
              Safe-module incident, NOT a plain EIP-7702 delegate. The clean-7702 catch is
              fork-victim/eera-sweeper; this fixture is an IMPACT-PROOF of the open-executor class,
              companion in spirit to the QNT/IPOR honest-FN results - NOT a blind catch.
Layer:        7702-fork (mainnet fork-at-block; replay target `make replay`, NOT the offline gate)
Tier:         b-incident, real on-chain state (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     vuln (it is a real exploit of the class) - and the blind battery gives SAFE, so the
              scored rows are an HONEST FN, documented with known_gap. The FN is the point: see below.

Primary sources (secondary forensic write-ups; identifiers cross-checked against the on-chain replay,
              which is the authoritative ground truth here - see "On-chain replay" below):
  - mehvetero.com "The hacker who lost $7.73M to a bot - rsETH Safe module exploit" (cites SlowMist,
    AstraSec, Blockaid X threads). Gives the victim Safe, the router module, the landed MEV-bot tx,
    the split 2,882.3674 rsETH -> Yoink / 17.6326 -> Uni V4.
  - mpost.io "Exploit Drains $7.8M In rsETH ... Through Compromised Strategy Executor" (Blockaid /
    PeckShield / BlockSec summary). Root cause: a public keeper/"recipe" entrypoint forwarded fully
    caller-supplied calldata into the Safe's execTransactionFromModuleReturnData with operation=1
    (DELEGATECALL); "Setting the supplied contract parameter to the executor's own address passed
    validation" (the self-address authorization bypass).
  - coindesk / cryptotimes / Kelp DAO statements: ~$7.73M-$7.8M, ~2,882-2,900 rsETH, MEV bot "Yoink"
    front-ran the attacker (the attacker's own tx was displaced); Kelp paused the Yoink wallet 24h.

On-chain (Ethereum mainnet; values below are those the fork asserts, i.e. verified against real state):
  victim Safe   0x40E93a52F6Af9fCD3b476aeDADD7FeABD9f7AbA8 (Gnosis Safe v1.3.0, threshold 1)
  router module 0x4f0055926c839D1d960a82CBF84E2eE933958ebC - UNVERIFIED source on Etherscan;
                2127-byte runtime (matches SlowMist), extcodehash
                0xc1c5927d67df20e87a6c1ef1c5a95966d29d35b9b518587ec13c20135bebf3a0 at block 25980524.
                Post-incident the module was removed from the Safe (isModuleEnabled -> false); the
                contract CODE still exists at the address, so the fork at the pre-drain block carries
                the real bytecode. We did NOT independently prove the module was `enabled` on the Safe
                at the exact block (the forensic claim rests on SlowMist's bytecode analysis + the
                successful on-chain drain); the fork reproduces the drain regardless, which is the
                operative fact for an impact-proof.
  aEthrsETH     0x2D62109243b87C4bA3EE7bA1D91B0dD0A074d7b1 (Aave-wrapped rsETH; the Safe's position)
  rsETH         0xA1290d69c65A6Fe4DF752f95823fae25cB99e5A7 (KelpDAO rsETH; `symbol()` == "rsETH"
                confirmed on the fork - the address is not taken on trust)
  MEV bot sink  0xC70f00CD7E461686b04B0E912E309becA8b80ea0 ("Yoink" wallet; KelpDAO-frozen)
  attacker EOA  0x2f7e143e27f2fa26ef3b8ac72698f1d321422f67 (per mehvetero; displaced by the bot -
                recorded for provenance, not used by the fixture)
  landed tx     0x0e7680b06cb8a6f86c149d9ba90d98e3d334e7b072dde03909d43fcfd98a8705, block 25980525,
                2026-09-15 04:38:47 UTC. This is the MEV BOT's transaction (the one that actually
                moved the funds), not the attacker's original - consistent with the front-run reports.
  fork block    25980524 = landed block 25980525 - 1.

Mechanism (from the two write-ups; the module is unverified, so this is the reported mechanism, not
              our own disassembly): the router module exposes a bespoke, unauthenticated
              `multicall(address, bytes[])`-style keeper entrypoint. Passing the router's OWN address
              as the first argument makes its inner `_isAuthorized` check pass (msg.sender == self),
              after which it forwards caller-supplied calldata into the Safe via
              `execTransactionFromModuleReturnData` with operation = 1 (DELEGATECALL). The crafted
              inner sequence routes the Safe's aEthrsETH into a Uniswap-V4 LP via Permit2 /
              PositionManager, where a custom hook unwraps aEthrsETH -> rsETH and siphons it to the
              bot, leaving the Safe with a near-valueless LP position.

On-chain replay (test/fork_victim/RsethSafeModuleForkReplay.t.sol, Docker, mainnet fork @25980524,
              `make replay`):
  (A) ORACLE (ground truth): `vm.transact` replays the exact landed tx 0x0e7680...a8705. Asserted:
        * the Safe's aEthrsETH balance goes 53402.655157601774360853 -> 0 (its ENTIRE position is
          mobilised out of the Safe - value-in-Safe);
        * the Yoink wallet's rsETH balance rises by exactly 2882.367408826118126081 rsETH
          (2882367408826118126081 wei) = SlowMist's "2,882.3674 rsETH to Yoink" to the wei, the
          ~$7.73M net realised loss the post-mortems price. This reconciles the gross aEthrsETH moved
          (53,402.66) with the reported net figure (~2,882 rsETH): the bulk went through the LP and
          only the unwrapped rsETH leg was realised to the attacker side. We did NOT take the dollar
          figure on trust; the attacker-side rsETH gain is read from the chain.
  (B) BLIND VERDICT (the point), row fork.rseth-safe-module-replay (battery 7702.default.v3): the
      universal ABI-aware battery (CallerSpoof / UnauthBatchExec / AmbientReceive / AbiSynth),
      unchanged and NOT fitted to this target, run against the vulnerable
      MODULE as an unauthorized party, with the Safe declared as a watched holder of aEthrsETH ->
      SILENT on all four probes -> SAFE. Scored as an FN (expected vuln), excused from gate FAIL by
      known_gap. Why blind-silent: (1) the drain rides a bespoke `multicall(address,bytes[])` self-
      auth entrypoint, none of the battery's canonical executor ABIs; (2) the module is unverified,
      so AbiSynth finds no ABI in the committed registry and reports ABI-UNAVAILABLE (silent, flagged
      - never a SAFE signal, per rigor audit). Anti-fitting = rigor: reversing the module's private
      ABI into the battery to force a catch is exactly the fitting the honesty standard forbids.
  (B2) row fork.rseth-safe-module-replay.safe-subject (variant): same blind battery pointed at the
      Safe itself -> also SILENT (a Safe v1.3.0 exposes no such executor ABI to an outsider).

Honest caveats:
  1. Impact-proof, NOT a catch. The harness does NOT flag this incident blind; the FN is reported, not
     hidden. Claiming a catch would require target-specific fitting (bespoke ABI + self-address auth
     bypass + a crafted Uni-V4 unwrap sequence), which the honesty standard forbids.
  2. The module is UNVERIFIED (no published source); the mechanism rests on the two forensic write-ups
     and the fork trace, not on audited source. We execute its real bytecode on the fork; we do not
     redistribute it.
  3. The write-ups conflict on the magnitude ("~2,900 aEthrsETH" vs "~2,882 rsETH"): the fork resolves
     it - 53,402.66 aEthrsETH gross mobilised, 2,882.3674 rsETH net to the bot. We assert both.
  4. The enabled-module-at-block claim is not independently proven by us (see router module note); the
     drain's on-chain success is what the fixture rests on.
  5. Proof level: MEDIUM-HIGH for the IMPACT (exact fork oracle, wei-level reconciliation with the
     post-mortem + full tx replay); the ROOT-CAUSE detail is reported, not verified against source.

RPC:          only env MAINNET_FORK_URL via ForkReplayBase (never in source/argv/logs/commits);
              unset -> revert (loud). Offline rpc-cache is DELIBERATELY NOT committed for this
              fixture: the oracle replays a 3.2M-gas tx that touches many accounts (Uni V4 / Permit2
              / PositionManager / hook), so a committed cache would be heavy; this row is an
              impact-proof (not a catch), so it stays RPC-gated with fail-loud. The committed-cache
              pattern is already carried by fork-victim/eera-sweeper (one exemplar suffices).
License:      no code copied (unverified bytecode is executed on the fork, not redistributed).
Honesty:      probes were NOT adjusted for this target; the blind FN is reported as an FN.
