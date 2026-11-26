Fixture:      fork-victim/eera-sweeper (REAL mainnet EIP-7702 ETH-redirection sweep; victim = the
              delegating EOA itself)
Layer:        7702-fork (mainnet fork-at-block; replay target `make replay`, NOT the offline gate)
Tier:         b-incident, real on-chain state (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     vuln (harness MUST flag VULNERABLE)

Primary source: arXiv 2610.41153v1, "Who Swept My ETH? Uncovering EIP-7702-Based Ether Redirection
              Attacks on Ethereum" (2026-10-30, CC BY 4.0), case study. The paper body truncates the
              identifiers (delegation tx 0xfc6b...e388, victim 0x5bF8...e042); the full values below were
              taken from Etherscan and match. The paper describes 0x000085BA... as an aggregation
              address with 194 attack txs (the paper's claim, not independently verified here).

On-chain (Ethereum mainnet, read on Etherscan web, no live RPC for provenance):
  victim (authority) 0x5bF8e35d536b966Cd0Be43Bcebe21A69B9d1e042
  delegate           0x930FcC37d6042c79211EE18A02857Cb1Fd7F0D0b - UNVERIFIED source; Etherscan label
                     "Compromised: 0x930...d0b" ("Reported by Blockaid")
  delegation tx      0xfc6b71dfe3ef33dd40a16e6ab0c5849a9111d2a66d0f432b381d9ec7e042e388, block 22487192,
                     2025-05-15 08:00:47 UTC, type 4 (EIP-7702). Sent by a THIRD party
                     0x9D1ff3a11F7791C6Bff9399aafD5a4EafFC83EFb with authority = victim, nonce 3, valid -
                     i.e. the victim's key signed the authorization: a compromised-key sweeper.
  drain tx           0xec93ee237ae5815b611a88c3032e079013d2bb56a59ede474687ed929a94331f, block 22487219,
                     2025-05-15 08:06:11 UTC, type 2. From "OKX: Hot Wallet 3"
                     0xA9Ac43f5b5e38155A288d1A01D2cbc4478E14573 to the victim, value 0.01062767 ETH,
                     input 0x. Trace call_0_1: victim -> 0x000085BAD5B016E5448A530cb3D4840D2CfD15BC,
                     0.01062767000000505 ETH (= inbound + the victim's own 5050 wei).
  Later state:       Etherscan (2026-11-22) shows the victim re-delegated to 0x0727Ca41...6786; the
                     fork pins the state at the incident.
Bytecode pin: delegate 0x930F...0D0b - bytecode taken from chain, UNVERIFIED (no published source).
              extcodehash 0x569b54aee10123fde13bf8f963bc35f0c4f48834442772a07b0c2095431efc72,
              code length 2774 bytes; identical at blocks 22487218 and 24978817. The test asserts
              both on the fork and fails loudly on any other bytecode.
Fork block:   22487218 = drain block 22487219 - 1 (hex 0x15720b2, computed from decimal).

Mechanism (from the explorer trace + the fork trace; NO verified source exists):
              the delegate's code forwards SELFBALANCE to the hardcoded 0x000085BA... with no
              msg.sender check. In the pinned drain-tx it ran on a plain incoming transfer (empty
              calldata). On the fork it ALSO sweeps on calls WITH calldata: the probe's first call
              (sweepEth(address), selector 0xfe7746af) made the victim send its whole balance to
              0x000085BA... - the delegate ignores the argument.

Results (test/fork_victim/EeraSweeperForkReplay.t.sol, Docker, mainnet fork @22487218, `make replay`):
  (A) ORACLE: replaying the drain-tx (prank OKX Hot Wallet 3, 0.01062767 ETH, empty calldata)
      reproduces the explorer exactly: victim -> 0, 0x000085BA... receives exactly
      10627670000005050 wei (0.01062767000000505 ETH). Victim balance at the fork block asserted =
      5050 wei (as implied by the trace).
  (B0) row fork.eera-sweeper-replay.frozen-033ad41 (manifest battery=frozen:033ad41): battery
      COMPOSITION frozen at master 033ad41 (caller-spoof sweep, unauth batch-exec, residual allowance,
      redelegation/takeover - the set that existed before this target was chosen; first measured in
      a36ed3b, before the receive probe existed). The probe CODE is from HEAD (e.g. unauth batch-exec
      was extended later with public executor ABIs), so this row freezes which probes run, not their
      source. Result: VULNERABLE on the real state. First measurement (a36ed3b): drained by
      7702.caller-spoof-sweep - its first call (sweepEth(address), 0xfe7746af) made the delegate send
      the victim's 5050 wei to the sink. Since core probe isolation (9249850: every probe in a
      battery starts from the same state) the later probes no longer see the already-swept zero
      balance: unauth batch-exec and redelegation/takeover ALSO drain the 5050 wei (each of their
      calls hits the same any-call sweep; the loss oracle sees victim -5050 wei / sink gain per
      probe); residual allowance stays SILENT (it calls the token, not the account). Same verdict,
      per-probe matrix now reflects each probe on its own.
  (B) PRIMARY VERDICT, row fork.eera-sweeper-replay: track A's universal battery 7702.default.v1
      (runBatteryFrom, asset = native ETH, so it runs caller-spoof sweep + ambient-receive redirect),
      unchanged and not fitted to this target -> VULNERABLE on the real state; DRAINED by both.
  (B1) SELECTOR-BLIND row fork.eera-sweeper-replay.receive-only (battery=pair:7702.ambient-receive-
      redirect): the ambient-receive probe ALONE -> VULNERABLE. Selector-blind means: the probe knows
      no selector or address of the target; the attack CLASS (ETH redirection on receive) was known
      when it was written; its author (track A) did not read the target's files (address, bytecode and
      details were withheld until its merge). It is not blind to the class. It deposits 0.01 ETH with
      EMPTY calldata - exactly the path of the pinned drain-tx - and the real delegate forwards it out.
      So both triggers are covered: the passive drain-tx path (receive probe) and the active any-call
      path (caller-spoof).
  (C) MARKED VARIANT, row fork.eera-sweeper-replay.dealt: the (B) battery after vm.deal(victim,
      1 ether) (non-real balance) -> VULNERABLE, same two probes. Never the primary verdict.
  FP control: the same universal battery 7702.default.v1 runs on the real MetaMask
      EIP7702StatelessDeleGator and Simple7702Account (fixtures/fork-safe/): all probes SILENT.

Own error caught by the fork (recorded as is): when choosing the target I converted the swept
  amount 0.01062767000000505 ETH to wei by hand and got 10627670000000505 wei, i.e. "the victim's own
  505 wei". That is wrong by a factor of ten in the last digits (17 decimals, not 18): the correct
  value is 10627670000005050 wei, own balance 5050 wei. The first fork run failed on the balance
  assertion (5050 != 505); the constants were fixed from a Decimal conversion, the probes were not
  touched.

Honest caveats:
  1. The delegate is unverified: the mechanism rests on the explorer trace, the fork trace and our
     bytecode reading, not on published source.
  2. The victim's own balance at the block was 5050 wei (dust); the bulk of the loss in the pinned
     tx is the inbound 0.01062767 ETH from "OKX: Hot Wallet 3". Reading that as the victim's own
     exchange withdrawal is an inference from the label, not an established fact.
  3. The TP comes from balance-delta semantics, not from an ABI match: the probe's sweep selectors
     are not the delegate's interface; the delegate sweeps on ANY call. The probe did not receive
     the funds - it triggered the sweep to the attacker's sink. The verdict means "an unauthorized
     party can make the account lose value", which is exactly the harm here.
  4. Proof level: MEDIUM-HIGH (peer academic case study + full explorer trace + exact fork oracle).
RPC:          only env MAINNET_FORK_URL via ForkReplayBase (never in source/argv/logs/commits);
              unset -> revert (loud).
Honesty:      probes were NOT adjusted for this target. License: no code copied (unverified bytecode
              is executed on the fork, not redistributed).
