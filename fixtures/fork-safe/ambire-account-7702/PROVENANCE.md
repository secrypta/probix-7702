Fixture:      fork-safe/ambire-account-7702 (Ambire AmbireAccount7702, REAL on-chain bytecode) -
              re-validation of prov-pr04 under the CURRENT showcase battery v3
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x5A7FC11397E9a8AD41BF10bf13F22B0a63f96f6d
              Etherscan: "Contract Source Code Verified", contract AmbireAccount7702, compiler
              v0.8.19+commit.7dd6d404. (SPDX header AGPL-3.0.)
              https://etherscan.io/address/0x5A7FC11397E9a8AD41BF10bf13F22B0a63f96f6d#code
Creation:     tx 0x0cd7402ca25d87aae0e02504c1fbb7ecea68f0381d21dd2f42053a9fd245a150, block 22330056.
Upstream:     AmbireTech. Same subject as prov-pr04-ambire-account-7702; this fixture re-runs it
              under the showcase battery v3 (previously it was scored under the frozen battery).
License:      AGPL-3.0 (source header). We VENDOR NOTHING - the fork executes public on-chain
              bytecode; the pin is by codehash. Copyleft is acceptable for a fork-pinned control.
Bytecode pin: extcodehash 0x386e55cb86f9a31fdb7926ceab54847aa4542b7a0517216144a956982a21ade3,
              code length 11162 bytes, read from chain at the fork block. Mismatch -> fails loudly.
Fork block:   24978817 (shared with ForkSafe7702 / prov-pr04; after Pectra and after creation 22330056).

Authorization (verified source, AmbireAccount7702): for a 7702 account privileges(address(this)) is the
              root marker, so a self-call executeBySelf(Call[]) is the account's own authorized path.
              AmbireAccount7702 also grants EntryPoint v0.7 0x0000000071727De22E5E9d8BAf0edAc6f37da032 a
              privilege (an authorized caller).

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_ambire_account_7702
              1. fork @ 24978817; fresh code-free EOA delegated (type-4 cheat) to the real Ambire;
                 designator asserted; pinned codehash+len asserted; funded with real WETH9 + ETH.
              2. positive control: the account itself (self-call) moves 1 WETH and 1 ETH via
                 executeBySelf(Call[]) - not vacuous.
              3. negative control: EntryPoint v0.7 is the authorized caller; the test asserts no probe
                 equals it, and (logical) the all-SILENT battery proves the probes are not authorized.
              4. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT (VERIFIED by running,
                 not assumed). abi-synth ABI-UNAVAILABLE here (no AbiRegistry entry): silent/flagged.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
