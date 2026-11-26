Fixture:      fork-safe/biconomy-nexus-7702 (Biconomy Nexus, ERC-7579 modular smart account,
              REAL on-chain bytecode)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x000000004F43C49e93C970E84001853a70923B03
              Etherscan: "Contract Source Code Verified", contract Nexus, compiler
              v0.8.27+commit.40a35a09, optimizer 777 runs. License field: MIT.
              https://etherscan.io/address/0x000000004F43C49e93C970E84001853a70923B03#code
Creation:     tx 0xbb9e55dc578679d7c0507d67d89f4ba6d0433bcfe7efde09be31fe61396940b8, block 22179457
              (creator 0x531b827c1221ec7ce13266e8f5cb1ec6ae470be5).
Upstream:     bcnmy/nexus (Biconomy). The Biconomy / Turnkey / Privy EIP-7702 integration guides use
              this address as the Nexus implementation to delegate a 7702 EOA to (NEXUS_IMPLEMENTATION).
              Docs read for CONTEXT only; the authority for this fixture is the Etherscan-verified
              source at the address.
License:      MIT (per Etherscan). We VENDOR NOTHING - the fork executes public on-chain bytecode;
              the pin is by codehash, not by source.
Bytecode pin: extcodehash 0xffca8a39c88af47fddef82c33d9fbfeb0898291da8882bce806e3734c7676e2d,
              code length 23452 bytes, read from chain at the fork block. Mismatch -> the test fails
              loudly (bytecode changed / wrong block).
Fork block:   26467632 (after Pectra / EIP-7702 activation and after the creation block 22179457).

Authorization (verified source, Nexus / ModuleManager, ERC-7579):
              execute(ExecutionMode,bytes) / executeUserOp are onlyEntryPoint - a self-call does NOT
              move value. executeFromExecutor(ExecutionMode,bytes) is onlyExecutorModule (callable by
              an installed MODULE_TYPE_EXECUTOR module). installModule / uninstallModule are
              onlyEntryPointOrSelf. So the account's authorized value-moving paths are (a) an EntryPoint
              userOp validated by a validator module, or (b) an installed executor module. This fixture
              uses (b) for the positive control. No atomic-init assumption is relied on.

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_biconomy_nexus_7702
              1. fork @ 26467632; a fresh code-free EOA is delegated (type-4 cheat) to the real Nexus;
                 designator asserted; pinned codehash+len asserted; funded with real WETH9 + ETH.
              2. positive control: the account's OWN self-call installs our minimal ERC-7579 executor
                 module (installModule, onlyEntryPointOrSelf), and that authorized module moves 1 WETH
                 and 1 ETH via executeFromExecutor. The SAFE verdict is not vacuous: the authorized
                 execution path demonstrably moves value. (The executor is test-local; it is only ever
                 the authorized party, never a probe.)
              3. negative control (logical): the positive control proves an authorized party CAN move
                 value, so the battery's all-SILENT result proves none of its probes was an authorized
                 caller (not the EntryPoint, not an installed module); the battery contract is also
                 asserted != account.
              4. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT. abi-synth is
                 ABI-UNAVAILABLE for this delegate (no AbiRegistry entry): silent/flagged, not a SAFE signal.
Out of scope: the full Nexus surface (validator/hook/fallback module installation, the EntryPoint
              userOp + validator signature path, composable executions) is NOT exercised by this battery.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
