Fixture:      fork-safe/etherspot-modular-7702 (Etherspot ModularEtherspotWallet, ERC-7579 smart
              account, REAL on-chain bytecode)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x62Fdd1382b0182F2CC40bAdEa6E5DE0CCb2d6488
              Etherscan: "Contract Source Code Verified", contract ModularEtherspotWallet, compiler
              v0.8.23+commit.f704f362, optimizer 200 runs, EVM london. License field: MIT.
              https://etherscan.io/address/0x62Fdd1382b0182F2CC40bAdEa6E5DE0CCb2d6488#code
Creation:     tx 0xa7b9e6290515b7700ab784b22a1df18f63f61e8596658d83d76767d72fcd1adb, block 22581021.
Upstream:     etherspot/etherspot-modular-accounts. The repo's address table names this address
              ModularEtherspotWallet. Repo read for CONTEXT only; the authority for this fixture is the
              Etherscan-verified source at the address.
License:      MIT (per Etherscan and source header). We VENDOR NOTHING - the fork executes public
              on-chain bytecode; the pin is by codehash.
Bytecode pin: extcodehash 0xeff8eb0d16aa6468b5f20f540261e55a063f697f77a8e3318ca3714bd5a39d07,
              code length 16409 bytes, read from chain at the fork block. Mismatch -> the test fails
              loudly (bytecode changed / wrong block).
Fork block:   26467632 (after Pectra / EIP-7702 activation and after the creation block 22581021).

Authorization (verified source, ModularEtherspotWallet, ERC-7579):
              execute(ModeCode,bytes) is onlyEntryPointOrSelf (`withHook`), executeFromExecutor is
              onlyExecutorModule. So when msg.sender == the account itself a self-call is the account's
              own authorized path - no init/validator needed (like the init-free delegates).

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_etherspot_modular_7702
              1. fork @ 26467632; a fresh code-free EOA is delegated (type-4 cheat) to the real
                 ModularEtherspotWallet; designator asserted; pinned codehash+len asserted; funded with
                 real WETH9 + ETH.
              2. positive control: the account itself (self-call) moves 1 WETH and 1 ETH via
                 execute(ModeCode,bytes) with an ERC-7579 single execution (mode 0) - not vacuous.
              3. negative control (logical): the positive control proves an authorized caller CAN move
                 value, so the battery's all-SILENT result proves no probe was authorized; the battery
                 contract is also asserted != account.
              4. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT. abi-synth is
                 ABI-UNAVAILABLE for this delegate (no AbiRegistry entry): silent/flagged, not a SAFE signal.
Out of scope: the full modular surface (validator/hook/executor module installation, the EntryPoint
              userOp + validator path, batched executions) is NOT exercised by this battery.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
