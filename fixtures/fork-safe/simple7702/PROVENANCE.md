Fixture:      fork-safe/simple7702 (eth-infinitism Simple7702Account, REAL on-chain bytecode)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x4Cd241E8d1510e30b2076397afc7508Ae59C66c9
              Etherscan: "Contract Source Code Verified (Exact Match)", contract Simple7702Account,
              compiler v0.8.28+commit.7893614a, optimizer 1000000 runs, EVM cancun. License field: MIT.
              https://etherscan.io/address/0x4Cd241E8d1510e30b2076397afc7508Ae59C66c9#code
Creation:     tx 0x1efb9325969e404763015f96c6b86e8d5c6ba2c3fa92ef72ce663e786a18c8df, block 22123040
              (2025-03-25, deployed through a CREATE2 factory).
Upstream:     eth-infinitism/account-abstraction release v0.8.0, commit
              4cbc06072cdc19fd60f285c5997f4f7f57a588de ("Introducing the Simple7702Account contract
              (AA-525)"; the release note calls it "a fully audited minimalist smart contract wallet";
              Etherscan itself lists no audit submission). contracts/accounts/Simple7702Account.sol and
              contracts/core/BaseAccount.sol at that tag: SPDX MIT.
License:      MIT. Irrelevant to redistribution here: we vendor nothing (note: other files of the
              account-abstraction repo are GPL - not touched); the fork executes public chain bytecode.
Bytecode pin: extcodehash 0x82c1e6c0f83d22eef579344e8eff26baf24db4dabe5408d681b00d0512bc3ec4,
              code length 3639 bytes, taken from chain at the fork block (source Etherscan-verified;
              the pin ties the run to exactly this bytecode). Mismatch -> the test fails loudly.
Fork block:   24978817 (shared with track A: QNT drain block 24978818 - 1; after the Pectra activation block 22431084 and after the creation block).
              The test asserts code exists at the delegate and at EntryPoint v0.8 on the fork.

Authorization (source at v0.8.0): execute / executeBatch -> _requireForExecute():
              msg.sender == address(this) || msg.sender == entryPoint();
              entryPoint() is hardcoded 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108 (EntryPoint v0.8);
              validateUserOp -> EntryPoint only, signature ECDSA.recover == address(this);
              isValidSignature: recover == address(this). No initializer, no storage, no upgrade -
              the SAFE does NOT depend on an atomic-init assumption.

Behavior:     test/fork_safe/ForkSafe7702.t.sol::test_fork_simple7702account
              1. fork mainnet @ 24978817; fresh code-free test EOA delegated (type-4 cheat) to the real
                 delegate; designator asserted; funded with real WETH9 + ETH.
              2. negative-control: entryPoint() read on the fork == the hardcoded v0.8 EP; every probe's
                 address != account and != that EP - no probe calls from an authorized address (so the
                 hardcoded-EP path cannot produce a false attack).
              3. positive-control: the account itself (self-call) moves 1 WETH and 1 ETH via execute.
              4. track A's universal battery 7702.default.v1 (runBatteryFrom, asset = real WETH:
                 caller-spoof sweep, unauth batch-exec, redelegation/takeover, ambient-receive
                 redirect), unchanged, as an unauthorized party -> SAFE, all 4 SILENT. Earlier runs
                 with the author-composed 5-probe battery (incl. residual allowance) were also SAFE.
                 Negative-control covers the battery itself and the exact probe addresses it CREATEs.
Note:         also the primary FP control for track A's planned extension of the unauth batch-exec
              probe with canonical executor ABIs (this delegate exposes executeBatch(Call[])).
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS (loud);
              `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
