Fixture:      fork-safe/alchemy-light-account-v2 (Alchemy LightAccount v2.0.0, ERC-4337 smart account,
              REAL on-chain bytecode)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x8E8e658E22B12ada97B402fF0b044D6A325013C7
              Etherscan: "Contract Source Code Verified", contract LightAccount, compiler
              v0.8.23+commit.f704f362, optimizer 10000000 runs, EVM paris.
              https://etherscan.io/address/0x8E8e658E22B12ada97B402fF0b044D6A325013C7#code
Creation:     tx 0xce7536b40a52b5523bea2ce810ea0211aba827489cf33129f825dbbf2c200c19, block 19736847.
Upstream:     alchemyplatform/light-account. Alchemy's "Smart contract deployments" docs name this
              address LightAccount v2.0.0 (the LightAccount implementation; same address across EVM
              chains via CREATE2). Docs read for CONTEXT only; the authority for this fixture is the
              Etherscan-verified source at the address.
License:      SPDX GPL-3.0 (Alchemy light-account; the verified source bundle also contains MIT files).
              Irrelevant to redistribution here: we VENDOR NOTHING - the fork executes public on-chain
              bytecode, and the pin is by codehash. Copyleft is acceptable for a fork-pinned control.
Bytecode pin: extcodehash 0x93563051640d022f823d78ff93a9375f9e846cfc6035a983882f4a0dd7889531,
              code length 7997 bytes, read from chain at the fork block. Mismatch -> the test fails
              loudly (bytecode changed / wrong block).
Fork block:   26467632 (after Pectra / EIP-7702 activation and after the creation block 19736847).

Authorization (verified source, LightAccount): execute / executeBatch are onlyAuthorized
              (msg.sender == owner() || msg.sender == entryPoint()). LightAccount explicitly REJECTS
              owner == address(this), so a 7702 account cannot own itself; the realistic owner is a
              SEPARATE signer. The test sets it via the real initialize(address) and the positive
              control is driven by that owner. (This models LightAccount used as a 7702 delegate with
              an external signer as owner.)

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_alchemy_light_account_v2
              1. fork @ 26467632; a fresh code-free EOA is delegated (type-4 cheat) to the real
                 LightAccount; designator asserted; pinned codehash+len asserted; funded with real
                 WETH9 + ETH.
              2. the real initialize(address) sets owner = a separate signer (owner() asserted). The
                 account is a realistically initialized wallet.
              3. positive control: that owner moves 1 WETH and 1 ETH via execute(address,uint256,bytes)
                 - the SAFE verdict is not vacuous.
              4. negative control: the owner is an authorized caller; the test asserts no probe address
                 equals the owner, and (logical) the battery's all-SILENT result proves the probes are
                 not the owner / EntryPoint - had a probe been the owner it would have moved value.
              5. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT. abi-synth is
                 ABI-UNAVAILABLE for this delegate (no AbiRegistry entry): silent/flagged, not a SAFE signal.
Out of scope: the LightAccount owner-transfer / 1271 / EntryPoint userOp surfaces are NOT exercised.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
