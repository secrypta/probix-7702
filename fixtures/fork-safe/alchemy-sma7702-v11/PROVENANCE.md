Fixture:      fork-safe/alchemy-sma7702-v11 (Alchemy Modular Account SemiModularAccount7702 v1.1.0,
              REAL on-chain bytecode)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x77021100bD87b7008E5E1989d0eB38555d0d0000
              Etherscan: "Contract Source Code Verified (Exact Match)", contract SemiModularAccount7702,
              compiler v0.8.26+commit.8a97fa7a, optimizer 50000 runs, EVM paris.
              https://etherscan.io/address/0x77021100bD87b7008E5E1989d0eB38555d0d0000#code
Creation:     tx 0xb414583845052baf274b8b6396eb6e1a56a65c7ecbb6e14418769631e3cd906b, block 25698954
              (deployed via a CREATE2 factory by 0xddf32240b4ca3184de7ec8f0d5aba27dec8b7a5c).
Upstream:     alchemyplatform/modular-account. Alchemy's "Smart contract deployments" docs name this
              address SemiModularAccount7702 v1.1.0 and state it is the DEFAULT delegate for new
              EIP-7702 accounts (existing v1.0.0 accounts keep their delegate). Docs read for CONTEXT
              only; the authority for this fixture is the Etherscan-verified source at the address.
License:      SPDX GPL-3.0 (Alchemy modular-account; the verified source bundle also contains MIT and
              CC0-1.0 dependency files). Irrelevant to redistribution here: we VENDOR NOTHING - the
              fork executes public on-chain bytecode, and the pin is by codehash, not by source. A
              copyleft licence is acceptable for a fork-pinned SILENT control (guardrail: pin deploy
              bytecode, do not vendor the source).
Bytecode pin: extcodehash 0x46fc4ecb190e16f7734d2ebe8f7e1d616a1b07c5e7cf1fc5c47dbb4e7c1a7ee0,
              code length 24358 bytes, read from chain at the fork block. Mismatch -> the test fails
              loudly (bytecode changed / wrong block).
Fork block:   26467632 (after Pectra / EIP-7702 activation and after the creation block 25698954; one
              block family later than ForkSafe7702's 24978817 so this delegate has code. Shared with
              the R4 fork rows). The test asserts code exists at the delegate and at
              EntryPoint v0.7 on the fork.

Authorization (verified source, SemiModularAccount7702 / SemiModularAccountBase):
              init-free. The contract doc states: "This account can be used as the delegate contract
              of an EOA with EIP-7702, where address(this) (aka the EOA address) is the default
              fallback signer." execute(address,uint256,bytes) / executeBatch(Call[]) go through
              Modular Account v2 runtime validation (wrapNativeFunction); the fallback signer is the
              EOA's own key. A self-call (msg.sender == the account itself) is the account's own
              authorized path. On the fork entryPoint() reads back as EP v0.7
              0x0000000071727De22E5E9d8BAf0edAc6f37da032. Because the fallback signer defaults to
              address(this), the SAFE does NOT depend on an atomic-init assumption.

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_alchemy_sma7702_v11
              1. fork mainnet @ 26467632; a fresh code-free test EOA is delegated (type-4 cheat) to
                 the real delegate; designator asserted == 0xef0100 || delegate; pinned codehash+len
                 asserted; funded with real WETH9 (symbol() asserted) + ETH.
              2. positive control: the account itself (self-call, msg.sender == account) moves 1 WETH
                 and 1 ETH via execute(address,uint256,bytes) - the SAFE verdict is not vacuous.
              3. negative control (logical): the positive control proves an authorized caller CAN move
                 value here, so the battery's all-SILENT result is itself the evidence that none of its
                 probes was an authorized caller (any probe == account / EntryPoint would have DRAINED
                 exactly as the positive control does). The battery contract is also asserted != account,
                 != EntryPoint.
              4. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT. abi-synth is
                 ABI-UNAVAILABLE for this delegate (no AbiRegistry entry for its codehash): reported
                 silent/flagged, never a SAFE signal.
Out of scope: the Modular Account validation/module-installation surface (installValidation,
              executeWithRuntimeValidation with a signed authorization, the 4337 userOp path) is NOT
              exercised by this battery; this fixture makes no claim about it.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
