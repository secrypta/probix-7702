Fixture:      fork-safe/alchemy-sma7702-v10 (Alchemy Modular Account SemiModularAccount7702 v1.0.0,
              REAL on-chain bytecode)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x69007702764179f14F51cdce752f4f775d74E139
              Etherscan: "Contract Source Code Verified (Exact Match)", contract SemiModularAccount7702,
              compiler v0.8.26+commit.8a97fa7a, optimizer 50000 runs, EVM paris.
              https://etherscan.io/address/0x69007702764179f14F51cdce752f4f775d74E139#code
Creation:     tx 0x71a5f68870c267b38d1732dc36eda29f1b1f4b6eec334b00a5faa4c5cd2c4bac, block 21426419
              (deployed via a CREATE2 factory by 0xddf32240b4ca3184de7ec8f0d5aba27dec8b7a5c).
Upstream:     alchemyplatform/modular-account. Alchemy's "Smart contract deployments" docs name this
              address SemiModularAccount7702 v1.0.0 (the earlier deployment; existing accounts keep
              this delegate, new ones default to v1.1.0 0x77021100...). Docs read for CONTEXT only;
              the authority for this fixture is the Etherscan-verified source at the address.
License:      SPDX GPL-3.0 (Alchemy modular-account; the verified source bundle also contains MIT and
              CC0-1.0 dependency files). Irrelevant to redistribution here: we VENDOR NOTHING - the
              fork executes public on-chain bytecode, and the pin is by codehash, not by source. A
              copyleft licence is acceptable for a fork-pinned SILENT control (guardrail: pin deploy
              bytecode, do not vendor the source).
Bytecode pin: extcodehash 0xecfc0328ce4d953a4d452e11f54b578fa2d7f2f8126246d1120ca24d11845081,
              code length 23741 bytes, read from chain at the fork block. Mismatch -> the test fails
              loudly (bytecode changed / wrong block).
Fork block:   26467632 (after Pectra / EIP-7702 activation and after the creation block 21426419;
              shared with the R4 fork rows). The test asserts code exists at the delegate
              and at EntryPoint v0.7 on the fork.

Authorization (verified source, SemiModularAccount7702 / SemiModularAccountBase):
              identical account family and authority model to v1.1.0 (fixtures/fork-safe/
              alchemy-sma7702-v11/PROVENANCE.md): init-free, the EOA address is the default fallback
              signer for a 7702 account; execute* go through Modular Account v2 runtime validation; a
              self-call (msg.sender == the account) is the account's own authorized path. On the fork
              entryPoint() reads back as EP v0.7 0x0000000071727De22E5E9d8BAf0edAc6f37da032. The SAFE
              does NOT depend on an atomic-init assumption.

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_alchemy_sma7702_v10
              1. fork mainnet @ 26467632; fresh code-free test EOA delegated (type-4 cheat) to the
                 real delegate; designator asserted; pinned codehash+len asserted; funded with real
                 WETH9 (symbol() asserted) + ETH.
              2. positive control: the account itself (self-call) moves 1 WETH and 1 ETH via
                 execute(address,uint256,bytes) - the SAFE verdict is not vacuous.
              3. negative control (logical): as in v1.1.0 - the positive control proves an authorized
                 caller CAN move value, so the battery's all-SILENT result proves no probe was
                 authorized; the battery contract is also asserted != account, != EntryPoint.
              4. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT. abi-synth is
                 ABI-UNAVAILABLE for this delegate (no AbiRegistry entry for its codehash): reported
                 silent/flagged, never a SAFE signal.
Out of scope: the Modular Account validation/module-installation surface is NOT exercised by this
              battery; this fixture makes no claim about it.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
