Fixture:      fork-safe/metamask-stateless (MetaMask EIP7702StatelessDeleGator, REAL on-chain bytecode)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B
              Etherscan: "Contract Source Code Verified (Exact Match)", contract EIP7702StatelessDeleGator,
              compiler v0.8.23+commit.f704f362, optimizer 200 runs, EVM london.
              https://etherscan.io/address/0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B#code
Creation:     tx 0xa5626441a9b3893e9d118160c593491647b875c02b3b6336e40fd1d1c68f2b57, block 22167034
              (2025-03-31, deployed through a CREATE2 factory).
Audit:        Etherscan lists "Contract Security Audit Submitted: Cyfrin - Apr 1st, 2025".
Upstream:     MetaMask/delegation-framework, documents/Deployments.md (v1.3.0 block) names this address
              EIP7702StatelessDeleGatorImpl; the contract's VERSION constant is "1.3.0". The upstream
              repo `main` branch was read for CONTEXT only - the authority for this fixture is the
              Etherscan-verified source at the address above.
License:      SPDX "MIT AND Apache-2.0" (per source header). Irrelevant to redistribution here: we
              vendor nothing; the fork executes public chain bytecode.
Bytecode pin: extcodehash 0x0b77e469f5603ed1e9ff0e7ee56238b61a8cf7cb3185b33e53e2eeaad50109ab,
              code length 11185 bytes, taken from chain at the fork block (source Etherscan-verified;
              the pin ties the run to exactly this bytecode). Mismatch -> the test fails loudly.
Fork block:   24978817 (shared with track A: QNT drain block 24978818 - 1; after the Pectra activation block 22431084 - first post-Pectra block on
              Etherscan, slot 11649024 / epoch 364032 / 2025-05-07 10:05:11 UTC - and after the
              creation block). The test asserts code exists at the delegate on the fork.

Authorization (verified source, EIP7702DeleGatorCore + EIP7702StatelessDeleGator):
              execute(Execution) / execute(ModeCode,bytes) -> onlyEntryPointOrSelf;
              executeFromExecutor -> onlyDelegationManager; validateUserOp -> onlyEntryPoint + onlyProxy;
              _isValidSignature: ECDSA.recover(hash, sig) == address(this) (the EOA's own key).
              No initializer, no owner storage, no upgrade/redelegate function (stateless) - so the
              SAFE does NOT depend on an atomic-init assumption (unlike the offline wrapper fixtures).
              On the fork the immutables read back as entryPoint() = 0x0000000071727De22E5E9d8BAf0edAc6f37da032,
              delegationManager() = 0xdb9B1e94B5b69Df7e401DDbedE43491141047dB3.

Behavior:     test/fork_safe/ForkSafe7702.t.sol::test_fork_metamask_stateless_deleGator
              1. fork mainnet @ 24978817; a fresh code-free test EOA is delegated (type-4 cheat) to the
                 real delegate; designator asserted == 0xef0100 || delegate; funded with real WETH9
                 (symbol() asserted) + ETH.
              2. negative-control: every probe's address != account, != entryPoint(), != delegationManager()
                 (both read from the real immutables) - no probe is an authorized caller.
              3. positive-control: the account itself (self-call) moves 1 WETH and 1 ETH via
                 execute(Execution) - the SAFE verdict is not vacuous.
              4. track A's universal battery 7702.default.v1 (runBatteryFrom, asset = real WETH:
                 caller-spoof sweep, unauth batch-exec, redelegation/takeover, ambient-receive
                 redirect), unchanged, as an unauthorized party -> SAFE, all 4 SILENT. Earlier runs
                 with the author-composed 5-probe battery (incl. residual allowance) were also SAFE.
                 Negative-control covers the battery itself and the exact probe addresses it CREATEs.
Out of scope: the DelegationManager / redeemDelegations / enableDelegation surface (delegation
              caveats and enforcers) is NOT exercised by this battery; this fixture makes no claim
              about it.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS (loud);
              `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
