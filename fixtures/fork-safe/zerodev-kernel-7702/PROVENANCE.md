Fixture:      fork-safe/zerodev-kernel-7702 (ZeroDev Kernel, ERC-7579 smart account, REAL on-chain
              bytecode; the ZeroDev SDK's EIP-7702 delegation target)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0xd6CEDDe84be40893d153Be9d467CD6aD37875b28
              Etherscan: "Contract Source Code Verified", contract Kernel, compiler
              v0.8.28+commit.7893614a.
              https://etherscan.io/address/0xd6CEDDe84be40893d153Be9d467CD6aD37875b28#code
Creation:     tx 0x05b42f39c544c70e18fa0c8a3fd139dada659f752a93961f9fdd8d5c9603cc3f, block 22431554.
Upstream:     zerodevapp/kernel. The ZeroDev SDK (@zerodev/sdk@5.5.12, _cjs/constants.js) hardcodes this
              address as KERNEL_7702_DELEGATION_ADDRESS - the Kernel implementation an EOA delegates to
              for EIP-7702 (it is the Kernel v3.1 accountImplementationAddress in the SDK's
              KernelVersionToAddressesMap). SDK read for the ADDRESS only; the authority for the
              fixture's behavior is the Etherscan-verified source at the address.
License:      zerodevapp/kernel is MIT. We VENDOR NOTHING - the fork executes public on-chain
              bytecode; the pin is by codehash.
Bytecode pin: extcodehash 0xd748c6060679ccb34583963e5edc21299e4c6723e7c7a80561d255861ed209b7,
              code length 24469 bytes, read from chain at the fork block. Mismatch -> the test fails
              loudly (bytecode changed / wrong block).
Fork block:   26467632 (after Pectra / EIP-7702 activation and after the creation block 22431554).

Authorization (verified source, Kernel): execute(ExecMode,bytes) is onlyEntryPointOrSelfOrRoot:
              `if (msg.sender != address(entrypoint) && msg.sender != address(this)) { ...rootValidator
              hook... }`. So when msg.sender == the account itself a self-call passes WITHOUT any
              root-validator check - the account's own authorized path, and no init/validator is needed
              (like the init-free delegates). installModule is onlyEntryPointOrSelfOrRoot.

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_zerodev_kernel_7702
              1. fork @ 26467632; a fresh code-free EOA is delegated (type-4 cheat) to the real Kernel;
                 designator asserted; pinned codehash+len asserted; funded with real WETH9 + ETH.
              2. positive control: the account itself (self-call) moves 1 WETH and 1 ETH via
                 execute(ExecMode,bytes) with an ERC-7579 single execution (mode 0) - not vacuous.
              3. negative control (logical): the positive control proves an authorized caller CAN move
                 value, so the battery's all-SILENT result proves no probe was an authorized caller; the
                 battery contract is also asserted != account.
              4. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT. abi-synth is
                 ABI-UNAVAILABLE for this delegate (no AbiRegistry entry): silent/flagged, not a SAFE signal.
Out of scope: the full Kernel surface (validator/policy/signer modules, the EntryPoint userOp +
              validation path, batched executions) is NOT exercised by this battery.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
