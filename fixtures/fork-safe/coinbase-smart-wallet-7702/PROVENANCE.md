Fixture:      fork-safe/coinbase-smart-wallet-7702 (Coinbase Smart Wallet via base/eip-7702-proxy,
              REAL on-chain bytecode; installed through Coinbase's real SIGNED 7702 upgrade)
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Delegate:     Ethereum mainnet 0x7702cb554e6bFb442cb743A7dF23154544a7176C
              Etherscan: "Contract Source Code Verified", contract EIP7702Proxy, compiler
              v0.8.23+commit.f704f362. https://etherscan.io/address/0x7702cb554e6bFb442cb743A7dF23154544a7176C#code
              base/eip-7702-proxy release v1.0.0 (commit df3fe9d) names this EIP7702Proxy; a lightweight
              ERC-1967 proxy for upgrading an EOA to CoinbaseSmartWallet. Coinbase's smart-wallet repo
              WARNS against delegating an EOA directly to the wallet implementation, so the blessed path
              is: delegate to THIS proxy, then a signed setImplementation installs the wallet.
Creation:     EIP7702Proxy tx block 22428095. Auxiliary contracts (same release, all verified, all with
              code at the fork block):
                NonceTracker                0xD0Ff13c28679FDd75Bc09c0a430a0089bf8b95a8 (block 22427536)
                CoinbaseSmartWalletValidator 0x79A33f950b90C7d07E66950daedf868BD0cDcF96 (block 22427820)
                CoinbaseSmartWallet (impl)   0x000100abaad02f1cfC8Bbe32bD5a564817339E72 (block 19791673,
                                             Etherscan "Exact Match", MIT; the validator's pinned
                                             _supportedImplementation, from its constructor args).
License:      EIP7702Proxy / NonceTracker / CoinbaseSmartWalletValidator: SPDX per source (base/
              eip-7702-proxy); CoinbaseSmartWallet: MIT. Irrelevant to redistribution here: we VENDOR
              NOTHING - the fork executes public on-chain bytecode; the pin is by codehash.
Bytecode pin: delegate (EIP7702Proxy) extcodehash
              0x002fe31551358806134e6166961fd583633bcbddd90160af866e0d71c26fcac9, code length 3318
              bytes, read from chain at the fork block. Mismatch -> the test fails loudly. The test
              also asserts the ERC-1967 implementation slot equals the pinned CoinbaseSmartWallet impl
              after the upgrade, tying the run to exactly that wallet bytecode.
Fork block:   26467632 (after Pectra / EIP-7702 activation and after every creation block above).

Setup (the REAL signed upgrade, reproduced; nothing authored):
              1. a fresh code-free EOA is delegated (type-4 cheat) to the EIP7702Proxy; designator
                 asserted == 0xef0100 || proxy; pinned codehash+len asserted; funded with real WETH + ETH.
              2. the EOA (whose key the test holds) signs the EIP7702ProxyImplementationSet digest
                 keccak256(abi.encode(typehash, chainId, proxy, nonce, currentImpl, newImpl=CSW,
                 keccak256(initialize([EOA])), validator, expiry)); setImplementation verifies
                 ECDSA.recover(hash,sig) == the EOA, runs initialize([EOA]) (owner = the EOA), and the
                 CoinbaseSmartWalletValidator reverts unless the installed impl is its pinned
                 CoinbaseSmartWallet AND nextOwnerIndex != 0. Post-state asserted (impl slot = CSW,
                 nextOwnerIndex == 1). So the account is a REALISTICALLY initialized wallet, owner = EOA.

Authorization (CoinbaseSmartWallet, verified source): execute(address,uint256,bytes) /
              executeBatch are onlyEntryPointOrOwner (msg.sender == entryPoint() || isOwnerAddress).
              entryPoint() is EntryPoint v0.6 0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789. The EOA is the
              sole owner, so a self-call (msg.sender == the account) is the account's authorized path.

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_coinbase_smart_wallet_7702
              1-2. fork @ 26467632; delegate + signed upgrade as above (owner = EOA).
              3. positive control: the owner (self-call) moves 1 WETH and 1 ETH via execute - the SAFE
                 verdict is not vacuous (and the account is a fully initialized wallet, not an empty one).
              4. negative control (logical): the positive control proves an authorized caller CAN move
                 value, so the battery's all-SILENT result proves no probe was an authorized caller; the
                 battery contract is also asserted != account, != EntryPoint.
              5. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT. abi-synth is
                 ABI-UNAVAILABLE for this delegate (no AbiRegistry entry): silent/flagged, not a SAFE signal.
Out of scope: the full CoinbaseSmartWallet surface (replayable / cross-chain upgrades, executeBatch via
              EntryPoint, passkey owners, MultiOwnable add/remove) is NOT exercised by this battery.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
