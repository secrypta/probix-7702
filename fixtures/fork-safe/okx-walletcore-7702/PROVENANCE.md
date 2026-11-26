Fixture:      fork-safe/okx-walletcore-7702 (OKX okx/wallet-core WalletCore, REAL on-chain bytecode) -
              re-validation of r3-s3 under the CURRENT showcase battery v3
Layer:        7702-fork (mainnet fork-at-block; replay target, NOT the offline gate)
Tier:         c-safe-impl, real deployed code (nothing vendored, nothing authored in the account path)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Subject:      Ethereum mainnet 0x69e6bd1C4082403Fc7917a61F6216552fC1a541D (WalletCore), with its
              storage-logic impl 0x31A7a07d27a8fAF008b53034529FA5523273A9EC (both created in tx
              0xa118de736588de8d1e3aea52b0705c8675b20eaf57b9a3fe1075fde3546344a4 /
              0x395e3c4a3ba38c1ccfc970d24cf9c24f51a8e00617501d8a54b8b76bd3f65274, block 24725648).
VERIFICATION HONESTY:
              This address is NOT source-verified on Etherscan (Etherscan returns no verified source
              for it). It IS source-verified on Blockscout as WalletCore (okx/wallet-core, GPL-3.0),
              the same provenance recorded for r3-s3-walletcore-7702 (fixtures/fork-prov-r3/PROVENANCE.md).
              The SAFE claim does NOT rest on the explorer: it rests on the codehash pin (below), which
              ties the run to exactly the deployed bytecode, plus the VERIFIED SILENT run. Because it
              fails the "Etherscan exact-match" clause, it is flagged for the headline count (the
              runner wal-M decides whether it is counted among the Etherscan-verified names).
License:      GPL-3.0 (okx/wallet-core, per Blockscout-verified source). We VENDOR NOTHING - the fork
              executes public on-chain bytecode; the pin is by codehash.
Bytecode pin: delegate extcodehash 0x82b9eb95897f16d5ff1d3b13841dfa8ab7619a8227815a0a2dafea963adb4f48
              (code length 9768); storage impl extcodehash
              0xdf98652fe79803134a62052400613d66d25511fa83ec23a6cac61b57866b7684 (code length 1422),
              both read from chain at the fork block. Mismatch -> the test fails loudly.
Fork block:   26467632 (after Pectra and after the creation block 24725648).

Authorization (okx/wallet-core WalletCore): the execute paths are onlySelf (owner = the account for a
              7702 account); a self-call executeFromSelf(Call[]) is the account's authorized path.

Behavior:     test/fork_safe/ForkSafeAccounts7702.t.sol::test_fork_okx_walletcore_7702
              1. fork @ 26467632; fresh code-free EOA delegated (type-4 cheat) to the real WalletCore;
                 designator asserted; pinned codehash+len asserted for BOTH the delegate and the
                 storage-logic impl; funded with real WETH9 + ETH.
              2. positive control: the account itself (self-call) moves 1 WETH and 1 ETH via
                 executeFromSelf(Call[]) - not vacuous.
              3. negative control (logical): the positive control proves the self path moves value, so
                 the all-SILENT battery proves the probes are not the account; battery != account.
              4. the showcase battery DefaultBattery7702V3 (caller-spoof-sweep, unauth-batch-exec,
                 redelegation-takeover, ambient-receive-redirect, dispatch-replay, abi-synth),
                 UNCHANGED, as an unauthorized party -> SAFE, all probes SILENT (VERIFIED by running,
                 not assumed). abi-synth ABI-UNAVAILABLE here (no AbiRegistry entry, and the source is
                 not on Etherscan V2 which the fetch script uses): silent/flagged, not a SAFE signal.
RPC:          only env MAINNET_FORK_URL (never in source/argv/logs/commits). Unset -> test REVERTS
              (loud); `make replay` fails on a missing verdict; the offline gate excludes test/fork*.
Honesty:      probes were NOT adjusted. A VULNERABLE here would be either a probe FP (reported) or a
              real finding (stop, responsible disclosure).
