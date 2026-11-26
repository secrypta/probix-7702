# prov showcase corpus — verifiable provenance

Real, on-chain EIP-7702 account delegates (and one real incident) used as fork rows. This is
**verifiable provenance** — real addresses, pinned runtime codehashes, reproducible verdicts under
the shipped universal battery — not a pre-registration record and not back-dated. In a history-free
export, timestamps are unverifiable anyway; pinned codehashes + a fixed fork block are the stronger,
checkable claim.

Each runner forks the named chain at the fixed block, asserts the delegate's address, runtime code
length and codehash (a different bytecode fails loudly), then runs the shipped battery as an
unauthorized party. None of this code is vendored or authored by us — all are real deployments.

## SAFE delegates — mainnet @ 24,978,817, battery `7702.default.v1` → SILENT → SAFE
Runner `test/fork_safe/ProvSafe7702.t.sol` (`ProvSafe7702Test`).

| row | delegate | code len | codehash |
|---|---|---|---|
| prov-pr02-calibur-entry | `0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00` | 24504 | `0x7fa1bd2edb51499cb83a324acd9d0f35b31774cf8894e26fc13ac0474f4f57a4` |
| prov-pr03-coinbase-eip7702proxy | `0x7702cb554e6bFb442cb743A7dF23154544a7176C` | 3318 | `0x002fe31551358806134e6166961fd583633bcbddd90160af866e0d71c26fcac9` |
| prov-pr04-ambire-account-7702 | `0x5A7FC11397E9a8AD41BF10bf13F22B0a63f96f6d` | 11162 | `0x386e55cb86f9a31fdb7926ceab54847aa4542b7a0517216144a956982a21ade3` |

(PR-03 also pins the Coinbase impl `0x000100abaad02f1cfC8Bbe32bD5a564817339E72`, validator
`0x79A33f950b90C7d07E66950daedf868BD0cDcF96`, nonce tracker `0xD0Ff13c28679FDd75Bc09c0a430a0089bf8b95a8`
and default receiver `0x2a8010A9D71D2a5AEA19D040F8b4797789A194a9` the same way.)

## SAFE delegates — mainnet @ 26,467,632, battery `7702.default.v1` → SILENT → SAFE
Runner `test/fork_safe/R3Safe7702.t.sol` (`R3Safe7702Test`).

| row | delegate | code len | codehash |
|---|---|---|---|
| r3-s1-utila-7702-delegate | `0x5ac4c3F3d60d9186Baf971Aa1BdA7c3924adec4c` | 9531 | `0xc526bba0122d394192fb85e1a477657e94e6666851b481ef271022d96d6cab57` |
| r3-s2-tangem-7702-gasless-executor | `0xb94B392b61c16Ddb7118849D4970570C07F75dD1` | 8974 | `0x3d2b9b00da33dd27b401a9da7cd6c1a6b49c0599a9d4fe1613116fa3bb865508` |
| r3-s3-walletcore-7702 | `0x69e6bd1C4082403Fc7917a61F6216552fC1a541D` | 9768 | `0x82b9eb95897f16d5ff1d3b13841dfa8ab7619a8227815a0a2dafea963adb4f48` |

`r3-s1-utila.real-account` is the live delegating EOA `0xe82E5Bd9BAeEC7f82cbC149af22F55140F40c106`
(delegation asserted on the fork, nonce 1, code `0xef0100 || Utila`). WalletCore's storage impl
`0x31A7a07d27a8fAF008b53034529FA5523273A9EC` (len 1422, codehash
`0xdf98652fe79803134a62052400613d66d25511fa83ec23a6cac61b57866b7684`) is pinned the same way.
WalletCore source is verified on Blockscout, not Etherscan — see
`fixtures/fork-safe/okx-walletcore-7702/PROVENANCE.md`.

## SAFE delegates — mainnet @ 26,467,632, battery `7702.default.v3` → SILENT → SAFE
Runner `test/fork_safe/R4Safe7702.t.sol` (`R4Safe7702Test`). v3 = v1 battery + the ABI-aware abi-synth probe.

| row | delegate | code len | codehash |
|---|---|---|---|
| r4-s1-batchcall-and-sponsor-v2 | `0x79cD70284eD78fC78e459BDFf06a06177f7375d9` | 7017 | `0xd5363742a4e457864bb0ef02581703495185b933e00bb8b5526ae0c17a11ca35` |
| r4-s2-railgun-relay-adapt-7702 | `0x1F74b4339990Db761bC0168F20D294A3a141497e` | 11349 | `0x180515c990e49ef575023ec42986ea43b07310ed3c17b9583ec5e35c03c79a6f` |
| r4-s3-smart-wallet-entry | `0xe40ccB2D94975c51bff0C004eFDfd9B3a5796fA4` | 23971 | `0x5a15ca888b48a75d9e2ff47dc3442063a3a052b4a709a9bfc8c06219fea16f5f` |
| r4-s4-tk-gas-delegate | `0x955D84139e7621bc571b117D8EB5D28A4A222C6f` | 6707 | `0x2705e45a23a4a009bbef6c4a3a794fa440f942caf6837daf9e06c54f6eb10c78` |

## VULNERABLE incident — Arbitrum One @ 418,626,373, battery `7702.default.v1`
Row `prov-pr01-ipor-fusion`, runner `test/fork_prov/ProvIporArbitrum.t.sol`. IPOR Fusion drain
via a 7702-delegated admin EOA. Admin `0xd8a1087d6bbCd5533F819A4496a06AF452609b99`; delegate
`0xA3CCb120cD4CE39507eDB684d4Ed17aA7194F83c` (codehash
`0xfff2e4604b14da698094e0680bdda829b783aa52d775741447e87b382d1281bc`, len 7146); victim vault
`0xa91267A25939b2B0f046013fbF9597008F7F014b` (codehash
`0xfad9690616ad863f6b0698e426349940f43b5bbbc4f3fb8b91ef9a4bbfc4ec5b`, len 20379). The generic battery
is **SILENT** here — a documented **known_gap** (honest blind-FN): the drain rides a bespoke entry
point, not a canonical executor ABI. Expected VULNERABLE, scored as an FN, excused from gate FAIL by
the manifest `known_gap`, never tuned away.

## Reproduce
`make replay CHAIN=mainnet` (R2/R3/R4) and `make replay CHAIN=arbitrum` (IPOR) with the respective
endpoints in env. Licenses of the on-chain code vary (MIT / GPL-3.0 / etc.); all run ONLY as on-chain
bytecode on the fork — only function signatures / struct shapes are used to call them, nothing vendored.
