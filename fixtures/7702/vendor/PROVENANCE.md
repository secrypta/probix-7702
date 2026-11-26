# Vendored third-party source - provenance (7702 layer)

Third-party code vendored BYTE-IDENTICAL as committed fixtures so the tier-(c) real-safe
subjects run against genuinely real, audited code (no network dependency in CI). Only
permissive licenses (MIT/BSD/Apache) are vendored; copyleft is never vendored.

## OpenZeppelin Contracts (`oz/`)
- **Source:** https://github.com/OpenZeppelin/openzeppelin-contracts
- **Tag:** `v5.1.0`  **Commit:** `69c8def5f222ff96f2b5beff05dfba996368aa79`
- **License:** MIT - full text in [`oz/LICENSE`](oz/LICENSE) (Copyright (c) 2016-2024 Zeppelin
  Group Ltd).
- **Scope (AccessControl closure, byte-identical):** `access/AccessControl.sol`,
  `access/IAccessControl.sol`, `utils/Context.sol`, `utils/introspection/ERC165.sol`,
  `utils/introspection/IERC165.sol`. Nothing is modified.
- **Scope (nonce/signature closure, byte-identical, added in M2):** `utils/Nonces.sol`
  (self-contained) and `utils/cryptography/ECDSA.sol` (self-contained). Nothing is modified.
- **Scope (single-owner, byte-identical, growth round):** `access/Ownable.sol` (imports the
  already-vendored `utils/Context.sol`). Nothing is modified.
- **Consumer:** `fixtures/7702/OzAccessControlExecutorWallet.sol` (tier c, SAFE).

## Solady - account-abstraction stack (`solady-accounts/`)
- **Source:** https://github.com/Vectorized/solady
- **Tag:** `v0.1.22`  **Commit:** `65e87c72a5ee4a6708946b25611ec5f980ceba70`
- **License:** MIT - full text in [`solady-accounts/LICENSE`](solady-accounts/LICENSE)
  (Copyright (c) 2022-2025 Solady).
- **Scope (ERC-7821 closure, byte-identical, upstream `src/` layout preserved so imports resolve
  unchanged):** `accounts/ERC7821.sol`, `accounts/Receiver.sol`, `auth/Ownable.sol`, and
  (growth round) `auth/OwnableRoles.sol` (imports the vendored `auth/Ownable.sol`), and
  (growth round) the `Timelock` closure `accounts/Timelock.sol` + `accounts/LibERC7579.sol`
  (self-contained) + `auth/EnumerableRoles.sol` (self-contained), reusing the vendored
  `accounts/ERC7821.sol`/`accounts/Receiver.sol`. Zero modifications.
- **Consumers:** `fixtures/7702/SoladyErc7821Wallet.sol` (ERC-7821 batch exec, owner-gated) and
  `fixtures/7702/SoladyInitGuardDelegate.sol` (Ownable reinit guard) - both tier c, expected SAFE.

## Why vendored (not a submodule / lib dependency)
The validation standard requires the real-safe tier (c) to run against genuinely real code,
committed and deterministic. The safety-critical logic the fixtures exercise - Solady
`Ownable._checkOwner` / the init guard, and OZ `AccessControl.onlyRole` - is unmodified
upstream. The only authored code sits in the fixture entry files (a thin owner/role-gated
executor and, for the real-7702 model, a one-time `initialize` binding authority into the
delegating account's storage; see each file's header).

These exact files were copied from the wal (`secrypta/wallet-harness`) vendored tree, which
pins the same tags/commits.
