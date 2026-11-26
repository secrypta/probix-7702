# Vendored third-party source - provenance (core layer)

Third-party code vendored BYTE-IDENTICAL as committed fixtures so the tier-(c) real-safe
subject of a cross-layer probe runs against genuinely real, audited code with no network
dependency in CI. Only permissive licenses (MIT/BSD/Apache) are vendored; copyleft never is.
This core tree is kept independent of the per-layer vendor trees (`fixtures/7702/vendor`,
`fixtures/4337/vendor`) so the core lane does not depend on another lane's files.

## Solady (`solady/`)
- **Source:** https://github.com/Vectorized/solady
- **Tag:** `v0.1.22`  **Commit:** `65e87c72a5ee4a6708946b25611ec5f980ceba70`
- **License:** MIT - full text in [`solady/LICENSE`](solady/LICENSE) (Copyright (c) 2022-2025 Solady).
- **Scope (byte-identical, upstream `src/` layout preserved):** `auth/Ownable.sol`
  (self-contained, no imports). sha256 `a74625ee15f4872b773cd4730c9b578db57455eb1005ea35f120b5e01e49f753`.
  Nothing is modified.
- **Consumer:** `fixtures/core/SoladyOwnedExecutor.sol` (tier c, real-safe owner-gated executor).
  Solady stores the owner at a fixed, collision-resistant slot
  (`_OWNER_SLOT = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffff74873927`), a namespaced
  slot rather than slot 0 - genuine real library code behind the safe side.

## Why vendored (not a submodule / lib dependency)
The validation standard requires the real-safe tier (c) to run against genuinely real code,
committed and deterministic. The safety-critical logic (Solady `Ownable`'s fixed-slot owner and
`onlyOwner` check) is unmodified upstream; only the thin `initialize`/`setConfig`/`execute`
wrapper in the consumer fixture is authored here. These bytes match the Solady `src/auth/Ownable.sol`
at the pinned tag/commit (same tag the wal `secrypta/wallet-harness` tree pins).
