Vendor:       Solady (byte-identical upstream, zero modifications)
Source:       https://github.com/Vectorized/solady  tag v0.1.22
              commit 65e87c72a5ee4a6708946b25611ec5f980ceba70
License:      MIT - Copyright (c) 2022-2025 Solady. Full text in ./LICENSE.

Contents:     The canonical Solady contracts this safe-control layer compiles against, copied
              byte-identical in the pristine upstream layout:
                accounts/EIP7702Proxy.sol   (minimal 7702 relay proxy; self-contained)
                accounts/ERC4337.sol  accounts/ERC1271.sol  accounts/Receiver.sol
                auth/Ownable.sol
                utils/UUPSUpgradeable.sol  utils/CallContextChecker.sol
                utils/SignatureCheckerLib.sol  utils/LibZip.sol  utils/EIP712.sol
              The ERC4337 set is exactly the import closure needed to compile the canonical
              `ERC4337` account - nothing else from solady-accounts (no ERC4337Factory, no LibClone)
              is vendored, because this layer does not need it.

Use:          src/seven02/support/SafeSoladyAccount.sol is the (c) safe reference. It inherits this
              vendored `ERC4337` and overrides ONLY `entryPoint()` (Solady's documented extension
              point - "Override this function to return a different EntryPoint.") to point at a
              simulator EntryPoint address (address(0) on the owner path the safe test exercises),
              plus the required `_domainNameAndVersion`. The
              entire security surface - `_validateSignature`, the `onlyEntryPoint` gate on
              `validateUserOp`, and the `onlyEntryPointOrOwner` gate on `execute`/`executeBatch` -
              is unchanged and byte-identical. This keeps it a genuine canonical implementation, not
              a "slightly-changed toy": the override is wiring, not a change to any guard.

Note:         Third-party code. MIT is permissive, so vendoring is allowed; the LICENSE text is kept
              beside the sources (./LICENSE) as MIT requires. This is a safe-control fixture only -
              not probix-7702's own code and not part of any roadmap probe.
