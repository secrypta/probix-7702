// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC4337} from "../../../fixtures/7702-safe/vendor/solady/accounts/ERC4337.sol";

/// @title SafeSoladyAccount - canonical safe ERC-4337 account (vendored Solady, MIT)
/// @notice The (c) safe reference for the probix-7702 ERC-4337 layer. The entire account - signature
///         validation (`_validateSignature`), the `onlyEntryPoint` gate on `validateUserOp`, and
///         the `onlyEntryPointOrOwner` gate on `execute`/`executeBatch` - is the VENDORED Solady
///         `ERC4337` implementation, byte-identical. See fixtures/7702-safe/vendor/solady/PROVENANCE.md
///         (Solady, MIT, repo+commit).
///
///         The ONLY thing this subclass changes is wiring, not security: Solady's `entryPoint()`
///         returns a hardcoded canonical mainnet address; we override it to return the simulator
///         EntryPoint this fixture deploys, so the account can actually be driven offline. Solady
///         documents `entryPoint()` as the intended override point ("Override this function to
///         return a different EntryPoint."). No guard, validation, or execution logic is touched.
///         This keeps it a genuine canonical implementation, not a "slightly-changed toy".
contract SafeSoladyAccount is ERC4337 {
    address internal immutable _simEntryPoint;

    constructor(address simEntryPoint_) {
        // Immutables live in the implementation's runtime code, so the value is still read
        // correctly when this logic runs via delegatecall from the ERC-1967 proxy.
        _simEntryPoint = simEntryPoint_;
    }

    /// @dev Wiring override only (documented Solady extension point). Security surface unchanged.
    function entryPoint() public view override returns (address) {
        return _simEntryPoint;
    }

    /// @dev EIP-712 domain for the vendored ERC1271 base. Required concrete implementation; does
    ///      not affect the adversarial surface.
    function _domainNameAndVersion()
        internal
        pure
        override
        returns (string memory name, string memory version)
    {
        name = "SafeSoladyAccount";
        version = "1";
    }
}
