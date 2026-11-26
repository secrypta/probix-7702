// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IVm7702 - minimal self-declared EIP-7702 cheatcode interface.
/// @notice WHY THIS EXISTS. probix-7702 pins forge-std at v1.9.4 (to match wallet-harness), and
///         that release's `Vm` interface does not yet declare the EIP-7702 delegation cheats
///         (`signDelegation` / `attachDelegation` / `signAndAttachDelegation` landed in a later
///         forge-std). The underlying validated Foundry binary (ghcr.io/foundry-rs/foundry,
///         evm_version = prague in foundry.toml) DOES support them at the VM level. Rather than
///         bump the shared pinned toolchain, we declare the exact cheat ABI here and call it at
///         the canonical hevm cheatcode address. This keeps the toolchain frozen and the 7702
///         engine entirely in our own source.
///
///         This is a standard Foundry pattern (self-declared cheat interface). The struct field
///         order mirrors the Foundry `Vm.SignedDelegation` layout.
///
///         EXTENSION POINT (revisit if the pinned toolchain changes): the moment forge-std is
///         bumped to a release whose `Vm` declares these cheats natively, delete this interface
///         and call `vm.signAndAttachDelegation(...)` on the standard `Vm` directly. Until then
///         this file is the single place the 7702 cheat ABI is declared; it is NOT a behavioural
///         fork of the cheatcode (the validated binary provides the implementation), only its
///         Solidity declaration. Keep the field order in sync with Foundry's `Vm.SignedDelegation`.
interface IVm7702 {
    struct SignedDelegation {
        uint8 v;
        bytes32 r;
        bytes32 s;
        uint64 nonce;
        address implementation;
    }

    /// @notice Sign an EIP-7702 authorization delegating `privateKey`'s account to `implementation`.
    function signDelegation(address implementation, uint256 privateKey)
        external
        returns (SignedDelegation memory);

    /// @notice Attach a previously-signed authorization to the next call (sponsor/relay path).
    function attachDelegation(SignedDelegation memory signedDelegation) external;

    /// @notice Sign AND attach in one step: the authority's account gains the delegation
    ///         designator (code = 0xef0100 || implementation) for subsequent calls.
    function signAndAttachDelegation(address implementation, uint256 privateKey)
        external
        returns (SignedDelegation memory);
}
