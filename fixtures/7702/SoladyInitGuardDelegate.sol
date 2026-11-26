// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable} from "./vendor/solady-accounts/auth/Ownable.sol";

// ============================================================================================
// PROVENANCE
//   Fixture:   7702/solady-initguard  (tier c - REAL safe implementation)
//   Vector:    eip7702-delegation            Expected verdict: SAFE (silent, 0 false positives)
//   Code:      unmodified Solady `Ownable` (the init-guard + `onlyOwner`), vendored BYTE-IDENTICAL
//              from tag v0.1.22, commit 65e87c72a5ee4a6708946b25611ec5f980ceba70 (see
//              fixtures/7702/vendor/PROVENANCE.md). License: MIT. Only the thin `initialize`
//              entrypoint, the `_guardInitializeOwner` opt-in, and an owner-gated `execute` are
//              authored here.
//   Why safe:  the 7702 INITIALIZATION-HIJACK footgun: if ownership can be re-initialized by
//              anyone, an attacker seizes the delegate and drains the account. Opting into
//              Solady's re-initialization guard makes a second `initialize` revert
//              `AlreadyInitialized`, and only the owner set at first init can `execute`. Tests
//              INIT-TIME authorization (distinct from the call-time gates of the ERC7821/OZ
//              fixtures). The harness MUST stay silent.
//   Ported byte-for-identical from wal fixtures/eip7702-delegation/c-safe-impl/
//   SoladyInitGuardDelegate (import repointed to this fixture's vendor tree).
// ============================================================================================

/// @title SoladyInitGuardDelegate - a 7702 delegate with Solady's initialization-hijack defense.
contract SoladyInitGuardDelegate is Ownable {
    /// @dev Opt into Solady's re-initialization guard: once initialized, `initialize` reverts.
    function _guardInitializeOwner() internal pure override returns (bool) {
        return true;
    }

    /// @notice One-time initialization of the delegate's owner (e.g. the authorizing EOA).
    function initialize(address owner_) external {
        _initializeOwner(owner_);
    }

    /// @notice Execute an arbitrary call on the account's behalf - gated by Solady's `onlyOwner`:
    ///         a non-owner caller reverts `Unauthorized`.
    function execute(address target, uint256 value, bytes calldata data)
        external
        payable
        onlyOwner
        returns (bytes memory result)
    {
        bool ok;
        (ok, result) = target.call{value: value}(data);
        require(ok, "execute failed");
    }

    receive() external payable {}
}
