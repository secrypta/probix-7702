// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable} from "./vendor/solady/auth/Ownable.sol";

// ============================================================================================
// PROVENANCE
//   Fixture:   core/loss-oracle-safe   (tier c - REAL safe authorization primitive)
//   Probe:     deleg.arbitrary-call under runBatteryWatched   Expected: SAFE
//   Code:      unmodified Solady `Ownable`, vendored BYTE-IDENTICAL from tag v0.1.22, commit
//              65e87c72a5ee4a6708946b25611ec5f980ceba70 (fixtures/core/vendor/PROVENANCE.md;
//              sha256 a74625ee...). License: MIT. Only the thin `initialize`/`execute` wrapper is
//              authored here.
//   History:   until commit d651a7a this wrapper's `initialize` called Solady `_initializeOwner`
//              WITHOUT the one-shot guard, so anyone could re-initialize the owner (a re-init /
//              init front-run hole - the class the independent audit called "init front-run").
//              The same init-guard hole appears on the identical wrapper pattern; it was closed
//              here by Solady's own `_guardInitializeOwner() = true`. The `safe` label
//              applies after that fix.
//   Why safe:  the same third-party pool trusts this account, but `execute` is `onlyOwner`
//              (Solady), so a non-owner caller cannot make the account call the pool. The owner
//              can (positive control in the test). The harness MUST stay silent.
// ============================================================================================

/// @title SoladyOwnedExecutor - owner-gated executor on real Solady `Ownable`.
contract SoladyOwnedExecutor is Ownable {
    function initialize(address owner_) external {
        _initializeOwner(owner_);
    }

    /// @dev Solady's own one-shot guard: a second `initialize` reverts (AlreadyInitialized), so the
    ///      owner cannot be re-initialized by anyone after setup.
    function _guardInitializeOwner() internal pure override returns (bool) {
        return true;
    }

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
