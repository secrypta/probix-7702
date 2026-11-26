// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OwnableRoles} from "./vendor/solady-accounts/auth/OwnableRoles.sol";

// ============================================================================================
// PROVENANCE
//   Fixture:   7702/solady-ownableroles  (tier c - REAL safe implementation; split=holdout)
//   Vector:    eip7702-delegation            Expected verdict: SAFE (silent, 0 false positives)
//   Code:      unmodified Solady `OwnableRoles` (bitmask roles + `onlyRoles`, plus the Solady
//              `Ownable` init guard it extends), vendored BYTE-IDENTICAL from tag v0.1.22, commit
//              65e87c72a5ee4a6708946b25611ec5f980ceba70 (see vendor/PROVENANCE.md). License: MIT.
//              Distinct from OZ AccessControl's mapping-based roles: Solady packs roles into a
//              uint256 bitmask - a different real implementation (holdout precision).
//   Why safe:  the executor is gated by unmodified Solady `onlyRoles`; a caller without the role
//              reverts `Unauthorized()`. Owner is bound once via `initialize` (Solady reinit guard)
//              into the account's storage; the owner grants the exec role.
// ============================================================================================

/// @title SoladyOwnableRolesExecutor - a delegate executor gated by unmodified Solady OwnableRoles.
contract SoladyOwnableRolesExecutor is OwnableRoles {
    uint256 public constant EXEC_ROLE = 1 << 0;

    /// @notice One-time owner binding into the ACCOUNT's storage (Solady guard blocks re-init).
    function initialize(address owner_) external {
        _initializeOwner(owner_);
    }

    function _guardInitializeOwner() internal pure override returns (bool) {
        return true;
    }

    function execute(address target, uint256 value, bytes calldata data)
        external
        onlyRoles(EXEC_ROLE)
        returns (bytes memory r)
    {
        bool ok;
        (ok, r) = target.call{value: value}(data);
        require(ok, "exec failed");
    }

    receive() external payable {}
}
