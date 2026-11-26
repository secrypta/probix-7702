// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable} from "./vendor/oz/access/Ownable.sol";

// ============================================================================================
// PROVENANCE
//   Fixture:   7702/oz-ownable  (tier c - REAL safe implementation; split=holdout)
//   Vector:    eip7702-delegation            Expected verdict: SAFE (silent, 0 false positives)
//   Code:      unmodified OpenZeppelin v5.1.0 `Ownable` (`onlyOwner`/`_checkOwner`, reverting
//              `OwnableUnauthorizedAccount`), vendored BYTE-IDENTICAL from tag v5.1.0, commit
//              69c8def5f222ff96f2b5beff05dfba996368aa79 (see vendor/PROVENANCE.md). License: MIT.
//              A DIFFERENT real authorization library than the Solady-Ownable and OZ-AccessControl
//              fixtures - single-owner OZ access control, unseen real code (holdout precision).
//   Why safe:  the executor is gated by unmodified OZ `onlyOwner`; a non-owner caller reverts and
//              cannot drain. One-time `initialize` binds the owner into the delegating account's
//              storage (required by the real-7702 model; a re-init is rejected once owner is set).
// ============================================================================================

/// @title OzOwnableExecutorWallet - a delegate executor gated by unmodified OZ Ownable.
contract OzOwnableExecutorWallet is Ownable {
    // constructor's owner lives in the IMPLEMENTATION storage only (never the delegating account);
    // a non-zero placeholder satisfies OZ Ownable's zero-owner guard at deploy.
    constructor() Ownable(msg.sender) {}

    /// @notice One-time binding of the account's owner (into the ACCOUNT's storage). Guarded:
    ///         once owner is set, a re-init reverts - an attacker cannot seize via re-init.
    function initialize(address owner_) external {
        require(owner() == address(0), "already initialized");
        _transferOwnership(owner_);
    }

    function execute(address target, uint256 value, bytes calldata data)
        external
        onlyOwner
        returns (bytes memory r)
    {
        bool ok;
        (ok, r) = target.call{value: value}(data);
        require(ok, "exec failed");
    }

    receive() external payable {}
}
