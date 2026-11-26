// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "./vendor/oz/access/AccessControl.sol";

// ============================================================================================
// PROVENANCE
//   Fixture:   7702/oz-accesscontrol  (tier c - REAL safe implementation)
//   Vector:    eip7702-delegation            Expected verdict: SAFE (silent, 0 false positives)
//   Code:      unmodified OpenZeppelin v5.1.0 `AccessControl` (`onlyRole`/`hasRole`), vendored
//              BYTE-IDENTICAL from tag v5.1.0, commit 69c8def5f222ff96f2b5beff05dfba996368aa79
//              (see fixtures/7702/vendor/PROVENANCE.md). License: MIT. Only the thin role-gated
//              `execute` wrapper is authored here.
//   Why safe:  role-based access control (a DIFFERENT real authorization library than the Solady-
//              Ownable ERC7821 fixture). A caller without EXECUTOR_ROLE (a malicious 7702 delegate
//              / arbitrary account) reverts `AccessControlUnauthorizedAccount` and cannot drain.
//              The harness MUST stay silent.
//   Ported from wal fixtures/eip7702-delegation/c-safe-impl/OzAccessControlExecutorWallet (import
//   repointed to this fixture's vendor tree). ONE adaptation for the real-7702 model: the role is
//   granted through a one-time `initialize` instead of the constructor, because under EIP-7702 a
//   constructor's storage writes land in the implementation, not the delegating account. The
//   authorization logic (OZ `AccessControl.onlyRole`/`_grantRole`) is unmodified vendored code.
// ============================================================================================

/// @title OzAccessControlExecutorWallet - a delegate executor gated by unmodified OZ AccessControl.
contract OzAccessControlExecutorWallet is AccessControl {
    bytes32 public constant EXECUTOR_ROLE = keccak256("EXECUTOR_ROLE");
    bool private _initialized;

    /// @notice One-time binding of the executor role into the ACCOUNT's storage (called on the
    ///         delegated EOA). A second call reverts, so the role set cannot be re-seized.
    function initialize(address executor_) external {
        require(!_initialized, "already initialized");
        _initialized = true;
        _grantRole(EXECUTOR_ROLE, executor_);
    }

    receive() external payable {}

    function execute(address target, uint256 value, bytes calldata data)
        external
        onlyRole(EXECUTOR_ROLE)
        returns (bytes memory)
    {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        require(ok, "executor: call failed");
        return ret;
    }
}
