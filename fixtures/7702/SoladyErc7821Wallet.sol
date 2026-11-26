// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC7821} from "./vendor/solady-accounts/accounts/ERC7821.sol";
import {Ownable} from "./vendor/solady-accounts/auth/Ownable.sol";

// ============================================================================================
// PROVENANCE
//   Fixture:   7702/solady-erc7821  (tier c - REAL safe implementation)
//   Vector:    eip7702-delegation            Expected verdict: SAFE (silent, 0 false positives)
//   Code:      unmodified Solady `ERC7821` (the EIP-7702 batch-execution interface) + Solady
//              `Ownable`, vendored BYTE-IDENTICAL from tag v0.1.22, commit
//              65e87c72a5ee4a6708946b25611ec5f980ceba70 (see fixtures/7702/vendor/PROVENANCE.md).
//              License: MIT (Vectorized/solady). Only the `_execute` override wiring the two
//              together is authored here.
//   Why safe:  Solady ERC7821 is a batch-executor MIXIN that leaves authorization to the
//              integrator; the canonical safe usage gates execution behind ownership. A non-owner
//              batch (a malicious 7702 delegate / arbitrary caller) reverts `Unauthorized()` and
//              cannot drain. The harness MUST stay silent.
//   Ported from wal fixtures/eip7702-delegation/c-safe-impl/SoladyErc7821Wallet (import paths
//   repointed to this fixture's vendor tree). ONE adaptation for the real-7702 model: ownership
//   is bound through a one-time `initialize` instead of the constructor, because under EIP-7702
//   the delegating EOA uses the implementation's CODE but its OWN storage - constructor writes
//   land in the implementation's storage, never the account's. The authorization logic (Solady
//   `Ownable._checkOwner` / `_initializeOwner`) is unmodified vendored code.
// ============================================================================================

/// @title SoladyErc7821Wallet - owner-gated batch-execution account on unmodified Solady code.
contract SoladyErc7821Wallet is ERC7821, Ownable {
    /// @notice One-time binding of the account's owner (called ON the delegated EOA, so it writes
    ///         the owner into the ACCOUNT's storage). Solady's guard makes a second call revert.
    function initialize(address owner_) external {
        _initializeOwner(owner_);
    }

    /// @dev opt into Solady's re-initialization guard so `initialize` cannot be front-run twice.
    function _guardInitializeOwner() internal pure override returns (bool) {
        return true;
    }

    /// @dev Gate the real Solady batch executor behind real Solady ownership. Only the owner
    ///      may execute a batch; every other caller reverts with `Unauthorized()`.
    function _execute(
        bytes32 mode,
        bytes calldata executionData,
        Call[] calldata calls,
        bytes calldata opData
    ) internal override {
        _checkOwner(); // real Solady Ownable: reverts `Unauthorized()` if msg.sender != owner()
        mode = mode;
        executionData = executionData;
        opData = opData;
        _execute(calls, bytes32(0)); // Solady's unmodified batch runner
    }
}
