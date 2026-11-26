// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   core/loss-oracle-vuln   (tier a - our MIT mechanism toy)
//   Probe:     deleg.arbitrary-call under runBatteryWatched   Expected: VULNERABLE
//   Purpose:   an account whose executor has NO caller check. On its own it holds nothing worth
//              stealing; the damage is to a third party (TrustedPool) that trusts this account by
//              address. Pair: SoladyOwnedExecutor (real Solady Ownable gate) -> SAFE.
//   Source:    authored in THIS repo (MIT); no external source. Mechanism toy, `core` category.
// ============================================================================================

/// @title OpenExecutorDelegate - ungated `execute`: anyone can make the account call anything.
contract OpenExecutorDelegate {
    /// @dev BUG: no authorization - any caller acts with the account's identity.
    function execute(address target, uint256 value, bytes calldata data) external payable returns (bytes memory r) {
        bool ok;
        (ok, r) = target.call{value: value}(data);
        require(ok, "exec failed");
    }

    receive() external payable {}
}
