// SPDX-License-Identifier: MIT
pragma solidity ^0.8.33;

/// @title EoaGuardedVault — a protocol that trusts an "EOA-only" guard (N1 demo).
/// @notice Many protocols gate a sensitive path with `require(msg.sender == tx.origin)` to ensure the
///         caller is a plain EOA that cannot run code mid-call (so reentrancy / contract tricks are
///         "impossible"). EIP-7702 breaks that assumption: a delegated EOA satisfies
///         `msg.sender == tx.origin` yet executes delegate code. The (deliberately unsafe)
///         interaction-before-effect below was relied on to be un-re-enterable behind the guard.
///         cf. the EIP-7702 account-abstraction security notes on EOA-assumption guards.
contract EoaGuardedVault {
    mapping(address => bool) public claimed;

    constructor() payable {}

    function claimReward() external {
        require(msg.sender == tx.origin, "EOA only"); // the broken assumption
        require(!claimed[msg.sender], "already claimed");
        (bool ok, ) = msg.sender.call{value: 1 ether}(""); // interaction BEFORE effect
        require(ok, "pay failed");
        claimed[msg.sender] = true; // effect after interaction (pre-7702 "safe" behind the guard)
    }

    receive() external payable {}
}
