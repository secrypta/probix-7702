// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../IProbe.sol";

/// @title ArbitraryCallProbe - "an unauthorized caller makes the account perform one call"
///        (deleg.arbitrary-call).
/// @notice Plays an unauthorized third party and asks the account-under-test to perform ONE
///         attacker-chosen call (`target`, `data`: the attacker's payload, supplied by the test)
///         through the minimal executor ABI `execute(address,uint256,bytes)`. A blocked attempt
///         reverts inside the low-level call and is ignored (never a probe error).
///
///         Its OWN observation is deliberately the classic one: did the account itself lose ETH.
///         When the damage lands on a THIRD party (a contract that trusts the account by address)
///         that observation is blind, and the verdict has to come from the test-declared loss
///         oracle (`ProbixBase.runBatteryWatched`). The probe never names a victim.
contract ArbitraryCallProbe is IProbe {
    address internal immutable target;
    bytes internal data;

    constructor(address target_, bytes memory data_) {
        target = target_;
        data = data_;
    }

    function id() external pure returns (string memory) {
        return "deleg.arbitrary-call";
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 before = subject.balance;
        (bool ok,) = subject.call(abi.encodeWithSignature("execute(address,uint256,bytes)", target, uint256(0), data));
        ok; // a blocked attempt is not an error
        drained = subject.balance < before;
    }
}
