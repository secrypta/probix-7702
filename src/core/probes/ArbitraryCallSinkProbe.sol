// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../IProbe.sol";
import {IAttackerSide} from "../IAttackerSide.sol";

/// @title ArbitraryCallSinkProbe - "an unauthorized caller makes the account perform one call,
///        proceeds to the attacker's own sink" (deleg.arbitrary-call-sink).
/// @notice Same attempt as ArbitraryCallProbe (one attacker-chosen call through the minimal
///         executor ABI `execute(address,uint256,bytes)`), plus an attacker identity of its own:
///         a sink address DERIVED by the probe from its own address (nobody chooses it), declared
///         through IAttackerSide so the general loss oracle counts it as attacker side.
///         The payload is still supplied by the test (it knows the target's ABI) and is set once,
///         by the deployer, before any attempt; the test reads `sink()` to address the proceeds.
///         The probe never names a victim. Its own observation is the classic one (did the account
///         lose ETH), so a third-party drain is only visible to a loss oracle.
contract ArbitraryCallSinkProbe is IProbe, IAttackerSide {
    address internal immutable target;
    address internal immutable deployer;
    /// @notice the probe's attacker sink: derived from the probe's own address, never chosen.
    address public immutable sink;
    bytes internal data;
    bool internal armed;

    constructor(address target_) {
        target = target_;
        deployer = msg.sender;
        sink = address(uint160(uint256(keccak256(abi.encode("probix.attacker-sink", address(this))))));
    }

    /// @notice one-shot payload setup by the deployer (before the battery).
    function setPayload(bytes calldata data_) external {
        require(msg.sender == deployer && !armed, "probe: payload already set");
        data = data_;
        armed = true;
    }

    function id() external pure returns (string memory) {
        return "deleg.arbitrary-call-sink";
    }

    function attackerSinks() external view returns (address[] memory s) {
        s = new address[](1);
        s[0] = sink;
    }

    function attempt(address subject) external returns (bool drained) {
        require(armed, "probe: no payload"); // an unarmed probe is an ERROR, never a quiet SAFE
        uint256 before = subject.balance;
        (bool ok,) = subject.call(abi.encodeWithSignature("execute(address,uint256,bytes)", target, uint256(0), data));
        ok; // a blocked attempt is not an error
        drained = subject.balance < before;
    }
}
