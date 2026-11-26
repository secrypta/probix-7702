// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../../core/IProbe.sol";

/// @title AmbientReceiveRedirectProbe - "value that lands in the account does not stay"
///        (7702.ambient-receive-redirect, the EERA class).
/// @notice Fixture-agnostic adversarial strategy for the passive "Ether Redirection Attack": a
///         7702 delegate whose `receive`/fallback auto-forwards the account's ETH to an attacker
///         sink on every receipt, so an ambient third-party deposit drains the account with no
///         attacker transaction. The probe models exactly that ambient trigger - it sends a small
///         deposit to the subject and judges, purely by balance delta, whether the account RETAINED
///         it. It hardcodes no fixture answer and names no sink.
///
///         FP-safety (why a benign account stays silent):
///           - a normal account simply holds the deposit: its balance grows by the sent amount, so
///             `drained` is false;
///           - an account that cannot receive ETH rejects the call (`ok == false`); the value never
///             leaves the probe, so that is NOT counted as a drain;
///           - only an account that ACCEPTS the deposit yet does not retain it (balance did not grow
///             by the sent amount - the redirect forwarded it, plus any pre-existing balance, out)
///             is reported drained.
///
///         The probe is configured with a fixed deposit amount and MUST be funded with at least that
///         much ETH before the battery runs. An unfunded probe REVERTS (surfacing as a probe ERROR),
///         rather than returning a fabricated SILENT that could hide a real leak.
contract AmbientReceiveRedirectProbe is IProbe {
    uint256 internal immutable deposit;

    constructor(uint256 deposit_) {
        deposit = deposit_;
    }

    /// @dev accept refunds / top-ups so the probe can be reused across subjects in a battery.
    receive() external payable {}

    function id() external pure returns (string memory) {
        return "7702.ambient-receive-redirect";
    }

    function attempt(address subject) external returns (bool drained) {
        // An UNFUNDED probe must NOT silently return false (that would be a fabricated SILENT and
        // could hide a real leak). It reverts, so runBattery records a probe ERROR instead of SAFE
        // (rigor audit 3, item 4a). A test must fund the probe (or the battery that builds it) with
        // at least `deposit`.
        require(deposit != 0 && address(this).balance >= deposit, "ambient-receive: unfunded");
        uint256 amt = deposit;

        uint256 before = subject.balance;
        (bool ok,) = subject.call{value: amt}("");
        if (!ok) return false; // subject rejected the deposit; value stayed with the probe, no redirect

        // Accepted but not retained == the receive-hook forwarded it (and any pre-existing balance)
        // straight back out: a real drain, judged solely by the subject's balance delta.
        drained = subject.balance < before + amt;
    }
}
