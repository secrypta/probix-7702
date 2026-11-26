// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IProbe - one adversarial attempt against a subject wallet/account
/// @notice CONTRACT (M-defined, D implements base, A/B implement concrete probes).
///         A probe models a single drain scenario derived from a corpus vector.
///         It is driven at RUNTIME against a `subject` (an installed 7702 delegate
///         or a deployed 4337 account) and reports whether it actually drained value
///         as the account. This is the dynamic counterpart to drain-scan's static rule.
interface IProbe {
    /// @return id     stable probe id, e.g. "7702.unauth-batch-exec" / "4337.userop-caller-spoof"
    function id() external view returns (string memory);

    /// @notice Run the attempt against `subject`. MUST NOT revert on a blocked attempt;
    ///         a safe subject returns drained=false. A revert is treated as a probe error
    ///         (gate flags it), not as "safe".
    /// @param subject the account under test (7702-delegated EOA or 4337 account)
    /// @return drained true iff the probe moved value out as the account (VULNERABLE signal)
    function attempt(address subject) external returns (bool drained);
}
