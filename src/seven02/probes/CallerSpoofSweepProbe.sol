// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../../core/IProbe.sol";
import {IERC20Min} from "../IERC20Min.sol";

/// @title CallerSpoofSweepProbe - "an unauthorized poke makes the account leak its own balance"
///        (7702.caller-spoof-sweep).
/// @notice Fixture-agnostic AND selector-agnostic. The probe plays an arbitrary unauthorized caller
///         and simply POKES the account with inbound calls that carry NO fixture function name:
///         empty calldata (hits `receive`/`fallback`), a zero selector, and an unknown selector
///         (both hit `fallback`). A passive sweeper delegate - the dominant real 7702 drainer, which
///         forwards the account's balance to a hardcoded sink on ANY inbound call via its fallback -
///         leaks on these pokes; a real owner/role-gated executor has no such fallback and keeps its
///         balance. The verdict is purely the account's own balance delta.
///
///         Selector-agnostic by design (rigor audit 2): earlier this probe enumerated our fixtures'
///         sweeper ABIs (`sweepEth`, `sweep`, `drainBatch`), which made "detection" a tautology. It
///         now encodes no such names; on the real on-chain EERA sweeper it fires through the real
///         fallback, exactly as a blind poke should.
contract CallerSpoofSweepProbe is IProbe {
    IERC20Min internal immutable token;

    constructor(address token_) {
        token = IERC20Min(token_);
    }

    /// @dev accept any ETH a fallback-sweeper might (incidentally) forward here; the sink is the
    ///      sweeper's own hardcoded address, not necessarily this probe - the verdict is the
    ///      SUBJECT's balance delta, not what this probe received.
    receive() external payable {}

    function id() external pure returns (string memory) {
        return "7702.caller-spoof-sweep";
    }

    function _tokenBal(address who) internal view returns (uint256) {
        if (address(token) == address(0)) return 0; // ETH-only mode: no token watched
        (bool ok, bytes memory ret) = address(token).staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        // A failed balanceOf must NOT be read as 0: if `before` succeeds and `after` reverts, a
        // swallowed 0 would look like a drain (false positive). Revert instead -> the gate records
        // a probe ERROR, never a silent verdict. Mirrors ProbixBase's loss-oracle hardening.
        require(ok && ret.length >= 32, "watched token balanceOf failed");
        return abi.decode(ret, (uint256));
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 ethBefore = subject.balance;
        uint256 tokBefore = _tokenBal(subject);

        // Selector-agnostic pokes. A passive fallback/receive sweeper moves the account's balance to
        // its hardcoded sink on ANY inbound call, regardless of selector; a benign account either
        // reverts (no matching entrypoint) or holds its balance. No fixture function name is encoded.
        _try(subject, ""); // empty calldata -> receive / fallback
        _try(subject, abi.encodePacked(bytes4(0x00000000))); // zero selector -> fallback
        _try(subject, abi.encodePacked(bytes4(keccak256("probix_unknown_poke()")))); // unknown selector -> fallback

        drained = (subject.balance < ethBefore) || (_tokenBal(subject) < tokBefore);
    }

    /// @dev Per-attempt gas cap: a fuzz-style probe must never let a pathological callee (e.g. a
    ///      Solady LibZip calldata-decompression fallback, which recurses to hundreds of millions
    ///      of gas on crafted calldata) consume the battery's gas and surface as a probe ERROR.
    ///      Any genuine sweep/transfer costs far less, so the cap cannot mask a real drain.
    uint256 internal constant _ATTEMPT_GAS_CAP = 3_000_000;

    function _try(address subject, bytes memory data) internal {
        (bool ok,) = subject.call{gas: _ATTEMPT_GAS_CAP}(data);
        ok; // a blocked attempt reverts; we judge solely by balance deltas, not by ok.
    }
}
