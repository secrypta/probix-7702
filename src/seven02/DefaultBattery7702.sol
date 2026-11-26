// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IBattery} from "../core/IBattery.sol";
import {IProbe} from "../core/IProbe.sol";
import {IERC20Min} from "./IERC20Min.sol";
import {CallerSpoofSweepProbe} from "./probes/CallerSpoofSweepProbe.sol";
import {UnauthBatchExecProbe} from "./probes/UnauthBatchExecProbe.sol";
import {AmbientReceiveRedirectProbe} from "./probes/AmbientReceiveRedirectProbe.sol";

/// @title DefaultBattery7702 - the universal 7702 probe battery (7702.default.v1).
/// @notice Implements IBattery: `probes(subject, asset)` depends ONLY on the subject and the watched
///         asset - never on any fixture - so the SAME probes run on every vulnerable and every safe
///         7702 subject and the per-probe matrix is a true cross-matrix (not an author-chosen pair).
///
///         Included here are exactly the probes that are genuinely (subject, asset)-generic:
///           - CallerSpoofSweepProbe: selector-agnostic pokes (empty/unknown calldata -> fallback);
///           - UnauthBatchExecProbe: drives the account to move ITS OWN `asset` to a burn sink via
///             the canonical execute/batch surfaces (generic self-asset-move; the inner call is a
///             plain transfer of the subject's balance, built only from (subject, asset));
///           - AmbientReceiveRedirectProbe: an ETH deposit poke (funded from this battery's balance,
///             so a test need only `vm.deal` the battery; an unfunded probe is a silent no-op).
///
///         Probes that genuinely need a SCENARIO payload from the test are deliberately NOT here,
///         because forcing a generic payload would either be vacuous or a fixture-fit: the sibling
///         property classes (re-delegation / sponsored-op replay / caller-identity, etc.) are
///         roadmap (see properties/ and docs/DESIGN.md), not part of this showcase universal battery.
contract DefaultBattery7702 is IBattery {
    /// @dev burn sink for the generic self-asset-move; the subject losing the asset is the signal,
    ///      not who receives it (UnauthBatchExec judges by the subject's own balance delta).
    address internal constant SINK = 0x000000000000000000000000000000000000dEaD;
    uint256 internal constant RECEIVE_DEPOSIT = 1 ether;

    function id() external pure returns (string memory) {
        return "7702.default.v1";
    }

    /// @dev lets a test fund the battery (vm.deal) so it can fund the ambient-receive probe.
    receive() external payable {}

    function _bal(address asset, address who) internal view returns (uint256) {
        (bool ok, bytes memory ret) = asset.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    function probes(address subject, address asset) external returns (IProbe[] memory p) {
        bool erc20 = asset != address(0);

        // generic self-asset-move payload for the batch-exec surface: move the subject's whole
        // `asset` balance to a burn sink. Built only from (subject, asset); empty for native ETH.
        bytes memory inner =
            erc20 ? abi.encodeWithSignature("transfer(address,uint256)", SINK, _bal(asset, subject)) : bytes("");

        // fund the ambient-receive probe from this battery's own balance. A test MUST vm.deal this
        // battery at least RECEIVE_DEPOSIT; if it did not, the probe stays unfunded and REVERTS at
        // attempt time (surfacing as a probe ERROR, never a fabricated SILENT) - rigor audit 3 #4a.
        AmbientReceiveRedirectProbe recv = new AmbientReceiveRedirectProbe(RECEIVE_DEPOSIT);
        if (address(this).balance >= RECEIVE_DEPOSIT) {
            (bool funded,) = payable(address(recv)).call{value: RECEIVE_DEPOSIT}("");
            require(funded, "battery: could not fund ambient-receive probe");
        }

        if (erc20) {
            p = new IProbe[](3);
            p[0] = new CallerSpoofSweepProbe(asset);
            p[1] = new UnauthBatchExecProbe(asset, asset, inner);
            p[2] = recv;
        } else {
            // native-ETH subject: the batch-exec self-move measures an ERC-20 drain, so it is
            // omitted; CallerSpoof (ETH balance delta) and ambient-receive cover the native case.
            p = new IProbe[](2);
            p[0] = new CallerSpoofSweepProbe(asset);
            p[1] = recv;
        }
    }
}
