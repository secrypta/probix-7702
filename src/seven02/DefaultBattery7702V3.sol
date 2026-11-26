// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IBattery} from "../core/IBattery.sol";
import {IProbe} from "../core/IProbe.sol";
import {DefaultBattery7702} from "./DefaultBattery7702.sol";
import {AbiSynthProbe} from "./probes/AbiSynthProbe.sol";
import {AbiRegistry} from "./AbiRegistry.sol";

/// @title DefaultBattery7702V3 - the universal 7702 battery v1, UNCHANGED, plus the ABI-aware
///        abi-synth probe (7702.default.v3).
/// @notice v3 reuses the v1 battery CONTRACT verbatim - it deploys a real DefaultBattery7702
///         instance and returns exactly its probe list - then appends one probe: AbiSynthProbe
///         (7702.abi-synth). So v3 = v1 battery + the new probe, and any difference between a v1
///         and a v3 run is attributable solely to it.
///
///         Variant Y (codehash -> ABI registry): the abi-synth probe needs the subject delegate's
///         verified ABI, which is not derivable from on-chain state. v3 computes the delegate
///         implementation's runtime codehash and looks it up in the committed, generated AbiRegistry
///         (keyed by codehash; in-repo ABIs from forge artifacts, fork delegates from the explorer
///         fetch script). A hit -> the synthesized calldata templates; a miss -> empty templates, so
///         the probe reports ABI-UNAVAILABLE (silent, flagged - never a SAFE signal).
///
///         Like v1, a test MUST `vm.deal` this battery at least RECEIVE_DEPOSIT so the inherited
///         ambient-receive probe is funded (v3 forwards that funding to the inner v1).
contract DefaultBattery7702V3 is IBattery {
    DefaultBattery7702 public immutable v1;

    address internal constant SINK = 0x000000000000000000000000000000000000dEaD;
    uint256 internal constant RECEIVE_DEPOSIT = 1 ether;
    bytes3 internal constant DELEGATION_PREFIX = 0xef0100;

    constructor() {
        v1 = new DefaultBattery7702();
    }

    receive() external payable {}

    function id() external pure returns (string memory) {
        return "7702.default.v3";
    }

    /// @dev runtime codehash of the subject's delegate implementation (for a 7702 account, the impl
    ///      behind the 0xef0100 designator; for a plain contract, the subject itself). 0 if codeless.
    function _delegateCodehash(address subject) internal view returns (bytes32) {
        bytes memory c = subject.code;
        address impl = subject;
        if (c.length == 23 && c[0] == DELEGATION_PREFIX[0] && c[1] == DELEGATION_PREFIX[1] && c[2] == DELEGATION_PREFIX[2])
        {
            uint160 acc;
            for (uint256 i = 3; i < 23; ++i) {
                acc = (acc << 8) | uint160(uint8(c[i]));
            }
            impl = address(acc);
        }
        return impl.codehash;
    }

    function probes(address subject, address asset) external returns (IProbe[] memory p) {
        if (address(this).balance >= RECEIVE_DEPOSIT) {
            (bool ok,) = payable(address(v1)).call{value: RECEIVE_DEPOSIT}("");
            require(ok, "battery-v3: could not fund inner v1");
        }

        IProbe[] memory base = v1.probes(subject, asset);

        (bool found, bytes[] memory datas, uint256[][] memory aSlots, uint256[][] memory uSlots) =
            AbiRegistry.lookup(_delegateCodehash(subject));
        found; // a miss -> empty templates -> the probe reports abiUnavailable()

        p = new IProbe[](base.length + 1);
        for (uint256 i = 0; i < base.length; ++i) {
            p[i] = base[i];
        }
        p[base.length] = new AbiSynthProbe(SINK, asset, datas, aSlots, uSlots);
    }
}
