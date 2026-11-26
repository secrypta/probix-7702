// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {IBattery} from "../../src/core/IBattery.sol";
import {IProbe} from "../../src/core/IProbe.sol";

/// @dev test-only batteries for the override rule (no gate lines; ids never in a manifest).
contract OvrBatteryV1 is IBattery {
    function id() external pure returns (string memory) {
        return "test.ovr.v1";
    }

    function probes(address, address) external returns (IProbe[] memory p) {
        p = new IProbe[](0);
    }
}

contract OvrBatteryV2 is IBattery {
    function id() external pure returns (string memory) {
        return "test.ovr.v2";
    }

    function probes(address, address) external returns (IProbe[] memory p) {
        p = new IProbe[](0);
    }
}

contract OvrBatteryOther is IBattery {
    function id() external pure returns (string memory) {
        return "test.other.v1";
    }

    function probes(address, address) external returns (IProbe[] memory p) {
        p = new IProbe[](0);
    }
}

/// @notice Battery override rule (gate --battery-override): replace exactly the FROM battery, verify
///         the replacement's id, carry the funding, never fall back silently.
contract BatteryOverrideTest is ProbixBase {
    string constant ART_V2 = "BatteryOverride.t.sol:OvrBatteryV2";

    function test_ovr_replacesFromBattery() public {
        IBattery v1 = new OvrBatteryV1();
        vm.deal(address(v1), 3 ether);
        IBattery r = overrideBatteryWith(v1, "test.ovr.v2", "test.ovr.v1", ART_V2);
        assertTrue(address(r) != address(v1), "replaced");
        assertEq(r.id(), "test.ovr.v2");
        assertEq(address(r).balance, 3 ether, "funding carried over");
    }

    function test_ovr_otherBatteryUntouched() public {
        IBattery o = new OvrBatteryOther();
        IBattery r = overrideBatteryWith(o, "test.ovr.v2", "test.ovr.v1", ART_V2);
        assertEq(address(r), address(o), "a battery with another id is never replaced");
    }

    function test_ovr_idMismatchReverts() public {
        IBattery v1 = new OvrBatteryV1();
        vm.expectRevert();
        this.ext(v1, "test.ovr.v3", "test.ovr.v1", ART_V2); // artifact reports v2, not v3
    }

    function test_ovr_missingArtifactReverts() public {
        IBattery v1 = new OvrBatteryV1();
        vm.expectRevert();
        this.ext(v1, "test.ovr.v2", "test.ovr.v1", "");
    }

    function ext(IBattery b, string memory to, string memory from, string memory art) external returns (IBattery) {
        return overrideBatteryWith(b, to, from, art);
    }
}
