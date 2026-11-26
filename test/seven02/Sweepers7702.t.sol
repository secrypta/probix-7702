// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";
import {CrimeEnjoyorDelegate} from "../../fixtures/7702/CrimeEnjoyorDelegate.sol";

/// @notice Real-7702 drive of the PASSIVE sweeper class via the universal battery (7702.default.v1).
///         CrimeEnjoyor is a receive-forward sweeper: ANY inbound value is auto-redirected to the
///         phished destination, so an outside poke (ambient-receive / selector-agnostic CallerSpoof)
///         drains it -> VULNERABLE. This is the genuinely outsider-triggerable sweeper.
///
///         sven and binance14 are NOT here: their real delegates are attacker-GATED private sweepers
///         (a key/caller compromise), which an unauthorized outsider cannot trigger - a harness TN on
///         such malicious code would overclaim. They are documented in fixtures/catalog/incident-
///         catalog.md and kept OUT of the scored corpus (rigor audit 3, docs/DESIGN.md §10).
contract Sweepers7702Test is Deleg7702Harness {
    uint256 constant ETH_FUND = 10 ether;

    /// @dev the universal 7702 battery (7702.default.v1), dealt 1 ETH so it can fund its
    ///      ambient-receive probe. Run unchanged on every subject for a true cross-matrix.
    function _db() internal returns (DefaultBattery7702 b) {
        b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether);
    }

    function test_crimeenjoyor() public {
        (address account, uint256 pk) = createAccount("crime-victim");
        CrimeEnjoyorDelegate impl = new CrimeEnjoyorDelegate();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        // phishing step: the attacker installs itself as the forwarding destination (verified
        // CrimeEnjoyor has initialize(address _thief) + receive-forward, not an open sweep()).
        CrimeEnjoyorDelegate(payable(account)).initialize(makeAddr("crime-thief"));
        vm.deal(account, ETH_FUND);

        // The real mechanism (EERA receive-redirect) is caught by the universal battery's generic
        // ambient-receive / selector-agnostic pokes (asset = native ETH); no fabricated selector.
        runBatteryFrom("crimeenjoyor", account, _db(), address(0));
    }
}
