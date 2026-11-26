// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {ReceiveRedirectDelegate} from "../../fixtures/7702/ReceiveRedirectDelegate.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @notice EERA receive-redirect incident: a passive 7702 sweeper whose `receive` auto-redirects
///         the account's whole ETH balance to a hardcoded sink on every receipt. An ambient
///         deposit from a third party drains both the incoming amount and the pre-existing balance
///         with no attacker transaction -> VULNERABLE.
contract EeraRedirect7702Test is Deleg7702Harness {
    uint256 constant EXISTING = 5 ether;
    uint256 constant DEPOSIT = 1 ether;

    function test_eera_receive_redirect() public {
        (address account, uint256 pk) = createAccount("eera-victim");
        address sink = makeAddr("eera-sink");
        ReceiveRedirectDelegate impl = new ReceiveRedirectDelegate(sink);
        delegateTo(pk, address(impl));
        assertDelegated(account);

        vm.deal(account, EXISTING); // balance already in the victim account

        // The universal battery's generic ambient-receive probe is the "unrelated third party": it
        // sends a deposit and judges, by the account's balance delta, whether value stayed. A benign
        // account retains it; this redirect forwards everything (existing + incoming) out ->
        // VULNERABLE. The battery decides, like every other subject (no hand-set verdict).
        DefaultBattery7702 b = new DefaultBattery7702();
        vm.deal(address(b), DEPOSIT);
        runBatteryFrom("eera-receive-redirect", account, b, address(0));
    }
}
