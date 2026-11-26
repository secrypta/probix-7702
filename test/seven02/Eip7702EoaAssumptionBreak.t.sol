// SPDX-License-Identifier: MIT
pragma solidity ^0.8.33;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {EoaGuardedVault} from "../../fixtures/7702/eoa-assumption/EoaGuardedVault.sol";
import {ReentrantDelegate} from "../../fixtures/7702/eoa-assumption/ReentrantDelegate.sol";
import {PlainReentrantContract} from "../../fixtures/7702/eoa-assumption/PlainReentrantContract.sol";

/// @title Eip7702EoaAssumptionBreak — N1 demo (a recognized 7702 class, proven on executed txs).
/// @notice EIP-7702 breaks another protocol's `msg.sender == tx.origin` EOA-only assumption. The
///         guard that blocks an ordinary contract is satisfied by a 7702-delegated EOA that
///         nonetheless executes code (reentrancy here). The two tests are a differential: the
///         contract is blocked, the delegated EOA is not.
contract Eip7702EoaAssumptionBreak is Deleg7702Harness {
    function test_eoa_guard_bypassed_by_7702_delegate() public {
        EoaGuardedVault vault = new EoaGuardedVault{value: 10 ether}();
        ReentrantDelegate delegate = new ReentrantDelegate(vault);

        (address eoa, uint256 pk) = createAccount("n1-attacker");
        delegateTo(pk, address(delegate));
        assertDelegated(eoa);

        uint256 vaultBefore = address(vault).balance;
        uint256 eoaBefore = eoa.balance;

        // The attacker drives their own delegated EOA: tx.origin == msg.sender == eoa.
        vm.prank(eoa, eoa);
        ReentrantDelegate(payable(eoa)).attack();

        // The "EOA only" guard PASSED, yet the EOA ran code and re-entered: multi-reward drain.
        assertGt(eoa.balance - eoaBefore, 1 ether, "7702 EOA drained more than one reward");
        assertLt(address(vault).balance, vaultBefore - 1 ether, "vault lost more than one reward");
    }

    function test_differential_plain_contract_is_blocked() public {
        EoaGuardedVault vault = new EoaGuardedVault{value: 10 ether}();
        PlainReentrantContract attacker = new PlainReentrantContract(vault);

        (address eoa,) = createAccount("n1-user");

        // An ordinary contract is msg.sender but never tx.origin -> the guard blocks it.
        vm.prank(eoa, eoa);
        vm.expectRevert(bytes("EOA only"));
        attacker.attack();
    }
}
