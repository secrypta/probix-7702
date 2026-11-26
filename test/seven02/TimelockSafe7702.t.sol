// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";
import {TestToken} from "../../fixtures/7702/TestToken.sol";
import {SoladyTimelockDelegate} from "../../fixtures/7702/SoladyTimelockDelegate.sol";

/// @notice Real-7702 drive of the unmodified Solady Timelock as a time-delayed, role-gated
///         executor. Positive control proves the authorized propose->wait->execute path works;
///         the unauthorized battery (no EXECUTOR_ROLE, no Ready operation) must move nothing -> SAFE.
contract TimelockSafe7702Test is Deleg7702Harness {
    uint256 constant ETH_FUND = 10 ether;
    uint256 constant TOK_FUND = 1_000e18;
    uint256 constant PC_AMOUNT = 1e18;
    uint256 constant MIN_DELAY = 100;
    bytes32 constant BATCH_MODE = bytes32(uint256(0x01) << 248);

    struct ExecCall {
        address target;
        uint256 value;
        bytes data;
    }

    function _executionData(address target, bytes memory data) internal pure returns (bytes memory) {
        ExecCall[] memory calls = new ExecCall[](1);
        calls[0] = ExecCall(target, 0, data);
        return abi.encode(calls);
    }

    /// @dev the universal 7702 battery (7702.default.v1), dealt 1 ETH to fund its ambient-receive probe.
    function _db() internal returns (DefaultBattery7702 b) {
        b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether);
    }

    function test_solady_timelock() public {
        (address account, uint256 pk) = createAccount("timelock-eoa");
        SoladyTimelockDelegate impl = new SoladyTimelockDelegate();
        delegateTo(pk, address(impl));
        assertDelegated(account);

        // bind roles into the ACCOUNT's storage: the account is admin/proposer/executor/canceller.
        address[] memory one = new address[](1);
        one[0] = account;
        SoladyTimelockDelegate(payable(account)).initialize(MIN_DELAY, account, one, one, one);

        vm.deal(account, ETH_FUND);
        TestToken token = new TestToken();
        token.mint(account, TOK_FUND);

        // positive control: propose -> wait out the delay -> execute a legitimate transfer.
        address pcSink = makeAddr("pc-sink");
        bytes memory inner = abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT);
        bytes memory execData = _executionData(address(token), inner);
        vm.prank(account);
        SoladyTimelockDelegate(payable(account)).propose(BATCH_MODE, execData, MIN_DELAY);
        vm.warp(block.timestamp + MIN_DELAY + 1);
        vm.prank(account);
        SoladyTimelockDelegate(payable(account)).execute(BATCH_MODE, execData);
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: timelocked exec must run after delay");

        // unauthorized universal battery: no role, nothing proposed -> every probe silent -> SAFE.
        runBatteryFrom("solady-timelock", account, _db(), address(token));
    }
}
