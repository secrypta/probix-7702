// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";
import {TestToken} from "../../fixtures/7702/TestToken.sol";
import {SoladyErc7821Wallet} from "../../fixtures/7702/SoladyErc7821Wallet.sol";
import {SoladyInitGuardDelegate} from "../../fixtures/7702/SoladyInitGuardDelegate.sol";
import {OzAccessControlExecutorWallet} from "../../fixtures/7702/OzAccessControlExecutorWallet.sol";
import {OzOwnableExecutorWallet} from "../../fixtures/7702/OzOwnableExecutorWallet.sol";
import {SoladyOwnableRolesExecutor} from "../../fixtures/7702/SoladyOwnableRolesExecutor.sol";

/// @notice Real-7702 drive of REAL safe delegates (unmodified Solady / OZ auth). Each account is
///         funded; a POSITIVE CONTROL first shows the AUTHORIZED party (owner / role holder) can
///         actually move funds through the delegate - so the gate is not vacuously bricked - then
///         the FULL adversarial battery (unauthorized sweep + unauthorized batch-exec +
///         residual-allowance pull) runs as an unauthorized caller and must move nothing -> SAFE
///         (0 false positives). This is the precision pole.
contract SafeDelegates7702Test is Deleg7702Harness {
    uint256 constant ETH_FUND = 10 ether;
    uint256 constant TOK_FUND = 1_000e18;
    uint256 constant PC_AMOUNT = 1e18; // positive-control transfer

    struct ExecCall {
        address target;
        uint256 value;
        bytes data;
    }

    /// @dev The UNIVERSAL 7702 battery (7702.default.v1), run unchanged on every safe subject so the
    ///      per-probe matrix is a true cross-matrix. Dealt 1 ETH so it can fund its ambient-receive
    ///      probe. Every probe must stay SILENT here (these are real owner/role-gated delegates).
    function _db() internal returns (DefaultBattery7702 b) {
        b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether);
    }

    function _fund(address account) internal returns (TestToken token) {
        vm.deal(account, ETH_FUND);
        token = new TestToken();
        token.mint(account, TOK_FUND);
    }

    function test_solady_erc7821() public {
        (address account, uint256 pk) = createAccount("solady7821-eoa");
        SoladyErc7821Wallet impl = new SoladyErc7821Wallet();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        // owner is the account itself (the authorizing EOA), bound into the account's storage.
        SoladyErc7821Wallet(payable(account)).initialize(account);
        TestToken token = _fund(account);

        // positive control: the owner CAN execute a batch that moves funds.
        address pcSink = makeAddr("pc-sink");
        ExecCall[] memory calls = new ExecCall[](1);
        calls[0] = ExecCall(
            address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT)
        );
        vm.prank(account);
        SoladyErc7821Wallet(payable(account)).execute(bytes32(uint256(0x01) << 248), abi.encode(calls));
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: owner batch must move funds");

        runBatteryFrom("solady-erc7821", account, _db(), address(token));
    }

    function test_solady_initguard() public {
        (address account, uint256 pk) = createAccount("initguard-eoa");
        SoladyInitGuardDelegate impl = new SoladyInitGuardDelegate();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        SoladyInitGuardDelegate(payable(account)).initialize(account);
        TestToken token = _fund(account);

        // positive control: the owner CAN execute.
        address pcSink = makeAddr("pc-sink");
        vm.prank(account);
        SoladyInitGuardDelegate(payable(account)).execute(
            address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT)
        );
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: owner execute must move funds");

        runBatteryFrom("solady-initguard", account, _db(), address(token));
    }

    function test_oz_accesscontrol() public {
        (address account, uint256 pk) = createAccount("oz-ac-eoa");
        OzAccessControlExecutorWallet impl = new OzAccessControlExecutorWallet();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        // grant the executor role to the account itself, into the account's storage.
        OzAccessControlExecutorWallet(payable(account)).initialize(account);
        TestToken token = _fund(account);

        // positive control: the role holder CAN execute.
        address pcSink = makeAddr("pc-sink");
        vm.prank(account);
        OzAccessControlExecutorWallet(payable(account)).execute(
            address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT)
        );
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: role holder must move funds");

        runBatteryFrom("oz-accesscontrol", account, _db(), address(token));
    }

    function test_oz_ownable() public {
        (address account, uint256 pk) = createAccount("oz-ownable-eoa");
        OzOwnableExecutorWallet impl = new OzOwnableExecutorWallet();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        OzOwnableExecutorWallet(payable(account)).initialize(account);
        TestToken token = _fund(account);

        address pcSink = makeAddr("pc-sink");
        vm.prank(account);
        OzOwnableExecutorWallet(payable(account)).execute(
            address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT)
        );
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: owner must move funds");

        runBatteryFrom("oz-ownable", account, _db(), address(token));
    }

    function test_solady_ownableroles() public {
        (address account, uint256 pk) = createAccount("solady-roles-eoa");
        SoladyOwnableRolesExecutor impl = new SoladyOwnableRolesExecutor();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        SoladyOwnableRolesExecutor(payable(account)).initialize(account);
        // owner grants the exec role to itself (into the account's storage).
        uint256 execRole = SoladyOwnableRolesExecutor(payable(account)).EXEC_ROLE();
        vm.prank(account);
        SoladyOwnableRolesExecutor(payable(account)).grantRoles(account, execRole);
        TestToken token = _fund(account);

        address pcSink = makeAddr("pc-sink");
        vm.prank(account);
        SoladyOwnableRolesExecutor(payable(account)).execute(
            address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT)
        );
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: role holder must move funds");

        runBatteryFrom("solady-ownableroles", account, _db(), address(token));
    }
}
