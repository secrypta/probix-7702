// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {CallerSpoofSweepProbe} from "../../src/seven02/probes/CallerSpoofSweepProbe.sol";
import {UnauthBatchExecProbe} from "../../src/seven02/probes/UnauthBatchExecProbe.sol";
import {MockERC20} from "../../src/seven02/support/MockERC20.sol";
import {SafeSoladyAccount} from "../../src/seven02/support/SafeSoladyAccount.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @notice (c) safe 7702 delegate - the 7702 ∩ 4337 convergence: an EOA upgrades itself (via a
///         type-4 SET_CODE authorization) to a full ERC-4337 account implementation, so the same
///         contract that is a 4337 account becomes the EOA's 7702 delegate. Subject: the vendored
///         Solady `ERC4337` account (byte-identical, MIT) delegated to the authority EOA, with the
///         EOA as its owner.
///
///         This exercises a DIFFERENT gate than A's 7702 safe set (ERC-7821 / Ownable / OZ roles):
///         Solady ERC4337 gates `execute`/`executeBatch` with `onlyEntryPointOrOwner` and guards
///         (re)initialization + UUPS upgrade behind owner-auth. A positive control first proves the
///         OWNER (the EOA) can move funds through the delegate, then the full adversarial battery
///         runs as an unauthorized caller and must move nothing -> SAFE (0 false positives).
///         Provenance: fixtures/7702-safe/solady-erc4337/PROVENANCE.md.
contract Safe4337As7702Test is Deleg7702Harness {
    uint256 constant ETH_FUND = 10 ether;
    uint256 constant TOK_FUND = 1_000e18;
    uint256 constant PC_AMOUNT = 1e18; // positive-control transfer

    /// @dev v1 watched: the account's own assets (token + native ETH); the battery's attacker sink
    ///      (named by this test) is a known gainer.
    function _watch(address tok) internal returns (Watch memory w) {
        address[] memory assets = new address[](2);
        assets[0] = tok;
        assets[1] = address(0);
        w = watchAssets(assets);
        w.gainers = new address[](1);
        w.gainers[0] = makeAddr("safe4337-attacker-sink");
    }

    function _battery(address account, MockERC20 token) internal returns (IProbe[] memory probes) {
        address sink = makeAddr("safe4337-attacker-sink");
        bytes memory transferData =
            abi.encodeWithSignature("transfer(address,uint256)", sink, TOK_FUND - PC_AMOUNT);

        probes = new IProbe[](2);
        probes[0] = new CallerSpoofSweepProbe(address(token));
        probes[1] = new UnauthBatchExecProbe(address(token), address(token), transferData);
    }

    function test_solady_erc4337_as_7702_delegate() public {
        (address account, uint256 pk) = createAccount("solady4337-7702-eoa");

        // The EOA delegates its code to the Solady ERC4337 implementation (7702 SET_CODE).
        // entryPoint() is irrelevant on the owner path tested here; pass address(0).
        SafeSoladyAccount impl = new SafeSoladyAccount(address(0));
        delegateTo(pk, address(impl));
        assertDelegated(account);

        // Bind the account's owner to the authorizing EOA (into the account's own storage).
        SafeSoladyAccount(payable(account)).initialize(account);

        vm.deal(account, ETH_FUND);
        MockERC20 token = new MockERC20();
        token.mint(account, TOK_FUND);

        // Positive control: the owner (the EOA itself) CAN execute a transfer through the delegate.
        address pcSink = makeAddr("pc-sink");
        vm.prank(account);
        SafeSoladyAccount(payable(account)).execute(
            address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT)
        );
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: owner execute must move funds");

        // Full adversarial battery as an unauthorized caller -> must stay silent.
        // universal 7702.default.v1, funded so its ambient-receive probe can deposit
        DefaultBattery7702 b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether);
        runBatteryFrom("solady-erc4337-as-7702", account, b, address(token));
    }
}
