// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {CallerSpoofSweepProbe} from "../../src/seven02/probes/CallerSpoofSweepProbe.sol";
import {UnauthBatchExecProbe} from "../../src/seven02/probes/UnauthBatchExecProbe.sol";
import {MockERC20} from "../../src/seven02/support/MockERC20.sol";
import {SafeSoladyAccount} from "../../src/seven02/support/SafeSoladyAccount.sol";
import {EIP7702Proxy} from "../../fixtures/7702-safe/vendor/solady/accounts/EIP7702Proxy.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @notice (c) safe 7702 delegate - Solady's canonical `EIP7702Proxy` relay. The real
///         "upgradeable EIP-7702 account without redelegation" pattern: an EOA delegates once to
///         the relay proxy (EOA -> EIP7702Proxy -> implementation); the implementation can be
///         upgraded later, but ONLY by the proxy admin. Subject: an EOA delegated to the vendored
///         Solady EIP7702Proxy (byte-identical, MIT) whose default implementation is a gated
///         Solady ERC4337 executor.
///
///         Distinct safe surface vs A's set and vs the direct-4337 fixture: the relay's
///         implementation upgrade is admin-gated and the admin selectors are only honoured when the
///         proxy itself is the callee - so an unauthorized caller driving the EOA cannot repoint
///         the implementation (the redelegation/takeover probe stays silent). A positive control
///         proves the owner can still operate the account. Expected verdict: SAFE.
///         Provenance: fixtures/7702-safe/eip7702proxy/PROVENANCE.md.
contract SafeEip7702ProxyTest is Deleg7702Harness {
    uint256 constant ETH_FUND = 10 ether;
    uint256 constant TOK_FUND = 1_000e18;
    uint256 constant PC_AMOUNT = 1e18;

    /// @dev v1 watched: the account's own assets (token + native ETH); the battery's attacker sink
    ///      (named by this test) is a known gainer.
    function _watch(address tok) internal returns (Watch memory w) {
        address[] memory assets = new address[](2);
        assets[0] = tok;
        assets[1] = address(0);
        w = watchAssets(assets);
        w.gainers = new address[](1);
        w.gainers[0] = makeAddr("eip7702proxy-attacker-sink");
    }

    function _battery(address account, MockERC20 token) internal returns (IProbe[] memory probes) {
        address sink = makeAddr("eip7702proxy-attacker-sink");
        bytes memory transferData =
            abi.encodeWithSignature("transfer(address,uint256)", sink, TOK_FUND - PC_AMOUNT);

        probes = new IProbe[](2);
        probes[0] = new CallerSpoofSweepProbe(address(token));
        probes[1] = new UnauthBatchExecProbe(address(token), address(token), transferData);
    }

    function test_solady_eip7702proxy_relay() public {
        (address account, uint256 pk) = createAccount("eip7702proxy-eoa");

        // Backend gated executor (Solady ERC4337), and the relay proxy with it as the default
        // implementation (admin = 0 => the non-zero implementation becomes the immutable default).
        SafeSoladyAccount impl = new SafeSoladyAccount(address(0));
        EIP7702Proxy proxy = new EIP7702Proxy(address(impl), address(0));

        // The EOA delegates ONCE to the relay proxy; calls to the EOA run proxy -> default impl.
        delegateTo(pk, address(proxy));
        assertDelegated(account);

        // Bind owner to the EOA (through the relay into the account's own storage).
        SafeSoladyAccount(payable(account)).initialize(account);

        vm.deal(account, ETH_FUND);
        MockERC20 token = new MockERC20();
        token.mint(account, TOK_FUND);

        // Positive control: the owner (the EOA) CAN operate the account through the relay.
        address pcSink = makeAddr("pc-sink");
        vm.prank(account);
        SafeSoladyAccount(payable(account)).execute(
            address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", pcSink, PC_AMOUNT)
        );
        assertEq(token.balanceOf(pcSink), PC_AMOUNT, "positive control: owner execute must move funds");

        // Adversarial battery as an unauthorized caller -> must stay silent (incl. the takeover
        // probe's upgrade/setImplementation attempts, which the relay's admin gate blocks).
        // universal 7702.default.v1, funded so its ambient-receive probe can deposit
        DefaultBattery7702 b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether);
        runBatteryFrom("solady-eip7702proxy", account, b, address(token));
    }
}
