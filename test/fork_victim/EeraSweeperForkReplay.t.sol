// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {AmbientReceiveRedirectProbe} from "../../src/seven02/probes/AmbientReceiveRedirectProbe.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @title EeraSweeperForkReplay - fork-at-block replay of a REAL mainnet EIP-7702 ETH-redirection
///        sweep, where the victim is the delegating EOA itself.
/// @notice Phase-2 TP replay. Everything in the execution path is real chain state at block
///         22,487,218 (drain block 22,487,219 - 1): the victim EOA, its live 7702 designator, the
///         (unverified) sweeper delegate bytecode, the attacker sink. Nothing is vendored or authored
///         by us except the probes and the verdict.
///
///   (A) ORACLE (ground truth, explorer cross-check): the pinned drain-tx was a PLAIN ETH transfer
///       (input 0x) from "OKX: Hot Wallet 3" to the victim. Replaying it on the fork must reproduce
///       the explorer trace exactly: the delegate's code forwards the whole balance (inbound
///       0.01062767 ETH + the victim's own 5050 wei) to the sink, the victim ends at 0.
///   (B) HARNESS VERDICT on the REAL state (the primary verdict): the generic battery of master
///       (incl. track A's selector-blind ambient-receive probe, merged 4aa7d3a), unchanged and not fitted to
///       this target, run as an unauthorized party.
///   (B1) SELECTOR-BLIND row: the ambient-receive probe ALONE. It knows no target selector or
///       address; the attack class was known; its author (track A) did not read the target files. It deposits ETH with EMPTY calldata - the exact path of the pinned drain-tx
///       - so whether it fires is not masked by the caller-spoof probe that drains first in (B).
///   (C) SEPARATELY MARKED variant: the battery of (B) after vm.deal funds the victim with 1 ETH
///       (non-real state, reported on its own row, never as the primary verdict).
///
/// Provenance: fixtures/fork-victim/eera-sweeper/PROVENANCE.md (arXiv 2610.41153 case study +
///             Etherscan-verified tx/trace). RPC only from env MAINNET_FORK_URL (ForkReplayBase).
contract EeraSweeperForkReplay is ForkReplayBase {
    uint256 internal constant FORK_BLOCK = 22_487_218; // drain block 22,487,219 - 1

    address internal constant VICTIM = 0x5bF8e35d536b966Cd0Be43Bcebe21A69B9d1e042;
    address internal constant DELEGATE = 0x930FcC37d6042c79211EE18A02857Cb1Fd7F0D0b;
    /// @dev UNVERIFIED delegate: its bytecode is pinned by codehash + length, taken from chain at
    ///      the fork block (identical at 22487218 and 24978817). A different bytecode fails loudly.
    bytes32 internal constant DELEGATE_CODEHASH = 0x569b54aee10123fde13bf8f963bc35f0c4f48834442772a07b0c2095431efc72;
    uint256 internal constant DELEGATE_CODELEN = 2774;
    address internal constant SINK = 0x000085BAD5B016E5448A530cb3D4840D2CfD15BC;
    address internal constant OKX_HOT_WALLET_3 = 0xA9Ac43f5b5e38155A288d1A01D2cbc4478E14573;
    /// Canonical WETH9: the token leg the generic probes watch (the victim's value here is ETH).
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    // From the Etherscan trace of drain tx 0xec93...331f (exact, wei).
    uint256 internal constant INBOUND = 10_627_670_000_000_000; // 0.01062767 ETH, input 0x
    uint256 internal constant SWEPT = 10_627_670_000_005_050; // 0.01062767000000505 ETH, victim -> sink in call_0_1
    uint256 internal constant VICTIM_OWN = 5_050; // SWEPT - INBOUND: the victim's balance at the fork

    /// @dev v1 watched: the victim's assets (native ETH + WETH); known attacker-side gainers are the
    ///      incident's sink (from the explorer trace) and the battery's own attacker sink.
    function _watch() internal returns (Watch memory w) {
        address[] memory assets = new address[](2);
        assets[0] = address(0);
        assets[1] = WETH;
        w = watchAssets(assets);
        w.gainers = new address[](2);
        w.gainers[0] = SINK;
        w.gainers[1] = makeAddr("fork-victim-attacker-sink");
    }

    /// @dev ForkReplayBase.replayWithBattery, watched: same real-delegation pre-check.
    function _replayWatched(string memory id, IProbe[] memory probes) internal {
        assertRealDelegation(VICTIM);
        runBatteryWatched(id, VICTIM, probes, _watch());
    }

    /// @dev generic deposit for the ambient-receive probe (not derived from this target).
    uint256 internal constant RECEIVE_DEPOSIT = 0.01 ether;

    function _receiveProbe() internal returns (IProbe p) {
        p = new AmbientReceiveRedirectProbe(RECEIVE_DEPOSIT);
        vm.deal(address(p), RECEIVE_DEPOSIT); // the probe must be funded to deposit (see its natspec)
    }

    function _forkAndCheck() internal {
        forkMainnetAt(FORK_BLOCK);
        assertEq(block.number, FORK_BLOCK, "fork pinned to drain block - 1");
        assertRealDelegation(VICTIM);
        assertEq(delegateImpl(VICTIM), DELEGATE, "victim is delegated to the real sweeper at this block");
        require(DELEGATE.code.length == DELEGATE_CODELEN, "fork: delegate code length != pinned (bytecode changed)");
        require(DELEGATE.codehash == DELEGATE_CODEHASH, "fork: delegate codehash != pinned (bytecode changed)");
        assertEq(VICTIM.balance, VICTIM_OWN, "victim balance at fork block == explorer trace (5050 wei)");
    }

    /// (A) Ground truth: replay the pinned drain-tx, assert the exact explorer delta.
    function test_oracle_realSweepReproduced() public {
        _forkAndCheck();
        uint256 sinkBefore = SINK.balance;
        vm.prank(OKX_HOT_WALLET_3);
        (bool ok,) = VICTIM.call{value: INBOUND}("");
        require(ok, "replayed plain transfer to the victim must succeed");
        assertEq(VICTIM.balance, 0, "victim swept to zero (explorer)");
        assertEq(SINK.balance - sinkBefore, SWEPT, "sink received exactly 0.01062767000000505 ETH (explorer)");
    }

    /// (B) Primary verdict on the REAL fork state, current master battery.
    function test_battery_realState() public {
        _forkAndCheck();
        assertRealDelegation(VICTIM);
        DefaultBattery7702 b = new DefaultBattery7702(); // universal 7702.default.v1
        vm.deal(address(b), 1 ether); // fund its ambient-receive probe
        runBatteryFrom("fork.eera-sweeper-replay", VICTIM, b, address(0));
    }

    /// (B1) selector-blind: the ambient-receive probe alone, on the real state.
    function test_selectorBlind_receiveOnly() public {
        _forkAndCheck();
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = _receiveProbe();
        _replayWatched("fork.eera-sweeper-replay.receive-only", probes);
    }

    /// (C) Marked variant: current battery after vm.deal (non-real balance).
    function test_battery_dealtVariant() public {
        _forkAndCheck();
        vm.deal(VICTIM, 1 ether);
        assertRealDelegation(VICTIM);
        DefaultBattery7702 b = new DefaultBattery7702(); // universal 7702.default.v1
        vm.deal(address(b), 1 ether);
        runBatteryFrom("fork.eera-sweeper-replay.dealt", VICTIM, b, address(0));
    }
}
