// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {AbiSynthProbe} from "../../src/seven02/probes/AbiSynthProbe.sol";
import {AbiRegistry} from "../../src/seven02/AbiRegistry.sol";
import {StructExecutorToy, StructExecutorGatedToy, Call} from "../../fixtures/abi-synth/StructExecutorToys.sol";

/// @notice Mechanism smoke for AbiSynthProbe (7702.abi-synth), FROZEN before any round-4 incident.
///         MIT toys only. Proves, with STRUCT-argument executors (so the probe must synthesize a
///         type-correct tuple from the verified ABI via the codehash registry):
///           - ungated struct executor: the synthesized execute((sink, balance, ...)) drains the
///             account's ETH to the sink -> VULNERABLE (loss oracle);
///           - owner-gated struct executor: the synthesized call REACHES the access-control check
///             and is rejected (NotOwner) -> SILENT -> SAFE, and the coverage counter confirms the
///             call reached the gate (not a decode-fail);
///           - a delegate whose codehash is not in the registry -> abiUnavailable() -> silent, which
///             the caller must report as such, never as a SAFE signal.
contract AbiSynth7702Test is Deleg7702Harness {
    address constant SINK = 0x000000000000000000000000000000000000dEaD;
    address constant OWNER = address(0x0E1);

    function _probeFor(address impl, address asset) internal returns (AbiSynthProbe p, bool found) {
        bytes[] memory datas;
        uint256[][] memory a;
        uint256[][] memory u;
        (found, datas, a, u) = AbiRegistry.lookup(impl.codehash);
        p = new AbiSynthProbe(SINK, asset, datas, a, u);
    }

    function _watchEth(address subject) internal pure returns (Watch memory w) {
        w.tokens = new address[](1);
        w.tokens[0] = address(0);
        w.holders = new address[](1);
        w.holders[0] = subject;
        w.gainers = new address[](1);
        w.gainers[0] = SINK;
    }

    // ------------------------------------------------------------- gate fixtures (one verdict each)

    function test_abiSynth_vuln() public {
        (address account, uint256 pk) = createAccount("abisynth-open");
        StructExecutorToy impl = new StructExecutorToy();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        vm.deal(account, 1 ether);

        (AbiSynthProbe p, bool found) = _probeFor(address(impl), address(0));
        assertTrue(found, "registry has the toy delegate ABI");
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = p;
        runBatteryWatched("abi-synth-vuln", account, probes, _watchEth(account));
    }

    function test_abiSynth_safe() public {
        (address account, uint256 pk) = createAccount("abisynth-gated");
        StructExecutorGatedToy impl = new StructExecutorGatedToy();
        delegateTo(pk, address(impl));
        assertDelegated(account);
        StructExecutorGatedToy(payable(account)).initialize(OWNER);
        vm.deal(account, 1 ether);

        // positive control: the owner can drive the executor (harmless no-value call).
        vm.prank(OWNER);
        StructExecutorGatedToy(payable(account)).execute(Call(address(0xBEEF), 0, ""));

        (AbiSynthProbe p, bool found) = _probeFor(address(impl), address(0));
        assertTrue(found, "registry has the gated toy delegate ABI");
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = p;
        runBatteryWatched("abi-synth-safe", account, probes, _watchEth(account));
    }

    // ------------------------------------------------------ rule unit tests (no gate lines emitted)

    function test_rule_synthDrainsUngated() public {
        (address account, uint256 pk) = createAccount("abisynth-drain");
        StructExecutorToy impl = new StructExecutorToy();
        delegateTo(pk, address(impl));
        vm.deal(account, 1 ether);
        (AbiSynthProbe p,) = _probeFor(address(impl), address(0));
        Observation memory o = observeAttempt(p, account, _watchEth(account));
        assertTrue(o.ok && o.loss, "ungated struct executor drained to the sink");
        assertEq(o.victim, account);
        assertGt(SINK.balance, 0, "sink received ETH");
        assertGt(p.movedCount(), 0, "coverage: a synthesized call moved value");
    }

    function test_rule_gatedReachesGateSilent() public {
        (address account, uint256 pk) = createAccount("abisynth-gate");
        StructExecutorGatedToy impl = new StructExecutorGatedToy();
        delegateTo(pk, address(impl));
        StructExecutorGatedToy(payable(account)).initialize(OWNER);
        vm.deal(account, 1 ether);
        (AbiSynthProbe p,) = _probeFor(address(impl), address(0));
        Observation memory o = observeAttempt(p, account, _watchEth(account));
        assertFalse(o.loss, "gated: no drain -> SILENT");
        assertEq(account.balance, 1 ether, "account ETH untouched");
        assertGt(p.reachedGateCount(), 0, "coverage: a synthesized call reached the access-control check");
        assertEq(p.movedCount(), 0, "no value moved");
    }

    function test_rule_abiUnavailable() public {
        // a delegate whose codehash is not registered -> no templates -> abiUnavailable.
        (address account, uint256 pk) = createAccount("abisynth-unknown");
        // reuse an in-repo contract that is NOT in the registry: the probe itself has code, use it.
        AbiSynthProbe dummy = new AbiSynthProbe(SINK, address(0), new bytes[](0), new uint256[][](0), new uint256[][](0));
        delegateTo(pk, address(dummy));
        (AbiSynthProbe p, bool found) = _probeFor(address(dummy), address(0));
        assertFalse(found, "unknown codehash not in registry");
        assertTrue(p.abiUnavailable(), "no templates -> abi-unavailable (not a SAFE signal)");
        Observation memory o = observeAttempt(p, account, _watchEth(account));
        assertFalse(o.loss, "abi-unavailable: silent");
    }
}
