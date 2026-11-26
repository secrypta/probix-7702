// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProvSafe7702Base} from "./ProvSafe7702.t.sol";
import {AbiSynthProbe} from "../../src/seven02/probes/AbiSynthProbe.sol";
import {AbiRegistry} from "../../src/seven02/AbiRegistry.sol";

/// @title AbiSynthCoverage7702 - DIAGNOSTIC ONLY (emits no verdict, changes no score): per
///        SAFE delegate, how the frozen 7702.abi-synth probe's synthesized calls land
///        - moved-value / reached-gate / decode-fail / returned - and whether the delegate's verified
///        ABI was available in the codehash registry. This is the "reached-gate fraction per safe
///        row" the round-4 freeze reports. It builds the same fresh delegated account as the scored
///        runner, fetches the probe's templates from AbiRegistry by the delegate's runtime codehash,
///        and calls `attempt` DIRECTLY (so the coverage counters survive, unlike inside runBattery).
contract AbiSynthCoverage7702 is ProvSafe7702Base {
    address constant SINK = 0x000000000000000000000000000000000000dEaD;

    // R3 safe delegates (fork block 26467632); addresses per fixtures/fork-prov-r3/PROVENANCE.md.
    uint256 constant R3_BLOCK = 26_467_632;
    address constant UTILA = 0x5ac4c3F3d60d9186Baf971Aa1BdA7c3924adec4c;
    address constant TANGEM = 0xb94B392b61c16Ddb7118849D4970570C07F75dD1;
    address constant WALLETCORE = 0x69e6bd1C4082403Fc7917a61F6216552fC1a541D;

    function _report(string memory tag, address subject, address delegate) internal {
        (bool found, bytes[] memory d, uint256[][] memory a, uint256[][] memory u) =
            AbiRegistry.lookup(delegate.codehash);
        AbiSynthProbe p = new AbiSynthProbe(SINK, WETH, d, a, u);
        emit log(tag);
        if (!found || p.abiUnavailable()) {
            emit log("  ABI-UNAVAILABLE (not a SAFE signal)");
            return;
        }
        p.attempt(subject);
        emit log_named_uint("  templates", d.length);
        emit log_named_uint("  moved-value", p.movedCount());
        emit log_named_uint("  reached-gate", p.reachedGateCount());
        emit log_named_uint("  decode-fail", p.decodeFailCount());
        emit log_named_uint("  returned", p.returnedCount());
    }

    function test_cov_abisynth_PR02_calibur() public {
        _fork();
        (address acc,) = _freshDelegatedFunded("cov-calibur", CALIBUR);
        _report("PR-02 calibur", acc, CALIBUR);
    }

    function test_cov_abisynth_PR03_coinbase() public {
        _fork();
        (address acc,) = _freshDelegatedFunded("cov-coinbase", CB_PROXY);
        _report("PR-03 coinbase-eip7702proxy", acc, CB_PROXY);
    }

    function test_cov_abisynth_PR04_ambire() public {
        _fork();
        (address acc,) = _freshDelegatedFunded("cov-ambire", AMBIRE);
        _report("PR-04 ambire", acc, AMBIRE);
    }

    function _forkR3() internal {
        string memory url = vm.envOr("MAINNET_FORK_URL", string(""));
        if (bytes(url).length == 0) revert("PROBIX_NOTRUN mainnet: MAINNET_FORK_URL unset");
        vm.createSelectFork(url, R3_BLOCK);
        assertEq(block.number, R3_BLOCK, "R3 fork block");
    }

    function test_cov_abisynth_R3S1_utila() public {
        _forkR3();
        (address acc, uint256 pk) = createAccount("cov-utila");
        delegateTo(pk, UTILA);
        vm.deal(acc, 10 ether);
        deal(WETH, acc, 100 ether);
        _report("R3-S1 utila", acc, UTILA);
    }

    function test_cov_abisynth_R3S2_tangem() public {
        _forkR3();
        (address acc, uint256 pk) = createAccount("cov-tangem");
        delegateTo(pk, TANGEM);
        vm.deal(acc, 10 ether);
        deal(WETH, acc, 100 ether);
        _report("R3-S2 tangem", acc, TANGEM);
    }

    function test_cov_abisynth_R3S3_walletcore() public {
        _forkR3();
        (address acc, uint256 pk) = createAccount("cov-walletcore");
        delegateTo(pk, WALLETCORE);
        vm.deal(acc, 10 ether);
        deal(WETH, acc, 100 ether);
        _report("R3-S3 walletcore", acc, WALLETCORE);
    }
}
