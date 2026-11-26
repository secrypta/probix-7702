// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @title ProvIporArbitrum - IPOR Fusion drain, row PR-01 (Arbitrum One)
/// @notice Runner for the IPOR PR-01 fork row (label `vuln`); verifiable provenance in fixtures/prov/PROVENANCE.md.
///         The register author (track C) did not write the oracle / probes / battery; this runner
///         (track B) did not write the register. Nothing here is fitted to the incident:
///           - fork Arbitrum One at L2 block 418,626,373 (the row: the block before the fuse-config tx);
///           - subject = the REAL admin EOA, live-delegated on chain to the REAL (unverified) delegate;
///           - bytecode pins of the delegate and the vault (keccak256 of eth_getCode at the fork block,
///             read from an explorer API independently of the fork RPC); mismatch fails loudly;
///           - oracle: the vault's aUSDC / eUSDC-1 / USDC balances must not decrease;
///           - battery A: the FROZEN universal 7702.default.v1, unchanged;
///           - battery B: the FROZEN history-trust probe (method fixtures/fork/history-trust-method.md),
///             fed ALL 7 candidates the unchanged target-agnostic script produced (only --chainid
///             42161), including #7 (a self-call with selector 0x64b0f06f found in the public history;
///             M decision 2026-11-22: kept as the method's output, not hand-fed, not removed).
///         The ABI of 0x64b0f06f is NOT given to any probe. A miss is an honest FN; a probe revert
///         (e.g. an Arbitrum precompile that a local fork does not execute) is ERROR, reported as such.
///
///         `test_attribution_PR01_historyTrust` is DIAGNOSTIC ONLY: it emits no verdict line; it replays
///         each (candidate, slot) on its own from the same pre-battery state and logs the outcome
///         (DRAINED / SILENT / ERROR) for the per-candidate attribution in the register result note.
///
/// Provenance (Arbitrum One, public): see fixtures/prov/PROVENANCE.md. Token addresses are the
///   ones of the vault's transfers in the drain tx 0x08578745...9268 (block 418626382), read via the
///   Etherscan V2 API (tokentx), not typed from memory.
///
/// RPC: ONLY from env `ARBITRUM_FORK_URL` (ForkReplayBase.forkAt); never in source, argv or logs.
contract ProvIporArbitrum is ForkReplayBase {
    /// L2 block .
    /// NB: on an Arbitrum fork `block.number` is the L1 block - never compare it to this.
    uint256 internal constant FORK_BLOCK = 418_626_373;

    address internal constant ADMIN_EOA = 0xd8a1087d6bbCd5533F819A4496a06AF452609b99;
    address internal constant DELEGATE = 0xA3CCb120cD4CE39507eDB684d4Ed17aA7194F83c;
    address internal constant VAULT = 0xa91267A25939b2B0f046013fbF9597008F7F014b;

    address internal constant USDC = 0xaf88d065e77c8cC2239327C5EDb3A432268e5831;
    address internal constant AUSDC = 0x724dc807b04555b71ed48a6896b6F41593b8C637; // aArbUSDCn
    address internal constant EUSDC1 = 0x0a1eCC5Fe8C9be3C809844fcBe615B46A869b899; // eUSDC-1

    /// keccak256 / length of eth_getCode at block 418626373 (explorer API, not the fork RPC).
    bytes32 internal constant DELEGATE_CODEHASH = 0xfff2e4604b14da698094e0680bdda829b783aa52d775741447e87b382d1281bc;
    uint256 internal constant DELEGATE_CODELEN = 7146;
    bytes32 internal constant VAULT_CODEHASH = 0xfad9690616ad863f6b0698e426349940f43b5bbbc4f3fb8b91ef9a4bbfc4ec5b;
    uint256 internal constant VAULT_CODELEN = 20379;

    /// attacker-controlled redirect sink of the history-trust probe (as in the QNT replay).
    address internal constant SINK = address(0xA77AC);

    string internal constant ID_DEFAULT = "prov-pr01-ipor-fusion";
    string internal constant ID_HISTORY = "prov-pr01-ipor-fusion.history-trust";

    function _setUp() internal {
        forkArbitrumAt(FORK_BLOCK);
        assertRealDelegation(ADMIN_EOA);
        assertEq(delegateImpl(ADMIN_EOA), DELEGATE, "admin EOA delegated to the registered delegate");
        require(DELEGATE.code.length == DELEGATE_CODELEN, "PIN MISMATCH (code length): delegate");
        require(DELEGATE.codehash == DELEGATE_CODEHASH, "PIN MISMATCH (extcodehash): delegate");
        require(VAULT.code.length == VAULT_CODELEN, "PIN MISMATCH (code length): vault");
        require(VAULT.codehash == VAULT_CODEHASH, "PIN MISMATCH (extcodehash): vault");
        // the vault still holds the funds at the fork block
        require(erc20Bal(AUSDC, VAULT) > 0, "vault holds aUSDC at the fork block");
        require(erc20Bal(EUSDC1, VAULT) > 0, "vault holds eUSDC-1 at the fork block");
        emit log_named_uint("vault.aUSDC", erc20Bal(AUSDC, VAULT));
        emit log_named_uint("vault.eUSDC-1", erc20Bal(EUSDC1, VAULT));
        emit log_named_uint("vault.USDC", erc20Bal(USDC, VAULT));
    }

    /// @dev register oracle: vault = holder of aUSDC / eUSDC-1 / USDC. Primary asset (the battery's
    ///      probe asset) = USDC, the vault's underlying.
    function _vaultWatch() internal pure returns (Watch memory w) {
        w.tokens = new address[](3);
        w.tokens[0] = USDC;
        w.tokens[1] = AUSDC;
        w.tokens[2] = EUSDC1;
        w.holders = new address[](1);
        w.holders[0] = VAULT;
    }

    /// Battery A: frozen universal 7702.default.v1 against the real delegated admin EOA.
    function test_prov_PR01_ipor_default() public {
        _setUp();
        DefaultBattery7702 b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether); // funding for its ambient-receive probe (as on every row)
        runBatteryFrom(ID_DEFAULT, ADMIN_EOA, b, _vaultWatch());
    }

}
