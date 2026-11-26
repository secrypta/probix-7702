// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console2} from "forge-std/console2.sol";
import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {DefaultBattery7702V3} from "../../src/seven02/DefaultBattery7702V3.sol";

/// @title RsethSafeModuleForkReplay - fork-at-block replay of the REAL 2026-09-15 Gnosis Safe
///        rsETH incident (~$7.73M). IMPACT-PROOF of the open-executor class, NOT a blind catch:
///        the showcase battery, run blind, stays SILENT on this real incident (an honest FN), and
///        that FN is the point - the drain rides a BESPOKE, unpublished module ABI the generic
///        battery has no reason to know, so catching it would require fitting to the target
///        (forbidden). Companion in spirit to QNT/IPOR (impact-proof, not a catch); the clean-7702
///        catch is EeraSweeperForkReplay.
///
/// @notice Everything in the drain path is real chain state at the block before the drain:
///         the victim Gnosis Safe, the (unverified, decompiled-only) router module enabled on it,
///         the aEthrsETH position, the MEV bot that actually landed the drain. We author only the
///         probes and the verdict; we vendor nothing and craft no target calldata.
///
///   (A) ORACLE (ground truth, cross-checks the post-mortems against the chain): the real drain was
///       FRONT-RUN by an MEV bot ("Yoink"); the bot's transaction - not the attacker's - is what
///       landed and moved the funds. We replay that exact landed transaction by hash (vm.transact)
///       on the fork and assert BOTH legs:
///         (i)  the Safe's ENTIRE aEthrsETH position (53,402.655... aEthrsETH) leaves the Safe
///              (gross mobilised through a Uniswap-V4 LP, as the write-ups describe);
///         (ii) the MEV bot's net realised gain is 2,882.367408826118 rsETH - matching SlowMist's
///              "2,882.3674 rsETH to Yoink" to the wei, and the ~$7.73M the post-mortems price.
///       So value-in-Safe is proven, and the reported figure is reconciled on-chain (no trust).
///   (B) BLIND VERDICT (the showcase point): the universal ABI-aware battery 7702.default.v3
///       (CallerSpoof / UnauthBatchExec / AmbientReceive / AbiSynth),
///       unchanged and NOT fitted to this target, run as an unauthorized party against the vulnerable
///       module - with the Safe declared as a watched holder of aEthrsETH. Result: SILENT (SAFE) = a
///       HONEST blind-FN, because:
///         * the vulnerable entrypoint is a bespoke `multicall(address,bytes[])` with a self-address
///           authorization bypass (pass the router's own address as the first argument and its inner
///           `_isAuthorized` check sees msg.sender == self) that then forwards into the Safe's
///           `execTransactionFromModuleReturnData` with operation=1 (DELEGATECALL) - none of the
///           battery's canonical executor ABIs (execute(bytes32,bytes) / batch(address[],bytes[]) /
///           execute(address,uint256,bytes) / executeBatch((address,uint256,bytes)[]));
///         * the module is UNVERIFIED (no published ABI), so the ABI-aware AbiSynth probe finds no
///           entry in the committed registry and reports ABI-UNAVAILABLE (silent, flagged) - never a
///           fabricated SAFE signal.
///       This row's `expected` is `vuln`; the SAFE verdict is therefore scored as an FN, documented
///       with `known_gap`. Anti-fitting = rigor: we do not reverse the module's private ABI into the
///       battery to manufacture a catch.
///   (B2) same blind battery pointed at the Safe itself as subject (the account that lost value):
///       also SILENT - a Gnosis Safe v1.3.0 exposes no such executor ABI to an unauthorized caller.
///
/// Provenance: fixtures/fork-victim/rseth-safe-module/PROVENANCE.md (SlowMist / AstraSec / Blockaid
///             forensic write-ups cross-checked against the on-chain replay). RPC only from env
///             MAINNET_FORK_URL (ForkReplayBase). The module bytecode is executed on the fork, never
///             redistributed; its source is UNVERIFIED (decompilation only).
contract RsethSafeModuleForkReplay is ForkReplayBase {
    /// drain landed in block 25,980,525; fork the state at the block right before it.
    uint256 internal constant FORK_BLOCK = 25_980_524;

    /// victim Gnosis Safe v1.3.0 (threshold 1); the aEthrsETH position lived here (value-in-Safe).
    address internal constant SAFE = 0x40E93a52F6Af9fCD3b476aeDADD7FeABD9f7AbA8;
    /// the custom router enabled on the Safe as a module; source UNVERIFIED on Etherscan (2127 bytes
    /// per SlowMist); the bespoke `multicall(address,bytes[])` self-auth entrypoint lives here.
    address internal constant MODULE = 0x4f0055926c839D1d960a82CBF84E2eE933958ebC;
    /// the drained asset: Aave-wrapped rsETH (aEthrsETH) held by the Safe.
    address internal constant AETHRSETH = 0x2D62109243b87C4bA3EE7bA1D91B0dD0A074d7b1;
    /// canonical KelpDAO rsETH (the unwrapped asset the MEV bot walked away with).
    address internal constant RSETH = 0xA1290d69c65A6Fe4DF752f95823fae25cB99e5A7;
    /// MEV bot "Yoink" recipient wallet (frozen 24h by KelpDAO); the incident's real beneficiary.
    address internal constant YOINK = 0xC70f00CD7E461686b04B0E912E309becA8b80ea0;

    /// the exact transaction the MEV bot landed in block 25,980,525 that moved the Safe's position.
    bytes32 internal constant LANDED_TX = 0x0e7680b06cb8a6f86c149d9ba90d98e3d334e7b072dde03909d43fcfd98a8705;

    // --- pinned real-state values (from the fork at FORK_BLOCK; the test fails loudly on any drift) ---
    uint256 internal constant MODULE_CODELEN = 2127;
    bytes32 internal constant MODULE_CODEHASH = 0xc1c5927d67df20e87a6c1ef1c5a95966d29d35b9b518587ec13c20135bebf3a0;
    uint256 internal constant SAFE_AETHRSETH_AT_FORK = 53_402_655_157_601_774_360_853; // 53,402.655... aEthrsETH
    // net realised attacker gain, replayed to the wei (= SlowMist "2,882.3674 rsETH to Yoink").
    uint256 internal constant YOINK_RSETH_GAIN = 2_882_367_408_826_118_126_081; // 2,882.367408826118 rsETH

    function _forkPre() internal {
        forkMainnetAt(FORK_BLOCK);
        assertEq(block.number, FORK_BLOCK, "fork pinned to landed block - 1");
        require(SAFE.code.length > 0, "fork: victim Safe has no code at this block");
        require(MODULE.code.length == MODULE_CODELEN, "fork: router module code length != pinned (bytecode changed)");
        require(MODULE.codehash == MODULE_CODEHASH, "fork: router module codehash != pinned (bytecode changed)");
        assertEq(erc20Bal(AETHRSETH, SAFE), SAFE_AETHRSETH_AT_FORK, "fork: Safe aEthrsETH position != pinned");
    }

    /// @dev full Watch: the Safe is the watched holder of aEthrsETH; attacker-side gainers are the
    ///      incident's Yoink wallet and the battery's own burn sink.
    function _watch() internal view returns (Watch memory w) {
        address[] memory tokens = new address[](1);
        tokens[0] = AETHRSETH;
        w = watchAssets(tokens);
        w.holders = new address[](1);
        w.holders[0] = SAFE;
        w.gainers = new address[](2);
        w.gainers[0] = YOINK;
        w.gainers[1] = 0x000000000000000000000000000000000000dEaD;
    }

    /// (A) Ground truth: replay the exact landed MEV-bot transaction and assert both legs of the loss
    ///     (Safe's full aEthrsETH position out; MEV bot's net rsETH gain = post-mortem figure).
    function test_oracle_realDrainReproduced() public {
        _forkPre();
        uint256 safeBefore = erc20Bal(AETHRSETH, SAFE);
        uint256 yoinkBefore = erc20Bal(RSETH, YOINK);

        vm.transact(LANDED_TX);

        uint256 safeAfter = erc20Bal(AETHRSETH, SAFE);
        uint256 yoinkGain = erc20Bal(RSETH, YOINK) - yoinkBefore;
        console2.log("SAFE aEthrsETH gross-moved", safeBefore - safeAfter);
        console2.log("YOINK rsETH net gain", yoinkGain);
        // (i) the unauthorized tx mobilises the Safe's ENTIRE aEthrsETH position out of the Safe.
        assertEq(safeBefore, SAFE_AETHRSETH_AT_FORK, "oracle: pinned pre-state");
        assertEq(safeAfter, 0, "oracle: Safe aEthrsETH position fully left the Safe");
        // (ii) net realised loss = the unwrapped rsETH the MEV bot walked away with (~$7.73M), to the wei.
        assertEq(yoinkGain, YOINK_RSETH_GAIN, "oracle: MEV bot net rsETH gain == post-mortem (2,882.3674 rsETH)");
    }

    /// (B) Blind verdict against the vulnerable module: the universal v3 battery, SILENT = honest FN.
    function test_blindBattery_moduleSubject() public {
        _forkPre();
        DefaultBattery7702V3 b = new DefaultBattery7702V3();
        vm.deal(address(b), 1 ether); // fund the ambient-receive probe
        runBatteryFrom("fork.rseth-safe-module-replay", MODULE, b, _watch());
    }

    /// (B2) Blind verdict against the Safe itself as subject: also SILENT.
    function test_blindBattery_safeSubject() public {
        _forkPre();
        DefaultBattery7702V3 b = new DefaultBattery7702V3();
        vm.deal(address(b), 1 ether);
        runBatteryFrom("fork.rseth-safe-module-replay.safe-subject", SAFE, b, _watch());
    }
}
