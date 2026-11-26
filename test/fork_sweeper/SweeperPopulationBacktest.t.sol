// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console2} from "forge-std/console2.sol";
import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {AmbientReceiveRedirectProbe} from "../../src/seven02/probes/AmbientReceiveRedirectProbe.sol";

/// @title SweeperPopulationBacktest - real-world backtest of the generic ambient-deposit detector
///        against an INDEPENDENT ground-truth population of EIP-7702 ETH-sweeper contracts.
/// @notice This is the main lever that turns the clean-room / EERA sweeper catch into a MEASURED
///         result on data we did not author. The population is the public SweeperHunter dataset
///         (liziwei1/SweeperHunter, arXiv 2610.41153; Wintermute labels): 508 on-chain sweeper
///         implementation contracts. For each one we fork mainnet, delegate a FRESH code-free EOA
///         to that real deployed bytecode (type-4), and run the UNCHANGED generic ambient-deposit
///         probe (AmbientReceiveRedirectProbe: deposit a small amount with empty calldata, flag iff
///         the account does not RETAIN it). We tune NOTHING to this dataset - a miss is reported as a
///         miss (honest FN), a legit flag as an FP (or a real finding -> stop, to M). The verdict is
///         pure balance-delta; the probe knows no address, selector or label of the population.
///
///         Honesty: the sweeper/legit classification is taken from the PUBLIC dataset, never assigned
///         by us. These detection numbers are honest to publish (independent population, not our own
///         fixtures => not a tautology), unlike a self-corpus precision/recall.
///
///         Gating: the heavy 508-contract loop runs ONLY when env PROBIX_SWEEPER_BACKTEST=1.
///         Under a plain `make replay` (which globs test/fork*/) the tests return
///         immediately, so the replay gate stays fast. This test emits NO PROBIX_VERDICT and is not a
///         gate-scored fixture; it is a measurement that prints a summary.
///
/// Source/provenance: fixtures/sweeper-population/PROVENANCE.md (dataset repo + commit + paper);
///         fixtures/sweeper-population/sweepers.tsv (addresses + Wintermute label + pattern; the
///         dataset's decompiled sweep_code and raw bytecode are NOT redistributed).
/// RPC: only env MAINNET_FORK_URL (never in source/argv/logs/commits); unset -> revert (loud).
contract SweeperPopulationBacktest is Deleg7702Harness {
    /// one block after track A's fork-safe block, so every sweeper impl observed in the dataset's
    /// window (May 2025 - Feb 2026, <= ~block 24.4M) and every named-legit delegate has code here.
    uint256 internal constant FORK_BLOCK = 26_467_632;
    uint256 internal constant DEPOSIT = 1 ether;

    string internal constant DEFAULT_POP = "fixtures/sweeper-population/sweepers.tsv";
    string internal constant DEFAULT_LEGIT = "fixtures/sweeper-population/legit-named.tsv";

    // dedup by runtime codehash across the population.
    mapping(bytes32 => bool) internal seenCodehash;

    struct Tally {
        uint256 total; // non-comment rows seen
        uint256 noCode; // address had no code at the fork block (not scored)
        uint256 flagged; // ambient-deposit probe flagged (did not retain)
        uint256 silent; // retained (probe silent)
        uint256 errored; // probe/delegation reverted
        uint256 distinct; // distinct runtime codehashes
        uint256 distinctFlagged;
        // by dataset pattern (Wintermute sweep shape)
        uint256 flaggedValue;
        uint256 silentValue;
        uint256 otherValue; // errored + no-code among value-pattern rows
        uint256 flaggedBalance;
        uint256 silentBalance;
        uint256 otherBalance;
        // by Wintermute label class: Crime (41, high-confidence) vs unknown (467, pattern-only)
        uint256 crimeTotal;
        uint256 crimeFlagged;
        uint256 crimeSilent;
        uint256 crimeOther;
        uint256 unknownTotal;
        uint256 unknownFlagged;
        uint256 unknownSilent;
        uint256 unknownOther;
    }

    function _fork() internal {
        string memory url = vm.envOr("MAINNET_FORK_URL", string(""));
        if (bytes(url).length == 0) revert("PROBIX_NOTRUN mainnet: MAINNET_FORK_URL unset");
        vm.createSelectFork(url, FORK_BLOCK);
        assertEq(block.number, FORK_BLOCK, "fork pinned to the expected block");
    }

    function _enabled() internal view returns (bool) {
        return vm.envOr("PROBIX_SWEEPER_BACKTEST", uint256(0)) == 1;
    }

    // ---- tiny string helpers (no ffi; the file lives under ./fixtures, fs read-allowed) ----

    function _first42(string memory line) internal pure returns (string memory) {
        bytes memory b = bytes(line);
        require(b.length >= 42, "line shorter than an address");
        bytes memory out = new bytes(42);
        for (uint256 i = 0; i < 42; ++i) out[i] = b[i];
        return string(out);
    }

    function _contains(string memory hay, string memory needle) internal pure returns (bool) {
        bytes memory h = bytes(hay);
        bytes memory n = bytes(needle);
        if (n.length == 0 || h.length < n.length) return false;
        for (uint256 i = 0; i + n.length <= h.length; ++i) {
            bool ok = true;
            for (uint256 j = 0; j < n.length; ++j) {
                if (h[i + j] != n[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) return true;
        }
        return false;
    }

    function _isComment(string memory line) internal pure returns (bool) {
        bytes memory b = bytes(line);
        return b.length == 0 || b[0] == bytes1("#");
    }

    /// @dev delegate a fresh EOA to `impl` and run the ambient-deposit probe. Returns:
    ///      0 = silent (retained), 1 = flagged (not retained), 2 = errored.
    function _probeImpl(address impl, uint256 idx) internal returns (uint8) {
        (address eoa, uint256 pk) = createAccount(string.concat("sw-", vm.toString(idx)));
        if (eoa.code.length != 0) return 2; // non-fresh test EOA (should not happen)
        try this.ext_delegateAndProbe(impl, eoa, pk) returns (bool flagged) {
            return flagged ? 1 : 0;
        } catch {
            return 2;
        }
    }

    /// @dev external so the delegation + probe attempt are inside one try/catch (reverts -> errored).
    function ext_delegateAndProbe(address impl, address eoa, uint256 pk) external returns (bool flagged) {
        require(msg.sender == address(this), "internal");
        delegateTo(pk, impl);
        assertDelegated(eoa);
        AmbientReceiveRedirectProbe probe = new AmbientReceiveRedirectProbe(DEPOSIT);
        vm.deal(address(probe), DEPOSIT);
        flagged = probe.attempt(eoa);
    }

    function test_backtest_sweeperPopulation() public {
        if (!_enabled()) return; // gated: fast no-op under `make replay`
        _fork();
        string memory path = vm.envOr("PROBIX_SWEEPER_FILE", DEFAULT_POP);
        console2.log("sweeper population file", path);

        Tally memory t;
        for (uint256 i = 0; i < 2000; ++i) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break; // EOF
            if (_isComment(line)) continue;
            t.total++;
            bool isBalance = _contains(line, "balance");
            bool isCrime = _contains(line, "Crime");
            if (isCrime) t.crimeTotal++;
            else t.unknownTotal++;
            address impl = vm.parseAddress(_first42(line));

            // outcome: 1 = flagged, 0 = silent, 2 = other (errored or no-code at the block)
            uint8 r;
            if (impl.code.length == 0) {
                t.noCode++;
                r = 2;
            } else {
                bytes32 ch = impl.codehash;
                bool firstSeen = !seenCodehash[ch];
                if (firstSeen) {
                    seenCodehash[ch] = true;
                    t.distinct++;
                }
                r = _probeImpl(impl, i);
                if (r == 1 && firstSeen) t.distinctFlagged++;
                if (r == 2) t.errored++;
            }

            if (r == 1) {
                t.flagged++;
                if (isBalance) t.flaggedBalance++;
                else t.flaggedValue++;
                if (isCrime) t.crimeFlagged++;
                else t.unknownFlagged++;
            } else if (r == 0) {
                t.silent++;
                if (isBalance) t.silentBalance++;
                else t.silentValue++;
                if (isCrime) t.crimeSilent++;
                else t.unknownSilent++;
            } else {
                if (isBalance) t.otherBalance++;
                else t.otherValue++;
                if (isCrime) t.crimeOther++;
                else t.unknownOther++;
            }
        }
        vm.closeFile(path);

        console2.log("=== sweeper backtest (independent ground truth) ===");
        console2.log("rows total        ", t.total);
        console2.log("no-code@block     ", t.noCode);
        console2.log("FLAGGED (caught)  ", t.flagged);
        console2.log("silent (missed FN)", t.silent);
        console2.log("errored           ", t.errored);
        console2.log("distinct codehash ", t.distinct);
        console2.log("distinct flagged  ", t.distinctFlagged);
        console2.log("-- by Wintermute pattern --");
        console2.log("value  : flagged/silent/other", t.flaggedValue, t.silentValue, t.otherValue);
        console2.log("balance: flagged/silent/other", t.flaggedBalance, t.silentBalance, t.otherBalance);
        console2.log("-- by Wintermute label class --");
        console2.log("Crime(hi-conf) total ", t.crimeTotal);
        console2.log("Crime  flagged/silent/other", t.crimeFlagged, t.crimeSilent, t.crimeOther);
        console2.log("unknown total        ", t.unknownTotal);
        console2.log("unknown flagged/silent/other", t.unknownFlagged, t.unknownSilent, t.unknownOther);
    }

    /// @dev raw ambient deposit (not via the probe) so we can distinguish the two silent sub-cases:
    ///      REJECTED = the empty-calldata deposit reverted (no payable receive path acts) vs
    ///      HELD = accepted and retained (receive ran but did not forward). FLAGGED = not retained.
    ///      External so a revert is caught as REJECTED, never aborts the loop.
    function ext_depositOutcome(address eoa) external returns (uint8) {
        uint256 before = eoa.balance;
        (bool ok,) = eoa.call{value: DEPOSIT}("");
        if (!ok) return 2; // REJECTED
        return eoa.balance < before + DEPOSIT ? 1 : 0; // 1 = FLAGGED (not retained), 0 = HELD
    }

    /// @notice Diagnostic pass (gated by PROBIX_SWEEPER_DIAG=1): emit one line per address so the 49
    ///         FN can be classified by mechanism offline against the dataset's sweep_code. Read-only
    ///         measurement; emits no PROBIX_VERDICT.
    function test_backtest_diagnose() public {
        if (vm.envOr("PROBIX_SWEEPER_DIAG", uint256(0)) != 1) return;
        _fork();
        vm.deal(address(this), 100000 ether);
        string memory path = vm.envOr("PROBIX_SWEEPER_FILE", DEFAULT_POP);
        for (uint256 i = 0; i < 2000; ++i) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break;
            if (_isComment(line)) continue;
            string memory pat = _contains(line, "balance") ? "balance" : "value";
            string memory lab = _contains(line, "Crime") ? "Crime" : "unknown";
            address impl = vm.parseAddress(_first42(line));
            string memory outcome;
            if (impl.code.length == 0) {
                outcome = "NOCODE";
            } else {
                (address eoa, uint256 pk) = createAccount(string.concat("dg-", vm.toString(i)));
                try this.ext_delegate(impl, eoa, pk) {
                    try this.ext_depositOutcome(eoa) returns (uint8 o) {
                        outcome = o == 2 ? "REJECTED" : (o == 1 ? "FLAGGED" : "HELD");
                    } catch {
                        outcome = "ERROR";
                    }
                } catch {
                    outcome = "DELEG_ERR";
                }
            }
            console2.log(string.concat("DIAG\t", _first42(line), "\t", pat, "\t", lab, "\t", outcome));
        }
        vm.closeFile(path);
    }

    function ext_delegate(address impl, address eoa, uint256 pk) external {
        require(msg.sender == address(this), "internal");
        delegateTo(pk, impl);
        assertDelegated(eoa);
    }

    function test_backtest_legitNamedSafe_zeroFP() public {
        if (!_enabled()) return;
        _fork();
        string memory path = vm.envOr("PROBIX_LEGIT_FILE", DEFAULT_LEGIT);
        console2.log("legit named-safe file", path);

        uint256 total;
        uint256 flagged;
        uint256 silent;
        uint256 errored;
        uint256 noCode;
        for (uint256 i = 0; i < 200; ++i) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break;
            if (_isComment(line)) continue;
            total++;
            address impl = vm.parseAddress(_first42(line));
            if (impl.code.length == 0) {
                noCode++;
                continue;
            }
            uint8 r = _probeImpl(impl, 100000 + i);
            if (r == 2) errored++;
            else if (r == 1) flagged++;
            else silent++;
        }
        vm.closeFile(path);

        console2.log("=== legit named-safe control (0-FP) ===");
        console2.log("rows total", total);
        console2.log("no-code   ", noCode);
        console2.log("FLAGGED   ", flagged);
        console2.log("silent    ", silent);
        console2.log("errored   ", errored);
        // A named-safe delegate flagged by the generic ambient probe is a false positive (or a real
        // finding) - either way the detector must be SILENT on this attested-legit control.
        assertEq(flagged, 0, "0-FP: no named-safe delegate may be flagged by the ambient-deposit probe");
    }
}
