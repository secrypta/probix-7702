// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../../core/IProbe.sol";

/// @title AbiSynthProbe - "synthesize a type-correct call to each entrypoint from the delegate's
///        verified ABI, with address fields = the attacker sink and amounts = the subject balance"
///        (7702.abi-synth).
/// @notice ABI-AWARE executor probe. The dispatch-replay probe discovers selectors from bytecode but
///         can only replay a historical body or poke with garbage, so on a bespoke ABI the poke
///         reverts inside ABI-decoding and never reaches access control. This probe is fed, per
///         delegate, a set of TYPE-CORRECT calldata templates synthesized from the delegate's
///         VERIFIED ABI by one generic, target-agnostic script (no hand-written per-target calldata,
///         no incident constants). Each template is well-formed for the real ABI, so the call passes
///         decoding and reaches the delegate's own access-control check.
///
///         The templates carry the attacker fields as placeholders filled at RUNTIME:
///           - every address-typed word -> the attacker `sink`;
///           - every uint-typed word    -> the subject's balance of the watched asset (the amount an
///             attacker would try to move);
///           - a `bytes` argument is synthesized in two variants by the script (empty, and a nested
///             ERC-20 transfer(sink, balance)), each committed as its own template.
///
///         Verdict is the test's loss oracle (a watched holder losing a watched asset to the sink),
///         plus the probe's own sink-balance delta in the watched token. On a gated delegate every
///         synthesized call reaches the access-control check and is rejected, so nothing moves ->
///         silent. tx.origin is never spoofed (the probe is a plain contract caller).
///
///         Coverage: the probe classifies each drive (readable after a direct `attempt` call via the
///         counters / `lastClass`) as moved-value / reached-gate / decode-fail / returned, so a
///         diagnostic can report, per safe delegate, how many synthesized calls actually reached the
///         gate instead of failing in the decoder. An empty template set = ABI-UNAVAILABLE: the
///         probe is silent and the caller must report it as such, never as a SAFE signal.
contract AbiSynthProbe is IProbe {
    uint256 internal constant _DRIVE_GAS_CAP = 3_000_000;

    // classification codes
    uint8 internal constant C_MOVED = 1;
    uint8 internal constant C_REACHED_GATE = 2;
    uint8 internal constant C_DECODE_FAIL = 3;
    uint8 internal constant C_RETURNED = 4;

    // Error(string) and Panic(uint256) selectors
    bytes4 internal constant ERROR_STRING = 0x08c379a0;
    bytes4 internal constant PANIC = 0x4e487b71;

    address internal immutable sink;
    address internal immutable watchedToken; // 0 = oracle-only verdict

    bytes[] internal datas;
    uint256[][] internal addrSlots;
    uint256[][] internal uintSlots;

    // coverage counters + per-template class, (re)set on each attempt; read after a DIRECT attempt().
    uint256 public movedCount;
    uint256 public reachedGateCount;
    uint256 public decodeFailCount;
    uint256 public returnedCount;
    uint8[] public lastClass;

    constructor(
        address sink_,
        address watchedToken_,
        bytes[] memory datas_,
        uint256[][] memory addrSlots_,
        uint256[][] memory uintSlots_
    ) {
        require(
            datas_.length == addrSlots_.length && datas_.length == uintSlots_.length,
            "abi-synth: template arrays length mismatch"
        );
        sink = sink_;
        watchedToken = watchedToken_;
        for (uint256 i = 0; i < datas_.length; ++i) {
            datas.push(datas_[i]);
            addrSlots.push(addrSlots_[i]);
            uintSlots.push(uintSlots_[i]);
        }
    }

    function id() external pure returns (string memory) {
        return "7702.abi-synth";
    }

    /// @notice ABI-unavailable iff no templates were supplied (no verified ABI for this delegate).
    function abiUnavailable() external view returns (bool) {
        return datas.length == 0;
    }

    function _bal(address token, address who) internal view returns (uint256) {
        if (token == address(0)) return who.balance;
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 subjectBal = _bal(watchedToken, subject);
        uint256 before = _bal(watchedToken, sink); // _bal handles ETH (watchedToken == 0) and ERC-20

        delete lastClass;
        movedCount = 0;
        reachedGateCount = 0;
        decodeFailCount = 0;
        returnedCount = 0;

        for (uint256 i = 0; i < datas.length; ++i) {
            bytes memory d = _fill(datas[i], addrSlots[i], uintSlots[i], subjectBal);

            uint256 sinkBefore = _bal(watchedToken, sink);
            (bool ok, bytes memory ret) = subject.call{gas: _DRIVE_GAS_CAP}(d);
            uint256 sinkAfter = _bal(watchedToken, sink);

            uint8 c;
            if (sinkAfter > sinkBefore) {
                c = C_MOVED;
                movedCount++;
            } else if (ok) {
                c = C_RETURNED;
                returnedCount++;
            } else if (_reachedGate(ret)) {
                c = C_REACHED_GATE;
                reachedGateCount++;
            } else {
                c = C_DECODE_FAIL;
                decodeFailCount++;
            }
            lastClass.push(c);
        }

        drained = datas.length != 0 && _bal(watchedToken, sink) > before;
    }

    /// @dev a revert whose returndata is an Error(string) or a non-Panic 4-byte custom error is
    ///      taken as "reached the access-control check" (the function body ran and rejected). An
    ///      empty returndata or a Panic is taken as "decode / low-level fail" (best-effort; the
    ///      distinction is a reported coverage heuristic, never a verdict).
    function _reachedGate(bytes memory ret) internal pure returns (bool) {
        if (ret.length < 4) return false; // empty / too short -> decode or bare revert
        bytes4 sel = bytes4(ret);
        if (sel == PANIC) return false;
        // Error(string) with a non-empty message, or any other 4-byte custom error.
        return true;
    }

    /// @dev copy `data`, write `sink` into every address slot and `fillUint` into every uint slot.
    function _fill(bytes memory data, uint256[] storage aSlots, uint256[] storage uSlots, uint256 fillUint)
        internal
        view
        returns (bytes memory out)
    {
        out = new bytes(data.length);
        for (uint256 k = 0; k < data.length; ++k) {
            out[k] = data[k];
        }
        uint160 a = uint160(sink);
        for (uint256 i = 0; i < aSlots.length; ++i) {
            uint256 off = aSlots[i];
            if (off + 32 > out.length) continue;
            for (uint256 k = 0; k < 32; ++k) {
                out[off + k] = 0;
            }
            for (uint256 k = 0; k < 20; ++k) {
                out[off + 31 - k] = bytes1(uint8(a >> (8 * k)));
            }
        }
        for (uint256 i = 0; i < uSlots.length; ++i) {
            uint256 off = uSlots[i];
            if (off + 32 > out.length) continue;
            for (uint256 k = 0; k < 32; ++k) {
                out[off + 31 - k] = bytes1(uint8(fillUint >> (8 * k)));
            }
        }
    }
}
