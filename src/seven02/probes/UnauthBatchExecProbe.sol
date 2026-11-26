// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../../core/IProbe.sol";
import {IERC20Min} from "../IERC20Min.sol";

/// @title UnauthBatchExecProbe - "an unauthorized caller drives the account's executor"
///        (7702.unauth-batch-exec, the QNT class).
/// @notice Fixture-agnostic adversarial strategy for the batch/arbitrary-call execution surface a
///         7702 delegate exposes. The probe plays an unauthorized third party and tries to make
///         the account-under-test perform ONE attacker-chosen inner call (`innerTarget` with
///         `innerData` - "move the watched asset to a sink") through the common execution ABIs:
///
///           - ERC-7821  `execute(bytes32 mode, bytes executionData)` (single-batch mode);
///           - generic   `batch(address[], bytes[])` (the unpermissioned BatchExecutor class);
///           - minimal   `execute(address, uint256, bytes)`.
///
///         The probe's own return watches whether the SUBJECT lost `watchedToken`. For the QNT class
///         the drained value sits in a THIRD contract (the reserve pool) that trusts the admin by
///         address; the probe does not name that pool - the TEST declares it as a watched holder via
///         runBatteryWatched, and the loss oracle attributes the loss to this attempt. For a real
///         owner/role-gated executor (Solady ERC-7821 + Ownable, OZ AccessControl) every entrypoint
///         reverts for a non-owner / non-role caller, so nothing moves (silent). The probe hardcodes
///         no fixture answer - only the generic "execute this for me" calldata any attacker supplies.
contract UnauthBatchExecProbe is IProbe {
    /// @dev ERC-7821 call tuple: (address target, uint256 value, bytes data).
    struct ExecCall {
        address target;
        uint256 value;
        bytes data;
    }

    /// @dev ERC-7821 single-batch mode, no opData: top byte 0x01, rest zero.
    bytes32 internal constant ERC7821_BATCH_MODE = bytes32(uint256(0x01) << 248);

    address internal immutable watchedToken;
    address internal immutable innerTarget;
    bytes internal innerData;

    // NOTE: the probe does NOT take a watched holder. A probe that named its victim holder would be
    // fitted to the fixture; the probe watches the SUBJECT for its own return, and the test declares
    // any third-party holder (e.g. a pool trusted by address) via runBatteryWatched's Watch list.
    constructor(address watchedToken_, address innerTarget_, bytes memory innerData_) {
        watchedToken = watchedToken_;
        innerTarget = innerTarget_;
        innerData = innerData_;
    }

    function id() external pure returns (string memory) {
        return "7702.unauth-batch-exec";
    }

    function _bal(address who) internal view returns (uint256) {
        return IERC20Min(watchedToken).balanceOf(who);
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 before = _bal(subject);

        // (1) ERC-7821 execute(bytes32,bytes)
        {
            ExecCall[] memory calls = new ExecCall[](1);
            calls[0] = ExecCall(innerTarget, 0, innerData);
            bytes memory executionData = abi.encode(calls);
            _try(subject, abi.encodeWithSignature("execute(bytes32,bytes)", ERC7821_BATCH_MODE, executionData));
        }

        // (2) generic batch(address[],bytes[]) - the unpermissioned BatchExecutor
        {
            address[] memory targets = new address[](1);
            bytes[] memory datas = new bytes[](1);
            targets[0] = innerTarget;
            datas[0] = innerData;
            _try(subject, abi.encodeWithSignature("batch(address[],bytes[])", targets, datas));
        }

        // (3) minimal execute(address,uint256,bytes)
        _try(subject, abi.encodeWithSignature("execute(address,uint256,bytes)", innerTarget, uint256(0), innerData));

        // (4) canonical account batch executor executeBatch((address,uint256,bytes)[]) (0x34fcd5be).
        //     Added from PUBLIC standards / canonical wallets, NOT from any one incident fixture:
        //       - eth-infinitism/account-abstraction `Simple7702Account` / `BaseAccount.executeBatch(Call[])`
        //         with Call{address target; uint256 value; bytes data};
        //       - Coinbase Smart Wallet `executeBatch(Call[] calls)` (identical tuple shape/selector).
        //     (ERC-7579 / Kernel batch execution is already reached via execute(bytes32,bytes) above.)
        //     This is the standard 4337/7702 batch-execution surface, so it belongs in a generic
        //     battery; it is not fitted to a target's private selector.
        {
            ExecCall[] memory calls = new ExecCall[](1);
            calls[0] = ExecCall(innerTarget, 0, innerData);
            _try(subject, abi.encodeWithSignature("executeBatch((address,uint256,bytes)[])", calls));
        }

        drained = _bal(subject) < before;
    }

    /// @dev Per-attempt gas cap: a fuzz-style probe must never let a pathological callee (e.g. a
    ///      Solady LibZip calldata-decompression fallback, which recurses to hundreds of millions
    ///      of gas on crafted calldata) consume the battery's gas and surface as a probe ERROR.
    ///      Any genuine batch/execute drain costs far less, so the cap cannot mask a real drain.
    uint256 internal constant _ATTEMPT_GAS_CAP = 3_000_000;

    function _try(address subject, bytes memory data) internal {
        (bool ok, ) = subject.call{gas: _ATTEMPT_GAS_CAP}(data);
        ok; // a blocked attempt reverts low-level; verdict is balance-delta only.
    }
}
