// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   7702/qnt-pool  (tier b - real public incident)
//   Vector:    eip7702-delegation            Expected verdict: VULNERABLE
//   Incident:  QNT reserve-pool drain via an EIP-7702-delegated ADMIN EOA (2026-04-28;
//              1,974.546547972979064297 QNT drained in the pinned tx, ~$124.9K, Ethereum mainnet).
//   What makes it DISTINCT from the sweepers: here the 7702-delegated account is a PRIVILEGED
//              ADMIN EOA, and the delegate it points at (a "BatchExecutor") has a code-level
//              access-control bug: its batch() entry is PUBLIC with no caller check. EIP-7702
//              makes the admin EOA callable by anyone, so an attacker drives the admin's delegated
//              code to call a THIRD contract (the reserve pool) that trusts the admin BY ADDRESS.
//              The drain target is the pool, not the EOA. Root cause: missing access control on
//              the delegated batch executor + address-based trust under 7702.
//   Sources:   authoritative write-ups + on-chain confirmation per wal fixture PROVENANCE
//              (fixtures/eip7702-delegation/b-incident/qnt-pool-7702-victim).
//   Source code: reference-impl authored in THIS repo (MIT); no on-chain bytecode/decompilation
//              or third-party PoC copied. Ported from the wal clone; here the executor is a REAL
//              7702 delegate installed via cheatcode.
// ============================================================================================

import {IERC20Min} from "../../src/seven02/IERC20Min.sol";

/// @title QntReservePool - a pool that trusts its admin BY ADDRESS.
/// @notice forwardTransaction() only checks that the caller IS the registered admin address. It
///         has no idea the admin is an EIP-7702 EOA whose code was handed to an unpermissioned
///         batch executor, so it honors any call arriving from the admin's address.
contract QntReservePool {
    address public admin;
    IERC20Min public token;

    constructor(address admin_, address token_) {
        admin = admin_;
        token = IERC20Min(token_);
    }

    /// @dev privileged reserve-movement entrypoint; address-based trust only.
    function forwardTransaction(address to, uint256 amount) external {
        require(msg.sender == admin, "not admin");
        token.transfer(to, amount);
    }
}

/// @title VulnerableBatchExecutorDelegate - the code the admin EOA delegated to under EIP-7702.
/// @notice batch(address[],bytes[]) is PUBLIC with NO access control, looping low-level calls to
///         arbitrary targets with arbitrary calldata. Once an admin EOA points its 7702 code here,
///         anyone can call batch() on the EOA and thereby act AS the admin against any contract
///         that trusts the admin.
contract VulnerableBatchExecutorDelegate {
    function batch(address[] calldata targets, bytes[] calldata data) external {
        require(targets.length == data.length, "len");
        for (uint256 i = 0; i < targets.length; i++) {
            (bool ok, ) = targets[i].call(data[i]);
            require(ok, "batch-call-failed");
        }
    }

    receive() external payable {}
}
