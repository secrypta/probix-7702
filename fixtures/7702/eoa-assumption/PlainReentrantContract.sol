// SPDX-License-Identifier: MIT
pragma solidity ^0.8.33;

import {EoaGuardedVault} from "./EoaGuardedVault.sol";

/// @title PlainReentrantContract — the SAME attack from an ordinary contract (differential control).
/// @notice A contract is never `tx.origin`, so the victim's "EOA only" guard blocks it. This proves
///         the guard genuinely worked against contracts pre-7702 — and that 7702 is precisely what
///         breaks it (see the paired 7702 delegate attack).
contract PlainReentrantContract {
    EoaGuardedVault public immutable vault;

    constructor(EoaGuardedVault v) {
        vault = v;
    }

    function attack() external {
        vault.claimReward();
    }

    receive() external payable {
        if (address(vault).balance >= 1 ether) {
            vault.claimReward();
        }
    }
}
