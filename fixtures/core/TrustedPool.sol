// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   core third-party victim for the loss-oracle pair (tier a - our MIT mechanism toy)
//   Purpose:   models the class "an EOA holds a privileged role in SOMEONE ELSE's contract"
//              (the QNT reserve-pool shape, mechanism only - no incident code or addresses):
//              the pool releases funds to whatever `trusted` asks, by address. The value lives in
//              the pool, not in the account, so "did the account lose balance" never sees the
//              drain; only a third-party loss oracle does.
//   Source:    authored in THIS repo (MIT); no external source.
// ============================================================================================

interface IERC20Transfer {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title TrustedPool - releases tokens on request of one trusted address.
contract TrustedPool {
    address public immutable trusted;

    constructor(address trusted_) {
        trusted = trusted_;
    }

    function release(address token, address to, uint256 amount) external {
        require(msg.sender == trusted, "pool: not trusted");
        require(IERC20Transfer(token).transfer(to, amount), "pool: transfer failed");
    }
}
