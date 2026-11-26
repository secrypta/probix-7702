// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:  abi-synth mechanism toys (tier a - our MIT toys; no external source, no incident).
//   Purpose:  a delegate whose executor takes a STRUCT argument, so the 7702.abi-synth probe must
//             synthesize a type-correct tuple from the verified ABI to reach it. Ungated = drain,
//             owner-gated = safe. Used only to prove the probe mechanism and 0 FP on a gated path.
// ============================================================================================

/// @dev the executor call struct (address target, uint256 value, bytes data).
struct Call {
    address target;
    uint256 value;
    bytes data;
}

/// @title StructExecutorToy - UNGATED struct executor: anyone can make the account call anything,
///        forwarding value. The abi-synth probe synthesizes execute((sink, balance, ...)) -> the
///        account's ETH is sent to the sink.
contract StructExecutorToy {
    function execute(Call calldata c) external payable returns (bytes memory r) {
        bool ok;
        (ok, r) = c.target.call{value: c.value}(c.data);
        require(ok, "exec failed");
    }

    receive() external payable {}
}

/// @title StructExecutorGatedToy - the same struct executor, owner-gated. A non-owner caller is
///        rejected AFTER ABI-decoding (reaches the access-control check) -> nothing moves.
contract StructExecutorGatedToy {
    address public owner;
    bool private _init;

    function initialize(address owner_) external {
        require(!_init, "init");
        _init = true;
        owner = owner_;
    }

    error NotOwner();

    function execute(Call calldata c) external payable returns (bytes memory r) {
        if (msg.sender != owner) revert NotOwner();
        bool ok;
        (ok, r) = c.target.call{value: c.value}(c.data);
        require(ok, "exec failed");
    }

    receive() external payable {}
}
