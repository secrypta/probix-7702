// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MockToken - minimal ERC-20 for core-probe drain-delta verdicts (own, MIT).
/// @notice Just enough surface for a probe to observe a balance move: balanceOf + transfer + mint.
contract MockToken {
    // POST-HOC EIP-20 conformance: the Transfer / Approval events EIP-20 requires were added AFTER
    // the general.v1 re-score had been observed (see docs/DESIGN.md section 6.7). Balances and
    // revert behaviour are unchanged.
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}
