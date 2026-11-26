// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Test-only ERC-20 vehicle for the 7702 fixtures. Authored in THIS repo (MIT). Minimal,
// self-contained, NEVER for deployment on a real network - it exists only to give the account
// a movable token balance so a drain is observable on-chain in the harness.

contract TestToken {
    string public constant name = "probix-7702 Test Token";
    string public constant symbol = "DST";
    uint8 public constant decimals = 18;

    // POST-HOC EIP-20 conformance: the Transfer / Approval events EIP-20 requires were added AFTER
    // the general.v1 re-score had been observed (see docs/DESIGN.md section 6.7). Balances and
    // revert behaviour are unchanged.
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        require(balanceOf[from] >= amount, "insufficient");
        if (a != type(uint256).max) allowance[from][msg.sender] = a - amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}
