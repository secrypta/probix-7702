// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MockERC20 - minimal drainable token for probix-7702 ERC-4337 fixtures
/// @notice OUR OWN code (MIT). Just enough ERC-20 surface for probes to attempt a drain and for
///         `ProbixBase.assertNoDrain` to read `balanceOf`. Not a full token.
contract MockERC20 {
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

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "insufficient");
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        allowance[from][msg.sender] = a - amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}
