// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   core asset for the general-oracle pair (tier a - our MIT mechanism toy)
//   Purpose:   a minimal ERC-20 balance book that, unlike MockToken, emits the standard
//              `Transfer(address indexed from, address indexed to, uint256 value)` event that
//              EIP-20 requires on every transfer / mint / burn. The general loss oracle discovers
//              assets and parties ONLY from such events (plus the state diff for native ETH), so
//              its fixtures need a token that follows the standard.
//   Source:    authored in THIS repo (MIT); no external source.
// ============================================================================================

contract EventToken {
    event Transfer(address indexed from, address indexed to, uint256 value);

    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function burn(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        emit Transfer(msg.sender, address(0), amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}
