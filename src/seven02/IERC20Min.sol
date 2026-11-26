// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IERC20Min - the ERC-20 surface the 7702 probes and subjects exercise.
interface IERC20Min {
    function balanceOf(address owner) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
}
