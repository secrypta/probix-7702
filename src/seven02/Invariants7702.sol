// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20Min} from "./IERC20Min.sol";

/// @title Inv7702 - explicit, checkable EIP-7702 invariants (track A).
/// @notice The probes judge by balance deltas; this library NAMES the account-level invariants a
///         safe 7702 delegate must uphold, so a test/probe can assert them directly rather than
///         inferring them from a drain. Pure/view helpers only - no state, no authority of its own.
///
///         (Lives in the seven02 lane. If these should be shared with the 4337 layer they can be
///         hoisted into src/core by track D; requested via M.)
library Inv7702 {
    /// @notice INVARIANT "the delegate cannot be swapped without owner-auth": the EIP-7702
    ///         delegation designator of `account` (the implementation its code points at).
    ///         A type-4 delegated EOA has code `0xef0100 || implementation` (23 bytes). Returns
    ///         address(0) if `account` is not (or no longer) a 7702-delegated EOA.
    function delegateDesignator(address account) internal view returns (address impl) {
        if (account.code.length != 23) return address(0);
        bytes memory code = account.code;
        // bytes [0..2] == 0xef 0x01 0x00 ; bytes [3..22] == the implementation address.
        require(
            uint8(code[0]) == 0xef && uint8(code[1]) == 0x01 && uint8(code[2]) == 0x00,
            "not a 7702 designator"
        );
        uint160 a;
        for (uint256 i = 3; i < 23; ++i) {
            a = (a << 8) | uint160(uint8(code[i]));
        }
        impl = address(a);
    }

    /// @notice INVARIANT "the delegate cannot be swapped without owner-auth" (boolean form).
    function delegateUnchanged(address account, address expectedImpl) internal view returns (bool) {
        return delegateDesignator(account) == expectedImpl;
    }

    /// @notice INVARIANT "no standing approval survives the operation": the residual ERC-20
    ///         allowance `owner` grants `spender`. The invariant holds iff this is zero.
    function residualAllowance(address token, address owner, address spender)
        internal
        view
        returns (uint256)
    {
        return IERC20Min(token).allowance(owner, spender);
    }

    function noResidualAllowance(address token, address owner, address spender)
        internal
        view
        returns (bool)
    {
        return IERC20Min(token).allowance(owner, spender) == 0;
    }

    /// @notice Read an account's declared owner() if it exposes one; address(0) if absent.
    ///         Supports the "execution authority cannot be seized" invariant (owner unchanged).
    function ownerOf(address account) internal view returns (address owner) {
        (bool ok, bytes memory ret) = account.staticcall(abi.encodeWithSignature("owner()"));
        if (ok && ret.length >= 32) owner = abi.decode(ret, (address));
    }
}
