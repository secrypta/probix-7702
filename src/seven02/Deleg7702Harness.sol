// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../core/ProbixBase.sol";
import {IVm7702} from "./Vm7702.sol";

/// @title Deleg7702Harness - the EIP-7702 lifecycle driver (track A).
/// @notice Our OWN runtime engine for the 7702 layer. It models the full delegation lifecycle on
///         real type-4 `SET_CODE` semantics (via the validated Foundry binary), not the static
///         delegatecall model the wal corpus uses:
///
///           1. an EOA (the authority) is created with a private key;
///           2. the authority signs an EIP-7702 authorization delegating its code to a delegate
///              implementation (`delegateTo`), so the EOA's code becomes `0xef0100 || impl`;
///           3. an attacker / sponsor drives the now-delegated account - every call to the EOA
///              address executes the delegate's code with `address(this) == the EOA`.
///
///         A fixture test inherits this, stands up the scenario, builds a probe battery, and ends
///         with exactly one `recordVerdict` (via `ProbixBase.runBattery`). Foundry/cheatcodes
///         are external RUNNER infrastructure; the lifecycle logic and the adversarial probes are
///         our own.
abstract contract Deleg7702Harness is ProbixBase {
    /// @dev canonical hevm cheatcode address; 7702 cheats are declared in IVm7702.
    IVm7702 internal constant vm7702 =
        IVm7702(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice Create a fresh EOA (the account-under-test authority).
    /// @return account the EOA address; @return pk its private key (to sign the authorization).
    function createAccount(string memory label) internal returns (address account, uint256 pk) {
        (account, pk) = makeAddrAndKey(label);
    }

    /// @notice Install a 7702 delegation: the authority delegates its code to `impl`.
    ///         After this, calling `account` executes `impl`'s code AS the account.
    function delegateTo(uint256 pk, address impl) internal {
        vm7702.signAndAttachDelegation(impl, pk);
    }

    /// @notice Assert the delegation actually took effect (code = 23-byte designator), so a
    ///         "SAFE" verdict can never be an artifact of a delegation that silently failed to
    ///         install. 0xef0100 (3 bytes) + 20-byte implementation address = 23 bytes.
    function assertDelegated(address account) internal view {
        require(account.code.length == 23, "7702: delegation not installed");
    }
}
