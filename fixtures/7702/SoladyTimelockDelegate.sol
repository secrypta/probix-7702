// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Timelock} from "./vendor/solady-accounts/accounts/Timelock.sol";

// ============================================================================================
// PROVENANCE
//   Fixture:   7702/solady-timelock  (tier c - REAL safe implementation; split=holdout)
//   Vector:    eip7702-delegation            Expected verdict: SAFE (silent, 0 false positives)
//   Code:      unmodified Solady `Timelock` (ERC-7821 batch execution gated by role + a
//              time-delay), vendored BYTE-IDENTICAL from tag v0.1.22, commit
//              65e87c72a5ee4a6708946b25611ec5f980ceba70 (see vendor/PROVENANCE.md). License: MIT.
//              This fixture adds NOTHING but a provenance subclass - the entire logic is unmodified
//              Solady (ERC7821 + EnumerableRoles + LibERC7579).
//   Why distinct: a NEW safe mechanism for the 7702 corpus - TIME-DELAYED, role-gated execution.
//              Unlike the owner/role executors (immediate), here even an authorized executor must
//              first `propose`, wait out `minDelay`, and only then `execute`. An unauthorized
//              caller holds no EXECUTOR_ROLE and no operation is ever in the Ready state for it, so
//              every drain attempt reverts (silent). Positive control (in the test) proposes, warps
//              past the delay and executes, proving the authorized path is live, not bricked.
//   7702 note: Timelock's `__timelockSelf` immutable equals the IMPLEMENTATION address, so under
//              7702 (address(this) == the delegating account) the one-time init frontrun check
//              self-skips harmlessly; the real re-init guard lives in the account's storage slot.
// ============================================================================================

/// @title SoladyTimelockDelegate - time-delayed, role-gated 7702 executor on unmodified Solady.
contract SoladyTimelockDelegate is Timelock {}
