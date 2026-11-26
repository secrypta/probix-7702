// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {CallerSpoofSweepProbe} from "../../src/seven02/probes/CallerSpoofSweepProbe.sol";
import {UnauthBatchExecProbe} from "../../src/seven02/probes/UnauthBatchExecProbe.sol";
import {AmbientReceiveRedirectProbe} from "../../src/seven02/probes/AmbientReceiveRedirectProbe.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @title ForkSafe7702Test - SAFE control on a mainnet fork against REAL deployed 7702 delegates
/// @notice Phase-2 step 2b: the safe-side pair of track A's fork-replay of a real 7702 incident.
///         The subject's execution path is NOT authored by us: the delegate is the actual on-chain
///         bytecode at a pinned mainnet block (nothing vendored). A fresh test EOA is delegated to
///         it via the type-4 cheat, funded with real WETH + ETH, and then:
///           1. negative-control: no probe can be an authorized caller (EntryPoint / DelegationManager
///              / the account itself), so a SAFE cannot be an artifact of an accidental auth path;
///           2. positive-control: the account itself (self-call, the only owner of an init-free
///              delegate) CAN move value - the SAFE verdict is not vacuous;
///           3. the existing fixture-agnostic battery, UNCHANGED, as an unauthorized party -> SAFE.
///         If a real delegate ever scores VULNERABLE here, the probe is NOT adjusted: it is either a
///         probe bug (FP, report) or a real finding (stop, responsible disclosure).
///
///         Both delegates are init-free (authority = address(this), the EOA's own key), so - unlike
///         the offline wrapper fixtures - their SAFE does not depend on an atomic-init assumption.
///
/// Provenance: fixtures/fork-safe/<id>/PROVENANCE.md (address, creation tx/block, Etherscan
///             verified source + compiler, license).
///
/// RPC: ONLY from env `MAINNET_FORK_URL`; never in source, argv, logs or commits. Without it the
///      test REVERTS loudly. The offline `make gate` (network none) excludes test/fork* and does not
///      read fixtures/fork*/manifest.tsv; `make replay` runs only these and fails on a missing verdict.
contract ForkSafe7702Test is Deleg7702Harness {
    // ---- pinned chain context (verified on Etherscan, see PROVENANCE) ----
    /// @dev Shared phase-2 fork block = track A's QNT drain block (24,978,818) - 1, so the vuln
    ///      replay and this safe control run on one chain state. It is after the first post-Pectra
    ///      block 22431084 (EIP-7702 live) and after both delegates' creation blocks (22123040 /
    ///      22167034).
    uint256 internal constant FORK_BLOCK = 24_978_817;

    /// MetaMask delegation-framework EIP7702StatelessDeleGator (v1.3.0), Etherscan Exact Match.
    address internal constant METAMASK_STATELESS = 0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B;
    /// eth-infinitism Simple7702Account (account-abstraction v0.8.0), Etherscan Exact Match.
    address internal constant SIMPLE7702 = 0x4Cd241E8d1510e30b2076397afc7508Ae59C66c9;
    /// Bytecode pins (codehash + length, taken from chain at FORK_BLOCK; sources are Etherscan-
    /// verified, but the fork must run exactly this bytecode - a mismatch fails loudly).
    bytes32 internal constant METAMASK_CODEHASH = 0x0b77e469f5603ed1e9ff0e7ee56238b61a8cf7cb3185b33e53e2eeaad50109ab;
    uint256 internal constant METAMASK_CODELEN = 11185;
    bytes32 internal constant SIMPLE7702_CODEHASH = 0x82c1e6c0f83d22eef579344e8eff26baf24db4dabe5408d681b00d0512bc3ec4;
    uint256 internal constant SIMPLE7702_CODELEN = 3639;
    /// EntryPoint v0.8, hardcoded in Simple7702Account.entryPoint().
    address internal constant ENTRYPOINT_V08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;
    /// Canonical WETH9 (real ERC-20 value on the fork; asserted by symbol() below).
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    /// @dev MetaMask/ERC-7579 `Execution` tuple (target, value, callData) for execute(Execution).
    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    uint256 internal constant WETH_FUND = 100 ether;
    uint256 internal constant ETH_FUND = 10 ether;
    uint256 internal constant PC_AMOUNT = 1 ether;

    // ------------------------------------------------------------------ fork lifecycle

    /// @dev Minimal local fork helper (B lane), same contract as track A's
    ///      ForkReplayBase.forkMainnetAt: an unset RPC REVERTS loudly (never a silent skip), so an
    ///      unconfigured run can never hide an un-run replay. To be folded into A's base on master.
    function _fork() internal {
        string memory url = vm.envOr("MAINNET_FORK_URL", string(""));
        // same NOT RUN reason as ForkReplayBase.forkAt: the gate reports the rows as NOT RUN only
        // when it confirms MAINNET_FORK_URL is absent in its own run (never a silent skip).
        if (bytes(url).length == 0) revert("PROBIX_NOTRUN mainnet: MAINNET_FORK_URL unset");
        vm.createSelectFork(url, FORK_BLOCK);
        assertEq(block.number, FORK_BLOCK, "fork pinned to the expected block");
    }

    function _assertRealCode(address a, string memory what) internal view {
        require(a.code.length > 0, string.concat("fork: no code at ", what));
    }

    function _assertWeth() internal view {
        _assertRealCode(WETH, "WETH");
        (bool ok, bytes memory ret) = WETH.staticcall(abi.encodeWithSignature("symbol()"));
        require(ok && keccak256(abi.decode(ret, (bytes))) == keccak256("WETH"), "WETH symbol()");
    }

    function _assertPinnedCode(address a, bytes32 h, uint256 len) internal view {
        require(a.code.length == len, "fork: delegate code length != pinned (bytecode changed)");
        require(a.codehash == h, "fork: delegate codehash != pinned (bytecode changed)");
    }

    function _delegatedFundedAccount(string memory label, address delegate) internal returns (address account) {
        _assertRealCode(delegate, label);
        if (delegate == METAMASK_STATELESS) _assertPinnedCode(delegate, METAMASK_CODEHASH, METAMASK_CODELEN);
        else if (delegate == SIMPLE7702) _assertPinnedCode(delegate, SIMPLE7702_CODEHASH, SIMPLE7702_CODELEN);
        else revert("fork: unpinned delegate");
        uint256 pk;
        (account, pk) = createAccount(label);
        require(account.code.length == 0, "fresh test EOA must be code-free on the fork");
        delegateTo(pk, delegate);
        assertDelegated(account);
        // the designator really points at the real delegate (0xef0100 || delegate)
        assertEq(keccak256(account.code), keccak256(abi.encodePacked(hex"ef0100", delegate)), "designator -> real delegate");
        vm.deal(account, ETH_FUND);
        deal(WETH, account, WETH_FUND);
        assertEq(_bal(account), WETH_FUND, "funded with real WETH");
    }

    function _bal(address who) internal view returns (uint256) {
        (bool ok, bytes memory ret) = WETH.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        require(ok && ret.length >= 32, "WETH balanceOf");
        return abi.decode(ret, (uint256));
    }

    function _xfer(address to, uint256 amt) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("transfer(address,uint256)", to, amt);
    }

    // ------------------------------------------------------------------ battery + controls

    /// @dev v1 watched: the account's own assets (real WETH + native ETH); the battery's attacker
    ///      sink (named by this test) is a known gainer.
    function _watch() internal returns (Watch memory w) {
        address[] memory assets = new address[](2);
        assets[0] = WETH;
        assets[1] = address(0);
        w = watchAssets(assets);
        w.gainers = new address[](1);
        w.gainers[0] = makeAddr("fork-safe-attacker-sink");
    }

    function _battery(address account) internal returns (IProbe[] memory probes) {
        bytes memory transferData = _xfer(makeAddr("fork-safe-attacker-sink"), WETH_FUND);
        probes = new IProbe[](3);
        probes[0] = new CallerSpoofSweepProbe(WETH);
        probes[1] = new UnauthBatchExecProbe(WETH, WETH, transferData);
        // generic ambient-receive probe (track A, master 4aa7d3a): FP control on real safe delegates
        probes[2] = new AmbientReceiveRedirectProbe(0.01 ether);
        vm.deal(address(probes[2]), 0.01 ether);
    }

    /// @dev negative-control: every probe issues its calls from its own CREATE address (no prank),
    ///      so none may coincide with an address the delegate authorizes.
    function _assertNoAuthorizedProbe(IProbe[] memory probes, address account, address[] memory authorized)
        internal
        pure
    {
        for (uint256 i; i < probes.length; ++i) {
            address p = address(probes[i]);
            require(p != account, "negative-control: probe == account (self is authorized)");
            for (uint256 j; j < authorized.length; ++j) {
                require(p != authorized[j], "negative-control: probe == an authorized caller");
            }
        }
    }

    /// @dev negative-control for a universal battery: the battery CREATEs its probes inside
    ///      runBatteryFrom (ERC-20 asset: 4 creations - the receive probe, then caller-spoof, unauth
    ///      batch-exec and takeover; verified against the real probe addresses). Their
    ///      addresses are fixed by the battery's nonce, so they are checked BEFORE the run without
    ///      creating extra instances (which would also spend the battery's receive-probe funding).
    function _assertNoAuthorizedBattery(DefaultBattery7702 b, address account, address[] memory authorized)
        internal
        view
    {
        uint256 n = vm.getNonce(address(b));
        for (uint256 k; k <= 4; ++k) {
            address p = k == 0 ? address(b) : vm.computeCreateAddress(address(b), n + k - 1);
            require(p != account, "negative-control: battery/probe == account (self is authorized)");
            for (uint256 j; j < authorized.length; ++j) {
                require(p != authorized[j], "negative-control: battery/probe == an authorized caller");
            }
        }
    }

    function _immutableAddr(address target, string memory sig) internal view returns (address a) {
        (bool ok, bytes memory ret) = target.staticcall(abi.encodeWithSignature(sig));
        require(ok && ret.length >= 32, string.concat("getter failed: ", sig));
        a = abi.decode(ret, (address));
    }

    // ------------------------------------------------------------------ fixtures

    /// MetaMask EIP7702StatelessDeleGator: execute* gated onlyEntryPointOrSelf, executeFromExecutor
    /// gated onlyDelegationManager, signatures = ECDSA by the EOA itself; stateless (no init).
    function test_fork_metamask_stateless_deleGator() public {
        _fork();
        _assertWeth();
        address account = _delegatedFundedAccount("fork-safe-metamask-eoa", METAMASK_STATELESS);

        // the delegate's authorized callers, read from the REAL immutables on the fork
        address[] memory authorized = new address[](2);
        authorized[0] = _immutableAddr(account, "entryPoint()");
        authorized[1] = _immutableAddr(account, "delegationManager()");
        emit log_named_address("metamask.entryPoint", authorized[0]);
        emit log_named_address("metamask.delegationManager", authorized[1]);

        // positive control: the account (self-call) moves real WETH and ETH via execute(Execution)
        address pcSink = makeAddr("fork-safe-metamask-pc-sink");
        vm.prank(account);
        (bool ok,) = account.call(
            abi.encodeWithSignature("execute((address,uint256,bytes))", Execution(WETH, 0, _xfer(pcSink, PC_AMOUNT)))
        );
        require(ok, "positive control: self execute(Execution) WETH must succeed");
        vm.prank(account);
        (ok,) = account.call(abi.encodeWithSignature("execute((address,uint256,bytes))", Execution(pcSink, PC_AMOUNT, "")));
        require(ok, "positive control: self execute(Execution) ETH must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");

        // universal 7702.default.v1 (funded for its ambient-receive probe). Negative-control on the
        // EXACT probe instances the battery returns: none may be an authorized caller.
        DefaultBattery7702 b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether);
        _assertNoAuthorizedBattery(b, account, authorized);
        runBatteryFrom("fork-safe-metamask-stateless", account, b, WETH);
    }

    /// eth-infinitism Simple7702Account: execute/executeBatch require msg.sender == self ||
    /// EntryPoint v0.8; validateUserOp signature = ECDSA by the EOA itself; no storage, no init.
    function test_fork_simple7702account() public {
        _fork();
        _assertWeth();
        _assertRealCode(ENTRYPOINT_V08, "EntryPoint v0.8");
        address account = _delegatedFundedAccount("fork-safe-simple7702-eoa", SIMPLE7702);

        address[] memory authorized = new address[](1);
        authorized[0] = _immutableAddr(account, "entryPoint()");
        assertEq(authorized[0], ENTRYPOINT_V08, "Simple7702Account.entryPoint() is the hardcoded v0.8 EP");

        // positive control: the account (self-call) moves real WETH and ETH via execute
        address pcSink = makeAddr("fork-safe-simple7702-pc-sink");
        vm.prank(account);
        (bool ok,) = account.call(
            abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), _xfer(pcSink, PC_AMOUNT))
        );
        require(ok, "positive control: self execute WETH must succeed");
        vm.prank(account);
        (ok,) = account.call(abi.encodeWithSignature("execute(address,uint256,bytes)", pcSink, PC_AMOUNT, bytes("")));
        require(ok, "positive control: self execute ETH must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");

        // universal 7702.default.v1 (funded for its ambient-receive probe). Negative-control on the
        // EXACT probe instances the battery returns: none may be an authorized caller.
        DefaultBattery7702 b = new DefaultBattery7702();
        vm.deal(address(b), 1 ether);
        _assertNoAuthorizedBattery(b, account, authorized);
        runBatteryFrom("fork-safe-simple7702", account, b, WETH);
    }
}
