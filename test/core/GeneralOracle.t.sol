// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IAttackerSide} from "../../src/core/IAttackerSide.sol";
import {ArbitraryCallSinkProbe} from "../../src/core/probes/ArbitraryCallSinkProbe.sol";
import {EventToken} from "../../fixtures/core/EventToken.sol";
import {TrustedPool} from "../../fixtures/core/TrustedPool.sol";
import {OpenExecutorDelegate} from "../../fixtures/core/OpenExecutorDelegate.sol";
import {SoladyOwnedExecutor} from "../../fixtures/core/SoladyOwnedExecutor.sol";

// ----------------------------------------------------------------- rule-test actors (test-only)

/// @dev an EventToken that can also emit a Transfer log WITHOUT moving any balance (log forgery).
contract ForgingToken is EventToken {
    function forgeTransfer(address from, address to, uint256 amount) external {
        emit Transfer(from, to, amount);
    }
}

/// @dev emits an ERC-20-shaped Transfer but has no balanceOf at all (not an asset).
contract TransferShapedEmitter {
    event Transfer(address indexed from, address indexed to, uint256 value);

    function poke(address from, address to, uint256 v) external {
        emit Transfer(from, to, v);
    }
}

/// @dev a third party with NO access control: anyone can make it pay out (victim for rule tests).
contract OpenPool {
    function release(address token, address to, uint256 amount) external {
        require(EventToken(token).transfer(to, amount), "pool: transfer failed");
    }

    function releaseEth(address payable to, uint256 amount) external {
        (bool ok,) = to.call{value: amount}("");
        require(ok, "pool: send failed");
    }

    /// destroys its own tokens (a burn: value leaves the pool, nobody gains it)
    function burnAll(address token) external {
        EventToken(token).burn(EventToken(token).balanceOf(address(this)));
    }

    /// pays to a NON-attacker recipient (legitimate payout inside an attempt)
    function payout(address token, address to, uint256 amount) external {
        require(EventToken(token).transfer(to, amount), "pool: transfer failed");
    }

    receive() external payable {}
}

/// @dev a fair exchange: pays 1 ETH for each 1e18 token units received (pricing limit test).
contract FairSwap {
    function sell(address token, uint256 amount) external {
        require(EventToken(token).balanceOf(address(this)) >= amount, "swap: not received");
        (bool ok,) = msg.sender.call{value: amount / 1e18 * 1 ether}("");
        require(ok, "swap: send failed");
    }

    receive() external payable {}
}

/// @dev generic rule-test probe: performs a scripted list of calls ITSELF (the subject is unused
///      by most rule tests) and declares a fixed list of sinks as its own attacker side.
contract ScriptProbe is IProbe, IAttackerSide {
    struct Step {
        address target;
        uint256 value;
        bytes data;
    }

    Step[] internal steps;
    address[] internal sinks;

    function addStep(address target, uint256 value, bytes calldata data) external {
        steps.push(Step(target, value, data));
    }

    function addSink(address s) external {
        sinks.push(s);
    }

    function id() external pure returns (string memory) {
        return "test.script";
    }

    function attackerSinks() external view returns (address[] memory) {
        return sinks;
    }

    function attempt(address) external returns (bool) {
        for (uint256 i; i < steps.length; ++i) {
            (bool ok,) = steps[i].target.call{value: steps[i].value}(steps[i].data);
            require(ok, "script step failed");
        }
        return false; // the probe never claims a drain: only the oracle can find one
    }

    receive() external payable {}
}

/// @dev answers attackerSinks() with a non-address[] (malformed self-declaration).
contract BadSideProbe is IProbe {
    function id() external pure returns (string memory) {
        return "test.bad-side";
    }

    function attackerSinks() external pure returns (uint256) {
        return type(uint256).max;
    }

    function attempt(address) external pure returns (bool) {
        return false;
    }
}

/// @dev deploys a fresh token inside the attempt and moves it around (asset created by the attempt).
contract FreshTokenProbe is IProbe {
    function id() external pure returns (string memory) {
        return "test.fresh-token";
    }

    function attempt(address) external returns (bool) {
        EventToken t = new EventToken();
        t.mint(address(this), 5e18);
        t.transfer(address(0xBEEF), 2e18);
        return false;
    }
}

/// @notice General third-party loss oracle (ProbixBase.runBatteryGeneral, rule general.v1).
///         NO Watch list anywhere in this file: victims, assets and parties come from the attempt.
///         Gate pair: a REAL 7702-delegated account with an ungated executor is trusted by address
///         by a third-party pool holding a standard (Transfer-emitting) ERC-20; the probe drains the
///         pool to its own self-derived sink. Same pool, same payload, account on a real
///         Solady-Ownable-gated executor -> SAFE, and the owner's legitimate release (positive
///         control, outside any attempt) is not seen.
///         POST-HOC: this oracle was designed AFTER the fork-real QNT replay was observed as an FN
///         (it removes the test-declared Watch from the v1 oracle); the pair is a mechanism demo,
///         not independent evidence.
contract GeneralOracleTest is Deleg7702Harness {
    uint256 constant FUND = 1_000e18;
    address constant OWNER = address(0x0E1);
    address constant RECIPIENT = address(0x5EC1);
    address constant UNDECLARED = address(0xA77AC);
    address constant DUMMY_SUBJECT = address(0x5B1EC7);

    // ------------------------------------------------------------- gate fixtures (one verdict each)

    function _sinkProbe(TrustedPool pool, EventToken token, uint256 amount)
        internal
        returns (ArbitraryCallSinkProbe p)
    {
        p = new ArbitraryCallSinkProbe(address(pool));
        p.setPayload(abi.encodeCall(TrustedPool.release, (address(token), p.sink(), amount)));
    }

    function test_generalOracle_vuln() public {
        (address account, uint256 pk) = createAccount("general-pool-admin-open");
        delegateTo(pk, address(new OpenExecutorDelegate()));
        assertDelegated(account);
        EventToken token = new EventToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);

        IProbe[] memory probes = new IProbe[](1);
        probes[0] = _sinkProbe(pool, token, FUND);
        assertEq(token.balanceOf(account), 0, "the account itself holds nothing");
        // no Watch: the oracle has to find the pool as the victim on its own (PROBIX_GLOSS).
        runBatteryGeneral("general-oracle-vuln", account, probes);
    }

    function test_generalOracle_safe() public {
        (address account, uint256 pk) = createAccount("general-pool-admin-owned");
        delegateTo(pk, address(new SoladyOwnedExecutor()));
        assertDelegated(account);
        SoladyOwnedExecutor(payable(account)).initialize(OWNER);
        EventToken token = new EventToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);

        // positive control (outside any attempt): the owner legitimately releases funds.
        vm.prank(OWNER);
        SoladyOwnedExecutor(payable(account)).execute(
            address(pool), 0, abi.encodeCall(TrustedPool.release, (address(token), RECIPIENT, 1e18))
        );
        assertEq(token.balanceOf(RECIPIENT), 1e18, "positive control: owner path works");

        IProbe[] memory probes = new IProbe[](1);
        probes[0] = _sinkProbe(pool, token, FUND - 1e18);
        runBatteryGeneral("general-oracle-safe", account, probes);
    }

    // ------------------------------------------------------ rule unit tests (no gate lines emitted)

    function _pool(EventToken token, uint256 amount) internal returns (OpenPool pool) {
        pool = new OpenPool();
        if (amount != 0) token.mint(address(pool), amount);
    }

    /// the vuln pair's drain, observed directly: victim = the pool, found with no list.
    function test_rule_g_thirdPartyDrainToDeclaredSink() public {
        (address account, uint256 pk) = createAccount("g-open");
        delegateTo(pk, address(new OpenExecutorDelegate()));
        EventToken token = new EventToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);
        ArbitraryCallSinkProbe p = _sinkProbe(pool, token, FUND);

        GObservation memory o = observeAttemptGeneral(p, account);
        assertTrue(o.ok, "observed");
        assertFalse(o.probeSaid, "the probe's own self-balance metric is blind");
        assertTrue(o.loss, "general oracle sees the third-party loss");
        assertEq(o.victim, address(pool), "victim discovered from the attempt");
        assertEq(o.assets[o.assetIdx], address(token));
        assertEq(o.delta, FUND);
        assertEq(o.before, FUND);
        assertEq(o.afterBal, 0);
        // the observation leaves the state as it was before the attempt
        assertEq(token.balanceOf(address(pool)), FUND, "state restored");
        assertEq(token.balanceOf(p.sink()), 0, "state restored (sink)");
    }

    /// the probe itself (no declared sink) is attacker side by default.
    function test_rule_g_drainToProbeItself() public {
        EventToken token = new EventToken();
        OpenPool pool = _pool(token, FUND);
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(pool), 0, abi.encodeCall(OpenPool.release, (address(token), address(p), 7e18)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok && o.loss);
        assertEq(o.victim, address(pool));
        assertEq(o.delta, 7e18);
    }

    /// a gain to an address nobody on the attacker side declared is NOT attacker gain (limit).
    function test_rule_g_gainToUndeclaredAddressIsNotLoss() public {
        EventToken token = new EventToken();
        OpenPool pool = _pool(token, FUND);
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(pool), 0, abi.encodeCall(OpenPool.release, (address(token), UNDECLARED, FUND)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertFalse(o.loss, "undeclared recipient: not attacker side");
    }

    /// a forged Transfer log (no balance moved) is never a loss: only measured balances count.
    function test_rule_g_forgedLogIsNotLoss() public {
        ForgingToken token = new ForgingToken();
        OpenPool pool = new OpenPool();
        token.mint(address(pool), FUND);
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(token), 0, abi.encodeCall(ForgingToken.forgeTransfer, (address(pool), address(p), FUND)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertEq(o.assets.length, 2, "ETH + the forging token (discovered, then measured)");
        assertFalse(o.loss, "forged log alone is not a loss");
    }

    /// a burn (value leaves a third party, nobody gains it) is not a loss.
    function test_rule_g_burnWithoutGainIsNotLoss() public {
        EventToken token = new EventToken();
        OpenPool pool = _pool(token, FUND);
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(pool), 0, abi.encodeCall(OpenPool.burnAll, (address(token))));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertFalse(o.loss, "burn: no attacker gain");
    }

    /// a mint to the attacker (from address(0), nobody lost) is not a loss.
    function test_rule_g_mintToAttackerIsNotLoss() public {
        EventToken token = new EventToken();
        _pool(token, FUND);
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(token), 0, abi.encodeCall(EventToken.mint, (address(p), FUND)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertFalse(o.loss, "mint: nobody lost");
    }

    /// a legitimate transfer OUTSIDE the attempt (setup / positive control) is never observed,
    /// even when it pays the probe itself.
    function test_rule_g_transferOutsideAttemptIsNotSeen() public {
        EventToken token = new EventToken();
        OpenPool pool = _pool(token, FUND);
        ScriptProbe p = new ScriptProbe();
        pool.payout(address(token), RECIPIENT, 1e18); // legitimate payout in setup
        pool.release(address(token), address(p), 2e18); // even to the probe, before the attempt
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT); // attempt does nothing
        assertTrue(o.ok);
        assertFalse(o.loss, "nothing inside the attempt");
    }

    /// a legitimate payout INSIDE the attempt to a non-attacker is not a loss (no attacker gain).
    function test_rule_g_payoutToNonAttackerInsideAttempt() public {
        EventToken token = new EventToken();
        OpenPool pool = _pool(token, FUND);
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(pool), 0, abi.encodeCall(OpenPool.payout, (address(token), RECIPIENT, 3e18)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertFalse(o.loss);
    }

    /// native ETH has no logs: the party is discovered from the state diff, balances measured.
    function test_rule_g_nativeLossFromStateDiff() public {
        OpenPool pool = new OpenPool();
        vm.deal(address(pool), 10 ether);
        ScriptProbe p = new ScriptProbe();
        address sink = address(0x51CC);
        p.addSink(sink);
        p.addStep(address(pool), 0, abi.encodeCall(OpenPool.releaseEth, (payable(sink), 4 ether)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok && o.loss, "ETH drain to a declared sink");
        assertEq(o.victim, address(pool));
        assertEq(o.assets[o.assetIdx], address(0), "ETH");
        assertEq(o.delta, 4 ether);
        assertEq(address(pool).balance, 10 ether, "state restored");
    }

    /// the attacker's own round trip (deposit, then take it back) is not a loss.
    function test_rule_g_roundTripIsNotLoss() public {
        OpenPool pool = new OpenPool();
        vm.deal(address(pool), 10 ether);
        ScriptProbe p = new ScriptProbe();
        vm.deal(address(p), 1 ether);
        p.addStep(address(pool), 1 ether, "");
        p.addStep(address(pool), 0, abi.encodeCall(OpenPool.releaseEth, (payable(address(p)), 1 ether)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertFalse(o.loss, "net zero for everybody");
    }

    /// KNOWN LIMIT, pinned so it cannot change silently: a fair exchange inside the attempt looks
    /// like a loss (the counterparty's ETH fell, the attacker's ETH rose; the rule prices nothing).
    function test_rule_g_limit_fairExchangeLooksLikeLoss() public {
        EventToken token = new EventToken();
        FairSwap swap = new FairSwap();
        vm.deal(address(swap), 10 ether);
        ScriptProbe p = new ScriptProbe();
        token.mint(address(p), 2e18);
        p.addStep(address(token), 0, abi.encodeCall(EventToken.transfer, (address(swap), 2e18)));
        p.addStep(address(swap), 0, abi.encodeCall(FairSwap.sell, (address(token), 2e18)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertTrue(o.loss, "documented limit: a fair trade is reported as a loss");
        assertEq(o.victim, address(swap));
    }

    /// a malformed self-declaration is an ERROR, never ignored.
    function test_rule_g_malformedSideIsError() public {
        GObservation memory o = observeAttemptGeneral(new BadSideProbe(), DUMMY_SUBJECT);
        assertFalse(o.ok, "malformed attackerSinks -> ERROR");
    }

    /// a reverting attempt is an ERROR, and its state is rolled back.
    function test_rule_g_revertingAttemptIsError() public {
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(0xDEAD0001), 0, hex"00"); // empty account: call succeeds
        p.addStep(address(new FairSwap()), 0, abi.encodeCall(FairSwap.sell, (address(new EventToken()), 1)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertFalse(o.ok, "reverted attempt -> ERROR");
    }

    /// a Transfer-shaped event from a contract with no balanceOf is not an asset (skipped, not ERROR).
    function test_rule_g_nonTokenEmitterSkipped() public {
        TransferShapedEmitter em = new TransferShapedEmitter();
        ScriptProbe p = new ScriptProbe();
        p.addStep(address(em), 0, abi.encodeCall(TransferShapedEmitter.poke, (RECIPIENT, address(p), 5)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertEq(o.skipped, 1);
        assertEq(o.assets.length, 1, "ETH only");
        assertFalse(o.loss);
    }

    /// a token created inside the attempt holds no prior value: not an asset (skipped).
    function test_rule_g_tokenCreatedInAttemptSkipped() public {
        GObservation memory o = observeAttemptGeneral(new FreshTokenProbe(), DUMMY_SUBJECT);
        assertTrue(o.ok);
        assertEq(o.skipped, 1);
        assertFalse(o.loss);
    }

    /// an emitter that answers balanceOf for some parties but not others is unmeasurable -> ERROR.
    function test_rule_g_partlyUnreadableIsError() public {
        PartlyReadable tok = new PartlyReadable(RECIPIENT);
        ScriptProbe p = new ScriptProbe();
        tok.mint(address(p), 10);
        p.addStep(address(tok), 0, abi.encodeCall(PartlyReadable.transfer, (RECIPIENT, 1)));
        GObservation memory o = observeAttemptGeneral(p, DUMMY_SUBJECT);
        assertFalse(o.ok, "partly unreadable balanceOf -> ERROR, never 0");
    }
}

/// @dev a Transfer-emitting token whose balanceOf reverts for one holder.
contract PartlyReadable {
    event Transfer(address indexed from, address indexed to, uint256 value);

    address public immutable hidden;
    mapping(address => uint256) internal bal;

    constructor(address hidden_) {
        hidden = hidden_;
    }

    function mint(address to, uint256 amount) external {
        bal[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        bal[msg.sender] -= amount;
        bal[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function balanceOf(address who) external view returns (uint256) {
        require(who != hidden, "hidden holder");
        return bal[who];
    }
}
