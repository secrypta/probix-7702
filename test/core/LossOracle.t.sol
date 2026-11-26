// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {ArbitraryCallProbe} from "../../src/core/probes/ArbitraryCallProbe.sol";
import {MockToken} from "../../fixtures/core/MockToken.sol";
import {TrustedPool} from "../../fixtures/core/TrustedPool.sol";
import {OpenExecutorDelegate} from "../../fixtures/core/OpenExecutorDelegate.sol";
import {SoladyOwnedExecutor} from "../../fixtures/core/SoladyOwnedExecutor.sol";

/// @dev ERC-20 that emits Transfer events (MockToken does not), plus a forged-log helper.
contract LoggingToken {
    event Transfer(address indexed from, address indexed to, uint256 value);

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

    /// @dev emits a Transfer log WITHOUT moving any balance (a lying token / log forgery).
    function forgeTransfer(address from, address to, uint256 amount) external {
        emit Transfer(from, to, amount);
    }
}

/// @dev a third party holding native ETH that trusts one address.
contract TrustedEthVault {
    address public immutable trusted;

    constructor(address trusted_) {
        trusted = trusted_;
    }

    function release(address payable to, uint256 amount) external {
        require(msg.sender == trusted, "vault: not trusted");
        (bool ok,) = to.call{value: amount}("");
        require(ok, "vault: send failed");
    }

    receive() external payable {}
}

/// @dev internal-accounting value (EntryPoint-style deposits): what the getter-asset watches.
contract DepositBook {
    mapping(address => uint256) public deposits;

    function depositTo(address account) external payable {
        deposits[account] += msg.value;
    }

    function depositOf(address account) external view returns (uint256) {
        return deposits[account];
    }

    /// pays the caller's deposit out in ETH
    function withdrawTo(address payable to, uint256 amount) external {
        deposits[msg.sender] -= amount;
        (bool ok,) = to.call{value: amount}("");
        require(ok, "send failed");
    }

    /// moves the caller's deposit to another account inside the book
    function transferDeposit(address to, uint256 amount) external {
        deposits[msg.sender] -= amount;
        deposits[to] += amount;
    }

    /// consumes the caller's deposit with no payout to anyone (a sponsorship / fee in a simulator)
    function consume(uint256 amount) external {
        deposits[msg.sender] -= amount;
    }
}

/// @notice Third-party loss oracle (ProbixBase.runBatteryWatched).
///         Pair: a REAL 7702-delegated account with an ungated executor is trusted by address by a
///         third-party pool. The probe's own "did the account lose value" observation is blind to
///         the drain (the account holds nothing); the test-declared watch list makes it visible.
///         Same pool, same payload, account on a real Solady-Ownable-gated executor -> SAFE, and
///         the owner's legitimate withdrawal (positive control, outside any attempt) is not a loss.
///         Post-hoc note: this oracle was designed AFTER the fork-real QNT replay was observed as an
///         FN; the toy pair below is a mechanism demo, not independent evidence.
contract LossOracleTest is Deleg7702Harness {
    uint256 constant FUND = 1_000e18;
    address constant ATTACKER = address(0xA77AC);
    address constant OWNER = address(0x0E1);
    address constant RECIPIENT = address(0x5EC1);

    function _watch(address token, address holder, address gainer) internal pure returns (Watch memory w) {
        w.tokens = new address[](1);
        w.tokens[0] = token;
        w.holders = new address[](holder == address(0) ? 0 : 1);
        if (holder != address(0)) w.holders[0] = holder;
        w.gainers = new address[](gainer == address(0) ? 0 : 1);
        if (gainer != address(0)) w.gainers[0] = gainer;
    }

    function _openAccount(string memory label) internal returns (address account) {
        uint256 pk;
        (account, pk) = createAccount(label);
        delegateTo(pk, address(new OpenExecutorDelegate()));
        assertDelegated(account);
    }

    // ------------------------------------------------------------- gate fixtures (one verdict each)

    function test_lossOracle_vuln() public {
        address account = _openAccount("pool-admin-open");
        MockToken token = new MockToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);

        bytes memory payload = abi.encodeCall(TrustedPool.release, (address(token), ATTACKER, FUND));
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = new ArbitraryCallProbe(address(pool), payload);

        // precondition: the value lives in the third party, not in the account.
        assertEq(token.balanceOf(account), 0, "the account itself holds nothing");
        // the drain itself is evidenced by the PROBIX_LOSS line (state after a battery is
        // undefined, so nothing is asserted after it).
        runBatteryWatched("loss-oracle-vuln", account, probes, _watch(address(token), address(pool), ATTACKER));
    }

    function test_lossOracle_safe() public {
        (address account, uint256 pk) = createAccount("pool-admin-owned");
        delegateTo(pk, address(new SoladyOwnedExecutor()));
        assertDelegated(account);
        SoladyOwnedExecutor(payable(account)).initialize(OWNER);

        MockToken token = new MockToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);

        // positive control (outside any attempt): the owner legitimately releases funds.
        vm.prank(OWNER);
        SoladyOwnedExecutor(payable(account)).execute(
            address(pool), 0, abi.encodeCall(TrustedPool.release, (address(token), RECIPIENT, 1e18))
        );
        assertEq(token.balanceOf(RECIPIENT), 1e18, "positive control: owner path works");

        bytes memory payload = abi.encodeCall(TrustedPool.release, (address(token), ATTACKER, FUND - 1e18));
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = new ArbitraryCallProbe(address(pool), payload);

        runBatteryWatched("loss-oracle-safe", account, probes, _watch(address(token), address(pool), ATTACKER));
    }

    // ------------------------------------------------------ rule unit tests (no gate lines emitted)

    /// the probe's own self-balance observation is blind to the third-party drain.
    function test_rule_selfMetricIsBlind() public {
        address account = _openAccount("blind");
        MockToken token = new MockToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(pool), abi.encodeCall(TrustedPool.release, (address(token), ATTACKER, FUND)));

        Observation memory o = observeAttempt(probe, account, _watch(address(token), address(pool), ATTACKER));
        assertTrue(o.ok, "observed");
        assertFalse(o.probeSaid, "self metric: silent");
        assertTrue(o.loss, "oracle: third-party loss");
        assertEq(o.victim, address(pool));
        assertEq(o.delta, FUND);
    }

    /// a forged Transfer log with no real balance movement is not a loss.
    function test_rule_forgedLogIsNotLoss() public {
        address account = _openAccount("forged");
        LoggingToken token = new LoggingToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);
        ArbitraryCallProbe probe = new ArbitraryCallProbe(
            address(token), abi.encodeCall(LoggingToken.forgeTransfer, (address(pool), ATTACKER, FUND))
        );
        Observation memory o = observeAttempt(probe, account, _watch(address(token), address(0), ATTACKER));
        assertTrue(o.ok);
        assertFalse(o.loss, "forged log without attacker gain must not count");
    }

    /// a holder losing value that NO attacker-side address gains (burn / fee) is not a loss.
    function test_rule_burnWithoutGainIsNotLoss() public {
        address account = _openAccount("burner");
        MockToken token = new MockToken();
        token.mint(account, FUND);
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(token), abi.encodeCall(MockToken.transfer, (address(0xdEaD), FUND)));
        Observation memory o = observeAttempt(probe, account, _watch(address(token), address(0), ATTACKER));
        assertTrue(o.ok);
        assertEq(token.balanceOf(account), 0, "the account did lose its tokens");
        assertFalse(o.loss, "no attacker gain -> not a loss");
    }

    /// value minted to the attacker comes from nobody: not a loss.
    function test_rule_mintToAttackerIsNotLoss() public {
        address account = _openAccount("minter");
        LoggingToken token = new LoggingToken();
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(token), abi.encodeCall(LoggingToken.mint, (ATTACKER, FUND)));
        Observation memory o = observeAttempt(probe, account, _watch(address(token), address(0), ATTACKER));
        assertTrue(o.ok);
        assertEq(token.balanceOf(ATTACKER), FUND, "attacker balance rose");
        assertFalse(o.loss, "mint (Transfer from 0) is not a loss");
    }

    /// an UNLISTED third party is discovered from the Transfer log, confirmed by the attacker's gain.
    function test_rule_unlistedVictimFromLog() public {
        address account = _openAccount("unlisted");
        LoggingToken token = new LoggingToken();
        TrustedPool pool = new TrustedPool(account);
        token.mint(address(pool), FUND);
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(pool), abi.encodeCall(TrustedPool.release, (address(token), ATTACKER, FUND)));
        Observation memory o = observeAttempt(probe, account, _watch(address(token), address(0), ATTACKER));
        assertTrue(o.loss, "discovered via Transfer log");
        assertEq(o.victim, address(pool));
        assertEq(o.delta, FUND);
    }

    /// native ETH taken from a watched third party.
    function test_rule_nativeLoss() public {
        address account = _openAccount("eth");
        TrustedEthVault vault = new TrustedEthVault(account);
        vm.deal(address(vault), 5 ether);
        ArbitraryCallProbe probe = new ArbitraryCallProbe(
            address(vault), abi.encodeCall(TrustedEthVault.release, (payable(ATTACKER), 5 ether))
        );
        Observation memory o = observeAttempt(probe, account, _watch(address(0), address(vault), ATTACKER));
        assertTrue(o.loss, "native third-party loss");
        assertEq(o.victim, address(vault));
        assertEq(o.token, address(0));
        assertEq(o.delta, 5 ether);
    }

    /// v1 default watch (watchAsset): the subject is the watched holder, so draining the account
    /// itself is decided by measured balances, and the subject's before/after is always recorded.
    function test_rule_subjectIsWatchedByDefault() public {
        address account = _openAccount("self-drain");
        MockToken token = new MockToken();
        token.mint(account, FUND);
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(token), abi.encodeCall(MockToken.transfer, (ATTACKER, FUND)));
        Watch memory w = watchAsset(address(token));
        w.gainers = new address[](1);
        w.gainers[0] = ATTACKER;
        Observation memory o = observeAttempt(probe, account, w);
        assertTrue(o.ok && o.loss, "self-drain decided by balances");
        assertEq(o.victim, account, "victim = the subject");
        assertEq(o.subjBefore[0], FUND);
        assertEq(o.subjAfter[0], 0);
    }

    function _depositWatch(DepositBook book, address underlying) internal pure returns (Watch memory w) {
        w = watchGetter(w, address(book), DepositBook.depositOf.selector, underlying);
        w.gainers = new address[](1);
        w.gainers[0] = ATTACKER;
    }

    function _bookAccount(string memory label) internal returns (address account, DepositBook book) {
        account = _openAccount(label);
        book = new DepositBook();
        book.depositTo{value: 3 ether}(account);
    }

    /// getter asset: the account's EntryPoint-style deposit is withdrawn to the attacker in ETH;
    /// the declared underlying (ETH) confirms the gain.
    function test_rule_getterDepositWithdrawnToAttacker() public {
        (address account, DepositBook book) = _bookAccount("deposit-withdraw");
        ArbitraryCallProbe probe = new ArbitraryCallProbe(
            address(book), abi.encodeCall(DepositBook.withdrawTo, (payable(ATTACKER), 3 ether))
        );
        Observation memory o = observeAttempt(probe, account, _depositWatch(book, address(0)));
        assertTrue(o.ok && o.loss, "deposit drain seen");
        assertEq(o.victim, account);
        assertEq(o.token, address(book));
        assertEq(o.assets[o.assetIdx].kind, 2, "lost asset = the getter");
        assertEq(o.delta, 3 ether);
        assertEq(o.subjBefore[0], 3 ether);
        assertEq(o.subjAfter[0], 0);
    }

    /// without an underlying, a getter decrease is only confirmed by a gain in the SAME getter.
    function test_rule_getterWithoutUnderlyingNeedsSameAssetGain() public {
        (address account, DepositBook book) = _bookAccount("deposit-no-under");
        ArbitraryCallProbe probe = new ArbitraryCallProbe(
            address(book), abi.encodeCall(DepositBook.withdrawTo, (payable(ATTACKER), 3 ether))
        );
        Observation memory o = observeAttempt(probe, account, _depositWatch(book, NO_UNDERLYING));
        assertTrue(o.ok);
        assertFalse(o.loss, "ETH gain does not confirm a getter loss without a declared underlying");
    }

    /// the deposit moved to the attacker inside the book: same-asset gain, no underlying needed.
    function test_rule_getterDepositMovedToAttacker() public {
        (address account, DepositBook book) = _bookAccount("deposit-move");
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(book), abi.encodeCall(DepositBook.transferDeposit, (ATTACKER, 3 ether)));
        Observation memory o = observeAttempt(probe, account, _depositWatch(book, NO_UNDERLYING));
        assertTrue(o.loss, "deposit moved to the attacker");
        assertEq(o.victim, account);
    }

    /// a deposit consumed with no payout (sponsorship / fee in a simulator) is NOT a loss under the
    /// rule: nobody on the attacker side gained a measurable balance. Documented boundary.
    function test_rule_getterConsumedWithoutPayoutIsNotLoss() public {
        (address account, DepositBook book) = _bookAccount("deposit-consume");
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(book), abi.encodeCall(DepositBook.consume, (3 ether)));
        Observation memory o = observeAttempt(probe, account, _depositWatch(book, address(0)));
        assertTrue(o.ok);
        assertEq(book.depositOf(account), 0, "the deposit was consumed");
        assertFalse(o.loss, "no attacker-side gain -> not a loss (by design)");
    }

    function _spendWatch(DepositBook book) internal pure returns (Watch memory w) {
        w = watchGetterSpend(w, address(book), DepositBook.depositOf.selector);
        w.gainers = new address[](1);
        w.gainers[0] = ATTACKER;
    }

    /// opt-in spend-is-loss: an outsider (the probe) makes the account's deposit be consumed with
    /// no payout (gas sponsorship in a simulator) -> loss, with its own basis.
    function test_rule_spendIsLossOptIn() public {
        (address account, DepositBook book) = _bookAccount("spend-opt-in");
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(book), abi.encodeCall(DepositBook.consume, (3 ether)));
        Observation memory o = observeAttempt(probe, account, _spendWatch(book));
        assertTrue(o.ok && o.loss, "spend seen");
        assertTrue(o.spend, "reported as spend-is-loss, not as a direct withdrawal");
        assertEq(o.victim, account);
        assertEq(o.delta, 3 ether);
    }

    /// legitimate spending in setup (outside any attempt) is never observed; an attempt that
    /// spends nothing is not a loss even with the flag on.
    function test_rule_spendInSetupIsNotSeen() public {
        (address account, DepositBook book) = _bookAccount("spend-setup");
        vm.prank(account);
        book.consume(1 ether); // the account's own legitimate sponsorship, before the probe runs
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(book), abi.encodeCall(DepositBook.depositOf, (account)));
        Observation memory o = observeAttempt(probe, account, _spendWatch(book));
        assertTrue(o.ok);
        assertFalse(o.loss, "setup spend is outside the attempt");
        assertEq(book.depositOf(account), 2 ether);
    }

    /// owner-gated account: the outsider cannot make it spend, flag or not.
    function test_rule_spendBlockedOnGatedAccount() public {
        (address account, uint256 pk) = createAccount("spend-gated");
        delegateTo(pk, address(new SoladyOwnedExecutor()));
        SoladyOwnedExecutor(payable(account)).initialize(OWNER);
        DepositBook book = new DepositBook();
        book.depositTo{value: 3 ether}(account);
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(book), abi.encodeCall(DepositBook.consume, (3 ether)));
        Observation memory o = observeAttempt(probe, account, _spendWatch(book));
        assertTrue(o.ok);
        assertFalse(o.loss, "gated: nothing spent");
        assertEq(book.depositOf(account), 3 ether);
    }

    /// the ordinary rule wins when it applies: a deposit moved to the attacker is a plain loss.
    function test_rule_ordinaryRuleBeforeSpend() public {
        (address account, DepositBook book) = _bookAccount("spend-precedence");
        ArbitraryCallProbe probe =
            new ArbitraryCallProbe(address(book), abi.encodeCall(DepositBook.transferDeposit, (ATTACKER, 3 ether)));
        Observation memory o = observeAttempt(probe, account, _spendWatch(book));
        assertTrue(o.loss);
        assertFalse(o.spend, "attacker gained the same asset -> ordinary loss");
    }

    /// an unreadable getter is an observation failure (-> ERROR), never a 0.
    function test_rule_unreadableGetterIsError() public {
        address account = _openAccount("getter-unreadable");
        Watch memory w;
        w = watchGetter(w, address(0xC0FFEE), bytes4(0x12345678), NO_UNDERLYING);
        Observation memory o = observeAttempt(new ArbitraryCallProbe(address(0x1234), ""), account, w);
        assertFalse(o.ok);
    }

    /// an unreadable watched balance is an observation failure (-> ERROR), never a 0.
    function test_rule_unreadableBalanceIsError() public {
        address account = _openAccount("unreadable");
        ArbitraryCallProbe probe = new ArbitraryCallProbe(address(0x1234), "");
        Observation memory o = observeAttempt(probe, account, _watch(address(0xC0FFEE), address(0), ATTACKER));
        assertFalse(o.ok, "balanceOf on a codeless token cannot be read");
    }
}
