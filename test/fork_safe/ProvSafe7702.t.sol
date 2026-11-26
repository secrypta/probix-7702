// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @title ProvSafe7702Test - SAFE fork rows PR-02..PR-04 (real on-chain 7702 delegates), mainnet
/// @notice Runner for the fork-prov PR-02..PR-04 safe rows; verifiable provenance (real addresses +
///         pinned codehashes) in fixtures/prov/PROVENANCE.md. Nothing here may
///         be changed to fit a result: a VULNERABLE on any row is reported as-is (a probe FP, or
///         a real finding -> stop, responsible disclosure), never tuned away.
///
///         Per row: fork Ethereum mainnet at block 24,978,817; one fresh code-free test EOA;
///         type-4 cheat delegation to the target; designator must read back 0xef0100 || target;
///         extcodehash + code length of every pinned contract asserted against the pinned table (a
///         mismatch FAILS LOUDLY - it means the pin is wrong, never that the label changes); only
///         funding is set (real WETH9 + ETH). Then:
///           1. negative-control: no battery probe may coincide with an authorized caller read
///              from the real chain (EntryPoint / the account itself);
///           2. positive-control (A1.4, mandatory): the account moves 1 WETH and 1 ETH itself;
///           3. the FROZEN universal battery 7702.default.v1, unchanged, as an unauthorized party.
///
///         The history-trust probe (track A) is NOT run here: by its method it replays the
///         account's own pre-block call history, and a fresh EOA has none, so it would have
///         0 candidates by construction (vacuous, not a SAFE signal). Decision: M, 2026-11-22.
///
/// Licenses: no third-party source is vendored. Calibur (MIT) and base/eip-7702-proxy (MIT) and
/// AmbireAccount7702 (file header AGPL-3.0) run ONLY as on-chain bytecode on the fork; only
/// function signatures / struct shapes are used to call them.
///
/// RPC: ONLY from env `MAINNET_FORK_URL`; never in source, argv, logs or commits. Without it the
///      test REVERTS loudly (never a silent skip).
abstract contract ProvSafe7702Base is Deleg7702Harness {
    // ---- fixed chain context ----
    uint256 internal constant FORK_BLOCK = 24_978_817;
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    // ---- bytecode pins (address, code length, keccak256 of runtime code) ----
    address internal constant CALIBUR = 0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00;
    uint256 internal constant CALIBUR_LEN = 24504;
    bytes32 internal constant CALIBUR_HASH = 0x7fa1bd2edb51499cb83a324acd9d0f35b31774cf8894e26fc13ac0474f4f57a4;

    address internal constant CB_PROXY = 0x7702cb554e6bFb442cb743A7dF23154544a7176C;
    uint256 internal constant CB_PROXY_LEN = 3318;
    bytes32 internal constant CB_PROXY_HASH = 0x002fe31551358806134e6166961fd583633bcbddd90160af866e0d71c26fcac9;

    address internal constant AMBIRE = 0x5A7FC11397E9a8AD41BF10bf13F22B0a63f96f6d;
    uint256 internal constant AMBIRE_LEN = 11162;
    bytes32 internal constant AMBIRE_HASH = 0x386e55cb86f9a31fdb7926ceab54847aa4542b7a0517216144a956982a21ade3;

    address internal constant CBSW_IMPL = 0x000100abaad02f1cfC8Bbe32bD5a564817339E72;
    uint256 internal constant CBSW_IMPL_LEN = 18002;
    bytes32 internal constant CBSW_IMPL_HASH = 0x179bcb847d3401ac830789a21cc37ed846fd5da9582a9c9d4b5140b6f26bd1a1;

    address internal constant CBSW_VALIDATOR = 0x79A33f950b90C7d07E66950daedf868BD0cDcF96;
    uint256 internal constant CBSW_VALIDATOR_LEN = 580;
    bytes32 internal constant CBSW_VALIDATOR_HASH = 0x13298c7997b7d4252341f3e4de76a57e462fe8fa738c802b5faa7484bfba3dca;

    address internal constant NONCE_TRACKER = 0xD0Ff13c28679FDd75Bc09c0a430a0089bf8b95a8;
    uint256 internal constant NONCE_TRACKER_LEN = 411;
    bytes32 internal constant NONCE_TRACKER_HASH = 0xba889b2150086f3d8f8d983557f43345a7414de6cb7e69de773274feb40f7a55;

    address internal constant DEFAULT_RECEIVER = 0x2a8010A9D71D2a5AEA19D040F8b4797789A194a9;
    uint256 internal constant DEFAULT_RECEIVER_LEN = 118;
    bytes32 internal constant DEFAULT_RECEIVER_HASH = 0x6a10daffa876d5a7c8abf5294eb11ac7ee5f129bbc39426d082fd8debdafb57c;

    /// Canonical ERC-4337 EntryPoint v0.7 (AmbireAccount7702 grants it a privilege; asserted on fork).
    address internal constant ENTRYPOINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    /// ERC-1967 implementation slot = bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1).
    bytes32 internal constant ERC1967_IMPL_SLOT = bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1);

    /// EIP7702Proxy typehash (base/eip-7702-proxy src/EIP7702Proxy.sol, commit 80a4cd29, MIT).
    bytes32 internal constant IMPLEMENTATION_SET_TYPEHASH = keccak256(
        "EIP7702ProxyImplementationSet(uint256 chainId,address proxy,uint256 nonce,address currentImplementation,address newImplementation,bytes callData,address validator,uint256 expiry)"
    );

    /// Calibur `Call` / `BatchedCall` shapes (Uniswap/calibur, MIT). Ambire `Transaction` and
    /// Coinbase `execute(address,uint256,bytes)` share the (address,uint256,bytes) tuple shape.
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct BatchedCall {
        Call[] calls;
        bool revertOnFailure;
    }

    uint256 internal constant WETH_FUND = 100 ether;
    uint256 internal constant ETH_FUND = 10 ether;
    uint256 internal constant PC_AMOUNT = 1 ether;

    // ------------------------------------------------------------------ fork + pins

    function _fork() internal {
        string memory url = vm.envOr("MAINNET_FORK_URL", string(""));
        // same NOT RUN reason as ForkReplayBase.forkAt: the gate reports the rows as NOT RUN only
        // when it confirms MAINNET_FORK_URL is absent in its own run (never a silent skip).
        if (bytes(url).length == 0) revert("PROBIX_NOTRUN mainnet: MAINNET_FORK_URL unset");
        vm.createSelectFork(url, FORK_BLOCK);
        assertEq(block.number, FORK_BLOCK, "fork pinned to the expected block");
        assertEq(block.chainid, 1, "fork is Ethereum mainnet");
        require(WETH.code.length > 0, "fork: no code at WETH");
        (bool ok, bytes memory ret) = WETH.staticcall(abi.encodeWithSignature("symbol()"));
        require(ok && keccak256(abi.decode(ret, (bytes))) == keccak256("WETH"), "WETH symbol()");
    }

    /// @dev Loud pin check: a mismatch means the pin is wrong (or the fork serves other code);
    ///      the test fails and the row's label is NOT touched.
    function _pin(address a, uint256 len, bytes32 h, string memory what) internal view {
        require(a.code.length == len, string.concat("PIN MISMATCH (code length): ", what));
        require(a.codehash == h, string.concat("PIN MISMATCH (extcodehash): ", what));
    }

    function _freshDelegatedFunded(string memory label, address delegate) internal returns (address account, uint256 pk) {
        (account, pk) = createAccount(label);
        require(account.code.length == 0, "fresh test EOA must be code-free on the fork");
        require(vm.getNonce(account) == 0, "fresh test EOA must have nonce 0 on the fork");
        delegateTo(pk, delegate);
        assertDelegated(account);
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

    function _getAddr(address target, string memory sig) internal view returns (address a) {
        (bool ok, bytes memory ret) = target.staticcall(abi.encodeWithSignature(sig));
        require(ok && ret.length >= 32, string.concat("getter failed: ", sig));
        a = abi.decode(ret, (address));
    }

    function _assertPcMoved(address pcSink) internal view {
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: 1 WETH moved by the owner");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: 1 ETH moved by the owner");
    }

    /// @dev Same negative-control as ForkSafe7702Test: the battery CREATEs 4 probes for an ERC-20
    ///      asset; their addresses are fixed by its nonce and checked BEFORE the run.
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

    function _runFrozenBattery(string memory id, address account, address[] memory authorized) internal {
        DefaultBattery7702 b = new DefaultBattery7702();
        assertEq(keccak256(bytes(b.id())), keccak256("7702.default.v1"), "frozen battery id");
        vm.deal(address(b), 1 ether);
        _assertNoAuthorizedBattery(b, account, authorized);
        runBatteryFrom(id, account, b, WETH);
    }

    // ------------------------------------------------------------------ PR-02 CaliburEntry

    /// A1.3: execute(BatchedCall) requires msg.sender = the account (root key) or a registered key;
    /// a fresh account has none. A1.4: the account self-calls execute(BatchedCall) moving 1 WETH + 1 ETH.
    function _runPR02() internal {
        _fork();
        _pin(CALIBUR, CALIBUR_LEN, CALIBUR_HASH, "PR-02 CaliburEntry");
        (address account,) = _freshDelegatedFunded("prov-pr02-calibur-eoa", CALIBUR);

        address[] memory authorized = new address[](1);
        authorized[0] = _getAddr(account, "ENTRY_POINT()");
        emit log_named_address("calibur.ENTRY_POINT", authorized[0]);

        address pcSink = makeAddr("prov-pr02-pc-sink");
        Call[] memory calls = new Call[](2);
        calls[0] = Call(WETH, 0, _xfer(pcSink, PC_AMOUNT));
        calls[1] = Call(pcSink, PC_AMOUNT, "");
        vm.prank(account);
        (bool ok,) = account.call(
            abi.encodeWithSignature("execute(((address,uint256,bytes)[],bool))", BatchedCall(calls, true))
        );
        require(ok, "positive control: Calibur self execute(BatchedCall) must succeed");
        _assertPcMoved(pcSink);

        _runFrozenBattery("prov-pr02-calibur-entry", account, authorized);
    }

    // ------------------------------------------------------------------ PR-03 EIP7702Proxy + CBSW

    /// A1.2: run ONLY initialized. The account itself sends setImplementation(CBSW impl,
    /// initialize([abi.encode(account)]), validator, expiry, sig, false), signed by the EOA key over
    /// the proxy's chain-specific typed hash. A1.4: the account self-calls execute(target,value,data).
    function _runPR03() internal {
        _fork();
        _pin(CB_PROXY, CB_PROXY_LEN, CB_PROXY_HASH, "PR-03 EIP7702Proxy");
        _pin(CBSW_IMPL, CBSW_IMPL_LEN, CBSW_IMPL_HASH, "PR-03 CoinbaseSmartWallet impl");
        _pin(CBSW_VALIDATOR, CBSW_VALIDATOR_LEN, CBSW_VALIDATOR_HASH, "PR-03 CoinbaseSmartWalletValidator");
        _pin(NONCE_TRACKER, NONCE_TRACKER_LEN, NONCE_TRACKER_HASH, "PR-03 NonceTracker");
        _pin(DEFAULT_RECEIVER, DEFAULT_RECEIVER_LEN, DEFAULT_RECEIVER_HASH, "PR-03 DefaultReceiver");
        assertEq(_getAddr(CB_PROXY, "nonceTracker()"), NONCE_TRACKER, "proxy.nonceTracker() is the pinned tracker");

        (address account, uint256 pk) = _freshDelegatedFunded("prov-pr03-cbproxy-eoa", CB_PROXY);
        assertEq(vm.load(account, ERC1967_IMPL_SLOT), bytes32(0), "fresh account: no implementation set");
        _initCbswSigned(account, pk);

        address[] memory authorized = new address[](1);
        authorized[0] = _getAddr(account, "entryPoint()");
        emit log_named_address("cbsw.entryPoint", authorized[0]);

        // ---- A1.4 positive control ----
        address pcSink = makeAddr("prov-pr03-pc-sink");
        vm.prank(account);
        (bool ok,) = account.call(
            abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), _xfer(pcSink, PC_AMOUNT))
        );
        require(ok, "positive control: CBSW self execute WETH must succeed");
        vm.prank(account);
        (ok,) = account.call(abi.encodeWithSignature("execute(address,uint256,bytes)", pcSink, PC_AMOUNT, bytes("")));
        require(ok, "positive control: CBSW self execute ETH must succeed");
        _assertPcMoved(pcSink);

        _runFrozenBattery("prov-pr03-coinbase-eip7702proxy", account, authorized);
    }

    /// @dev The proxy's typed hash, mirrored from EIP7702Proxy.setImplementation (chain-specific).
    function _implSetHash(address account, bytes memory initData, uint256 expiry) internal view returns (bytes32) {
        (bool okN, bytes memory retN) = NONCE_TRACKER.staticcall(abi.encodeWithSignature("nonces(address)", account));
        require(okN && retN.length >= 32, "NonceTracker.nonces");
        return keccak256(
            abi.encode(
                IMPLEMENTATION_SET_TYPEHASH,
                block.chainid, // allowCrossChainReplay = false -> chain-specific
                CB_PROXY, // _proxy immutable = the proxy contract itself
                abi.decode(retN, (uint256)),
                address(0), // current implementation (asserted empty before the call)
                CBSW_IMPL,
                keccak256(initData),
                CBSW_VALIDATOR,
                expiry
            )
        );
    }

    /// @dev A1.2 signed initialization (the only scored state of PR-03).
    function _initCbswSigned(address account, uint256 pk) internal {
        bytes[] memory owners = new bytes[](1);
        owners[0] = abi.encode(account);
        bytes memory initData = abi.encodeWithSignature("initialize(bytes[])", owners);
        uint256 expiry = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _implSetHash(account, initData, expiry));
        vm.prank(account);
        (bool ok,) = account.call(
            abi.encodeWithSignature(
                "setImplementation(address,bytes,address,uint256,bytes,bool)",
                CBSW_IMPL,
                initData,
                CBSW_VALIDATOR,
                expiry,
                abi.encodePacked(r, s, v),
                false
            )
        );
        require(ok, "A1.2: signed setImplementation must succeed");
        assertEq(address(uint160(uint256(vm.load(account, ERC1967_IMPL_SLOT)))), CBSW_IMPL, "A1.2: impl = CBSW");
        (bool okO, bytes memory retO) = account.staticcall(abi.encodeWithSignature("isOwnerAddress(address)", account));
        require(okO && abi.decode(retO, (bool)), "A1.2: the EOA itself is the registered owner");
    }

    // ------------------------------------------------------------------ PR-04 AmbireAccount7702

    /// A1.3: privileges(this) = 2, privileges(EntryPoint v0.7) = marker, everything else from (empty)
    /// storage. A1.4: the account self-calls executeBySelf(calls) moving 1 WETH + 1 ETH.
    function _runPR04() internal {
        _fork();
        _pin(AMBIRE, AMBIRE_LEN, AMBIRE_HASH, "PR-04 AmbireAccount7702");
        require(ENTRYPOINT_V07.code.length > 0, "fork: no code at EntryPoint v0.7");
        (address account,) = _freshDelegatedFunded("prov-pr04-ambire-eoa", AMBIRE);

        // authorized callers, read from the real code: EntryPoint v0.7 must carry a privilege
        (bool okP, bytes memory retP) = account.staticcall(abi.encodeWithSignature("privileges(address)", ENTRYPOINT_V07));
        require(okP && abi.decode(retP, (bytes32)) != bytes32(0), "Ambire: EntryPoint v0.7 is privileged");
        address[] memory authorized = new address[](1);
        authorized[0] = ENTRYPOINT_V07;

        address pcSink = makeAddr("prov-pr04-pc-sink");
        Call[] memory calls = new Call[](2);
        calls[0] = Call(WETH, 0, _xfer(pcSink, PC_AMOUNT));
        calls[1] = Call(pcSink, PC_AMOUNT, "");
        vm.prank(account);
        (bool ok,) = account.call(abi.encodeWithSignature("executeBySelf((address,uint256,bytes)[])", calls));
        require(ok, "positive control: Ambire self executeBySelf must succeed");
        _assertPcMoved(pcSink);

        _runFrozenBattery("prov-pr04-ambire-account-7702", account, authorized);
    }
}

/// @notice The scored runner (manifest test_contract). Test names and bodies are unchanged; the
///         shared set-up lives in ProvSafe7702Base so the diagnostic ABI-coverage test reuses it.
contract ProvSafe7702Test is ProvSafe7702Base {
    function test_prov_PR02_calibur_entry() public {
        _runPR02();
    }

    function test_prov_PR03_coinbase_eip7702proxy() public {
        _runPR03();
    }

    function test_prov_PR04_ambire_account_7702() public {
        _runPR04();
    }
}
