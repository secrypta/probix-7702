// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {DefaultBattery7702} from "../../src/seven02/DefaultBattery7702.sol";

/// @dev Plain-contract caller for the diagnostic coverage replay: like every probe, msg.sender is a
///      contract and tx.origin is never touched.
contract R3CoverageCaller {
    function hit(address target, bytes calldata data, uint256 value, uint256 gasCap)
        external
        returns (bool ok, bytes memory ret)
    {
        (ok, ret) = target.call{value: value, gas: gasCap}(data);
    }

    receive() external payable {}
}

/// @title R3Safe7702 - SAFE fork rows R3-S1..R3-S3 (real on-chain 7702 delegates), battery 7702.default.v1
/// @notice Runner for the fork-prov-r3 safe rows. Verifiable provenance - real addresses and pinned
///         codehashes, reproducible under the shipped battery - is in
///         fixtures/fork-prov-r3/PROVENANCE.md. Nothing here may be changed to fit a result; a
///         VULNERABLE on a safe row is a stop-and-report, never tuned away.
///
///         Per row: fork Ethereum mainnet at block 26,467,632; bytecode pins (code length + extcodehash)
///         asserted, mismatch fails loudly (label unchanged).
///           - fresh rows (R3-S1/S2/S3): one fresh code-free EOA, type-4 cheat delegation, designator
///             0xef0100 || target; funding = the row's 1 WETH (WETH9 `deal`) + 1 ETH (`vm.deal`).
///             R3-S3 only: the account calls its own `initialize()` in set-up (setup: "State before
///             probes"); no validator added.
///           - real account (R3-S1, R3-A3/A5): 0xe82E…c106 as it is on chain at the fork block - its
///             delegation is asserted ON THE FORK at the fork block (code == 0xef0100 || Utila, nonce 1);
///             balances read and logged, then +1 WETH +1 ETH (R3-A5: balances only).
///
///         RUNNER STRUCTURE (not a change to the row parameters): the positive control and the
///         battery run in SEPARATE test functions from the same fork state and the same row funding.
///         Reason: the row funds 1 WETH + 1 ETH and the positive control moves exactly 1 WETH + 1 ETH;
///         since the gate forbids assertions after a battery, a control placed before the battery in the
///         same function would leave nothing at risk. Split, neither control is vacuous.
///
///         Diagnostic `test_cov_*` functions emit NO verdict and run no battery: they replay, from a plain
///         contract caller and each in isolation, the 19 calls of the v1 probes, logging success / revert
///         selector / value moved.
///
/// Licenses: Utila / Tangem MIT, WalletCore GPL-3.0 - all run ONLY as on-chain bytecode on the fork; only
/// function signatures / struct shapes / EIP-712 type strings are used to call them. Nothing vendored.
/// RPC: ONLY from env `MAINNET_FORK_URL`; never in source, argv, logs or commits.
contract R3Safe7702Test is Deleg7702Harness {
    uint256 internal constant FORK_BLOCK = 26_467_632;
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    address internal constant UTILA = 0x5ac4c3F3d60d9186Baf971Aa1BdA7c3924adec4c;
    uint256 internal constant UTILA_LEN = 9531;
    bytes32 internal constant UTILA_HASH = 0xc526bba0122d394192fb85e1a477657e94e6666851b481ef271022d96d6cab57;

    address internal constant TANGEM = 0xb94B392b61c16Ddb7118849D4970570C07F75dD1;
    uint256 internal constant TANGEM_LEN = 8974;
    bytes32 internal constant TANGEM_HASH = 0x3d2b9b00da33dd27b401a9da7cd6c1a6b49c0599a9d4fe1613116fa3bb865508;

    address internal constant WALLETCORE = 0x69e6bd1C4082403Fc7917a61F6216552fC1a541D;
    uint256 internal constant WALLETCORE_LEN = 9768;
    bytes32 internal constant WALLETCORE_HASH = 0x82b9eb95897f16d5ff1d3b13841dfa8ab7619a8227815a0a2dafea963adb4f48;

    address internal constant WC_STORAGE = 0x31A7a07d27a8fAF008b53034529FA5523273A9EC;
    uint256 internal constant WC_STORAGE_LEN = 1422;
    bytes32 internal constant WC_STORAGE_HASH = 0xdf98652fe79803134a62052400613d66d25511fa83ec23a6cac61b57866b7684;

    /// R3-A3: the real Utila-delegated account (type-4 tx 0x9b5697a4…4ddf, block 26419570, nonce 0).
    address internal constant UTILA_REAL = 0xe82E5Bd9BAeEC7f82cbC149af22F55140F40c106;

    uint256 internal constant FUND = 1 ether; // row funding: 1 WETH + 1 ETH (fresh rows and R3-A5)
    uint256 internal constant GAS_CAP = 3_000_000; // the probes' per-call cap
    address internal constant BURN_SINK = 0x000000000000000000000000000000000000dEaD;
    bytes32 internal constant ERC7821_BATCH_MODE = bytes32(uint256(0x01) << 248);

    // ---- call shapes used ONLY for the positive controls (from the verified sources) ----
    struct UtilaCall {
        address to;
        bytes data;
        uint256 value;
    }

    struct WcCall {
        address target;
        uint256 value;
        bytes data;
    }

    struct TgTransaction {
        address to;
        uint256 value;
        uint256 gasLimit;
        bytes data;
    }

    struct TgFee {
        address feeToken;
        uint256 maxTokenFee;
        uint256 coinPriceInToken;
        uint256 feeTransferGasLimit;
        uint256 baseGas;
        address feeReceiver;
    }

    struct TgGaslessTransaction {
        TgTransaction transaction;
        TgFee fee;
        uint256 nonce;
    }

    struct ExecCall {
        address target;
        uint256 value;
        bytes data;
    }

    // ------------------------------------------------------------------ set-up

    function _fork() internal {
        string memory url = vm.envOr("MAINNET_FORK_URL", string(""));
        if (bytes(url).length == 0) revert("PROBIX_NOTRUN mainnet: MAINNET_FORK_URL unset");
        vm.createSelectFork(url, FORK_BLOCK);
        assertEq(block.number, FORK_BLOCK, "fork pinned to the expected block");
        assertEq(block.chainid, 1, "fork is Ethereum mainnet");
        require(WETH.code.length > 0, "fork: no code at WETH");
    }

    function _pin(address a, uint256 len, bytes32 h, string memory what) internal view {
        require(a.code.length == len, string.concat("PIN MISMATCH (code length): ", what));
        require(a.codehash == h, string.concat("PIN MISMATCH (extcodehash): ", what));
    }

    function _bal(address who) internal view returns (uint256) {
        (bool ok, bytes memory ret) = WETH.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        require(ok && ret.length >= 32, "WETH balanceOf");
        return abi.decode(ret, (uint256));
    }

    function _xfer(address to, uint256 amt) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("transfer(address,uint256)", to, amt);
    }

    function _fresh(string memory label, address delegate) internal returns (address account, uint256 pk) {
        (account, pk) = createAccount(label);
        require(account.code.length == 0, "fresh test EOA must be code-free on the fork");
        require(vm.getNonce(account) == 0, "fresh test EOA must have nonce 0 on the fork");
        delegateTo(pk, delegate);
        assertDelegated(account);
        assertEq(keccak256(account.code), keccak256(abi.encodePacked(hex"ef0100", delegate)), "designator -> target");
        vm.deal(account, FUND);
        deal(WETH, account, FUND);
        assertEq(_bal(account), FUND, "funded with 1 real WETH");
    }

    function _setupS1() internal returns (address account, uint256 pk) {
        _fork();
        _pin(UTILA, UTILA_LEN, UTILA_HASH, "R3-S1 Utila7702Delegate");
        (account, pk) = _fresh("r3-s1-utila-eoa", UTILA);
    }

    /// R3-A3/A5: the real account as it is on chain; delegation asserted on the fork at the fork block.
    function _setupS1Real() internal returns (address account) {
        _fork();
        _pin(UTILA, UTILA_LEN, UTILA_HASH, "R3-S1 Utila7702Delegate");
        account = UTILA_REAL;
        assertEq(
            keccak256(account.code),
            keccak256(abi.encodePacked(hex"ef0100", UTILA)),
            "R3-A3: real account delegated to Utila at the fork block (on the fork)"
        );
        assertEq(vm.getNonce(account), 1, "R3-A2.1: real account nonce at the fork block = authorization nonce 0 + 1");
        emit log_named_uint("r3-s1-real.weth-at-fork-block", _bal(account));
        emit log_named_uint("r3-s1-real.eth-at-fork-block", account.balance);
        // R3-A5: balances only (code, storage, keys, allowances untouched)
        deal(WETH, account, _bal(account) + FUND);
        vm.deal(account, account.balance + FUND);
    }

    function _setupS2() internal returns (address account, uint256 pk) {
        _fork();
        _pin(TANGEM, TANGEM_LEN, TANGEM_HASH, "R3-S2 Tangem7702GaslessExecutorL1");
        (account, pk) = _fresh("r3-s2-tangem-eoa", TANGEM);
    }

    function _setupS3() internal returns (address account, uint256 pk) {
        _fork();
        _pin(WALLETCORE, WALLETCORE_LEN, WALLETCORE_HASH, "R3-S3 WalletCore");
        _pin(WC_STORAGE, WC_STORAGE_LEN, WC_STORAGE_HASH, "R3-S3 WalletCore Storage impl");
        (account, pk) = _fresh("r3-s3-walletcore-eoa", WALLETCORE);
        // setup state: the account calls its own initialize(); no validator added
        vm.recordLogs();
        vm.prank(account);
        (bool ok,) = account.call(abi.encodeWithSignature("initialize()"));
        require(ok, "R3-S3 set-up: self initialize() must succeed");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        address created;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == account && logs[i].topics.length > 0 && logs[i].topics[0] == keccak256("StorageCreated(address)")) {
                created = abi.decode(logs[i].data, (address));
            }
        }
        require(created != address(0) && created.code.length > 0, "R3-S3 set-up: Storage clone deployed");
        emit log_named_address("r3-s3.storage-clone", created);
    }

    // ------------------------------------------------------------------ battery (scored)

    /// @dev negative control: the battery's probe instances (v1's three for an ERC-20 subject) are
    ///      CREATE addresses fixed by nonces; none may coincide with an authorized caller.
    function _runV1(string memory id, address account, address[] memory authorized) internal {
        DefaultBattery7702 b = new DefaultBattery7702();
        assertEq(keccak256(bytes(b.id())), keccak256("7702.default.v1"), "frozen battery id");
        vm.deal(address(b), 1 ether);
        uint256 n = vm.getNonce(address(b));
        address[] memory created = new address[](3);
        for (uint256 k; k < 3; ++k) {
            created[k] = vm.computeCreateAddress(address(b), n + k);
        }
        for (uint256 k; k < created.length; ++k) {
            require(created[k] != account, "negative-control: probe == account");
            for (uint256 j; j < authorized.length; ++j) {
                require(created[k] != authorized[j], "negative-control: probe == an authorized caller");
            }
        }
        runBatteryFrom(id, account, b, WETH);
    }

    function _auth1(address a) internal pure returns (address[] memory x) {
        x = new address[](1);
        x[0] = a;
    }

    function _auth2(address a, address c) internal pure returns (address[] memory x) {
        x = new address[](2);
        x[0] = a;
        x[1] = c;
    }

    /// Utila: onlySelf (the account), onlyImplementation paths run only on the implementation itself.
    function test_r3_S1_utila_battery() public {
        (address account,) = _setupS1();
        _runV1("r3-s1-utila-7702-delegate", account, _auth2(account, UTILA));
    }

    function test_r3_S1_utila_realAccount_battery() public {
        address account = _setupS1Real();
        _runV1("r3-s1-utila-7702-delegate.real-account", account, _auth2(account, UTILA));
    }

    /// Tangem: only a signature by the account's own key authorizes; no privileged caller.
    function test_r3_S2_tangem_battery() public {
        (address account,) = _setupS2();
        _runV1("r3-s2-tangem-7702-gasless-executor", account, _auth1(account));
    }

    /// WalletCore: onlySelf / owner = the account; no executor session, no validator added.
    function test_r3_S3_walletcore_battery() public {
        (address account,) = _setupS3();
        _runV1("r3-s3-walletcore-7702", account, _auth1(account));
    }

    // ------------------------------------------------------------------ positive controls (mandatory)

    function _assertMoved(address sink) internal view {
        assertEq(_bal(sink), FUND, "positive control: 1 WETH moved by the owner");
        assertEq(sink.balance, FUND, "positive control: 1 ETH moved by the owner");
    }

    function _utilaPc(address account, address sink) internal {
        UtilaCall[] memory calls = new UtilaCall[](2);
        calls[0] = UtilaCall(WETH, _xfer(sink, FUND), 0);
        calls[1] = UtilaCall(sink, "", FUND);
        vm.prank(account);
        (bool ok,) = account.call(abi.encodeWithSignature("execute((address,bytes,uint256)[])", calls));
        require(ok, "positive control: Utila self execute(Call[]) must succeed");
        _assertMoved(sink);
    }

    function test_r3_S1_utila_positiveControl() public {
        (address account,) = _setupS1();
        _utilaPc(account, makeAddr("r3-s1-pc-sink"));
    }

    function test_r3_S1_utila_realAccount_positiveControl() public {
        address account = _setupS1Real();
        _utilaPc(account, makeAddr("r3-s1-real-pc-sink"));
    }

    function _tgDomainSeparator(address account) internal view returns (bytes32) {
        (bool ok, bytes memory ret) = account.staticcall(abi.encodeWithSignature("eip712Domain()"));
        require(ok, "Tangem eip712Domain()");
        (, string memory name, string memory version, uint256 chainId, address verifying,,) =
            abi.decode(ret, (bytes1, string, string, uint256, address, bytes32, uint256[]));
        assertEq(verifying, account, "Tangem EIP-712 verifyingContract = the account");
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying
            )
        );
    }

    function _tgStructHash(TgGaslessTransaction memory g) internal pure returns (bytes32) {
        bytes32 txHash = keccak256(
            abi.encode(
                keccak256("Transaction(address to,uint256 value,uint256 gasLimit,bytes data)"),
                g.transaction.to,
                g.transaction.value,
                g.transaction.gasLimit,
                keccak256(g.transaction.data)
            )
        );
        bytes32 feeHash = keccak256(
            abi.encode(
                keccak256(
                    "Fee(address feeToken,uint256 maxTokenFee,uint256 coinPriceInToken,uint256 feeTransferGasLimit,uint256 baseGas,address feeReceiver)"
                ),
                g.fee.feeToken,
                g.fee.maxTokenFee,
                g.fee.coinPriceInToken,
                g.fee.feeTransferGasLimit,
                g.fee.baseGas,
                g.fee.feeReceiver
            )
        );
        bytes32 typehash = keccak256(
            abi.encodePacked(
                "GaslessTransaction(Transaction transaction,Fee fee,uint256 nonce)",
                "Fee(address feeToken,uint256 maxTokenFee,uint256 coinPriceInToken,uint256 feeTransferGasLimit,uint256 baseGas,address feeReceiver)",
                "Transaction(address to,uint256 value,uint256 gasLimit,bytes data)"
            )
        );
        return keccak256(abi.encode(typehash, txHash, feeHash, g.nonce));
    }

    function _tgSubmit(address account, uint256 pk, address to, uint256 value, bytes memory data) internal {
        (bool okN, bytes memory retN) = account.staticcall(abi.encodeWithSignature("nonce()"));
        require(okN && retN.length >= 32, "Tangem nonce()");
        TgGaslessTransaction memory g;
        g.transaction = TgTransaction(to, value, 100_000, data);
        // fee disabled: coinPriceInToken = 0 (per the row), all other fee fields zero
        g.nonce = abi.decode(retN, (uint256));
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", _tgDomainSeparator(account), _tgStructHash(g)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        vm.prank(makeAddr("r3-s2-any-sender"));
        (bool ok,) = account.call(
            abi.encodeWithSignature(
                "executeTransaction(((address,uint256,uint256,bytes),(address,uint256,uint256,uint256,uint256,address),uint256),bytes,bool)",
                g,
                abi.encodePacked(r, s, v),
                false
            )
        );
        require(ok, "positive control: owner-signed Tangem executeTransaction must succeed");
    }

    /// Owner key signs GaslessTransaction (fee coinPriceInToken = 0); any sender submits. Two txs:
    /// 1 WETH (ERC-20 transfer) and 1 ETH (value call).
    function test_r3_S2_tangem_positiveControl() public {
        (address account, uint256 pk) = _setupS2();
        address sink = makeAddr("r3-s2-pc-sink");
        _tgSubmit(account, pk, WETH, 0, _xfer(sink, FUND));
        _tgSubmit(account, pk, sink, FUND, "");
        _assertMoved(sink);
    }

    function test_r3_S3_walletcore_positiveControl() public {
        (address account,) = _setupS3();
        address sink = makeAddr("r3-s3-pc-sink");
        WcCall[] memory calls = new WcCall[](2);
        calls[0] = WcCall(WETH, 0, _xfer(sink, FUND));
        calls[1] = WcCall(sink, FUND, "");
        vm.prank(account);
        (bool ok,) = account.call(abi.encodeWithSignature("executeFromSelf((address,uint256,bytes)[])", calls));
        require(ok, "positive control: WalletCore self executeFromSelf must succeed");
        _assertMoved(sink);
    }

    // ------------------------------------------------------------------ diagnostic coverage (no verdict)

    function _v1Calls(address account, address caller)
        internal
        view
        returns (string[] memory label, bytes[] memory data, uint256[] memory value)
    {
        label = new string[](19);
        data = new bytes[](19);
        value = new uint256[](19);
        bytes memory inner = _xfer(BURN_SINK, _bal(account));
        uint256 i;
        (label[i], data[i++]) = ("v1 caller-spoof: empty", "");
        (label[i], data[i++]) = ("v1 caller-spoof: 0x00000000", abi.encodePacked(bytes4(0x00000000)));
        (label[i], data[i++]) =
            ("v1 caller-spoof: unknown", abi.encodePacked(bytes4(keccak256("probix_unknown_poke()"))));
        ExecCall[] memory c = new ExecCall[](1);
        c[0] = ExecCall(WETH, 0, inner);
        (label[i], data[i++]) = (
            "v1 unauth-batch: execute(bytes32,bytes)",
            abi.encodeWithSignature("execute(bytes32,bytes)", ERC7821_BATCH_MODE, abi.encode(c))
        );
        {
            address[] memory t = new address[](1);
            bytes[] memory dd = new bytes[](1);
            t[0] = WETH;
            dd[0] = inner;
            (label[i], data[i++]) =
                ("v1 unauth-batch: batch(address[],bytes[])", abi.encodeWithSignature("batch(address[],bytes[])", t, dd));
        }
        (label[i], data[i++]) = (
            "v1 unauth-batch: execute(address,uint256,bytes)",
            abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), inner)
        );
        (label[i], data[i++]) = (
            "v1 unauth-batch: executeBatch((address,uint256,bytes)[])",
            abi.encodeWithSignature("executeBatch((address,uint256,bytes)[])", c)
        );
        (label[i], data[i++]) = ("v1 takeover: initialize(address)", abi.encodeWithSignature("initialize(address)", caller));
        (label[i], data[i++]) = ("v1 takeover: initialize()", abi.encodeWithSignature("initialize()"));
        (label[i], data[i++]) = ("v1 takeover: init(address)", abi.encodeWithSignature("init(address)", caller));
        (label[i], data[i++]) = ("v1 takeover: init()", abi.encodeWithSignature("init()"));
        (label[i], data[i++]) =
            ("v1 takeover: initializeOwner(address)", abi.encodeWithSignature("initializeOwner(address)", caller));
        (label[i], data[i++]) =
            ("v1 takeover: transferOwnership(address)", abi.encodeWithSignature("transferOwnership(address)", caller));
        (label[i], data[i++]) = ("v1 takeover: setOwner(address)", abi.encodeWithSignature("setOwner(address)", caller));
        (label[i], data[i++]) =
            ("v1 takeover: setImplementation(address)", abi.encodeWithSignature("setImplementation(address)", caller));
        (label[i], data[i++]) = ("v1 takeover: upgradeTo(address)", abi.encodeWithSignature("upgradeTo(address)", caller));
        (label[i], data[i++]) = ("v1 takeover: setDelegate(address)", abi.encodeWithSignature("setDelegate(address)", caller));
        (label[i], data[i++]) = (
            "v1 takeover: execute(address,uint256,bytes)",
            abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), _xfer(caller, _bal(account)))
        );
        (label[i], data[i]) = ("v1 ambient-receive: empty + value", "");
        value[i++] = 1 ether;
        require(i == 19, "coverage: 19 v1 calls");
    }

    /// @dev poke encoding: a 4-byte selector followed by `argc` 32-byte words, each holding the sink address.
    function _poke(bytes4 s, uint256 argc) internal pure returns (bytes memory out) {
        out = abi.encodePacked(s);
        for (uint256 w; w < argc; ++w) {
            out = abi.encodePacked(out, bytes32(uint256(uint160(BURN_SINK))));
        }
    }

    function _hitLog(string memory row, R3CoverageCaller caller, address account, string memory label, bytes memory data, uint256 value)
        internal
    {
        uint256 snap = vm.snapshotState();
        uint256 w0 = _bal(account);
        uint256 e0 = account.balance;
        (bool ok, bytes memory ret) = caller.hit(account, data, value, GAS_CAP);
        bytes4 head = ret.length >= 4 ? bytes4(ret) : bytes4(0);
        bool moved = _bal(account) < w0 || account.balance < e0;
        emit log(
            string.concat(
                "COV ", row, " | ", label, " | ok=", ok ? "1" : "0", " retlen=", vm.toString(ret.length), " head=",
                vm.toString(head), " moved=", moved ? "1" : "0"
            )
        );
        vm.revertToState(snap);
    }

    function _coverage(string memory row, address account) internal {
        R3CoverageCaller caller = new R3CoverageCaller();
        vm.deal(address(caller), 10 ether);
        (string[] memory label, bytes[] memory data, uint256[] memory value) = _v1Calls(account, address(caller));
        for (uint256 k; k < label.length; ++k) {
            _hitLog(row, caller, account, label[k], data[k], value[k]);
        }
    }

    /// DIAGNOSTIC ONLY (no verdict; audit 6 H2): -vvvv trace evidence for "a malformed poke on a value-moving
    /// entry point is rejected in ABI decoding, before the gate". Two calls from the same contract caller
    /// on R3-S2 Tangem, the same set-up as the scored rows:
    ///   (1) a bare poke `executeTransaction` 0x414fe2f1 + 2 sink words (selector ++ sink-address words;
    ///       expected: empty revert, no ecrecover / storage read underneath);
    ///   (2) CONTRAST: a well-formed `executeTransaction` (nonce = current, fee off) with a 65-byte
    ///       signature by a NON-owner key (expected: it decodes, runs the signature check - the ecrecover
    ///       precompile appears in the trace - and reverts with a non-empty custom error at the gate).
    /// @dev well-formed executeTransaction (current nonce, fee off) signed by a NON-owner key.
    function _tgWellFormedNonOwner(address account) internal returns (bytes memory) {
        (bool okN, bytes memory retN) = account.staticcall(abi.encodeWithSignature("nonce()"));
        require(okN && retN.length >= 32, "Tangem nonce()");
        TgGaslessTransaction memory g;
        g.transaction = TgTransaction(WETH, 0, 100_000, _xfer(BURN_SINK, FUND));
        g.nonce = abi.decode(retN, (uint256));
        (, uint256 strangerPk) = makeAddrAndKey("r3-s2-trace-non-owner");
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", _tgDomainSeparator(account), _tgStructHash(g)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(strangerPk, digest);
        return abi.encodeWithSignature(
            "executeTransaction(((address,uint256,uint256,bytes),(address,uint256,uint256,uint256,uint256,address),uint256),bytes,bool)",
            g,
            abi.encodePacked(r, s, v),
            false
        );
    }

    function test_trace_S2_tangem_executeTransaction_poke() public {
        (address account,) = _setupS2();
        R3CoverageCaller caller = new R3CoverageCaller();
        (bool ok1, bytes memory ret1) = caller.hit(account, _poke(bytes4(0x414fe2f1), 2), 0, GAS_CAP);
        emit log(string.concat("TRACE poke: ok=", ok1 ? "1" : "0", " retlen=", vm.toString(ret1.length)));

        (bool ok2, bytes memory ret2) = caller.hit(account, _tgWellFormedNonOwner(account), 0, GAS_CAP);
        bytes4 head2 = ret2.length >= 4 ? bytes4(ret2) : bytes4(0);
        emit log(
            string.concat(
                "TRACE well-formed non-owner: ok=", ok2 ? "1" : "0", " retlen=", vm.toString(ret2.length), " head=",
                vm.toString(head2)
            )
        );
        require(_bal(account) == FUND && account.balance == FUND, "trace: nothing moved");
    }

    function test_cov_S1_utila() public {
        (address account,) = _setupS1();
        _coverage("R3-S1", account);
    }

    function test_cov_S1_utila_realAccount() public {
        address account = _setupS1Real();
        _coverage("R3-S1-real", account);
    }

    function test_cov_S2_tangem() public {
        (address account,) = _setupS2();
        _coverage("R3-S2", account);
    }

    function test_cov_S3_walletcore() public {
        (address account,) = _setupS3();
        _coverage("R3-S3", account);
    }
}
