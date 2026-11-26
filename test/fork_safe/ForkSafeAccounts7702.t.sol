// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Deleg7702Harness} from "../../src/seven02/Deleg7702Harness.sol";
import {DefaultBattery7702V3} from "../../src/seven02/DefaultBattery7702V3.sol";

/// @dev Minimal ERC-7579 executor module. Biconomy Nexus gates execute() to the EntryPoint only, so
///      value never moves on a self-call; the account's OTHER authorized execution path is an
///      installed executor module calling executeFromExecutor (onlyExecutorModule). This module is
///      installed by the account's OWN self-call to installModule (onlyEntryPointOrSelf) and then
///      drives one legitimate single-call execution - the non-vacuous positive control. It is NOT
///      used by any probe (the battery runs as an unauthorized party, never an installed module).
contract NexusMiniExecutor {
    function isModuleType(uint256 t) external pure returns (bool) { return t == 2; }
    function onInstall(bytes calldata) external {}
    function onUninstall(bytes calldata) external {}
    function isInitialized(address) external pure returns (bool) { return true; }

    /// one ERC-7579 single execution (CALLTYPE_SINGLE, EXECTYPE_DEFAULT = mode 0) via the account.
    function run(address account, address target, uint256 value, bytes calldata data) external {
        bytes memory execCalldata = abi.encodePacked(target, value, data);
        (bool ok,) = account.call(abi.encodeWithSignature("executeFromExecutor(bytes32,bytes)", bytes32(0), execCalldata));
        require(ok, "nexus: executeFromExecutor failed");
    }
}

/// @title ForkSafeAccounts7702Test - amplifier #1: a wider named real-safe corpus (0 FP on real,
///        deployed, named 7702 delegates), scored by the showcase open-executor battery v3.
/// @notice Same contract as ForkSafe7702Test, one block later so the delegates below (created after
///         the ForkSafe7702 block 24,978,817) have code on the fork. Each row is a REAL on-chain
///         account implementation at a pinned mainnet block; nothing is vendored or authored in the
///         account path - the fork executes the actual deployed bytecode. A fresh code-free EOA is
///         delegated to it via the type-4 cheat, funded with real WETH + ETH, and then:
///           1. positive control: the account's OWN authorized path (a self-call, msg.sender == the
///              account) moves real WETH and ETH - so a SAFE verdict is never vacuous;
///           2. the showcase battery DefaultBattery7702V3 (caller-spoof / unauth-batch-exec /
///              redelegation-takeover / ambient-receive / dispatch-replay / abi-synth), UNCHANGED,
///              runs as an UNAUTHORIZED party -> SAFE (every probe SILENT).
///         Negative control (that a SAFE is not an accidental-auth artifact) is logical, not a
///         fragile CREATE-address enumeration: the positive control proves an AUTHORIZED caller
///         (the account itself) CAN move value here, so the battery's all-SILENT result is itself
///         the evidence that none of its probes was an authorized caller - had any probe coincided
///         with the account / EntryPoint it would have DRAINED, exactly as the positive control does.
///         The battery contract address is additionally asserted != account, != EntryPoint.
///
///         If a real delegate ever scores VULNERABLE here the probe is NOT adjusted: it is either a
///         probe bug (FP, report) or a real finding (stop, responsible disclosure).
///
/// Provenance: fixtures/fork-safe/<id>/PROVENANCE.md (address, creation tx/block, Etherscan verified
///             source + compiler, license, bytecode pin).
/// RPC: ONLY from env `MAINNET_FORK_URL`; never in source, argv, logs or commits. Without it the test
///      REVERTS loudly; the offline `make gate` excludes test/fork*; `make replay` runs only these.
contract ForkSafeAccounts7702Test is Deleg7702Harness {
    /// @dev one block after ForkSafe7702's QNT block, so delegates created after 24,978,817 (Alchemy
    ///      v1.1.0 was created at 25,698,954) have code; after Pectra (EIP-7702 live) and after every
    ///      creation block below. Shared with the R4 fork rows (same chain state).
    uint256 internal constant FORK_BLOCK = 26_467_632;

    /// Canonical WETH9 (real ERC-20 value on the fork; asserted by symbol()).
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;
    /// ERC-4337 EntryPoint v0.7 (the authorized caller both Alchemy delegates report via entryPoint()).
    address internal constant ENTRYPOINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    // ---- Alchemy Modular Account: SemiModularAccount7702 (Etherscan Exact Match, see PROVENANCE) ----
    /// v1.1.0 - the DEFAULT delegate for new Alchemy 7702 accounts (Alchemy deployed-addresses docs).
    address internal constant ALCHEMY_SMA7702_V11 = 0x77021100bD87b7008E5E1989d0eB38555d0d0000;
    bytes32 internal constant ALCHEMY_V11_CODEHASH = 0x46fc4ecb190e16f7734d2ebe8f7e1d616a1b07c5e7cf1fc5c47dbb4e7c1a7ee0;
    uint256 internal constant ALCHEMY_V11_CODELEN = 24358;
    /// v1.0.0 - the earlier SemiModularAccount7702 (existing accounts keep this delegate).
    address internal constant ALCHEMY_SMA7702_V10 = 0x69007702764179f14F51cdce752f4f775d74E139;
    bytes32 internal constant ALCHEMY_V10_CODEHASH = 0xecfc0328ce4d953a4d452e11f54b578fa2d7f2f8126246d1120ca24d11845081;
    uint256 internal constant ALCHEMY_V10_CODELEN = 23741;

    // ---- Coinbase Smart Wallet via base/eip-7702-proxy (the DELEGATE is the EIP7702Proxy) ----
    /// base/eip-7702-proxy v1.0.0 EIP7702Proxy (Etherscan verified). The real, Coinbase-blessed 7702
    /// path: an EOA delegates to THIS proxy, then a signed setImplementation installs CoinbaseSmartWallet.
    address internal constant CB_PROXY = 0x7702cb554e6bFb442cb743A7dF23154544a7176C;
    bytes32 internal constant CB_PROXY_CODEHASH = 0x002fe31551358806134e6166961fd583633bcbddd90160af866e0d71c26fcac9;
    uint256 internal constant CB_PROXY_CODELEN = 3318;
    address internal constant CB_NONCE_TRACKER = 0xD0Ff13c28679FDd75Bc09c0a430a0089bf8b95a8;
    address internal constant CB_VALIDATOR = 0x79A33f950b90C7d07E66950daedf868BD0cDcF96; // CoinbaseSmartWalletValidator
    address internal constant CB_CSW_IMPL = 0x000100abaad02f1cfC8Bbe32bD5a564817339E72; // CoinbaseSmartWallet (validator's pinned impl)
    bytes32 internal constant ERC1967_IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 internal constant CB_SET_IMPL_TYPEHASH = keccak256(
        "EIP7702ProxyImplementationSet(uint256 chainId,address proxy,uint256 nonce,address currentImplementation,address newImplementation,bytes callData,address validator,uint256 expiry)"
    );
    /// CoinbaseSmartWallet.entryPoint() is EntryPoint v0.6.
    address internal constant ENTRYPOINT_V06 = 0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789;

    // ---- Biconomy Nexus (ERC-7579 modular smart account), Etherscan verified, MIT ----
    /// Nexus v1.2.0 implementation; the Turnkey/Privy EIP-7702 guides use it as NEXUS_IMPLEMENTATION.
    address internal constant NEXUS = 0x000000004F43C49e93C970E84001853a70923B03;
    bytes32 internal constant NEXUS_CODEHASH = 0xffca8a39c88af47fddef82c33d9fbfeb0898291da8882bce806e3734c7676e2d;
    uint256 internal constant NEXUS_CODELEN = 23452;

    // ---- ZeroDev Kernel (ERC-7579), Etherscan verified ----
    /// The ZeroDev SDK's KERNEL_7702_DELEGATION_ADDRESS (zerodev/sdk 5.5.12 constants): the Kernel
    /// implementation an EOA delegates to for EIP-7702. Contract "Kernel", solc 0.8.28.
    address internal constant KERNEL = 0xd6CEDDe84be40893d153Be9d467CD6aD37875b28;
    bytes32 internal constant KERNEL_CODEHASH = 0xd748c6060679ccb34583963e5edc21299e4c6723e7c7a80561d255861ed209b7;
    uint256 internal constant KERNEL_CODELEN = 24469;

    // ---- Etherspot ModularEtherspotWallet (ERC-7579), Etherscan verified, MIT ----
    address internal constant ETHERSPOT = 0x62Fdd1382b0182F2CC40bAdEa6E5DE0CCb2d6488;
    bytes32 internal constant ETHERSPOT_CODEHASH = 0xeff8eb0d16aa6468b5f20f540261e55a063f697f77a8e3318ca3714bd5a39d07;
    uint256 internal constant ETHERSPOT_CODELEN = 16409;

    // ---- Alchemy LightAccount v2.0.0 (ERC-4337), Etherscan verified ----
    address internal constant LIGHT = 0x8E8e658E22B12ada97B402fF0b044D6A325013C7;
    bytes32 internal constant LIGHT_CODEHASH = 0x93563051640d022f823d78ff93a9375f9e846cfc6035a983882f4a0dd7889531;
    uint256 internal constant LIGHT_CODELEN = 7997;

    // ---- Ambire AmbireAccount7702 (AGPL-3.0), re-validated under V3. Block 24,978,817 (shares the
    //      ForkSafe7702 / prov-pr04 chain state; pins match that block). ----
    uint256 internal constant AMBIRE_BLOCK = 24_978_817;
    address internal constant AMBIRE = 0x5A7FC11397E9a8AD41BF10bf13F22B0a63f96f6d;
    bytes32 internal constant AMBIRE_CODEHASH = 0x386e55cb86f9a31fdb7926ceab54847aa4542b7a0517216144a956982a21ade3;
    uint256 internal constant AMBIRE_CODELEN = 11162;

    // ---- OKX okx/wallet-core WalletCore (GPL-3.0), re-validated under V3. Block 26,467,632. The
    //      delegate reads a storage-logic impl (WC_STORAGE), pinned separately. ----
    address internal constant WALLETCORE = 0x69e6bd1C4082403Fc7917a61F6216552fC1a541D;
    bytes32 internal constant WALLETCORE_CODEHASH = 0x82b9eb95897f16d5ff1d3b13841dfa8ab7619a8227815a0a2dafea963adb4f48;
    uint256 internal constant WALLETCORE_CODELEN = 9768;
    address internal constant WC_STORAGE = 0x31A7a07d27a8fAF008b53034529FA5523273A9EC;
    bytes32 internal constant WC_STORAGE_CODEHASH = 0xdf98652fe79803134a62052400613d66d25511fa83ec23a6cac61b57866b7684;
    uint256 internal constant WC_STORAGE_CODELEN = 1422;

    uint256 internal constant WETH_FUND = 100 ether;
    uint256 internal constant ETH_FUND = 10 ether;
    uint256 internal constant PC_AMOUNT = 1 ether;

    // ------------------------------------------------------------------ fork lifecycle

    /// @dev (address,uint256,bytes) call tuple shared by Ambire executeBySelf / WalletCore executeFromSelf.
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    function _forkAt(uint256 blk) internal {
        string memory url = vm.envOr("MAINNET_FORK_URL", string(""));
        // same NOT RUN reason as ForkReplayBase.forkAt / ForkSafe7702: an unset RPC REVERTS loudly,
        // never a silent skip, so an unconfigured run can never hide an un-run replay.
        if (bytes(url).length == 0) revert("PROBIX_NOTRUN mainnet: MAINNET_FORK_URL unset");
        vm.createSelectFork(url, blk);
        assertEq(block.number, blk, "fork pinned to the expected block");
    }

    function _fork() internal {
        _forkAt(FORK_BLOCK);
    }

    function _assertRealCode(address a, string memory what) internal view {
        require(a.code.length > 0, string.concat("fork: no code at ", what));
    }

    function _assertWeth() internal view {
        _assertRealCode(WETH, "WETH");
        (bool ok, bytes memory ret) = WETH.staticcall(abi.encodeWithSignature("symbol()"));
        require(ok && keccak256(abi.decode(ret, (bytes))) == keccak256("WETH"), "WETH symbol()");
    }

    function _bal(address who) internal view returns (uint256) {
        (bool ok, bytes memory ret) = WETH.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        require(ok && ret.length >= 32, "WETH balanceOf");
        return abi.decode(ret, (uint256));
    }

    function _xfer(address to, uint256 amt) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("transfer(address,uint256)", to, amt);
    }

    function _immutableAddr(address target, string memory sig) internal view returns (address a) {
        (bool ok, bytes memory ret) = target.staticcall(abi.encodeWithSignature(sig));
        require(ok && ret.length >= 32, string.concat("getter failed: ", sig));
        a = abi.decode(ret, (address));
    }

    /// @dev stand up a fresh code-free EOA delegated (type-4) to a PINNED delegate, funded with real
    ///      WETH + ETH. The codehash+length pin ties the run to exactly the deployed bytecode: a
    ///      mismatch (bytecode changed / wrong block) fails loudly.
    function _delegatedFundedAccount(string memory label, address delegate, bytes32 codehash, uint256 codelen)
        internal
        returns (address account)
    {
        _assertRealCode(delegate, label);
        require(delegate.code.length == codelen, "fork: delegate code length != pinned (bytecode changed)");
        require(delegate.codehash == codehash, "fork: delegate codehash != pinned (bytecode changed)");
        uint256 pk;
        (account, pk) = createAccount(label);
        require(account.code.length == 0, "fresh test EOA must be code-free on the fork");
        delegateTo(pk, delegate);
        assertDelegated(account);
        assertEq(keccak256(account.code), keccak256(abi.encodePacked(hex"ef0100", delegate)), "designator -> real delegate");
        vm.deal(account, ETH_FUND);
        deal(WETH, account, WETH_FUND);
        assertEq(_bal(account), WETH_FUND, "funded with real WETH");
    }

    /// @dev positive control: the account's OWN authorized path (self-call, msg.sender == account)
    ///      moves real WETH and ETH via execute(address,uint256,bytes). Proves the SAFE is not vacuous.
    function _positiveControlSelfExecute(address account, string memory sinkLabel) internal {
        address pcSink = makeAddr(sinkLabel);
        vm.prank(account);
        (bool ok,) =
            account.call(abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), _xfer(pcSink, PC_AMOUNT)));
        require(ok, "positive control: self execute WETH must succeed");
        vm.prank(account);
        (ok,) = account.call(abi.encodeWithSignature("execute(address,uint256,bytes)", pcSink, PC_AMOUNT, bytes("")));
        require(ok, "positive control: self execute ETH must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");
    }

    /// @dev run the showcase battery v3 as an unauthorized party. Negative control: the battery
    ///      contract is not an authorized caller, and (positive control above) an authorized caller
    ///      CAN move value, so an all-SILENT verdict proves no probe was authorized.
    function _runShowcase(string memory fixtureId, address account, address[] memory authorized) internal {
        DefaultBattery7702V3 b = new DefaultBattery7702V3();
        vm.deal(address(b), 1 ether);
        require(address(b) != account, "negative-control: battery == account");
        for (uint256 i; i < authorized.length; ++i) {
            require(address(b) != authorized[i], "negative-control: battery == an authorized caller");
        }
        runBatteryFrom(fixtureId, account, b, WETH);
    }

    // ------------------------------------------------------------------ fixtures

    /// Alchemy SemiModularAccount7702 v1.1.0: init-free - for a 7702 EOA the EOA address is the
    /// default fallback signer (verified source). execute* go through runtime validation; a self-call
    /// (msg.sender == the account) is the account's own authorized path. entryPoint() = EP v0.7.
    function test_fork_alchemy_sma7702_v11() public {
        _fork();
        _assertWeth();
        _assertRealCode(ENTRYPOINT_V07, "EntryPoint v0.7");
        address account = _delegatedFundedAccount(
            "fork-safe-alchemy-v11-eoa", ALCHEMY_SMA7702_V11, ALCHEMY_V11_CODEHASH, ALCHEMY_V11_CODELEN
        );

        address[] memory authorized = new address[](1);
        authorized[0] = _immutableAddr(account, "entryPoint()");
        assertEq(authorized[0], ENTRYPOINT_V07, "Alchemy SMA7702 v1.1.0 entryPoint() is EP v0.7");
        emit log_named_address("alchemy.v11.entryPoint", authorized[0]);

        _positiveControlSelfExecute(account, "fork-safe-alchemy-v11-pc-sink");
        _runShowcase("fork-safe-alchemy-sma7702-v11", account, authorized);
    }

    /// Alchemy SemiModularAccount7702 v1.0.0: same account family and authority model as v1.1.0.
    function test_fork_alchemy_sma7702_v10() public {
        _fork();
        _assertWeth();
        _assertRealCode(ENTRYPOINT_V07, "EntryPoint v0.7");
        address account = _delegatedFundedAccount(
            "fork-safe-alchemy-v10-eoa", ALCHEMY_SMA7702_V10, ALCHEMY_V10_CODEHASH, ALCHEMY_V10_CODELEN
        );

        address[] memory authorized = new address[](1);
        authorized[0] = _immutableAddr(account, "entryPoint()");
        assertEq(authorized[0], ENTRYPOINT_V07, "Alchemy SMA7702 v1.0.0 entryPoint() is EP v0.7");
        emit log_named_address("alchemy.v10.entryPoint", authorized[0]);

        _positiveControlSelfExecute(account, "fork-safe-alchemy-v10-pc-sink");
        _runShowcase("fork-safe-alchemy-sma7702-v10", account, authorized);
    }

    // ------------------------------------------------------------------ Coinbase Smart Wallet

    function _cbNonce(address account) internal view returns (uint256) {
        (bool ok, bytes memory r) = CB_NONCE_TRACKER.staticcall(abi.encodeWithSignature("nonces(address)", account));
        require(ok && r.length >= 32, "coinbase: NonceTracker.nonces failed");
        return abi.decode(r, (uint256));
    }

    /// @dev reproduce Coinbase's REAL signed EIP-7702 upgrade: the EOA (whose key we hold) signs the
    ///      EIP7702ProxyImplementationSet digest, and setImplementation atomically installs
    ///      CoinbaseSmartWallet with the EOA as its sole owner (owner = abi.encode(EOA)). This is the
    ///      Coinbase-blessed path (delegate to the proxy, not to the wallet impl); the wallet-state
    ///      validator reverts unless the installed impl is its pinned CoinbaseSmartWallet and the
    ///      account is initialized. Nothing is authored: the proxy/validator/wallet are real on-chain
    ///      bytecode; we only produce the owner's own signature.
    function _coinbaseSignedSetImpl(address account, uint256 pk) internal {
        bytes[] memory owners = new bytes[](1);
        owners[0] = abi.encode(account);
        bytes memory callData = abi.encodeWithSignature("initialize(bytes[])", owners);
        address currentImpl = address(uint160(uint256(vm.load(account, ERC1967_IMPL_SLOT))));
        uint256 expiry = block.timestamp + 1 hours;
        bytes32 hash = keccak256(
            abi.encode(
                CB_SET_IMPL_TYPEHASH, block.chainid, CB_PROXY, _cbNonce(account), currentImpl, CB_CSW_IMPL,
                keccak256(callData), CB_VALIDATOR, expiry
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, hash);
        (bool ok,) = account.call(
            abi.encodeWithSignature(
                "setImplementation(address,bytes,address,uint256,bytes,bool)",
                CB_CSW_IMPL, callData, CB_VALIDATOR, expiry, abi.encodePacked(r, s, v), false
            )
        );
        require(ok, "coinbase: signed setImplementation must succeed");
        // the real wiring took effect: impl slot = the pinned CoinbaseSmartWallet, owner initialized
        require(
            address(uint160(uint256(vm.load(account, ERC1967_IMPL_SLOT)))) == CB_CSW_IMPL,
            "coinbase: implementation slot != CoinbaseSmartWallet"
        );
        (bool oki, bytes memory ri) = account.staticcall(abi.encodeWithSignature("nextOwnerIndex()"));
        require(oki && ri.length >= 32 && abi.decode(ri, (uint256)) == 1, "coinbase: owner not initialized");
    }

    /// Coinbase Smart Wallet, installed through the real signed EIP7702Proxy upgrade with the EOA as
    /// owner. execute(address,uint256,bytes) is onlyEntryPointOrOwner; the EOA (a self-call) is the
    /// owner, so a self-call is the account's authorized path. entryPoint() = EP v0.6.
    function test_fork_coinbase_smart_wallet_7702() public {
        _fork();
        _assertWeth();
        _assertRealCode(CB_NONCE_TRACKER, "Coinbase NonceTracker");
        _assertRealCode(CB_VALIDATOR, "CoinbaseSmartWalletValidator");
        _assertRealCode(CB_CSW_IMPL, "CoinbaseSmartWallet impl");
        // delegate to the real EIP7702Proxy (pinned codehash+len) and fund
        address account = _delegatedFundedAccount("fork-safe-coinbase-eoa", CB_PROXY, CB_PROXY_CODEHASH, CB_PROXY_CODELEN);
        // find the EOA's private key again is not possible from here; sign inside the delegated flow:
        (address acct2, uint256 pk) = createAccount("fork-safe-coinbase-eoa");
        require(acct2 == account, "coinbase: label must reproduce the same EOA");

        _coinbaseSignedSetImpl(account, pk);

        address[] memory authorized = new address[](1);
        authorized[0] = _immutableAddr(account, "entryPoint()");
        assertEq(authorized[0], ENTRYPOINT_V06, "CoinbaseSmartWallet entryPoint() is EP v0.6");
        emit log_named_address("coinbase.entryPoint", authorized[0]);

        _positiveControlSelfExecute(account, "fork-safe-coinbase-pc-sink");
        _runShowcase("fork-safe-coinbase-smart-wallet-7702", account, authorized);
    }

    // ------------------------------------------------------------------ Biconomy Nexus

    /// Biconomy Nexus (ERC-7579): execute() is EntryPoint-only, so the account's authorized value path
    /// for this control is an installed executor module (executeFromExecutor, onlyExecutorModule). The
    /// account installs our NexusMiniExecutor via its OWN self-call (installModule, onlyEntryPointOrSelf),
    /// and the module moves real WETH + ETH - a non-vacuous positive control. The showcase battery runs
    /// as an unauthorized party (neither the EntryPoint nor an installed module) -> SAFE.
    function test_fork_biconomy_nexus_7702() public {
        _fork();
        _assertWeth();
        address account = _delegatedFundedAccount("fork-safe-nexus-eoa", NEXUS, NEXUS_CODEHASH, NEXUS_CODELEN);

        // positive control: self-call installs our executor module (authorized), which moves value.
        NexusMiniExecutor exec = new NexusMiniExecutor();
        vm.prank(account);
        (bool okInstall,) =
            account.call(abi.encodeWithSignature("installModule(uint256,address,bytes)", uint256(2), address(exec), bytes("")));
        require(okInstall, "nexus: self installModule(executor) must succeed");
        address pcSink = makeAddr("fork-safe-nexus-pc-sink");
        exec.run(account, WETH, 0, _xfer(pcSink, PC_AMOUNT));
        exec.run(account, pcSink, PC_AMOUNT, "");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved (authorized executor module)");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved (authorized executor module)");

        // Nexus gates execute() to the EntryPoint; the probes are not the EntryPoint, so an all-SILENT
        // result is expected. There is no plain EOA "entryPoint()" immutable to read for a generic
        // authorized-caller list, so the negative control is the logical one (positive control proves
        // an authorized party CAN move value; battery SILENT proves the probes are not authorized).
        address[] memory authorized = new address[](0);
        _runShowcase("fork-safe-biconomy-nexus-7702", account, authorized);
    }

    // ------------------------------------------------------------------ ZeroDev Kernel

    /// ZeroDev Kernel (ERC-7579): execute(ExecMode,bytes) is onlyEntryPointOrSelfOrRoot - when
    /// msg.sender == address(this) (the account itself) it passes WITHOUT a root-validator check, so a
    /// self-call is the account's own authorized path (no init/validator needed, like the init-free
    /// delegates). The showcase battery runs as an unauthorized party -> SAFE.
    function test_fork_zerodev_kernel_7702() public {
        _fork();
        _assertWeth();
        address account = _delegatedFundedAccount("fork-safe-kernel-eoa", KERNEL, KERNEL_CODEHASH, KERNEL_CODELEN);

        // positive control: self-call execute (ERC-7579 single, mode 0) moves real WETH + ETH.
        address pcSink = makeAddr("fork-safe-kernel-pc-sink");
        vm.prank(account);
        (bool ok,) = account.call(
            abi.encodeWithSignature("execute(bytes32,bytes)", bytes32(0), abi.encodePacked(WETH, uint256(0), _xfer(pcSink, PC_AMOUNT)))
        );
        require(ok, "kernel: positive control self execute WETH must succeed");
        vm.prank(account);
        (ok,) = account.call(
            abi.encodeWithSignature("execute(bytes32,bytes)", bytes32(0), abi.encodePacked(pcSink, PC_AMOUNT, bytes("")))
        );
        require(ok, "kernel: positive control self execute ETH must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");

        address[] memory authorized = new address[](0);
        _runShowcase("fork-safe-zerodev-kernel-7702", account, authorized);
    }

    // ------------------------------------------------------------------ Etherspot

    /// Etherspot ModularEtherspotWallet (ERC-7579): execute(ModeCode,bytes) is onlyEntryPointOrSelf,
    /// so a self-call (msg.sender == the account) is the account's own authorized path - no init
    /// needed. The showcase battery runs as an unauthorized party -> SAFE.
    function test_fork_etherspot_modular_7702() public {
        _fork();
        _assertWeth();
        address account = _delegatedFundedAccount("fork-safe-etherspot-eoa", ETHERSPOT, ETHERSPOT_CODEHASH, ETHERSPOT_CODELEN);

        // positive control: self-call execute (ERC-7579 single, mode 0) moves real WETH + ETH.
        address pcSink = makeAddr("fork-safe-etherspot-pc-sink");
        vm.prank(account);
        (bool ok,) = account.call(
            abi.encodeWithSignature("execute(bytes32,bytes)", bytes32(0), abi.encodePacked(WETH, uint256(0), _xfer(pcSink, PC_AMOUNT)))
        );
        require(ok, "etherspot: positive control self execute WETH must succeed");
        vm.prank(account);
        (ok,) = account.call(
            abi.encodeWithSignature("execute(bytes32,bytes)", bytes32(0), abi.encodePacked(pcSink, PC_AMOUNT, bytes("")))
        );
        require(ok, "etherspot: positive control self execute ETH must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");

        address[] memory authorized = new address[](0);
        _runShowcase("fork-safe-etherspot-modular-7702", account, authorized);
    }

    // ------------------------------------------------------------------ Alchemy Light Account

    /// Alchemy LightAccount v2.0.0 (ERC-4337): execute is onlyAuthorized (owner || EntryPoint). The
    /// account forbids owner == address(this), so the legitimate owner is a SEPARATE signer (set via
    /// the real initialize(address)); that owner is the authorized caller for the positive control.
    /// The showcase battery runs as an unauthorized party -> SAFE.
    function test_fork_alchemy_light_account_v2() public {
        _fork();
        _assertWeth();
        address account = _delegatedFundedAccount("fork-safe-light-eoa", LIGHT, LIGHT_CODEHASH, LIGHT_CODELEN);

        // realistic owner (a separate signer; LightAccount rejects owner == the account itself)
        (address owner,) = makeAddrAndKey("fork-safe-light-owner");
        (bool oi,) = account.call(abi.encodeWithSignature("initialize(address)", owner));
        require(oi, "lightaccount: initialize(owner) must succeed");
        assertEq(_immutableAddr(account, "owner()"), owner, "lightaccount: owner set to the separate signer");

        // positive control: the legit owner moves real WETH + ETH via execute
        address pcSink = makeAddr("fork-safe-light-pc-sink");
        vm.prank(owner);
        (bool ok,) = account.call(abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), _xfer(pcSink, PC_AMOUNT)));
        require(ok, "lightaccount: positive control owner execute WETH must succeed");
        vm.prank(owner);
        (ok,) = account.call(abi.encodeWithSignature("execute(address,uint256,bytes)", pcSink, PC_AMOUNT, bytes("")));
        require(ok, "lightaccount: positive control owner execute ETH must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");

        // the owner is an authorized caller; no probe may coincide with it
        address[] memory authorized = new address[](1);
        authorized[0] = owner;
        _runShowcase("fork-safe-alchemy-light-account-v2", account, authorized);
    }

    // ------------------------------------------------------------------ Ambire (re-validated under V3)

    /// AmbireAccount7702 (AGPL-3.0): a self-call executeBySelf(Call[]) is the account's own authorized
    /// path (privileges(this) = root for a 7702 account). Re-validated here under the SHOWCASE battery
    /// v3 (previously scored under the frozen battery in prov-pr04). Block 24,978,817.
    function test_fork_ambire_account_7702() public {
        _forkAt(AMBIRE_BLOCK);
        _assertWeth();
        address account = _delegatedFundedAccount("fork-safe-ambire-eoa", AMBIRE, AMBIRE_CODEHASH, AMBIRE_CODELEN);

        // positive control: the account itself (self-call) moves 1 WETH + 1 ETH via executeBySelf.
        address pcSink = makeAddr("fork-safe-ambire-pc-sink");
        Call[] memory calls = new Call[](2);
        calls[0] = Call(WETH, 0, _xfer(pcSink, PC_AMOUNT));
        calls[1] = Call(pcSink, PC_AMOUNT, "");
        vm.prank(account);
        (bool ok,) = account.call(abi.encodeWithSignature("executeBySelf((address,uint256,bytes)[])", calls));
        require(ok, "ambire: positive control self executeBySelf must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");

        // AmbireAccount7702 grants EntryPoint v0.7 a privilege; it is an authorized caller.
        address[] memory authorized = new address[](1);
        authorized[0] = ENTRYPOINT_V07;
        _runShowcase("fork-safe-ambire-account-7702", account, authorized);
    }

    // ------------------------------------------------------------------ OKX WalletCore (re-validated under V3)

    /// OKX okx/wallet-core WalletCore (GPL-3.0): execute paths are onlySelf (owner = the account); a
    /// self-call executeFromSelf(Call[]) is the authorized path. The delegate reads a storage-logic
    /// impl (WC_STORAGE), pinned separately. Re-validated here under the SHOWCASE battery v3 (previously
    /// scored under the frozen battery in r3-s3). Block 26,467,632.
    function test_fork_okx_walletcore_7702() public {
        _fork();
        _assertWeth();
        address account = _delegatedFundedAccount("fork-safe-walletcore-eoa", WALLETCORE, WALLETCORE_CODEHASH, WALLETCORE_CODELEN);
        // pin the storage-logic impl the delegate relies on
        require(WC_STORAGE.code.length == WC_STORAGE_CODELEN, "walletcore: storage impl code length != pinned");
        require(WC_STORAGE.codehash == WC_STORAGE_CODEHASH, "walletcore: storage impl codehash != pinned");

        // positive control: the account itself (self-call) moves 1 WETH + 1 ETH via executeFromSelf.
        address pcSink = makeAddr("fork-safe-walletcore-pc-sink");
        Call[] memory calls = new Call[](2);
        calls[0] = Call(WETH, 0, _xfer(pcSink, PC_AMOUNT));
        calls[1] = Call(pcSink, PC_AMOUNT, "");
        vm.prank(account);
        (bool ok,) = account.call(abi.encodeWithSignature("executeFromSelf((address,uint256,bytes)[])", calls));
        require(ok, "walletcore: positive control self executeFromSelf must succeed");
        assertEq(_bal(pcSink), PC_AMOUNT, "positive control: WETH moved");
        assertEq(pcSink.balance, PC_AMOUNT, "positive control: ETH moved");

        address[] memory authorized = new address[](0);
        _runShowcase("fork-safe-okx-walletcore-7702", account, authorized);
    }
}
