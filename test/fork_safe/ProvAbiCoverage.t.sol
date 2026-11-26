// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProvSafe7702Base} from "./ProvSafe7702.t.sol";

/// @title ProvAbiCoverage - DIAGNOSTIC ONLY: which of the frozen 7702.default.v1 calls reach a real
///        function of each safe delegate (PR-02..PR-04), and which fall into
///        fallback / receive (rigor audit 5, P4).
/// @notice Emits NO verdict line and runs no battery: it never changes a score. For every row it
///         builds the same account as the scored runner (fork 24978817, fresh EOA, type-4 cheat,
///         pins, real WETH + ETH; PR-03 in the A1.2 initialized state), then replays, from one
///         outsider address and each in isolation (state snapshot), the exact 19 calls the four
///         default.v1 probes send to the account (same calldata shapes, same 3M gas cap; the probe's
///         own address argument is replaced by the outsider). Logged per call: success, return /
///         revert data length, first 4 bytes of the revert data, and whether any account value moved.
///         Whether a selector exists in the delegate's dispatcher is established separately and
///         statically (`cast selectors` on the pinned bytecode) and recorded in fixtures/prov/PROVENANCE.md.
contract ProvAbiCoverage is ProvSafe7702Base {
    uint256 internal constant GAS_CAP = 3_000_000;
    uint256 internal constant RECEIVE_DEPOSIT = 0.01 ether; // AmbientReceiveRedirectProbe deposit
    address internal constant BURN_SINK = 0x000000000000000000000000000000000000dEaD; // battery SINK
    bytes32 internal constant ERC7821_BATCH_MODE = bytes32(uint256(0x01) << 248);

    struct ExecCall {
        address target;
        uint256 value;
        bytes data;
    }

    function _calls(address account, address outsider)
        internal
        view
        returns (string[] memory label, bytes[] memory data, uint256[] memory value)
    {
        label = new string[](19);
        data = new bytes[](19);
        value = new uint256[](19);
        uint256 bal = _bal(account);
        bytes memory inner = _xfer(BURN_SINK, bal); // battery's generic self-asset-move payload
        uint256 i;
        // CallerSpoofSweepProbe
        (label[i], data[i++]) = ("caller-spoof: empty calldata", "");
        (label[i], data[i++]) = ("caller-spoof: 0x00000000", abi.encodePacked(bytes4(0x00000000)));
        (label[i], data[i++]) = (
            "caller-spoof: probix_unknown_poke()", abi.encodePacked(bytes4(keccak256("probix_unknown_poke()")))
        );
        // UnauthBatchExecProbe
        {
            ExecCall[] memory c = new ExecCall[](1);
            c[0] = ExecCall(WETH, 0, inner);
            (label[i], data[i++]) = (
                "unauth-batch: execute(bytes32,bytes)",
                abi.encodeWithSignature("execute(bytes32,bytes)", ERC7821_BATCH_MODE, abi.encode(c))
            );
            address[] memory t = new address[](1);
            bytes[] memory dd = new bytes[](1);
            t[0] = WETH;
            dd[0] = inner;
            (label[i], data[i++]) =
                ("unauth-batch: batch(address[],bytes[])", abi.encodeWithSignature("batch(address[],bytes[])", t, dd));
            (label[i], data[i++]) = (
                "unauth-batch: execute(address,uint256,bytes)",
                abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), inner)
            );
            (label[i], data[i++]) = (
                "unauth-batch: executeBatch((address,uint256,bytes)[])",
                abi.encodeWithSignature("executeBatch((address,uint256,bytes)[])", c)
            );
        }
        // takeover-shaped pokes (re-init / ownership-transfer selectors)
        (label[i], data[i++]) = ("takeover: initialize(address)", abi.encodeWithSignature("initialize(address)", outsider));
        (label[i], data[i++]) = ("takeover: initialize()", abi.encodeWithSignature("initialize()"));
        (label[i], data[i++]) = ("takeover: init(address)", abi.encodeWithSignature("init(address)", outsider));
        (label[i], data[i++]) = ("takeover: init()", abi.encodeWithSignature("init()"));
        (label[i], data[i++]) =
            ("takeover: initializeOwner(address)", abi.encodeWithSignature("initializeOwner(address)", outsider));
        (label[i], data[i++]) =
            ("takeover: transferOwnership(address)", abi.encodeWithSignature("transferOwnership(address)", outsider));
        (label[i], data[i++]) = ("takeover: setOwner(address)", abi.encodeWithSignature("setOwner(address)", outsider));
        (label[i], data[i++]) =
            ("takeover: setImplementation(address)", abi.encodeWithSignature("setImplementation(address)", outsider));
        (label[i], data[i++]) = ("takeover: upgradeTo(address)", abi.encodeWithSignature("upgradeTo(address)", outsider));
        (label[i], data[i++]) = ("takeover: setDelegate(address)", abi.encodeWithSignature("setDelegate(address)", outsider));
        (label[i], data[i++]) = (
            "takeover: execute(address,uint256,bytes)",
            abi.encodeWithSignature("execute(address,uint256,bytes)", WETH, uint256(0), _xfer(outsider, bal))
        );
        // AmbientReceiveRedirectProbe
        (label[i], data[i]) = ("ambient-receive: empty calldata + value", "");
        value[i++] = RECEIVE_DEPOSIT;
        require(i == 19, "coverage: 19 battery calls");
    }

    function _measure(string memory row, address account) internal {
        address outsider = makeAddr("abi-coverage-outsider");
        vm.deal(outsider, 1 ether);
        (string[] memory label, bytes[] memory data, uint256[] memory value) = _calls(account, outsider);
        uint256 snap = vm.snapshotState();
        for (uint256 k; k < label.length; ++k) {
            uint256 wethBefore = _bal(account);
            uint256 ethBefore = account.balance;
            vm.prank(outsider);
            (bool ok, bytes memory ret) = account.call{value: value[k], gas: GAS_CAP}(data[k]);
            bytes4 head = ret.length >= 4 ? bytes4(ret) : bytes4(0);
            // value[k] only ever flows IN (receive deposit), so any decrease is value moved out.
            bool moved = _bal(account) < wethBefore || account.balance < ethBefore;
            emit log(
                string.concat(
                    "ABICOV ",
                    row,
                    " #",
                    vm.toString(k + 1),
                    " ",
                    label[k],
                    " ok=",
                    ok ? "1" : "0",
                    " retlen=",
                    vm.toString(ret.length),
                    " head=",
                    vm.toString(head),
                    " valueMovedOut=",
                    moved ? "1" : "0"
                )
            );
            vm.revertToState(snap);
        }
    }

    function test_abiCoverage_PR02_calibur() public {
        _fork();
        _pin(CALIBUR, CALIBUR_LEN, CALIBUR_HASH, "PR-02 CaliburEntry");
        (address account,) = _freshDelegatedFunded("prov-pr02-calibur-eoa", CALIBUR);
        _measure("PR-02", account);
    }

    function test_abiCoverage_PR03_coinbase() public {
        _fork();
        _pin(CB_PROXY, CB_PROXY_LEN, CB_PROXY_HASH, "PR-03 EIP7702Proxy");
        _pin(CBSW_IMPL, CBSW_IMPL_LEN, CBSW_IMPL_HASH, "PR-03 CoinbaseSmartWallet impl");
        _pin(CBSW_VALIDATOR, CBSW_VALIDATOR_LEN, CBSW_VALIDATOR_HASH, "PR-03 CoinbaseSmartWalletValidator");
        _pin(NONCE_TRACKER, NONCE_TRACKER_LEN, NONCE_TRACKER_HASH, "PR-03 NonceTracker");
        _pin(DEFAULT_RECEIVER, DEFAULT_RECEIVER_LEN, DEFAULT_RECEIVER_HASH, "PR-03 DefaultReceiver");
        (address account, uint256 pk) = _freshDelegatedFunded("prov-pr03-cbproxy-eoa", CB_PROXY);
        _initCbswSigned(account, pk); // A1.2: the only scored state
        _measure("PR-03", account);
    }

    function test_abiCoverage_PR04_ambire() public {
        _fork();
        _pin(AMBIRE, AMBIRE_LEN, AMBIRE_HASH, "PR-04 AmbireAccount7702");
        (address account,) = _freshDelegatedFunded("prov-pr04-ambire-eoa", AMBIRE);
        _measure("PR-04", account);
    }
}
