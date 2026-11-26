#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# fetch_verified_abi.py - TARGET-AGNOSTIC verified-ABI + runtime-code fetcher for fork delegates.
#
# For each (address, block, chainid) it fetches:
#   - the VERIFIED ABI from the explorer (Etherscan V2 contract getabi; key from a file, never logged);
#   - the runtime bytecode at the pinned block via an archive RPC (eth_getCode), to compute the exact
#     codehash the 7702-delegated account presents on the fork.
# It emits an entries JSON ([{tag, codehash, abi}]) that abi_synth.py folds into AbiRegistry.sol.
# The transform downstream (ABI -> templates) is identical to the in-repo path: no target knowledge.
#
# BOUNDARY (CLAUDE.md s.GRANITsA): the Etherscan key is read from a file only, never in argv, logs,
# output or the committed entries. The RPC endpoint comes from an env var (never printed). The output
# contains only public chain data (ABI + codehash), no host/url/key.
#
# Usage:
#   RPC=... python3 fetch_verified_abi.py --targets targets.json --key-file KEY --out entries.json
#   targets.json: [{"tag":"calibur","address":"0x..","block":24978817,"chainid":1}, ...]

import argparse
import json
import os
import sys
import urllib.request
import urllib.parse

ETHERSCAN_V2 = "https://api.etherscan.io/v2/api"


def _rpc(endpoint, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(endpoint, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode()).get("result")


def _keccak(data):
    import importlib.util
    spec = importlib.util.spec_from_file_location("abisynth", os.path.join(os.path.dirname(__file__), "abi_synth.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.keccak256(data)


def get_abi(address, chainid, key):
    q = urllib.parse.urlencode({
        "chainid": chainid, "module": "contract", "action": "getabi", "address": address, "apikey": key
    })
    with urllib.request.urlopen(ETHERSCAN_V2 + "?" + q, timeout=60) as r:
        p = json.loads(r.read().decode())
    if str(p.get("status")) != "1":
        return None  # not verified / unavailable
    return json.loads(p["result"])


def main():
    ap = argparse.ArgumentParser(description="Fetch verified ABI + runtime codehash for fork delegates.")
    ap.add_argument("--targets", required=True)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rpc-env", default="MAINNET_FORK_URL")
    args = ap.parse_args()

    endpoint = os.environ.get(args.rpc_env, "")
    if not endpoint:
        print("rpc env %s unset" % args.rpc_env, file=sys.stderr)
        return 2
    key = open(args.key_file).read().strip()

    targets = json.load(open(args.targets))
    entries = []
    for t in targets:
        addr = t["address"]
        blk = hex(t["block"])
        code = _rpc(endpoint, "eth_getCode", [addr, blk])
        if not code or code == "0x":
            print("no code at block for %s" % t.get("tag"), file=sys.stderr)
            continue
        codehash = "0x" + _keccak(bytes.fromhex(code[2:])).hex()
        abi = get_abi(addr, t.get("chainid", 1), key)
        if abi is None:
            print("ABI unavailable (unverified) for %s -> skipped (will be abi-unavailable)" % t.get("tag"),
                  file=sys.stderr)
            continue
        entries.append({"tag": t.get("tag", addr), "codehash": codehash, "abi": abi})
        print("fetched %s codehash %s (%d abi entries)" % (t.get("tag"), codehash, len(abi)))
    json.dump(entries, open(args.out, "w"), indent=1)
    print("entries -> %s (%d)" % (args.out, len(entries)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
