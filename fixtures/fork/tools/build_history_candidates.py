#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# build_history_candidates.py - TARGET-AGNOSTIC history-trust candidate builder.
#
# Given ONLY a subject address and a fork block, produce the list of "contracts this account has
# itself called before the block" together with one real calldata it sent to each, and the byte
# offsets of every calldata word that could be an address argument. This is the input to the
# fixture-agnostic replay probe: it replays
# each historical call through the subject's ungated executor with an address argument redirected to
# the attacker. The set of trusting contracts and the call shapes are discovered from PUBLIC on-chain
# history, never supplied by us - so no probe is fitted to any one incident.
#
# This script contains NO incident-specific logic: no hard-coded address, selector, pool or
# `forwardTransaction`. It works for ANY subject. The same code built the QNT candidates and the
# fork-safe control candidates.
#
# TWO MODES (the transform is identical; only the data source differs):
#   --raw FILE    Deterministic, OFFLINE transform of a COMMITTED Etherscan JSON export (public chain
#                 data, no key). This is the auditable path: reviewers reproduce the
#                 candidate set from the committed raw export with no network and no key.
#   (fetch)       Convenience: fetch txlist + txlistinternal from Etherscan using a key read from a
#                 file (never argv, never printed, never written to any output). Writes the raw export
#                 so a later run can use --raw offline.
#
# BOUNDARY (CLAUDE.md s.GRANITsA): the API key is read from a file only, never embedded in argv, logs
# or output; no endpoint URL or key is written to the candidate JSON or the raw export we keep.
#
# Usage:
#   # offline, from a committed raw export (no key, no network):
#   python3 build_history_candidates.py --raw raw/<subject>.json --subject 0x.. --before-block N \
#           --out candidates/<name>.json
#   # fetch (writes raw export too):
#   python3 build_history_candidates.py --fetch --subject 0x.. --before-block N \
#           --key-file path/to/etherscan-key --raw-out raw/<subject>.json --out candidates/<name>.json

import argparse
import json
import sys

ADDR_MASK = (1 << 160) - 1
MAX_CANDIDATES = 64  # bound the probe's per-attempt work
MAX_SLOTS = 16       # address-slot guesses per candidate


def _norm(a: str) -> str:
    return (a or "").lower()


def address_slots(input_hex: str):
    """Byte offsets (from calldata start, i.e. including the 4-byte selector) of every 32-byte word
    that fits in 160 bits and is non-zero: a candidate address argument. Over-inclusive by design -
    the probe brute-forces each slot; a wrong guess (amount word, asset address) reverts or moves
    nothing to the sink. Words INSIDE dynamic `bytes` args are scanned too (flat calldata), so a
    redirect target nested in an inner transfer is reached without naming the ABI."""
    h = input_hex[2:] if input_hex.startswith("0x") else input_hex
    if len(h) < 8:
        return []
    body = h[8:]  # after the 4-byte selector
    slots = []
    # each 32-byte (64-hex) word; byte offset = 4 (selector) + 32*i
    nwords = len(body) // 64
    for i in range(nwords):
        word = body[i * 64:(i + 1) * 64]
        try:
            val = int(word, 16)
        except ValueError:
            continue
        if val == 0:
            continue
        if val <= ADDR_MASK:  # high 12 bytes zero -> fits in an address
            slots.append(4 + 32 * i)
        if len(slots) >= MAX_SLOTS:
            break
    return slots


def collect(raw, subject, before_block):
    """raw = {'txlist': [...], 'txlistinternal': [...]} as returned by Etherscan 'result' arrays.
    Keep outbound contract calls the subject itself made before the block, from BOTH the external and
    the internal (trace) lists; merge them, order by block DESCENDING (most recent first), dedup by
    (to, selector) keeping the MOST RECENT call of each shape, and cap. Most-recent is the principled,
    target-agnostic choice: it reflects the account's CURRENT trust relationships and the ABI in force
    near the incident, not a shape it abandoned years earlier."""
    sub = _norm(subject)
    rows = []
    for key in ("txlist", "txlistinternal"):
        for tx in raw.get(key, []):
            if _norm(tx.get("from")) != sub:
                continue
            to = _norm(tx.get("to"))
            if not to:  # contract creation / no callee
                continue
            if str(tx.get("isError", "0")) == "1":
                continue
            try:
                blk = int(tx.get("blockNumber", "0"))
            except (TypeError, ValueError):
                continue
            if blk >= before_block:
                continue
            inp = tx.get("input", "") or tx.get("data", "")
            if not inp.startswith("0x") or len(inp) < 10:
                continue  # no selector -> plain value transfer, nothing to replay
            rows.append((blk, to, inp))
    rows.sort(key=lambda r: r[0], reverse=True)  # most recent first
    seen = set()
    cands = []
    for blk, to, inp in rows:
        selector = inp[:10]
        dedup = (to, selector)
        if dedup in seen:
            continue
        seen.add(dedup)
        cands.append({
            "target": to,
            "data": inp,
            "selector": selector,
            "addrSlots": address_slots(inp),
            "fromBlock": blk,
        })
        if len(cands) >= MAX_CANDIDATES:
            break
    return cands


def fetch(subject, before_block, key_file, chainid=1):
    import urllib.request
    import urllib.parse
    with open(key_file, "r") as f:
        key = f.read().strip()
    raw = {}
    base = "https://api.etherscan.io/v2/api"  # Etherscan API V2 (V1 is deprecated); chainid=1 = mainnet
    for action in ("txlist", "txlistinternal"):
        q = urllib.parse.urlencode({
            "chainid": chainid,
            "module": "account",
            "action": action,
            "address": subject,
            "startblock": 0,
            "endblock": before_block,
            "sort": "desc",
            "apikey": key,
        })
        # The URL (with the key) is built locally and never printed or returned.
        with urllib.request.urlopen(base + "?" + q, timeout=60) as resp:
            payload = json.loads(resp.read().decode())
        raw[action] = payload.get("result", []) if isinstance(payload.get("result"), list) else []
    return raw


def selftest():
    """Deterministic checks of the target-agnostic slot heuristic, so the transform
    is auditable with no network. Vectors are synthetic, not any incident."""
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("ok   " if cond else "FAIL ") + name)
        ok = ok and cond

    A = "0x" + "11" * 20
    B = "0x" + "22" * 20
    sel = "deadbeef"
    # transfer(address,uint256): to @ offset 4; amount (small) also <= mask so flagged (brute-safe).
    enc = sel + A[2:].rjust(64, "0") + (int(5).to_bytes(32, "big")).hex()
    check("transfer: to-slot present", 4 in address_slots("0x" + enc))
    # a 32-byte word with a high bit set (a real uint256 amount) is NOT an address slot.
    big = (1 << 200).to_bytes(32, "big").hex()
    enc2 = sel + A[2:].rjust(64, "0") + big
    check("big-uint not flagged as address", 36 not in address_slots("0x" + enc2))
    check("big-uint: only the address slot", address_slots("0x" + enc2) == [4])
    # nested bytes: release(address token, address to, uint256) -> token@4, to@36 both flagged.
    enc3 = sel + A[2:].rjust(64, "0") + B[2:].rjust(64, "0") + (int(7).to_bytes(32, "big")).hex()
    s3 = address_slots("0x" + enc3)
    check("two-address call: both slots", 4 in s3 and 36 in s3)
    # zero word is never a slot.
    enc4 = sel + ("00" * 32)
    check("zero word not a slot", address_slots("0x" + enc4) == [])
    # plain value transfer (no selector) -> no slots.
    check("no selector -> no slots", address_slots("0x1234") == [])
    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="Target-agnostic history-trust candidate builder.")
    if "--selftest" in sys.argv:
        return selftest()
    ap.add_argument("--subject", required=True)
    ap.add_argument("--before-block", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--raw", help="committed Etherscan export (offline transform)")
    ap.add_argument("--fetch", action="store_true", help="fetch from Etherscan (needs --key-file)")
    ap.add_argument("--key-file", help="file containing the Etherscan API key (never printed)")
    ap.add_argument("--chainid", type=int, default=1, help="Etherscan V2 chain id (1 = mainnet)")
    ap.add_argument("--raw-out", help="where to write the fetched raw export (no key inside)")
    ap.add_argument("--emit-sol", help="also write a GENERATED Solidity candidate loader to this path")
    ap.add_argument("--sol-name", default="History", help="library name for --emit-sol")
    args = ap.parse_args()

    if args.raw:
        with open(args.raw, "r") as f:
            raw = json.load(f)
    elif args.fetch:
        if not args.key_file:
            print("--fetch needs --key-file", file=sys.stderr)
            return 2
        raw = fetch(args.subject, args.before_block, args.key_file, args.chainid)
        if args.raw_out:
            with open(args.raw_out, "w") as f:
                json.dump(raw, f, indent=1, sort_keys=True)
    else:
        print("need --raw FILE or --fetch", file=sys.stderr)
        return 2

    cands = collect(raw, args.subject, args.before_block)
    out = {
        "subject": _norm(args.subject),
        "beforeBlock": args.before_block,
        "note": "history-trust candidates - contracts the subject itself called before the block; "
                "address slots are brute-forced by the replay probe. Target-agnostic; no key/url inside.",
        "candidates": cands,
    }
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print("candidates: %d (subject %s, before block %d) -> %s"
          % (len(cands), _norm(args.subject), args.before_block, args.out))

    if args.emit_sol:
        emit_sol(args.emit_sol, args.sol_name, out)
        print("solidity loader -> %s (library %s)" % (args.emit_sol, args.sol_name))
    return 0


def emit_sol(path, name, out):
    """Write a GENERATED, deterministic Solidity loader for the candidate set. No key/url; pure data,
    regenerated from the committed candidate JSON (itself regenerated offline from the raw export)."""
    cands = out["candidates"]
    L = []
    L.append("// SPDX-License-Identifier: MIT")
    L.append("// GENERATED by fixtures/fork/tools/build_history_candidates.py --emit-sol - DO NOT EDIT.")
    L.append("// subject %s  before block %d  candidates %d" % (out["subject"], out["beforeBlock"], len(cands)))
    L.append("// Each entry is one real call the subject itself made before the block; addrSlots are")
    L.append("// the 160-bit-fitting word offsets a replay probe brute-forces. Target-agnostic.")
    L.append("pragma solidity ^0.8.24;")
    L.append("")
    L.append("library %s {" % name)
    L.append("    function candidates()")
    L.append("        internal")
    L.append("        pure")
    L.append("        returns (address[] memory t, bytes[] memory d, uint256[][] memory s)")
    L.append("    {")
    n = len(cands)
    L.append("        t = new address[](%d);" % n)
    L.append("        d = new bytes[](%d);" % n)
    L.append("        s = new uint256[][](%d);" % n)
    for i, c in enumerate(cands):
        tgt = c["target"]
        # address(uint160(0x00<40hex>)): the leading "00" makes it a 21-byte integer literal, so solc
        # does NOT treat it as an address and does NOT require an EIP-55 checksum (we have no keccak on
        # host to checksum). uint160() keeps the low 20 bytes = exactly the on-chain address.
        L.append("        t[%d] = address(uint160(0x00%s));" % (i, tgt[2:]))
        data_hex = c["data"][2:] if c["data"].startswith("0x") else c["data"]
        L.append('        d[%d] = hex"%s";' % (i, data_hex))
        slots = c["addrSlots"]
        if slots:
            L.append("        { uint256[] memory x = new uint256[](%d);" % len(slots))
            for j, off in enumerate(slots):
                L.append("          x[%d] = %d;" % (j, off))
            L.append("          s[%d] = x; }" % i)
        else:
            L.append("        s[%d] = new uint256[](0);" % i)
    L.append("    }")
    L.append("}")
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


if __name__ == "__main__":
    sys.exit(main())
