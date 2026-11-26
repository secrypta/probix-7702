#!/usr/bin/env python3
"""Deterministically transform a committed Foundry RPC cache into an anvil --load-state file.

Why: `make replay` against a live RPC is the reference. For a fully OFFLINE replay (no network,
no key) we need anvil to serve the fork block locally. A fork `anvil --dump-state` does NOT capture
the lazily-loaded forked accounts, but the committed Foundry RPC cache DOES (code + storage of every
account the replay touches, at the pinned block). This script converts that cache into the anvil
load-state schema so `anvil --load-state <out>` reproduces the block offline.

Properties (for the rigor conditions):
  - PURE and deterministic: output depends only on the input cache (sorted keys, fixed separators),
    so it is regenerable and diffable in CI; it is never hand-edited.
  - carries NO endpoint host or URL: the cache's `meta.hosts` is dropped entirely; only public
    chain data (block env, account code/balance/nonce/storage) is emitted.

Usage: gen_anvil_state.py <rpc-cache-file> <out-state-file>
"""
import json
import sys


def _to_int(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        return int(v, 16) if v.startswith("0x") else int(v)
    raise TypeError(f"unexpected numeric: {v!r}")


def _raw_code(code):
    """Recover the RAW deployed bytecode anvil expects from the cache's code field.

    The Foundry cache stores code in revm's internal forms:
      - {'LegacyAnalyzed': {'bytecode': '0x..', 'original_len': N, ...}}: the bytecode is the
        jumpdest-ANALYZED form, padded past the deployed length; truncate to original_len so the
        extcodehash matches the real chain (the codehash pins in the replay verify this offline).
      - {'Eip7702': {'raw': '0xef0100..'}}: use the 23-byte delegation designator as the code.
      - a plain hex string, or empty/None -> '0x'.
    """
    if code is None:
        return "0x"
    if isinstance(code, str):
        return code or "0x"
    if isinstance(code, dict):
        if "LegacyAnalyzed" in code:
            la = code["LegacyAnalyzed"]
            hexbytes = la["bytecode"]
            body = hexbytes[2:] if hexbytes.startswith("0x") else hexbytes
            n = int(la["original_len"])
            return "0x" + body[: 2 * n]
        if "Eip7702" in code:
            return code["Eip7702"]["raw"]
        # unknown single-key wrapper: fall through to its 'bytecode'/'raw' if present
        inner = next(iter(code.values()))
        if isinstance(inner, dict) and "bytecode" in inner:
            return inner["bytecode"]
    raise TypeError(f"unrecognized code form: {type(code)}")


def transform(cache: dict) -> dict:
    block_env = cache["meta"]["block_env"]  # public chain data only; meta.hosts is intentionally dropped
    accounts_in = cache.get("accounts", {})
    storage_in = cache.get("storage", {})

    accounts_out = {}
    for addr in sorted(accounts_in):
        a = accounts_in[addr]
        accounts_out[addr] = {
            "nonce": _to_int(a.get("nonce", 0)),
            "balance": a["balance"] if str(a["balance"]).startswith("0x") else hex(int(a["balance"])),
            "code": _raw_code(a.get("code")),
            # storage lives in a separate map in the cache; fold it back per account (sorted).
            "storage": {k: storage_in[addr][k] for k in sorted(storage_in.get(addr, {}))},
        }

    number = _to_int(block_env["number"])
    return {
        "block": block_env,
        "accounts": accounts_out,
        "best_block_number": number,
        "blocks": [],
        "transactions": [],
        "historical_states": None,
    }


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("usage: gen_anvil_state.py <rpc-cache-file> <out-state-file>\n")
        return 2
    with open(sys.argv[1]) as f:
        cache = json.load(f)
    out = transform(cache)
    with open(sys.argv[2], "w") as f:
        json.dump(out, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
