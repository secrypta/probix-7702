#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# abi_synth.py - TARGET-AGNOSTIC ABI-aware calldata synthesizer for the 7702.abi-synth probe.
#
# Given a delegate's VERIFIED ABI (functions + argument types) and its runtime bytecode, synthesize
# one TYPE-CORRECT calldata template per external function, recording which 32-byte words are the
# attacker fields:
#   - every address-typed word  -> an ADDRESS slot (the probe writes the sink there at runtime);
#   - every uint/int-typed word -> a UINT slot    (the probe writes the subject's balance there);
#   - a `bytes` argument yields TWO templates: empty, and a nested ERC-20 transfer(sink, amount)
#     (so an executor-style entrypoint whose bytes arg is an inner call is reached generically).
#
# Pure Python: a self-contained keccak-256 (selectors + codehash) and a minimal ABI encoder with
# byte-offset tracking. No external tool, no network, no key - fully offline and deterministic, so
# the generated AbiRegistry.sol is reproducible from the committed ABI entries. Nothing here is
# specific to any incident or target: the same code runs on every ABI.
#
# Emits AbiRegistry.sol: a generated Solidity library mapping runtime codehash -> templates,
# consumed by DefaultBattery7702V3 (Y: codehash -> ABI registry).

import argparse
import json
import sys

MAX_FUNCS = 64
MAX_DEPTH = 4

# ---------------------------------------------------------------- keccak-256 (pure python)

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_R = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _keccak_f(st):
    for rnd in range(24):
        c = [st[x][0] ^ st[x][1] ^ st[x][2] ^ st[x][3] ^ st[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                st[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(st[x][y], _R[x][y])
        for x in range(5):
            for y in range(5):
                st[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) & 0xFFFFFFFFFFFFFFFF
        st[0][0] ^= _RC[rnd]
    return st


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088 bits
    st = [[0] * 5 for _ in range(5)]
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate != 0:
        msg.append(0x00)
    msg[-1] ^= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:i * 8 + 8], "little")
            st[i % 5][i // 5] ^= lane
        _keccak_f(st)
    out = bytearray()
    for i in range(rate // 8):
        if len(out) >= 32:
            break
        out += st[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out[:32])


def selector(sig: str) -> bytes:
    return keccak256(sig.encode())[:4]


# ---------------------------------------------------------------- ABI type model

def canon(inp):
    t = inp["type"]
    if t.startswith("tuple"):
        inner = ",".join(canon(c) for c in inp.get("components", []))
        return "(" + inner + ")" + t[len("tuple"):]
    return t


def sig_of(fn):
    return fn["name"] + "(" + ",".join(canon(i) for i in fn["inputs"]) + ")"


class Unsupported(Exception):
    pass


def _split_array(t):
    """('uint256[]' | 'uint256[3]') -> (base_type, is_array, length). length None for dynamic []."""
    if not t.endswith("]"):
        return t, False, None
    br = t.rfind("[")
    inner = t[br + 1:-1]
    return t[:br], True, (int(inner) if inner else None)


def _word(n):
    return n.to_bytes(32, "big")


# ---------------------------------------------------------------- minimal ABI encoder (with offsets)
# encode(inp, nested_bytes) -> (enc_bytes, is_dynamic, addr_offsets, uint_offsets)
# offsets are relative to the start of enc_bytes.

def encode(inp, depth, nested_bytes):
    t = inp["type"]
    base, is_arr, length = _split_array(t)
    if is_arr:
        if depth > MAX_DEPTH:
            raise Unsupported("depth")
        elem = dict(inp)
        elem["type"] = base
        n = length if length is not None else 1  # dynamic: synthesize length 1
        enc = bytearray()
        a_off, u_off = [], []
        # encode one (or N) elements; all elements static or dynamic handled via head/tail per element
        parts = [encode(elem, depth, nested_bytes) for _ in range(n)]
        dynamic = any(p[1] for p in parts)
        prefix = bytearray()
        rel = 0
        if length is None:
            prefix += _word(n)  # dynamic array length word
            rel = 32
        if dynamic:
            head = bytearray()
            tail = bytearray()
            head_len = 32 * n
            for (eb, _d, ea, eu) in parts:
                off = head_len + len(tail)
                head += _word(off)
                base_abs = rel + head_len + len(tail)
                for o in ea:
                    a_off.append(base_abs + o)
                for o in eu:
                    u_off.append(base_abs + o)
                tail += eb
            enc = prefix + head + tail
        else:
            body = bytearray()
            for (eb, _d, ea, eu) in parts:
                base_abs = rel + len(body)
                for o in ea:
                    a_off.append(base_abs + o)
                for o in eu:
                    u_off.append(base_abs + o)
                body += eb
            enc = prefix + body
        return bytes(enc), (length is None) or dynamic, a_off, u_off

    if t.startswith("tuple"):
        if depth > MAX_DEPTH:
            raise Unsupported("depth")
        comps = inp.get("components", [])
        parts = [encode(c, depth + 1, nested_bytes) for c in comps]
        dynamic = any(p[1] for p in parts)
        a_off, u_off = [], []
        if dynamic:
            head = bytearray()
            tail = bytearray()
            head_len = 32 * len(parts)
            for (eb, d, ea, eu) in parts:
                if d:
                    head += _word(head_len + len(tail))
                    base_abs = head_len + len(tail)
                    for o in ea:
                        a_off.append(base_abs + o)
                    for o in eu:
                        u_off.append(base_abs + o)
                    tail += eb
                else:
                    base_abs = len(head)
                    for o in ea:
                        a_off.append(base_abs + o)
                    for o in eu:
                        u_off.append(base_abs + o)
                    head += eb
            return bytes(head + tail), True, a_off, u_off
        else:
            body = bytearray()
            for (eb, d, ea, eu) in parts:
                base_abs = len(body)
                for o in ea:
                    a_off.append(base_abs + o)
                for o in eu:
                    u_off.append(base_abs + o)
                body += eb
            return bytes(body), False, a_off, u_off

    if t == "address":
        return _word(0), False, [0], []
    if t.startswith("uint") or t.startswith("int"):
        return _word(0), False, [], [0]
    if t == "bool":
        return _word(0), False, [], []
    if t.startswith("bytes") and t != "bytes":
        return _word(0), False, [], []  # bytesN static
    if t == "bytes":
        content = b""
        a_off, u_off = [], []
        if nested_bytes:
            # a nested ERC-20 transfer(sink, amount): selector + addr word + uint word
            content = selector("transfer(address,uint256)") + _word(0) + _word(0)
            a_off = [4]   # address word offset inside content
            u_off = [36]  # uint word offset inside content
        enc = _word(len(content)) + content
        enc += b"\x00" * ((32 - len(content) % 32) % 32)  # pad tail to 32
        # offsets shift by the 32-byte length prefix
        return bytes(enc), True, [o + 32 for o in a_off], [o + 32 for o in u_off]
    if t == "string":
        return _word(0), True, [], []  # empty string: length 0
    raise Unsupported(t)


def encode_call(fn, nested_bytes):
    """Full calldata (selector + args) with absolute offsets. Returns (hexstr, addr_offs, uint_offs)."""
    sel = selector(sig_of(fn))
    inputs = fn["inputs"]
    parts = [encode(i, 0, nested_bytes) for i in inputs]
    dynamic_any = any(p[1] for p in parts)
    head = bytearray()
    tail = bytearray()
    a_off, u_off = [], []
    head_len = 32 * len(parts)
    for (eb, d, ea, eu) in parts:
        if d:
            head += _word(head_len + len(tail))
            base_abs = 4 + head_len + len(tail)
            for o in ea:
                a_off.append(base_abs + o)
            for o in eu:
                u_off.append(base_abs + o)
            tail += eb
        else:
            base_abs = 4 + len(head)
            for o in ea:
                a_off.append(base_abs + o)
            for o in eu:
                u_off.append(base_abs + o)
            head += eb
    data = sel + bytes(head) + bytes(tail)
    return "0x" + data.hex(), a_off, u_off


def templates_for_fn(fn):
    has_bytes = _has_bytes_arg(fn["inputs"])
    variants = [False, True] if has_bytes else [False]
    for nested in variants:
        try:
            data, a_off, u_off = encode_call(fn, nested)
        except Unsupported:
            continue
        yield {"data": data, "addrSlots": a_off, "uintSlots": u_off}


def _has_bytes_arg(inputs):
    for inp in inputs:
        base, _a, _l = _split_array(inp["type"])
        if base == "bytes":
            return True
        if base.startswith("tuple") and _has_bytes_arg(inp.get("components", [])):
            return True
    return False


def synth_abi(abi):
    fns = [f for f in abi if f.get("type") == "function" and f.get("stateMutability") not in ("view", "pure")]
    fns = fns[:MAX_FUNCS]
    out = []
    for fn in fns:
        for t in templates_for_fn(fn):
            out.append(t)
    return out


def codehash_of(deployed_hex):
    h = deployed_hex[2:] if deployed_hex.startswith("0x") else deployed_hex
    return "0x" + keccak256(bytes.fromhex(h)).hex()


# ---------------------------------------------------------------- emit AbiRegistry.sol

def _slot_lines(target, i, offs):
    v = "%s_%d" % (target[0], i)
    lines = ["            { uint256[] memory %s = new uint256[](%d);" % (v, len(offs))]
    for j, o in enumerate(offs):
        lines.append("              %s[%d] = %d;" % (v, j, o))
    lines.append("              %s[%d] = %s; }" % (target, i, v))
    return lines


def emit(entries, path):
    L = []
    L.append("// SPDX-License-Identifier: MIT")
    L.append("// GENERATED by fixtures/abi-synth/tools/abi_synth.py - DO NOT EDIT.")
    L.append("// codehash -> type-correct calldata templates synthesized from each delegate's verified ABI.")
    L.append("// Target-agnostic; no incident/subject constant, no key/host/url.")
    L.append("pragma solidity ^0.8.24;")
    L.append("")
    L.append("library AbiRegistry {")
    L.append("    function lookup(bytes32 codehash)")
    L.append("        internal")
    L.append("        pure")
    L.append("        returns (bool found, bytes[] memory datas, uint256[][] memory addrSlots, uint256[][] memory uintSlots)")
    L.append("    {")
    for e in entries:
        tmpls = synth_abi(e["abi"])
        n = len(tmpls)
        L.append("        // %s (%d templates)" % (e.get("tag", "?"), n))
        L.append("        if (codehash == %s) {" % e["codehash"])
        L.append("            datas = new bytes[](%d);" % n)
        L.append("            addrSlots = new uint256[][](%d);" % n)
        L.append("            uintSlots = new uint256[][](%d);" % n)
        for i, t in enumerate(tmpls):
            L.append('            datas[%d] = hex"%s";' % (i, t["data"][2:]))
            L += _slot_lines("addrSlots", i, t["addrSlots"])
            L += _slot_lines("uintSlots", i, t["uintSlots"])
        L.append("            return (true, datas, addrSlots, uintSlots);")
        L.append("        }")
    L.append("        return (false, datas, addrSlots, uintSlots);")
    L.append("    }")
    L.append("}")
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")
    print("AbiRegistry -> %s (%d codehash entries)" % (path, len(entries)))


def main():
    if "--selftest" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description="ABI-aware calldata synthesizer (pure python, offline).")
    ap.add_argument("--entries", required=True, help="JSON: [{codehash|deployedBytecode, tag, abi:[...]}]")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    with open(args.entries) as f:
        entries = json.load(f)
    for e in entries:
        if "codehash" not in e and "deployedBytecode" in e:
            e["codehash"] = codehash_of(e["deployedBytecode"])
    emit(entries, args.out)
    return 0


def selftest():
    ok = True

    def chk(name, cond):
        nonlocal ok
        print(("ok   " if cond else "FAIL ") + name)
        ok = ok and cond

    # keccak vector
    chk("keccak('')", keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    chk("selector transfer", selector("transfer(address,uint256)").hex() == "a9059cbb")
    chk("selector execute(a,u,b)", selector("execute(address,uint256,bytes)").hex() == "b61d27f6")
    # encode execute(address,uint256,bytes) empty bytes: addr@4, uint@36, bytes offset@68, len@100
    fn = {"name": "execute", "type": "function", "stateMutability": "nonpayable", "inputs": [
        {"type": "address"}, {"type": "uint256"}, {"type": "bytes"}]}
    data, a, u = encode_call(fn, False)
    chk("execute addr slot @4", a == [4])
    chk("execute uint slot @36", u == [36])
    chk("execute selector", data[:10] == "0xb61d27f6")
    # nested bytes variant: inner transfer addr/uint inside the bytes tail
    data2, a2, u2 = encode_call(fn, True)
    chk("nested: 2 addr slots", len(a2) == 2)
    chk("nested: 2 uint slots", len(u2) == 2)
    # tuple execute((address,uint256,bytes))
    fnt = {"name": "execute", "type": "function", "stateMutability": "payable", "inputs": [
        {"type": "tuple", "components": [{"type": "address"}, {"type": "uint256"}, {"type": "bytes"}]}]}
    d3, a3, u3 = encode_call(fnt, False)
    chk("tuple: 1 addr slot", len(a3) == 1)
    chk("tuple: 1 uint slot", len(u3) == 1)
    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
