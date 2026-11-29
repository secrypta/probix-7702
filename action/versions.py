#!/usr/bin/env python3
"""Strict release check: the probix-7702 library the user's tests import (forge install) must be the
same release as the action ref that runs the gate. Compares sha256 of gate/run-gate.sh and every
file under src/core/. Exit 0 = same release, 2 = missing or different (with a fix hint).
Usage: versions.py <action_dir> <lib_dir>"""
import hashlib
import os
import sys


def digest(base):
    files = [os.path.join("gate", "run-gate.sh")]
    core = os.path.join(base, "src", "core")
    for root, _d, names in os.walk(core):
        files += [os.path.relpath(os.path.join(root, n), base) for n in names]
    out = {}
    for rel in sorted(set(files)):
        p = os.path.join(base, rel)
        if os.path.isfile(p):
            out[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    return out


def main():
    action_dir, lib_dir = sys.argv[1], sys.argv[2]
    hint = "forge install secrypta/probix-7702@<tag>, and pin the action to the same <tag>"
    if not os.path.isfile(os.path.join(lib_dir, "src", "core", "ProbixBase.sol")):
        print(f"::error title=probix-7702::probix-7702 library not found at '{os.path.relpath(lib_dir)}' "
              f"(set probix-lib, or run: {hint})")
        return 2
    a, b = digest(action_dir), digest(lib_dir)
    diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    if diff:
        print(f"::error title=probix-7702::the probix-7702 library and the action are different releases "
              f"({len(diff)} file(s) differ, e.g. {', '.join(diff[:3])}); {hint}")
        return 2
    print(f"probix-7702: library and action are the same release ({len(a)} files checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
