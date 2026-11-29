#!/usr/bin/env python3
"""Job summary + step outputs from the gate's JSON report(s). Stdlib only.
Lists VULNERABLE subjects separately from ERROR / no-verdict ones (exit 1 means "not SAFE", not
necessarily "vulnerable"). Rewrites the reports so they carry no absolute runner paths.
Usage: summary.py <offline.json> [<replay.json>|-] <offline_rc> <replay_rc|skipped>"""
import json
import os
import sys

BOUNDARY = "SAFE means no probe in this battery drained it, not a proof of security."


def scrub(path):
    """Drop absolute runner paths from a report (workspace / temp prefixes -> relative)."""
    if not path or not os.path.isfile(path):
        return None
    text = open(path).read()
    for var in ("GITHUB_WORKSPACE", "RUNNER_TEMP", "HOME"):
        pre = os.environ.get(var)
        if pre:
            text = text.replace(pre.rstrip("/") + "/", "").replace(pre, ".")
    open(path, "w").write(text)
    return json.loads(text)


def rows(rep):
    vul, err, ok = [], [], []
    for s in rep.get("subjects", []):
        v = s.get("verdict")
        (vul if v == "VULNERABLE" else ok if v == "SAFE" else err).append(s)
    return vul, err, ok


def main():
    off_path, rep_path, off_rc, rep_rc = sys.argv[1:5]
    off = scrub(off_path)
    rep = scrub(rep_path) if rep_path != "-" else None
    lines = ["### probix-7702", ""]
    vul_n = err_n = 0
    for name, r, rc in (("offline gate", off, off_rc), ("fork replay", rep, rep_rc)):
        if name == "fork replay" and rc == "skipped":
            lines += ["**fork replay:** skipped (no fork-url).", ""]
            continue
        if r is None:
            lines += [f"**{name}:** no report (exit {rc}: environment / input error, see the log).", ""]
            continue
        t = r.get("toolchain", {})
        vul, err, ok = rows(r)
        vul_n += len(vul)
        err_n += len(err)
        lines += [f"**{name}:** pass={r['result']['pass']} (exit {rc}) · {r.get('tool', 'probix-7702')} "
                  f"{r.get('version', '')} · forge {t.get('forge_version', '?')} · solc {t.get('solc', '?')}", ""]
        lines += ["| subject | expected | verdict | outcome |", "|---|---|---|---|"]
        lines += [f"| {s['id']} | {s.get('expected') or '?'} | {s.get('verdict') or 'none'} | {s.get('outcome')} |"
                  for s in r.get("subjects", [])]
        if vul:
            lines += ["", "VULNERABLE (a probe drained it): " + ", ".join(s["id"] for s in vul)]
        if err:
            lines += ["", "Not SAFE but not a drain (ERROR / no verdict): " + ", ".join(s["id"] for s in err)]
        lines += [""]
    lines += [BOUNDARY]
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as fh:
            fh.write(f"vulnerable={vul_n}\nnot-safe={vul_n + err_n}\n")


if __name__ == "__main__":
    main()
