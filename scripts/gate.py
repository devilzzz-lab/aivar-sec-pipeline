#!/usr/bin/env python3
"""Final required check. Fails closed.

Usage: gate.py <verdict.json>      (env NEEDS_JSON = toJSON(needs))

Passes only if every upstream job succeeded (a skipped or cancelled scan job is
NOT a pass) and the policy verdict is not FAIL.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load_json  # noqa: E402


def main():
    needs = json.loads(os.environ.get("NEEDS_JSON") or "{}")
    problems = []
    if not needs:
        problems.append("no upstream job results were provided")
    for job, info in sorted(needs.items()):
        if info.get("result") != "success":
            problems.append("job '%s' ended as '%s'" % (job, info.get("result")))
    verdict = load_json(sys.argv[1], default=None) if len(sys.argv) > 1 else None
    if not verdict:
        problems.append("policy verdict missing")
    elif verdict.get("result") == "FAIL":
        for b in verdict.get("blocking", []):
            problems.append("%s: %s" % (b["code"], b["message"]))
    if problems:
        print("SECURITY GATE: FAIL")
        for p in problems:
            print("::error::" + p.replace("\n", " ")[:300])
        sys.exit(1)
    print("SECURITY GATE: %s" % verdict["result"])


if __name__ == "__main__":
    main()
