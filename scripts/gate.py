#!/usr/bin/env python3
"""Final required check. Fails closed.

Usage: gate.py <verdict.json>
Env:   NEEDS_JSON  = toJSON(needs)               (result of every upstream job)
       DETECT_JSON = toJSON(needs.detect.outputs) (which stacks were detected)

Passes only if:
  - every always-on job succeeded,
  - every conditional job either succeeded, or was skipped BECAUSE its stack was
    not detected (a skipped job for a detected stack is a failure, never a pass),
  - the policy verdict exists and is not FAIL.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load_json  # noqa: E402

CONDITIONAL = {
    "checkov": ["iac"], "kics": ["iac"], "tflint": ["terraform"], "cloudformation": ["cfn"],
    "kubescape": ["kubernetes"], "conftest": ["terraform", "kubernetes"], "python": ["python"],
    "pysa": ["python"], "javascript": ["javascript"], "go": ["go"],
}


def main():
    needs = json.loads(os.environ.get("NEEDS_JSON") or "{}")
    flags = json.loads(os.environ.get("DETECT_JSON") or "{}")
    problems = []
    if not needs:
        problems.append("no upstream job results were provided")
    if (needs.get("detect") or {}).get("result") != "success":
        problems.append("stack detection did not succeed, so the required scan set is unknown")
    for job, info in sorted(needs.items()):
        res = info.get("result")
        if res == "success":
            continue
        if res == "skipped" and job in CONDITIONAL:
            if not any(flags.get(f) == "true" for f in CONDITIONAL[job]):
                continue
            problems.append("job '%s' was skipped although its stack was detected" % job)
            continue
        problems.append("job '%s' ended as '%s'" % (job, res))
    verdict = load_json(sys.argv[1], default=None) if len(sys.argv) > 1 and os.path.isfile(sys.argv[1]) else None
    if not verdict:
        problems.append("policy verdict missing (report job did not complete)")
    elif verdict.get("result") == "FAIL":
        for b in verdict.get("blocking", []):
            problems.append("%s: %s" % (b["code"], b["message"]))
    if problems:
        print("SECURITY GATE: FAIL (%d reasons). Download the 'security-report' artifact and open Report/report.md." % len(problems))
        for p in problems[:60]:
            print("::error::" + p.replace("\n", " ")[:300])
        sys.exit(1)
    print("SECURITY GATE: %s" % verdict["result"])


if __name__ == "__main__":
    main()
