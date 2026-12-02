#!/usr/bin/env python3
"""Short Markdown summary for the GitHub job summary page. The full report is the artifact.

Usage: build_summary.py <report_dir>     (prints Markdown to stdout)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_report import RESULT_ICON, SEV_ICON, cell  # noqa: E402
from common import load_json  # noqa: E402


def main():
    rdir = sys.argv[1]
    v = load_json(os.path.join(rdir, "verdict.json"))
    d = load_json(os.path.join(rdir, "findings.json"))
    print("## Security gate: %s\n" % RESULT_ICON.get(v["result"], v["result"]))
    print("| Severity | All | New |\n|---|---|---|")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        print("| %s | %d | %d |" % (SEV_ICON[s], v["severity_counts"].get(s, 0), v.get("new_severity_counts", {}).get(s, 0)))
    paths = d.get("attack_paths") or []
    print("\n**Attack paths:** %d confirmed, %d plausible\n" % (sum(p["status"] == "CONFIRMED" for p in paths), sum(p["status"] == "PLAUSIBLE" for p in paths)))
    if v["blocking"]:
        print("**Top blocking reasons:**\n")
        for b in v["blocking"][:10]:
            print("- %s %s" % (b["code"], cell(b["message"], 220)))
        if len(v["blocking"]) > 10:
            print("- ... and %d more" % (len(v["blocking"]) - 10))
    print("\nFull detail: download the **security-report** artifact and open `Report/report.md`.")


if __name__ == "__main__":
    main()
