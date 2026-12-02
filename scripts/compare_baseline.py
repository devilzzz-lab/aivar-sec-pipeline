#!/usr/bin/env python3
"""Mark each finding NEW or EXISTING against the approved baseline.

Usage: compare_baseline.py <findings.json> <baseline.json> <output_comparison.json>

The baseline file is read from the TRUSTED checkout, so a PR cannot add its own
findings to it. A baseline entry whose target_date has passed is no longer
grandfathered: its finding is treated as NEW again.
"""
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, write_json  # noqa: E402


def parse_date(s):
    return datetime.date.fromisoformat(str(s))


def main():
    if len(sys.argv) != 4:
        die("usage: compare_baseline.py <findings.json> <baseline.json> <out.json>")
    fpath, bpath, out = sys.argv[1:4]
    doc = load_json(fpath)
    baseline = load_json(bpath, default={"approved": []}) or {"approved": []}
    today = datetime.date.today()

    entries, problems = {}, []
    for e in baseline.get("approved", []):
        try:
            if not e.get("finding_id") or not e.get("owner") or not e.get("approved_by") or not e.get("target_date"):
                raise ValueError("missing finding_id/owner/approved_by/target_date")
            entries[e["finding_id"]] = e
        except (ValueError, AttributeError) as exc:
            problems.append("malformed baseline entry: %s" % exc)

    seen, expired = set(), []
    counts = {"NEW": 0, "EXISTING": 0}
    for f in doc["findings"]:
        e = entries.get(f["finding_id"])
        if e is None:
            f["baseline_state"] = "NEW"
        else:
            seen.add(f["finding_id"])
            try:
                if parse_date(e["target_date"]) < today:
                    f["baseline_state"] = "NEW"
                    expired.append(f["finding_id"])
                else:
                    f["baseline_state"] = "EXISTING"
            except ValueError:
                f["baseline_state"] = "NEW"
                problems.append("bad target_date for %s" % f["finding_id"])
        counts[f["baseline_state"]] += 1

    resolved = sorted(set(entries) - seen)
    doc["baseline"] = {
        "counts": counts,
        "resolved_finding_ids": resolved,
        "expired_target_dates": expired,
        "problems": problems,
        "baseline_size": len(entries),
    }
    write_json(fpath, doc)
    write_json(out, doc["baseline"])
    print("baseline: %d new, %d existing, %d resolved" % (counts["NEW"], counts["EXISTING"], len(resolved)))


if __name__ == "__main__":
    main()
