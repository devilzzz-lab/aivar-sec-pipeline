#!/usr/bin/env python3
"""Record how a scanner run ended, so the gate can tell 'ran clean' from 'did not run'.

Usage: write_status.py <status.json> <tool> <version> <exit_code> <output_file> <ok_codes_csv> [stage_note]

status is 'ok' only if the exit code is in ok_codes AND the output file exists and
parses as JSON (all scanners are asked for JSON output).
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import sha256_file, write_json  # noqa: E402


def main():
    status_path, tool, version, exit_code, output, ok_codes = sys.argv[1:7]
    note = sys.argv[7] if len(sys.argv) > 7 else ""
    code = int(exit_code)
    ok_set = {int(x) for x in ok_codes.split(",") if x != ""}
    problems = []
    digest = None
    if code not in ok_set:
        problems.append("exit code %d not in accepted set %s" % (code, sorted(ok_set)))
    if not os.path.isfile(output):
        problems.append("output file missing")
    else:
        try:
            with open(output, "r", encoding="utf-8") as fh:
                json.load(fh)
            digest = sha256_file(output)
        except (ValueError, UnicodeDecodeError) as exc:
            problems.append("output is not valid JSON: %s" % exc)
    write_json(status_path, {
        "tool": tool,
        "version": version,
        "exit_code": code,
        "status": "ok" if not problems else "failed",
        "problems": problems,
        "output": os.path.basename(output),
        "output_sha256": digest,
        "note": note,
        "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    print("%s: %s %s" % (tool, "ok" if not problems else "FAILED", "; ".join(problems)))
    # Do not fail the step here; the gate decides. A failed status is visible and blocks.


if __name__ == "__main__":
    main()
