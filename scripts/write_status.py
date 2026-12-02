#!/usr/bin/env python3
"""Record how a scanner run ended, so the gate can tell 'ran clean' from 'did not run'.

Usage: write_status.py <status.json> <tool> <version> <exit_code> <output_file> <ok_codes_csv> [note]
Optional env: TOOL_STARTED (epoch seconds), TOOL_NETWORK, TOOL_COMMAND.

status is 'ok' only if the exit code is accepted AND the output exists and parses
as JSON (a single document or a stream of JSON documents).
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load_json_any, sha256_file, write_json  # noqa: E402


def main():
    status_path, tool, version, exit_code, output, ok_codes = sys.argv[1:7]
    note = sys.argv[7] if len(sys.argv) > 7 else ""
    code = int(exit_code)
    ok_set = {int(x) for x in ok_codes.split(",") if x != ""}
    problems, digest = [], None
    if code not in ok_set:
        problems.append("exit code %d is not an accepted result code %s" % (code, sorted(ok_set)))
    if not os.path.isfile(output):
        problems.append("result file was not produced")
    elif os.path.getsize(output) == 0:
        problems.append("result file is empty")
    else:
        try:
            load_json_any(output)
            digest = sha256_file(output)
        except ValueError as exc:
            problems.append("result is not valid JSON: %s" % str(exc)[:200])
    stderr_tail = ""
    errf = os.path.join(os.path.dirname(status_path), "stderr.txt")
    if problems and os.path.isfile(errf):
        with open(errf, "r", encoding="utf-8", errors="replace") as fh:
            stderr_tail = fh.read()[-1500:]
    now = int(time.time())
    started = int(os.environ.get("TOOL_STARTED") or now)
    write_json(status_path, {
        "tool": tool,
        "version": version,
        "exit_code": code,
        "status": "ok" if not problems else "failed",
        "problems": problems,
        "output": os.path.basename(output),
        "output_sha256": digest,
        "note": note,
        "network": os.environ.get("TOOL_NETWORK", "unknown"),
        "command": (os.environ.get("TOOL_COMMAND") or "")[:600],
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "duration_seconds": max(0, now - started),
        "stderr_tail": stderr_tail,
        "runner_job": os.environ.get("GITHUB_JOB"),
    })
    print("%s %s: %s %s" % (tool, version, "ok" if not problems else "FAILED", "; ".join(problems)))


if __name__ == "__main__":
    main()
