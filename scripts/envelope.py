#!/usr/bin/env python3
"""Combine per-target outputs (one per lockfile / Go module) into one JSON envelope.

Usage: envelope.py <out.json> <tool> [<target>=<file> ...]
Each file may be one JSON document or a stream of documents (govulncheck, staticcheck).
A target whose file is missing or invalid is recorded as an error, and the
envelope exit code (via 'errors') lets the normalizer mark the tool as failed.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load_json_any, write_json  # noqa: E402


def main():
    out, tool = sys.argv[1], sys.argv[2]
    runs, errors = [], []
    for arg in sys.argv[3:]:
        target, _, path = arg.partition("=")
        try:
            runs.append({"target": target, "data": load_json_any(path)})
        except (ValueError, OSError) as exc:
            errors.append({"target": target, "error": str(exc)[:300]})
    write_json(out, {"envelope": 1, "tool": tool, "runs": runs, "errors": errors})
    print("%s: %d targets, %d errors" % (tool, len(runs), len(errors)))
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
