#!/usr/bin/env python3
"""Print scan targets of one kind, one per line, relative to the scan root.

Usage: list_targets.py <detect.json> <kind>
kinds: tf-files, cfn-files, k8s-files, iac-policy-files, requirements, npm-locks,
       go-modules, python-roots

Every path is validated: relative, no '..', no control characters, no newline.
Anything suspicious is refused (exit 2) instead of being passed to a shell.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json  # noqa: E402

SAFE = re.compile(r"^[A-Za-z0-9._/@+\- ]+$")


def check(p):
    if not p or p.startswith("/") or ".." in p.split("/") or not SAFE.match(p):
        die("refusing unsafe path: %r" % p)
    return p


def main():
    det = load_json(sys.argv[1])
    kind = sys.argv[2]
    files = det.get("files", {})
    out = []
    if kind == "tf-files":
        out = [f for f in files.get("terraform", []) if f.endswith((".tf", ".tf.json"))]
    elif kind == "cfn-files":
        out = list(files.get("cloudformation", []))
    elif kind == "k8s-files":
        out = list(files.get("kubernetes", []))
    elif kind == "iac-policy-files":
        out = [f for f in files.get("terraform", []) if f.endswith(".tf")] + list(files.get("kubernetes", []))
    elif kind == "requirements":
        out = [f for f in files.get("python", [])
               if os.path.basename(f).lower().startswith("requirements") and f.endswith(".txt")]
    elif kind == "npm-locks":
        out = [f for f in files.get("javascript", []) if os.path.basename(f) == "package-lock.json"]
    elif kind == "go-modules":
        out = sorted({os.path.dirname(f) or "." for f in files.get("go", []) if os.path.basename(f) == "go.mod"})
    elif kind == "python-roots":
        out = sorted({f.split("/")[0] if "/" in f else "." for f in files.get("python", []) if f.endswith(".py")})
    else:
        die("unknown kind %s" % kind)
    for p in sorted(set(out)):
        print(check(p))


if __name__ == "__main__":
    main()
