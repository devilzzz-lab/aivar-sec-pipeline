#!/usr/bin/env python3
"""Build a trusted Pysa model directory that verifies cleanly.

Pysa's bundled models reference third-party modules (django, yaml, ...). When a
module is not installed, Pysa rejects the whole model file, which silently drops
good stdlib sinks too (for example subprocess and os.system). This script copies
the bundled models plus our own models, then removes ONLY the top-level model
blocks that Pysa reports as unverifiable, and repeats until verification passes.

Usage: pysa_prune_models.py <pyre_check_lib_dir> <our_models_dir> <out_dir>
  Runs `pyre --noninteractive analyze` in the current directory to verify models.
Writes <out_dir>/pruned.json listing every removed block (shown in the report).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ERR_RE = re.compile(r"(?P<file>[^\s:]+\.pysa):(?P<line>\d+)(?::\d+)?[: ]")


def copy_tree(src, dst):
    for root, _dirs, files in os.walk(src):
        for f in files:
            if f.endswith((".pysa", ".config")):
                rel = os.path.relpath(os.path.join(root, f), src)
                target = os.path.join(dst, rel)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copy(os.path.join(root, f), target)


def block_bounds(lines, idx):
    """Return [start, end) of the top-level block containing 0-based line idx."""
    start = idx
    while start > 0 and (lines[start].startswith((" ", "\t", ")")) or lines[start].strip() == ""):
        start -= 1
    # a decorator line belongs to the def below it
    while start > 0 and lines[start - 1].startswith("@"):
        start -= 1
    end = idx + 1
    while end < len(lines) and (lines[end].startswith((" ", "\t", ")")) or lines[end].strip() == ""):
        end += 1
    return start, end


def main():
    lib, ours, out = sys.argv[1:4]
    cmd = ["pyre", "--noninteractive", "analyze", "--save-results-to", tempfile.mkdtemp(prefix="pysa-verify-")]
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    copy_tree(os.path.join(lib, "taint", "common"), os.path.join(out, "common"))
    copy_tree(os.path.join(lib, "taint", "core_privacy_security"), os.path.join(out, "core"))
    copy_tree(ours, os.path.join(out, "ours"))
    fw = os.environ.get("PYSA_FRAMEWORK_MODELS")
    if fw and os.path.isdir(fw):
        copy_tree(fw, os.path.join(out, "frameworks"))  # prunable: only valid if the framework is used
    removed = []
    out_real = os.path.realpath(out)
    for attempt in range(8):
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        text = proc.stdout + "\n" + proc.stderr
        hits = {}
        for m in ERR_RE.finditer(text):
            path = os.path.realpath(os.path.join(os.getcwd(), m.group("file")))
            if path.startswith(out_real + os.sep):
                hits.setdefault(path, set()).add(int(m.group("line")) - 1)
        if not hits:
            break
        for path, idxs in hits.items():
            if os.path.relpath(path, out_real).startswith("ours" + os.sep):
                # never silently drop our own models; fail instead
                for ln in text.splitlines():
                    if path.split("/models/")[-1] in ln or "ours/" in ln:
                        sys.stderr.write(ln[:400] + "\n")
                sys.stderr.write("our own Pysa model failed verification: %s\n" % path)
                sys.exit(3)
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().split("\n")
            spans = sorted({block_bounds(lines, i) for i in idxs if i < len(lines)}, reverse=True)
            for s, e in spans:
                removed.append({"file": os.path.relpath(path, out_real), "line": s + 1,
                                "first_line": lines[s].strip()[:160]})
                lines[s:e] = ["# pruned by pysa_prune_models.py (module not in environment)"]
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
    with open(os.path.join(out, "pruned.json"), "w", encoding="utf-8") as fh:
        json.dump({"removed_blocks": removed, "attempts": attempt + 1}, fh, indent=2)
    print("pruned %d unverifiable model blocks in %d attempts" % (len(removed), attempt + 1))


if __name__ == "__main__":
    main()
