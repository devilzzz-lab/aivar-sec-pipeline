#!/usr/bin/env python3
"""Content-based stack detection. Reads files only; never executes anything.

Usage: detect_stacks.py <scan_root> <output.json> [--exclude <relative_path> ...]

Writes a manifest with, per stack, whether it was detected and WHY (file list).
Fails closed: any error exits non-zero so the gate cannot treat it as 'no stacks'.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, write_json  # noqa: E402

SKIP_DIRS = {".git", "node_modules", ".terraform", "vendor", "__pycache__", ".venv", "venv"}
MAX_SNIFF = 64 * 1024
MAX_REASONS = 25

PY_NAMES = {"pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "pipfile", "poetry.lock", "uv.lock", "pipfile.lock"}
JS_NAMES = {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"}
GO_NAMES = {"go.mod", "go.sum"}
TF_NAMES = {".terraform.lock.hcl"}

CFN_RE = re.compile(r"AWSTemplateFormatVersion|Transform:\s*['\"]?AWS::Serverless|\"AWSTemplateFormatVersion\"")
CFN_RES_RE = re.compile(r"(^|\s)Type:\s*['\"]?AWS::[A-Za-z0-9]+::[A-Za-z0-9]+|\"Type\"\s*:\s*\"AWS::")
K8S_API_RE = re.compile(r"^apiVersion:\s*\S+", re.M)
K8S_KIND_RE = re.compile(r"^kind:\s*\S+", re.M)


def sniff(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_SNIFF)
    except OSError:
        return ""


def main():
    args = sys.argv[1:]
    if len(args) < 2:
        die("usage: detect_stacks.py <scan_root> <output.json> [--exclude path ...]")
    root, out = args[0], args[1]
    excludes = []
    rest = args[2:]
    while rest:
        if rest[0] == "--exclude" and len(rest) > 1:
            excludes.append(rest[1].strip("/"))
            rest = rest[2:]
        else:
            die("unknown argument %r" % rest[0])
    if not os.path.isdir(root):
        die("scan root %s is not a directory" % root)

    stacks = {k: [] for k in (
        "terraform", "cloudformation", "cdk", "kubernetes", "helm", "kustomize",
        "docker", "python", "javascript", "go", "github_actions")}
    lockfiles = []
    file_count = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS
                       and not any((rel_dir + "/" + d).strip("/") == e for e in excludes)]
        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            rel = (rel_dir + "/" + name).strip("/")
            low = name.lower()
            file_count += 1

            if low.endswith(".tf") or low.endswith(".tf.json") or low in TF_NAMES:
                stacks["terraform"].append(rel)
            if low == "cdk.json":
                stacks["cdk"].append(rel)
            if low == "chart.yaml":
                stacks["helm"].append(rel)
            if low in ("kustomization.yaml", "kustomization.yml"):
                stacks["kustomize"].append(rel)
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                stacks["docker"].append(rel)
            if low in PY_NAMES or low.endswith(".py") or (low.startswith("requirements") and low.endswith(".txt")):
                stacks["python"].append(rel)
            if low in JS_NAMES or low.endswith((".jsx", ".tsx", ".ts", ".js", ".mjs", ".cjs")):
                stacks["javascript"].append(rel)
            if low in GO_NAMES or low.endswith(".go"):
                stacks["go"].append(rel)
            if rel.startswith(".github/workflows/") and low.endswith((".yml", ".yaml")):
                stacks["github_actions"].append(rel)

            if low in ("poetry.lock", "uv.lock", "pipfile.lock", "package-lock.json", "yarn.lock",
                       "pnpm-lock.yaml", "npm-shrinkwrap.json", "go.sum", "go.mod", "requirements.txt",
                       ".terraform.lock.hcl"):
                lockfiles.append(rel)

            # Content sniffing for YAML/JSON (CloudFormation and Kubernetes are both plain YAML).
            if low.endswith((".yml", ".yaml", ".json", ".template")) and not rel.startswith(".github/"):
                if low in ("chart.yaml", "kustomization.yaml", "kustomization.yml", "package.json",
                           "package-lock.json", "cdk.json", "tsconfig.json"):
                    continue
                text = sniff(full)
                if CFN_RE.search(text) or (CFN_RES_RE.search(text) and "Resources" in text):
                    stacks["cloudformation"].append(rel)
                elif K8S_API_RE.search(text) and K8S_KIND_RE.search(text):
                    stacks["kubernetes"].append(rel)

    manifest = {
        "schema": 1,
        "scan_root": ".",
        "files_examined": file_count,
        "excluded_paths": excludes,
        "stacks": {
            k: {"detected": bool(v), "count": len(v), "reasons": sorted(v)[:MAX_REASONS]}
            for k, v in stacks.items()
        },
        "lockfiles": sorted(lockfiles)[:200],
        "files": {k: sorted(v)[:5000] for k, v in stacks.items()},
    }
    st = manifest["stacks"]
    flags = {
        "terraform": st["terraform"]["detected"],
        "cloudformation": st["cloudformation"]["detected"],
        "cdk": st["cdk"]["detected"],
        "kubernetes": st["kubernetes"]["detected"],
        "helm": st["helm"]["detected"],
        "kustomize": st["kustomize"]["detected"],
        "docker": st["docker"]["detected"],
        "python": st["python"]["detected"],
        "javascript": st["javascript"]["detected"],
        "go": st["go"]["detected"],
    }
    flags["iac"] = any(flags[k] for k in ("terraform", "cloudformation", "cdk", "kubernetes", "helm", "kustomize", "docker"))
    flags["cfn"] = flags["cloudformation"] or flags["cdk"]
    flags["k8s"] = flags["kubernetes"] or flags["helm"] or flags["kustomize"]
    manifest["job_flags"] = flags
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            for k, v in flags.items():
                fh.write("%s=%s\n" % (k, "true" if v else "false"))
    write_json(out, manifest)
    detected = [k for k, v in manifest["stacks"].items() if v["detected"]]
    print("files examined: %d" % file_count)
    print("detected stacks: %s" % (", ".join(detected) if detected else "none"))


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # fail closed
        sys.stderr.write("detection failed: %r\n" % (exc,))
        sys.exit(2)
