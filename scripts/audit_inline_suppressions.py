#!/usr/bin/env python3
"""Find scanner suppressions that the code under test controls.

Usage: audit_inline_suppressions.py <scan_root>     (JSON to stdout)

A PR can try to silence scanners with inline comments (nosec, nosemgrep,
checkov:skip=, gitleaks:allow, ...), CloudFormation Metadata suppressions, or
scanner config files (.gitleaks.toml, .trivyignore, osv-scanner.toml, ...).
Where a tool supports it, the workflow already ignores these (see Plan-poc.md);
this audit lists every remaining one so a reviewer sees it. Approved exceptions
belong in config/suppressions.json, which the PR cannot change for its own run.

Only the marker is reported, never the rest of the line (it may hold a secret).
"""
import json
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "vendor", ".terraform", "__pycache__", ".venv", "venv"}
# Pipeline code itself (CODEOWNERS-protected, loaded from the trusted base commit).
TRUSTED_PREFIXES = ("scripts/", "config/", "policies/", "tools/", ".github/actions/", "tests/run_test_cases.py")
MAX_FILE = 1_000_000

INLINE = [
    (re.compile(r"#\s*nosec\b|//\s*#?nosec\b", re.I), "bandit/gosec", "nosec"),
    (re.compile(r"(#|//|/\*|--)\s*(nosemgrep|nosem)\b", re.I), "opengrep", "nosemgrep"),
    (re.compile(r"checkov:skip\s*=", re.I), "checkov", "checkov:skip"),
    (re.compile(r"kics-scan\s+(ignore|disable)", re.I), "kics", "kics-scan ignore"),
    (re.compile(r"trivy:ignore", re.I), "trivy", "trivy:ignore"),
    (re.compile(r"tflint-ignore", re.I), "tflint", "tflint-ignore"),
    (re.compile(r"gitleaks:allow", re.I), "gitleaks", "gitleaks:allow"),
    (re.compile(r"zizmor:\s*ignore", re.I), "zizmor", "zizmor: ignore"),
    (re.compile(r"eslint-disable", re.I), "eslint", "eslint-disable"),
    (re.compile(r"pyre-ignore|pyre-fixme|pysa:\s*ignore", re.I), "pysa", "pyre-ignore"),
    (re.compile(r"lint:ignore|//\s*nolint", re.I), "staticcheck", "lint:ignore/nolint"),
    (re.compile(r"^\s*\"?(SuppressedRules|rules_to_suppress|ignore_checks)\"?\s*:", re.I), "cfn-guard/cfn-lint/cfn_nag", "CloudFormation Metadata suppression"),
    (re.compile(r"kubescape\.io/ignore|kubescape\.io/exception", re.I), "kubescape", "kubescape exception annotation"),
]
CONFIG_FILES = {
    ".gitleaks.toml": "gitleaks", ".gitleaksignore": "gitleaks", ".checkov.yaml": "checkov", ".checkov.yml": "checkov",
    ".trivyignore": "trivy", ".trivyignore.yaml": "trivy", "trivy.yaml": "trivy", "osv-scanner.toml": "osv-scanner",
    ".semgrepignore": "opengrep", ".opengrepignore": "opengrep", "zizmor.yml": "zizmor", ".zizmor.yml": "zizmor",
    ".tflint.hcl": "tflint", ".grype.yaml": "grype", ".bandit": "bandit", "kics.config": "kics", ".kics.yaml": "kics",
    ".cfnlintrc": "cfn-lint", ".cfnlintrc.yaml": "cfn-lint", ".eslintrc": "eslint", ".eslintrc.json": "eslint",
    ".eslintrc.js": "eslint", ".eslintrc.yml": "eslint", "eslint.config.js": "eslint", "eslint.config.mjs": "eslint",
    ".pyre_configuration": "pysa", "staticcheck.conf": "staticcheck", ".kubescape": "kubescape",
}


def main():
    root = sys.argv[1]
    hits = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if rel.startswith(TRUSTED_PREFIXES):
                continue
            if name in CONFIG_FILES:
                hits.append({"file": rel, "line": None, "tool": CONFIG_FILES[name], "marker": "config file " + name,
                             "effect": "ignored by the pipeline (trusted config is passed explicitly) where the tool supports it"})
            try:
                if os.path.getsize(full) > MAX_FILE:
                    continue
                with open(full, "r", encoding="utf-8", errors="strict") as fh:
                    lines = fh.read().split("\n")
            except (UnicodeDecodeError, OSError):
                continue
            if name.lower().endswith((".md", ".markdown", ".txt", ".rst")):
                continue  # documentation can mention markers without effect
            for n, line in enumerate(lines, 1):
                for rx, tool, marker in INLINE:
                    if rx.search(line):
                        hits.append({"file": rel, "line": n, "tool": tool, "marker": marker, "effect": None})
                        break
            if len(hits) > 5000:
                break
    json.dump({"schema": 1, "suppression_markers": hits}, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
