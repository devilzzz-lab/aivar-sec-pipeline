#!/usr/bin/env python3
"""Build the Markdown report folder. Presentation only; the JSON is the source of truth.

Usage: build_report.py <findings.json> <verdict.json> <raw_dir> <policy.json> <suppressions.json> <out_dir>

Only files for things that actually ran are written. All text from scanners is
escaped before it reaches Markdown. Secret values are never written.
"""
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, md, sev_rank, write_json  # noqa: E402

SECRET_KEYS = {"Secret", "Match", "Line", "secret", "match"}


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out) + "\n"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def scrub_gitleaks(src, dst):
    data = load_json(src, default=[])
    cleaned = [{k: v for k, v in item.items() if k not in SECRET_KEYS} for item in data] if isinstance(data, list) else []
    write_json(dst, cleaned)


def loc(f):
    if f.get("file"):
        return md(f["file"]) + (":%s" % f["line_start"] if f.get("line_start") else "")
    return ""


def main():
    if len(sys.argv) != 7:
        die("usage: build_report.py <findings> <verdict> <raw_dir> <policy> <suppressions> <out_dir>")
    fpath, vpath, raw_dir, ppath, spath, out = sys.argv[1:7]
    doc, verdict, policy = load_json(fpath), load_json(vpath), load_json(ppath)
    sup = load_json(spath, default={"suppressions": []}) or {"suppressions": []}
    findings = doc["findings"]
    os.makedirs(out, exist_ok=True)

    # ---- raw + sbom + normalized
    produced = []
    if os.path.isdir(raw_dir):
        for art in sorted(os.listdir(raw_dir)):
            adir = os.path.join(raw_dir, art)
            if not os.path.isdir(adir):
                continue
            for name in sorted(os.listdir(adir)):
                src = os.path.join(adir, name)
                if not os.path.isfile(src):
                    continue
                if name in ("cyclonedx.json", "spdx.json"):
                    os.makedirs(os.path.join(out, "sbom"), exist_ok=True)
                    shutil.copy(src, os.path.join(out, "sbom", name))
                    continue
                dst = os.path.join(out, "raw", art, name)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if art == "raw-gitleaks" and name.endswith(".json") and name != "status.json":
                    scrub_gitleaks(src, dst)
                else:
                    shutil.copy(src, dst)
                produced.append(os.path.join("raw", art, name))
    write_json(os.path.join(out, "normalized", "findings.json"), doc)
    write_json(os.path.join(out, "normalized", "verdict.json"), verdict)

    by_cat = {}
    for f in findings:
        by_cat.setdefault(f["category"], []).append(f)

    # ---- 00-summary
    L = []
    L.append("# Security report\n")
    L.append("**Gate result: %s**\n" % verdict["result"])
    L.append(table(["Item", "Value"], [
        ["Repository", md(doc.get("repository"))],
        ["Commit", md(doc.get("commit_sha"))],
        ["Event", md(doc.get("event"))],
        ["Pull request", md(doc.get("pull_request") or "-")],
        ["Run", md(doc.get("run_id"))],
        ["Policy version", md(doc.get("policy_version"))],
        ["Generated (UTC)", md(doc.get("generated_utc"))],
    ]))
    L.append("\n## Why the gate decided this\n")
    if verdict["blocking"]:
        L.append("Blocking reasons:\n")
        for b in verdict["blocking"]:
            L.append("- **%s**: %s" % (md(b["code"]), md(b["message"], 400)))
    else:
        L.append("No blocking reasons.")
    if verdict["warnings"]:
        L.append("\nWarnings (do not block):\n")
        for w in verdict["warnings"]:
            L.append("- **%s**: %s" % (md(w["code"]), md(w["message"], 400)))
    L.append("\n## Counts by severity\n")
    counts = verdict["severity_counts"]
    L.append(table(["Severity", "Count"], [[s, counts.get(s, 0)] for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")]))
    L.append("\n## Counts by category and baseline state\n")
    rows = []
    for cat, items in sorted(by_cat.items()):
        st = {}
        for f in items:
            st[f["baseline_state"]] = st.get(f["baseline_state"], 0) + 1
        rows.append([cat, len(items), md(", ".join("%s=%d" % kv for kv in sorted(st.items())))])
    L.append(table(["Category", "Findings", "States"], rows) if rows else "No findings.\n")
    kev = [f for f in findings if f.get("kev")]
    L.append("\n## Exploitation intelligence\n")
    L.append("- Findings listed in CISA KEV: **%d**" % len(kev))
    top = sorted([f for f in findings if f.get("epss") is not None], key=lambda f: -float(f["epss"]))[:5]
    if top:
        L.append("- Highest EPSS scores (probability of exploitation activity, not of compromise of this repo):")
        for f in top:
            L.append("  - %s %s: %s (score date %s)" % (md(f["package"]), md(f["installed_version"]), md(f["epss"]), md(f["epss_date"])))
    fixable = sum(1 for f in findings if f["category"] == "SCA" and f.get("fixed_version"))
    L.append("- Dependency findings with a fixed version available: **%d** of %d" % (fixable, len(by_cat.get("SCA", []))))
    L.append("\nSee `11-scan-coverage-and-limitations.md` for what was NOT scanned. A clean result means the configured tools found no known issue. It is not proof of safety.")
    write(os.path.join(out, "00-summary.md"), "\n".join(L) + "\n")

    # ---- 03 dependencies
    if "SCA" in by_cat or "osv-scanner" in doc["tool_status"] or "grype" in doc["tool_status"]:
        items = sorted(by_cat.get("SCA", []), key=lambda f: -sev_rank(f["severity"]))
        T = ["# Dependency findings\n",
             "Reachability is UNKNOWN for every finding in Phase 1. UNKNOWN does not mean unreachable.\n"]
        if items:
            T.append(table(
                ["Severity", "Package", "Installed", "Fixed in", "CVE / GHSA", "KEV", "EPSS", "State", "Found by", "Where"],
                [[f["severity"], md(f["package"]), md(f["installed_version"]), md(f["fixed_version"] or "none known"),
                  md(f["cve"] or f["ghsa"] or f["rule_id"]), "yes" if f.get("kev") else "no",
                  md(f["epss"] if f["epss"] is not None else "n/a"), f["baseline_state"],
                  md(", ".join(f["source_tools"])), loc(f)] for f in items]))
            T.append("\n## Details\n")
            for f in items[:200]:
                T.append("### %s in %s %s\n" % (md(f["title"]), md(f["package"]), md(f["installed_version"])))
                T.append("- Aliases: %s" % md(", ".join(f["aliases"])))
                T.append("- Why it matters: %s" % md(f["description"] or f["title"], 600))
                T.append("- Fix: %s" % md(f["remediation"]))
                T.append("- Tools: %s" % md(", ".join("%s %s" % kv for kv in sorted(f["source_tool_versions"].items()))))
                for r in f["references"][:4]:
                    T.append("- Reference: %s" % md(r, 300))
                T.append("")
        else:
            T.append("No dependency vulnerabilities reported by the tools that ran.\n")
        write(os.path.join(out, "03-findings-dependencies.md"), "\n".join(T) + "\n")

    # ---- 04 secrets
    if "gitleaks" in doc["tool_status"]:
        items = by_cat.get("SECRETS", [])
        S = ["# Secret findings\n", "Secret values are never written to this report.\n"]
        S.append(table(["Rule", "Where", "State"], [[md(f["rule_id"]), loc(f), f["baseline_state"]] for f in items]) if items else "No secrets detected by gitleaks in the scanned files.\n")
        write(os.path.join(out, "04-findings-secrets.md"), "\n".join(S) + "\n")

    # ---- 05 pipeline
    if "zizmor" in doc["tool_status"]:
        items = by_cat.get("WORKFLOW", [])
        W = ["# GitHub Actions workflow findings (zizmor)\n"]
        if items:
            W.append(table(["Severity", "Rule", "Where", "Message"],
                           [[f["severity"], md(f["rule_id"]), loc(f), md(f["description"], 300)] for f in items]))
        else:
            W.append("No workflow findings.\n")
        write(os.path.join(out, "05-findings-pipeline.md"), "\n".join(W) + "\n")

    # ---- 08 suppressions
    rows = [[md(s.get("finding_id")), md(s.get("path")), md(s.get("owner")), md(s.get("approver")), md(s.get("expires")), md(s.get("ticket"))]
            for s in sup.get("suppressions", [])]
    write(os.path.join(out, "08-suppressions.md"),
          "# Suppressions\n\nActive: %d\n\n" % verdict["active_suppressions"] +
          (table(["Finding", "Path", "Owner", "Approver", "Expires", "Ticket"], rows) if rows else "No suppressions defined.\n"))

    # ---- 09 tool versions
    lock = load_json(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "tools.lock.json"), default={"tools": {}}) or {"tools": {}}
    rows = []
    for tool, st in sorted(doc["tool_status"].items()):
        lk = lock.get("tools", {}).get(tool, {})
        rows.append([md(tool), md(st.get("version")), st["status"], md(st.get("exit_code")),
                     md((lk.get("sha256") or "")[:16] + "..."), "yes" if lk.get("signature_verified") else "NOT YET",
                     md(st.get("finished_utc"))])
    write(os.path.join(out, "09-tool-versions.md"),
          "# Tool versions and integrity\n\nEvery tool was installed from `tools/tools.lock.json` after a SHA-256 check. "
          "Signature verification is a tracked gap where marked NOT YET.\n\n" +
          table(["Tool", "Version", "Status", "Exit", "Pinned SHA-256", "Signature verified", "Finished (UTC)"], rows))

    # ---- 10 baseline
    b = doc.get("baseline", {})
    write(os.path.join(out, "10-baseline-and-regressions.md"),
          "# Baseline and regressions\n\n" + table(["Item", "Value"], [
              ["New findings", (b.get("counts") or {}).get("NEW", 0)],
              ["Existing (baselined) findings", (b.get("counts") or {}).get("EXISTING", 0)],
              ["Resolved since baseline", len(b.get("resolved_finding_ids", []))],
              ["Baseline entries past target date", len(b.get("expired_target_dates", []))],
              ["Baseline size", b.get("baseline_size", 0)]]) +
          ("\nProblems: " + md("; ".join(b.get("problems", []))) + "\n" if b.get("problems") else ""))

    # ---- 11 coverage and limitations
    C = ["# Scan coverage and limitations\n", "## Detected stacks\n"]
    det = doc.get("detection") or {}
    rows = []
    for stack, info in sorted((det.get("stacks") or {}).items()):
        if info.get("detected"):
            rows.append([md(stack), info["count"], md(", ".join(info["reasons"][:3]))])
    C.append(table(["Stack", "Files", "Example files"], rows) if rows else "No stacks detected.\n")
    C.append("\n## Coverage gaps (detected but NOT scanned by a stack scanner)\n")
    gaps = verdict.get("coverage", [])
    C.append(table(["Stack", "Planned scanners", "Status"], [[md(g["stack"]), md(", ".join(g["planned"])), g["status"]] for g in gaps]) if gaps else "None.\n")
    C.append("\n## Excluded from scanning\n")
    C.append("- Paths: %s" % (md(", ".join(det.get("excluded_paths", []))) or "none"))
    eg = doc.get("egress_selftest") or {}
    C.append("\n## Scan-stage network isolation evidence\n")
    C.append(table(["Probe", "Result"], [[md(k), md(v)] for k, v in sorted(eg.items()) if k != "test"]) if eg else "No evidence produced.\n")
    intel = (doc.get("intel") or {}).get("grype_db") or {}
    C.append("\n## Vulnerability intelligence freshness\n")
    C.append("- Grype database built: %s" % md(intel.get("built")))
    C.append("- OSV offline database downloaded: %s" % md(((doc.get("intel") or {}).get("osv_db") or {}).get("downloaded_utc")))
    C.append("\n## Known limitations\n")
    for line in (
        "Phase 1 only. Stack scanners for IaC, Python, JavaScript and Go are not built yet, see the gaps table.",
        "Reachability analysis is not implemented. Every dependency finding has reachability UNKNOWN.",
        "No attack-path analysis yet.",
        "The whole repository is scanned on every run; PR-only incremental scanning is not implemented.",
        "Git history is not scanned for secrets in PR runs; only the checked-out files.",
        "Tool signatures (cosign/sigstore) are not verified yet; only pinned SHA-256 digests.",
        "GitHub-hosted runners have no outbound firewall. Only the scan stage is network-isolated; checkout, tool download and upload are not.",
        "A clean report means the configured tools found no known issue. It is not proof of security.",
    ):
        C.append("- " + line)
    write(os.path.join(out, "11-scan-coverage-and-limitations.md"), "\n".join(C) + "\n")
    print("report written to %s (%d raw files)" % (out, len(produced)))


if __name__ == "__main__":
    main()
