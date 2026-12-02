#!/usr/bin/env python3
"""Write the single detailed Markdown report, Report/report.md, plus JSON files.

Usage: build_report.py <report_dir> <raw_dir> <target_dir> <trusted_dir>

<report_dir> already holds findings.json, verdict.json, attack-paths.json and
baseline-comparison.json. The raw scanner outputs are merged into
Report/raw/<tool>/ of the same artifact by the workflow.

Rules: presentation only (the JSON is the source of truth); every value that came
from a scanner or from the PR is escaped; secret values are never written and
code snippets hide any line that looks like a credential.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, sev_rank, write_json  # noqa: E402

SEV_ICON = {"CRITICAL": "🟥 CRITICAL", "HIGH": "🟧 HIGH", "MEDIUM": "🟨 MEDIUM", "LOW": "🟦 LOW", "INFO": "⬜ INFO", "UNKNOWN": "⬜ UNKNOWN"}
RESULT_ICON = {"FAIL": "❌ FAIL - merge is blocked", "WARN": "⚠️ WARN - merge allowed, review the warnings", "PASS": "✅ PASS"}
CHECK_ICON = {"FAIL": "❌ FAIL", "WARN": "⚠️ WARN", "PASS": "✅ PASS"}
CAT_NAME = {"SECRETS": "Secrets", "WORKFLOW": "CI/CD workflows (GitHub Actions)", "IAC": "Infrastructure as Code",
            "CODE": "Application code (SAST)", "SCA": "Dependencies (SCA)",
            "GOVERNANCE": "Scanner suppressions controlled by the PR"}
CAT_ORDER = ["SECRETS", "WORKFLOW", "IAC", "CODE", "SCA", "GOVERNANCE"]
CAT_WHY = {
    "SECRETS": "A committed credential can be used by anyone who can read the repository or its history. On a public repository that is everyone; automated scanners find new leaks within minutes.",
    "WORKFLOW": "Workflow weaknesses let an outsider run code inside CI, where tokens, secrets and release permissions live. This is how the March 2026 Trivy/KICS supply-chain compromise started.",
    "IAC": "Misconfigured infrastructure is exposed the moment it is deployed. Public storage, open ports and broad IAM are the most common root causes of cloud breaches.",
    "CODE": "Code-level flaws let attacker-controlled input change what the program does: run commands, read the database, or execute code.",
    "SCA": "A dependency with a published vulnerability gives attackers a ready-made exploit path. Fixed versions show how to remove it.",
    "GOVERNANCE": "A pull request can try to hide its own findings with inline comments (nosec, checkov:skip, ...) or scanner config files. The pipeline neutralizes these where the tool allows it and lists every one here so a reviewer can see them.",
}
CWE_NAMES = {
    "CWE-20": "Improper Input Validation", "CWE-22": "Path Traversal", "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting", "CWE-89": "SQL Injection", "CWE-94": "Code Injection",
    "CWE-95": "Eval Injection", "CWE-200": "Exposure of Sensitive Information", "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-269": "Improper Privilege Management", "CWE-284": "Improper Access Control", "CWE-295": "Improper Certificate Validation",
    "CWE-311": "Missing Encryption of Sensitive Data", "CWE-312": "Cleartext Storage of Sensitive Information",
    "CWE-319": "Cleartext Transmission", "CWE-327": "Broken or Risky Crypto Algorithm", "CWE-328": "Weak Hash",
    "CWE-400": "Uncontrolled Resource Consumption", "CWE-502": "Deserialization of Untrusted Data",
    "CWE-601": "Open Redirect", "CWE-732": "Incorrect Permission Assignment", "CWE-798": "Hardcoded Credentials",
    "CWE-918": "Server-Side Request Forgery", "CWE-1321": "Prototype Pollution", "CWE-1333": "Inefficient Regular Expression (ReDoS)",
    "CWE-506": "Embedded Malicious Code", "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
}
AWS_MAP = [
    ("SEC02-BP03", "Store and use secrets securely", r"secret|password|credential|token|hardcoded|cwe-798"),
    ("SEC03-BP02", "Grant least privilege access", r"wildcard|least privilege|iam|\*:\*|admin|principal|privilege"),
    ("SEC04-BP01", "Configure service and application logging", r"logging|cloudtrail|access log|flow log|audit"),
    ("SEC05-BP01", "Create network layers", r"public ip|publicly accessible|subnet|vpc|exposed|loadbalancer|hostnetwork"),
    ("SEC05-BP02", "Control traffic flow within your network layers", r"security group|ingress|egress|0\.0\.0\.0/0|port 22|ssh|rdp|network ?policy"),
    ("SEC06-BP01", "Perform vulnerability management", r"cve-|ghsa-|vulnerab|outdated|kev"),
    ("SEC06-BP02", "Provision compute from hardened images", r"privileged|root|capabilit|hostpath|readonlyrootfilesystem|latest tag|:latest|dockerfile|user root"),
    ("SEC08-BP02", "Enforce encryption at rest", r"encrypt|kms|sse|storage_encrypted|unencrypted"),
    ("SEC08-BP04", "Enforce access control (data)", r"public[- ]?read|block public|public access|bucket policy|acl"),
    ("SEC09-BP02", "Enforce encryption in transit", r"tls|ssl|https|insecureskipverify|in transit|certificate"),
    ("SEC11-BP02", "Automate testing throughout the development and release lifecycle (application security)", r"injection|eval|xss|deserializ|taint|cwe-78|cwe-89|cwe-94"),
    ("SEC11-BP07", "Regularly assess security properties of the pipelines", r"workflow|pull_request_target|template.?injection|unpinned|permissions|artipacked"),
]
SECRET_LINE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_ -]?key|BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.)")


# ---------------------------------------------------------------- escaping

def esc(text, limit=1500):
    """Escape untrusted text for Markdown prose (no raw HTML, no links, no code spans)."""
    if text is None:
        return ""
    t = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text))
    if len(t) > limit:
        t = t[: limit - 3] + "..."
    for ch in ("\\", "`", "<", ">", "[", "]", "*", "|"):
        t = t.replace(ch, "\\" + ch)
    t = re.sub(r"(?m)^(\s*)([#>+=-])", r"\1\\\2", t)
    return t


def cell(text, limit=300):
    return esc(text, limit).replace("\r", " ").replace("\n", " ")


def code(text, limit=200):
    """Inline code span for short untrusted values."""
    t = re.sub(r"[\x00-\x1f\x7f]", " ", str(text if text is not None else ""))[:limit]
    ticks = max([len(m) for m in re.findall(r"`+", t)] + [0]) + 1
    fence = "`" * ticks
    pad = " " if t.startswith("`") or t.endswith("`") else ""
    return "%s%s%s%s%s" % (fence, pad, t, pad, fence) if t else ""


def block(text, lang=""):
    t = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text))
    ticks = max([len(m) for m in re.findall(r"`{3,}", t)] + [2]) + 1
    fence = "`" * ticks
    return "%s%s\n%s\n%s\n" % (fence, lang, t.rstrip("\n"), fence)


def safe_url(u):
    u = str(u or "")
    if re.match(r"^https://[A-Za-z0-9.\-]+(/[A-Za-z0-9._~:/?#@!$&'()*+,;=%\-]*)?$", u) and ")" not in u and " " not in u:
        return u
    return None


def link(label, url):
    u = safe_url(url)
    return "[%s](%s)" % (cell(label, 120), u) if u else cell(label, 120)


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join([" --- "] * len(headers)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) if c is not None else "" for c in r) + " |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- helpers

class Ctx:
    pass


def blob_url(c, path, line=None):
    if not (c.server and c.repo and c.sha and path):
        return None
    p = re.sub(r"[^A-Za-z0-9._/@+\-]", lambda m: "%%%02X" % ord(m.group(0)), path)
    return "%s/%s/blob/%s/%s%s" % (c.server, c.repo, c.sha, p, ("#L%s" % line) if line else "")


def location(c, f):
    if f.get("file"):
        label = f["file"] + ((":%s" % f["line_start"]) if f.get("line_start") else "")
        return link(label, blob_url(c, f["file"], f.get("line_start")))
    if f.get("package"):
        return cell("%s %s" % (f["package"], f.get("installed_version") or ""))
    return ""


def snippet(c, f, secret_lines):
    path = f.get("file")
    line = f.get("line_start")
    if not path or not line or f["category"] == "SECRETS":
        return None
    full = os.path.realpath(os.path.join(c.target, path))
    if not full.startswith(os.path.realpath(c.target) + os.sep) or not os.path.isfile(full):
        return None
    if full not in c.file_cache:
        try:
            if os.path.getsize(full) > 2_000_000:
                c.file_cache[full] = None
            else:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    c.file_cache[full] = fh.read().split("\n")
        except OSError:
            c.file_cache[full] = None
    lines = c.file_cache[full]
    if not lines:
        return None
    end = f.get("line_end") or line
    if end - line > 6:
        end = line + 6
    lo, hi = max(1, line - 2), min(len(lines), end + 2)
    out = []
    for n in range(lo, hi + 1):
        txt = lines[n - 1][:200]
        if (path, n) in secret_lines or SECRET_LINE.search(txt):
            txt = "[line hidden by the report: it may contain a credential]"
        out.append("%s %4d | %s" % (">" if line <= n <= end else " ", n, txt))
    return "\n".join(out)


def cwe_links(cwes):
    out = []
    for c in cwes or []:
        num = c.split("-")[-1]
        out.append(link(("%s %s" % (c, CWE_NAMES.get(c, ""))).strip(), "https://cwe.mitre.org/data/definitions/%s.html" % num))
    return ", ".join(out) or "-"


def alias_links(aliases):
    out = []
    for a in aliases or []:
        if a.startswith("CVE-"):
            out.append(link(a, "https://nvd.nist.gov/vuln/detail/%s" % a))
        elif a.startswith("GHSA-"):
            out.append(link(a, "https://github.com/advisories/%s" % a))
        elif a.startswith("GO-"):
            out.append(link(a, "https://pkg.go.dev/vuln/%s" % a))
        elif a.startswith(("PYSEC-", "OSV-", "MAL-")):
            out.append(link(a, "https://osv.dev/vulnerability/%s" % a))
        else:
            out.append(cell(a))
    return ", ".join(out) or "-"


def fix_command(f):
    v = (f.get("fixed_version") or "").split(",")[0].strip()
    if not v or " " in v:
        return None
    eco = str(f.get("ecosystem") or "").lower()
    name = f.get("package")
    if eco in ("pypi", "python", "pip"):
        return "pip install '%s>=%s'   # and update requirements.txt / lockfile" % (name, v)
    if eco in ("npm", "node", "node-pkg", "javascript"):
        return "npm install %s@%s --save-exact" % (name, v)
    if eco in ("go", "go-module", "gomod", "golang"):
        return "go get %s@v%s && go mod tidy" % (name, v.lstrip("v"))
    return None


def fmt_dur(s):
    try:
        s = int(s)
    except (TypeError, ValueError):
        return "-"
    return "%dm %02ds" % (s // 60, s % 60) if s >= 60 else "%ds" % s


# ---------------------------------------------------------------- sections

def sec_header(c, L):
    v = c.verdict
    L.append("# 🛡️ Security Report - %s\n" % cell(c.repo or "repository"))
    L.append("> **Gate result: %s**\n>\n> Policy %s · %d blocking reason(s) · %d warning(s) · %d finding(s) after de-duplication · generated %s UTC\n"
             % (RESULT_ICON.get(v["result"], v["result"]), cell(v.get("policy_version")), len(v["blocking"]),
                len(v["warnings"]), len(c.findings), cell(c.doc.get("generated_utc"))))
    pr = c.doc.get("pull_request") or {}
    rows = [["Repository", link(c.repo, "%s/%s" % (c.server, c.repo)) if c.repo else "-"]]
    if pr.get("number"):
        rows.append(["Pull request", link("#%s %s" % (pr["number"], pr.get("title") or ""), "%s/%s/pull/%s" % (c.server, c.repo, pr["number"]))])
        rows.append(["Branches", "%s → %s" % (code(pr.get("head_ref")), code(pr.get("base_ref")))])
        rows.append(["Author", cell(pr.get("author"))])
    rows += [
        ["Event", code(c.doc.get("event"))],
        ["Commit scanned", link((c.sha or "")[:12], "%s/%s/commit/%s" % (c.server, c.repo, c.sha)) if c.sha else "-"],
        ["Pipeline code and policy loaded from", (link((c.doc.get("trusted_ref") or "")[:12], "%s/%s/commit/%s" % (c.server, c.repo, c.doc.get("trusted_ref")))
                                                  + " (trusted base commit; changes in this PR to scripts, policy or tool lock have no effect)") if c.doc.get("trusted_ref") else "-"],
        ["Workflow run", link("run %s attempt %s" % (c.doc.get("run_id"), c.doc.get("run_attempt")),
                              "%s/%s/actions/runs/%s" % (c.server, c.repo, c.doc.get("run_id"))) if c.doc.get("run_id") else "-"],
        ["Runner", "GitHub-hosted, " + cell(c.doc.get("runner_image") or "ubuntu-24.04")],
        ["Detected stacks", ", ".join(code(s) for s in c.verdict.get("detected_stacks", [])) or "none"],
    ]
    L.append(table(["Item", "Value"], rows))


def sec_contents(L):
    L.append("## Contents\n")
    for i, (anchor, name) in enumerate([
        ("1-executive-summary", "Executive summary"), ("2-gate-decision", "Gate decision (every rule)"),
        ("3-attack-paths", "Attack paths"), ("4-findings-overview", "Findings overview"),
        ("5-detailed-findings", "Detailed findings"), ("6-dependency-vulnerabilities", "Dependency vulnerabilities (table)"),
        ("7-aws-well-architected-mapping", "AWS Well-Architected mapping"), ("8-what-was-scanned", "What was scanned"),
        ("9-scanner-execution-log", "Scanner execution log (what happened)"), ("10-pipeline-integrity", "Pipeline integrity and supply chain"),
        ("11-vulnerability-intelligence", "Vulnerability intelligence freshness"), ("12-software-bill-of-materials", "Software bill of materials"),
        ("13-baseline-and-suppressions", "Baseline and suppressions"), ("14-coverage-gaps-and-limitations", "Coverage gaps and limitations"),
        ("15-glossary", "Glossary"), ("16-files-in-this-artifact", "Files in this artifact")], 1):
        L.append("%d. [%s](#%s)" % (i, name, anchor))
    L.append("")


def sec_summary(c, L):
    v = c.verdict
    L.append("## 1. Executive summary\n")
    blocking_findings = [f for f in c.findings if f.get("gate_effect") == "BLOCK"]
    integrity = [b for b in v["blocking"] if b["code"] in ("G01", "G02", "G03", "G04", "G05", "G06", "G07")]
    confirmed = [p for p in c.paths if p["status"] == "CONFIRMED"]
    plausible = [p for p in c.paths if p["status"] == "PLAUSIBLE"]
    L.append("**Can this change be merged?** %s\n" % (
        "**No.** %d finding(s) and %d pipeline-integrity problem(s) block the merge." % (len(blocking_findings), len(integrity))
        if v["result"] == "FAIL" else
        ("Yes, but review the %d warning(s) below." % len(v["warnings"]) if v["result"] == "WARN" else "Yes. No blocking issue was found.")))
    if confirmed:
        exploit = ("**Yes, likely.** %d attack path(s) have complete evidence from entry point to impact, "
                   "and %d more are plausible." % (len(confirmed), len(plausible)))
    elif plausible:
        exploit = ("**Possibly.** %d plausible attack path(s) were found; at least one link in each chain is inferred "
                   "rather than proven (see section 3)." % len(plausible))
    elif any(sev_rank(f["severity"]) >= sev_rank("HIGH") for f in c.findings):
        exploit = "**Weaknesses exist, but no complete attack path was found.** High-severity findings are listed below."
    else:
        exploit = "**No known exploitable weakness was found by these tools.** This is not proof of security (see section 14)."
    L.append("**Can this code be attacked?** %s\n" % exploit)
    new = v.get("new_severity_counts", {})
    L.append("**New findings introduced (not in the approved baseline):** %s\n" % (
        ", ".join("%s %d" % (s, new[s]) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN") if new.get(s)) or "none"))
    kev = [f for f in c.findings if f.get("kev")]
    reach = [f for f in c.findings if f.get("reachability") == "CONFIRMED"]
    secrets = [f for f in c.findings if f["category"] == "SECRETS"]
    fixable = [f for f in c.findings if f["category"] == "SCA" and f.get("fixed_version")]
    L.append(table(["Key fact", "Value"], [
        ["Hardcoded secrets", "**%d**" % len(secrets)],
        ["Vulnerable dependencies (unique advisories)", "%d (%d with a fixed version available)" % (len([f for f in c.findings if f["category"] == "SCA"]), len(fixable))],
        ["Known exploited in the wild (CISA KEV)", "**%d**" % len(kev)],
        ["Vulnerable functions proven reachable (govulncheck)", "%d" % len(reach)],
        ["Attack paths", "%d confirmed, %d plausible, %d incomplete" % (len(confirmed), len(plausible), len([p for p in c.paths if p["status"] == "INCOMPLETE"]))],
        ["Scanners run", "%d of %d required ran successfully" % (sum(1 for x in v["coverage"] if x["status"] == "ok"), len(v["coverage"]))],
    ]))
    top = sorted(blocking_findings, key=lambda f: (-sev_rank(f["severity"]), f["category"]))[:10]
    if top:
        L.append("### Top issues to fix first\n")
        rows = []
        for i, f in enumerate(top, 1):
            rows.append([i, SEV_ICON.get(f["severity"]), CAT_NAME.get(f["category"]), "[%s](#%s)" % (cell(f["title"], 110), "f-" + f["finding_id"]),
                         location(c, f), cell(", ".join(f["source_tools"]))])
        L.append(table(["#", "Severity", "Area", "Issue", "Where", "Found by"], rows))
    if integrity:
        L.append("### Pipeline problems that block the merge\n")
        for b in integrity:
            L.append("- **%s**: %s" % (b["code"], esc(b["message"], 400)))
        L.append("")


def sec_gate(c, L):
    v = c.verdict
    L.append("## 2. Gate decision\n")
    L.append("The gate is the only required status check (`security-gate`). INTEGRITY rules fail closed: a scanner that did not run, crashed, "
             "or produced invalid output blocks the merge exactly like a vulnerability. RISK rules use the thresholds in `config/policy.json` "
             "(loaded from the trusted base commit).\n")
    rows = []
    for ck in v.get("checklist", []):
        det = "; ".join(ck["details"][:3])
        more = " (+%d more)" % (len(ck["details"]) - 3) if len(ck["details"]) > 3 else ""
        rows.append([ck["id"], CHECK_ICON[ck["result"]], ck["kind"], cell(ck["rule"], 200), cell(det, 400) + more])
    L.append(table(["Rule", "Result", "Type", "What is checked", "Details"], rows))
    if v["blocking"]:
        L.append("<details><summary>All %d blocking reasons</summary>\n" % len(v["blocking"]))
        for b in v["blocking"]:
            L.append("- **%s** %s" % (b["code"], esc(b["message"], 500)))
        L.append("\n</details>\n")
    if v["warnings"]:
        L.append("<details><summary>All %d warnings</summary>\n" % len(v["warnings"]))
        for w in v["warnings"]:
            L.append("- **%s** %s" % (w["code"], esc(w["message"], 500)))
        L.append("\n</details>\n")


def sec_paths(c, L):
    L.append("## 3. Attack paths\n")
    L.append("Rule-based correlation of findings from different tools (no AI). **CONFIRMED** = every step has direct evidence; "
             "**PLAUSIBLE** = the steps exist but one link is inferred; **INCOMPLETE** = the impact exists but the entry point "
             "could not be established from repository files.\n")
    if not c.paths:
        L.append("No attack path rule matched.\n")
        return
    order = {"CONFIRMED": 0, "PLAUSIBLE": 1, "INCOMPLETE": 2}
    for p in sorted(c.paths, key=lambda x: (order[x["status"]], x["id"])):
        icon = {"CONFIRMED": "🔴", "PLAUSIBLE": "🟠", "INCOMPLETE": "🟡"}[p["status"]]
        L.append("### %s %s - %s\n" % (icon, p["id"], cell(p["title"], 200)))
        L.append(table(["Item", "Value"], [
            ["Status / confidence", "**%s** / %s" % (p["status"], p["confidence"])],
            ["Starting condition", cell(p["starting_condition"], 400)],
            ["Impact", cell(p["impact"], 400)],
            ["MITRE ATT&CK", cell(", ".join(p.get("mitre_attack") or []))],
        ]))
        L.append("**Chain:**\n")
        L.append("1. " + esc(p["starting_condition"], 400))
        for s in p["intermediate_steps"]:
            L.append("1. " + esc(s, 400))
        L.append("1. **Impact:** " + esc(p["impact"], 400) + "\n")
        if p["evidence"]:
            L.append("**Evidence:**\n")
            L.append(table(["Finding", "Severity", "Tool", "Title", "Location"],
                           [["[%s](#f-%s)" % (e["finding_id"], e["finding_id"]), e["severity"], cell(e["tool"]), cell(e["title"], 120), cell(e["location"])]
                            for e in p["evidence"]]))
        if p["missing_evidence"]:
            L.append("**Missing evidence:** " + esc("; ".join(p["missing_evidence"]), 500) + "\n")
        L.append("**How to break the chain:** " + esc(p["remediation"], 600) + "\n")


def sec_overview(c, L):
    L.append("## 4. Findings overview\n")
    sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
    rows = []
    for cat in CAT_ORDER:
        items = [f for f in c.findings if f["category"] == cat]
        rows.append([CAT_NAME[cat]] + [sum(1 for f in items if f["severity"] == s) or "" for s in sevs] + [len(items),
                     sum(1 for f in items if f["baseline_state"] in ("NEW", "UNKNOWN")), sum(1 for f in items if f.get("gate_effect") == "BLOCK")])
    rows.append(["**Total**"] + ["**%d**" % sum(1 for f in c.findings if f["severity"] == s) for s in sevs] +
                ["**%d**" % len(c.findings), "**%d**" % sum(1 for f in c.findings if f["baseline_state"] in ("NEW", "UNKNOWN")),
                 "**%d**" % sum(1 for f in c.findings if f.get("gate_effect") == "BLOCK")])
    L.append(table(["Area"] + sevs + ["Total", "New", "Blocking"], rows))
    L.append("### Findings per tool\n")
    L.append("Counts before cross-tool merging. Dependency findings reported by several tools are merged into one issue in section 5, "
             "with every reporting tool listed.\n")
    rows = []
    per = {}
    for f in c.findings:
        for t in f["source_tools"]:
            per.setdefault(t, {}).setdefault(f["severity"], 0)
            per[t][f["severity"]] += 1
    for t, st in sorted(c.doc["tool_status"].items()):
        cnt = per.get(t, {})
        rows.append([code(t), cell(st.get("version")), "✅" if st.get("status") == "ok" else "❌"] +
                    [cnt.get(s, "") for s in sevs[:5]] + [st.get("findings_count", 0)])
    L.append(table(["Tool", "Version", "Ran OK"] + sevs[:5] + ["Raw results"], rows))


def finding_block(c, f, secret_lines):
    L = []
    L.append('<a id="f-%s"></a>' % f["finding_id"])
    L.append("#### %s · %s\n" % (SEV_ICON.get(f["severity"], f["severity"]), cell(f["title"], 200)))
    rows = [
        ["Finding ID", code(f["finding_id"])],
        ["Found by", cell(", ".join("%s %s" % (t, f["source_tool_versions"].get(t, "")) for t in f["source_tools"]))],
        ["Rule", link(f.get("rule_id") or "-", f.get("rule_url")) if f.get("rule_url") else code(f.get("rule_id"))],
        ["Location", location(c, f) or "-"],
    ]
    if f.get("resource"):
        rows.append(["Resource / function", code(f["resource"])])
    rows += [["Confidence", cell(f.get("confidence"))],
             ["CWE", cwe_links(f.get("cwe"))],
             ["State", "%s · gate effect: **%s**" % (f["baseline_state"], f.get("gate_effect", "INFO"))]]
    if f.get("gate_reasons"):
        rows.append(["Why the gate cares", cell(", ".join(f["gate_reasons"]))])
    if f.get("also_reported_by"):
        rows.append(["Same line also flagged by", cell(", ".join(f["also_reported_by"]))])
    if f.get("suppression"):
        s = f["suppression"]
        rows.append(["Suppression", cell("owner %s, approved by %s, expires %s, ticket %s" % (s["owner"], s["approver"], s["expires"], s["ticket"]))])
    L.append(table(["Field", "Value"], rows))
    if f["category"] == "SCA":
        L.append(table(["Package", "Ecosystem", "Installed", "Affected range", "Fixed in", "CVSS", "KEV", "EPSS", "Reachability", "Direct"], [[
            code(f.get("package")), cell(f.get("ecosystem")), code(f.get("installed_version") or "?"), cell(f.get("affected_range") or "-", 120),
            "**%s**" % cell(f["fixed_version"]) if f.get("fixed_version") else "none published",
            cell(f.get("cvss") or "-"), "**YES**" if f.get("kev") else "no",
            ("%.4f (top %.0f%%, %s)" % (float(f["epss"]), 100 - 100 * float(f.get("epss_percentile") or 0), f.get("epss_date"))) if f.get("epss") is not None else "-",
            "**%s**" % f.get("reachability"), {True: "yes", False: "transitive", None: "?"}[f.get("direct_dependency")]]]))
        L.append("**Advisories:** " + alias_links(f.get("aliases")) + "\n")
        if f.get("reachability_evidence"):
            L.append("**Reachability evidence:** " + esc(f["reachability_evidence"], 900) + "\n")
    desc = f.get("description") or ""
    if desc and desc != f["title"]:
        L.append("**What was found:** " + esc(desc, 1500) + "\n")
    L.append("**Why it matters:** " + esc(CAT_WHY.get(f["category"], ""), 600) + "\n")
    if f.get("flow"):
        L.append("**Data flow (taint trace):**\n")
        for s in f["flow"]:
            L.append("- " + esc(s, 300))
        L.append("")
    snip = snippet(c, f, secret_lines)
    if snip:
        L.append("**Code:**\n")
        L.append(block(snip))
    elif f.get("evidence") and f["category"] not in ("SECRETS",):
        ev = "\n".join(f["evidence"])
        if not SECRET_LINE.search(ev):
            L.append("**Evidence from the tool:**\n")
            L.append(block(ev[:800]))
    fixtxt = f.get("remediation") or ""
    L.append("**How to fix:** " + (esc(fixtxt, 900) if fixtxt else "Follow the rule documentation linked above.") + "\n")
    cmd = fix_command(f) if f["category"] == "SCA" else None
    if cmd:
        L.append(block(cmd, "bash"))
    refs = [r for r in (f.get("references") or []) if safe_url(r)][:6]
    if refs:
        L.append("**References:** " + " · ".join(link(re.sub(r"^https://", "", r)[:70], r) for r in refs) + "\n")
    L.append("---\n")
    return L


def sec_findings(c, L, secret_lines):
    L.append("## 5. Detailed findings\n")
    L.append("Every finding with its evidence. Locations link to the exact line in the scanned commit. Code snippets never show "
             "lines that look like credentials, and secret values are never included.\n")
    limit = 600
    shown = 0
    for cat in CAT_ORDER:
        items = [f for f in c.findings if f["category"] == cat]
        L.append("### 5.%d %s (%d)\n" % (CAT_ORDER.index(cat) + 1, CAT_NAME[cat], len(items)))
        if not items:
            ran = {"SECRETS": ["gitleaks"], "WORKFLOW": ["zizmor"], "SCA": ["osv-scanner", "grype", "trivy"],
                   "IAC": ["checkov", "kics", "trivy"], "CODE": ["opengrep"], "GOVERNANCE": ["suppression-audit"]}[cat]
            ok = [t for t in ran if (c.doc["tool_status"].get(t) or {}).get("status") == "ok"]
            L.append("No findings. Checked by: %s.\n" % (", ".join(code(t) for t in ok) or "no tool ran for this area"))
            continue
        L.append("*" + esc(CAT_WHY[cat], 600) + "*\n")
        if cat in ("IAC", "CODE"):
            byfile = {}
            for f in items:
                byfile.setdefault(f.get("file") or "(no file)", []).append(f)
            L.append(table(["File", "Findings", "Highest", "Tools"],
                           [[location(c, {"file": k}) if k != "(no file)" else k, len(v), SEV_ICON.get(max(v, key=lambda x: sev_rank(x["severity"]))["severity"]),
                             cell(", ".join(sorted({t for x in v for t in x["source_tools"]})))] for k, v in sorted(byfile.items())]))
        for f in items:
            if shown >= limit:
                break
            L.extend(finding_block(c, f, secret_lines))
            shown += 1
    if shown >= limit:
        L.append("> Only the first %d findings are written in full. All %d are in `findings.json`.\n" % (limit, len(c.findings)))


def sec_deps(c, L):
    L.append("## 6. Dependency vulnerabilities\n")
    items = sorted([f for f in c.findings if f["category"] == "SCA"], key=lambda f: (-sev_rank(f["severity"]), str(f["package"])))
    if not items:
        L.append("No vulnerable dependencies were reported.\n")
        return
    L.append("One row per package version and advisory, merged across OSV-Scanner, Grype, Trivy, pip-audit, npm audit and govulncheck.\n")
    L.append(table(["Severity", "Package", "Installed", "Fixed in", "Advisory", "KEV", "EPSS", "Reachable", "Found by", "Declared in"],
                   [[SEV_ICON.get(f["severity"]), code(f["package"]), code(f.get("installed_version") or "?"), cell(f.get("fixed_version") or "none"),
                     "[%s](#f-%s)" % (cell(f["rule_id"]), f["finding_id"]), "**YES**" if f.get("kev") else "no",
                     cell("%.4f" % float(f["epss"]) if f.get("epss") is not None else "-"), cell(f.get("reachability")),
                     cell(", ".join(f["source_tools"])), location(c, f)] for f in items]))
    cmds = sorted({fix_command(f) for f in items if fix_command(f)})
    if cmds:
        L.append("**Upgrade commands** (review before running; they change lockfiles):\n")
        L.append(block("\n".join(cmds), "bash"))


def sec_aws(c, L):
    L.append("## 7. AWS Well-Architected mapping\n")
    L.append("Findings mapped to AWS Well-Architected Framework Security Pillar best practices by keyword matching on rule IDs, titles "
             "and descriptions. The mapping is a navigation aid, not an audit: review each finding. Pillar: "
             "[AWS Well-Architected Security Pillar](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html). "
             "cfn-guard findings come directly from the AWS Guard Rules Registry `wa-Security-Pillar` rule set.\n")
    rows = []
    for bp, name, rx in AWS_MAP:
        r = re.compile(rx, re.I)
        hit = [f for f in c.findings if r.search(" ".join(str(x or "") for x in (f.get("rule_id"), f.get("title"), f.get("description"), " ".join(f.get("cwe") or []))))]
        if not hit:
            continue
        worst = max(hit, key=lambda f: sev_rank(f["severity"]))["severity"]
        refs = ", ".join("[%s](#f-%s)" % (f["finding_id"][:8], f["finding_id"]) for f in hit[:8]) + (" +%d" % (len(hit) - 8) if len(hit) > 8 else "")
        rows.append([code(bp), cell(name), len(hit), SEV_ICON.get(worst), refs])
    L.append(table(["Best practice", "Name", "Findings", "Worst", "Examples"], rows) if rows else "No finding maps to a Security Pillar best practice.\n")


def sec_scope(c, L):
    L.append("## 8. What was scanned\n")
    det = c.doc.get("detection") or {}
    L.append("Detection reads files only (content and manifests, not just extensions) and never executes code from the repository. "
             "Files examined: **%s**. Excluded paths: %s.\n" % (det.get("files_examined", "?"), ", ".join(code(x) for x in det.get("excluded_paths", [])) or "none"))
    rows = []
    for st, info in sorted((det.get("stacks") or {}).items()):
        req = c.policy["stack_required"].get(st, [])
        rows.append([code(st), "✅ yes" if info.get("detected") else "no", info.get("count", 0),
                     cell(", ".join(info.get("reasons", [])[:4]), 300) if info.get("detected") else "-",
                     cell(", ".join(req)) if info.get("detected") else "not required (stack absent)"])
    L.append(table(["Stack", "Detected", "Files", "Evidence (example files)", "Required scanners"], rows))
    lf = det.get("lockfiles") or []
    if lf:
        L.append("**Dependency manifests and lockfiles found:** " + ", ".join(code(x) for x in lf[:40]) + "\n")


def sec_execlog(c, L):
    L.append("## 9. Scanner execution log\n")
    L.append("What each scanner did in this run. *Network* shows the scan-stage mode: `offline` = no network namespace "
             "(proven by the egress self-test), `container` = Docker `--network none`, `online` = the tool must query an advisory API "
             "(no secrets exist in that job).\n")
    cov = {x["tool"]: x for x in c.verdict.get("coverage", [])}
    rows = []
    for t, st in sorted(c.doc["tool_status"].items()):
        rows.append([code(t), cell(st.get("version")), cell(st.get("runner_job")), code(st.get("network")),
                     "✅ ok" if st.get("status") == "ok" else "❌ failed", cell(st.get("exit_code")), fmt_dur(st.get("duration_seconds")),
                     st.get("findings_count", 0), cell(", ".join(cov.get(t, {}).get("required_for", [])) or "optional"), cell(st.get("note") or "", 120)])
    L.append(table(["Tool", "Version", "Job", "Network", "Status", "Exit", "Time", "Results", "Required for", "Note"], rows))
    not_run = [t for t in sorted(c.policy["tools"]) if t not in c.doc["tool_status"]]
    if not_run:
        L.append("**Not run in this scan:**\n")
        for t in not_run:
            why = cov.get(t)
            if why:
                L.append("- %s: ❌ **required for %s but did not run**" % (code(t), cell(", ".join(why["required_for"]))))
            else:
                L.append("- %s: skipped, not required because no matching stack was detected (%s)" % (code(t), cell(c.policy["tools"][t].get("purpose"))))
        L.append("")
    L.append("<details><summary>Exact commands, accepted exit codes and error output</summary>\n")
    for t, st in sorted(c.doc["tool_status"].items()):
        L.append("**%s** - started %s, finished %s" % (code(t), cell(st.get("started_utc")), cell(st.get("finished_utc"))))
        if st.get("command"):
            L.append(block(st["command"][:600], "bash"))
        if st.get("problems"):
            L.append("Problems: " + esc("; ".join(st["problems"]), 600))
        if st.get("stderr_tail") and st.get("status") != "ok":
            L.append(block(st["stderr_tail"][-1200:]))
        L.append("")
    L.append("</details>\n")


def sec_integrity(c, L):
    L.append("## 10. Pipeline integrity\n")
    L.append("How this run protected itself from a compromised scanner or a malicious pull request.\n")
    eg = c.doc.get("egress_selftest") or {}
    L.append("### Scan-stage network isolation (tested in this run)\n")
    L.append(table(["Probe from inside the scan sandbox", "Result"],
                   [[cell(k), ("✅ " if v == "blocked" else ("✅ " if (k.startswith("control") and v == "reachable") else "❌ ")) + cell(v)]
                    for k, v in sorted(eg.items()) if k != "test"]) if eg else "❌ No evidence was produced.\n")
    L.append("The control probe runs the same request outside the sandbox to prove the test itself works.\n")
    L.append("### Tool integrity\n")
    lock = c.lock.get("tools", {})
    rows = []
    for name, e in sorted(lock.items()):
        sig = (c.doc.get("signatures") or {}).get(name)
        rows.append([code(name), cell(e.get("version")), code((e.get("sha256") or e.get("image", "").split("@")[-1])[:23] + "..."),
                     "✅ verified (%s)" % cell((sig or {}).get("signer_identity"), 90) if sig and sig.get("verified") else ("❌ FAILED" if sig else "SHA-256 only"),
                     "yes" if e.get("release_immutable") else "no", cell(e.get("license")), link(e.get("source", "").replace("https://", ""), e.get("source"))])
    L.append(table(["Tool / data", "Version", "Pinned digest", "Signature", "Immutable release", "License", "Source"], rows))
    for grp, label in (("python", "pip --require-hashes"), ("go", "go install (checksum database)"), ("node", "npm ci --ignore-scripts (integrity hashes)")):
        items = {k: v for k, v in (c.lock.get(grp) or {}).items() if not k.startswith("_")}
        if items:
            L.append("- **%s:** %s" % (label, ", ".join("%s %s" % (code(k), cell(v.get("version"))) for k, v in sorted(items.items()))))
    L.append("")
    if c.actions:
        L.append("### GitHub Actions used (pinned by full commit SHA)\n")
        L.append(table(["Action", "Pinned commit", "Version comment"], [[code(a), code(s), cell(v)] for a, s, v in c.actions]))
    L.append("### Controls in effect\n")
    for line in (
        "Workflow trigger is `pull_request` (never `pull_request_target`); the job token is `contents: read`; no secrets are used.",
        "Scripts, policy, rules, baseline, suppressions and the tool lock are read from the trusted base commit, not from the PR.",
        "The code under test is copied without `.git`, is never built, installed or executed; npm runs with `--ignore-scripts`, Go with `GOTOOLCHAIN=local`.",
        "Every scanner runs in its own fresh GitHub-hosted VM job; tools are installed only from `tools/tools.lock.json` after SHA-256 checks.",
        "Trivy and Opengrep binaries are verified with Sigstore (cosign) against the pinned signer identity before they run.",
        "KICS runs from an image pinned by digest with `--network none --read-only --cap-drop ALL`; the compromised Checkmarx and Aqua GitHub Actions are never used.",
        "Known limit: on a personal repository a PR that edits `.github/workflows/pr-security.yml` itself changes what runs for that PR. CODEOWNERS review is the control; organization rulesets with required workflows remove this gap.",
    ):
        L.append("- " + line)
    L.append("")
    pr = c.doc.get("pysa_pruned_models") or {}
    if pr.get("removed_blocks"):
        L.append("Pysa: %d bundled model blocks for libraries that are not installed (Django, Flask internals, YAML, ...) were pruned so the remaining "
                 "standard-library sink models verify. Our own models are never pruned.\n" % len(pr["removed_blocks"]))


def sec_intel(c, L):
    L.append("## 11. Vulnerability intelligence\n")
    it = c.doc.get("intel") or {}
    g, t = it.get("grype") or {}, it.get("trivy") or {}
    rows = [
        ["Grype DB (includes CISA KEV and FIRST EPSS)", cell(g.get("built") or g.get("Built") or "-"), cell(g.get("schemaVersion") or g.get("SchemaVersion") or "")],
        ["Trivy DB", cell(t.get("UpdatedAt") or "-"), cell("next update " + str(t.get("NextUpdate")) if t.get("NextUpdate") else "")],
        ["OSV.dev offline databases", cell((it.get("osv-scanner") or {}).get("downloaded_utc") or "-"), "downloaded at the start of this run"],
        ["Go vulnerability database", cell((it.get("govulncheck") or {}).get("downloaded_utc") or "-"), cell("sha256 " + str((it.get("govulncheck") or {}).get("sha256", ""))[:16])],
    ]
    L.append(table(["Source", "Built / downloaded (UTC)", "Notes"], rows))
    L.append("KEV = listed in the CISA Known Exploited Vulnerabilities catalog (exploited in the wild). EPSS = FIRST's estimated probability that the "
             "vulnerability is exploited in the next 30 days; it is not the probability that *this* application is compromised.\n")


def sec_sbom(c, L):
    L.append("## 12. Software bill of materials\n")
    sb = load_json(os.path.join(c.raw, "syft", "cyclonedx.json"), default=None)
    if not sb:
        L.append("No SBOM was produced.\n")
        return
    comps = sb.get("components") or []
    by_type, lic = {}, {}
    for comp in comps:
        purl = comp.get("purl") or ""
        eco = purl.split(":", 1)[1].split("/", 1)[0] if purl.startswith("pkg:") else comp.get("type", "other")
        by_type[eco] = by_type.get(eco, 0) + 1
        for l in comp.get("licenses") or []:
            name = (l.get("license") or {}).get("id") or (l.get("license") or {}).get("name") or l.get("expression")
            if name:
                lic[name] = lic.get(name, 0) + 1
    L.append("Syft found **%d components**. Full SBOMs: `raw/syft/cyclonedx.json` (CycloneDX) and `raw/syft/spdx.json` (SPDX).\n" % len(comps))
    if by_type:
        L.append(table(["Ecosystem", "Components"], [[code(k), v] for k, v in sorted(by_type.items(), key=lambda x: -x[1])]))
    if lic:
        L.append(table(["License", "Components"], [[cell(k), v] for k, v in sorted(lic.items(), key=lambda x: -x[1])[:15]]))


def sec_baseline(c, L):
    L.append("## 13. Baseline and suppressions\n")
    b = c.doc.get("baseline") or {}
    L.append(table(["Item", "Value"], [
        ["New findings (not in the approved baseline)", (b.get("counts") or {}).get("NEW", 0)],
        ["Existing findings (approved baseline)", (b.get("counts") or {}).get("EXISTING", 0)],
        ["Resolved since the baseline", len(b.get("resolved_finding_ids", []))],
        ["Baseline entries past their target date (treated as new)", len(b.get("expired_target_dates", []))],
        ["Baseline size", b.get("baseline_size", 0)],
        ["Active suppressions", c.verdict.get("active_suppressions", 0)],
    ]))
    sup = c.sup.get("suppressions", [])
    if sup:
        L.append(table(["Finding", "Path", "Owner", "Approver", "Expires", "Ticket", "Reason"],
                       [[code(s.get("finding_id")), code(s.get("path")), cell(s.get("owner")), cell(s.get("approver")), cell(s.get("expires")),
                         cell(s.get("ticket")), cell(s.get("reason"), 200)] for s in sup]))
    L.append("Baseline and suppressions live in `config/` (protected by CODEOWNERS) and are read from the trusted base commit, so a PR cannot "
             "approve its own findings.\n")


def sec_limits(c, L):
    L.append("## 14. Coverage gaps and limitations\n")
    gaps = [w for w in c.verdict["warnings"] if w["code"] == "G02"]
    if gaps:
        L.append("**Gaps in this run:**\n")
        for g in gaps:
            L.append("- " + esc(g["message"], 500))
        L.append("")
    L.append("**Always true for this pipeline:**\n")
    for line in (
        "A clean result means the configured tools found no known issue. It is not proof that the code is secure.",
        "Reachability is proven only for Go (govulncheck). For Python and JavaScript dependencies it is UNKNOWN, which does not mean unreachable.",
        "Terraform is scanned as HCL without `terraform plan`, so values from variables, modules and data sources may not be resolved.",
        "CDK apps are never synthesized (that would execute PR code); only committed `cdk.out` templates are scanned.",
        "Helm charts and Kustomize overlays are not rendered yet; their raw files are only partly covered.",
        "pip-audit and npm audit need network access to their advisory APIs; all other scanners run with no network in the scan stage.",
        "PR runs scan the files in the commit, not the full git history, for secrets.",
        "GitHub-hosted runners have no outbound firewall for the bootstrap and upload steps; only the scan stage is isolated.",
        "Attack paths are rule-based correlations. 'Exposure could not be determined from repository files' means exactly that.",
    ):
        L.append("- " + line)
    L.append("")


def sec_glossary(L):
    L.append("## 15. Glossary\n")
    L.append(table(["Term", "Meaning"], [
        ["CRITICAL / HIGH / MEDIUM / LOW", "Severity from the tool (CVSS >= 9 / 7 / 4 / > 0 where a score exists). Tools without severities default to MEDIUM."],
        ["NEW / EXISTING / SUPPRESSED", "Not in the approved baseline / in the baseline with an owner and target date / covered by an approved, unexpired suppression."],
        ["Gate effect", "BLOCK = this finding alone fails the gate; WARN = reported, not blocking (tool in warn mode); INFO = below the policy threshold."],
        ["KEV", "CISA Known Exploited Vulnerabilities: attackers are exploiting it in the wild."],
        ["EPSS", "Exploit Prediction Scoring System: probability (0-1) of exploitation activity in the next 30 days."],
        ["Reachability CONFIRMED", "govulncheck found a call path from this code to the vulnerable function."],
        ["Reachability NOT_DETECTED", "The vulnerable package is used, but no call to the vulnerable function was found."],
        ["Taint flow", "A tracked path from attacker-controlled input (source) to a dangerous operation (sink)."],
    ]))


def sec_files(L):
    L.append("## 16. Files in this artifact\n")
    L.append(table(["File", "Contents"], [
        [code("Report/report.md"), "This report."],
        [code("Report/findings.json"), "Every normalized finding (schema 2) with evidence, plus tool status, detection and intelligence metadata."],
        [code("Report/verdict.json"), "Gate result, every rule outcome, blocking reasons and warnings."],
        [code("Report/attack-paths.json"), "Attack-path rule results with evidence finding IDs."],
        [code("Report/baseline-comparison.json"), "New / existing / resolved counts against the approved baseline."],
        [code("Report/tool-status.json"), "Per-scanner execution record: version, network mode, exit code, duration, command."],
        [code("Report/raw/<tool>/"), "Original output of every scanner (SARIF/JSON), its status.json and stderr. Secret values are redacted at the source."],
        [code("Report/raw/syft/"), "SBOMs in CycloneDX and SPDX format."],
    ]))


# ---------------------------------------------------------------- main

def parse_actions(trusted):
    out = []
    for root in (os.path.join(trusted, ".github", "workflows"), os.path.join(trusted, ".github", "actions")):
        for dirpath, _d, files in os.walk(root):
            for fn in files:
                if not fn.endswith((".yml", ".yaml")):
                    continue
                with open(os.path.join(dirpath, fn), encoding="utf-8") as fh:
                    for line in fh:
                        m = re.search(r"uses:\s*([A-Za-z0-9._/-]+)@([0-9a-f]{40})\s*(#\s*(\S+))?", line)
                        if m:
                            out.append((m.group(1), m.group(2), m.group(4) or ""))
    return sorted(set(out))


def main():
    if len(sys.argv) != 5:
        die("usage: build_report.py <report_dir> <raw_dir> <target_dir> <trusted_dir>")
    rdir, raw, target, trusted = sys.argv[1:5]
    c = Ctx()
    c.doc = load_json(os.path.join(rdir, "findings.json"))
    c.verdict = load_json(os.path.join(rdir, "verdict.json"))
    c.policy = load_json(os.path.join(trusted, "config", "policy.json"))
    c.lock = load_json(os.path.join(trusted, "tools", "tools.lock.json"), default={}) or {}
    c.sup = load_json(os.path.join(trusted, "config", "suppressions.json"), default={"suppressions": []}) or {"suppressions": []}
    c.findings = c.doc["findings"]
    c.paths = c.doc.get("attack_paths") or []
    c.repo, c.server, c.sha = c.doc.get("repository"), c.doc.get("server_url") or "https://github.com", c.doc.get("commit_sha")
    c.target, c.raw, c.file_cache = target, raw, {}
    c.actions = parse_actions(trusted)
    secret_lines = {(f["file"], n) for f in c.findings if f["category"] == "SECRETS" and f.get("file")
                    for n in range(f.get("line_start") or 0, (f.get("line_end") or f.get("line_start") or 0) + 1)}

    L = []
    sec_header(c, L)
    sec_contents(L)
    sec_summary(c, L)
    sec_gate(c, L)
    sec_paths(c, L)
    sec_overview(c, L)
    sec_findings(c, L, secret_lines)
    sec_deps(c, L)
    sec_aws(c, L)
    sec_scope(c, L)
    sec_execlog(c, L)
    sec_integrity(c, L)
    sec_intel(c, L)
    sec_sbom(c, L)
    sec_baseline(c, L)
    sec_limits(c, L)
    sec_glossary(L)
    sec_files(L)
    L.append("\n*Generated by the aivar-sec-pipeline POC. Deterministic: no AI was used to find, rank or describe these findings.*\n")
    with open(os.path.join(rdir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
    write_json(os.path.join(rdir, "tool-status.json"), c.doc["tool_status"])
    print("report.md written: %d findings, %d attack paths, %d KB" % (len(c.findings), len(c.paths), os.path.getsize(os.path.join(rdir, "report.md")) // 1024))


if __name__ == "__main__":
    main()
