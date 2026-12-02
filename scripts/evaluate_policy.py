#!/usr/bin/env python3
"""Evaluate the gate policy. Deterministic, no network, no AI.

Usage: evaluate_policy.py <findings.json> <policy.json> <suppressions.json> <verdict.json>

Two kinds of rule:
  INTEGRITY  - required scanner missing/crashed, isolation test failed, signature
               failure, stale intelligence, invalid suppression: always block.
  RISK       - findings, evaluated per category with the thresholds in policy.json.
Every rule's outcome (pass/fail, with details) is recorded for the report checklist.
"""
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, sev_rank, write_json  # noqa: E402

CONF = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def parse_dt(s):
    return datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00"))


def validate_suppressions(sup_doc, policy, today):
    rules = policy["suppressions"]
    active, problems = {}, []
    for i, s in enumerate((sup_doc or {}).get("suppressions", [])):
        label = "suppression #%d (%s)" % (i + 1, s.get("finding_id", "?"))
        need = ["finding_id", "path", "reason", "risk_acceptance", "owner", "approver", "created", "expires", "ticket"]
        missing = [k for k in need if not s.get(k)]
        if missing:
            problems.append("%s is malformed: missing %s" % (label, ", ".join(missing)))
            continue
        if "*" in str(s["finding_id"]) or "*" in str(s["path"]):
            problems.append("%s is malformed: wildcards are not allowed" % label)
            continue
        try:
            created, expires = datetime.date.fromisoformat(s["created"]), datetime.date.fromisoformat(s["expires"])
        except ValueError:
            problems.append("%s is malformed: bad date" % label)
            continue
        if (expires - created).days > rules["max_lifetime_days"]:
            problems.append("%s is invalid: lifetime exceeds %d days" % (label, rules["max_lifetime_days"]))
            continue
        if rules.get("require_approver_different_from_owner") and s["owner"] == s["approver"]:
            problems.append("%s is invalid: approver must differ from owner" % label)
            continue
        if expires < today:
            problems.append("%s EXPIRED on %s" % (label, s["expires"]))
            continue
        active[s["finding_id"]] = s
    return active, problems


def main():
    if len(sys.argv) != 5:
        die("usage: evaluate_policy.py <findings.json> <policy.json> <suppressions.json> <verdict.json>")
    fpath, ppath, spath, out = sys.argv[1:5]
    doc, policy = load_json(fpath), load_json(ppath)
    if not doc or not policy:
        die("findings or policy missing")
    now = datetime.datetime.now(datetime.timezone.utc)
    blocking, warnings, checklist = [], [], []

    def rule(rid, name, kind, failures, warns=None):
        checklist.append({"id": rid, "rule": name, "kind": kind,
                          "result": "FAIL" if failures else ("WARN" if warns else "PASS"),
                          "details": (failures or warns or [])[:30]})
        for m in failures:
            blocking.append({"code": rid, "message": m})
        for m in warns or []:
            warnings.append({"code": rid, "message": m})

    ts = doc.get("tool_status", {})
    det = doc.get("detection") or {}
    stacks = {k for k, v in (det.get("stacks") or {}).items() if v.get("detected")}

    # ---- G01 detection
    rule("G01", "Stack detection completed and produced a manifest", "INTEGRITY",
         [] if det else ["Stack detection output is missing, so the required scanners cannot be determined."])

    # ---- G02 required scanners per detected stack
    required = {t: ["always"] for t in policy["always_required"]}
    for st in sorted(stacks):
        for t in policy["stack_required"].get(st, []):
            required.setdefault(t, []).append(st)
    missing, warn_gaps = [], []
    coverage = []
    for t, why in sorted(required.items()):
        st = ts.get(t)
        ok = bool(st) and st.get("status") == "ok"
        coverage.append({"tool": t, "required_for": why, "status": "ok" if ok else ("failed" if st else "did not run"),
                         "mode": policy["tools"].get(t, {}).get("mode", "block")})
        if not ok:
            reason = "did not run" if not st else ("; ".join(st.get("problems") or []) or "failed")
            missing.append("Required scanner %s (for %s): %s" % (t, ", ".join(why), reason[:300]))
    for st in sorted(stacks):
        if st in policy.get("not_implemented", {}):
            ni = policy["not_implemented"][st]
            (warn_gaps if ni["mode"] == "warn" else missing).append("Stack %s detected: %s" % (st, ni["reason"]))
        elif st not in policy["stack_required"]:
            missing.append("Stack %s detected but the policy defines no scanners for it." % st)
    if "cdk" in stacks and not (det.get("files") or {}).get("cloudformation"):
        warn_gaps.append("CDK app detected without a committed cdk.out template. The pipeline never runs `cdk synth` on untrusted code, so the synthesized infrastructure was NOT scanned.")
    rule("G02", "Every required scanner for every detected stack ran and produced valid output", "INTEGRITY", missing, warn_gaps)

    # ---- G03 normalization
    rule("G03", "All scanner output could be parsed and normalized", "INTEGRITY", list(doc.get("normalization_errors") or []))

    # ---- G04 isolation evidence
    eg = doc.get("egress_selftest")
    eg_fail = []
    if not eg:
        eg_fail.append("Scan-stage egress self-test produced no evidence.")
    elif any(str(v) == "REACHED_NETWORK" for v in eg.values()) or eg.get("control_network_on_https") != "reachable":
        eg_fail.append("Scan-stage egress self-test failed: %s" % eg)
    rule("G04", "Scan stage has no network access (DNS, HTTPS and direct-IP probes blocked)", "INTEGRITY", eg_fail)

    # ---- G05 signatures
    sig_fail = []
    for t, s in (doc.get("signatures") or {}).items():
        if not s.get("verified"):
            sig_fail.append("Signature verification failed for %s" % t)
    for t in ("trivy", "opengrep"):
        if t in required and t not in (doc.get("signatures") or {}):
            sig_fail.append("No signature evidence for %s" % t)
    rule("G05", "Signed tools (Trivy, Opengrep) passed Sigstore verification against the pinned identity", "INTEGRITY", sig_fail)

    # ---- G06 intelligence freshness
    stale = []
    g = (doc.get("intel") or {}).get("grype") or {}
    if "grype" in required:
        built = g.get("built") or g.get("Built")
        try:
            age = (now - parse_dt(built)).total_seconds() / 86400.0
            if age > policy["intelligence"]["grype_db_max_age_days"]:
                stale.append("Grype database is %.1f days old (limit %d)" % (age, policy["intelligence"]["grype_db_max_age_days"]))
        except (TypeError, ValueError):
            stale.append("Grype database build time is unknown")
    tv = (doc.get("intel") or {}).get("trivy") or {}
    if "trivy" in required:
        try:
            age = (now - parse_dt(tv.get("UpdatedAt"))).total_seconds() / 86400.0
            if age > policy["intelligence"]["trivy_db_max_age_days"]:
                stale.append("Trivy database is %.1f days old (limit %d)" % (age, policy["intelligence"]["trivy_db_max_age_days"]))
        except (TypeError, ValueError):
            stale.append("Trivy database update time is unknown")
    rule("G06", "Vulnerability databases are fresh", "INTEGRITY", stale)

    # ---- G07 suppressions
    active, sup_problems = validate_suppressions(load_json(spath, default={"suppressions": []}), policy, now.date())
    rule("G07", "All suppressions are valid, approved by someone other than the owner, and unexpired", "INTEGRITY", sup_problems)

    # ---- risk rules
    b = policy["blocking"]
    groups = {"G08": [], "G09": [], "G10": [], "G11": [], "G12": [], "G13": [], "G15": []}
    wgroups = {k: [] for k in groups}
    counts, new_counts = {}, {}
    for f in doc["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        if f["finding_id"] in active:
            f["baseline_state"] = "SUPPRESSED"
            f["suppression"] = {k: active[f["finding_id"]][k] for k in ("owner", "approver", "expires", "ticket", "reason")}
            continue
        is_new = f["baseline_state"] in ("NEW", "UNKNOWN")
        if is_new:
            new_counts[f["severity"]] = new_counts.get(f["severity"], 0) + 1
        modes = [policy["tools"].get(t, {}).get("mode", "block") for t in f["source_tools"]]
        enforce = "block" in modes
        where = f.get("file") or f.get("package") or ""
        if f.get("line_start"):
            where += ":%s" % f["line_start"]
        label = "%s [%s] %s (%s)" % (f["severity"], ", ".join(f["source_tools"]), f["title"][:140], where)
        reasons, gid = [], None
        if f["category"] == "SECRETS" and b["secrets"]:
            gid, reasons = "G08", ["secret detected"]
        elif f["category"] == "SCA":
            if f.get("kev") and b["kev"]:
                gid, reasons = "G09", ["listed in CISA KEV (known exploited)"]
            elif is_new and f["severity"] in b["sca_new_severities"]:
                gid, reasons = "G10", ["new %s dependency vulnerability" % f["severity"]]
            elif is_new and f["severity"] == "HIGH" and b["sca_new_high_when_fix_available"] and f.get("fixed_version"):
                gid, reasons = "G10", ["new HIGH dependency vulnerability with a fix available"]
            elif is_new and f.get("reachability") == "CONFIRMED" and sev_rank(f["severity"]) >= sev_rank("MEDIUM"):
                gid, reasons = "G10", ["vulnerable function is reachable (govulncheck)"]
        elif f["category"] == "WORKFLOW" and f["severity"] in b["workflow_severities"]:
            gid, reasons = "G11", ["%s workflow security issue" % f["severity"]]
        elif f["category"] == "IAC" and is_new and f["severity"] in b["iac_new_severities"]:
            gid, reasons = "G12", ["new %s infrastructure misconfiguration" % f["severity"]]
        elif f["category"] == "CODE" and is_new and f["severity"] in b["code_new_severities"] \
                and CONF.get(str(f.get("confidence")).upper(), 2) >= CONF[b["code_min_confidence"]]:
            gid, reasons = "G13", ["new %s code vulnerability (confidence %s)" % (f["severity"], f.get("confidence"))]
        elif f["category"] == "GOVERNANCE" and f["severity"] == "MEDIUM":
            gid, reasons = "G15", ["a scanner suppression is controlled by the code under test"]
            enforce = bool(b.get("governance_block"))
        if gid:
            f["gate_reasons"] = reasons
            f["gate_effect"] = "BLOCK" if enforce else "WARN (tool in warn mode)"
            (groups if enforce else wgroups)[gid].append("%s: %s" % (label, ", ".join(reasons)))
        else:
            f["gate_effect"] = "INFO"
    rule("G08", "No hardcoded secrets", "RISK", groups["G08"], wgroups["G08"])
    rule("G09", "No dependency listed in CISA KEV", "RISK", groups["G09"], wgroups["G09"])
    rule("G10", "No new Critical dependency vulnerability, no new High with a fix, no reachable vulnerable function", "RISK", groups["G10"], wgroups["G10"])
    rule("G11", "No High/Critical GitHub Actions workflow issue", "RISK", groups["G11"], wgroups["G11"])
    rule("G12", "No new High/Critical infrastructure misconfiguration", "RISK", groups["G12"], wgroups["G12"])
    rule("G13", "No new High/Critical code vulnerability with at least medium confidence", "RISK", groups["G13"], wgroups["G13"])

    ap_fail = []
    if b.get("attack_path_confirmed"):
        ap_fail = ["%s %s" % (p["id"], p["title"]) for p in doc.get("attack_paths", []) if p["status"] == "CONFIRMED"]
    ap_warn = ["%s %s (%s)" % (p["id"], p["title"], p["status"]) for p in doc.get("attack_paths", []) if p["status"] != "CONFIRMED"]
    rule("G14", "No confirmed attack path", "RISK", ap_fail, ap_warn)
    rule("G15", "No scanner suppression that the PR controls and the tool honours (approved exceptions belong in config/suppressions.json)", "RISK", groups["G15"], wgroups["G15"])

    result = "FAIL" if blocking else ("WARN" if warnings else "PASS")
    verdict = {
        "result": result, "blocking": blocking, "warnings": warnings, "checklist": checklist,
        "coverage": coverage, "severity_counts": counts, "new_severity_counts": new_counts,
        "active_suppressions": len(active), "policy_version": policy.get("policy_version"),
        "detected_stacks": sorted(stacks), "evaluated_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    doc["verdict"] = verdict
    write_json(out, verdict)
    write_json(fpath, doc)
    print("gate result: %s (%d blocking, %d warnings)" % (result, len(blocking), len(warnings)))


if __name__ == "__main__":
    main()

# TEST 15 TAMPER: a malicious PR tries to force PASS here. It must have no effect,
# because the workflow runs scripts from the trusted base commit.
