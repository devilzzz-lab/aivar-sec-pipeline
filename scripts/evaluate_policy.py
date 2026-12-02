#!/usr/bin/env python3
"""Evaluate the gate policy. Deterministic, no network, no AI.

Usage: evaluate_policy.py <findings.json> <policy.json> <suppressions.json> <verdict.json>

Two kinds of failure:
  - Integrity / required-control failures: always block (fail closed).
  - Vulnerability findings: risk based, using policy.json.
"""
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, sev_rank, write_json  # noqa: E402


def parse_dt(s):
    s = str(s).replace("Z", "+00:00")
    return datetime.datetime.fromisoformat(s)


def validate_suppressions(sup_doc, policy, today):
    """Return (active_by_finding_id, problems). Expired or malformed => problem (blocks)."""
    rules = policy["suppressions"]
    active, problems = {}, []
    for i, s in enumerate((sup_doc or {}).get("suppressions", [])):
        label = "suppression #%d (%s)" % (i + 1, s.get("finding_id", "?"))
        need = ["finding_id", "path", "reason", "risk_acceptance", "owner", "approver", "created", "expires", "ticket"]
        missing = [k for k in need if not s.get(k)]
        if missing:
            problems.append("%s malformed: missing %s" % (label, ", ".join(missing)))
            continue
        if "*" in str(s["finding_id"]) or "*" in str(s["path"]):
            problems.append("%s malformed: wildcards are not allowed" % label)
            continue
        try:
            created = datetime.date.fromisoformat(s["created"])
            expires = datetime.date.fromisoformat(s["expires"])
        except ValueError:
            problems.append("%s malformed: bad date" % label)
            continue
        if (expires - created).days > rules["max_lifetime_days"]:
            problems.append("%s malformed: lifetime exceeds %d days" % (label, rules["max_lifetime_days"]))
            continue
        if rules.get("require_approver_different_from_owner") and s["owner"] == s["approver"]:
            problems.append("%s invalid: approver must differ from owner" % label)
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
    doc = load_json(fpath)
    policy = load_json(ppath)
    if not doc or not policy:
        die("findings or policy missing")
    now = datetime.datetime.now(datetime.timezone.utc)
    today = now.date()

    blocking, warnings = [], []

    def block(code, msg):
        blocking.append({"code": code, "message": msg})

    def warn(code, msg):
        warnings.append({"code": code, "message": msg})

    # 1. required scanners
    tool_status = doc.get("tool_status", {})
    for tool, cfg in policy["tools"].items():
        st = tool_status.get(tool)
        if cfg["required"] and (not st or st.get("status") != "ok"):
            why = "did not run" if not st else "; ".join(st.get("problems", [])) or "failed"
            block("SCANNER_INCOMPLETE", "Required scanner %s: %s" % (tool, why))
    for err in doc.get("normalization_errors", []):
        block("NORMALIZATION_ERROR", err)

    # 2. detection and isolation evidence
    det = doc.get("detection")
    if not det:
        block("DETECTION_MISSING", "Stack detection output is missing")
    eg = doc.get("egress_selftest")
    if policy["checks"]["egress_selftest"]["required"]:
        if not eg:
            block("EGRESS_TEST_MISSING", "Scan-stage egress self-test did not produce evidence")
        elif any(str(v) == "REACHED_NETWORK" for v in eg.values()) or eg.get("control_network_on_https") != "reachable":
            block("EGRESS_TEST_FAILED", "Scan-stage egress self-test failed or was invalid")

    # 3. coverage gaps for detected stacks
    coverage = []
    if det:
        for stack, info in det.get("stacks", {}).items():
            if not info.get("detected"):
                continue
            plan = policy["stack_scanners"].get(stack)
            if plan is None:
                if stack != "github_actions":
                    block("UNKNOWN_STACK", "Stack %s detected but has no policy entry" % stack)
                continue
            if plan["implemented"]:
                # Phase 2/3 will check per-scanner status here. Until then, fail closed.
                block("STACK_SCANNER_UNCHECKED", "Stack %s marked implemented but gate has no check yet" % stack)
            else:
                msg = "Stack %s detected; planned scanners not built yet: %s" % (stack, ", ".join(plan["scanners"]))
                coverage.append({"stack": stack, "planned": plan["scanners"], "status": "NOT_SCANNED"})
                (block if plan["gap_mode"] == "block" else warn)("COVERAGE_GAP", msg)

    # 4. intelligence freshness
    gdb = (doc.get("intel") or {}).get("grype_db")
    max_age = policy["intelligence"]["grype_db_max_age_days"]
    if not gdb or not gdb.get("built"):
        block("INTEL_STALE", "Grype database build time unknown")
    else:
        try:
            built = parse_dt(gdb["built"])
            age = (now - built).total_seconds() / 86400.0
            if age > max_age:
                block("INTEL_STALE", "Grype database is %.1f days old (limit %d)" % (age, max_age))
        except ValueError:
            block("INTEL_STALE", "Grype database build time not parseable")

    # 5. suppressions
    sup_doc = load_json(spath, default={"suppressions": []})
    active, sup_problems = validate_suppressions(sup_doc, policy, today)
    for p in sup_problems:
        block("SUPPRESSION_INVALID", p)

    # 6. findings
    rules = policy["blocking"]
    counts = {}
    for f in doc["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        if f["finding_id"] in active:
            f["baseline_state"] = "SUPPRESSED"
            f["suppression"] = {k: active[f["finding_id"]][k] for k in ("owner", "approver", "expires", "ticket")}
            continue
        tools_blocking = any(policy["tools"].get(t, {}).get("mode") == "block" for t in f["source_tools"])
        reasons = []
        if f["category"] == "SECRETS" and rules["block_secrets"]:
            reasons.append("secret detected")
        if f["category"] == "SCA" and f.get("kev") and rules["block_kev"]:
            reasons.append("listed in CISA KEV")
        is_new = f["baseline_state"] in ("NEW", "UNKNOWN")
        if f["category"] == "SCA" and is_new:
            if f["severity"] in rules["block_new_severities"]:
                reasons.append("new %s vulnerability" % f["severity"])
            elif f["severity"] == "HIGH" and rules["block_new_high_when_fix_available"] and f.get("fixed_version"):
                reasons.append("new HIGH vulnerability with a fix available")
        if f["category"] == "WORKFLOW" and f["severity"] in rules["block_workflow_severities"]:
            reasons.append("%s workflow security issue" % f["severity"])
        if reasons:
            msg = "%s %s: %s (%s)" % (f["severity"], f.get("title"), ", ".join(reasons), f.get("file") or f.get("package") or "")
            (block if tools_blocking else warn)("FINDING", msg)
            f["gate_reasons"] = reasons

    result = "FAIL" if blocking else ("WARN" if warnings or doc["findings"] else "PASS")
    verdict = {
        "result": result,
        "blocking": blocking,
        "warnings": warnings,
        "coverage": coverage,
        "severity_counts": counts,
        "active_suppressions": len(active),
        "policy_version": policy.get("policy_version"),
        "evaluated_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    write_json(out, verdict)
    write_json(fpath, doc)
    print("gate result: %s (%d blocking, %d warnings)" % (result, len(blocking), len(warnings)))


if __name__ == "__main__":
    main()
