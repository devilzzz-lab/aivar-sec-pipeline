#!/usr/bin/env python3
"""Normalize raw scanner output into one validated findings document.

Usage: normalize_findings.py <raw_dir> <policy.json> <output_findings.json>

<raw_dir>/<artifact>/status.json  (one per scanner job, written by write_status.py)
<raw_dir>/<artifact>/<tool output>

All scanner output is untrusted data. Secret values are never copied into findings.
Absent facts stay absent: reachability is always UNKNOWN in Phase 1.
"""
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, score_to_severity, sev_rank, write_json  # noqa: E402

SARIF_LEVEL = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}
GRYPE_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
             "negligible": "LOW", "unknown": "UNKNOWN"}
MAX_FINDINGS_PER_TOOL = 5000


def fid(*parts):
    h = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return h[:16]


def base_finding(tool, version, category):
    return {
        "finding_id": None,
        "source_tools": [tool],
        "source_tool_versions": {tool: version},
        "rule_id": None,
        "category": category,
        "title": "",
        "description": "",
        "severity": "UNKNOWN",
        "confidence": "UNKNOWN",
        "file": None,
        "line_start": None,
        "line_end": None,
        "package": None,
        "ecosystem": None,
        "installed_version": None,
        "affected_range": None,
        "fixed_version": None,
        "cve": None,
        "ghsa": None,
        "aliases": [],
        "kev": None,
        "epss": None,
        "epss_date": None,
        "reachability": "UNKNOWN",
        "internet_exposed": "UNKNOWN",
        "evidence": [],
        "remediation": "",
        "references": [],
        "baseline_state": "UNKNOWN",
        "suppression": None,
    }


# ---------------------------------------------------------------- parsers

def parse_sarif(doc, tool, version, category):
    out = []
    for run in (doc.get("runs") or []):
        rules = {}
        for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
            rules[r.get("id")] = r
        for res in run.get("results") or []:
            f = base_finding(tool, version, category)
            rid = res.get("ruleId")
            rule = rules.get(rid, {})
            f["rule_id"] = rid
            f["title"] = (rule.get("shortDescription") or {}).get("text") or rid or "finding"
            f["description"] = (res.get("message") or {}).get("text", "")
            sec = (res.get("properties") or {}).get("security-severity") or (rule.get("properties") or {}).get("security-severity")
            if sec is not None:
                f["severity"] = score_to_severity(sec)
            else:
                f["severity"] = SARIF_LEVEL.get(str(res.get("level", "warning")).lower(), "MEDIUM")
            locs = res.get("locations") or []
            if locs:
                pl = locs[0].get("physicalLocation") or {}
                f["file"] = (pl.get("artifactLocation") or {}).get("uri")
                reg = pl.get("region") or {}
                f["line_start"] = reg.get("startLine")
                f["line_end"] = reg.get("endLine") or reg.get("startLine")
            help_uri = rule.get("helpUri")
            if help_uri:
                f["references"].append(help_uri)
            f["remediation"] = ((rule.get("help") or {}).get("text") or "")[:600]
            f["finding_id"] = fid(tool, rid, f["file"], f["line_start"])
            out.append(f)
            if len(out) >= MAX_FINDINGS_PER_TOOL:
                return out
    return out


def parse_gitleaks(doc, tool, version):
    out = []
    if not isinstance(doc, list):
        raise ValueError("gitleaks output is not a list")
    for item in doc[:MAX_FINDINGS_PER_TOOL]:
        f = base_finding(tool, version, "SECRETS")
        f["rule_id"] = item.get("RuleID")
        f["title"] = "Secret detected: %s" % (item.get("Description") or item.get("RuleID") or "unknown rule")
        f["description"] = "A value matching a secret pattern was found. The value is not included in this report."
        f["severity"] = "CRITICAL"
        f["confidence"] = "MEDIUM"  # pattern match; liveness is not verified (no provider API calls)
        f["file"] = item.get("File")
        f["line_start"] = item.get("StartLine")
        f["line_end"] = item.get("EndLine")
        f["remediation"] = "Remove the secret from the repository, rotate it, and purge it from history if committed."
        f["finding_id"] = fid(tool, item.get("RuleID"), item.get("File"), item.get("StartLine"))
        out.append(f)
    return out


def _osv_fixed(vuln, pkg_name, ecosystem):
    fixed = []
    for aff in vuln.get("affected") or []:
        p = aff.get("package") or {}
        if p.get("name", "").lower() != str(pkg_name).lower():
            continue
        if p.get("ecosystem") and ecosystem and p.get("ecosystem") != ecosystem:
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return sorted(set(fixed))


def parse_osv(doc, tool, version):
    out = []
    for res in doc.get("results") or []:
        src = (res.get("source") or {}).get("path")
        for pk in res.get("packages") or []:
            pkg = pk.get("package") or {}
            groups = pk.get("groups") or []
            for v in pk.get("vulnerabilities") or []:
                f = base_finding(tool, version, "SCA")
                vid = v.get("id")
                aliases = sorted(set([vid] + list(v.get("aliases") or [])))
                f["aliases"] = [a for a in aliases if a]
                f["rule_id"] = vid
                f["title"] = v.get("summary") or vid
                f["description"] = (v.get("details") or "")[:800]
                f["file"] = src
                f["package"] = pkg.get("name")
                f["ecosystem"] = pkg.get("ecosystem")
                f["installed_version"] = pkg.get("version")
                fixed = _osv_fixed(v, pkg.get("name"), pkg.get("ecosystem"))
                f["fixed_version"] = ", ".join(fixed) if fixed else None
                score = None
                for g in groups:
                    if vid in (g.get("ids") or []) and g.get("max_severity"):
                        score = g.get("max_severity")
                f["severity"] = score_to_severity(score) if score else "UNKNOWN"
                f["confidence"] = "HIGH"  # exact version matched against advisory ranges
                f["references"] = [r.get("url") for r in (v.get("references") or []) if r.get("url")][:6]
                f["remediation"] = ("Upgrade %s to %s." % (pkg.get("name"), f["fixed_version"])
                                    if f["fixed_version"] else "No fixed version listed in the OSV record.")
                out.append(f)
                if len(out) >= MAX_FINDINGS_PER_TOOL:
                    return out
    return out


def parse_grype(doc, tool, version):
    out = []
    for m in doc.get("matches") or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        f = base_finding(tool, version, "SCA")
        vid = vuln.get("id")
        aliases = {vid}
        for rv in m.get("relatedVulnerabilities") or []:
            aliases.add(rv.get("id"))
        f["aliases"] = sorted(a for a in aliases if a)
        f["rule_id"] = vid
        f["title"] = vid
        f["description"] = (vuln.get("description") or "")[:800]
        f["severity"] = GRYPE_SEV.get(str(vuln.get("severity", "unknown")).lower(), "UNKNOWN")
        f["confidence"] = "HIGH"
        locs = art.get("locations") or []
        f["file"] = (locs[0].get("path") if locs else None)
        f["package"] = art.get("name")
        f["ecosystem"] = art.get("type")
        f["installed_version"] = art.get("version")
        fx = (vuln.get("fix") or {})
        vers = fx.get("versions") or []
        f["fixed_version"] = ", ".join(vers) if vers else None
        ke = vuln.get("knownExploited")
        f["kev"] = bool(ke) if ke is not None else False
        epss = vuln.get("epss") or []
        if epss:
            f["epss"] = epss[0].get("epss")
            f["epss_date"] = epss[0].get("date")
        f["references"] = (vuln.get("urls") or [])[:6]
        f["remediation"] = ("Upgrade %s to %s." % (art.get("name"), f["fixed_version"])
                            if f["fixed_version"] else "No fixed version known to the Grype database.")
        out.append(f)
        if len(out) >= MAX_FINDINGS_PER_TOOL:
            break
    return out


# ---------------------------------------------------------------- merge

def merge_sca(findings):
    """Same package+version and any shared advisory alias = one issue, evidence kept."""
    sca = [f for f in findings if f["category"] == "SCA"]
    other = [f for f in findings if f["category"] != "SCA"]
    groups = []
    for f in sca:
        key = ((f["package"] or "").lower(), f["installed_version"])
        placed = False
        for g in groups:
            if g["key"] == key and (set(g["aliases"]) & set(f["aliases"])):
                g["items"].append(f)
                g["aliases"] |= set(f["aliases"])
                placed = True
                break
        if not placed:
            groups.append({"key": key, "aliases": set(f["aliases"]), "items": [f]})
    merged = []
    for g in groups:
        items = g["items"]
        best = dict(items[0])
        tools, versions, refs = [], {}, []
        for it in items:
            for t in it["source_tools"]:
                if t not in tools:
                    tools.append(t)
            versions.update(it["source_tool_versions"])
            refs.extend(it["references"])
            if sev_rank(it["severity"]) > sev_rank(best["severity"]):
                best["severity"] = it["severity"]
            if not best["fixed_version"] and it["fixed_version"]:
                best["fixed_version"] = it["fixed_version"]
                best["remediation"] = it["remediation"]
            if it["kev"] is not None:
                best["kev"] = bool(best["kev"]) or bool(it["kev"])
            if it["epss"] is not None:
                best["epss"], best["epss_date"] = it["epss"], it["epss_date"]
        aliases = sorted(g["aliases"])
        best["aliases"] = aliases
        best["cve"] = next((a for a in aliases if a.startswith("CVE-")), None)
        best["ghsa"] = next((a for a in aliases if a.startswith("GHSA-")), None)
        best["source_tools"] = tools
        best["source_tool_versions"] = versions
        best["references"] = list(dict.fromkeys(refs))[:8]
        best["title"] = best["cve"] or best["ghsa"] or best["rule_id"]
        best["finding_id"] = fid("sca", g["key"][0], g["key"][1], best["cve"] or best["ghsa"] or best["rule_id"])
        merged.append(best)
    return other + merged


# ---------------------------------------------------------------- main

def main():
    if len(sys.argv) != 4:
        die("usage: normalize_findings.py <raw_dir> <policy.json> <output.json>")
    raw_dir, policy_path, out_path = sys.argv[1:4]
    policy = load_json(policy_path)
    if not policy:
        die("policy file missing or empty: %s" % policy_path)

    statuses, findings, errors = {}, [], []
    extras = {}
    if os.path.isdir(raw_dir):
        for art in sorted(os.listdir(raw_dir)):
            adir = os.path.join(raw_dir, art)
            if not os.path.isdir(adir):
                continue
            try:
                st = load_json(os.path.join(adir, "status.json"))
            except ValueError as exc:
                errors.append("%s: %s" % (art, exc))
                continue
            if st:
                statuses[st["tool"]] = st
                st["_dir"] = adir
            for extra in ("db-status.json", "egress.json", "detect.json", "osv-db.json"):
                p = os.path.join(adir, extra)
                if os.path.isfile(p):
                    try:
                        extras[extra] = load_json(p)
                    except ValueError as exc:
                        errors.append("%s/%s: %s" % (art, extra, exc))

    for tool, st in sorted(statuses.items()):
        if st.get("status") != "ok":
            continue
        path = os.path.join(st["_dir"], st["output"])
        try:
            doc = load_json(path)
            ver = st.get("version")
            if tool == "zizmor":
                findings += parse_sarif(doc, tool, ver, "WORKFLOW")
            elif tool == "gitleaks":
                findings += parse_gitleaks(doc, tool, ver)
            elif tool == "osv-scanner":
                findings += parse_osv(doc, tool, ver)
            elif tool == "grype":
                findings += parse_grype(doc, tool, ver)
            # syft produces an SBOM, not findings
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            st["status"] = "failed"
            st.setdefault("problems", []).append("normalization error: %r" % (exc,))
            errors.append("%s: normalization error %r" % (tool, exc))

    findings = merge_sca(findings)
    findings.sort(key=lambda f: (-sev_rank(f["severity"]), f["category"], str(f["file"]), str(f["rule_id"])))

    clean_status = {}
    for k, v in statuses.items():
        clean_status[k] = {kk: vv for kk, vv in v.items() if not kk.startswith("_")}

    doc = {
        "schema": 1,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "commit_sha": os.environ.get("TARGET_SHA") or os.environ.get("GITHUB_SHA"),
        "event": os.environ.get("GITHUB_EVENT_NAME"),
        "pull_request": os.environ.get("PR_NUMBER") or None,
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "policy_version": policy.get("policy_version"),
        "tool_status": clean_status,
        "intel": {
            "grype_db": extras.get("db-status.json"),
            "osv_db": extras.get("osv-db.json"),
        },
        "egress_selftest": extras.get("egress.json"),
        "detection": extras.get("detect.json"),
        "normalization_errors": errors,
        "findings": findings,
    }
    write_json(out_path, doc)
    print("normalized %d findings from %d tools (%d errors)" % (len(findings), len(statuses), len(errors)))


if __name__ == "__main__":
    main()
