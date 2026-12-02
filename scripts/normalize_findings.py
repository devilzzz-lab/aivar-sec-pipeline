#!/usr/bin/env python3
"""Normalize raw scanner output into one validated findings document.

Usage: normalize_findings.py <raw_dir> <policy.json> <output_findings.json>
Env:   TARGET_DIR (optional) - read-only checkout of the code under test, used to
       read installed npm versions from lockfiles and to locate resource lines.

<raw_dir>/<tool>/status.json  is written by run_tool.sh / write_status.py.
All scanner output is untrusted data: it is parsed defensively, never executed,
and secret values are never copied into findings. Facts a tool did not establish
stay absent (reachability UNKNOWN, fixed_version null, ...).
"""
import hashlib
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, load_json_any, score_to_severity, sev_rank, write_json  # noqa: E402

MAX_PER_TOOL = 5000
SARIF_LEVEL = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}
WORD_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "moderate": "MEDIUM", "low": "LOW",
            "negligible": "LOW", "info": "INFO", "informational": "INFO", "trace": "INFO", "unknown": "UNKNOWN",
            "error": "HIGH", "warning": "MEDIUM", "note": "LOW"}
PYSA_RULES = {
    5001: ("Possible shell injection", "CRITICAL", "CWE-78"),
    5005: ("SQL injection", "HIGH", "CWE-89"),
    5051: ("SQL injection (user input formatted into a SQL string)", "HIGH", "CWE-89"),
    6064: ("Environment variable or import injection may result in RCE", "CRITICAL", "CWE-94"),
    6065: ("Command-line argument injection may result in RCE", "CRITICAL", "CWE-78"),
    6066: ("Unsafe deserialization may result in RCE", "CRITICAL", "CWE-502"),
    5011: ("Server-side request forgery", "HIGH", "CWE-918"),
    5002: ("Code injection", "CRITICAL", "CWE-94"),
    6073: ("Path traversal / file system access with user input", "HIGH", "CWE-22"),
}
REACH_RANK = {"UNKNOWN": 0, "NOT_DETECTED": 1, "CONFIRMED": 2}


def fid(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


_PREFIXES = None


def norm_path(p):
    """Turn any tool-specific path into a path relative to the repository root."""
    global _PREFIXES
    if p is None:
        return None
    p = str(p)
    if p.startswith("file://"):
        p = p[7:]
    if _PREFIXES is None:
        ws = os.environ.get("GITHUB_WORKSPACE", "")
        _PREFIXES = [x for x in (ws + "/scan-src/", "/github/workspace/scan-src/", "scan-src/", "./scan-src/",
                                 "/path/", "/src/") if x and x != "/scan-src/"]
    for pre in _PREFIXES:
        if p.startswith(pre):
            p = p[len(pre):]
            break
    m = re.search(r"/scan-src/(.*)$", p)
    if m:
        p = m.group(1)
    return p.lstrip("/") or None


def sev_word(x, default="UNKNOWN"):
    if x is None:
        return default
    return WORD_SEV.get(str(x).strip().lower(), default)


def base(tool, version, category):
    return {
        "finding_id": None, "source_tools": [tool], "source_tool_versions": {tool: version},
        "rule_id": None, "rule_url": None, "category": category, "title": "", "description": "",
        "severity": "UNKNOWN", "confidence": "UNKNOWN", "file": None, "line_start": None, "line_end": None,
        "resource": None, "package": None, "ecosystem": None, "installed_version": None,
        "affected_range": None, "fixed_version": None, "direct_dependency": None, "cve": None, "ghsa": None,
        "aliases": [], "cwe": [], "cvss": None, "kev": None, "epss": None, "epss_percentile": None,
        "epss_date": None, "reachability": "UNKNOWN", "reachability_evidence": None,
        "internet_exposed": "UNKNOWN", "flow": [], "evidence": [], "remediation": "", "references": [],
        "also_reported_by": [], "baseline_state": "UNKNOWN", "suppression": None,
    }


def as_int(x):
    try:
        return int(str(x).split("-")[0])
    except (TypeError, ValueError):
        return None


def cwe_list(x):
    out = []
    for c in (x if isinstance(x, list) else [x]):
        if not c:
            continue
        m = re.search(r"CWE-?(\d+)", str(c))
        if m:
            out.append("CWE-" + m.group(1))
        elif str(c).isdigit():
            out.append("CWE-" + str(c))
    return sorted(set(out))


# ------------------------------------------------------------------ SARIF (generic)

def parse_sarif(doc, tool, version, category):
    out = []
    for run in doc.get("runs") or []:
        rules = {}
        for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
            rules[r.get("id")] = r
        for res in run.get("results") or []:
            if res.get("kind") in ("pass", "notApplicable"):
                continue
            f = base(tool, version, category)
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id")
            rule = rules.get(rid, {})
            props = dict(rule.get("properties") or {})
            props.update(res.get("properties") or {})
            f["rule_id"] = rid
            f["rule_url"] = rule.get("helpUri")
            f["title"] = ((rule.get("shortDescription") or {}).get("text") or (rule.get("name")) or rid or "finding")[:300]
            f["description"] = ((res.get("message") or {}).get("text") or "")[:1500]
            sev = None
            for k, v in props.items():
                kl = k.lower()
                if "security-severity" in kl:
                    sev = score_to_severity(v)
                elif sev is None and kl.endswith("severity"):
                    sev = sev_word(v, None)
                if kl.endswith("confidence"):
                    f["confidence"] = sev_word(v, "UNKNOWN") if str(v).lower() not in ("high", "medium", "low") else str(v).upper()
            f["severity"] = sev or SARIF_LEVEL.get(str(res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning").lower(), "MEDIUM")
            locs = res.get("locations") or []
            if locs:
                pl = locs[0].get("physicalLocation") or {}
                f["file"] = norm_path((pl.get("artifactLocation") or {}).get("uri"))
                reg = pl.get("region") or {}
                f["line_start"] = reg.get("startLine")
                f["line_end"] = reg.get("endLine") or reg.get("startLine")
                snip = (reg.get("snippet") or {}).get("text")
                if snip and category != "SECRETS":
                    f["evidence"].append(snip[:400])
                logical = locs[0].get("logicalLocations") or []
                if logical:
                    f["resource"] = logical[0].get("fullyQualifiedName") or logical[0].get("name")
            f["cwe"] = cwe_list([t for t in (props.get("tags") or []) if "CWE" in str(t)])
            f["remediation"] = ((rule.get("help") or {}).get("text") or (rule.get("fullDescription") or {}).get("text") or "")[:800]
            if f["rule_url"]:
                f["references"].append(f["rule_url"])
            f["finding_id"] = fid(tool, rid, f["file"], f["line_start"], f["description"][:80])
            out.append(f)
            if len(out) >= MAX_PER_TOOL:
                return out
    return out


# ------------------------------------------------------------------ secrets

def parse_gitleaks(doc, tool, version):
    out = []
    for it in (doc or [])[:MAX_PER_TOOL]:
        f = base(tool, version, "SECRETS")
        f["rule_id"] = it.get("RuleID")
        f["title"] = "Hardcoded secret: %s" % (it.get("Description") or it.get("RuleID") or "unknown rule")
        f["description"] = ("A value matching the '%s' secret pattern (entropy %.2f) is committed in this file. "
                            "The value itself is never written to this report." % (it.get("RuleID"), float(it.get("Entropy") or 0)))
        f["severity"] = "CRITICAL"
        f["confidence"] = "MEDIUM"
        f["file"] = norm_path(it.get("File"))
        f["line_start"], f["line_end"] = it.get("StartLine"), it.get("EndLine")
        f["cwe"] = ["CWE-798"]
        f["remediation"] = ("1) Treat the credential as compromised and revoke/rotate it now. 2) Remove it from the code and load it "
                            "from AWS Secrets Manager / SSM Parameter Store or an environment variable injected at deploy time. "
                            "3) If it was ever pushed, purge it from git history (git filter-repo) and force a new key.")
        f["references"] = ["https://cwe.mitre.org/data/definitions/798.html",
                           "https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html"]
        f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"])
        out.append(f)
    return out


# ------------------------------------------------------------------ SCA

def _osv_fixed(vuln, name):
    fixed, ranges = [], []
    for aff in vuln.get("affected") or []:
        if str((aff.get("package") or {}).get("name", "")).lower() != str(name).lower():
            continue
        for rng in aff.get("ranges") or []:
            intro, fx = None, None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    intro = ev["introduced"]
                if "fixed" in ev:
                    fx = ev["fixed"]
                    fixed.append(fx)
                if "last_affected" in ev:
                    ranges.append(">=%s, <=%s" % (intro, ev["last_affected"]))
            if fx:
                ranges.append(">=%s, <%s" % (intro or "0", fx))
    return sorted(set(fixed)), "; ".join(dict.fromkeys(ranges)) or None


def parse_osv(doc, tool, version):
    out = []
    for res in doc.get("results") or []:
        src = norm_path((res.get("source") or {}).get("path"))
        for pk in res.get("packages") or []:
            pkg = pk.get("package") or {}
            groups = pk.get("groups") or []
            for v in pk.get("vulnerabilities") or []:
                f = base(tool, version, "SCA")
                vid = v.get("id")
                f["aliases"] = sorted(a for a in set([vid] + list(v.get("aliases") or [])) if a)
                f["rule_id"] = vid
                f["title"] = (v.get("summary") or vid)[:300]
                f["description"] = (v.get("details") or "")[:1500]
                f["file"] = src
                f["package"], f["ecosystem"], f["installed_version"] = pkg.get("name"), pkg.get("ecosystem"), pkg.get("version")
                fixed, rng = _osv_fixed(v, pkg.get("name"))
                f["fixed_version"] = ", ".join(fixed) if fixed else None
                f["affected_range"] = rng
                score = None
                for g in groups:
                    if vid in (g.get("ids") or []) and g.get("max_severity"):
                        score = g.get("max_severity")
                f["severity"] = score_to_severity(score) if score else "UNKNOWN"
                f["cvss"] = float(score) if score else None
                f["cwe"] = cwe_list((v.get("database_specific") or {}).get("cwe_ids") or [])
                f["confidence"] = "HIGH"
                f["references"] = [r.get("url") for r in (v.get("references") or []) if r.get("url")][:8]
                out.append(f)
                if len(out) >= MAX_PER_TOOL:
                    return out
    return out


def parse_grype(doc, tool, version):
    out = []
    for m in (doc.get("matches") or [])[:MAX_PER_TOOL]:
        vuln, art = m.get("vulnerability") or {}, m.get("artifact") or {}
        f = base(tool, version, "SCA")
        vid = vuln.get("id")
        al = {vid} | {rv.get("id") for rv in (m.get("relatedVulnerabilities") or [])}
        f["aliases"] = sorted(a for a in al if a)
        f["rule_id"] = vid
        f["title"] = vid
        desc = vuln.get("description") or next((rv.get("description") for rv in (m.get("relatedVulnerabilities") or []) if rv.get("description")), "")
        f["description"] = (desc or "")[:1500]
        f["severity"] = sev_word(vuln.get("severity"))
        f["confidence"] = "HIGH"
        locs = art.get("locations") or []
        f["file"] = norm_path(locs[0].get("path")) if locs else None
        f["package"], f["ecosystem"], f["installed_version"] = art.get("name"), art.get("type"), art.get("version")
        vers = (vuln.get("fix") or {}).get("versions") or []
        f["fixed_version"] = ", ".join(vers) if vers else None
        f["kev"] = bool(vuln.get("knownExploited"))
        ep = vuln.get("epss") or []
        if ep:
            f["epss"], f["epss_percentile"], f["epss_date"] = ep[0].get("epss"), ep[0].get("percentile"), ep[0].get("date")
        for c in vuln.get("cvss") or []:
            sc = (c.get("metrics") or {}).get("baseScore")
            if sc is not None:
                f["cvss"] = max(f["cvss"] or 0, float(sc))
        f["references"] = (vuln.get("urls") or [])[:8]
        out.append(f)
    return out


def parse_trivy(doc, tool, version):
    out = []
    for res in doc.get("Results") or []:
        target = norm_path(res.get("Target"))
        for v in res.get("Vulnerabilities") or []:
            f = base(tool, version, "SCA")
            vid = v.get("VulnerabilityID")
            f["aliases"] = sorted(a for a in {vid} | set(v.get("VendorIDs") or []) if a)
            f["rule_id"] = vid
            f["title"] = (v.get("Title") or vid or "")[:300]
            f["description"] = (v.get("Description") or "")[:1500]
            f["severity"] = sev_word(v.get("Severity"))
            f["confidence"] = "HIGH"
            f["file"] = target
            f["package"], f["ecosystem"], f["installed_version"] = v.get("PkgName"), res.get("Type"), v.get("InstalledVersion")
            f["fixed_version"] = v.get("FixedVersion") or None
            f["cwe"] = cwe_list(v.get("CweIDs") or [])
            for c in (v.get("CVSS") or {}).values():
                sc = c.get("V3Score") or c.get("V40Score")
                if sc:
                    f["cvss"] = max(f["cvss"] or 0, float(sc))
            f["references"] = ([v.get("PrimaryURL")] if v.get("PrimaryURL") else []) + (v.get("References") or [])[:6]
            out.append(f)
        for mc in res.get("Misconfigurations") or []:
            if mc.get("Status") not in (None, "FAIL"):
                continue
            f = base(tool, version, "IAC")
            cm = mc.get("CauseMetadata") or {}
            f["rule_id"] = mc.get("AVDID") or mc.get("ID")
            f["rule_url"] = mc.get("PrimaryURL")
            f["title"] = (mc.get("Title") or f["rule_id"])[:300]
            f["description"] = ((mc.get("Message") or "") + (" - " + mc.get("Description") if mc.get("Description") else ""))[:1500]
            f["severity"] = sev_word(mc.get("Severity"))
            f["confidence"] = "HIGH"
            f["file"] = target
            f["line_start"], f["line_end"] = cm.get("StartLine") or None, cm.get("EndLine") or None
            f["resource"] = cm.get("Resource")
            lines = ((cm.get("Code") or {}).get("Lines") or [])
            if lines:
                f["evidence"].append("\n".join("%s: %s" % (l.get("Number"), l.get("Content", "")) for l in lines[:8])[:600])
            f["remediation"] = (mc.get("Resolution") or "")[:800]
            f["references"] = ([mc.get("PrimaryURL")] if mc.get("PrimaryURL") else []) + (mc.get("References") or [])[:4]
            f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"], f["resource"])
            out.append(f)
        if len(out) >= MAX_PER_TOOL:
            break
    return out


def parse_pip_audit(env, tool, version):
    out = []
    for run in env.get("runs") or []:
        target = run.get("target")
        data = run.get("data") or {}
        for dep in data.get("dependencies") or []:
            for v in dep.get("vulns") or []:
                f = base(tool, version, "SCA")
                f["aliases"] = sorted(a for a in set([v.get("id")] + list(v.get("aliases") or [])) if a)
                f["rule_id"] = v.get("id")
                f["title"] = v.get("id")
                f["description"] = (v.get("description") or "")[:1500]
                f["file"] = target
                f["package"], f["ecosystem"], f["installed_version"] = dep.get("name"), "PyPI", dep.get("version")
                f["fixed_version"] = ", ".join(v.get("fix_versions") or []) or None
                f["confidence"] = "HIGH"
                out.append(f)
    return out


def _npm_installed(lock_rel, name):
    td = os.environ.get("TARGET_DIR")
    if not td or not lock_rel:
        return None
    try:
        lock = load_json(os.path.join(td, lock_rel), default={}) or {}
    except ValueError:
        return None
    pk = (lock.get("packages") or {}).get("node_modules/" + name) or {}
    return pk.get("version") or ((lock.get("dependencies") or {}).get(name) or {}).get("version")


def parse_npm_audit(env, tool, version):
    out = []
    for run in env.get("runs") or []:
        target = run.get("target")
        data = run.get("data") or {}
        for name, v in (data.get("vulnerabilities") or {}).items():
            for via in v.get("via") or []:
                if not isinstance(via, dict):
                    continue
                f = base(tool, version, "SCA")
                url = via.get("url") or ""
                m = re.search(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", url)
                ids = [m.group(1)] if m else []
                f["aliases"] = ids or ["npm-%s" % via.get("source")]
                f["rule_id"] = f["aliases"][0]
                f["title"] = (via.get("title") or f["rule_id"])[:300]
                f["severity"] = sev_word(via.get("severity"))
                f["cvss"] = (via.get("cvss") or {}).get("score") or None
                f["cwe"] = cwe_list(via.get("cwe") or [])
                f["file"] = target
                f["package"], f["ecosystem"] = via.get("name") or name, "npm"
                f["installed_version"] = _npm_installed(target, via.get("name") or name)
                f["affected_range"] = via.get("range")
                fa = v.get("fixAvailable")
                if isinstance(fa, dict):
                    f["fixed_version"] = "%s %s%s" % (fa.get("name"), fa.get("version"), " (semver-major)" if fa.get("isSemVerMajor") else "")
                elif fa is True:
                    f["fixed_version"] = "available (npm audit fix)"
                f["direct_dependency"] = bool(v.get("isDirect"))
                f["confidence"] = "HIGH"
                f["references"] = [url] if url else []
                out.append(f)
    return out


def parse_govulncheck(env, tool, version):
    out = []
    for run in env.get("runs") or []:
        module_dir = run.get("target")
        docs = run.get("data") or []
        if isinstance(docs, dict):
            docs = [docs]
        osvs, findings = {}, {}
        for d in docs:
            if not isinstance(d, dict):
                continue
            if "osv" in d and isinstance(d["osv"], dict):
                osvs[d["osv"].get("id")] = d["osv"]
            if "finding" in d:
                fd = d["finding"]
                findings.setdefault(fd.get("osv"), []).append(fd)
        for vid, fl in findings.items():
            o = osvs.get(vid, {})
            level, call_paths, mod, ver, fixed = "module", [], None, None, None
            for fd in fl:
                tr = fd.get("trace") or []
                fixed = fd.get("fixed_version") or fixed
                if tr:
                    mod = mod or tr[0].get("module")
                    ver = ver or tr[0].get("version")
                    if tr[0].get("function"):
                        level = "symbol"
                        steps = []
                        for t in tr[:8]:
                            pos = t.get("position") or {}
                            loc = ""
                            if pos.get("filename"):
                                loc = " (%s:%s)" % (norm_path(pos["filename"]), pos.get("line"))
                            steps.append("%s.%s%s" % (t.get("package") or t.get("module"), t.get("function"), loc))
                        call_paths.append(" <- ".join(steps))
                    elif tr[0].get("package") and level == "module":
                        level = "package"
            f = base(tool, version, "SCA")
            f["aliases"] = sorted(a for a in set([vid] + list(o.get("aliases") or [])) if a)
            f["rule_id"] = vid
            f["title"] = (o.get("summary") or vid)[:300]
            f["description"] = (o.get("details") or "")[:1500]
            f["file"] = (module_dir.rstrip("/") + "/go.mod").lstrip("./") if module_dir else "go.mod"
            f["package"], f["ecosystem"], f["installed_version"] = mod, "Go", (ver or "").lstrip("v") or None
            f["fixed_version"] = (fixed or "").lstrip("v") or None
            f["confidence"] = "HIGH"
            if level == "symbol":
                f["reachability"] = "CONFIRMED"
                f["reachability_evidence"] = "govulncheck: vulnerable function is called. " + " | ".join(call_paths[:3])
            else:
                f["reachability"] = "NOT_DETECTED"
                f["reachability_evidence"] = ("govulncheck: the vulnerable %s is %s, but no call to a vulnerable function was found."
                                              % ("package" if level == "package" else "module",
                                                 "imported" if level == "package" else "required"))
            if mod == "stdlib":
                f["package"] = "stdlib"
                f["description"] = ("Go standard library of the toolchain used to analyze this module (setup-go in the pipeline). "
                                    + f["description"])[:1500]
            url = (o.get("database_specific") or {}).get("url")
            f["references"] = ([url] if url else []) + [r.get("url") for r in (o.get("references") or []) if r.get("url")][:5]
            out.append(f)
    return out


# ------------------------------------------------------------------ IaC

def parse_checkov(doc, tool, version):
    out = []
    reports = doc if isinstance(doc, list) else [doc]
    for rep in reports:
        if not isinstance(rep, dict):
            continue
        for c in ((rep.get("results") or {}).get("failed_checks") or []):
            f = base(tool, version, "IAC")
            f["rule_id"] = c.get("check_id")
            f["rule_url"] = c.get("guideline")
            f["title"] = (c.get("check_name") or f["rule_id"])[:300]
            f["description"] = "%s (framework: %s)" % (c.get("check_name"), rep.get("check_type"))
            f["severity"] = sev_word(c.get("severity"), "MEDIUM")
            f["confidence"] = "MEDIUM"
            f["file"] = norm_path(c.get("repo_file_path") or c.get("file_path"))
            rng = c.get("file_line_range") or []
            if rng:
                f["line_start"], f["line_end"] = rng[0], rng[-1]
            f["resource"] = c.get("resource")
            if c.get("guideline"):
                f["references"].append(c["guideline"])
            f["remediation"] = "See the Checkov guideline for %s." % f["rule_id"]
            f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["resource"], f["line_start"])
            out.append(f)
            if len(out) >= MAX_PER_TOOL:
                return out
    return out


def parse_kics(doc, tool, version):
    out = []
    for q in doc.get("queries") or []:
        for fl in q.get("files") or []:
            f = base(tool, version, "IAC")
            f["rule_id"] = q.get("query_id")
            f["rule_url"] = q.get("query_url")
            f["title"] = (q.get("query_name") or f["rule_id"])[:300]
            exp, act = fl.get("expected_value"), fl.get("actual_value")
            f["description"] = ((q.get("description") or "") + (" Expected: %s. Actual: %s." % (exp, act) if exp or act else ""))[:1500]
            f["severity"] = sev_word(q.get("severity"))
            f["confidence"] = "HIGH"
            f["file"] = norm_path(fl.get("file_name"))
            f["line_start"] = fl.get("line")
            f["line_end"] = fl.get("line")
            f["resource"] = ("%s.%s" % (fl.get("resource_type"), fl.get("resource_name"))) if fl.get("resource_type") else fl.get("search_key")
            f["cwe"] = cwe_list(q.get("cwe") or [])
            f["remediation"] = ("Expected: %s" % exp) if exp else ""
            if q.get("query_url"):
                f["references"].append(q["query_url"])
            f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"], fl.get("search_key"))
            out.append(f)
            if len(out) >= MAX_PER_TOOL:
                return out
    return out


def parse_tflint(doc, tool, version):
    out = []
    for i in doc.get("issues") or []:
        f = base(tool, version, "IAC")
        rule = i.get("rule") or {}
        rg = i.get("range") or {}
        f["rule_id"], f["rule_url"] = rule.get("name"), rule.get("link")
        f["title"] = rule.get("name") or "tflint"
        f["description"] = (i.get("message") or "")[:800]
        f["severity"] = {"error": "MEDIUM", "warning": "LOW", "notice": "INFO"}.get(str(rule.get("severity", "")).lower(), "LOW")
        f["confidence"] = "HIGH"
        f["file"] = norm_path(rg.get("filename"))
        f["line_start"], f["line_end"] = (rg.get("start") or {}).get("line"), (rg.get("end") or {}).get("line")
        if rule.get("link"):
            f["references"].append(rule["link"])
        f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"])
        out.append(f)
    return out


def parse_cfn_lint(doc, tool, version):
    out = []
    for i in (doc or [])[:MAX_PER_TOOL]:
        f = base(tool, version, "IAC")
        rule = i.get("Rule") or {}
        f["rule_id"] = rule.get("Id")
        f["rule_url"] = rule.get("Source")
        f["title"] = (rule.get("ShortDescription") or rule.get("Id") or "cfn-lint")[:300]
        f["description"] = (i.get("Message") or "")[:800]
        f["severity"] = {"error": "MEDIUM", "warning": "LOW", "informational": "INFO"}.get(str(i.get("Level", "")).lower(), "LOW")
        f["confidence"] = "HIGH"
        f["file"] = norm_path(i.get("Filename"))
        loc = i.get("Location") or {}
        f["line_start"] = (loc.get("Start") or {}).get("LineNumber")
        f["line_end"] = (loc.get("End") or {}).get("LineNumber")
        path = loc.get("Path") or []
        if len(path) >= 2 and path[0] == "Resources":
            f["resource"] = path[1]
        if rule.get("Source"):
            f["references"].append(rule["Source"])
        f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"], f["description"][:60])
        out.append(f)
    return out


def parse_conftest(doc, tool, version):
    out = []
    for item in doc or []:
        for kind, sev_default in (("failures", "HIGH"), ("warnings", "LOW")):
            for m in item.get(kind) or []:
                msg = m.get("msg") or ""
                parts = msg.split("|", 3)
                f = base(tool, version, "IAC")
                if len(parts) == 4:
                    f["rule_id"], sev, f["resource"], text = parts
                    f["severity"] = sev_word(sev, sev_default)
                else:
                    f["rule_id"], text, f["severity"] = "conftest", msg, sev_default
                f["title"] = text[:300]
                f["description"] = "Custom POC policy (policies/conftest): %s" % text
                f["confidence"] = "HIGH"
                f["file"] = norm_path(item.get("filename"))
                f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["resource"], text[:60])
                out.append(f)
    return out


# ------------------------------------------------------------------ code

def parse_opengrep(doc, tool, version):
    out = []
    for r in (doc.get("results") or [])[:MAX_PER_TOOL]:
        ex = r.get("extra") or {}
        md_ = ex.get("metadata") or {}
        cid = r.get("check_id") or ""
        cat = "IAC" if (".terraform." in cid or ".dockerfile." in cid or cid.startswith(("terraform.", "dockerfile."))) else "CODE"
        f = base(tool, version, cat)
        rid = re.sub(r"^.*?opengrep-rules-[0-9a-f]{7,40}\.", "", cid)
        rid = re.sub(r"^.*?policies\.opengrep\.", "poc.", rid)
        f["rule_id"] = rid
        if rid != cid and not rid.startswith("poc."):
            f["rule_url"] = "https://github.com/opengrep/opengrep-rules/tree/main/" + "/".join(rid.split(".")[:-1])
        f["title"] = (ex.get("message") or cid)[:300]
        f["description"] = (ex.get("message") or "")[:1500]
        f["severity"] = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(str(ex.get("severity")).upper(), sev_word(ex.get("severity")))
        f["confidence"] = str(md_.get("confidence") or "MEDIUM").upper()
        f["file"] = norm_path(r.get("path"))
        f["line_start"], f["line_end"] = (r.get("start") or {}).get("line"), (r.get("end") or {}).get("line")
        f["cwe"] = cwe_list(md_.get("cwe") or [])
        refs = md_.get("references") or []
        f["references"] = (refs if isinstance(refs, list) else [refs])[:6]
        if md_.get("source"):
            f["rule_url"] = md_.get("source")
        lines = ex.get("lines")
        if lines and "requires login" not in str(lines):
            f["evidence"].append(str(lines)[:400])
        dt = ex.get("dataflow_trace") or {}
        if dt:
            f["flow"] = _opengrep_flow(dt)
        f["remediation"] = (md_.get("fix") or ex.get("fix") or "")[:400]
        f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"])
        out.append(f)
    return out


def _opengrep_flow(dt):
    steps = []
    if isinstance(dt, list):  # Opengrep 2.x: list of {kind, location, content}
        label = {"source": "SOURCE", "through": "via", "sink": "SINK"}
        for st in dt[:10]:
            if not isinstance(st, dict):
                continue
            loc = (st.get("location") or {}).get("start") or {}
            steps.append("%s line %s: %s" % (label.get(st.get("kind"), st.get("kind")), loc.get("line"), str(st.get("content"))[:120]))
        return steps

    def loc_of(node):
        try:
            if isinstance(node, list) and node and node[0] == "CliLoc":
                loc, content = node[1]
                return "line %s: %s" % ((loc.get("start") or {}).get("line"), str(content)[:120])
            if isinstance(node, list) and node and node[0] == "CliCall":
                return loc_of(node[1][0])
        except (IndexError, TypeError, ValueError, AttributeError):
            return None
        return None

    src = loc_of(dt.get("taint_source"))
    if src:
        steps.append("SOURCE " + src)
    for iv in dt.get("intermediate_vars") or []:
        try:
            steps.append("via line %s: %s" % (iv["location"]["start"]["line"], str(iv.get("content"))[:80]))
        except (KeyError, TypeError):
            pass
    snk = loc_of(dt.get("taint_sink"))
    if snk:
        steps.append("SINK " + snk)
    return steps[:10]


def parse_bandit(doc, tool, version):
    out = []
    for i in (doc.get("results") or [])[:MAX_PER_TOOL]:
        f = base(tool, version, "CODE")
        f["rule_id"] = "%s %s" % (i.get("test_id"), i.get("test_name"))
        f["rule_url"] = i.get("more_info")
        f["title"] = (i.get("issue_text") or f["rule_id"])[:300]
        f["description"] = i.get("issue_text") or ""
        f["severity"] = sev_word(i.get("issue_severity"))
        f["confidence"] = str(i.get("issue_confidence") or "UNKNOWN").upper()
        f["file"] = norm_path(i.get("filename"))
        f["line_start"] = i.get("line_number")
        rng = i.get("line_range") or []
        f["line_end"] = rng[-1] if rng else f["line_start"]
        cw = i.get("issue_cwe") or {}
        if cw.get("id"):
            f["cwe"] = ["CWE-%s" % cw["id"]]
        if i.get("more_info"):
            f["references"].append(i["more_info"])
        f["finding_id"] = fid(tool, i.get("test_id"), f["file"], f["line_start"])
        out.append(f)
    return out


def parse_pysa(docs, tool, version):
    if isinstance(docs, dict):
        docs = [docs]
    # Pysa names modules from paths; directories that are not valid module names
    # (for example "09-python-injection") become "__unknown__", and model entries are
    # keyed "file.py:__unknown__.func". Resolve each issue's file by (callable, def line,
    # file basename) from the model entries.
    paths = {}
    for d in docs:
        if isinstance(d, dict) and d.get("kind") == "model":
            dd = d.get("data") or {}
            pth = dd.get("path") or ""
            if "scan-src" not in pth:
                continue
            cal = str(dd.get("callable") or "")
            short = cal.split(":", 1)[1] if ":" in cal else cal
            paths.setdefault((short, dd.get("callable_line")), []).append(pth)
            paths.setdefault((short, None), []).append(pth)

    def resolve(x):
        key = (x.get("callable"), x.get("callable_line"))
        cands = paths.get(key) or paths.get((x.get("callable"), None)) or []
        base_hint = None
        for tr in x.get("traces") or []:
            for root in tr.get("roots") or []:
                for k in root.get("kinds") or []:
                    for leaf in k.get("leaves") or []:
                        n = str(leaf.get("name") or "")
                        if ":" in n and n.split(":", 1)[0].endswith(".py"):
                            base_hint = n.split(":", 1)[0]
        if base_hint:
            narrowed = [p for p in cands if os.path.basename(p) == base_hint]
            cands = narrowed or cands
        uniq = sorted(set(cands))
        return uniq[0] if len(uniq) == 1 else (uniq[0] if uniq else None), len(uniq) > 1
    out = []
    for d in docs:
        if not (isinstance(d, dict) and d.get("kind") == "issue"):
            continue
        x = d.get("data") or {}
        code = x.get("code")
        name, sev, cwe = PYSA_RULES.get(code, (x.get("message") or "Pysa taint flow", "HIGH", None))
        f = base(tool, version, "CODE")
        f["rule_id"] = "pysa-%s" % code
        f["rule_url"] = "https://pyre-check.org/docs/pysa-basics/"
        f["title"] = "%s (Pysa %s)" % (name, code)
        f["description"] = x.get("message") or ""
        f["severity"] = sev
        f["confidence"] = "HIGH"
        pth, ambiguous = resolve(x)
        f["file"] = norm_path(pth) if pth else None
        if ambiguous:
            f["evidence"].append("File resolved heuristically: several files define %s at the same line." % x.get("callable"))
        f["line_start"] = f["line_end"] = x.get("line")
        f["resource"] = x.get("callable")
        f["cwe"] = [cwe] if cwe else []
        steps = []
        for tr in x.get("traces") or []:
            for root in tr.get("roots") or []:
                origin = (root.get("origin") or {}).get("line")
                for k in root.get("kinds") or []:
                    leaves = ", ".join("%s%s" % (l.get("name", ""), (" [%s]" % l.get("port")) if l.get("port") else "")
                                       for l in (k.get("leaves") or [])[:2])
                    label = "SOURCE" if tr.get("name") == "forward" else "SINK"
                    steps.append("%s %s at line %s: %s" % (label, k.get("kind"), origin, leaves[:160]))
        f["flow"] = steps[:8]
        sh = x.get("sink_handle") or {}
        f["remediation"] = ("Validate or strictly allow-list the user-controlled value before it reaches %s, or use a safe API "
                            "(argument lists without shell=True, parameterized SQL, json instead of pickle/yaml.load, no eval)."
                            % (sh.get("callee") or "the sink"))
        f["references"] = ["https://pyre-check.org/docs/pysa-basics/"]
        f["finding_id"] = fid(tool, code, f["file"], f["line_start"], sh.get("callee"))
        out.append(f)
    return out


def parse_eslint(doc, tool, version):
    out = []
    for fl in doc or []:
        for m in fl.get("messages") or []:
            if not m.get("ruleId"):
                continue  # parse errors are not findings
            f = base(tool, version, "CODE")
            f["rule_id"] = m.get("ruleId")
            r = f["rule_id"]
            if r.startswith("security/"):
                f["rule_url"] = "https://github.com/eslint-community/eslint-plugin-security/blob/main/docs/rules/%s.md" % r.split("/", 1)[1]
            elif r.startswith("react/"):
                f["rule_url"] = "https://github.com/jsx-eslint/eslint-plugin-react/blob/master/docs/rules/%s.md" % r.split("/", 1)[1]
            else:
                f["rule_url"] = "https://eslint.org/docs/latest/rules/%s" % r
            f["title"] = (m.get("message") or r)[:300]
            f["description"] = m.get("message") or ""
            high = r in ("react/no-danger", "no-eval", "no-implied-eval", "no-new-func", "react/jsx-no-script-url",
                         "security/detect-eval-with-expression", "security/detect-child-process")
            f["severity"] = "HIGH" if high else ("MEDIUM" if m.get("severity") == 2 else "LOW")
            f["confidence"] = "MEDIUM"
            f["file"] = norm_path(fl.get("filePath"))
            f["line_start"], f["line_end"] = m.get("line"), m.get("endLine") or m.get("line")
            f["references"].append(f["rule_url"])
            f["finding_id"] = fid(tool, r, f["file"], f["line_start"])
            out.append(f)
    return out[:MAX_PER_TOOL]


def parse_gosec(env, tool, version):
    out = []
    for run in env.get("runs") or []:
        data = run.get("data") or {}
        for i in (data.get("Issues") or [])[:MAX_PER_TOOL]:
            f = base(tool, version, "CODE")
            f["rule_id"] = i.get("rule_id")
            f["rule_url"] = "https://securego.io/docs/rules/%s" % str(i.get("rule_id", "")).lower()
            f["title"] = (i.get("details") or f["rule_id"])[:300]
            f["description"] = i.get("details") or ""
            f["severity"] = sev_word(i.get("severity"))
            f["confidence"] = str(i.get("confidence") or "UNKNOWN").upper()
            f["file"] = norm_path(i.get("file"))
            f["line_start"] = as_int(i.get("line"))
            f["line_end"] = f["line_start"]
            cw = i.get("cwe") or {}
            if cw.get("id"):
                f["cwe"] = ["CWE-%s" % cw["id"]]
            if i.get("code"):
                f["evidence"].append(str(i["code"])[:400])
            f["references"] = [f["rule_url"]] + ([cw["url"]] if cw.get("url") else [])
            f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"])
            out.append(f)
    return out


def parse_staticcheck(env, tool, version):
    out = []
    for run in env.get("runs") or []:
        data = run.get("data") or []
        if isinstance(data, dict):
            data = [data]
        for i in data[:MAX_PER_TOOL]:
            if not isinstance(i, dict) or not i.get("code"):
                continue
            f = base(tool, version, "CODE")
            loc = i.get("location") or {}
            f["rule_id"] = i.get("code")
            f["rule_url"] = "https://staticcheck.dev/docs/checks/#%s" % i.get("code")
            f["title"] = (i.get("message") or f["rule_id"])[:300]
            f["description"] = i.get("message") or ""
            f["severity"] = "LOW" if i.get("severity") != "error" else "MEDIUM"
            f["confidence"] = "HIGH"
            f["file"] = norm_path(loc.get("file"))
            f["line_start"] = f["line_end"] = loc.get("line")
            f["references"].append(f["rule_url"])
            f["finding_id"] = fid(tool, f["rule_id"], f["file"], f["line_start"])
            out.append(f)
    return out


NEUTRALIZED = {"bandit/gosec": True, "opengrep": True, "gitleaks": True, "eslint": True}


def parse_suppression_audit(doc, tool, version):
    out = []
    for h in (doc.get("suppression_markers") or [])[:MAX_PER_TOOL]:
        f = base(tool, version, "GOVERNANCE")
        neutral = NEUTRALIZED.get(h.get("tool"), False) or bool(h.get("effect"))
        f["rule_id"] = "inline-suppression:%s" % h.get("tool")
        f["title"] = "Scanner suppression controlled by the code under test: %s" % h.get("marker")
        f["description"] = ("The code under test contains %s for %s. %s" % (
            h.get("marker"), h.get("tool"),
            "The pipeline ignores it for this tool, so it has no effect on the scan." if neutral else
            "This tool honours it, so findings at this location may be hidden from the report."))
        f["severity"] = "LOW" if neutral else "MEDIUM"
        f["confidence"] = "HIGH"
        f["file"] = h.get("file")
        f["line_start"] = f["line_end"] = h.get("line")
        f["remediation"] = ("Remove the inline suppression. If the risk is accepted, add an entry to config/suppressions.json "
                            "(owner, approver who is not the owner, reason, expiry, ticket); that file is read from the trusted base commit.")
        f["finding_id"] = fid(tool, h.get("tool"), h.get("file"), h.get("line"), h.get("marker"))
        out.append(f)
    return out


def parse_checkov_skipped(doc, tool, version):
    """Checks that the code under test skipped with checkov:skip comments or Metadata."""
    out = []
    reports = doc if isinstance(doc, list) else [doc]
    for rep in reports:
        if not isinstance(rep, dict):
            continue
        for c in ((rep.get("results") or {}).get("skipped_checks") or []):
            f = base(tool, version, "GOVERNANCE")
            f["rule_id"] = "checkov-skipped:%s" % c.get("check_id")
            f["rule_url"] = c.get("guideline")
            f["title"] = "Checkov check skipped by the code under test: %s" % (c.get("check_name") or c.get("check_id"))
            f["description"] = "Suppression comment: %s" % str(c.get("suppress_comment") or "(none)")[:300]
            f["severity"] = "MEDIUM"
            f["confidence"] = "HIGH"
            f["file"] = norm_path(c.get("repo_file_path") or c.get("file_path"))
            rng = c.get("file_line_range") or []
            if rng:
                f["line_start"], f["line_end"] = rng[0], rng[-1]
            f["resource"] = c.get("resource")
            f["remediation"] = "Remove the skip, or record an approved exception in config/suppressions.json."
            f["finding_id"] = fid(tool, "skipped", c.get("check_id"), f["file"], f["resource"])
            out.append(f)
    return out


PARSERS = {
    "suppression-audit": parse_suppression_audit,
    "zizmor": lambda d, t, v: parse_sarif(d, t, v, "WORKFLOW"),
    "gitleaks": parse_gitleaks,
    "osv-scanner": parse_osv,
    "grype": parse_grype,
    "trivy": parse_trivy,
    "pip-audit": parse_pip_audit,
    "npm-audit": parse_npm_audit,
    "govulncheck": parse_govulncheck,
    "checkov": lambda d, t, v: parse_checkov(d, t, v) + parse_checkov_skipped(d, t, v),
    "kics": parse_kics,
    "tflint": parse_tflint,
    "cfn-lint": parse_cfn_lint,
    "cfn-guard": lambda d, t, v: [dict(f, severity="MEDIUM", confidence="HIGH") for f in parse_sarif(d, t, v, "IAC")],
    "kubescape": lambda d, t, v: parse_sarif(d, t, v, "IAC"),
    "conftest": parse_conftest,
    "opengrep": parse_opengrep,
    "bandit": parse_bandit,
    "pysa": parse_pysa,
    "eslint": parse_eslint,
    "gosec": parse_gosec,
    "staticcheck": parse_staticcheck,
}


# ------------------------------------------------------------------ merge SCA

def pkg_key(name):
    return re.sub(r"[-_.]+", "-", str(name or "").lower())


def merge_sca(findings):
    sca = [f for f in findings if f["category"] == "SCA"]
    other = [f for f in findings if f["category"] != "SCA"]
    groups = []
    for f in sca:
        k = pkg_key(f["package"])
        placed = False
        for g in groups:
            if g["pkg"] != k or not (g["aliases"] & set(f["aliases"])):
                continue
            if f["installed_version"] and g["versions"] and f["installed_version"] not in g["versions"]:
                continue
            g["items"].append(f)
            g["aliases"] |= set(f["aliases"])
            if f["installed_version"]:
                g["versions"].add(f["installed_version"])
            placed = True
            break
        if not placed:
            groups.append({"pkg": k, "aliases": set(f["aliases"]), "items": [f],
                           "versions": {f["installed_version"]} if f["installed_version"] else set()})
    merged = []
    for g in groups:
        items = g["items"]
        best = json.loads(json.dumps(items[0]))
        tools, versions, refs, files, cwes = [], {}, [], [], set()
        for it in items:
            for t in it["source_tools"]:
                if t not in tools:
                    tools.append(t)
            versions.update(it["source_tool_versions"])
            refs.extend(it["references"])
            if it["file"] and it["file"] not in files:
                files.append(it["file"])
            cwes |= set(it["cwe"])
            if sev_rank(it["severity"]) > sev_rank(best["severity"]):
                best["severity"] = it["severity"]
            for k in ("fixed_version", "affected_range", "installed_version", "ecosystem", "cvss",
                      "epss", "epss_percentile", "epss_date", "direct_dependency"):
                if best.get(k) in (None, "") and it.get(k) not in (None, ""):
                    best[k] = it[k]
            if len(it.get("description") or "") > len(best.get("description") or ""):
                best["description"] = it["description"]
            if it.get("title") and it["title"] not in (it.get("rule_id"),) and (best["title"] in (best.get("rule_id"), None, "")):
                best["title"] = it["title"]
            if it["kev"] is not None:
                best["kev"] = bool(best["kev"]) or bool(it["kev"])
            if REACH_RANK.get(it["reachability"], 0) > REACH_RANK.get(best["reachability"], 0):
                best["reachability"], best["reachability_evidence"] = it["reachability"], it["reachability_evidence"]
        aliases = sorted(g["aliases"])
        best["aliases"] = aliases
        best["cve"] = next((a for a in aliases if a.startswith("CVE-")), None)
        best["ghsa"] = next((a for a in aliases if a.startswith("GHSA-")), None)
        best["rule_id"] = best["cve"] or best["ghsa"] or aliases[0]
        best["source_tools"], best["source_tool_versions"] = tools, versions
        best["references"] = list(dict.fromkeys(r for r in refs if r))[:10]
        best["cwe"] = sorted(cwes)
        best["file"] = files[0] if files else None
        best["evidence"] = ["Declared in: " + ", ".join(files[:5])] if files else []
        if best["fixed_version"]:
            best["remediation"] = "Upgrade %s from %s to %s or later." % (best["package"], best["installed_version"] or "the current version", best["fixed_version"])
        else:
            best["remediation"] = "No fixed version is published. Consider an alternative package or a compensating control, and track the advisory."
        best["finding_id"] = fid("sca", g["pkg"], best["installed_version"], best["rule_id"])
        merged.append(best)
    return other + merged


def locate_lines(findings):
    """For findings that name a resource but no line (conftest), find the line in the file."""
    td = os.environ.get("TARGET_DIR")
    if not td:
        return
    cache = {}
    for f in findings:
        if f["line_start"] or not f["file"] or not f["resource"]:
            continue
        path = os.path.realpath(os.path.join(td, f["file"]))
        if not path.startswith(os.path.realpath(td) + os.sep) or not os.path.isfile(path):
            continue
        if path not in cache:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                cache[path] = fh.read().split("\n")[:20000]
        lines = cache[path]
        res = str(f["resource"])
        pats = []
        if "." in res and "/" not in res:
            rtype, _, rname = res.partition(".")
            pats.append(re.compile(r'^\s*resource\s+"%s"\s+"%s"' % (re.escape(rtype), re.escape(rname))))
        if "/" in res:
            kind, _, name = res.partition("/")
            kind_re = re.compile(r"^kind:\s*['\"]?%s['\"]?\s*$" % re.escape(kind))
            name_re = re.compile(r"^\s+name:\s*['\"]?%s['\"]?\s*$" % re.escape(name))
            in_kind = False
            for i, line in enumerate(lines, 1):
                if line.startswith("---"):
                    in_kind = False
                if kind_re.search(line):
                    in_kind = True
                elif in_kind and name_re.search(line):
                    f["line_start"] = f["line_end"] = i
                    break
            continue
        for i, line in enumerate(lines, 1):
            if any(p.search(line) for p in pats):
                f["line_start"] = f["line_end"] = i
                break


def correlate_locations(findings):
    """Mark non-SCA findings that other tools reported at the same file and line.
    They stay separate findings (different rules), but the report shows the agreement."""
    by_loc = {}
    for f in findings:
        if f["category"] in ("IAC", "CODE") and f["file"] and f["line_start"]:
            by_loc.setdefault((f["file"], f["line_start"]), []).append(f)
    for items in by_loc.values():
        tools = sorted({t for f in items for t in f["source_tools"]})
        for f in items:
            f["also_reported_by"] = [t for t in tools if t not in f["source_tools"]]


# ------------------------------------------------------------------ main

def main():
    if len(sys.argv) != 4:
        die("usage: normalize_findings.py <raw_dir> <policy.json> <output.json>")
    raw_dir, policy_path, out_path = sys.argv[1:4]
    policy = load_json(policy_path)
    if not policy:
        die("policy file missing: %s" % policy_path)
    statuses, findings, errors, extras = {}, [], [], {}
    if os.path.isdir(raw_dir):
        for tool in sorted(os.listdir(raw_dir)):
            tdir = os.path.join(raw_dir, tool)
            if not os.path.isdir(tdir):
                continue
            for extra in ("detect.json", "run-context.json", "egress.json", "intel.json", "signature.json", "pruned-models.json"):
                p = os.path.join(tdir, extra)
                if os.path.isfile(p):
                    try:
                        extras.setdefault(tool, {})[extra] = load_json(p)
                    except ValueError as exc:
                        errors.append("%s/%s: %s" % (tool, extra, exc))
            sp = os.path.join(tdir, "status.json")
            if os.path.isfile(sp):
                try:
                    st = load_json(sp)
                    statuses[st.get("tool", tool)] = dict(st, _dir=tdir)
                except ValueError as exc:
                    errors.append("%s: %s" % (tool, exc))

    for tool, st in sorted(statuses.items()):
        st["findings_count"] = 0
        if st.get("status") != "ok" or tool not in PARSERS:
            continue
        try:
            doc = load_json_any(os.path.join(st["_dir"], st["output"]))
            if isinstance(doc, dict) and doc.get("envelope") and doc.get("errors"):
                st["problems"] = ["target %s: %s" % (e.get("target"), e.get("error")) for e in doc["errors"]]
                st["status"] = "failed"
                continue
            got = PARSERS[tool](doc, tool, st.get("version"))
            st["findings_count"] = len(got)
            findings += got
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            st["status"] = "failed"
            st.setdefault("problems", []).append("could not normalize output: %r" % (exc,))
            errors.append("%s: normalization error %r" % (tool, exc))

    # Same tool reporting the same thing twice: keep one.
    seen, uniq = set(), []
    for f in findings:
        if f["category"] == "SCA":
            uniq.append(f)
            continue
        if f["finding_id"] in seen:
            continue
        seen.add(f["finding_id"])
        uniq.append(f)
    findings = merge_sca(uniq)
    locate_lines(findings)
    correlate_locations(findings)
    findings.sort(key=lambda f: (-sev_rank(f["severity"]), f["category"], str(f["file"]), f["line_start"] or 0, str(f["rule_id"])))

    det = (extras.get("detect") or {}).get("detect.json")
    ctx = (extras.get("detect") or {}).get("run-context.json") or {}
    doc = {
        "schema": 2,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "server_url": os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
        "commit_sha": os.environ.get("GITHUB_SHA"),
        "trusted_ref": ctx.get("trusted_ref"),
        "event": os.environ.get("GITHUB_EVENT_NAME"),
        "ref": os.environ.get("GITHUB_REF"),
        "pull_request": {
            "number": os.environ.get("PR_NUMBER") or None,
            "title": os.environ.get("PR_TITLE") or None,
            "head_ref": os.environ.get("PR_HEAD_REF") or None,
            "base_ref": os.environ.get("PR_BASE_REF") or None,
            "author": os.environ.get("PR_AUTHOR") or None,
        },
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "actor": os.environ.get("GITHUB_ACTOR"),
        "runner_image": ctx.get("runner_image"),
        "policy_version": policy.get("policy_version"),
        "tool_status": {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in statuses.items()},
        "intel": {t: e["intel.json"] for t, e in extras.items() if "intel.json" in e},
        "signatures": {t: e["signature.json"] for t, e in extras.items() if "signature.json" in e},
        "pysa_pruned_models": (extras.get("pysa") or {}).get("pruned-models.json"),
        "egress_selftest": (extras.get("egress-selftest") or {}).get("egress.json"),
        "detection": det,
        "normalization_errors": errors,
        "findings": findings,
    }
    write_json(out_path, doc)
    print("normalized %d findings from %d tools (%d errors)" % (len(findings), len(statuses), len(errors)))


if __name__ == "__main__":
    main()
