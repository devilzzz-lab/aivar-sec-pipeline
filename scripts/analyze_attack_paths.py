#!/usr/bin/env python3
"""Deterministic, rule-based attack-path analysis. No AI, no network.

Usage: analyze_attack_paths.py <findings.json> <attack-paths.json>

Each rule looks for COMBINATIONS of findings (from any tool) that together give
an attacker a path from an entry point to an impact. A path is:
  CONFIRMED   - every step has direct evidence (e.g. a taint flow from input to sink
                plus an exposed entry point, or a called vulnerable function)
  PLAUSIBLE   - the steps exist in the repository, but one link is inferred
  INCOMPLETE  - the impact step exists, but the entry step could not be found in
                repository files (exposure unknown)
Every path lists its evidence finding IDs and what evidence is missing.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load_json, sev_rank, write_json  # noqa: E402


def text(f):
    return " ".join(str(x or "") for x in (f.get("rule_id"), f.get("title"), f.get("description"), f.get("resource"))).lower()


def match(findings, cats, pattern, min_sev="LOW"):
    rx = re.compile(pattern, re.I)
    return [f for f in findings if f["category"] in cats and sev_rank(f["severity"]) >= sev_rank(min_sev) and rx.search(text(f))]


def stack_dir(f):
    """Group findings by top-level component directory (demo/<case>/..., or first dir)."""
    p = f.get("file") or ""
    parts = p.split("/")
    if len(parts) >= 3 and parts[0] == "demo":
        return "/".join(parts[:2])
    return parts[0] if len(parts) > 1 else "."


def ev(items, limit=6):
    out = []
    for f in items[:limit]:
        out.append({"finding_id": f["finding_id"], "tool": ", ".join(f["source_tools"]), "severity": f["severity"],
                    "title": f["title"][:160], "location": "%s%s" % (f.get("file") or f.get("package") or "",
                                                                     (":%s" % f["line_start"]) if f.get("line_start") else "")})
    return out


PATTERNS = {
    "open_admin_port": r"0\.0\.0\.0/0|::/0|open to the internet|unrestricted (ingress|access)|ssh|rdp|port 22|port 3389|ingress.*(world|public|any)|poc-tf-001|security group.*(open|public)",
    "public_storage": r"public[- ]?read|publicly (readable|accessible)|allows? (read|write).{0,20}(all|any) users|readable outside the account|block_public_\w+ is false|(blockpublic\w+|restrictpublicbuckets|ignorepublicacls) (is )?(false|disabled)|public access (block )?(is )?(disabled|not (enabled|configured))|bucket (is )?public|poc-tf-00[23]|publicread|principal.{0,10}\*.{0,40}(s3|bucket)",
    "public_db": r"publicly.?accessible|poc-tf-004|database.*public|rds.*public",
    "no_encryption": r"not encrypted|unencrypted|without encryption|encryption (is )?(not enabled|disabled|missing)|encrypted\s*(=|:)\s*false|storage_encrypted|storageencrypted|server.?side encryption (is )?(not|disabled|missing)|default encryption (not|disabled)|poc-tf-00[56]",
    "wildcard_iam": r"wildcard|\*:\*|action.*\"\*\"|full (administrative|admin)|admin.*privileges|poc-tf-007|iam.*(\*|star|all actions)|principal.*\*",
    "k8s_privileged": r"privileged|poc-k8s-001|host ?path|poc-k8s-004|hostpid|hostnetwork|host network|host pid|sys_admin|capabilit",
    "k8s_root": r"run(s)? as root|runasnonroot|root user|poc-k8s-005|privilege escalation|allowprivilegeescalation",
    "k8s_exposed": r"loadbalancer|poc-k8s-010|nodeport|exposed|external.?ip|ingress",
    "cmd_or_sql_sink": r"command injection|shell injection|subprocess|os\.system|exec\.command|g204|sql injection|g201|g202|tainted-sql|sql string|cwe-78|cwe-89|execarg|remotecodeexecution|code injection|eval|cwe-94|deserializ|pickle|yaml\.load|cwe-502",
    "entry_point": r"lambda_handler|handler|flask|app\.route|request\.|listenandserve|http\.handlefunc|0\.0\.0\.0|express|api gateway",
    "docker_root": r"root|user root|last user|no user|ds002|ckv_docker_(3|8)",
    "docker_remote_fetch": r"curl.*\| *sh|pipe.*shell|add .*http|remote url|ds005|unverified download",
    "wf_untrusted_trigger": r"pull_request_target|dangerous.?trigger|issue_comment|workflow_run",
    "wf_injection": r"template.?injection|code injection|script injection|untrusted input",
    "wf_privileges": r"excessive.?permissions|write-all|overly broad|permissions|artipacked|credential",
    "wf_unpinned": r"unpinned|not pinned|impostor|mutable ref|hash pin",
}


def run_rules(findings):
    P = {k: [] for k in PATTERNS}
    for k, rx in PATTERNS.items():
        cats = {"IAC"} if not k.startswith(("cmd", "entry", "wf", "docker")) else {"IAC", "CODE", "WORKFLOW"}
        if k.startswith("wf"):
            cats = {"WORKFLOW"}
        if k in ("cmd_or_sql_sink",):
            cats = {"CODE"}
        if k == "entry_point":
            cats = {"CODE", "IAC"}
        P[k] = match(findings, cats, rx, "MEDIUM" if k == "cmd_or_sql_sink" else "LOW")
    secrets = [f for f in findings if f["category"] == "SECRETS"]
    kev = [f for f in findings if f["category"] == "SCA" and f.get("kev")]
    reachable = [f for f in findings if f["category"] == "SCA" and f.get("reachability") == "CONFIRMED" and sev_rank(f["severity"]) >= sev_rank("MEDIUM")]
    taint = [f for f in P["cmd_or_sql_sink"] if f.get("flow") or "pysa" in f["source_tools"] or f.get("confidence") == "HIGH"]
    paths = []

    def add(pid, title, status, start, steps, impact, evidence, missing, fix, mitre):
        paths.append({"id": pid, "title": title, "status": status, "starting_condition": start,
                      "intermediate_steps": steps, "impact": impact, "evidence": evidence,
                      "missing_evidence": missing, "remediation": fix, "mitre_attack": mitre,
                      "confidence": {"CONFIRMED": "HIGH", "PLAUSIBLE": "MEDIUM", "INCOMPLETE": "LOW"}[status]})

    # AP-01 internet-exposed admin port + data store exposure / weak protection, same component
    for comp in sorted({stack_dir(f) for f in P["open_admin_port"]}):
        o = [f for f in P["open_admin_port"] if stack_dir(f) == comp]
        d = [f for f in P["public_db"] + P["public_storage"] + P["no_encryption"] if stack_dir(f) == comp]
        if o and d:
            add("AP-01", "Internet-facing network access to unprotected data (%s)" % comp, "PLAUSIBLE",
                "A security group allows inbound traffic from 0.0.0.0/0 on administrative or all ports.",
                ["Attacker scans the public IP range and reaches SSH/RDP or any open port.",
                 "Data stores in the same component are publicly reachable or unencrypted."],
                "Remote access to hosts and data; data exposure or tampering.",
                ev(o, 3) + ev(d, 4), ["Whether resources are actually attached to the open security group is not verified (no terraform plan)."],
                "Restrict ingress to known CIDRs or use SSM Session Manager instead of SSH; make data stores private and encrypted.",
                ["T1190 Exploit Public-Facing Application", "T1133 External Remote Services", "T1530 Data from Cloud Storage"])
    # AP-02 public storage + no encryption/logging
    for comp in sorted({stack_dir(f) for f in P["public_storage"] + P["public_db"]}):
        pub = [f for f in P["public_storage"] + P["public_db"] if stack_dir(f) == comp]
        enc = [f for f in P["no_encryption"] if stack_dir(f) == comp]
        if pub:
            add("AP-02", "Publicly accessible data store (%s)" % comp, "CONFIRMED" if enc else "PLAUSIBLE",
                "A bucket or database is configured to be readable from the internet.",
                ["Anyone who knows or guesses the name can read data."] + (["Data is also not encrypted at rest."] if enc else []),
                "Data exfiltration without credentials.", ev(pub, 4) + ev(enc, 3),
                [] if enc else ["Encryption status not reported for the same resource."],
                "Enable S3 Block Public Access on account and bucket; set PubliclyAccessible=false; enable KMS encryption.",
                ["T1530 Data from Cloud Storage"])
    # AP-03 kubernetes container escape exposed to internet
    for comp in sorted({stack_dir(f) for f in P["k8s_privileged"]}):
        pr = [f for f in P["k8s_privileged"] if stack_dir(f) == comp]
        rt = [f for f in P["k8s_root"] if stack_dir(f) == comp]
        ex = [f for f in P["k8s_exposed"] if stack_dir(f) == comp]
        status = "CONFIRMED" if (pr and rt and ex) else ("PLAUSIBLE" if pr and (rt or ex) else "INCOMPLETE")
        add("AP-03", "Container escape to the node from an exposed workload (%s)" % comp, status,
            "A workload is exposed (LoadBalancer/NodePort)" if ex else "A workload runs with node-level privileges",
            ["Attacker compromises the application (any RCE bug).",
             "Container is privileged / mounts the host filesystem / shares host namespaces.",
             "Root inside the container becomes root on the node."],
            "Full node takeover, access to all pods' secrets and the cloud instance role.",
            ev(ex, 2) + ev(pr, 4) + ev(rt, 2), [] if ex else ["No internet exposure found in repository files."],
            "Remove privileged/hostPath/hostNetwork/hostPID, set runAsNonRoot and drop ALL capabilities; enforce with admission policy (Pod Security 'restricted').",
            ["T1611 Escape to Host", "T1610 Deploy Container"])
    # AP-04 / AP-05 dependency paths
    if reachable:
        add("AP-04", "Known-vulnerable function is reachable from application code", "CONFIRMED",
            "The application depends on a vulnerable version.",
            ["govulncheck traced a call path from this code to the vulnerable function."],
            "Depends on the vulnerability (see each advisory).", ev(reachable, 6), [],
            "Upgrade to the fixed version listed for each finding.", ["T1190 Exploit Public-Facing Application"])
    if kev:
        add("AP-05", "Dependency with a vulnerability known to be exploited in the wild (CISA KEV)", "PLAUSIBLE",
            "An affected version is present.", ["Attackers actively exploit this vulnerability (CISA KEV)."],
            "See advisory.", ev(kev, 6), ["Reachability in this code base is not established for all of them."],
            "Upgrade immediately; KEV findings bypass the normal cooldown.", ["T1190 Exploit Public-Facing Application"])
    # AP-06 user input to dangerous sink in an internet-facing handler
    for comp in sorted({stack_dir(f) for f in P["cmd_or_sql_sink"]}):
        sinks = [f for f in P["cmd_or_sql_sink"] if stack_dir(f) == comp]
        flows = [f for f in taint if stack_dir(f) == comp]
        entry = [f for f in P["entry_point"] if stack_dir(f) == comp]
        status = "CONFIRMED" if flows else ("PLAUSIBLE" if entry else "INCOMPLETE")
        add("AP-06", "Remote code execution / injection from request input (%s)" % comp, status,
            "Request data (Lambda event, Flask request, HTTP query/header) enters the code.",
            ["Taint analysis follows the value to a command, SQL, eval or deserialization sink." if flows
             else "A dangerous sink is called; the source could not be traced by a taint engine."],
            "Arbitrary command execution on the server, database read/write, or code execution.",
            ev(flows or sinks, 6),
            [] if flows else ["No taint flow established; the sink may only receive constant data."],
            "Never pass request data to a shell; use argument lists, parameterized queries, json instead of pickle/yaml.load, and remove eval.",
            ["T1190 Exploit Public-Facing Application", "T1059 Command and Scripting Interpreter"])
    # AP-07 hardcoded secrets
    if secrets:
        add("AP-07", "Credential exposure through the repository", "CONFIRMED",
            "A credential is committed to source control.",
            ["Anyone with read access to the repository (public repository: everyone) can copy it.",
             "Git history keeps it even after the file is fixed."],
            "Use of the credential against the system it belongs to.", ev(secrets, 6), [],
            "Rotate the credential, remove it, purge history, and load secrets from AWS Secrets Manager.",
            ["T1552.001 Unsecured Credentials: Credentials In Files"])
    # AP-08 workflow takeover
    if P["wf_injection"] and (P["wf_untrusted_trigger"] or P["wf_privileges"]):
        status = "CONFIRMED" if (P["wf_injection"] and P["wf_untrusted_trigger"] and P["wf_privileges"]) else "PLAUSIBLE"
        add("AP-08", "CI/CD takeover through an injectable workflow (pattern of the 2026 Trivy compromise)", status,
            "A workflow runs on events an outsider controls (PR from fork, comment, label).",
            ["Untrusted text (PR title, comment body) is expanded into a shell command.",
             "The job holds write permissions or secrets."],
            "Attacker runs code in CI, steals secrets, pushes commits or poisons releases.",
            ev(P["wf_untrusted_trigger"], 2) + ev(P["wf_injection"], 3) + ev(P["wf_privileges"], 2), [],
            "Use pull_request (not pull_request_target), pass untrusted values via env vars, set permissions: contents: read, pin actions by SHA.",
            ["T1195.002 Compromise Software Supply Chain", "T1059.004 Unix Shell"])
    # AP-09 wildcard IAM reachable from exposed component
    for comp in sorted({stack_dir(f) for f in P["wildcard_iam"]}):
        w = [f for f in P["wildcard_iam"] if stack_dir(f) == comp]
        ent = [f for f in P["open_admin_port"] + P["public_storage"] + P["k8s_exposed"] if stack_dir(f) == comp]
        add("AP-09", "Over-privileged identity amplifies any compromise (%s)" % comp, "PLAUSIBLE" if ent else "INCOMPLETE",
            "An IAM policy or trust policy allows '*' actions or principals.",
            ["Any foothold (exposed host, leaked key, injected code) inherits administrator rights."],
            "Full AWS account compromise.", ev(w, 4) + ev(ent, 2),
            [] if ent else ["No entry point found in the same component."],
            "Replace '*' with the specific actions and resources needed; restrict trust policy principals.",
            ["T1078.004 Valid Accounts: Cloud Accounts", "T1098 Account Manipulation"])
    # AP-10 container image supply chain
    for comp in sorted({stack_dir(f) for f in P["docker_remote_fetch"]}):
        r = [f for f in P["docker_remote_fetch"] if stack_dir(f) == comp]
        root = [f for f in P["docker_root"] if stack_dir(f) == comp]
        add("AP-10", "Untrusted code baked into the image and run as root (%s)" % comp, "PLAUSIBLE" if root else "INCOMPLETE",
            "The image build downloads and executes a remote script without verification.",
            ["A compromised download server or DNS gives the attacker code in every image."] +
            (["The container runs as root."] if root else []),
            "Backdoored images in every environment.", ev(r, 3) + ev(root, 2),
            [] if root else ["User configuration not reported."],
            "Pin and verify downloads by checksum, avoid curl | sh, use a non-root USER and a pinned base image digest.",
            ["T1195.002 Compromise Software Supply Chain"])
    return paths


def main():
    fpath, out = sys.argv[1:3]
    doc = load_json(fpath)
    paths = run_rules(doc["findings"])
    doc["attack_paths"] = paths
    write_json(fpath, doc)
    write_json(out, {"attack_paths": paths})
    print("attack paths: %d (%s)" % (len(paths), ", ".join("%s=%s" % (p["id"], p["status"]) for p in paths)))


if __name__ == "__main__":
    main()
