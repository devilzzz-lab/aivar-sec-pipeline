#!/usr/bin/env python3
"""Verify a release binary's Sigstore signature with cosign before it is installed.

Usage: verify_signed_release.py <lockfile> <tool> <work_dir> <evidence.json>
  (lockfile and work_dir are accepted for compatibility; the trusted lock next to this
  script and a fresh temporary directory are always used, so no command-line data
  reaches the cosign command line)

Steps (all must pass, otherwise exit non-zero so the job fails closed):
  1. download the artifact, its signature material (bundle, or .sig + .cert)
  2. check every downloaded file against the SHA-256 pinned in the lock file
  3. cosign verify-blob with the pinned signer identity and OIDC issuer
The evidence file is shown in the report (09 tool integrity section).
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, sha256_file, write_json  # noqa: E402


def fetch(url, dest):
    if not url.startswith("https://"):
        die("non-HTTPS URL refused: %s" % url)
    req = urllib.request.Request(url, headers={"User-Agent": "aivar-sec-pipeline-verify"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        out.write(resp.read())


def main():
    requested, evidence = sys.argv[2], sys.argv[4]
    if requested == "trivy":
        tool = "trivy"
    elif requested == "opengrep":
        tool = "opengrep"
    else:
        die("signature verification is configured only for trivy and opengrep")
    lockfile = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "tools.lock.json")
    entry = (load_json(lockfile) or {}).get("tools", {}).get(tool)
    if not entry:
        die("tool %s not in lock" % tool)
    work = tempfile.mkdtemp(prefix="verify-")
    art = os.path.join(work, tool + ".artifact")
    fetch(entry["url"], art)
    checks = [("artifact", art, entry["sha256"])]
    # cosign is installed (SHA-256 pinned) into ./verify-tools by the workflow; fixed path, no env lookup.
    cosign = os.path.abspath(os.path.join("verify-tools", "cosign", "cosign"))
    if not os.path.isfile(cosign):
        die("cosign not found at %s" % cosign)
    cmd = [cosign, "verify-blob", "--certificate-oidc-issuer", entry["signer_oidc_issuer"]]
    if "signature_bundle_url" in entry:
        b = os.path.join(work, tool + ".sigstore.json")
        fetch(entry["signature_bundle_url"], b)
        checks.append(("bundle", b, entry["signature_bundle_sha256"]))
        cmd += ["--bundle", b, "--certificate-identity-regexp", entry["signer_identity_regexp"]]
    else:
        s = os.path.join(work, tool + ".sig")
        c = os.path.join(work, tool + ".cert")
        fetch(entry["signature_url"], s)
        fetch(entry["certificate_url"], c)
        checks.append(("signature", s, entry["signature_sha256"]))
        checks.append(("certificate", c, entry["certificate_sha256"]))
        cmd += ["--signature", s, "--certificate", c, "--certificate-identity", entry["signer_identity"]]
    cmd.append(art)
    results = []
    for label, path, expected in checks:
        actual = sha256_file(path)
        results.append({"file": label, "expected_sha256": expected, "actual_sha256": actual, "match": actual == expected})
        if actual != expected:
            write_json(evidence, {"tool": tool, "verified": False, "sha256_checks": results,
                                  "error": "pinned SHA-256 mismatch for %s" % label})
            die("SHA-256 mismatch for %s of %s" % (label, tool), code=3)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    ok = proc.returncode == 0
    write_json(evidence, {
        "tool": tool,
        "version": entry["version"],
        "verified": ok,
        "method": "cosign verify-blob (Sigstore keyless)",
        "signer_identity": entry.get("signer_identity") or entry.get("signer_identity_regexp"),
        "oidc_issuer": entry["signer_oidc_issuer"],
        "sha256_checks": results,
        "cosign_output": (proc.stdout + proc.stderr)[-1200:],
        "verified_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    print((proc.stdout + proc.stderr)[-600:])
    if not ok:
        die("cosign signature verification FAILED for %s" % tool, code=4)
    print("signature verified for %s %s" % (tool, entry["version"]))


if __name__ == "__main__":
    main()
