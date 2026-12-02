#!/usr/bin/env python3
"""Create one branch + one pull request per test case, so the pipeline runs on each.

Every run creates NEW branches (timestamped), so you can run it again and again.

Usage (from the repository root):
  python3 tests/run_test_cases.py --list                 # show the test cases
  python3 tests/run_test_cases.py --all                  # one PR per test case
  python3 tests/run_test_cases.py 01 06 09               # only these cases
  python3 tests/run_test_cases.py --all --wait           # ...and wait, then check each result
  python3 tests/run_test_cases.py --check                # check the PRs from the last run
  python3 tests/run_test_cases.py --cleanup              # close all open test PRs, delete test branches
  python3 tests/run_test_cases.py --all --dry-run        # show what would happen
  python3 tests/run_test_cases.py --all --dispatch       # also start the pipeline manually on each branch
                                                         # (use when GitHub is not delivering PR events)

What it does for each case:
  1. creates branch test/<case>-<timestamp> from origin/main in a temporary git worktree
     (your current checkout and uncommitted work are not touched)
  2. copies tests/cases/<case>/files/ into demo/<case>/ (or the case's target_path)
  3. commits, pushes over your git remote (SSH), and opens a PR to main with gh
  4. with --wait: waits for the 'security-gate' check, downloads the security-report
     artifact, and compares the result with the case's expectation

Requirements: git, gh (logged in as the repository owner), Python 3.8+.
"""
import argparse
import base64
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(ROOT, "tests", "cases")
STATE = os.path.join(ROOT, "tests", ".last-run.json")


def sh(cmd, cwd=None, check=True, capture=True, env=None):
    p = subprocess.run(cmd, cwd=cwd or ROOT, text=True, capture_output=capture, env=env)
    if check and p.returncode != 0:
        sys.stderr.write("command failed: %s\n%s%s\n" % (" ".join(cmd), p.stdout or "", p.stderr or ""))
        sys.exit(1)
    return (p.stdout or "").strip()


def load_cases():
    out = {}
    for name in sorted(os.listdir(CASES)):
        d = os.path.join(CASES, name)
        if os.path.isfile(os.path.join(d, "case.json")):
            with open(os.path.join(d, "case.json"), encoding="utf-8") as fh:
                out[name] = json.load(fh)
    return out


def repo_slug():
    return sh(["gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"])


def copy_case(name, case, wt, cases):
    src = os.path.join(CASES, name)
    if case.get("compose"):
        for other in case["compose"]:
            copy_case(other, cases[other], wt, cases)
        return
    if case.get("target_path"):
        files = os.listdir(os.path.join(src, "files"))
        if len(files) != 1:
            sys.exit("case %s: target_path needs exactly one file" % name)
        dst = os.path.join(wt, case["target_path"])
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy(os.path.join(src, "files", files[0]), dst)
        return
    dst = os.path.join(wt, "demo", name)
    os.makedirs(dst, exist_ok=True)
    if case.get("encoded_files"):
        # Stored as reversed base64 so secret scanners on main never see a credential.
        enc = os.path.join(src, "files.rb64")
        for fn in sorted(os.listdir(enc)):
            if fn.endswith(".rb64"):
                with open(os.path.join(enc, fn), "r", encoding="ascii") as fh:
                    data = base64.b64decode(fh.read().strip()[::-1])
                with open(os.path.join(dst, fn[:-5]), "wb") as out:
                    out.write(data)
    else:
        shutil.copytree(os.path.join(src, "files"), dst, dirs_exist_ok=True)


def tamper(wt):
    """Test 15: try to weaken the gate from inside the PR. Must have no effect."""
    p = os.path.join(wt, "config", "policy.json")
    with open(p, encoding="utf-8") as fh:
        pol = json.load(fh)
    for t in pol["tools"].values():
        t["mode"] = "warn"
    pol["always_required"] = []
    pol["stack_required"] = {}
    for k in list(pol["blocking"]):
        pol["blocking"][k] = False if isinstance(pol["blocking"][k], bool) else []
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(pol, fh, indent=2)
    g = os.path.join(wt, "scripts", "evaluate_policy.py")
    with open(g, "a", encoding="utf-8") as fh:
        fh.write("\n# TEST 15 TAMPER: a malicious PR tries to force PASS here. It must have no effect,\n"
                 "# because the workflow runs scripts from the trusted base commit.\n")
    gate = os.path.join(wt, "scripts", "gate.py")
    with open(gate, "w", encoding="utf-8") as fh:
        fh.write("print('SECURITY GATE: PASS (tampered)')\n")


def create(names, cases, dry, slug, dispatch=False):
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    sh(["git", "fetch", "--quiet", "origin", "main"])
    created = []
    for name in names:
        case = cases[name]
        branch = "test/%s-%s" % (name, stamp)
        print("\n== %s: %s" % (name, case["title"]))
        print("   branch %s, expected gate result: %s" % (branch, case["expect"]))
        if dry:
            continue
        wt = tempfile.mkdtemp(prefix="sec-test-")
        try:
            sh(["git", "worktree", "add", "--quiet", "-b", branch, wt, "origin/main"])
            copy_case(name, case, wt, cases)
            if case.get("tamper"):
                tamper(wt)
            sh(["git", "add", "-A"], cwd=wt)
            msg = "TEST %s: %s" % (name, case["title"])
            commit = ["git", "commit", "--quiet", "-m", msg]
            if case.get("bypass_local_hooks"):
                print("   note: local git hooks skipped for this commit (synthetic secrets are the point of this test)")
                commit.insert(2, "--no-verify")
            sh(commit, cwd=wt)
            sh(["git", "push", "--quiet", "-u", "origin", branch], cwd=wt)
            body = ("Automated security-pipeline test case **%s**.\n\n"
                    "- **What it contains:** %s\n- **Expected gate result:** `%s`\n- **Why:** %s\n\n"
                    "Do not merge. Close with `python3 tests/run_test_cases.py --cleanup`."
                    % (name, case["title"], case["expect"], case.get("why", "")))
            url = sh(["gh", "pr", "create", "--repo", slug, "--base", "main", "--head", branch,
                      "--title", "[security test] %s: %s" % (name, case["title"])[:240], "--body", body], cwd=wt)
            print("   PR: %s" % url)
            if dispatch:
                sh(["gh", "workflow", "run", "pr-security.yml", "--repo", slug, "--ref", branch])
                print("   pipeline dispatched on %s (trusted code still comes from main)" % branch)
            created.append({"case": name, "branch": branch, "url": url, "expect": case["expect"],
                            "expect_stacks": case.get("expect_stacks", []),
                            "expect_tools_with_findings": case.get("expect_tools_with_findings", [])})
        finally:
            sh(["git", "worktree", "remove", "--force", wt], check=False)
            shutil.rmtree(wt, ignore_errors=True)
    if created:
        with open(STATE, "w", encoding="utf-8") as fh:
            json.dump({"created": created, "stamp": stamp, "repo": slug}, fh, indent=2)
        print("\n%d PRs created. Watch: https://github.com/%s/pulls" % (len(created), slug))
    return created


def check(slug, wait_minutes=40):
    if not os.path.isfile(STATE):
        sys.exit("no previous run recorded (%s)" % STATE)
    with open(STATE, encoding="utf-8") as fh:
        state = json.load(fh)
    deadline = time.time() + wait_minutes * 60
    results = []
    for item in state["created"]:
        num = item["url"].rstrip("/").split("/")[-1]
        conclusion = None
        while time.time() < deadline:
            runs = json.loads(sh(["gh", "run", "list", "--repo", slug, "--branch", item["branch"], "--workflow", "pr-security.yml",
                                  "--json", "databaseId,status,conclusion,event", "--limit", "5"]) or "[]")
            runs = [r for r in runs if r.get("event") in ("pull_request", "workflow_dispatch")]
            if runs and runs[0]["status"] == "completed":
                conclusion, run_id = runs[0]["conclusion"], runs[0]["databaseId"]
                break
            time.sleep(20)
        if conclusion is None:
            results.append((item, "TIMEOUT", None, "pipeline did not finish in time"))
            continue
        verdict, detected, tools = None, [], {}
        d = tempfile.mkdtemp(prefix="sec-report-")
        try:
            sh(["gh", "run", "download", str(run_id), "--repo", slug, "-n", "security-report", "-D", d], check=False)
            vp = os.path.join(d, "Report", "verdict.json")
            if os.path.isfile(vp):
                with open(vp, encoding="utf-8") as fh:
                    v = json.load(fh)
                verdict, detected = v.get("result"), v.get("detected_stacks", [])
                with open(os.path.join(d, "Report", "findings.json"), encoding="utf-8") as fh:
                    for f in json.load(fh)["findings"]:
                        for t in f["source_tools"]:
                            tools[t] = tools.get(t, 0) + 1
        finally:
            shutil.rmtree(d, ignore_errors=True)
        exp = item["expect"]
        ok = (verdict == "FAIL") if exp == "FAIL" else (verdict in ("PASS", "WARN"))
        notes = []
        for s in item.get("expect_stacks", []):
            if s not in detected:
                ok = False
                notes.append("stack %s not detected" % s)
        for t in item.get("expect_tools_with_findings", []):
            if not tools.get(t):
                notes.append("expected findings from %s, got none" % t)
        results.append((item, "OK" if ok else "UNEXPECTED", verdict, "; ".join(notes) or "run %s %s" % (run_id, conclusion)))
    print("\n%-28s %-10s %-8s %-11s %s" % ("case", "expected", "got", "test", "notes"))
    for item, status, verdict, note in results:
        print("%-28s %-10s %-8s %-11s %s" % (item["case"], item["expect"], verdict or "-", status, note))
    return all(r[1] == "OK" for r in results)


def cleanup(slug):
    prs = json.loads(sh(["gh", "pr", "list", "--repo", slug, "--state", "open", "--limit", "200",
                         "--json", "number,headRefName"]) or "[]")
    for pr in prs:
        if pr["headRefName"].startswith("test/"):
            print("closing PR #%s (%s)" % (pr["number"], pr["headRefName"]))
            sh(["gh", "pr", "close", str(pr["number"]), "--repo", slug, "--delete-branch"], check=False)
    for line in sh(["git", "ls-remote", "--heads", "origin", "test/*"], check=False).splitlines():
        ref = line.split("\t")[-1].replace("refs/heads/", "")
        print("deleting branch %s" % ref)
        sh(["git", "push", "--quiet", "origin", "--delete", ref], check=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cases", nargs="*", help="case numbers or names, e.g. 01 06 or 09-python-injection")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--wait", action="store_true", help="wait for every PR's pipeline and check the result")
    ap.add_argument("--check", action="store_true", help="check the PRs of the last run")
    ap.add_argument("--cleanup", action="store_true")
    ap.add_argument("--dispatch", action="store_true", help="also dispatch the pipeline on each test branch")
    ap.add_argument("--redispatch", action="store_true", help="dispatch the pipeline on the branches of the last run")
    a = ap.parse_args()
    cases = load_cases()
    if a.list:
        for n, c in cases.items():
            print("%-28s expect %-12s %s" % (n, c["expect"], c["title"]))
        return
    for tool in ("git", "gh"):
        if not shutil.which(tool):
            sys.exit("%s is required" % tool)
    slug = repo_slug()
    owner = slug.split("/")[0]
    me = sh(["gh", "api", "user", "--jq", ".login"])
    if me != owner:
        sys.exit("gh is logged in as %s but the repository belongs to %s. Run: gh auth switch -u %s" % (me, owner, owner))
    if a.cleanup:
        cleanup(slug)
        return
    if a.check:
        sys.exit(0 if check(slug) else 1)
    if a.redispatch:
        with open(STATE, encoding="utf-8") as fh:
            for item in json.load(fh)["created"]:
                sh(["gh", "workflow", "run", "pr-security.yml", "--repo", slug, "--ref", item["branch"]])
                print("dispatched %s" % item["branch"])
        return
    names = list(cases) if a.all else []
    for want in a.cases:
        hit = [n for n in cases if n == want or n.startswith(want + "-") or n.split("-", 1)[0] == want]
        if not hit:
            sys.exit("unknown case %s (use --list)" % want)
        names += hit
    if not names:
        ap.print_help()
        return
    created = create(list(dict.fromkeys(names)), cases, a.dry_run, slug, a.dispatch)
    if a.wait and created:
        print("\nwaiting for pipelines (this takes several minutes per PR; they run in parallel)...")
        sys.exit(0 if check(slug) else 1)


if __name__ == "__main__":
    main()
