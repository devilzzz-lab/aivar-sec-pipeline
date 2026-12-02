# aivar-sec-pipeline

A pull-request security pipeline for GitHub Actions, built only from free, open-source tools and no AI. Every PR to `main` is scanned. The PR can merge only if the `security-gate` check passes. Each run publishes one downloadable artifact, `security-report`, which holds `Report/report.md` and the JSON evidence.

The design and every decision behind it are in [`Plan-poc.md`](Plan-poc.md). Research notes are in [`reference/`](reference/).

## What runs

| When the PR contains | Scanners |
|---|---|
| Anything (always) | zizmor (workflows), gitleaks (secrets), OSV-Scanner, Grype, Trivy (dependencies + IaC), Syft (SBOM), Opengrep (SAST with taint) |
| Terraform | Checkov, Trivy, KICS, TFLint, Conftest (our Rego) |
| CloudFormation / CDK `cdk.out` | cfn-lint, cfn-guard (AWS Well-Architected Security Pillar rules), Checkov, Trivy, KICS |
| Kubernetes | Kubescape, Checkov, Trivy, KICS, Conftest |
| Dockerfile | Checkov, Trivy, KICS |
| Python | Bandit, Pysa (taint), pip-audit, Opengrep |
| JavaScript / TypeScript / React | ESLint security + React rules, npm audit, Opengrep |
| Go | govulncheck (reachability), gosec, staticcheck, Opengrep |

Detection reads file contents, so a stack that isn't in the PR is not scanned. The gate fails if a scanner was required for a detected stack and did not run, crashed, or produced invalid output.

## How the pipeline protects itself

- It runs on `pull_request` only, with a read-only token and no secrets.
- Scripts, policy and the tool lock are loaded from the **base** commit, so a PR cannot weaken them.
- Every tool is pinned by version and SHA-256. Trivy and Opengrep are also Sigstore-verified. KICS is pinned by image digest. The GitHub Actions that were compromised in 2026 are never used.
- Scanners run with **no network** in the scan stage. Every run tests this with DNS, HTTPS and direct-IP probes.
- The code under test is never built, installed or executed.

## Run the test cases (demo)

```bash
gh auth switch -u devilzzz-lab                     # the repo owner's gh account
python3 tests/run_test_cases.py --list             # 18 test cases
python3 tests/run_test_cases.py --all              # one new branch + PR per case
python3 tests/run_test_cases.py 01 09 13           # only some cases
python3 tests/run_test_cases.py --all --wait       # create PRs, wait, compare results with expectations
python3 tests/run_test_cases.py --check            # re-check the PRs from the last run
python3 tests/run_test_cases.py --cleanup          # close all test PRs and delete test branches
```

Each run creates new timestamped branches (`test/<case>-<YYYYmmdd-HHMMSS>`) from `origin/main` in a temporary worktree. Your working copy is not touched.

## Read a report

Open the PR, then **Checks → pr-security → Summary → Artifacts → security-report**. Unzip it and open `Report/report.md`.

## Layout

```text
.github/workflows/pr-security.yml   the pipeline
.github/actions/prepare-scan/       trusted checkout + scan-directory preparation
scripts/                            detection, tool install/verify, normalize, attack paths, policy, report, gate
config/                             policy.json, baseline.json, suppressions.json, tflint.hcl
policies/                           Conftest Rego, Opengrep rules, Pysa models and stubs
tools/                              tools.lock.json, hash-pinned Python locks, ESLint toolchain lock
tests/cases/                        test-case fixtures (excluded from normal scans)
tests/run_test_cases.py             creates the demo branches and PRs
```
