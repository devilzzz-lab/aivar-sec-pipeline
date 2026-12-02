# 08. Proposed Pipeline Architecture

Everything in this file is **[DESIGN]**: my proposal built from the patterns in files 01–05. The workflow skeleton is **illustrative and not run**. Action SHAs are placeholders on purpose: look up and pin real full commit SHAs yourself (file 09).

Pattern sources: Plaid's "what changed? what's enabled? what mode?" orchestration ([Plaid blog](https://plaid.com/blog/security-as-a-platform/)), AWS's per-IaC-type pipeline templates ([DPA docs](https://docs.aws.amazon.com/prescriptive-guidance/latest/devops-pipeline-accelerator/using-gitlab-cicd.html)), and Google/Mandiant's scan-gate ordering ([Mandiant blueprint](https://cloud.google.com/blog/topics/threat-intelligence/hardening-code-pipelines-and-ci-cd-infrastructure)).

---

## 1. Shape of the pipeline

```
PR (feat/* -> develop)
 |
 +-- Job 0  detect        reads changed files, outputs flags (no secrets, read-only)
 |
 +-- Job 1  workflow-lint  zizmor on .github/workflows (always runs)
 +-- Job 2  secrets        Gitleaks (+ TruffleHog later)
 +-- Job 3  deps           OSV-Scanner on lockfiles, dependency-review
 +-- Job 4  code-sast      Semgrep (+ Bandit for .py, eslint-security for JS/TS)
 +-- Job 5  iac-terraform  terraform plan JSON -> Conftest/cfn-guard   (if .tf changed)
 +-- Job 6  iac-cfn        cfn-lint + cfn-guard                         (if CFN changed)
 +-- Job 7  iac-cdk        cdk synth -> cdk-nag + cfn-guard on output   (if cdk.json changed)
 +-- Job 8  iac-k8s        Kubescape + kube-linter + Kyverno CLI        (if K8s YAML changed)
 |
 +-- Job 9  report         merge JSON/SARIF -> report/*.md -> upload-artifact -> gate
```

All scan jobs run in parallel, in their own ephemeral runner, with `permissions: contents: read`. Only the report job writes anything (the artifact). This is the "separate lint/validation from systems with release authority" idea from the Mandiant blueprint.

## 2. Detection logic (Job 0)

| Signal | Means | Triggers |
|---|---|---|
| `*.tf`, `*.tfvars`, `.terraform.lock.hcl` | Terraform | Job 5 |
| A YAML/JSON file with top-level `AWSTemplateFormatVersion` or `Resources:` containing `AWS::` types | CloudFormation | Job 6 |
| `cdk.json` present | CDK app (language from `package.json` / `requirements.txt` / `pom.xml`) | Job 7 (synth first) |
| `apiVersion:` + `kind:` in YAML; `Chart.yaml`; `kustomization.yaml` | Kubernetes / Helm / Kustomize | Job 8 |
| `*.py`, `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock` | Python | Jobs 3, 4 |
| `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `*.jsx`, `*.tsx` | React / JS | Jobs 3, 4 |
| `Dockerfile*` | Container build | Hadolint step (+ image scan later) |
| `.github/workflows/**` | Pipeline itself | Job 1 |

Rules:
- Detect by **content**, not only by extension (CloudFormation and K8s are both plain YAML).
- A CDK synthesized template lives in `cdk.out/`; do not try to detect it from the source tree. Run `cdk synth` in a job with **no AWS credentials** (use `--no-lookups` or provide context from a committed `cdk.context.json`). [⚠️ UNVERIFIED: check your CDK app does not need live lookups at synth time.]
- If nothing relevant changed, still run Jobs 1 and 2 (cheap, always useful).
- PR scans are incremental where the tool supports it; a **scheduled nightly** run scans everything (Plaid's "PR fast, scheduled comprehensive").

## 3. Illustrative workflow skeleton (NOT run, placeholders)

```yaml
name: security-pr
on:
  pull_request:              # never pull_request_target (file 09)
    branches: [develop]

permissions:
  contents: read

concurrency:
  group: security-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  detect:
    runs-on: ubuntu-latest
    outputs:
      terraform: ${{ steps.d.outputs.terraform }}
      cfn: ${{ steps.d.outputs.cfn }}
      cdk: ${{ steps.d.outputs.cdk }}
      k8s: ${{ steps.d.outputs.k8s }}
      python: ${{ steps.d.outputs.python }}
      js: ${{ steps.d.outputs.js }}
    steps:
      - uses: step-security/harden-runner@<FULL_COMMIT_SHA>   # v2.x
        with: { egress-policy: audit }                         # audit first, then block
      - uses: actions/checkout@<FULL_COMMIT_SHA>               # v4/v5
        with:
          persist-credentials: false
          fetch-depth: 0
      - id: d
        run: python3 .github/security/detect.py "${{ github.event.pull_request.base.sha }}" >> "$GITHUB_OUTPUT"
        # Note: pass SHAs via env vars in a real version, not ${{ }} inside run:
        # (template injection; zizmor flags this).

  workflow-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: step-security/harden-runner@<FULL_COMMIT_SHA>
        with: { egress-policy: audit }
      - uses: actions/checkout@<FULL_COMMIT_SHA>
        with: { persist-credentials: false }
      - run: |
          # install zizmor from a verified, pinned release (checksum check), then:
          zizmor --format sarif .github/workflows > zizmor.sarif
      - uses: actions/upload-artifact@<FULL_COMMIT_SHA>
        with: { name: raw-zizmor, path: zizmor.sarif }

  # ... secrets, deps, code-sast, iac-* jobs follow the same pattern,
  # each with `if: needs.detect.outputs.<flag> == 'true'` where relevant.

  report:
    needs: [detect, workflow-lint]          # + every other scan job
    if: always()
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<FULL_COMMIT_SHA>
        with: { persist-credentials: false }
      - uses: actions/download-artifact@<FULL_COMMIT_SHA>
        with: { pattern: raw-*, path: raw }
      - run: python3 .github/security/aggregate.py raw report   # stdlib only
      - uses: actions/upload-artifact@<FULL_COMMIT_SHA>
        with:
          name: security-report
          path: report/
          retention-days: 7
      - run: python3 .github/security/gate.py report/summary.json
```

Why these choices: `pull_request` only; read-only token; checkout without persisted credentials (zizmor's `artipacked` finding); upload only in the last job; aggregator uses only the Python standard library so it adds no dependencies to attack.

## 4. Report layout (what the artifact zip contains)

```
security-report/
  00-summary.md            verdict, gate result, counts by severity, what ran / what was skipped
  01-findings-iac.md       per finding: rule id, file:line, why it matters, fix, source tool
  02-findings-code.md
  03-findings-dependencies.md   package, your version, affected range, FIXED IN version, advisory link
  04-findings-secrets.md        (values redacted; never write secrets into the report)
  05-findings-pipeline.md       zizmor results
  06-attack-paths.md            chains (file 11)
  07-aws-best-practice-map.md   findings mapped to AWS control IDs
  08-suppressions.md            active exceptions, owner, expiry date
  09-tool-versions.md           every tool, version, digest, run time
  raw/                          SARIF/JSON from each tool
```

Design notes:
- **Normalize severities** with the Security Hub scale AWS uses in its reference pipeline (0 informational, 1–39 low, 40–69 medium, 70–89 high, 90–100 critical). [READ] → [AWS DevOps blog](https://aws.amazon.com/blogs/devops/building-end-to-end-aws-devsecops-ci-cd-pipeline-with-open-source-sca-sast-and-dast-tools/)
- **Dedupe** by (file, line range, normalized rule class). More tools means more noise; without dedupe developers stop reading.
- Every finding gets **"how to fix"** text (Plaid does this).
- Show **"fixed since last run"** by comparing with the previous run's JSON (needs the nightly run to store its results as an artifact).
- **Redact secrets** in the report. The artifact is downloadable by anyone with repo read access.
- Artifact retention: set `retention-days` explicitly; reports are temporary, which matches what you asked for.

## 5. Modes: warn first, then block (Plaid rollout)
Each scanner has `mode: warn | block` in one config file. New scanners start in `warn`, are tuned for a few weeks, then promoted. [Plaid: soft-fail first](https://plaid.com/blog/security-as-a-platform/)

## 6. Gate policy (default proposal)
Block the merge when any of these is true:
1. A verified secret is found.
2. A Critical or High finding without an unexpired, reviewed suppression.
3. A dependency with a known vulnerability **and** a fixed version available, where the vulnerability is in CISA KEV or has a published exploit [⚠️ UNVERIFIED: decide your own EPSS/KEV rule].
4. A workflow file change that fails zizmor high-severity rules.
5. A required scanner did not run or crashed (**fail closed**; a skipped scan must not read as a pass).

Everything else is reported but not blocking. See file 11 for the wording of "ready for production".

## 7. Make it a reusable workflow (Plaid's platform idea)
Put the pipeline in one central repo as a **reusable workflow**; each project calls it in a few lines. GitHub's SHA-pinning enforcement covers actions, but reusable workflows can still be referenced by tag, so pin them by SHA yourself. [SNIPPET] → [Eclipse Foundation note](https://blogs.eclipse.org/post/mika%C3%ABl-barbero/stop-trusting-mutable-references-how-eclipse-foundation-projects-should-harden)

## Caveats
- The skeleton is incomplete and has not been executed.
- Terraform plan JSON needs a plan step; plan may need provider downloads and sometimes credentials. Decide whether to scan HCL directly (weaker) or plan with a read-only, tightly scoped identity in a separate trusted job. [⚠️ UNVERIFIED trade-offs for your setup]
