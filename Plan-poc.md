# PR Security Pipeline — Single-Repository POC Plan

**Document status:** POC implementation plan — single public repository only  
**Version:** 3.4  
**Date:** 2 December 2026  
**POC progress:** about 85% completed (see "POC progress" below)  
**Current scope:** One public repository `devilzzz-lab/aivar-sec-pipeline` (https://github.com/devilzzz-lab/aivar-sec-pipeline) in the user’s personal GitHub account  
**Current operating model:** Pipeline code, workflows, configuration and fixtures all live in the same repository  
**Execution target selected:** GitHub-hosted runners only (no self-hosted or AWS-hosted runners)  
**Report delivery selected:** Full downloadable artifact  
**Scanner coverage selected:** Maximum planned coverage for the single-repository POC  
**Explicitly out of scope for this document:** Organization rollout, a separate central security repository, reusable workflows consumed by other repositories, organization templates and multi-repository onboarding. See `Plan-org.md` for the separate future-state design.

---

## POC progress: about 85% completed (as of 2026-12-03)

Progress is counted per line item of the phases in section 20: done = 1, partly done = 0.5, not started = 0.

| Phase | Items | Done | Progress |
|---|---|---|---|
| Phase 0: prepare the repository | 6 | 5.5 | 92% |
| Phase 1: core pipeline | 8 | 8 | 100% |
| Phase 2: IaC and container security | 6 | 5 | 83% |
| Phase 3: application security | 5 | 4.5 | 90% |
| Phase 4: intelligence and risk analysis | 9 | 8.5 | 94% |
| Phase 5: enforcement and acceptance | 8 | 4 | 50% |
| **Total** | **42** | **35.5** | **about 85%** |

The build work (phases 0 to 4) is about 94% done. Most of the remaining work is validation and acceptance (phase 5).

### Done

- Public repository, Actions hardening (GitHub-owned actions only, SHA pinning required, read-only token), CODEOWNERS, `protect-main` ruleset with `security-gate` required.
- Content-based stack detection for Terraform, CloudFormation, CDK output, Kubernetes, Docker, Python, React/JavaScript, Go and GitHub Actions.
- Pinned tool installation with SHA-256 checks, Sigstore verification for Trivy and Opengrep, hash-locked Python and npm tools, KICS by image digest.
- Scan stage with no network, proven on every run by `egress-selftest` (gate rule G04).
- Scanners: zizmor, gitleaks, OSV-Scanner, Grype, Syft (SBOM), Trivy, Opengrep, Checkov, KICS, TFLint, cfn-lint, cfn-guard, Kubescape, Conftest, Bandit, pip-audit, Pysa (Lambda and Flask models), ESLint security, npm audit, govulncheck, gosec, staticcheck.
- Normalization and deduplication, CVE/GHSA aliases, fixed versions, KEV and EPSS from Grype, Go reachability from govulncheck.
- Baseline comparison (new, existing, resolved), attack-path rules AP-01 to AP-10, policy rules G01 to G15, AWS Well-Architected mapping.
- One artifact `security-report` with `Report/report.md` and JSON.
- Trusted scripts and policy loaded from the PR base commit; PR-controlled suppressions ignored or reported (G15).
- 18 test cases with a runner that opens one branch and PR per case. All insecure cases fail the gate as expected.
- Nightly full scan (cron) and push-to-main scan.
- Branch model: `development-code` working branch, fork workflow for contributors (issue #40).

### Pending: these tasks must be completed to finish the POC

Validation and acceptance (phase 5):

1. Re-run the secure cases 02, 04, 07 and 16 after the fixture fixes and confirm each one gives PASS or WARN.
2. Test a real fork PR from a second account: the workflow waits for approval, gets no secrets, and the scan and report work.
3. Approve the first baseline in `config/baseline.json` (owner, approver, target date per entry). It is empty today.
4. Test the suppression flow: one valid approved entry in `config/suppressions.json` is honoured, and an expired or self-approved entry blocks the gate (G07).
5. Add a scanner-failure fixture: a required scanner crashes or times out, the gate blocks (G02), and the report is still produced.
6. Add a stale-database test: an old Grype database blocks the gate (G06).
7. Check KEV and EPSS enrichment against a dependency with known KEV and EPSS values.
8. Add the malicious-input fixtures from section 19.3 that are not covered yet: filenames with shell metacharacters, Markdown and HTML injection in scanner output, malformed JSON and SARIF, very large scanner output, archive path traversal, symlink escape, and an npm lifecycle script that must not run.
9. Validate the artifact for a public repository: no real secrets, redaction works, retention period is set and recorded.
10. Write the threat model for untrusted PRs as one short section (today it is spread across sections 4.5 and 17).
11. Assign operational owners (section 18) and set up basic metrics and alerting: scanner failure rate, run duration, stale databases, gate overrides.
12. Write the POC results summary: test results table, known limitations, and the list of changes needed before organization adoption.

Development still to do:

13. Helm: render charts with `helm template` (pinned, no network) and scan the output.
14. Kustomize: run `kustomize build` on overlays and scan the output.
15. Reachability for Python and JavaScript dependencies (only Go today).
16. Betterleaks adoption check (section 7.2); keep gitleaks until it passes.
17. Sigstore or signature verification for more tools (only Trivy and Opengrep today).
18. Nightly run: baseline candidate generation and trend data (section 5.4).
19. Group IaC findings per resource in the report so duplicates from Checkov, Trivy, KICS and Conftest are shorter.
20. Reduce noise from low-confidence Opengrep audit rules on the repository's own `scripts/`.

Accepted limitations (not counted as pending):

- CDK synthesis is never run on untrusted code; only committed `cdk.out` templates are scanned.
- A PR that edits `.github/workflows/pr-security.yml` changes what runs for that PR (25.1). The full fix needs organization required workflows (`Plan-org.md`).

---

## 1. Executive summary

Build and validate a complete PR security pipeline inside one public GitHub repository in the user’s personal GitHub account. This is a proof of concept (POC), not the company-wide deployment.

For this POC, the repository under test contains its own workflow files, scanner orchestration, tool versions, policies, normalization engine, vulnerability intelligence, attack-path analysis, report generation and gate logic. The workflow scans pull requests and scheduled changes in this same repository. Do not create a separate central security repository or configure other repositories as consumers during this stage.

After the POC passes its acceptance criteria, use the separate `Plan-org.md` as the starting point for organization-level productization. That future design must not complicate or expand the current POC implementation.

The POC pipeline will:

1. Detect the technologies and affected components in a repository.
2. Run the applicable IaC, SAST, SCA, secrets, container and workflow-security checks.
3. Produce machine-readable normalized findings and a detailed Markdown security report.
4. Enrich dependency findings with affected-version ranges, fixed versions, CISA KEV, EPSS and reachability evidence where available.
5. Identify security regressions and combinations of weaknesses that form plausible attack paths.
6. Compare findings with an approved baseline.
7. Enforce configurable, risk-based PR policies through one authoritative required status check.
8. Run full-repository scheduled scans to discover newly disclosed vulnerabilities in unchanged code.
9. Protect the scanning infrastructure and POC workflow from untrusted PR content and supply-chain compromise.
10. Provide a consistent security control across repositories while keeping the complete implementation in this one repository for the duration of the POC.

**Important:** A clean scan means that the configured tools did not identify a known issue. It is not proof that the application is secure. The platform is a security control and decision-support system, not a guarantee of exploitability or safety.

---

## 2. Goals and non-goals

### 2.1 Goals

- Free and open-source scanning tools wherever practical; no paid security SaaS or AI dependency.
- Version-controlled and reviewable security policy stored in the POC repository.
- Support Terraform, CloudFormation, CDK output, Kubernetes, Helm, Kustomize, Dockerfiles, Python, JavaScript/TypeScript/React and Go.
- Detect stack types using repository content and manifests, not file extensions alone.
- PR-focused incremental analysis plus scheduled full-repository analysis.
- Detailed findings with file, line, rule, evidence, severity, remediation and source.
- Dependency intelligence including CVE/GHSA, affected ranges, fixed versions, KEV and EPSS.
- Baseline comparison, suppression governance and regression detection.
- One required gate that accurately represents all required scanner jobs.
- Secure execution of untrusted PRs on GitHub-hosted runners.
- Reproducible tool installation, integrity verification and version inventory.
- Prove that the pipeline works end to end in one public repository; multi-repository adoption is out of scope for this POC.

### 2.2 Non-goals

The pipeline does not:

- Prove that source code is free from vulnerabilities.
- Replace human code review, threat modelling, architecture review or penetration testing.
- Deploy infrastructure or application code.
- Run Terraform apply, CloudFormation deploy or production changes.
- Require AWS production credentials for static scanning.
- Execute untrusted PR build scripts, package lifecycle scripts, Terraform provisioners or application code merely to scan files.
- Use AI to invent findings, rank vulnerabilities or write security decisions.
- Depend on a paid SaaS platform.
- Treat a scanner's severity score as the complete business risk.

---

## 3. Current POC architecture — one public repository only

### 3.1 Scope boundary (read this first)

The current task is to build and test the security pipeline in **one public repository only**, under the user's personal GitHub account. The same repository contains both the application/security test fixtures and the pipeline implementation. The pipeline runs against pull requests and scheduled scans in this repository.

For this POC:

- Do not create a separate `security-pipeline` repository.
- Do not create a central reusable workflow for other repositories to call.
- Do not create or configure an organization `.github` workflow-template repository.
- Do not onboard application repositories or design multi-repository rollout mechanics as implementation tasks.
- Keep the workflow, scanner scripts, policies, tool locks, tests and reports within this one repository.
- Use local workflow references and local scripts. No cross-repository workflow SHA pinning is needed for the POC.
- Keep all POC source code and fixtures synthetic; never commit company-confidential source, credentials or production configuration to the repository.

### 3.2 Suggested single-repository layout

```text
security-pipeline-poc/
├── .github/
│   └── workflows/
│       ├── pr-security.yml
│       └── nightly-security.yml
├── config/
│   ├── default.yml
│   ├── stack-detection.yml
│   ├── policies/
│   ├── suppressions/
│   └── attack-paths/
├── tools/
│   ├── tools.lock
│   ├── python-requirements.lock
│   └── checksums/
├── schemas/
│   ├── finding.schema.json
│   ├── report.schema.json
│   └── config.schema.json
├── scripts/
│   ├── detect_stacks.py
│   ├── normalize_findings.py
│   ├── enrich_vulnerabilities.py
│   ├── compare_baseline.py
│   ├── analyze_attack_paths.py
│   ├── evaluate_policy.py
│   └── build_report.py
├── policies/
│   ├── terraform/
│   ├── cloudformation/
│   ├── kubernetes/
│   ├── docker/
│   └── common/
├── fixtures/
│   ├── intentionally-vulnerable/
│   └── secure/
├── tests/
│   ├── malicious-pr/
│   ├── scanner-output/
│   └── policy-tests/
├── docs/
│   ├── architecture.md
│   ├── operations.md
│   └── tool-upgrade-process.md
├── CODEOWNERS
├── README.md
└── LICENSE
```

The layout is a guide; create only the directories needed by the implementation, but keep the POC self-contained in this repository.

### 3.3 POC workflow shape

Use a normal workflow in this repository, for example `.github/workflows/pr-security.yml`, which calls local scripts and local configuration. A separate nightly workflow may run full-repository scans. The PR workflow should detect changed stacks, run applicable scanners, normalize findings, enrich vulnerability data, compare against the baseline, analyze attack paths, build the report and execute one final required gate.

Do not introduce `workflow_call` or a consumer/caller workflow pattern for this POC. The organization-level design may use reusable workflows later, after the POC is accepted.

### 3.4 Future organization-level direction — not part of this POC

Only after the single-repository POC passes its acceptance criteria should the company decide how to productize it. The likely future design is a company-owned security repository containing reusable workflows, scanner orchestration, policies and release controls, optionally accompanied by starter workflow templates in the organization's `.github` repository.

At that future stage, distinguish clearly between:

- **Workflow templates:** starter files copied into repositories; they do not automatically receive later updates.
- **Reusable workflows:** centrally maintained workflows called by application repositories; consumer references should be pinned to a full commit SHA.

The future organization stage will require separate decisions about repository visibility, reusable-workflow access, permissions, CODEOWNERS, release management, branch rulesets and onboarding. None of those cross-repository mechanisms is required to build or validate the current one-repository POC.

## 4. Execution architecture: GitHub-hosted runners

**Decision (v3.3):** The POC uses **GitHub-hosted runners only**. No self-hosted runners, no AWS-hosted runners, no EC2 runner controller. The earlier AWS ephemeral-runner design is removed from the POC scope.

Why this is acceptable for the POC: GitHub-hosted runners execute each job in a fresh, isolated virtual machine, so there is no persistent runner state to compromise. GitHub's own guidance says self-hosted runners should almost never be used with public repositories and need extra care on private ones (source: GitHub secure-use reference, "Hardening for self-hosted runners").

### 4.1 Runner rules

- Every job uses `runs-on:` with a GitHub-hosted label. Pin an explicit image label (for example `ubuntu-24.04`) instead of `ubuntu-latest`, so image changes are deliberate. Confirm the label is current before use.
- Never register a self-hosted runner for this repository. Where the repository settings allow it, disable repository-level self-hosted runners.
- Every job starts from a clean VM. Do not rely on state from a previous job; pass data between jobs only through artifacts.
- Do not share caches between untrusted PR jobs and trusted branch jobs. No caching in the security workflow at first.
- Set `timeout-minutes` on every job and use `concurrency` to cancel superseded PR runs.
- Each scanner family runs in its own job so one compromised or crashed tool cannot read another tool's workspace or outputs.
- GitHub-hosted runner images publish an SBOM; record the image version used in the report's tool inventory.

### 4.2 What GitHub-hosted runners do not give us (accepted limits)

- No built-in outbound firewall. The runner can reach the internet.
- No runner-level lifecycle or egress logs under our control.
- The runner VM is still a place where scanner code runs with the workspace contents, so a compromised scanner can read the checked-out repository.

The repository is public, so its source is not confidential, but a compromised scanner could still tamper with results or abuse the job token. Scanners get only a read-only token and no secrets. The controls in 4.3 reduce this; they do not remove it. This residual risk is accepted for the POC and must be recorded in the POC results summary.

### 4.3 Network and scanner isolation on GitHub-hosted runners

- Do not give scan jobs any secrets. `GITHUB_TOKEN` is `contents: read` only.
- Check out with `persist-credentials: false`.
- Split every scanner job into two stages:
  1. **Bootstrap (network on):** download the pinned tool and its vulnerability database; verify checksum and signature.
  2. **Scan (network off):** run the scanner with no network wherever the tool supports offline operation, for example in a container started with `--network none`, or in a separate network namespace. Do not mount the Docker socket, home directory or unrelated paths into the scanner container. Do not run it privileged.
- Scan stage runs as a non-root user where the tool supports it.
- Uploading artifacts happens in a separate step or job that does not run scanner code.
- Record which network destinations the bootstrap stage contacted.
- Test with a deliberately malicious fixture that tries outbound DNS, HTTP and direct-IP connections from the scan stage, and keep the evidence.
- `docker run --network none` isolates that container only. It does not make the runner VM offline. The checkout, bootstrap and upload steps still have network access.
- Harden-Runner is not used (project decision). If later testing shows the residual risk is not acceptable, revisit this decision explicitly rather than adding it silently.

Which tools can run fully offline (Trivy, KICS, Checkov, Grype, OSV-Scanner offline mode, Pysa, govulncheck) must be verified per tool during implementation. A tool that cannot run offline is recorded as a limitation and compensated by having no secrets in its job.

### 4.4 Artifact upload

No cloud credentials exist in the POC, so the report is delivered only as a GitHub Actions artifact.

- Upload from a dedicated step using an action pinned by full SHA.
- Set `retention-days` explicitly (7 days as the initial test setting).
- Never place scanner credentials or secret values in the report artifact.
- The repository is public: any signed-in GitHub user can download the artifact. Treat every report as public.

### 4.5 Public PR safety

- Use `pull_request` for untrusted PR analysis.
- Never use `pull_request_target` to check out, build, test or execute untrusted PR content.
- Do not use `workflow_run` as a shortcut to execute downloaded PR artifacts with privileged credentials.
- Do not execute PR-controlled scripts or package lifecycle hooks.
- Require approval controls for first-time contributors and manage compute-abuse risk.
- Treat all PR files, filenames, YAML, JSON, SARIF, archives and scanner outputs as untrusted data.
- The POC workflow must not trust configuration from a PR to grant permissions, disable required scanners, weaken gate policy or add secrets.
- Validate repository configuration against a strict schema and centrally enforced limits.

---

## 5. Pipeline workflow

### 5.1 Trigger model

Run on:

- `pull_request` for PR security checks.
- `push` to protected branches for trusted post-merge verification.
- Scheduled nightly full scans.
- `workflow_dispatch` for authorized manual full scans.

Do not use `pull_request_target` for untrusted source analysis.

### 5.2 Job architecture

```text
PR / protected branch / nightly schedule
                 |
                 v
          validate-inputs
                 |
                 v
             detect
                 |
       +---------+----------+----------------+
       |         |          |                |
       v         v          v                v
   workflow   secrets    dependency       stack scans
   security   scanning   scanning         by detection
       |         |          |                |
       +---------+----------+----------------+
                           |
                           v
                   collect raw outputs
                           |
                           v
                 validate scanner outputs
                           |
                           v
                 normalize findings JSON
                           |
                           v
                vulnerability enrichment
                           |
                           v
                 baseline comparison
                           |
                           v
                 attack-path analysis
                           |
                           v
                   policy evaluation
                           |
                           v
                    report builder
                           |
                  +--------+--------+
                  |                 |
                  v                 v
             upload artifact    PR summary
                  |                 |
                  +--------+--------+
                           |
                           v
                     required gate
```

### 5.3 One required status check

Only the final `security-gate` job should be configured as the required security status check.

The gate must:

- Verify the detection job completed successfully.
- Verify every required scanner for every detected stack ran.
- Verify scanner output exists and passes schema validation.
- Verify tool integrity checks passed.
- Verify report generation completed.
- Verify policy evaluation completed.
- Fail if a required job was skipped unexpectedly, cancelled, timed out or failed.
- Fail if the report cannot be generated.
- Fail if required vulnerability intelligence is stale beyond the configured threshold.
- Fail if an integrity verification fails.
- Apply the configured finding policy.
- Treat optional tools separately from required tools.

A skipped stack job is acceptable only when the detector has explicitly established that the stack is absent. A skipped job must never silently count as a successful scan when its stack was detected.

### 5.4 PR and nightly modes

**PR mode**
- Detect changed files and affected components.
- Scan changed stacks and dependencies affected by the change.
- Run repository-wide checks where required, such as workflow security and secrets history policy.
- Compare results against the approved baseline.
- Report new findings, resolved findings and changed risk.
- Enforce the PR gate.

**Nightly mode**
- Scan the complete repository.
- Refresh vulnerability databases.
- Identify vulnerabilities newly disclosed after the last PR.
- Re-evaluate existing dependencies against current KEV and EPSS data.
- Detect findings that became exploitable or gained a fix.
- Rebuild the baseline candidate and historical trend data.
- Never silently rewrite the approved baseline.

---

## 6. Stack detection

Detection must use content, manifests and repository structure, not only file extensions.

### 6.1 Supported stacks

| Stack | Detection signals | Required scanners |
|---|---|---|
| Terraform | `.tf`, `.tf.json`, module structure | Checkov, Trivy config, KICS, TFLint, Conftest where applicable |
| CloudFormation | Template structure, `AWSTemplateFormatVersion`, resource types, SAM metadata | cfn-lint, cfn-guard, Checkov, Trivy config, KICS |
| CDK | `cdk.json`, supported CDK project manifests | CDK synth in a controlled non-executing environment where feasible; scan synthesized CloudFormation with CFN scanners |
| Kubernetes | Kubernetes API objects and resource kinds | Kubescape, Checkov, Trivy config, KICS, Conftest |
| Helm | `Chart.yaml`, templates and values | Helm template rendering with safe values; Kubernetes scanners on rendered output |
| Kustomize | `kustomization.yaml` and overlays | Safe build/rendering and Kubernetes scanners |
| Docker | `Dockerfile*`, container build manifests | Checkov and Trivy config; image scanning only when an image is safely built |
| Python | `.py`, `pyproject.toml`, requirements and lockfiles | Bandit, Pysa, pip-audit, OSV-Scanner |
| JavaScript / TypeScript / React | `package.json`, lockfiles, `.js`, `.jsx`, `.ts`, `.tsx` | eslint-plugin-security, npm audit, OSV-Scanner |
| Go | `go.mod`, `go.sum`, `.go` | govulncheck, gosec, staticcheck, OSV-Scanner |

### 6.2 Detection requirements

- Detect nested projects and monorepos.
- Detect renamed and deleted files.
- Map changed files to their owning project/module.
- Detect root and nested lockfiles.
- Identify Terraform modules referenced by changed root modules where possible.
- Detect Helm and Kustomize overlays.
- Do not execute untrusted configuration or build commands to identify a stack.
- Emit a machine-readable detection manifest.
- Record why each stack was selected.
- Make detection failures visible and fail closed when the detector cannot safely determine the required scan set.

---

## 7. Tool inventory and responsibilities

All tools must be pinned, integrity-checked and reviewed before production use. No tool may be installed using `latest`.

### 7.1 Pipeline and workflow security

| Tool/control | Responsibility | Decision |
|---|---|---|
| zizmor | GitHub Actions workflow security analysis | Required |
| OpenSSF Scorecard | Repository security-practice assessment | Run against the POC repository; use the result as a baseline for later organization adoption |
| GitHub workflow dependency lockfile | Pin action dependencies, including nested actions | Required where supported |
| Full SHA pinning | Pin third-party action dependencies and any dependency not covered by the lockfile; reusable-workflow pinning is future organization-stage work | Required |
| CODEOWNERS | Require designated review for workflow, policy and tool changes | Required |
| Branch rulesets | Enforce reviews, checks and protected branches | Required |
| Dependabot | Update action and dependency references through PRs | Required |
| GitHub Actions permissions | Default read-only, explicit per-job permissions | Required |

Do not assume an Actions lockfile pins reusable workflow calls. The POC does not call external reusable workflows; if the future organization design introduces them, pin each reference to a full commit SHA independently.

### 7.2 Secrets detection

| Tool/control | Responsibility | Decision |
|---|---|---|
| Betterleaks | Secret detection in repository content and history | Preferred, subject to release-integrity and maintenance verification |
| GitHub secret scanning | Platform-native secret detection, free on public repositories | Enabled (done) |
| GitHub push protection | Prevent supported provider secrets from being pushed | Enabled (done) |
| Secret redaction | Remove secret values from logs, reports and artifacts | Mandatory |

Betterleaks must pass a formal adoption check before becoming a required blocking dependency:

- Confirm the canonical repository and maintainers.
- Confirm current maintenance and release activity.
- Verify release artifacts and signatures/checksums.
- Review license and installation method.
- Test supported file types, history scanning, false positives and output formats.
- Confirm that it does not transmit detected secrets to external services.

If it does not pass, use a reviewed and pinned Gitleaks release as the interim secret scanner. Do not leave secret scanning disabled while evaluating the replacement.

Do not enable secret verification that sends found credentials to provider APIs.

### 7.3 Software composition analysis (SCA)

| Tool | Responsibility | Decision |
|---|---|---|
| OSV-Scanner | Ecosystem vulnerability matching and affected-version analysis | Required |
| Grype | Independent vulnerability database and package/image scanning | Required |
| Trivy vulnerability mode | Filesystem and image vulnerability scanning where applicable | Required |
| pip-audit | Python package vulnerability cross-check | Required for Python |
| npm audit | npm dependency vulnerability cross-check | Required for JavaScript/TypeScript |
| govulncheck | Go vulnerability analysis with call-graph reachability | Required for Go |
| Syft | Generate CycloneDX and SPDX SBOMs | Required |
| GitHub dependency review | Identify vulnerable dependency changes in PRs where supported | Required |

Do not count multiple scanners reporting the same CVE as multiple vulnerabilities. Preserve each tool's evidence and database provenance while normalizing the underlying issue.

### 7.4 SAST and language-specific analysis

| Stack | Tool | Responsibility |
|---|---|---|
| Python | Bandit | Python security-oriented static checks |
| Python | Pysa | Interprocedural taint analysis using configured source/sink models |
| JavaScript / TypeScript / React | eslint-plugin-security + eslint-plugin-react (security rules only: no-danger, jsx-no-script-url, jsx-no-target-blank) | Security-focused ESLint rules, run with a trusted config, never the repository's own config |
| All (Python, JS/TS/React, Go, Terraform, Dockerfile) | **Opengrep** | Open-source fork of Semgrep CE 1.100.0 with cross-function and cross-file (intra-file mode) taint tracking. No account, no data upload, cosign-signed binaries. Rules: archived `opengrep/opengrep-rules` pinned to its final commit, plus our own taint rules in `policies/opengrep/` |
| Go | gosec | Go security analysis |
| Go | staticcheck | Correctness and suspicious-code checks |
| Go | govulncheck | Vulnerable Go dependency and call-path analysis |

Semgrep (the product and its AppSec Platform) is excluded. **Opengrep** is used instead (decision v3.4): it is an independent LGPL-2.1 fork that needs no account and gives the taint analysis that Semgrep CE lacks. The rule pack is licensed LGPL-2.1 with the Commons Clause (no reselling; internal use is fine) and is frozen, so our own rules carry new coverage. CodeQL is excluded. SonarQube/SonarCloud are excluded.

Pysa must be configured and tested against the actual frameworks used by the repository. Do not make Pyrefly a mandatory prerequisite without validating compatibility with the selected Pysa/Pyre version. Pysa requires appropriate source/sink models for meaningful framework-specific taint coverage.

`eslint-plugin-security` is a useful rule set, not a substitute for a complete interprocedural JavaScript/TypeScript taint engine; Opengrep taint rules partly fill that gap. Report the coverage limitation clearly.

Pysa implementation notes (validated): pyre-check 0.10.0 runs Pysa on Pyrefly; Pyrefly must be configured for Python 3.12 / linux, and the code root must be on its search path. Bundled models that reference libraries not installed in the scanner (Django, YAML, ...) are pruned automatically so the standard-library sinks verify; our own models (`policies/pysa/models`) mark AWS Lambda `event` parameters and Flask `request` attributes (through a trusted type stub) as user-controlled.

### 7.5 Infrastructure as Code

**Terraform**

- Checkov: broad built-in and custom IaC security policies.
- Trivy config: IaC misconfiguration checks.
- KICS: independent IaC query-based checks.
- TFLint: Terraform-specific correctness, provider and module checks.
- Conftest/OPA: POC-specific policy enforcement, designed so policies can later be promoted to organization-wide use.

Scan Terraform HCL directly. Do not require `terraform plan` for the baseline static scan. Do not run `terraform init` against untrusted code unless the module download and provider execution risks have been explicitly addressed.

**CloudFormation**

- cfn-lint: template structure and resource-property validation.
- cfn-guard: policy-as-code checks for CloudFormation.
- Checkov, Trivy config and KICS: additional misconfiguration coverage.
- Conftest/OPA: custom POC policies where useful.

Use AWS Guard Rules Registry rule sets after reviewing the rules, license and applicability.

Do not claim cfn-guard directly supports raw Terraform HCL. Use it for CloudFormation. Terraform remains covered by the Terraform tools above.

**CDK**

- Synthesize templates only in a controlled process that does not execute untrusted arbitrary code with credentials.
- Scan synthesized CloudFormation with cfn-lint, cfn-guard, Checkov, Trivy and KICS.
- If safe synthesis cannot be guaranteed, scan committed synthesized templates or report the synthesis limitation explicitly.

**Kubernetes / Helm / Kustomize**

- Kubescape: Kubernetes security posture and framework mapping.
- Checkov: Kubernetes and Helm misconfiguration checks.
- Trivy config: Kubernetes and configuration scanning.
- KICS: additional manifest queries.
- Conftest/OPA: custom admission-style policy checks against rendered manifests.

Kyverno CLI and kube-linter are excluded from the initial approved toolset to avoid additional overlapping engines. They can only be introduced through the tool-adoption process if a coverage gap is demonstrated.

**Dockerfiles**

- Checkov and Trivy config provide the initial Dockerfile/IaC checks.
- Image vulnerability scanning is performed only for images built through an approved, isolated build process.
- Do not build untrusted Dockerfiles with secrets or privileged access.

Hadolint is excluded from the required security scanner set to keep the initial toolchain focused. Dockerfile quality linting may be added only if the engineering team wants it as a separate non-security check.

### 7.6 Explicitly excluded tools

| Tool | Reason |
|---|---|
| SonarQube / SonarCloud | Explicitly excluded by project decision |
| Semgrep | Explicitly excluded by project decision; replaced by Opengrep (independent open-source fork, no account) |
| CodeQL | Explicitly excluded by project decision |
| Snyk | Paid/account-dependent service; not aligned with free-only requirement |
| Checkmarx One | Paid platform; not required for this open-source toolchain |
| Wiz Code | Paid platform |
| Prisma Cloud | Paid platform; open-source Checkov is used |
| Aqua platform | Paid platform; open-source Trivy is used |
| Harden-Runner | Not selected; network restrictions are handled by the bootstrap/scan split in section 4.3 |
| TruffleHog OSS | Not selected because secret verification can contact external provider APIs; no need to duplicate secret scanning initially |
| Kyverno CLI | Excluded initially to reduce overlapping Kubernetes policy engines |
| kube-linter | Excluded initially to reduce overlapping Kubernetes linting |
| Hadolint | Excluded from the required security scanner set |
| cfn-nag | Excluded initially because CloudFormation policy coverage is provided by cfn-guard, Checkov, Trivy and KICS |
| tfsec | Not used separately; Terraform misconfiguration coverage is provided by Trivy |
| Terrascan | Not selected; maintenance status must be re-evaluated before any future adoption |
| OWASP ZAP | Not part of PR static scanning because it requires a running target; no staging DAST target is defined in this plan |
| Prowler | Not part of source PR scanning; it evaluates live AWS account posture and would require separate cloud-account permissions |
| Terraform plan scanner | Not required for the selected HCL-first design |

---

## 8. Tool installation, integrity and upgrades

### 8.1 Central tool lockfile

Maintain a reviewed `tools.lock` with:

- Tool name.
- Exact version.
- Platform and architecture.
- Download source.
- SHA-256 digest.
- Signature verification method and signer identity, where supported.
- License.
- Last review date.
- Security advisory review date.
- Approved status.
- Reason for version selection.

Never install tools using:

- `latest`.
- Mutable Docker tags.
- Unpinned Git branches.
- Unverified release scripts.
- Unhashed Python dependencies.
- Unreviewed third-party installer actions.

### 8.2 Installation rules

| Distribution | Required control |
|---|---|
| Release binary | Exact version, SHA-256 verification, signature verification where published |
| Container image | Immutable digest pin, signature verification where supported |
| Python package | Isolated venv, pinned transitive dependencies, hash-checked installation |
| Go tool | Exact module version, Go checksum database and reviewed module origin |
| Ruby gem | Exact version and dependency lock |
| GitHub Action | Full commit SHA and workflow dependency lockfile where supported |
| Reusable workflow | Full 40-character commit SHA |

A checksum downloaded from the same compromised distribution channel is not independent proof of integrity. Verify against a separately trusted source or signed release metadata.

### 8.3 Upgrade policy

- Tool updates arrive through automated dependency PRs or controlled update PRs.
- New versions run against the complete malicious/benign fixture suite.
- Verify signatures and checksums before accepting a version.
- Review upstream advisories, release notes, license and maintenance status.
- Apply a normal 3–7 day observation period for non-urgent updates.
- Apply emergency updates immediately when a critical tool compromise or vulnerability requires it.
- Record the exact approved version and digest in `tools.lock`.
- Do not automatically promote a candidate version to production.

### 8.4 Trivy and KICS incident controls

The pipeline must never use the compromised Trivy or KICS GitHub Actions identified in the documented incidents.

For Trivy:

- Do not use `aquasecurity/trivy-action` or `aquasecurity/setup-trivy` as unreviewed dependencies.
- Install a verified release binary or approved digest-pinned image.
- Verify the exact version and release integrity immediately before adoption.
- The historical incident advisory identifies Trivy v0.69.3 as unaffected and v0.69.4 as compromised. This is historical incident information, not a recommendation to freeze permanently on an old release. Select the currently approved release only after fresh advisory and signature review.

For KICS:

- Do not use the affected Checkmarx GitHub Actions as unreviewed dependencies.
- Use a verified release binary or digest-pinned image. Implementation: KICS v2.2.1 publishes no Linux binary, so the image `checkmarx/kics@sha256:49ccc54b…` is pinned by index digest (not in the Checkmarx list of malicious April 2026 digests) and runs with `--network none --read-only --cap-drop ALL`.
- Verify the exact release artifact, provenance and integrity before adoption.
- Do not assume an immutable-release label alone proves that a downloaded binary is trustworthy.

Maintain incident indicators from authoritative advisories as detection content, but treat indicators as updateable intelligence rather than permanent hard-coded truth.

---

## 9. Finding normalization and data model

Markdown is a presentation format, not the source of truth.

Every scanner result must be transformed into a validated normalized JSON finding before policy evaluation and report generation.

### 9.1 Normalized finding fields

Each finding should include, where applicable:

```json
{
  "finding_id": "stable-deterministic-id",
  "source_tool": "scanner-name",
  "source_tool_version": "exact-version",
  "rule_id": "tool-rule-id",
  "category": "SCA",
  "title": "Example vulnerability",
  "description": "What was detected",
  "severity": "HIGH",
  "confidence": "MEDIUM",
  "repository": "owner/repository",
  "commit_sha": "commit",
  "pull_request": 123,
  "file": "path/to/file",
  "line_start": 10,
  "line_end": 12,
  "package": "package-name",
  "ecosystem": "npm",
  "installed_version": "1.2.3",
  "affected_range": "version range",
  "fixed_version": "1.2.4",
  "cve": "CVE-YYYY-NNNN",
  "ghsa": "GHSA-xxxx-xxxx-xxxx",
  "kev": false,
  "epss": null,
  "reachability": "UNKNOWN",
  "internet_exposed": "UNKNOWN",
  "evidence": [],
  "remediation": "Upgrade to a fixed version",
  "first_seen": "timestamp",
  "last_seen": "timestamp",
  "baseline_state": "NEW",
  "suppression": null,
  "references": []
}
```

The schema must permit absent fields. Never invent reachability, exploitability, exposure or fixed-version evidence.

### 9.2 Deduplication

Deduplicate using a stable key based on:

- Vulnerability identifier where available.
- Package URL (PURL) or normalized package identity.
- Installed version.
- Affected range.
- File and location.
- Rule class and evidence.

For IaC and code findings, use rule identity, resource or code location and normalized evidence. Preserve all source-tool references.

Show a combined result such as “reported by Checkov and Trivy” without counting it as two separate security issues.

Do not merge findings merely because their titles look similar.

### 9.3 Evidence and confidence

- Preserve original raw scanner output.
- Validate all JSON/SARIF against expected schemas.
- Escape untrusted text before Markdown rendering.
- Redact secrets before writing artifacts.
- Keep tool/database provenance.
- Distinguish confirmed, probable and unknown evidence.
- Never convert “unknown reachability” into “unreachable.”
- Never claim that an attack path is exploitable unless the evidence supports that conclusion.

---

## 10. Vulnerability intelligence engine

This engine correlates scanner findings with public vulnerability and exploitation data.

### 10.1 Sources

| Source | Use |
|---|---|
| OSV.dev | Package ecosystem affected ranges, vulnerability records and fixed versions |
| Grype vulnerability DB | Independent vulnerability matching and enrichment |
| CISA Known Exploited Vulnerabilities (KEV) | Known exploitation in the wild |
| FIRST EPSS | Estimated probability of exploitation activity |
| Go Vulnerability Database | Go-specific vulnerability information |
| GitHub Advisory Database | GHSA identifiers and advisory references where available |
| Vendor advisories | Additional package-specific fixes and mitigation guidance |

### 10.2 Enrichment fields

For each dependency finding, report:

- Package name and ecosystem.
- Direct or transitive dependency.
- Installed version.
- Affected version range.
- Fixed version, if known.
- CVE and GHSA identifiers.
- Advisory publication and modification dates, where available.
- KEV membership.
- EPSS score and score date.
- Vulnerability database update timestamp.
- Runtime or development dependency classification, if available.
- Reachability evidence and analysis tool.
- Whether reachability is confirmed, not detected or unknown.
- Recommended remediation.

### 10.3 Intelligence freshness

- Record the last successful database refresh for every intelligence source.
- Set a maximum acceptable freshness window in central configuration.
- Mark stale intelligence clearly in the report.
- Fail the gate if a required source is older than the configured hard threshold.
- Distinguish source outage from “no vulnerabilities found.”
- Cache only verified database snapshots.
- Do not let a PR modify the trusted database source or freshness threshold.

EPSS is a probability estimate for exploitation activity, not a probability that a particular application will be compromised. KEV membership indicates known exploitation, not proof that the vulnerable code path is reachable in this repository.

---

## 11. Attack-path analysis

Implement a deterministic, rule-based attack-path engine. No AI is used.

The engine combines findings from different categories and reports the evidence chain.

### 11.1 Initial attack-path rules

1. Publicly exposed security group combined with a sensitive service or weak authentication control.
2. Public storage resource combined with missing encryption or access controls.
3. Privileged Kubernetes container combined with root execution and dangerous hostPath access.
4. Internet-exposed workload combined with a dependency listed in CISA KEV.
5. High/Critical dependency vulnerability combined with confirmed vulnerable-function reachability.
6. Hardcoded secret combined with evidence of logging, response or unsafe disclosure.
7. User-controlled input reaching SQL execution or shell execution sinks.
8. Container running as root with dangerous capabilities and writable host mounts.
9. Missing network restrictions combined with an exposed workload and sensitive internal service access.
10. Missing encryption/logging controls on a resource holding sensitive data.
11. Workflow with untrusted PR content and excessive token permissions or exposed secrets.
12. Unpinned or unverified pipeline dependency combined with privileged workflow execution.

### 11.2 Attack-path output

Every path must include:

- Path identifier.
- Short human-readable title.
- Starting condition.
- Intermediate findings.
- Ending impact or sink.
- Evidence references.
- Confidence.
- Missing evidence.
- Remediation.
- Whether the path is confirmed, plausible or incomplete.

Use language such as:

- “Confirmed evidence of a dangerous input-to-sink flow.”
- “Potential attack path; reachability is not established.”
- “Exposure could not be determined from repository files.”

Do not label the entire application “easily attackable: yes/no” without explaining the scope and evidence. Prefer a repository-level risk summary with explicit confidence and limitations.

---

## 12. Security baseline and regression detection

A baseline is required to introduce scanning into existing repositories without treating all historical findings as newly introduced PR regressions.

### 12.1 Baseline contents

Store approved baseline data as version-controlled, machine-readable JSON with:

- Stable finding identifier.
- First-seen commit.
- Finding category and severity.
- Owner or responsible team, where assigned.
- Remediation target date.
- Baseline approval metadata.
- Exception or suppression reference, if any.

### 12.2 PR comparison states

| State | Meaning |
|---|---|
| NEW | Finding introduced by this PR |
| EXISTING | Finding already present in the approved baseline |
| RESOLVED | Previously known finding no longer detected |
| CHANGED | Severity, evidence, affected version or risk changed |
| SUPPRESSED | Valid approved exception applies |
| EXPIRED | Exception has expired |
| UNKNOWN | Comparison cannot be performed reliably |

### 12.3 Baseline governance

- Baseline creation requires an explicit review.
- Baseline changes require security-owner approval.
- PRs must not be able to add their own findings to the trusted baseline automatically.
- Every baseline item must have an owner or remediation plan.
- Baseline entries must be reviewed periodically.
- Critical and actively exploited findings must not be indefinitely grandfathered.
- The report must show the total existing backlog as well as new findings.

---

## 13. Policy engine and PR gate

The gate must be risk-based, deterministic and configurable through version-controlled POC policy files.

### 13.1 Initial blocking policy

Block a PR when:

1. A confirmed secret is detected.
2. A new Critical finding is detected, subject to approved policy exceptions.
3. A new High finding meets the organization's configured blocking conditions.
4. A vulnerable dependency has an available fix and meets the defined severity/exploitation policy.
5. A dependency is listed in CISA KEV and is present in an affected version, subject to the organization's emergency policy.
6. A high-severity workflow security issue is detected.
7. A required scanner fails, crashes, times out or produces invalid output.
8. Tool checksum, signature or provenance verification fails.
9. Required vulnerability intelligence is stale beyond the hard threshold.
10. Report generation, normalization or policy evaluation fails.
11. A suppression is expired, malformed or not approved.
12. A required detected stack did not complete its required scans.

### 13.2 Warning policy

Warn, but do not automatically block, for:

- Medium and Low findings unless a policy says otherwise.
- Findings that are already in the approved baseline and have an active remediation plan.
- Unknown reachability where no separate blocking condition applies.
- Findings without a known fix, unless the severity, exposure or exploitation status requires escalation.
- Optional scanner failures, clearly identified as optional and non-gating.

### 13.3 Fail-closed versus risk-based

Fail closed for pipeline integrity and required-control failures.

Use risk-based policy for vulnerability findings. A scanner crash is not the same thing as a Medium vulnerability; both must be visible, but their gate semantics are different.

### 13.4 Policy configuration

Use a version-controlled policy file in this repository with:

- Per-tool required/optional status.
- Per-tool warn/block mode.
- Severity thresholds.
- KEV and EPSS policy.
- Baseline behaviour.
- Intelligence freshness thresholds.
- Suppression requirements.
- Stack-specific mandatory scanners.
- Maximum scan time and resource limits.

For this POC, policy changes are reviewed in the same repository. Do not add consumer-repository configuration or organization-wide policy enforcement yet.

---

## 14. Suppression and exception governance

Suppressions must never be a silent ignore list.

Every suppression requires:

- Finding identifier or narrowly scoped rule.
- Repository and affected path/resource.
- Business justification.
- Risk acceptance statement.
- Named owner.
- Approver.
- Creation date.
- Expiry date.
- Compensating control, where applicable.
- Link to a ticket or review record.

Rules:

- No wildcard suppression of entire scanner categories.
- No permanent suppressions.
- Expired suppressions fail the gate or return to normal policy evaluation.
- Suppressions for Critical/KEV findings require explicit security-owner approval.
- Suppression files are protected by CODEOWNERS.
- Every report includes active, expired and newly added suppressions.
- A PR author cannot approve their own exception.

---

## 15. Security report and artifacts

Generate a full report artifact for every completed scan.

### 15.1 Artifact structure (decision v3.4: one artifact, one report)

The workflow publishes exactly **one** artifact, `security-report`. Intermediate per-scanner artifacts are merged into it and deleted (`actions/upload-artifact/merge` with `delete-merged`).

```text
security-report.zip
└── Report/
    ├── report.md                 the single, detailed human report (all findings, all sections)
    ├── findings.json             every normalized finding + tool status, detection, intelligence metadata
    ├── verdict.json              gate result, every rule outcome, blocking reasons, warnings
    ├── attack-paths.json         attack-path rule results with evidence finding IDs
    ├── baseline-comparison.json  new / existing / resolved counts
    ├── tool-status.json          per-scanner execution record (version, network mode, exit code, duration, command)
    └── raw/<tool>/               original scanner output (JSON/SARIF), status.json, stderr; SBOMs in raw/syft/
```

`report.md` sections: executive summary ("can this be merged?", "can this code be attacked?"), gate checklist (G01–G14), attack paths, findings overview, detailed findings (code snippet, taint trace, CWE, fix, references, links to the exact line), dependency table with upgrade commands, AWS Well-Architected mapping, what was scanned, scanner execution log, pipeline integrity evidence, intelligence freshness, SBOM summary, baseline/suppressions, limitations, glossary, file index.

Only tools that actually ran appear with results; tools that were not required are listed as skipped with the reason. Never create misleading empty reports that imply a scan ran when it did not.

### 15.2 Summary report

The summary must show:

- Repository, branch, PR and commit.
- Local workflow revision and policy version.
- Scan start/end time.
- Detected stacks and scan coverage.
- Tools executed, skipped and failed.
- Overall gate result and exact reasons.
- Counts by severity and category.
- New, existing, resolved and suppressed findings.
- KEV and EPSS highlights.
- Fix availability.
- Attack-path summary and confidence.
- Intelligence database freshness.
- Tool integrity verification status.
- Known limitations.

### 15.3 Finding detail

Every finding should provide:

- Title and severity.
- Tool and rule.
- File and line/resource.
- Evidence and explanation.
- Why it matters.
- Affected package/resource.
- CVE/GHSA and advisory links where applicable.
- Fixed version or remediation.
- Reachability and confidence.
- Whether the finding is new or pre-existing.
- Suppression status and expiry, if applicable.

### 15.4 Artifact and public repository privacy

GitHub workflow artifacts are downloadable by users who have repository read access. This repository is public, so every report is public. Secret values are redacted at the source (gitleaks `--redact`), and report code snippets hide any line that looks like a credential.

For the public POC repository:

- Use synthetic vulnerable fixtures only.
- Never scan company source code or real credentials.
- Never include real secrets in test files.
- Reports and logs are public. Never scan company code here.
- Use short retention for test artifacts.

For any future company repositories (outside this POC):

- Confirm repository visibility and artifact-access requirements.
- Do not put sensitive vulnerability details in public artifacts.
- For private repositories, confirm read-access and outside-collaborator implications.
- Redact secrets and sensitive values from every artifact.
- Set artifact retention to the shortest period that meets operational needs; use 7 days as the initial test setting, subject to repository policy and platform limits.
- Do not rely on artifact retention as an access-control mechanism.

### 15.5 PR summary

The workflow may publish a concise PR summary containing:

- PASS / FAIL / WARN.
- Counts of new findings.
- Top blocking reasons.
- Link to the workflow run and artifact.
- Scanner failures or coverage gaps.

The full report remains the artifact. Do not dump secrets, full exploit details or large scanner outputs into PR comments.

---

## 16. AWS best-practice mapping

Use AWS guidance as a policy reference for AWS infrastructure definitions, not as a claim that every generic code finding maps directly to an AWS control.

### 16.1 AWS Well-Architected

Use relevant AWS Well-Architected guidance to define and review controls:

- Secure operation and threat modelling.
- Automated standard security controls.
- Data-at-rest protection.
- Automated testing through the development and release lifecycle.
- Security monitoring and continuous improvement.

### 16.2 AWS security checks

For Terraform and CloudFormation, include policies for:

- S3 public access and encryption.
- EBS, RDS and other storage encryption.
- Security group ingress and egress.
- IAM wildcard permissions and privilege escalation.
- CloudTrail and logging.
- KMS key configuration.
- Publicly exposed databases.
- Secrets Manager usage instead of hardcoded secrets.
- TLS and secure transport.
- VPC and network segmentation.
- Backup and recovery controls where represented in IaC.

Map findings to AWS Well-Architected Security Pillars, AWS Config rule identifiers or conformance-pack controls only when the mapping is accurate and documented.

### 16.3 AWS source references

- AWS Well-Architected Framework — Security Pillar: https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html
- AWS Well-Architected DevOps Guidance: https://docs.aws.amazon.com/wellarchitected/latest/devops-guidance/devops-guidance.html
- AWS SEC01 — Securely operate your workload: https://docs.aws.amazon.com/wellarchitected/latest/framework/sec01.html
- AWS SEC11-BP03 — Automate testing throughout the development and release lifecycle: https://docs.aws.amazon.com/wellarchitected/latest/framework/sec11-bp03.html
- AWS Prescriptive Guidance — CI/CD best practices: https://docs.aws.amazon.com/prescriptive-guidance/latest/strategy-cicd-litmus/cicd-best-practices.html
- AWS Prescriptive Guidance — Terraform validation pipeline: https://docs.aws.amazon.com/prescriptive-guidance/latest/patterns/create-a-ci-cd-pipeline-to-validate-aws-terraform-configurations-by-using-aws-codepipeline.html
- AWS CloudFormation Guard: https://github.com/aws-cloudformation/cloudformation-guard
- AWS Guard Rules Registry: https://github.com/aws-cloudformation/aws-guard-rules-registry

---

## 17. GitHub Actions and CI/CD security controls

Apply the following controls to the POC workflow and all jobs it invokes.

### 17.1 Workflow permissions

- Set workflow-level `permissions: contents: read`.
- Grant additional permissions only to the specific job that requires them.
- Do not use `write-all`.
- Do not provide `pull-requests: write` to scanner jobs.
- Do not allow Actions to create or approve PRs unless a separately reviewed use case requires it.
- Avoid PATs; use the minimum-scoped `GITHUB_TOKEN` where possible.
- Never expose secrets to untrusted PR jobs.

### 17.2 Action and workflow dependencies

- Pin actions to full commit SHAs.
- Use workflow dependency lockfiles where supported.
- Pin reusable workflows to full commit SHAs independently.
- Review the upstream repository and commit before approving a SHA.
- Use an allow-list for permitted actions and reusable workflows.
- Review nested action dependencies.
- Keep actions updated through reviewed PRs.

### 17.3 Checkout and untrusted input

- Use `persist-credentials: false` when checking out code for untrusted analysis.
- Never interpolate untrusted PR titles, branch names, filenames or commit messages directly into shell commands.
- Pass untrusted values through environment variables and validate them.
- Quote shell arguments and use safe process invocation.
- Avoid executing scripts from the PR.
- Treat archives and scanner output as hostile input.
- Validate all file paths against the workspace root.
- Prevent path traversal and symlink escape when extracting artifacts.

### 17.4 Workflow governance

- Protect `.github/workflows/`, central policy files, tool locks and report scripts with CODEOWNERS.
- Require review from designated owners.
- Require the security gate on protected branches.
- Disable direct pushes to protected branches.
- Require review and resolve conversations before merge.
- Disable administrator bypass where company policy permits.
- Require approval for first-time or outside contributors according to the repository's risk policy.
- Monitor changes to Actions settings and workflow permissions.

### 17.5 OWASP Top 10 CI/CD mapping

| OWASP risk | Pipeline control |
|---|---|
| CICD-SEC-1 Insufficient flow control | Branch protection, required gate, CODEOWNERS, review requirements |
| CICD-SEC-2 Inadequate identity and access management | Least-privilege tokens, no PATs, no cloud credentials |
| CICD-SEC-3 Dependency chain abuse | SHA pins, lockfiles, hashes, signatures, Dependabot, tool review |
| CICD-SEC-4 Poisoned pipeline execution | `pull_request`, no untrusted script execution, zizmor, protected POC workflow |
| CICD-SEC-5 Insufficient pipeline-based access controls | Job-level permissions, isolated jobs, no secrets in scanners |
| CICD-SEC-6 Insufficient credential hygiene | No cloud credentials in PR jobs, secret scanning, redaction |
| CICD-SEC-7 Insecure system configuration | GitHub-hosted ephemeral VMs, no self-hosted runners, network-off scan stage, no shared workspace |
| CICD-SEC-8 Ungoverned third-party services | Approved tool inventory, pinned versions, license and provenance review |
| CICD-SEC-9 Improper artifact integrity validation | Checksums, signatures, digest pinning, validated scanner outputs |
| CICD-SEC-10 Insufficient logging and visibility | Run logs, tool inventory, scan metadata, alerts and reports |

---

## 18. Monitoring, metrics and operational ownership

The POC pipeline must be treated as security-sensitive code, even though it runs in only one repository.

Track:

- Percentage of eligible PRs in this POC repository receiving a completed security result.
- Percentage of PRs receiving a completed security result.
- Scanner success/failure rate.
- Scanner duration by tool and stack.
- Average PR security feedback time.
- Number of new Critical/High findings.
- Number of resolved findings.
- Mean time to remediate by severity.
- Number of expired suppressions.
- Number of stale vulnerability databases.
- Tool versions and time since last review.
- Unexpected network egress attempts.
- Gate bypasses and administrative overrides.
- False-positive rate and accepted exceptions.

Assign ownership for:

- POC workflow maintenance.
- Tool upgrades and integrity verification.
- Security policy changes.
- Vulnerability triage.
- Suppression approval.
- Incident response.

A production organization-wide pipeline will need a named operational owner; that governance decision is outside this single-repository POC.

---

## 19. Testing strategy

Do not validate the platform only by seeing a green workflow.

Use controlled fixtures inside this same POC repository.

### 19.1 Positive security fixtures

Include deliberately insecure examples for:

- Terraform public S3 bucket and unrestricted security group.
- Terraform unencrypted storage and overly broad IAM.
- CloudFormation insecure storage and IAM configuration.
- Kubernetes privileged container, root execution and hostPath.
- Dockerfile risky configuration.
- Python hardcoded secret and unsafe function usage.
- Python taint source-to-sink examples for configured frameworks.
- React/JavaScript insecure patterns.
- Go command injection or unsafe input handling.
- Vulnerable dependency versions with known fixed versions.
- GitHub Actions unsafe expression and permission patterns.
- Secret-like test strings that are synthetic and cannot authenticate.

### 19.2 Negative fixtures

Include secure examples to measure false positives:

- Encrypted storage.
- Restricted security groups.
- Least-privilege IAM.
- Non-root Kubernetes workloads.
- Secure container configuration.
- Safe Python and Go examples.
- Valid suppressions.
- Correctly fixed dependencies.

### 19.3 Malicious pipeline fixtures

Test that the system safely handles:

- PR filenames containing shell metacharacters.
- Malicious Markdown and HTML in scanner output.
- Malformed JSON and SARIF.
- Very large scanner output.
- Archive path traversal.
- Symlink escape attempts.
- Scanner timeout and crash.
- A scanner fixture attempting DNS, HTTP and direct-IP egress.
- A PR attempting to modify the POC policy or weaken the gate.
- A malicious package lifecycle script that must not execute.
- A Dockerfile that attempts privileged access.
- A malicious workflow file.

### 19.4 Required test outcomes

- Expected insecure fixtures are detected.
- Secure fixtures do not produce unacceptable false positives.
- Findings normalize consistently.
- Duplicate findings merge correctly while preserving evidence.
- KEV and EPSS enrichment works with known test data.
- Stale database conditions are visible and gated correctly.
- Baseline states are correct.
- Expired suppressions fail policy.
- Required scanner failures fail the gate.
- Optional scanner failures are reported accurately.
- Report generation succeeds even when a scanner fails.
- Artifact contents are redacted and safe to render.
- Untrusted PR code cannot access secrets or production AWS resources.
- Network egress tests demonstrate the configured restrictions.
- Scan stage has no network; the egress test fixture fails to connect.

---

## 20. POC implementation and validation sequence

The phases below are all part of the single-repository POC. They define implementation order and validation checkpoints; they do not defer the agreed target capabilities to a later company rollout.

### Phase 0 — Prepare the one-repository POC

- Create one public repository in the personal GitHub account (done: `devilzzz-lab/aivar-sec-pipeline`).
- Add the local workflow, scripts, configuration, policy, lockfile and test-fixture structure.
- Enable secret scanning, push protection, Dependabot alerts/security updates and private vulnerability reporting (done).
- Configure Actions permissions, branch protection/ruleset and CODEOWNERS.
- Finalize the threat model for untrusted pull requests.
- Configure GitHub-hosted runner settings: no self-hosted runners, read-only default token, pinned runner image label.

**Exit criteria:** The single public repository is configured safely; no scanner job receives secrets or cloud credentials.

### Phase 1 — Core pipeline in the same repository

- Implement content-based stack detection.
- Implement pinned tool installation and integrity verification.
- Implement secret scanning.
- Implement OSV-Scanner, Grype and Syft.
- Collect raw results and validate output schemas.
- Normalize findings into the common finding format.
- Implement baseline comparison and report generation.
- Implement one authoritative required security gate.

**Exit criteria:** Pull requests in this repository produce a complete report and correct gate result for positive, negative and scanner-failure fixtures.

### Phase 2 — IaC and container security

- Terraform: Checkov, Trivy config, KICS and TFLint.
- CloudFormation: cfn-lint, cfn-guard, Checkov, Trivy config and KICS.
- CDK: controlled synthesis and CloudFormation scanning.
- Kubernetes/Helm/Kustomize: Kubescape, Checkov, Trivy config, KICS and Conftest.
- Dockerfile configuration scanning.
- SBOM generation for supported artifacts.

**Exit criteria:** Every supported IaC fixture in this repository is detected as expected; unsafe synthesis/build execution is prevented.

### Phase 3 — Application security

- Python: Bandit, Pysa and pip-audit.
- JavaScript/TypeScript/React: eslint-plugin-security and npm audit.
- Go: govulncheck, gosec and staticcheck.
- OSV cross-check for supported ecosystems.
- Framework-specific Pysa source/sink models.

**Exit criteria:** Positive and negative application fixtures in this repository produce expected results; framework coverage limitations are documented.

### Phase 4 — Intelligence and risk analysis

- CVE/GHSA normalization.
- Affected-range and fixed-version enrichment.
- CISA KEV integration.
- EPSS integration.
- Reachability evidence handling.
- Attack-path rules.
- Risk evaluation.
- New/resolved/changed finding classification.
- AWS best-practice mapping.

**Exit criteria:** Enrichment provenance, freshness, confidence and unknown states are correctly represented in POC reports.

### Phase 5 — Complete POC enforcement and acceptance

- Tune false positives using documented suppressions with owner, reason and expiry.
- Approve the baseline and remediation ownership for the test repository.
- Promote selected policies from warn to block.
- Configure nightly full-repository scans.
- Configure metrics and security alerting appropriate to the POC.
- Validate report access, redaction and artifact retention for a public repository.
- Test fork PRs, malicious scanner behaviour and scan-stage network restrictions.
- Run the full acceptance suite and document known limitations.

**Exit criteria:** All mandatory POC acceptance criteria pass in this one public repository. Produce a POC results summary and a list of changes needed before organization adoption.

### Future stage — Organization-level productization (not current POC work; see `Plan-org.md`)

This stage begins only after explicit POC acceptance. It is not required to complete the current task.

- Decide whether to move the pipeline into a company-owned central security repository.
- Convert the tested local workflow into a reusable workflow if multi-repository consumption is approved.
- Decide whether an organization `.github` workflow template is needed for repository onboarding.
- Configure private/public workflow access and organization permissions.
- Pin reusable workflow references to full commit SHAs.
- Pilot with one company repository, then expand through reviewed onboarding PRs.

**Exit criteria:** Separately approved organization design, access model, ownership and rollout plan. Do not treat these items as POC deliverables.

## 21. Definition of done and target quality score

The design target is a **10/10 security-pipeline architecture**, but a numeric score cannot be honestly awarded before implementation and independent validation.

The pipeline may be declared production-ready only when all mandatory criteria below pass.

| Quality area | Acceptance criteria |
|---|---|
| POC scope | All pipeline components run from one public repository; no external consumer repositories are required |
| Detection | All supported stacks detected from content and manifests |
| Coverage | Required scanners run for every detected stack |
| Integrity | Tool versions, checksums/signatures and action SHAs verified |
| Isolation | Untrusted PR jobs run on GitHub-hosted runners with no secrets or cloud credentials and no shared state |
| Network | Scanner egress restrictions tested and evidenced |
| SCA | Affected ranges, fixed versions, KEV and EPSS correctly enriched |
| SAST | Language-specific fixtures detected with documented coverage limits |
| IaC | Terraform, CFN, Kubernetes and Docker fixtures tested |
| Secrets | Synthetic secrets detected and redacted from all outputs |
| Normalization | Stable schema and deduplication preserve source evidence |
| Baseline | New, existing, resolved and changed findings classified correctly |
| Attack paths | Rule outputs show evidence and confidence without unsupported claims |
| Gate | Required scan failures and policy violations block merge |
| Suppressions | Owner, reason, approval and expiry enforced |
| Reporting | Markdown, JSON, SBOM and raw outputs produced as applicable |
| Artifact safety | Artifacts contain no real secrets; access limited to repository readers |
| Operations | Tool upgrades, alerts and ownership documented |
| Governance | CODEOWNERS, branch protection and required checks enforced |
| Testing | Positive, negative, malicious-input and egress tests pass |
| Maintainability | POC workflow, scanner versions, policies and scripts are version-controlled and reviewed in this repository |

A failed mandatory criterion means the platform is not production-ready, regardless of the number of scanners installed.

---

## 22. Risks and limitations

1. Multiple scanners can produce duplicate or contradictory findings. Normalization and evidence preservation are mandatory.
2. Scanner parsers process attacker-controlled input and may contain vulnerabilities.
3. GitHub-hosted runners have no egress firewall. A compromised scanner could send repository contents out during stages that have network access. The bootstrap/scan split reduces but does not remove this.
4. Running scanners without a network depends on each tool supporting offline operation. Verify per tool.
5. Vulnerability databases can be delayed, unavailable or inconsistent.
6. Reachability analysis is language- and framework-dependent. Unknown must remain unknown.
7. EPSS and KEV provide useful intelligence but do not prove application exploitability.
8. Artifacts and logs are visible to everyone with read access to the repository. Keep fixtures synthetic and secrets out of reports.
9. Open-source tools can change maintainers, licenses, release processes and security posture.
10. Free tooling does not mean unlimited GitHub Actions minutes, storage, bandwidth or retention capacity.
11. The POC workflow and policy files are security-sensitive. Changes that weaken scanning or gate behaviour require careful review.
12. A baseline can hide risk if it is not governed and periodically reviewed.

---

## 23. Best-practice references

### GitHub Actions

- Secure use reference: https://docs.github.com/en/actions/reference/security/secure-use
- Reusing workflow configurations: https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations
- Reuse workflows: https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows
- Share workflows with an organization: https://docs.github.com/en/actions/how-tos/reuse-automations/share-with-your-organization
- Create organization workflow templates: https://docs.github.com/en/actions/how-tos/reuse-automations/create-workflow-templates
- Workflow dependency lockfiles: https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles
- Securely using `pull_request_target`: https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
- Downloading workflow artifacts: https://docs.github.com/en/actions/how-tos/manage-workflow-runs/downloading-workflow-artifacts

### AWS

- AWS Well-Architected DevOps Guidance: https://docs.aws.amazon.com/wellarchitected/latest/devops-guidance/devops-guidance.html
- AWS Well-Architected Security Pillar: https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html
- AWS SEC01: https://docs.aws.amazon.com/wellarchitected/latest/framework/sec01.html
- AWS SEC11-BP03 — Automated testing: https://docs.aws.amazon.com/wellarchitected/latest/framework/sec11-bp03.html
- AWS Prescriptive Guidance — CI/CD best practices: https://docs.aws.amazon.com/prescriptive-guidance/latest/strategy-cicd-litmus/cicd-best-practices.html
- AWS CloudFormation Guard: https://github.com/aws-cloudformation/cloudformation-guard
- AWS Guard Rules Registry: https://github.com/aws-cloudformation/aws-guard-rules-registry

### CI/CD security and supply chain

- OWASP Top 10 CI/CD Security Risks: https://owasp.org/www-project-top-10-ci-cd-security-risks/
- OWASP CI/CD Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html
- OpenSSF Scorecard: https://scorecard.dev/
- SLSA specification: https://slsa.dev/spec/v1.0/levels
- Go vulnerability management: https://go.dev/doc/security/vuln/
- Trivy security advisory GHSA-69fq-xp46-6x23: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23
- Checkmarx security updates: https://checkmarx.com/blog/ongoing-security-updates/
- Docker supply-chain incident analysis: https://www.docker.com/blog/trivy-kics-and-the-shape-of-supply-chain-attacks-so-far-in-2026/

---

## 24. Immediate POC execution checklist

- [x] Create exactly one public `aivar-sec-pipeline` repository in the personal GitHub account (`devilzzz-lab`).
- [x] Keep the repository free of company-confidential source code, real credentials and production configuration.
- [x] Keep the workflow, scripts, policies, tool locks, tests and documentation inside this same repository.
- [x] Do not create a separate central security repository or organization workflow template for this POC.
- [x] Use GitHub-hosted runners only; configure and verify the bootstrap/scan network split.
- [x] Define the normalized finding schema and POC configuration schema.
- [x] Implement tool locking, verification and update review.
- [ ] Verify Betterleaks before making it a required scanner; retain a verified secret-scanning fallback (gitleaks is the fallback today).
- [x] Implement stack detection and the single required gate.
- [x] Implement the detailed report and artifact workflow.
- [x] Add vulnerable and secure fixtures for every supported stack.
- [ ] Test malicious PR inputs, scanner failures and network egress restrictions (egress done; malicious inputs and scanner failures partly done, see 25.3).
- [x] Implement vulnerability enrichment, baseline, attack-path and policy engines.
- [ ] Run nightly full scans and validate artifact access and redaction (nightly runs; validation not recorded yet).
- [ ] Complete and record all POC acceptance tests.
- [ ] Prepare a separate recommendation for organization-level productization only after the POC is accepted.

---

## 25. Implementation status (v3.4)

| Area | Status |
|---|---|
| Repository | `devilzzz-lab/aivar-sec-pipeline`, public. Secret scanning, push protection, Dependabot alerts and private vulnerability reporting enabled. Dependabot security updates are turned off on purpose, because the test fixtures contain vulnerable dependencies by design |
| Actions settings | Only GitHub-owned actions allowed, full-SHA pinning required, default token read-only, Actions cannot approve PRs, approval required for outside contributors |
| Branch ruleset `protect-main` | No deletion, no force push, linear history, PR required, conversations resolved, `security-gate` required, no bypass actors. Auto-merge is off; only the owner merges |
| Branch model | `development-code` is the working branch (ruleset `protect-development-code`: no deletion, no force push, updates by admin only). Contributors work in a fork and open PRs into `development-code`. The security scan runs only on PRs into `main` |
| Workflow | `.github/workflows/pr-security.yml`: detect, egress self-test, 20 scanner jobs (conditional per detected stack), report, `security-gate` |
| Trusted code path | Scripts, policy, rules, baseline, suppressions and tool lock are checked out from the PR **base** commit; the PR commit is only read as data |
| Tool lock | `tools/tools.lock.json` (binaries by GitHub-computed SHA-256, KICS by image digest, Trivy and Opengrep also Sigstore-verified), `tools/python/*.lock` (pip `--require-hashes`), `tools/js/package-lock.json` (npm ci `--ignore-scripts`), Go tools by exact module version |
| Network | Scan stage runs inside a network namespace with no interfaces (`scripts/run_offline.sh`); proven each run by `egress-selftest`. KICS uses Docker `--network none`. pip-audit and npm audit are the only online scans |
| Report | One artifact, `Report/report.md` + JSON (section 15.1) |
| PR-controlled suppressions | Scanners ignore PR-supplied config and inline suppressions where supported (gitleaks trusted `--config` + `--ignore-gitleaks-allow`, osv-scanner trusted `--config`, zizmor `--no-config`, bandit `--ignore-nosec`, gosec `-nosec`, opengrep `--disable-nosem`, eslint `--no-inline-config`). `suppression-audit` lists every remaining marker (checkov:skip, kics-scan ignore, trivy:ignore, CloudFormation Metadata, ...) as a GOVERNANCE finding (gate rule G15, warn) |
| Test cases | `tests/cases/` (18 cases: Terraform, CloudFormation, CDK, Kubernetes, Docker, Python, React, Go, secrets, workflow injection, pipeline tamper, suppression bypass, clean change, multi-stack). `python3 tests/run_test_cases.py --all` creates one branch and one PR per case each time it runs; `--wait` checks each result against the expectation; `--cleanup` closes them |

### 25.1 Known gap: a PR can edit the workflow file itself

On `pull_request`, GitHub runs the workflow definition from the PR's merge commit. Scripts and policy are protected (loaded from the base commit), but a PR that rewrites `.github/workflows/pr-security.yml` changes what runs for that PR. Controls in the POC: CODEOWNERS on `.github/`, required review, zizmor on every change. The complete fix is an organization ruleset with **required workflows** (runs the workflow from a pinned ref the PR cannot change); that is part of `Plan-org.md`.

### 25.2 Not yet implemented

- Helm rendering (`helm template`) and Kustomize builds: reported as coverage gaps (warn).
- CDK synthesis: never run on untrusted code; only committed `cdk.out` templates are scanned.
- Betterleaks adoption check; gitleaks is the interim scanner.
- Signature verification for tools other than Trivy and Opengrep (SHA-256 pinning only).
- Nightly baseline-candidate generation and trend metrics.

### 25.3 POC progress

See "POC progress: about 85% completed" at the top of this document.

---

**Final POC principle:** Build, run and validate the complete security pipeline in one public personal GitHub repository. Keep all pipeline components local to that repository, run scanners on GitHub-hosted runners with a network-off scan stage, produce normalized evidence and a downloadable report, and enforce one authoritative PR gate. Organization-wide centralization, reusable workflows, templates and multi-repository onboarding are future work—not part of this POC.
