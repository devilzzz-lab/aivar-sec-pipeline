# 07. Tool Matrix: Every Candidate by Layer, Trust Notes, Three Stack Options

**Read this first:** no tool here is certified "has no issues". The Trivy/KICS incident (file 06) shows any tool can be hit. So each row has a **trust note** and the pipeline (file 09) assumes tools can fail.

Labels: **[READ]** seen in a fetched/search page this session; **[SNIPPET]** excerpt only; **[DESIGN]** my recommendation; **[⚠️ UNVERIFIED]** from my general knowledge, not checked this session. Check the repo link and latest release before you adopt anything.

---

## 1. IaC scanning

| Tool | Covers | Trust / status notes | Link |
|---|---|---|---|
| **cfn-lint** | CloudFormation syntax + property validity | AWS-owned. Does the checks cfn-guard does not (Guard docs say it does not validate syntax/allowed values). [READ via file 04] [⚠️ UNVERIFIED current release] | [aws-cloudformation/cfn-lint](https://github.com/aws-cloudformation/cfn-lint) |
| **cfn-guard** | Policy DSL for CFN templates, change sets, Terraform plan JSON, K8s configs | AWS-owned; you write rules; no native HCL. [SNIPPET] | [docs](https://docs.aws.amazon.com/cfn-guard/latest/ug/what-is-guard.html), [repo](https://github.com/aws-cloudformation/cloudformation-guard) |
| **cdk-nag** | CDK constructs + CFN templates; packs: AWS Solutions, HIPAA, NIST 800-53 r4/r5, PCI DSS 3.2.1 | AWS Labs; recommended in AWS guidance. [SNIPPET] | [cdklabs/cdk-nag](https://github.com/cdklabs/cdk-nag) |
| **cfn-nag** | CFN security patterns (150+ rules per a 2021 AWS post) | Stelligent; named in AWS guidance. Maintenance level [⚠️ UNVERIFIED]. | [stelligent/cfn_nag](https://github.com/stelligent/cfn_nag) |
| **OPA / Conftest** | Any JSON/YAML/HCL-derived input (e.g. `terraform show -json`) with your own Rego | You own the rules. Heavy build effort. [⚠️ UNVERIFIED current status] | [open-policy-agent/conftest](https://github.com/open-policy-agent/conftest) |
| **TFLint** | Terraform errors, deprecated syntax, best practice | Named in AWS guidance; may miss provider-specific issues. [SNIPPET] | [terraform-linters/tflint](https://github.com/terraform-linters/tflint) |
| **Checkov** | Terraform, CFN, K8s, Helm, etc. | Named by AWS (Japanese edition + DPA templates). **No 2026 compromise found in my search**; older CVE-2021-3035 (parser code execution, fixed). See file 06. [SNIPPET] | [bridgecrewio/checkov](https://github.com/bridgecrewio/checkov) |
| **KICS** | Many IaC formats | **Compromised March and April 2026** (file 06). Avoid unless pinned by verified digest and reviewed. | [Checkmarx/kics](https://github.com/Checkmarx/kics) |
| **Trivy (config mode)** | IaC + images + deps | **Compromised March 2026** (file 06). Avoid or pin to a verified safe release. | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) |
| tfsec | Terraform | Folded into Trivy per earlier research; do not build on it. [SNIPPET from earlier turn] | – |
| Terrascan | IaC | Archived Nov 2025 per earlier research; do not build on it. [SNIPPET from earlier turn] | – |

## 2. Kubernetes

| Tool | Notes | Link |
|---|---|---|
| **Kubescape** | Frameworks (NSA, CIS, MITRE ATT&CK mapping). Useful for the attack report. [⚠️ UNVERIFIED current version/license] | [kubescape/kubescape](https://github.com/kubescape/kubescape) |
| **kube-linter** | Policy checks on manifests/Helm. [⚠️ UNVERIFIED] | [stackrox/kube-linter](https://github.com/stackrox/kube-linter) |
| **Kyverno CLI** | Test policies against manifests; same engine you could later run as admission control | [kyverno/kyverno](https://github.com/kyverno/kyverno) |

## 3. Code (SAST)

| Tool | Notes | Link |
|---|---|---|
| **Semgrep OSS** | Pattern rules, easy custom rules (Lyft and Plaid both value this, file 05). Community rules free; reachability SCA is paid per Semgrep's own README. [SNIPPET] | [semgrep/semgrep](https://github.com/semgrep/semgrep) |
| **CodeQL** | Dataflow queries; Microsoft lists it among SDL tools (file 03). Free for public repos; private repos need GitHub Advanced Security [⚠️ UNVERIFIED current licensing]. | [github/codeql](https://github.com/github/codeql) |
| **Bandit** | Python-specific checks [⚠️ UNVERIFIED] | [PyCQA/bandit](https://github.com/PyCQA/bandit) |
| **eslint-plugin-security** | JS/React lint rules [⚠️ UNVERIFIED] | [eslint-community/eslint-plugin-security](https://github.com/eslint-community/eslint-plugin-security) |
| **Pysa (Pyre)** | Python taint analysis from Meta (file 02); setup effort for your frameworks | [facebook/pyre-check](https://github.com/facebook/pyre-check/) |

## 4. Dependencies (SCA) and SBOM

| Tool | Notes | Link |
|---|---|---|
| **OSV-Scanner v2** | Google's officially supported front-end to OSV; languages include Python, JS, Go, Java etc.; container scanning; offline mode; call analysis option; guided remediation (experimental, npm and Maven). [READ] | [google/osv-scanner](https://github.com/google/osv-scanner), [V2 announcement](https://blog.google/security/announcing-osv-scanner-v2-vulnerability/) |
| **Grype** | Different DB than OSV; good on images [⚠️ UNVERIFIED] | [anchore/grype](https://github.com/anchore/grype) |
| **pip-audit / npm audit** | Native ecosystem checks | [pypa/pip-audit](https://github.com/pypa/pip-audit) |
| **Syft** | SBOM (CycloneDX/SPDX) [⚠️ UNVERIFIED] | [anchore/syft](https://github.com/anchore/syft) |
| **dependency-review-action** | Flags newly added/changed vulnerable deps in the PR [SNIPPET from earlier turn] | [actions/dependency-review-action](https://github.com/actions/dependency-review-action) |

## 5. Secrets, containers, pipeline

| Tool | Notes | Link |
|---|---|---|
| **Gitleaks** | Secrets, can scan history [⚠️ UNVERIFIED] | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) |
| **TruffleHog** | Secrets with verification [⚠️ UNVERIFIED] | [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) |
| **Hadolint** | Dockerfile lint [⚠️ UNVERIFIED] | [hadolint/hadolint](https://github.com/hadolint/hadolint) |
| **zizmor** | Static analysis of GitHub Actions: template injection, credential persistence, unpinned uses, excessive permissions, dangerous triggers. Grafana and others run it at scale. [READ] | [docs.zizmor.sh](https://docs.zizmor.sh/audits/), [Grafana write-up](https://grafana.com/blog/how-to-detect-vulnerable-github-actions-at-scale-with-zizmor) |
| **poutine** | Build-pipeline scanner; flags "unpinnable" actions that SHA pinning does not make immutable. [SNIPPET] | See [Eclipse Foundation post](https://blogs.eclipse.org/post/mika%C3%ABl-barbero/stop-trusting-mutable-references-how-eclipse-foundation-projects-should-harden) |
| **pinact** | Auto-pins actions to SHAs [SNIPPET] | Same Eclipse post |
| **StepSecurity Harden-Runner** | Egress allow-list / block mode, audit mode first, global block list. **Vendor product**; the allow-list feature is documented; some features are paid [⚠️ UNVERIFIED which tier]. [READ] | [docs](https://docs.stepsecurity.io/github-actions/harden-runner) |
| **OpenSSF Scorecard** | Rates a project's own security practices [⚠️ UNVERIFIED] | [ossf/scorecard](https://github.com/ossf/scorecard) |

## 6. Provenance, runtime, DAST

| Tool | Notes | Link |
|---|---|---|
| **GitHub artifact attestations / `actions/attest-build-provenance`** | Signed provenance for your build outputs [⚠️ UNVERIFIED current action version] | [actions/attest-build-provenance](https://github.com/actions/attest-build-provenance) |
| **cosign (Sigstore)** | Sign and verify images [⚠️ UNVERIFIED] | [sigstore/cosign](https://github.com/sigstore/cosign) |
| **Prowler** | Live AWS account checks (post-deploy) [⚠️ UNVERIFIED] | [prowler-cloud/prowler](https://github.com/prowler-cloud/prowler) |
| **OWASP ZAP** | DAST on staging (used in AWS reference pipeline, file 04) | [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy) |

## 7. Paid platforms (for comparison, vendor sources)
Snyk, Wiz Code, Checkmarx One, GitHub Advanced Security (Netlify's choice, file 05), Semgrep paid tiers. They add central dashboards and reachability. You can match much of this with open source plus your own aggregation, at the cost of build time.

---

## Three stack options [DESIGN]

### Option A: "Lean v1" (fastest, all open source)
cfn-lint + cfn-guard, cdk-nag, Kubescape, Semgrep OSS + Bandit, OSV-Scanner, Gitleaks, zizmor. Add Harden-Runner in audit mode, then block mode.
- **Gaps:** no Terraform-specific scanner beyond TFLint/cfn-guard on plan JSON; no second dependency database.

### Option B: "Defense in depth, no Aqua/Checkmarx tools" (what you asked for)
Option A plus: Conftest (Rego on Terraform plan JSON), kube-linter + Kyverno CLI, CodeQL, TruffleHog, Grype, Syft, Hadolint, OpenSSF Scorecard.
- **Cost:** more noise; you must build a dedupe step (file 08). Policy library is the heavy lift.

### Option C: "Option B + Checkov as a deliberate, sandboxed extra"
Keep Option B and add Checkov, pinned by SHA/version, run in a no-secret, egress-blocked job. You gain ready-made Terraform/CFN/K8s rules that AWS itself recommends. The 2021 parser CVE is fixed, and I found no 2026 compromise, but your own distrust is a valid reason to skip it. This is a choice, not a safety proof.

**My suggestion:** start with A, grow to B over the phases in file 12, treat C as optional.

## Caveats
- Versions, licenses and maintenance status marked [⚠️ UNVERIFIED] need a check on each repo's release page before use.
- "Best" depends on your noise tolerance and team size.
