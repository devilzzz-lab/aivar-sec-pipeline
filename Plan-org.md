# PR Security Pipeline — Organization-Level Central Platform Plan

**Document status:** Future-state organization architecture and rollout plan  
**Version:** 1.0  
**Date:** 2 December 2026  
**Prerequisite:** The single-public-repository POC described in `Plan-poc.md` has passed its acceptance criteria and received explicit approval to productize  
**Target operating model:** One company-owned central security repository consumed by multiple application repositories  
**Execution target:** Ephemeral AWS-hosted runners in a dedicated security boundary, subject to company security approval  
**Report delivery:** Downloadable workflow artifacts, with retention and access controls appropriate to each repository  
**Implementation status:** Future work — do not treat this as the current POC scope

---

## 1. Executive summary

This document describes the intended organization-level evolution of the PR security pipeline after the single-repository POC is complete and accepted.

The future platform will centralize the maintained security workflow, scanner orchestration, tool versions, policy bundles, normalization logic, vulnerability enrichment, attack-path analysis, reporting and release governance in a company-owned security repository. Application repositories will consume the approved pipeline through a small caller workflow that references a centrally maintained reusable workflow.

The organization-level model is deliberately different from the POC:

- **POC:** one public personal repository contains both the code under test and its pipeline implementation.
- **Organization platform:** a company-owned central security repository owns the pipeline implementation; application repositories contain only a thin caller workflow and repository-specific configuration where required.

Do not begin this organization rollout until the POC has passed its security, functionality, runner-isolation and operational acceptance tests. The organization design must be reviewed by the relevant security, cloud/platform, GitHub administration and application owners.

The goal is consistent security coverage across repositories without copying and independently maintaining scanner workflows in every application repository.

---

## 2. Goals and non-goals

### 2.1 Goals

1. Provide a centrally maintained PR security pipeline for approved organization repositories.
2. Ensure repositories consume a known, reviewed and immutable pipeline revision.
3. Apply common security policies while allowing narrowly governed repository-specific configuration.
4. Detect stacks and run only applicable scanners.
5. Produce normalized findings, detailed reports and machine-readable artifacts.
6. Enrich dependency findings with CVE/GHSA, affected ranges, fixed versions, CISA KEV, EPSS and reachability evidence where available.
7. Identify high-risk combinations and plausible attack paths.
8. Enforce one authoritative required status check in each consuming repository.
9. Support incremental PR scans and scheduled full scans.
10. Operate isolated, ephemeral AWS-hosted runners without exposing production credentials or networks to untrusted PR code.
11. Provide centrally governed tool upgrades, policy releases, exceptions, metrics and incident response.
12. Onboard repositories through a controlled pilot and repeatable adoption process.

### 2.2 Non-goals

The platform does not:

- Replace human code review, threat modelling, architecture review or penetration testing.
- Guarantee that an application is free from vulnerabilities.
- Deploy application or infrastructure changes.
- Give scanner jobs production AWS credentials.
- Allow application repositories to silently weaken central mandatory policies.
- Treat a reusable workflow tag or mutable branch as an immutable security release.
- Automatically onboard every repository without owner review and an agreed migration window.

---

## 3. Target organization architecture

### 3.1 High-level model

```text
Company GitHub Organization
│
├── security-pipeline (central, controlled repository)
│   ├── .github/workflows/
│   │   ├── security-reusable.yml
│   │   └── scheduled-full-scan.yml
│   ├── scripts/
│   ├── scanners/
│   ├── policies/
│   ├── schemas/
│   ├── tool-locks/
│   ├── report-engine/
│   ├── tests/
│   └── release metadata
│
├── .github (optional organization workflow-template repository)
│   └── workflow-templates/
│       └── central-security-pipeline.yml
│
├── application-repo-a
│   ├── .github/workflows/security.yml  ──────┐
│   └── repository-specific config            │
│                                             │
├── application-repo-b                       │
│   ├── .github/workflows/security.yml  ──────┤
│   └── repository-specific config            │
│                                             │
└── application-repo-c                       │
    ├── .github/workflows/security.yml  ──────┤
    └── repository-specific config            │
                                              ▼
                             Central reusable workflow
                                              │
                                              ▼
                             Ephemeral isolated AWS runners
                                              │
                                              ▼
                             Scan → normalize → enrich
                                  → correlate → gate
                                  → report/artifacts
```

### 3.2 Central security repository responsibilities

The central repository is the source of truth for:

- Reusable GitHub Actions workflows.
- Scanner orchestration and stack detection.
- Approved scanner versions and checksums.
- Action and workflow dependency pinning.
- Finding and report schemas.
- Default policies and mandatory organization policies.
- Conftest/OPA policy bundles.
- Vulnerability intelligence integration.
- Attack-path correlation rules.
- Baseline and suppression schema and governance logic.
- Report generation and artifact layout.
- Unit, integration, malicious-input and regression tests.
- Release notes, compatibility information and migration guidance.

Application repositories must not fork or copy the central implementation as their normal integration method. Repository-specific configuration should be limited to documented extension points.

### 3.3 Application repository responsibilities

Each consuming repository should contain a minimal caller workflow, for example:

```yaml
name: PR Security

on:
  pull_request:
    branches: [main]
  merge_group:

permissions:
  contents: read

jobs:
  security:
    uses: COMPANY/security-pipeline/.github/workflows/security-reusable.yml@FULL_COMMIT_SHA
    permissions:
      contents: read
      actions: read
      security-events: write
    with:
      policy_profile: standard
      report_level: detailed
```

This is an illustrative contract, not a copy-paste-ready workflow. Validate event compatibility, permissions, artifact behaviour and required job names against the actual central reusable workflow before rollout. Grant only the permissions genuinely required by the selected scanners and reporting integrations. Do not grant `security-events: write` unless SARIF upload to GitHub code scanning is enabled and approved.

### 3.4 Workflow templates versus reusable workflows

These GitHub mechanisms solve different problems:

**Organization workflow templates**
- Stored in the organization's special `.github` repository under `workflow-templates/`.
- Used to provide starter workflow files that repository owners can add to their repositories.
- The template is copied into the consumer repository.
- Later changes to the template do not automatically update already-created workflows.
- Useful for onboarding and documentation, but not sufficient as the central update mechanism.

**Reusable workflows**
- Stored in the central security repository.
- Called by each application's caller workflow using `jobs.<job_id>.uses`.
- Centrally maintained; consumers select a specific released revision.
- The preferred mechanism for centrally managed scanning logic.

Use a template only as an onboarding convenience. The actual scanning logic must remain in the central reusable workflow and central scripts.

---

## 4. Repository visibility and access model

Choose repository visibility only after the organization has decided which repositories need to consume the workflow.

### 4.1 If the central workflow repository is private

- Enable the GitHub setting that allows the intended organization repositories to access reusable workflows from the central private repository.
- Explicitly restrict access to the approved repositories or organization scope supported by the GitHub configuration.
- Review the implications for workflow logs and artifacts; access to a private reusable workflow can expose information through calling workflows.
- Test access using a representative consumer repository and the actual GitHub plan and organization policy.
- Do not assume that every outside collaborator should be able to access central workflow source or logs.

### 4.2 If consuming repositories are public

A public caller repository cannot consume a private reusable workflow repository under GitHub's documented access model. If public repositories must consume the centrally maintained workflow, choose an approved compatible visibility and access design. Options include making the central workflow repository public after a security review, or retaining a local workflow in the public repository while keeping sensitive organization-specific material out of it.

Never publish company secrets, private policy data, internal topology or confidential scanner configuration merely to make workflow reuse possible.

### 4.3 Permissions

- Default `GITHUB_TOKEN` permissions to the minimum required.
- Set permissions explicitly at workflow and job levels.
- Do not use organization-wide PATs for ordinary scanning.
- Do not expose secrets to fork-originated pull request jobs.
- Use narrowly scoped GitHub Apps only where an integration cannot be implemented with `GITHUB_TOKEN`.
- Separate read-only scan permissions from any trusted release or administrative permissions.
- Document every permission and its purpose.

---

## 5. Versioning and release management

### 5.1 Immutable reusable-workflow references

Consumers should pin the reusable workflow to a full commit SHA:

```yaml
uses: COMPANY/security-pipeline/.github/workflows/security-reusable.yml@<FULL_40_CHARACTER_COMMIT_SHA>
```

A full commit SHA is the safest reference because it is immutable. Do not use a floating branch such as `main` or a mutable tag for organization-enforced security logic.

### 5.2 Release channels

Maintain a controlled release process:

- Development branch: active implementation and integration testing.
- Release candidate: tested against representative repositories and fixtures.
- Stable release: approved immutable commit SHA with release notes.
- Emergency security release: expedited review and rollout when a scanner, action, policy or dependency is compromised.

Tags may be used as human-readable release labels, but consumer workflow references should still use the full commit SHA.

### 5.3 Workflow dependency lockfiles

Use GitHub's workflow dependency lockfile capability where supported to pin action dependencies, including transitive action dependencies. This does not replace full-SHA pinning for reusable workflow calls. Verify the lockfile is updated and reviewed with each approved workflow dependency change.

### 5.4 Tool inventory and supply-chain controls

The central repository owns a machine-readable tool lockfile containing:

- Tool name and purpose.
- Exact version.
- Download source.
- Platform and architecture.
- SHA-256 checksum and/or verified signature.
- Provenance information where available.
- Approval date and reviewer.
- Known security advisories and minimum safe version.
- Last validation date.

Revalidate all scanner releases and security advisories immediately before adoption. In particular, treat Trivy, KICS and their associated installation actions/images as high-risk dependencies requiring provenance verification and controlled updates. Never assume a previously safe version remains safe without checking current advisories.

---

## 6. Runner and AWS execution architecture

The organization platform should use isolated ephemeral AWS-hosted runners only after the POC demonstrates the model and the cloud/security owners approve it.

### 6.1 Runner lifecycle

1. A trusted runner controller receives an eligible job request.
2. A fresh runner is provisioned for a single job in a dedicated security account or equivalent boundary.
3. The runner registers as an ephemeral GitHub Actions runner.
4. The job receives only its narrowly scoped GitHub token permissions.
5. The runner is destroyed after completion, cancellation, timeout or failure.
6. The controller verifies infrastructure termination and removes stale GitHub runner registrations.
7. Lifecycle events and cleanup failures are logged and alerted.

Do not use long-lived shared EC2 runners for untrusted pull requests.

### 6.2 AWS isolation

- Dedicated AWS account or equivalent strong isolation boundary for untrusted PR scanning.
- No production credentials or production network routes.
- No broad IAM instance profile on scan runners.
- Disable or tightly restrict instance metadata access; ensure containers cannot obtain instance credentials.
- No inbound internet access to runner instances.
- Restrictive security groups, NACLs and egress policy.
- Encrypted ephemeral storage destroyed after each job.
- No shared writable workspace between jobs.
- No privileged scanner containers and no Docker socket mount.
- Non-root scanner processes where supported.
- Resource and runtime limits.
- Minimal, patched and versioned runner AMIs.
- Protected logs and alerts for orphaned or unexpectedly persistent runners.

### 6.3 Network and data boundaries

Separate tool bootstrap, scanning and artifact upload. Verify tools and databases before scanning. Run scanner processes without network access wherever possible, and enforce host-level egress restrictions for unavoidable GitHub control-plane and artifact communication.

Do not grant scanners general AWS access for convenience. If reports must be copied to an AWS bucket, use a separate upload step with a unique run-specific prefix and narrowly scoped write permission. Keep scanner processes isolated from uploader credentials.

### 6.4 Trust separation

Maintain distinct execution paths for:

- Untrusted pull request scanning.
- Trusted default-branch scheduled scanning.
- Central pipeline release and tool-upgrade operations.
- Administrative remediation and incident response.

Never allow a pull request to modify the trusted release path and then execute that modified path with elevated credentials.

---

## 7. Security workflow contract

### 7.1 Consumer workflow triggers

Support the approved organization event model, typically:

- `pull_request` for PR validation.
- `merge_group` when merge queues are enabled.
- Scheduled full scans, either centrally orchestrated or triggered per repository.
- Manual dispatch for approved diagnostic runs.

Avoid `pull_request_target` for workflows that check out or execute untrusted PR code. Avoid unsafe `workflow_run` patterns that pass untrusted artifacts or code into privileged workflows.

### 7.2 Central reusable workflow jobs

The reusable workflow should orchestrate the following logical stages:

1. Validate caller configuration and event context.
2. Determine repository trust level and permitted execution mode.
3. Detect changed files and repository stacks.
4. Establish a scan manifest and expected scanner jobs.
5. Run secret scanning.
6. Run workflow and CI/CD security checks.
7. Run applicable SAST, SCA, IaC, container, Kubernetes and configuration scanners.
8. Normalize scanner outputs into the central finding schema.
9. Enrich vulnerability data.
10. Compare findings against the approved repository baseline.
11. Correlate findings into attack paths.
12. Evaluate mandatory and repository-profile policies.
13. Generate Markdown and machine-readable reports.
14. Upload approved artifacts.
15. Run one authoritative final gate.

### 7.3 One required status check

Each consuming repository should require one stable final status check, for example `security-gate`.

The gate must verify that:

- Stack detection completed.
- Every scanner required for each detected stack ran.
- No required scanner failed, timed out or silently skipped.
- Outputs passed schema validation.
- Tool integrity checks succeeded.
- Baseline and suppression data passed validation.
- Policy evaluation completed.
- The report was generated and uploaded according to policy.
- No blocking unsuppressed finding remains.

The gate must fail closed for missing evidence or scanner failures. It must not infer success from a missing job or an empty output file.

---

## 8. Scanner and policy coverage

The organization platform should inherit the scanner inventory validated by the POC rather than adding tools solely for breadth. Keep the tool selection lean and evidence-based.

### 8.1 Pipeline and workflow security

- `zizmor` for GitHub Actions workflow analysis.
- Full commit SHA pinning for third-party actions.
- GitHub workflow dependency lockfile where supported.
- OpenSSF Scorecard for repository supply-chain posture.

### 8.2 Secrets

- Betterleaks, only after repository provenance, maintenance, release integrity and suitability are verified.
- A verified fallback secret scanner if Betterleaks does not meet the adoption criteria.
- GitHub secret scanning and push protection where available and enabled for the repository's plan and configuration.
- Redact secrets from logs, SARIF, Markdown, JSON and artifacts.

### 8.3 SCA and SBOM

- OSV-Scanner v2.
- Grype.
- Trivy for filesystem, dependency and container/configuration use cases where appropriate and after current supply-chain advisory checks.
- Syft for SBOM generation.
- GitHub dependency review for PR dependency changes.
- Ecosystem-native tools: `pip-audit`, `npm audit`, `govulncheck`.

### 8.4 SAST

- Python: Bandit and Pysa where supported by the application and analysis setup.
- JavaScript/TypeScript/React: `eslint-plugin-security`.
- Go: `gosec`, `staticcheck` and `govulncheck`.

Do not add CodeQL or Semgrep to this design.

### 8.5 Infrastructure as Code and configuration

- Terraform: Checkov, Trivy config, KICS and TFLint.
- CloudFormation: `cfn-lint` and CloudFormation Guard.
- CDK: `cdk synth`, then scan synthesized CloudFormation using the approved CloudFormation checks.
- Kubernetes, Helm and Kustomize: Kubescape, Checkov, KICS, Trivy config and Conftest/OPA custom policies.
- Dockerfiles: Checkov, KICS and Trivy config.

Do not add tools explicitly excluded by the approved POC tool-selection decision unless a documented gap justifies a reviewed change. In particular, do not introduce CodeQL, Semgrep, SonarQube, Snyk, Prowler, ZAP without an approved staging target, TruffleHog secret verification, or tools whose maintenance/security status is unacceptable.

---

## 9. Central finding model and vulnerability intelligence

### 9.1 Normalized finding schema

Every scanner result should be converted into a versioned common schema containing, where applicable:

- Finding ID and stable fingerprint.
- Repository, branch, commit and pull request.
- Scanner name, version and rule ID.
- Category: secret, SAST, SCA, IaC, container, Kubernetes, workflow or policy.
- Severity and confidence.
- File path, line range and resource identifier.
- Evidence and sanitized code/resource context.
- CVE, GHSA and advisory references.
- Affected version range and installed version.
- Fixed version and remediation guidance.
- CISA KEV status and date.
- EPSS score and observation date.
- Reachability status: reachable, not demonstrated, unknown or not applicable.
- Baseline state and suppression reference.
- Attack-path association.
- First-seen and last-seen timestamps.

Unknown values must remain explicitly unknown. Do not report a dependency as unreachable merely because the scanner could not determine reachability.

### 9.2 Vulnerability intelligence

Use authoritative and attributable sources, such as OSV, GitHub advisories, NVD, CISA KEV and FIRST EPSS. Record source, retrieval time and data freshness. Handle unavailable feeds and rate limits explicitly; stale intelligence must be visible in the report and gate policy.

### 9.3 Attack-path correlation

Correlate evidence into explainable combinations, for example:

- Public ingress/security group plus exposed management service.
- Publicly reachable application plus vulnerable dependency with KEV status.
- Privileged container plus hostPath mount or host namespace access.
- Sensitive storage without encryption combined with broad access.
- Secret exposure combined with a workflow or logging path.
- Untrusted input flowing to SQL or shell execution.

Every correlation must include the underlying finding IDs, evidence, confidence, assumptions and recommended remediation. Do not present heuristic correlations as confirmed exploit chains.

---

## 10. Baselines, suppressions and policy profiles

### 10.1 Baseline ownership

Each repository has an approved baseline created at onboarding. Baselines must be versioned, reviewed and periodically refreshed. The platform must distinguish new, existing, resolved and changed findings.

### 10.2 Suppression requirements

Every suppression must include:

- Finding fingerprint or rule/resource scope.
- Reason and supporting evidence.
- Named owner.
- Approval identity or review record.
- Creation date.
- Expiry date.
- Compensating control, where applicable.

Expired suppressions must stop suppressing findings. Broad wildcard suppressions should be prohibited or require explicit security approval.

### 10.3 Policy profiles

Define centrally maintained profiles such as:

- `strict`: for high-risk or internet-facing workloads.
- `standard`: default profile for most application repositories.
- `legacy-transition`: temporary migration profile with an explicit expiry and remediation plan.

Repository owners may request a profile change, but cannot silently override mandatory organization rules.

### 10.4 Gate policy

Block merge for:

- Confirmed secrets.
- Critical and configured high-severity new findings.
- Known exploited vulnerabilities where the policy conditions are met.
- Vulnerabilities with an available fix and sufficient exploitability/context evidence.
- Critical workflow-security weaknesses.
- Required scanner failure, missing output or invalid schema.
- Tool integrity/signature/checksum failure.
- Invalid or expired exception data.
- Failure of mandatory policy checks.

Use warning mode for lower-confidence findings and tune before enforcing stricter policies. Keep policy decisions transparent and explainable.

---

## 11. Reports, artifacts and data handling

### 11.1 Per-run artifacts

Provide:

```text
security-report/
├── summary.md
├── findings.json
├── findings.sarif
├── sbom/
│   ├── cyclonedx.json
│   └── spdx.json
├── scanner-raw/
├── vulnerability-intelligence.json
├── attack-paths.json
├── baseline-diff.json
├── policy-evaluation.json
├── tool-inventory.json
└── run-metadata.json
```

Only generate formats supported by the selected scanners and repository stack. Raw outputs must be sanitized and must not include secret values.

### 11.2 Report content

The Markdown report should include:

- Executive summary and gate decision.
- Scanned commit, PR and repository.
- Detected stacks and scanners executed.
- Missing, skipped or failed scanners with reasons.
- Findings grouped by category and severity.
- Location, evidence, remediation and fix availability.
- CVE/GHSA, KEV, EPSS and reachability status where relevant.
- Attack-path correlations and their confidence.
- Baseline comparison.
- Suppressions and expiry.
- Tool versions, checksums and data freshness.
- Known limitations and scan coverage.

### 11.3 Access and retention

Workflow artifacts may be downloadable by users with repository read access. Apply repository visibility, artifact retention and access policies accordingly. Public repositories must assume reports, logs and metadata are public. Never publish secrets, private source, confidential topology or sensitive vulnerability details that should not be disclosed publicly.

---

## 12. Organization governance and repository onboarding

### 12.1 Central repository governance

Protect the central security repository with:

- CODEOWNERS for workflows, policies, tool locks and release files.
- Required pull request reviews by security/platform owners.
- Branch protection or rulesets.
- Required CI and policy tests.
- Restricted administration and documented emergency bypass.
- Signed or otherwise verifiable release provenance where supported.
- Audit trail for policy and tool changes.
- A documented vulnerability response process for compromised tools or actions.

### 12.2 Consumer repository prerequisites

Before onboarding, each repository must:

- Identify a technical owner and security contact.
- Confirm repository visibility and data classification.
- Confirm permitted runner and network model.
- Add the caller workflow pinned to the approved full SHA.
- Configure the stable required status check.
- Add CODEOWNERS protection for the caller workflow and local security configuration.
- Establish the initial baseline and exception owners.
- Confirm artifact visibility and retention.
- Test representative PRs and fork behaviour.
- Document any unsupported stack or temporary exception.

### 12.3 Onboarding sequence

1. Select one low-risk pilot repository after POC acceptance.
2. Inventory its stacks, workflows, permissions and deployment trust boundaries.
3. Add the central reusable-workflow caller at the approved SHA.
4. Run in report-only mode to establish coverage and tune false positives.
5. Create and approve its baseline.
6. Enable blocking policies for secrets, scanner integrity failures and agreed high-risk findings.
7. Enable the `security-gate` required check in branch protection/rulesets.
8. Review the first several PRs with the repository owner.
9. Record issues, remediation time and operational burden.
10. Approve broader onboarding only after the pilot meets its exit criteria.

Do not onboard all repositories in a single unreviewed bulk change.

---

## 13. Monitoring, metrics and operational ownership

Central platform owners should monitor:

- Scan success and failure rates.
- Scanner coverage by detected stack.
- Missing or skipped required jobs.
- Mean scan duration and queue time.
- False-positive and suppression rates.
- New critical/high findings.
- KEV findings and remediation age.
- Vulnerability intelligence freshness.
- Runner provisioning and termination failures.
- Unexpected network egress.
- Tool version drift and advisory status.
- Artifact upload failures and retention.
- Reusable workflow adoption and pinned revision distribution.

Assign named owners for:

- Central workflow and runner platform.
- Scanner and tool upgrades.
- Policy and exception approvals.
- Vulnerability intelligence and report engine.
- Repository onboarding and support.
- Security incident response.

---

## 14. Testing and release acceptance

Before publishing a central release, run:

1. Unit tests for stack detection, normalization, fingerprints, baseline diff and policy evaluation.
2. Integration tests for every supported scanner and output parser.
3. Positive vulnerable fixtures and secure negative fixtures.
4. Malformed and adversarial input tests.
5. Scanner crash, timeout, missing-output and invalid-schema tests.
6. Tool checksum/signature/provenance failure tests.
7. Malicious PR tests attempting to access secrets, metadata, host mounts and network egress.
8. Fork PR tests and permission-boundary tests.
9. Runner cleanup tests for success, failure, cancellation and timeout.
10. Report redaction and artifact-access tests.
11. Backward-compatibility tests for supported consumer configuration versions.
12. Pilot repository end-to-end tests.

A release must not be promoted if a mandatory scanner can be skipped without failing the gate, if an untrusted PR can obtain credentials, or if a report can leak secrets.

---

## 15. Migration from the POC

The organization migration should reuse proven POC components, not blindly copy the POC repository and expose it to all repositories.

### 15.1 POC exit prerequisites

- All mandatory POC acceptance tests pass.
- The AWS runner isolation model is reviewed and approved.
- Scanner versions and installation integrity are verified.
- Finding/report schemas are stable and documented.
- Gate semantics and false-positive behaviour are understood.
- Public artifact handling is validated.
- Known limitations and operational costs are documented.
- Security/platform owners approve productization.

### 15.2 Migration steps

1. Review POC results and remove POC-only test fixtures and personal-account assumptions.
2. Create the company-owned central security repository with appropriate visibility and ownership.
3. Move the reusable pipeline components, policies, schemas, tests and tool locks into the central repository.
4. Convert the local POC workflow into a reusable workflow with a documented input/output contract.
5. Separate trusted central release workflows from untrusted application PR scanning.
6. Configure organization repository access for the reusable workflow.
7. Decide whether an organization `.github` workflow template is useful for starter caller workflows.
8. Establish release branches, immutable release SHAs, dependency lockfiles and upgrade procedures.
9. Configure the AWS runner account, network boundaries, IAM controls, logging and lifecycle management.
10. Pilot with one approved company repository.
11. Fix onboarding issues and validate policy profiles.
12. Expand repository-by-repository through reviewed pull requests.
13. Review adoption, coverage, security outcomes and operational cost at agreed intervals.

### 15.3 POC components that may be reused

- Stack detection logic.
- Scanner orchestration patterns.
- Tool lock and verification approach.
- Finding schema and normalizers.
- Vulnerability enrichment logic.
- Attack-path rules.
- Baseline and suppression engine.
- Report generation.
- Policy tests and malicious-input fixtures.

Before migration, review licenses, provenance, secrets, personal account references, repository URLs, runner assumptions and any POC shortcuts.

---

## 16. Organization-level definition of done

The organization platform is ready for broad adoption only when:

| Area | Acceptance criteria |
|---|---|
| Central ownership | Company-owned repository has named security/platform owners |
| Reuse | Consumer repos call the central reusable workflow |
| Pinning | Every consumer uses a full commit SHA |
| Access | Repository visibility and reusable-workflow access are tested |
| Permissions | Minimal job permissions are documented and enforced |
| Runner isolation | Untrusted PR jobs run on disposable isolated runners |
| Network | Egress and metadata boundaries are tested |
| Coverage | Required scanners run for every detected stack |
| Gate | Stable required check fails closed on missing evidence |
| Intelligence | Advisory sources, freshness, KEV and EPSS are represented |
| Baseline | Per-repository baseline and exception ownership exist |
| Reports | Artifacts are useful, sanitized and access-controlled |
| Governance | CODEOWNERS, rulesets, reviews and release process are active |
| Operations | Monitoring, alerts, incident response and support ownership exist |
| Onboarding | Pilot repository passes acceptance before broader rollout |
| Maintainability | Central releases are tested and consumer upgrades are controlled |

A numerical quality score should be assigned only after evidence-based review. Do not claim a 10/10 score simply because the architecture includes many scanners.

---

## 17. Risks and design limitations

1. A central workflow becomes a critical shared dependency; a bad release can affect many repositories.
2. Full-SHA pinning improves immutability but requires a controlled process to distribute approved upgrades.
3. Private reusable-workflow access and public consumer repositories have visibility constraints that must be tested.
4. Central policy can create friction if it is not tuned to application context and repository maturity.
5. Scanner overlap creates duplicates and inconsistent severity; preserve source evidence during normalization.
6. Ephemeral runners reduce persistence but do not eliminate infrastructure and control-plane risks.
7. Public artifacts and logs may expose sensitive findings; repository visibility must inform report detail and retention.
8. Tool and vulnerability feeds can be compromised, stale, unavailable or rate-limited.
9. EPSS, KEV and reachability are evidence inputs, not proof of exploitability.
10. Organization-wide rollout requires support capacity, remediation ownership and exception governance.
11. A central security team must maintain compatibility with repository-specific stacks and build systems.
12. Cost and capacity must include AWS runner compute, storage, bandwidth, GitHub Actions usage and operational support.

---

## 18. References

- GitHub secure use reference: https://docs.github.com/en/actions/reference/security/secure-use
- GitHub reusable workflows: https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows
- Share workflows with an organization: https://docs.github.com/en/actions/how-tos/reuse-automations/share-with-your-organization
- Create organization workflow templates: https://docs.github.com/en/actions/how-tos/reuse-automations/create-workflow-templates
- Workflow dependency lockfiles: https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles
- Secure use of `pull_request_target`: https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
- Downloading workflow artifacts: https://docs.github.com/en/actions/how-tos/manage-workflow-runs/downloading-workflow-artifacts
- AWS Well-Architected Security Pillar: https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html
- AWS SEC11-BP03 — Automated testing: https://docs.aws.amazon.com/wellarchitected/latest/framework/sec11-bp03.html
- AWS CI/CD best practices: https://docs.aws.amazon.com/prescriptive-guidance/latest/strategy-cicd-litmus/cicd-best-practices.html
- OWASP Top 10 CI/CD Security Risks: https://owasp.org/www-project-top-10-ci-cd-security-risks/
- OWASP CI/CD Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html
- OpenSSF Scorecard: https://scorecard.dev/
- SLSA specification: https://slsa.dev/spec/v1.0/levels

---

**Final organization principle:** The central repository owns and releases the security platform; application repositories consume it through a minimal caller workflow pinned to an immutable revision. This organization model begins only after the separate single-repository POC has passed acceptance and productization is explicitly approved.
