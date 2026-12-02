# Security Pipeline Research Report: How Big Tech Secures Code, IaC and CI/CD

**Prepared:** 2 December 2026
**For:** Sriram G
**Goal:** Design one automated security pipeline that runs on every PR (`feat/*` → `develop`), auto-detects Terraform / CloudFormation / CDK / Kubernetes / Python / React, scans everything, and produces a detailed Markdown report as a downloadable GitHub Actions artifact. The pipeline itself must not be a weak point.

---

## How to read this report

Read in order the first time. Every finding has a **source link on its headline line**. Open the link to check the original.

| # | File | What it covers |
|---|------|----------------|
| 00 | `00-README.md` | This index, evidence rules, top conclusions |
| 01 | `01-google.md` | SLSA, Binary Authorization, Mandiant CI/CD hardening blueprint, 2026 supply-chain guidance |
| 02 | `02-meta.md` | Zoncolan and Pysa: building your own analyzers, with real numbers |
| 03 | `03-microsoft.md` | Security Development Lifecycle (SDL), approved tools, Component Governance |
| 04 | `04-aws.md` | AWS's own IaC scanning guidance: cdk-nag, cfn-guard, cfn-lint, Security Hub pipeline |
| 05 | `05-midsize-companies.md` | Plaid, Lyft, Netlify, Spotify, Shopify, GitLab's view |
| 06 | `06-trivy-kics-incident.md` | The March 2026 Trivy/KICS compromise: timeline and lessons |
| 07 | `07-tool-matrix.md` | Every candidate tool by layer, with trust notes and 3 stack options |
| 08 | `08-pipeline-architecture.md` | Proposed pipeline design, detection logic, report layout, gate policy |
| 09 | `09-pipeline-self-hardening.md` | How to make the pipeline itself hard to attack |
| 10 | `10-package-and-supply-chain.md` | Package vulnerability checks, "is it fixed in my version?", cooldowns, SBOM |
| 11 | `11-attack-patterns-and-gate.md` | Attack-pattern report design and the "ready for production" gate |
| 12 | `12-roadmap-and-open-questions.md` | Phased build plan, risks, what is still unverified |
| 13 | `13-reference-index.md` | Every link in one place with verification status |

---

## Evidence rules used in this report

Each claim carries one of these labels where it matters:

- **[READ]**: I opened the full page and read it.
- **[SNIPPET]**: I only saw a search-result excerpt. Treat as a pointer, not proof.
- **[DESIGN]**: This is my recommendation or design proposal, not something a source states.
- **[⚠️ UNVERIFIED]**: From my general knowledge; I did not confirm it in this research. Check before relying on it.

Vendor pages (Semgrep case studies, StepSecurity docs, Snyk, Wiz, Checkmarx) describe their own products. I mark them as vendor sources.

---

## Top conclusions (the 14 things that matter most)

1. **No big company relies on a single scanner.** Meta, Google, Microsoft and AWS all layer static analysis, dependency checks, secret scanning, IaC policy and a central place to collect findings. See files 01–04.
2. **The strongest programs enforce provenance, not just scanning.** Google's Binary Authorization only lets an image deploy when its attestations meet policy. A clean scan alone can't prove the artifact came from the code you scanned. → `01-google.md`
3. **Custom rules built from your own incidents beat generic rule packs.** Meta turns bug-bounty and incident findings into analyzer rules; Plaid does the same with Semgrep. → `02-meta.md`, `05-midsize-companies.md`
4. **Security scanners are privileged software and can be attacked.** In March 2026 the official Trivy GitHub Actions and one Trivy binary release were compromised, and KICS's action was hit in parallel. → `06-trivy-kics-incident.md`
5. **Pinning by full commit SHA closes the tag-repointing hole.** Aqua's own advisory says the affected workflows were the ones referencing mutable tags or downloading the bad artifacts. GitHub now lets orgs enforce SHA pinning by policy. → `09-pipeline-self-hardening.md`
6. **Scanners should run with no secrets and a locked-down network.** Google's Mandiant blueprint recommends ephemeral runners, egress allow-lists, read-only default permissions and OIDC short-lived tokens. → `01-google.md`, `09-...`
7. **AWS's own guidance recommends cdk-nag, cfn-nag, cfn-lint, TFLint and Checkov** for IaC. cfn-guard adds a policy language you control. → `04-aws.md`
8. **OSV-Scanner is Google's officially supported front-end to the OSV database**, which maps dependencies to specific affected version ranges. It also offers call analysis for some languages. → `10-package-and-supply-chain.md`
9. **Reachability analysis is what makes dependency findings actionable.** Lyft (Semgrep, vendor-reported) and Plaid both say this. OSV-Scanner has call analysis for Go (on by default) and Rust (experimental). → `10-...`
10. **Dependency "cooldowns" are now mainstream.** Google recommends delaying newly published versions; Dependabot added a default three-day cooldown, and PyPI/npm made server-side changes in mid-2026, per Google's guidance. → `10-...`
11. **Static scanning has hard limits.** Meta says plainly that no analyzer is perfect, and Pysa can't model authorization-check bugs. "Production ready" must be defined as passing a stated gate, not as "provably secure". → `11-...`
12. **Roll out new controls in soft-fail mode first.** Plaid ran every new control non-blocking until it was low-noise, then promoted it. → `05-...`, `08-...`
13. **Attack-pattern reports need chains, not lists.** Google points to Wiz's SITF framework to map how small weaknesses chain together (for example a lockfile bypass plus an over-privileged pipeline token). → `11-...`
14. **I found no real evidence of what Netflix uses.** My search returned only tutorial "Netflix clone" projects. I did not guess. → `05-...`

---

## What this report is not

- It is not a tested implementation. File 08 contains an illustrative workflow skeleton that I have **not** run.
- It does not certify any tool as "has no issues". The Trivy/KICS incident shows why such a claim can't be made. File 09 shows how to reduce blast radius instead.
- It does not cover runtime protection (WAF, EDR, RASP) beyond brief mentions.
