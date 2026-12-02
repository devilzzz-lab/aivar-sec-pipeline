# FINAL.md — Consolidated Security Pipeline Report

**Synthesized from:** `00-README.md` through `10-package-and-supply-chain.md` (11 files, ~1050 lines total).
**Goal of the original research:** design one automated security pipeline that runs on every PR (`feat/*` → `develop`), auto-detects Terraform / CloudFormation / CDK / Kubernetes / Python / React, scans everything, and produces a Markdown report as a GitHub Actions artifact — without the pipeline itself becoming the weak point.

> ⚠️ **Gap found:** `00-README.md`'s own table of contents lists files `11-attack-patterns-and-gate.md`, `12-roadmap-and-open-questions.md`, and `13-reference-index.md`. **These three files do not exist in this folder.** Only files `00`–`10` are present. Everything below is built only from what actually exists.

---

## 1. What each file actually is

| # | File | What's in it | Trust level |
|---|---|---|---|
| 00 | README | Index + "14 top conclusions" + evidence-labeling rules (`[READ]`/`[SNIPPET]`/`[DESIGN]`/`[⚠️ UNVERIFIED]`) | Meta/index |
| 01 | Google | SLSA origin, Google Cloud supply-chain stack, **Mandiant CI/CD hardening blueprint** (the single most useful source in the set), GTIG malicious-package guidance | Mostly [READ], 1st-party + threat-intel |
| 02 | Meta | Zoncolan (Hack) and Pysa (Python) — build-your-own static analyzers from real incident data | [READ], 1st-party, self-reported numbers |
| 03 | Microsoft | SDL lifecycle, approved-tools list (CodeQL, CredScan, BinSkim...), Component Governance | [READ]/[SNIPPET], 1st-party, high-level only |
| 04 | AWS | IaC-specific guidance: cfn-nag, cdk-nag, cfn-guard, cfn-lint, Checkov, a 2021 reference DevSecOps pipeline, Security Hub aggregation | Mix of [READ]/[SNIPPET], vendor (AWS) but most relevant to your stack |
| 05 | Mid-size companies | **Plaid** (most concrete, maps directly to your design), Lyft/Semgrep, Netlify/GHAS, Spotify/Snyk, Shopify, GitLab's philosophy. Netflix: **no evidence found** | Plaid [READ] 1st-party; rest vendor [SNIPPET] |
| 06 | Trivy/KICS incident | Full timeline of the March–April 2026 "TeamPCP" supply-chain attack on Trivy and Checkmarx KICS GitHub Actions — the proof that scanners themselves get compromised | [READ]/[SNIPPET], multi-source corroborated |
| 07 | Tool matrix | Every candidate tool by layer (IaC, K8s, SAST, SCA, secrets, pipeline, provenance) with trust notes + **3 stack options (A/B/C)** | [DESIGN] + sourced notes |
| 08 | Pipeline architecture | The proposed job graph, detection logic, illustrative (unrun) workflow YAML, report folder layout, gate policy | [DESIGN], not executed |
| 09 | Pipeline self-hardening | How to stop the pipeline itself from being the next Trivy — SHA pinning, no `pull_request_target`, least privilege, egress control, safe tool acquisition | [DESIGN] + direct lessons from file 06 |
| 10 | Package/supply-chain | How to check "is my exact version affected and is it fixed" — OSV-Scanner mechanics, cooldowns, SBOM/VEX, malicious-version problem | [READ]/[DESIGN] |

---

## 2. The throughline across all companies (files 01–05)

Every large company's approach rhymes, even though none of them publish identical playbooks:

1. **No one uses a single scanner.** Google, Meta, Microsoft, AWS, Plaid all layer SAST + SCA + secrets + IaC + a central aggregation point.
2. **Provenance/attestation matters as much as scanning.** A clean scan proves nothing about whether the deployed artifact is what was scanned (Google's Binary Authorization is the clearest example).
3. **Custom rules from your own incidents beat generic rule packs** (Meta's Zoncolan/Pysa, Plaid's Semgrep rules from bug bounty reports).
4. **New controls roll out soft-fail (warn) first, then get promoted to blocking** once noise is low (Plaid, AWS's "match the culture" note).
5. **Detect-what-changed, scan-only-that-on-PR, full-scan-nightly** is the shared architecture pattern (Plaid explicitly; AWS's per-IaC-type templates implicitly).
6. **Security scanners are themselves attack surface.** This isn't theoretical — file 06 documents it happening to two widely-trusted tools in the same month.

---

## 3. The incident that should shape every tool choice (file 06, condensed)

**March 2026 — Trivy & KICS GitHub Actions compromise ("TeamPCP"):**
- Root cause: a `pull_request_target` workflow flaw in Trivy's CI → stolen service-account token → non-atomic credential rotation let attackers back in.
- 19 Mar 2026: attacker force-pushed 76–77 version tags of `aquasecurity/trivy-action` and all 7 tags of `aquasecurity/setup-trivy` to malicious commits. Exposure windows ran ~3–12 hours. Malicious Docker Hub images followed on 22 March.
- Payload was a **credential stealer** with network exfiltration (curl).
- **Checkmarx's KICS** GitHub Action was hit separately on 23–24 March, and again 22 April (second wave).
- Same campaign also hit LiteLLM and axios. 1,000+ organizations reportedly affected; two alleged attackers arrested in Australia, Aug 2026.
- Tracked as **CVE-2026-33634**, CVSS v4 9.4 (Critical).

**Direct consequence for your tool choice:** treat Trivy and KICS as **avoid-or-heavily-sandbox** for now, not because they're bad tools, but because they were the two IaC/vuln scanners actually proven compromised in 2026. Every other tool recommendation in this report assumes *any* tool could be next — hence file 09's entire purpose.

---

## 4. Consolidated tool comparison (all layers, one table)

| Layer | Tool | Verdict | Why |
|---|---|---|---|
| **IaC — CloudFormation** | **cfn-lint** | ✅ Use | AWS-owned, syntax/property validation that cfn-guard explicitly doesn't do |
| | **cfn-guard** | ✅ Use | AWS-owned policy DSL; works on CFN, CFN change sets, Terraform plan JSON, K8s configs — but you write the rules (only ~10 example rules shipped) |
| | **cfn-nag** (Stelligent) | ✅ Use | 150+ ready-made rules, named in AWS guidance; check current maintenance before relying on it |
| | KICS (Checkmarx) | ❌ Avoid / sandbox only | **Compromised twice in 2026** (file 06) |
| **IaC — CDK** | **cdk-nag** | ✅ Use | AWS Labs; rule packs (AWS Solutions, HIPAA, NIST 800-53, PCI DSS); runs at synth time via CDK Aspects |
| **IaC — Terraform** | **TFLint** | ✅ Use | Catches errors/deprecated syntax; doesn't catch provider-specific security issues alone |
| | **Conftest (OPA/Rego)** on `terraform show -json` | ✅ Use (Option B+) | You own the rules; heavier build effort but no native-HCL gap |
| | **Checkov** | ⚠️ Optional, sandboxed | Broadest ready-made Terraform/CFN/K8s coverage AWS itself recommends. Old parser RCE (CVE-2021-3035) is fixed; no 2026 compromise found — but it parses untrusted PR files, so only run it with no secrets + no egress if adopted |
| | Trivy (config mode) / tfsec | ❌ Avoid | Trivy compromised 2026; tfsec folded into Trivy, don't build on it |
| | Terrascan | ❌ Dead | Archived Nov 2025 |
| **Kubernetes** | **Kubescape** | ✅ Use | NSA/CIS/MITRE ATT&CK framework mapping — useful for attack-chain reporting too |
| | **kube-linter**, **Kyverno CLI** | ✅ Use (Option B) | Policy checks on manifests/Helm; Kyverno CLI doubles as a future admission-controller engine |
| **SAST (code)** | **Semgrep OSS** | ✅ Use | Easiest custom-rule authoring (validated by both Lyft and Plaid); community rules free; **reachability is a paid feature** |
| | **CodeQL** | ✅ Use | Microsoft's own SDL tool list; free for public repos, GHAS needed for private repos (verify current pricing) |
| | **Bandit** (Python), **eslint-plugin-security** (JS/React) | ✅ Use | Cheap, language-specific, no setup cost |
| | **Pysa** (Meta, Python taint analysis) | ⚠️ Optional, high effort | Powerful but needs source/sink setup work per framework you use |
| **SCA / dependencies** | **OSV-Scanner v2** | ✅ **Best / primary choice** | Google's officially supported OSV front-end; maps your *exact version* to affected ranges (not name-matching); offline mode; container + lockfile scanning; call-analysis reachability for Go/Rust |
| | **Grype** | ✅ Use (2nd database) | Different vuln DB than OSV — catches different things; good for built images |
| | **pip-audit**, `npm audit` | ✅ Use | Free native cross-checks per ecosystem |
| | **dependency-review-action** | ✅ Use | Flags newly-added vulnerable deps directly in the PR diff |
| **SBOM** | **Syft** | ✅ Use | CycloneDX/SPDX SBOM generation, tie to artifact digest as signed attestation |
| **Secrets** | **Gitleaks** | ✅ Use | Low-cost, standard choice; verify current maintenance |
| | **TruffleHog** | ⚠️ Optional, add later | Verifies secrets are live, not just pattern matches — reduces false positives |
| **Pipeline self-scan** | **zizmor** | ✅ **Must-have** | Purpose-built static analysis for GitHub Actions workflows: unpinned actions, template injection, credential persistence, dangerous triggers. Used at scale by Grafana |
| | **poutine**, **pinact** | ✅ Use | poutine flags actions that SHA-pinning *still* doesn't make immutable; pinact auto-pins |
| **Egress / runtime isolation** | **StepSecurity Harden-Runner** | ✅ Use (vendor) | Egress allow-listing in `audit` → `block` mode; has a global block-list of known-bad supply-chain domains. It's a 3rd-party dependency too — pin it like anything else |
| **Provenance / signing** | **actions/attest-build-provenance**, **cosign (Sigstore)** | ✅ Use | Signed build provenance / image signing — the GitHub-native equivalent of Google's Binary Authorization |
| **DAST** | **OWASP ZAP** | ✅ Use (staging only) | Used in AWS's own reference pipeline |
| **Project health** | **OpenSSF Scorecard** | ✅ Use | Signals a dependency's own security hygiene (branch protection, signed releases, pinning) — a prompt for review, not a hard gate |
| **Paid platforms (for context only)** | Snyk, Wiz Code, Checkmarx One, GHAS, Semgrep paid tiers | N/A | They buy you central dashboards + reachability out of the box. Open-source stack matches ~80% of this at the cost of your own build/aggregation time. |

---

## 5. Which tool is "best" per core need

| Need | Best tool | Runner-up |
|---|---|---|
| "Is my exact dependency version vulnerable, and is there a fix?" | **OSV-Scanner v2** | pip-audit / npm audit as cross-check |
| "Is my GitHub Actions pipeline itself attackable?" | **zizmor** | poutine (for the pinning-isn't-enough cases) |
| "Catch custom logic bugs in Python/React code" | **Semgrep OSS** (custom rules) | CodeQL, Bandit/eslint-plugin-security |
| "Validate Terraform/CloudFormation/CDK policy" | **cdk-nag (CDK)** + **cfn-guard (CFN/TF-plan policy)** + **cfn-lint (CFN syntax)** | Checkov (sandboxed), Conftest |
| "Validate Kubernetes manifests" | **Kubescape** | kube-linter, Kyverno CLI |
| "Stop secrets leaking" | **Gitleaks** | TruffleHog (verification layer) |
| "Stop the scanner from exfiltrating if it's compromised" | **StepSecurity Harden-Runner** (block mode) | Self-hosted runners with your own egress firewall |
| "Prove what was built is what was scanned" | **GitHub artifact attestations + cosign** | Google Binary Authorization (GCP-only, not applicable to plain GH Actions/EKS) |

**Overall single most load-bearing tool in this whole design:** **OSV-Scanner**, because it's the one piece every source (Google, GTIG, Plaid) converges on independently, and it directly answers your core ask — "is this package version actually affected, and what fixes it."

**Overall single most important non-scanning control:** **SHA-pinning every action + egress blocking**, because file 06 proves the scanning layer is worthless if the pipeline that runs it can be hijacked by a re-pointed tag.

---

## 6. The three stack options (from file 07) and the recommendation

| Option | Contents | Trade-off |
|---|---|---|
| **A — Lean v1** | cfn-lint + cfn-guard, cdk-nag, Kubescape, Semgrep OSS + Bandit, OSV-Scanner, Gitleaks, zizmor, Harden-Runner (audit→block) | Fastest to ship; gap: no dedicated Terraform scanner beyond TFLint/cfn-guard-on-plan-JSON, only one dependency DB |
| **B — Defense in depth** (what the original brief asked for) | A + Conftest (Rego/Terraform plan JSON), kube-linter + Kyverno CLI, CodeQL, TruffleHog, Grype, Syft, Hadolint, OpenSSF Scorecard | More coverage, more noise — needs a real dedupe step in the aggregator; policy-writing (Rego) is the heavy lift |
| **C — B + Checkov** | B, plus Checkov pinned by SHA, run with no secrets and no egress | Gains AWS's own recommended ready-made Terraform/CFN/K8s rule library; you accept it as a deliberate, sandboxed extra, not a blind trust |

**Recommendation (matches the original report's own conclusion):** **start with A, grow into B in phases, treat C as optional** once you're comfortable with Checkov's isolation. Do not reach for KICS or Trivy's config-scanning mode at all right now, given file 06.

---

## 7. Non-tool conclusions that matter just as much as tool choice

1. **Pin every action by full 40-char commit SHA**, not a tag — this is the single fix that would have prevented the Trivy incident from affecting a downstream user. Enforce via GitHub's org-level SHA-pinning policy, not just documentation.
2. **Never use `pull_request_target`** for scan workflows — use `pull_request` only. This was the Trivy root cause.
3. **No cloud credentials in scan jobs.** Static scanning doesn't need AWS creds; if Terraform plan needs them, isolate that into a separate, tightly-scoped OIDC job.
4. **`permissions: contents: read` by default**, extra scopes granted per-job only.
5. **Egress-block the runners** (Harden-Runner or self-hosted + firewall) — this is what would have stopped the Trivy malware's credential exfiltration even if the poisoned binary had run.
6. **Soft-fail every new scanner/rule first**, promote to blocking only once it's low-noise (Plaid's rule, echoed by AWS's "match your culture" note).
7. **Fail closed**: a scanner that crashes or didn't run must block the gate, not silently pass.
8. **Apply a 3–7 day cooldown** before installing brand-new package/action versions (sources disagree on exact number: Mandiant says 7 days, GTIG says ≥24h, Dependabot defaults to 3 days — pick one, document why, with an expedited path for urgent security fixes).
9. **Detect by content, not file extension** — CloudFormation and Kubernetes manifests are both plain YAML; you need to actually inspect keys (`AWSTemplateFormatVersion`, `apiVersion`+`kind`, `cdk.json` presence, Terraform file extensions) to route to the right scanner.
10. **No single source has verified evidence of Netflix's tooling** — don't let anyone (including a future AI pass) smuggle in the "Netflix uses X" claim; it traced back to unofficial tutorial content only.

---

## 8. Open items / what's still missing

- Files `11`, `12`, `13` referenced in the README (attack-pattern/chain reporting design, the phased roadmap, and the full reference index) **are not present in this folder**. If you have them elsewhere, they'd fill in: (a) how "ready for production" gets worded as a gate, (b) a phased build timeline, (c) a single clickable list of every source link with verification status.
- The workflow YAML in file 08 is **illustrative and has never been run** — all action references are placeholders, not real pinned SHAs.
- Several tools across the matrix are marked `[⚠️ UNVERIFIED]` for current version/license/maintenance status (TFLint, cfn-nag, Grype, Syft, Gitleaks, TruffleHog, Hadolint, OpenSSF Scorecard, Kubescape, kube-linter) — check each repo's latest release before locking them into a `tools.lock` file.
- Whether Checkov appears in AWS's **English** IaC-scanning page (it was only confirmed seen on the Japanese edition) is unresolved.

---

## 9. One-paragraph bottom line

Build the pipeline in phases (Option A → B → optional C from file 07), route PRs through content-based detection into parallel per-stack scan jobs (file 08's job graph), and treat **OSV-Scanner + Semgrep + zizmor + cdk-nag/cfn-guard/cfn-lint + Kubescape + Gitleaks** as your core toolset, with **Harden-Runner in block mode and full SHA-pinning** protecting the pipeline itself — because the March 2026 Trivy/KICS incident (file 06) proved conclusively that the scanners you'd otherwise default to (Trivy, KICS) can themselves be the breach. Avoid those two specifically; everything else here is "use, but assume it could someday fail the same way, and build the isolation (file 09) so that failure can't do damage."
