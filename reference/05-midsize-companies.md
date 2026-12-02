# 05. Mid-Size Tech Companies, GitLab's View, and the Netflix Gap

These companies publish less detail than Google/Meta/Microsoft/AWS, but Plaid's post is unusually concrete and maps almost directly to what you want to build.

---

## Plaid: "Security as a platform" (15 Jan 2026)

Source: [Security as a platform: Codifying scans, signals, and guardrails](https://plaid.com/blog/security-as-a-platform/) [READ in full; company blog by Larkins Carvalho]

**The problem they had:** hundreds of services across multiple GitHub orgs; every language stack had its own static analysis tool, configuration and alert surface; dependency scanning flagged thousands of CVEs, most not exploitable; secret detection existed only in pockets; running scans in CI across all repos didn't scale. [same source]

**The idea:** treat security controls as infrastructure: shared CI templates, Terraform modules and services that enforce the same checks on every repo by default. They report sub-5-minute PR feedback, broad repo coverage, less noise through reachability and contextual filters, and incidents turned into reusable controls. [same source]

**Architecture in three layers** [same source]
1. **Repository configuration:** a repo is onboarded by adding one line in Terraform, which gives it PR scans, daily comprehensive scans, GitHub status checks, PR comments with guidance, and tracking in their vulnerability management system.
2. **Dynamic pipeline orchestration:** the pipeline generates scan steps based on context:
   - *What changed?* If a PR modifies `.tf` files run IaC analysis, otherwise skip.
   - *What's enabled?* Per-repo domains: SAST (curated rules from incidents and bug bounties), reachability-aware SCA, IaC, privacy/compliance, AI-powered business-logic analysis (deeper scheduled scans), and supply-chain/malicious-dependency checks.
   - *What mode?* PR scans are fast and incremental (only changed code); scheduled scans are comprehensive.
   - Scanners run **in isolated containers with pinned versions**, so results are reproducible and updates are controlled infrastructure changes.
   - Orchestration is by a hosted control plane, but scan execution runs on Plaid-managed agents in their own AWS environment.
3. **Unified vulnerability management:** findings normalized into one data model; auto-resolution when the next scan shows the code is fixed (or justified false positive, or low-severity aging out); team attribution via code ownership; conversion to tasks; SLA metrics.

**Guardrails from incidents:** two Semgrep-rule examples are given: one flags service-mesh authorization policies left in audit mode; another flags cookies missing a safe SameSite setting, derived from a bug-bounty report. [same source]

**Rollout lessons** [same source]
- **Soft-fail first.** Every new control showed findings on PRs and dashboards without blocking merges, so they could measure blast radius, tune out false positives and build credibility before adding friction.
- Start with a **small high-confidence core** (OWASP Top 10 style, injection patterns, hard-coded secrets, basic language/framework rules), then add org-specific rules.
- A rule set had to stay low-noise across the whole codebase before being promoted to blocking.
- Reachability makes dependency findings credible because there's evidence of a real call path.
- Auto-resolution removes busywork.

**What they plan next:** dependency end-of-life and health scoring (maintainer activity, age, governance), scanning of AI/data artifacts (serialized models, notebooks), and AI-assisted remediation. [same source]

**Direct mapping to your requirements:** "detect what the PR changed and run the right scanner" is Plaid's *What changed?* logic; "one pipeline for everything" is their reusable template; "package health" is their roadmap item.

---

## Lyft (via Semgrep, vendor case study)

Source: [How Lyft finds security issues that matter with Semgrep](https://semgrep.dev/case-studies/lyft/) [READ; vendor-authored]

- The product-security team wanted to shift left and needed **easy custom rule writing and testing** to find issues specific to their code and cut false positives; before Semgrep they spent hours writing and validating rules with other tools.
- They also chose Semgrep for CI/CD tool support and well-maintained Pro rules.
- Their earlier SCA tool was too noisy to show developers. With Semgrep Supply Chain's reachability analysis they now surface only findings with evidence the vulnerable dependency is used; a Lyft engineer is quoted saying noise fell by **95%**. (Vendor-published quote.)
- Findings from Semgrep Supply Chain are routed into Lyft's open-source security graph tool, **Cartography** ([PR link in the case study](https://github.com/lyft/cartography/pull/1224)), and developers are asked to fix only reachable findings.
- **Caveat:** Semgrep Supply Chain's reachability is a paid-tier feature per Semgrep's own README; the OSS engine and community rules are free. See file 07.

## Netlify: GitHub Advanced Security for SAST

Source: [Behind the Scenes: Why Netlify Engineering Uses GitHub Advanced Security](https://www.netlify.com/blog/github-advanced-security-sast) [SNIPPET]
- Netlify says it spent years integrating SAST into CI, noticed that even strong SAST tools often fail in practice, and chose GitHub Advanced Security because code scanning, secret scanning and dependency analysis live in one UI.
- **[⚠️ UNVERIFIED]** GHAS licensing for private repositories: check GitHub's current pricing before planning around it.

## Spotify: Snyk across the SDLC

Source: [How Spotify uses Snyk to secure the SDLC](https://snyk.io/pt-BR/blog/how-spotify-uses-snyk-to-secure-the-sdlc) [SNIPPET; vendor recap of Spotify's blog]
- Spotify made adoption of security scanning as seamless as possible; for some languages/frameworks, vulnerability scanning in CI/CD is automatic.

## Shopify

- [Building Shopify's application security program](https://shopify.engineering/blogs/engineering/building-shopify-application-security-program) [SNIPPET: only the job-postings tail was visible]
- [How We Fixed the Dependency Confusion Vulnerability in Over 600 Ruby Applications](https://shopify.engineering/fixing-dependency-confusion-ruby-applications) [SNIPPET]: a report showed exposure to dependency confusion that could give an attacker access to local, CI/CD and production environments. Relevant to your package checks (file 10).

## Semgrep's customer list (vendor claim)

Semgrep's README says it is used at GitLab, Dropbox, Slack, Figma, Shopify, HashiCorp, Snowflake and Trail of Bits. [SNIPPET, vendor claim] → [semgrep/semgrep](https://github.com/semgrep/semgrep). I did not verify this with the named companies.

## GitLab's argument: tools verify, engineering protects

Source: [Beyond shift left: engineering supply chain safety at scale](https://about.gitlab.com/the-source/security/beyond-shift-left-engineering-supply-chain-safety-at-scale/) [SNIPPET; vendor]
- Most DevSecOps programs are DevOps with bolted-on security tools; tools should come after strong engineering foundations and act as assurance/verification.

## Netflix: no usable evidence found

I searched for Netflix's security tooling and the results were **tutorial projects titled "Netflix clone"** (Jenkins + SonarQube + Trivy), not Netflix engineering material. I did not treat those as evidence. One Medium post claims Netflix uses Spinnaker, SonarQube and Checkstyle, but it is an unofficial blog; I don't rely on it. To research this properly, read the Netflix Technology Blog and Netflix's open-source GitHub org directly. [⚠️ UNVERIFIED]

---

## What to copy [DESIGN]

| Pattern | Source | Pipeline action |
|---|---|---|
| Pipeline-as-platform | Plaid | One reusable workflow repo that every repo calls |
| What-changed detection | Plaid | Path filters + content sniffing job |
| PR incremental, nightly full | Plaid | Two workflows: `pull_request` and `schedule` |
| Soft-fail then promote | Plaid | A `mode: warn|block` flag per scanner |
| Pinned scanner containers | Plaid | Digest-pinned images |
| Findings with fix guidance | Plaid | `report.md` includes "how to fix" text per rule |
| Reachability | Lyft/Plaid | OSV call analysis where supported (file 10) |
| Auto-resolve | Plaid | Compare run N with N-1; show "fixed since last run" |
