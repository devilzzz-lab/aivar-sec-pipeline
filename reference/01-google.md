# 01. Google: Supply-Chain Integrity First

Google's published material splits into three layers: (A) the internal origin of SLSA, (B) the productized "Software Delivery Shield"-style stack on Google Cloud, and (C) 2026 threat-intel guidance from Mandiant/GTIG on hardening pipelines. Layer C is the most useful for a GitHub Actions pipeline.

---

## A. Origin: Binary Authorization for Borg and SLSA

**SLSA is derived from Google's internal deploy-time enforcement system, used for 8+ years and mandatory for production workloads.** [READ] → [The Register, 2021](https://www.theregister.com/2021/06/18/google_slsa_supply_chain_rust/)
- The same article says SLSA consists of standards, accreditation, and technical controls (signed metadata for automated policy frameworks).
- It notes SLSA was, at the time, "more or less useful security advice" rather than an enforceable standard; the plan was to make it enforceable via auditable metadata fed into policy engines.

**Google's own statement to NIST frames SLSA as end-to-end build integrity and says it complements SBOMs, not replaces them.** [SNIPPET] → [Google statement to NIST (PDF)](https://www.nist.gov/system/files/documents/noindex/2021/06/08/Google%20NIST%20statement%20on%20%285%29%20integrity.pdf)
- Build integrity means packages are built from the right, unmodified sources and dependencies, and artifacts aren't altered as they move between stages.
- It recommends in-toto attestations, especially provenance.

**Assured Open Source Software: Google applies its internal tooling to curated open-source packages.** [SNIPPET] → [The Register, 2022](https://www.theregister.com/2022/05/17/google_assured_open_source_software/)
- Packages are scanned, analyzed and fuzz-tested, built with Cloud Build, and verified against SLSA.

---

## B. Google Cloud's supply-chain stack (product documentation)

Source for this whole section: [Software supply chain security overview, Google Cloud docs](https://docs.cloud.google.com/software-supply-chain-security/docs/overview) [READ, vendor docs, last updated 2026-11-10]

| Stage | Google Cloud component | What it does |
|---|---|---|
| Dev environment | Cloud Workstations | Managed dev environments with VPC Service Controls, forced image updates, IAM access policies |
| Dependencies | Assured OSS | Google-verified open-source packages built in Google's secure pipelines |
| Artifact storage | Artifact Registry | Central store; **remote repos** cache upstream (Docker Hub, PyPI, Maven Central...); **virtual repos** merge repos behind one endpoint and let you prioritize private packages to reduce dependency-confusion risk |
| Vulnerability data | Artifact Analysis | On-demand/automated scanning; can generate an SBOM and take VEX statements |
| Build | Cloud Build | Isolated, ephemeral builds; SLSA Level 3 for container images; authenticated, non-falsifiable build provenance |
| Delivery | Cloud Deploy | Staged delivery to GKE / Cloud Run with approvals, rollbacks, security insights |
| Runtime | GKE, Cloud Run | Security posture dashboards; SLSA/provenance/vulnerability panels |
| Policy | Binary Authorization | Collects **attestations** and only allows deploy if they satisfy policy (for example "built by Cloud Build", "no vulnerabilities above a threshold", with an allow-list for non-applicable CVEs) |

**Takeaway [DESIGN]:** On GitHub the equivalent building blocks are artifact attestations (see file 09), a private registry/proxy for packages, an SBOM step, and a deploy-time verification step. Binary Authorization itself is GKE/Cloud Run specific. For EKS you would need an admission controller to verify signatures (for example Kyverno or Sigstore policy-controller). [⚠️ UNVERIFIED: I did not research the EKS admission options in this session.]

Related doc pages linked from the overview: [Software supply chain threats](https://docs.cloud.google.com/software-supply-chain-security/docs/attack-vectors), [Binary Authorization overview](https://docs.cloud.google.com/binary-authorization/docs/overview). [Not opened]

---

## C. Mandiant blueprint: "Proactive Defense: Hardening Code Pipelines and CI/CD Infrastructure" (24 Sep 2026)

Source: [Google Cloud Blog, Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/hardening-code-pipelines-and-ci-cd-infrastructure) [READ in full]

### The threat picture it describes
- **Attackers target trusted security scanners, utility libraries and AI developer tools** because pipelines grant them elevated privileges. [same source]
- **Attackers go after developer workstations/IDEs** via social engineering, malicious extensions and typosquatted local dependencies. [same source]
- **Advanced pipeline manipulation**: GitHub Actions cache poisoning, OIDC token extraction, and subverting mutable action tags so compromised packages still carry legitimate-looking provenance. [same source]

### Five pillars (endpoint, repositories, artifacts, CI/CD, deployment). Key controls per pillar:

**Endpoint**
- Pre-commit/IDE secret scanning; move from classic PATs to fine-grained PATs with short TTLs.
- EDR on developer machines; tie compliance signals to access to SCM/pipelines.
- Vetted IDE versions and extensions; a software asset inventory with emergency-block capability.
- Use only approved LLMs/agents for pre-merge analysis; keep `.env` files out of AI context; human-in-the-loop for AI-written code.
- Sandboxed dev containers/VMs from hardened golden images.

**Code repositories**
- Phishing-resistant MFA (FIDO2/passkeys); conditional access by device posture.
- **Zero direct-to-main**: all changes via feature branches with peer review and passing CI; admin bypass disabled; force-push restricted and monitored.
- Automate credential rotation, JIT retrieval, strict token TTLs; **use GitHub Apps instead of service-account PATs** (tokens expire after one hour); don't keep secrets in env vars.
- **Dependency pinning**: no `^`, `~`, `*` ranges; exact versions with verified lockfiles; no "curl to bash"; use vendor containers by SHA-256 digest; SCA with reachability; SBOM and SLSA Level 2+ provenance checks.

**Artifact management**
- **Dependency cooldown: a minimum release-age of seven days** before a new public version is installable (in this blog). [same source]
- Route all external packages/images through an internal proxy with a **quarantine** state; block builds on a failed verdict; keep internal and public registries separate (dependency confusion).
- Continuous re-scanning of stored artifacts; prioritize with reachability and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); use **VEX** statements to suppress inapplicable findings.
- **Image provenance**: sign every internally produced image, bind to the build workflow and commit, record in a transparency log, **verify at admission by digest** (not tag), restricted to the expected build identity. Prefer short-lived, identity-bound publish tokens over long-lived registry tokens.
- **SHA referencing**: pin images by digest and **third-party actions by full commit hash**, including base/sidecar/init images.

**CI/CD**
- **Ephemeral, single-use runners**; self-hosted runner egress limited to approved registries/APIs.
- Block unvetted PR code from secrets or deployment-grade runners until approved (poisoned pipeline execution).
- **Protect shared build caches**: isolate cache access by branch privilege; reject cache writes from forks.
- **Least privilege**: OIDC instead of persistent secrets; read-only/null permissions by default; no automatic credential inheritance across nested workflows; restrict marketplace actions; sandbox or disable install lifecycle scripts (`ignore-scripts=true`); separate lint/validation from systems with release authority; disable force-push on canonical branches; scan IaC before deploy.
- **Scanning gates, in order**: secrets (commit/PR) → SAST (PR) → SCA (build, using OSV) → container scan (registry push) → DAST (staging) → CSPM/IaC policy (pre-deploy and post-deploy).
- **SBOM** as a signed attestation tied to the artifact digest (CycloneDX or SPDX), plus VEX.

**Deployment**
- Admission guardrails: block unsigned images, unneeded root, untrusted registries.
- Hardened base images, read-only root filesystems, no SSH.
- JIT admin access; WAF, API gateways, microsegmentation; policy-as-code to detect and revert out-of-band changes; CSPM/CNAPP; centralized logging.

---

## D. Mandiant/GTIG: "Batten Down Your Packages" (30 Jul 2026)

Source: [Mitigation Guidance for Supply Chain Compromise](https://cloud.google.com/blog/topics/threat-intelligence/mitigation-guidance-for-supply-chain-compromise) [READ in full]

**Incidents and trends reported**
- Between **February and May 2026**, a group GTIG calls UNC6780 ("TeamPCP") compromised packages across PyPI, npm and Docker Hub; one initial vector was abuse of the **`pull_request_target`** trigger to obtain secrets and write permissions. [same source]
- **March 2026 axios compromise**: a maintainer account was compromised through social engineering; malicious versions were removed from npm within about three hours, but the package has 100M+ weekly downloads. [same source]
- OpenSSF statistics cited show malicious open-source packages rose **1,444% from 2024 to 2025**. [same source] → [OpenSSF stats](https://ossf.github.io/malicious-packages/stats/)
- Traditional (vendor-binary) supply-chain compromise is described as still rare compared with open-source package compromise. [same source]

**Mitigations listed (selected)**
- **ABOM (Action Bill of Materials)**: inventory every third-party pipeline action/vendor, linked to the images it builds.
- **Wiz SITF** to model attack chains: [Wiz SITF blog](https://www.wiz.io/blog/sitf-sdlc-threat-framework), [SITF on GitHub](https://github.com/wiz-sec-public/SITF).
- **npm/pnpm**: `minimumReleaseAge` of at least 24 hours in this post (note the other Google post says seven days; see "Discrepancy" below). Update old package-manager versions because they silently ignore the setting.
- **pip**: don't pull straight from public PyPI; configure a vetted private `--index-url`.
- **`ignore-scripts=true`** in `.npmrc` plus allow-lists (for example pnpm `onlyBuiltDependencies`).
- **OSV-Scanner in CI** as SCA; the OSV schema maps vulnerabilities to version ranges and commit hashes, which Google says reduces false positives vs name matching.
- **Platform changes (July 2026)** cited by Google: [Dependabot default 3-day cooldown](https://github.blog/security/supply-chain-security/the-case-for-a-cooldown-why-dependabot-now-waits-before-issuing-version-updates/); [PyPI rejects new files on releases older than 14 days](https://blog.pypi.org/posts/2026-07-22-releases-now-reject-new-files-after-14-days/); [npm v12 disables lifecycle scripts by default](https://github.blog/changelog/2026-06-09-upcoming-breaking-changes-for-npm-v12/). I did not open these three linked pages; they are Google's characterization.
- **Detection**: alert on unauthorized workflow changes and odd triggers (for example `repository_dispatch`), shell-escape patterns in untrusted input, and static-key use from unexpected IPs. Egress baselines for runners.
- **IR playbooks** for upstream package takeover, dependency confusion, pipeline credential harvesting, and workstation/IDE compromise.

**Discrepancy to be aware of [DESIGN note]:** the Sept 24 blueprint says seven days; the Jul 30 post says at least 24 hours; GitHub's Dependabot default is three days (per Google). Pick a number and document why. A reasonable starting point is 3–7 days for production dependencies, with an expedited path for urgent security fixes. [⚠️ This is my judgment, not a source's.]

---

## E. What to copy into your pipeline

| Google practice | Pipeline action | Where in this report |
|---|---|---|
| Pin by digest/SHA | All actions pinned by full SHA; scanner containers by digest | 09 |
| Ephemeral runners, egress limits | GitHub-hosted runners + egress policy | 09 |
| OIDC, no static secrets | No AWS creds in scan jobs at all | 09 |
| `pull_request_target` governance | Use `pull_request` only | 09 |
| Cache isolation | Don't share caches between untrusted PRs and trusted branches | 09 |
| SCA with OSV | OSV-Scanner on lockfiles | 10 |
| Cooldown | Renovate/Dependabot cooldown + registry age gate | 10 |
| SBOM + provenance | Syft/CycloneDX + attestation | 10 |
| Attack-chain mapping | Chain rules in aggregator | 11 |
| Scan-gate ordering | Stage order in pipeline | 08 |

## Caveats
- Google Cloud docs are vendor documentation for Google Cloud products.
- The blueprint is written for large organizations (CMU accounts, UEM/EDR integration). Pick the controls that fit a small team first: pinning, permissions, egress, SCA, secrets.
