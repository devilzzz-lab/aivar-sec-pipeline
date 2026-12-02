# 09. Making the Pipeline Itself Hard to Attack

Your requirement: "the security pipeline itself must not contain vulnerabilities." Honest answer: you cannot make it vulnerability-free, but you can make a compromised tool **unable to do much damage**. Everything below targets that.

Labels: **[READ]**, **[SNIPPET]**, **[DESIGN]**, **[⚠️ UNVERIFIED]** as in earlier files.

---

## 1. Pin everything by full commit SHA (or digest)

**Why:** in the Trivy incident, tags were force-pushed to malicious commits; workflows that used a tag instead of a full SHA were exposed. [READ] → [CVE-2026-33634 / Rapid7](https://www.rapid7.com/db/vulnerabilities/cve-2026-33634/), [Aqua blog](https://www.aquasec.com/blog/trivy-supply-chain-attack/)

- Mandiant's blueprint says to pin third-party actions by full commit hash and container images by digest, including base, sidecar and init images. [READ] → [Mandiant blueprint](https://cloud.google.com/blog/topics/threat-intelligence/hardening-code-pipelines-and-ci-cd-infrastructure)
- Format: `uses: owner/repo@<40-char-sha> # v1.2.3` (keep the version in a comment). [SNIPPET] → [Eclipse Foundation guidance](https://blogs.eclipse.org/post/mika%C3%ABl-barbero/stop-trusting-mutable-references-how-eclipse-foundation-projects-should-harden)
- Tools to automate: `pinact` (pins), Dependabot/Renovate (bumps SHAs), zizmor `unpinned-uses` (detects). [SNIPPET]
- **Enforce it in policy, not documentation.** GitHub's allowed-actions policy has a checkbox to require full-length SHA pinning; unpinned workflows fail. Admins can also block a specific action or version with a `!` prefix, evaluated last. [READ] → [GitHub changelog, 15 Aug 2025](https://github.blog/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions), [Enterprise docs](https://docs.github.com/en/enterprise-cloud@latest/admin/enforcing-policies/enforcing-policies-for-your-enterprise/enforcing-policies-for-github-actions-in-your-enterprise)
- **Nested actions:** enforcement applies to downstream dependencies too. A pinned action that itself uses an unpinned action will fail under the policy (seen in a real pre-commit/action issue). [SNIPPET] → [pre-commit/action PR #230](https://github.com/pre-commit/action/pull/230)
- **Immutable releases:** once a release is marked immutable, its assets and tag cannot be changed or deleted, and release attestations are added. Aqua said only one trivy-action version survived because of it (per file 06 / earlier research). [READ] → [GitHub changelog](https://github.blog/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions)
- SHA pinning is necessary but **not always sufficient**: poutine's `unpinnable_action` rule flags actions whose pinning does not guarantee immutability. [SNIPPET] → [Eclipse post](https://blogs.eclipse.org/post/mika%C3%ABl-barbero/stop-trusting-mutable-references-how-eclipse-foundation-projects-should-harden)
- Real-world adoption: the Kubernetes project merged a policy requiring SHA pinning on 26 March 2026, one week after the Trivy incident. [SNIPPET] → [kubernetes/community #8911](https://github.com/kubernetes/community/pull/8911)

## 2. Triggers: `pull_request`, never `pull_request_target`

- The Trivy root cause was a `pull_request_target` workflow exploit. [SNIPPET] → [Snyk analysis](https://snyk.io/articles/trivy-github-actions-supply-chain-compromise/)
- Google's July 2026 guidance lists abuse of `pull_request_target` to get secrets and write permissions as an initial vector in the February–May 2026 campaign. [READ via file 01] → [GTIG mitigation guidance](https://cloud.google.com/blog/topics/threat-intelligence/mitigation-guidance-for-supply-chain-compromise)
- `pull_request` from forks gets no secrets. [⚠️ UNVERIFIED in this session; this is standard GitHub behavior, confirm in GitHub docs.]
- zizmor flags dangerous triggers. [READ] → [WordPress GitHub Actions standard](https://developer.wordpress.org/coding-standards/wordpress-coding-standards/github-actions/?output_format=md)

## 3. Least privilege

- Top of every workflow: `permissions: contents: read`. Grant extra scopes per job only (for example `security-events: write` only in the SARIF upload job). Example fix seen in a real zizmor cleanup PR: scope `issues: write` to the job, not the workflow. [SNIPPET] → [tsvikas/python-template PR #20](https://github.com/tsvikas/python-template/pull/20)
- `actions/checkout` with `persist-credentials: false` (zizmor `artipacked`). [SNIPPET] → [zizmor changelog](https://build.opensuse.org/projects/home:lalala123/packages/zizmor/files/zizmor.changes?expand=0)
- **No cloud credentials in scan jobs.** Static scanning does not need AWS. If a Terraform plan needs credentials, use OIDC short-lived tokens in a separate job (Mandiant: OIDC instead of persistent secrets, read-only/null permissions by default). [READ] → [Mandiant blueprint](https://cloud.google.com/blog/topics/threat-intelligence/hardening-code-pipelines-and-ci-cd-infrastructure)
- Use GitHub Apps or fine-grained tokens, not classic PATs; the blueprint notes GitHub App tokens expire after one hour. [READ, same source]

## 4. Script injection: never put untrusted input in `run:`

- `${{ github.event.pull_request.title }}` inside `run:` is interpolated before the shell runs, so an attacker who controls the title controls the command. Pass values through `env:` and read `$VAR`. Same for `actions/github-script`: use `process.env`. [READ] → [WordPress standard](https://developer.wordpress.org/coding-standards/wordpress-coding-standards/github-actions/?output_format=md)
- zizmor's `template-injection` audit finds this and can auto-rewrite some cases. [SNIPPET]

## 5. Egress control: assume the scanner is hostile

- **Harden-Runner** (StepSecurity) restricts outbound traffic to an allow-list; in `egress-policy: block` mode, connections to endpoints not on `allowed-endpoints` are blocked, at DNS and network layers. [READ] → [Egress filtering docs](https://docs.stepsecurity.io/harden-runner/filter-outbound-network-traffic-to-allowed-endpoints)
- **Rollout:** start in `egress-policy: audit`, check the Insights page and Recommended Policy for the endpoints your job actually uses, then switch to `block`. [READ] → [Blocked endpoint guide](https://docs.stepsecurity.io/start-here/guides/how-to-fix-a-blocked-endpoint-in-your-workflow)
- It also has a Global Block List of domains/IPs tied to active supply-chain attacks, enforced even in audit mode. [READ] → [Harden-Runner docs](https://docs.stepsecurity.io/github-actions/harden-runner)
- **Caveats:** it is a vendor product that sends runtime telemetry to StepSecurity; several features sit behind plans [⚠️ UNVERIFIED which]. Harden-Runner is itself a pinned third-party action, so pin it too. Alternative: self-hosted ephemeral runners behind your own egress firewall (Mandiant recommends ephemeral single-use runners with approved-endpoint egress). [READ]
- **Why it matters for this incident class:** Microsoft's detection of the Trivy attack was about curl exfiltration from the runner; an egress block stops that even if the code runs. [SNIPPET] → [Microsoft blog](https://microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise)

## 6. Acquire scanners safely

- Prefer: **a release binary with checksum/signature verification**, or a **container pinned by digest** (`image@sha256:...`). Mandiant: no "curl to bash"; vendor containers by SHA-256 digest. [READ]
- Where a project publishes provenance (cosign signatures, SLSA attestations, GitHub attestations), verify them before running. OSV-Scanner's repo advertises a SLSA 3 badge. [SNIPPET] → [osv-scanner README](https://github.com/google/osv-scanner)
- Wait before adopting new scanner versions: apply a **cooldown** (3–7 days, see file 10) to scanner updates too. A bad release is often caught within hours; the Trivy window on the binary was about 3 hours. [READ] → [OSV entry](https://osv.dev/vulnerability/GHSA-69fq-xp46-6x23)
- Keep a `tools.lock` file: tool, version, digest, source URL, owner, review date (Microsoft's "approved tools" idea, file 03). [DESIGN]
- Mirror vulnerability databases on a schedule (OSV-Scanner has `--offline` with a downloaded DB) so runs do not depend on live network. [READ] → [osv-scanner README](https://github.com/google/osv-scanner)

## 7. Isolation and caches

- Separate jobs: scan jobs (read-only, no secrets), report job (artifact only), and any deploy/release job in a different workflow with its own permissions. [DESIGN, from Mandiant]
- **Cache poisoning:** do not share caches between untrusted PR runs and trusted branches; reject cache writes from forks. [READ] → [Mandiant blueprint]. Simplest option: no caching in the security workflow at first.
- Install package-manager scripts disabled where you install JS dependencies in the pipeline: `ignore-scripts=true`. [READ] → [GTIG guidance]

## 8. Scan the pipeline with the pipeline

- Job 1 of the architecture (file 08) runs **zizmor** on `.github/workflows/**`; add an online-audit token for known-vulnerable-action and impostor-commit checks (rate limits apply; Grafana noted GitHub API limits when running online checks at scale). [READ] → [Grafana](https://grafana.com/blog/how-to-detect-vulnerable-github-actions-at-scale-with-zizmor)
- Use `forbidden-uses` style rules to block known-bad actions in CI as well as the org-level `!` blocklist. [SNIPPET, Grafana]
- **CODEOWNERS** on `.github/workflows/**` and the security config, so a PR cannot weaken the pipeline without a security reviewer. Make sure the **PR cannot change its own gate**: run the gate from the base branch's trusted config, or use a required workflow. [DESIGN] [⚠️ UNVERIFIED: GitHub required-workflow/ruleset availability on your plan.]

## 9. Branch and repo protection
Mandiant: zero direct pushes to main branches, peer review plus passing CI, admin bypass off, force-push restricted and monitored. [READ] Apply to `develop` and `main`.

## 10. Detection and response
- Keep workflow run logs long enough to answer "did we run X on date Y?" (the Trivy guidance asked defenders to check logs from 19–20 March). [READ] → [Rapid7](https://www.rapid7.com/db/vulnerabilities/cve-2026-33634/)
- Alert on edits to workflow files and on new triggers like `repository_dispatch` (GTIG). [READ]
- **IR rule from the incident: rotate all credentials atomically**; partial rotation let the attackers back in. [READ] → [GHSA](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
- Maintain an **ABOM** (inventory of every third-party action and which artifacts it builds). [READ] → GTIG guidance

## Checklist (copy into your repo)
- [ ] All actions pinned by full SHA; org policy enforces it
- [ ] `permissions: contents: read` at top of each workflow
- [ ] `pull_request` only; zizmor clean
- [ ] No cloud creds or long-lived secrets in scan jobs
- [ ] Harden-Runner (or equivalent egress control) in block mode after audit
- [ ] Scanner binaries/containers verified by checksum/signature/digest
- [ ] `tools.lock` with review dates; cooldown on updates
- [ ] CODEOWNERS on workflows and security config
- [ ] Gate fails closed
- [ ] Run logs retained; rotation runbook written

## Caveats
- Harden-Runner and similar tools are third-party dependencies too; this is risk reduction, not elimination.
- I did not test any of these settings in your repo.
