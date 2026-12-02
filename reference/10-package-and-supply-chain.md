# 10. Package Vulnerabilities and Supply-Chain Checks

Your requirement: for every package or tool you use, find known security issues, and say whether each is already fixed or still affects **your version**. You also asked to "scan their official GitHub repo". You do not need to scrape repos; vulnerability databases already do that mapping. This file explains how.

Labels: **[READ]**, **[SNIPPET]**, **[DESIGN]**, **[⚠️ UNVERIFIED]**.

---

## 1. The core idea: match your exact version to advisory ranges

**OSV (Open Source Vulnerabilities)** records each vulnerability with affected version ranges (and commit hashes) per ecosystem. Google says the OSV schema reduces false positives compared with name-only matching. [READ via file 01] → [GTIG guidance](https://cloud.google.com/blog/topics/threat-intelligence/mitigation-guidance-for-supply-chain-compromise)

**OSV-Scanner** is the officially supported front-end to the OSV database. It connects your project's dependency list to the vulnerabilities affecting them. [READ] → [google/osv-scanner](https://github.com/google/osv-scanner)
- Languages named in the README include Python, JavaScript, Go, Java, Rust, Ruby, PHP and others. [READ, same source]
- Source scan: `osv-scanner scan source -r /path`. Container image scan: `osv-scanner scan image name:tag`. [READ]
- V2 (March 2025) added layer-aware scanning for Debian, Ubuntu and Alpine images, and lockfile support such as `uv.lock` (Python) and `bun.lock`. [READ] → [Google blog: OSV-Scanner V2](https://blog.google/security/announcing-osv-scanner-v2-vulnerability/)
- **Offline mode:** `--offline --download-offline-databases` scans against a local DB, so no network after download. Useful for a mirrored, hash-checked DB. [READ → README]
- **Call analysis** can show whether a vulnerable function is actually used. The README says it is optional and reduces false positives. [READ] Languages: per Google's own post cited in file 10 of the earlier summary, Go (on by default) and Rust (experimental) [⚠️ UNVERIFIED this session; check the current OSV docs]. **Python and JavaScript reachability is not covered by this free tool**; Semgrep Supply Chain offers reachability as a paid feature (Lyft's case, file 05).
- **Guided remediation** suggests upgrades; it is experimental and supports npm (`package-lock.json` in-place, `package.json` relock) and Maven (`pom.xml` override). [READ] Python is not listed there.
- **License checks** exist via deps.dev data (`--licenses`). [READ]

### What your report should show for each dependency finding
| Field | Where it comes from |
|---|---|
| Package + **installed version** (from the lockfile) | OSV-Scanner output |
| Advisory IDs (GHSA, CVE, PYSEC, OSV) and links | OSV |
| **Affected range** | OSV record |
| **Fixed in version(s)** | OSV record, when present |
| Verdict: *affected* / *not affected* | Version in range or not |
| Exploit signals: in CISA KEV? | [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (Mandiant recommends using it to prioritize [READ]) |
| Reachable? | Only where call analysis exists; otherwise show "unknown", not "no" |

**Honest limits [DESIGN]:** if a project fixed a bug in its Git repo but never filed an advisory, no database knows. "Scan the official GitHub repo for issues" would mean reading issue trackers and commits, which is noisy and unreliable. Better proxies: OpenSSF Scorecard (project practices), the project's `SECURITY.md`, its security advisories tab, and release cadence.

## 2. Use two or more databases
- Run **OSV-Scanner** on lockfiles in PRs and **Grype** on built images; the databases differ and catch different things (summary from earlier turn, vendor/community source). [SNIPPET] [⚠️ UNVERIFIED current overlap]
- Add **pip-audit** for Python and `npm audit` for JS as native cross-checks.
- Add GitHub's **dependency-review-action** to flag packages newly added or changed in the PR itself. [SNIPPET from earlier turn]
- Dedupe in the aggregator by advisory alias (a GHSA, a CVE and a PYSEC entry can describe the same bug).

## 3. Check the tools you use in the pipeline, too
Run OSV-Scanner on the pipeline repo's own lockfiles (the aggregator, any helper scripts), and keep an **ABOM**: every third-party action with its pinned SHA, who owns it, and when it was last reviewed. [READ → GTIG guidance]

## 4. Compromised-version problem: malicious packages are not CVEs
Vulnerability databases track bugs; **malicious package releases** (like the poisoned Trivy 0.69.4 or LiteLLM 1.82.7/1.82.8) are a different problem.
- OpenSSF statistics cited by Google show malicious open-source packages rose 1,444% from 2024 to 2025. [READ via GTIG] → [OpenSSF malicious-packages stats](https://ossf.github.io/malicious-packages/stats/)
- OSV does include the OpenSSF malicious-packages feed as `MAL-` records [⚠️ UNVERIFIED this session; confirm on osv.dev]. OSV-Scanner will then flag them, but only after someone reports them.
- Singapore CSA's advisory listed affected versions across Trivy, LiteLLM and Telnyx in the March 2026 campaign. [SNIPPET] → [CSA SG AD-2026-001](https://www.csa.gov/alerts-and-advisories/advisories/ad-2026-001) *(use the URL from file 06; it is on `csa.gov.sg`)*
- GTIG: axios was compromised in March 2026 through a maintainer account takeover; malicious versions were removed in about three hours, but the package has 100M+ weekly downloads, so a short window can still hit many builds. [READ via file 01]

## 5. Cooldowns (don't install brand-new releases)

| Source | Recommendation |
|---|---|
| Mandiant blueprint, 24 Sep 2026 | Minimum release age of **7 days** [READ in file 01] |
| GTIG guidance, 30 Jul 2026 | At least **24 hours** for npm/pnpm `minimumReleaseAge`; update old package managers because they silently ignore the setting [READ in file 01] |
| Dependabot (per Google) | Default **3-day** cooldown before version-update PRs [Google's characterization; page not opened] → [GitHub blog](https://github.blog/security/supply-chain-security/the-case-for-a-cooldown-why-dependabot-now-waits-before-issuing-version-updates/) |
| PyPI (per Google) | Rejects new files on releases older than 14 days → [PyPI blog](https://blog.pypi.org/posts/2026-07-22-releases-now-reject-new-files-after-14-days/) [not opened] |
| npm v12 (per Google) | Lifecycle scripts disabled by default → [GitHub changelog](https://github.blog/changelog/2026-06-09-upcoming-breaking-changes-for-npm-v12/) [not opened] |

**[DESIGN] default:** 3–7 days for normal updates; **urgent security fixes bypass the cooldown** through a documented manual path (otherwise cooldown delays real patches). Apply it to Renovate/Dependabot, to scanner updates (file 09), and to GitHub Actions bumps. Plaid and others also run new controls in soft-fail first (file 05).

## 6. Dependency pinning and install hygiene
From the Mandiant blueprint [READ]:
- Exact versions and verified lockfiles; no `^`, `~`, `*` ranges in production manifests.
- No "curl to bash"; vendor containers by SHA-256 digest.
- `ignore-scripts=true` (npm) with allow-lists (pnpm `onlyBuiltDependencies`).
- Python: don't pull straight from public PyPI; configure a vetted private `--index-url` (GTIG). Private-first resolution avoids **dependency confusion**. Shopify wrote up fixing dependency confusion across 600+ Ruby apps (file 05). [SNIPPET]
- Hash-pinned Python installs (`pip install --require-hashes`) [⚠️ UNVERIFIED in this session; standard pip feature, check the pip docs].

## 7. SBOM, VEX and re-scanning
- Generate an SBOM (CycloneDX or SPDX) per build and tie it to the artifact digest as a signed attestation. [READ → Mandiant blueprint] Tool: **Syft**. [⚠️ UNVERIFIED]
- **VEX** statements record "this CVE does not apply because...", suppressing false positives with evidence. Google's blueprint recommends VEX; OSV-Scanner's V2 post lists VEX support as planned, not shipped. [READ]
- **Re-scan stored artifacts continuously**; a clean image today can have a new CVE tomorrow. The nightly run (file 08) handles this for source and images.

## 8. Package-health signals
OpenSSF **Scorecard** scores a repo's practices (branch protection, signed releases, pinned dependencies). Plaid plans "dependency end-of-life and health scoring" (maintainer activity, age, governance). [READ → file 05] Treat a low score as a prompt for review, not an automatic block. [⚠️ UNVERIFIED Scorecard details this session]

## 9. Suggested dependency gate [DESIGN]
Block when: a dependency has a vulnerability **in your version's range** **and** a fixed version exists **and** (it is in CISA KEV, or severity ≥ High and the code path is reachable or reachability is unknown). Warn otherwise. Expiring suppressions require an owner and a reason.

## Caveats
- OSV coverage differs by ecosystem; a clean OSV result is "no known advisory", not "safe".
- I did not open the three platform-change pages (Dependabot, PyPI, npm v12); they are Google's summary.
- Reachability for Python and React is mostly a paid feature today.
