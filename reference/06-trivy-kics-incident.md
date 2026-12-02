# 06. The March 2026 Trivy / KICS Compromise (TeamPCP)

This is the incident that makes "the scanner itself can be the attack" real. Read it before choosing tools. Labels: **[READ]** = I saw the page text in search; **[SNIPPET]** = search excerpt only; **[DESIGN]** = my recommendation; **[⚠️ UNVERIFIED]** = not confirmed.

---

## 1. What happened (timeline)

**Root cause: a `pull_request_target` workflow flaw in Trivy's CI, then non-atomic credential rotation.** [SNIPPET] → [Snyk analysis](https://snyk.io/articles/trivy-github-actions-supply-chain-compromise/)
- Snyk's summary says the attackers got credentials during a first compromise on 1 March, which itself came from a `pull_request_target` workflow exploit.
- Cyberscoop says that in late February TeamPCP exploited a misconfigured workflow in Trivy and stole a service-account token. [SNIPPET] → [CyberScoop, Aug 2026](https://cyberscoop.com/teampcp-cybercrime-arrests-supply-chain-attacks/)

**Credential rotation was not atomic.** [READ] → [GitHub Advisory GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
- The advisory says the 19 March incident continues the attack that began in late February, and that after the 1 March disclosure the credential rotation did not revoke everything at once.

**19 March 2026: tags force-pushed, binary poisoned.** [READ] → [Aqua blog: Trivy supply chain attack](https://www.aquasec.com/blog/trivy-supply-chain-attack/)
- About 17:43 UTC the attacker force-pushed 76 of 77 version tags in `aquasecurity/trivy-action` and all 7 tags in `aquasecurity/setup-trivy`, pointing trusted references at malicious commits.
- About 20:38 UTC the Trivy team identified and contained it; safe versions and indicators of compromise were published on 20 March.
- Note: Snyk and some other writers say "75 of 76 tags"; Aqua/NVD say "76 of 77". Small counting differences between sources; the point is the same.

**Exposure windows.** [READ] → [OSV entry for GHSA-69fq-xp46-6x23](https://osv.dev/vulnerability/GHSA-69fq-xp46-6x23)

| Component | Start (UTC) | End (UTC) | Duration |
|---|---|---|---|
| trivy binary v0.69.4 | 2026-03-19 18:22 | ~21:42 same day | ~3 hours |
| trivy-action | 2026-03-19 ~17:43 | 2026-03-20 ~05:40 | ~12 hours |
| setup-trivy | 2026-03-19 ~17:43 | ~21:44 same day | ~4 hours |

**22 March:** the advisory also reports malicious Trivy v0.69.5 and v0.69.6 Docker Hub images. [READ, same OSV page]

**CVE and severity.** The incident is tracked as CVE-2026-33634 and the GitHub advisory is rated Critical (CVSS v4 9.4). [SNIPPET] → [Rapid7 CVE page](https://www.rapid7.com/db/vulnerabilities/cve-2026-33634/), [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-33634)

**What the malware did.** The payload was a credential stealer: Snyk-linked coverage describes a stage-1 loader on the poisoned binary, and Microsoft documents detection of "possible data exfiltration using curl" from infected Trivy runs. [SNIPPET] → [Microsoft Security Blog, 24 Mar 2026](https://microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise)

---

## 2. KICS and the wider campaign

**KICS is Checkmarx's IaC scanner, not Aqua's.** GitLab's write-up lists "an infrastructure-as-code (IaC) security scanner (Checkmarx KICS)" among March victims. [SNIPPET] → [GitLab: Pipeline security lessons from March supply chain incidents](https://about.gitlab.com/blog/pipeline-security-lessons-from-march-supply-chain-incidents/). (One Aqua update calls it "Aqua's IaC scanner"; I believe that is a wording error, so I follow GitLab and Checkmarx's own naming.)

**KICS GitHub Action compromised 23 March.** SOCRadar reports `checkmarx/ast-github-action` and `checkmarx/kics-github-action` carrying TeamPCP-linked credential-stealer logic around 23–24 March. [SNIPPET] → [SOCRadar](https://socradar.io/blog/teampcps-checkmarx-github-actions-attack/). Wiz found the parallel KICS action compromise first: [Wiz advisory](https://www.wiz.io/blog/teampcp-attack-kics-github-action).

**Second KICS wave, 22 April.** SANS ISC reports the KICS Docker Hub repository was compromised on 22 April after a 26-day pause. [SNIPPET] → [SANS ISC Update 008](https://isc.sans.edu/diary/rss/32926). Trend Micro covers the April KICS case too: [Trend Micro analysis](https://www.trendmicro.com/es_mx/research/26/e/analyzing-teampcp-supply-chain-attacks.html).

**Cascade, not one-off.** Between 19 and 31 March, attackers hit Trivy, KICS, LiteLLM (24 March) and axios (31 March). [SNIPPET] → [GitLab blog](https://about.gitlab.com/blog/pipeline-security-lessons-from-march-supply-chain-incidents/). Singapore's CSA advisory lists affected versions for Trivy, LiteLLM and Telnyx: [CSA SG AD-2026-001](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-001).

**Arrests.** In August 2026 Australian authorities arrested two alleged TeamPCP members; reporting says the attacks hit 1,000+ organizations. [SNIPPET] → [BleepingComputer](https://www.bleepingcomputer.com/news/security/australia-arrests-alleged-teampcp-hackers-behind-supply-chain-attacks/)

**Cloud Security Alliance framing: "reflexive supply chain".** Deploying a scanner adds a new dependency: the scanner. The more you protect, the more valuable the monitoring tool becomes as a target. [SNIPPET] → [CSA research paper (unofficial, AI-assisted)](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/04/AI-supply-chain-security-toolchain-compromise-v1.0-csa-styled.pdf)

---

## 3. What Checkov did and did not suffer

- I searched for a 2026 compromise of Checkov and **found none**. Results were about Trivy, KICS, LiteLLM and others. [⚠️ Absence of results is not proof of safety.]
- Checkov did have an older code-execution bug: **CVE-2021-3035**, unsafe deserialization of Terraform files in Checkov 2.0 versions before 2.0.26 (a later CVE entry lists a fix at 2.0.139). The vendor workaround said not to run Checkov on Terraform from untrusted sources or pull requests. [READ] → [CVE record](https://cve.circl.lu/vuln/cve-2021-3035), [Palo Alto advisory](https://security.paloaltonetworks.com/CVE-2021-3040)
- **Why this matters for you [DESIGN]:** your pipeline scans PR code, which is untrusted. Any scanner that parses PR files is a parser attack surface. Run scanners in a sandbox with no secrets, which also covers parser bugs like this.

---

## 4. Lessons for your pipeline

| Lesson | Evidence | Your control (see file 09) |
|---|---|---|
| Tags are mutable | 76/77 tags re-pointed | Pin every action by full SHA |
| `pull_request_target` is the original sin | Snyk/GTIG root cause | Never use it for PR scans |
| Rotation must be atomic | GHSA advisory | If a tool is hit, revoke all creds at once, not one by one |
| Scanner runs in your trust boundary | CSA "reflexive" paper | No secrets in scan jobs; egress block |
| Exfil needs network | Microsoft detection of curl exfil | Harden-Runner egress allowlist |
| Check logs for the window | Aqua/Rapid7 guidance | Keep run logs; search 19–20 March 2026 runs |
| A "safe" scanner can change | Two waves (March, April) | Re-review the tool list on a schedule |

## 5. If you ever used Trivy or KICS in a workflow

1. Search workflow runs of 19–20 March 2026 for `aquasecurity/trivy-action` and `setup-trivy`, and of 23–24 March / 22 April for KICS.
2. Look for a repo named `tpcp-docs` in your GitHub org (an indicator listed in the CVE guidance). [SNIPPET] → [Rapid7](https://www.rapid7.com/db/vulnerabilities/cve-2026-33634/)
3. Rotate every secret that those runs could read, all at once.
4. Check for typosquats of Trivy (a researcher write-up is referenced on the NVD page: [rosesecurity.dev](https://rosesecurity.dev/2026/03/20/typosquatting-trivy.html)).

## Caveats
- Reporting differs in small details (tag counts, which vendor owns KICS). I cite the primary advisory where I could.
- I did not open every vendor blog in full; most citations here are search excerpts.
