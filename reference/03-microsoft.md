# 03. Microsoft: A Mandatory Lifecycle with Approved Tools

Microsoft's public documentation focuses on process enforcement: a required lifecycle (SDL), a published list of approved tools, automated checks in the commit pipeline, a separate human reviewer, and component governance for open-source dependencies.

---

## The SDL in five phases

Source: [Security development and operations overview, Microsoft Learn](https://learn.microsoft.com/en-us/compliance/assurance/assurance-security-development-and-operation) [READ in full; page updated 2025-11-21 per the page]

- All Microsoft software development teams must follow SDL requirements, and Microsoft updates it for the threat landscape, best practices and regulations. [same source]
- Five phases: **requirements, design, implementation, verification, release**. Security-relevant questions are asked at requirements (does it collect sensitive data, accept untrusted input, perform sensitive tasks). [same source]
- Implementation is verified through **manual code review, automated security tooling and penetration testing**; before release, new features and material changes get a final security and privacy review. [same source]
- Deeper SDL description: [Microsoft Security Development Lifecycle](https://learn.microsoft.com/en-us/compliance/assurance/assurance-microsoft-security-development-lifecycle) [link seen, not opened].

## Controls that run in the pipeline

**A published list of approved tools**, with built-in security checks that run automatically in Microsoft build pipelines. [same source]

**Manual review gate:** before code is checked into a release branch, a separate reviewer must review it. Reviewers can block check-in, and their approval is required to proceed. [same source]

**Automated tools are built into the commit pipeline**, analyzing code at check-in and when builds are compiled; examples named are static analysis for common flaws and credential scanners for embedded secrets. **Issues found must be fixed before a build can pass security review and be approved for release.** [same source]

**Tool categories** (SDL tool automation module): static code analysis (including credentials in code), binary analysis on each build, and **encryption scanning**: developers are limited to approved crypto modules, enforced by scanning source and runtime behavior. [READ] → [Explore SDL security tool automation](https://learn.microsoft.com/en-us/training/modules/audit-security-development-operation/security-tool-automation)
- Most static analysis tools are integrated into the commit pipeline; some are also in the developer environment to catch unsafe functions while coding. [same source]

## Tools Microsoft lists publicly

Source: [Microsoft SDL tools and resources](https://www.microsoft.com/en-us/securityengineering/sdl/resources) [SNIPPET]

| Tool | Purpose (per the page) |
|---|---|
| CodeQL | Semantic code analysis; query code as data and find variants of a vulnerability |
| CredScan | Microsoft-built tool to find credential leaks in source and config |
| BinSkim | Checks binaries are built with SDL-required protections |
| DevSkim | Inline IDE security analysis |
| Application Inspector | Analyzes source to describe features/characteristics of a program |
| Roslyn analyzers | Build-time and live-as-you-type analysis for .NET |
| Threat Modeling Tool | Create and analyze threat models |
| Attack Surface Analyzer | Highlights changes in system state / attack surface |
| Secure DevOps Kit for Azure | Scripts/automation for Azure subscription and resource security |

(Some tools on the page are legacy; the page has a "Legacy archive" section.)

## Open-source governance: Component Governance (CG)

Source: same overview page [READ]
- Four goals: know which open-source components are in use; know where and how; know whether they have vulnerabilities; respond properly when they do.
- Engineering teams own the security of all open-source in their products. CG automates detection, legal workflows and alerting; automated tools scan builds, discovered components are registered and sent for business and security review, and issues are resolved before approval for deployment.

## Continuous SDL (2024)

Source: [Evolving the Microsoft SDL: how continuous SDL can help you build more secure software](https://www.microsoft.com/en-us/security/blog/2024/03/07/evolving-microsoft-security-development-lifecycle-sdl-how-continuous-sdl-can-help-you-build-more-secure-software/) [SNIPPET]
- SDL is 20 years old; Microsoft now measures security state more frequently throughout the lifecycle, with data from code-analysis tools like CodeQL feeding a compliance engine that triggers actions.
- In CodeQL pilot deployments, 92% of action items were resolved in a timely fashion, and CodeQL onboarding among pilot services rose 77% (Microsoft's numbers).

## Compliance mapping (why it matters to you)

The overview page maps SDL controls to external audits (ISO 27001/27017, SOC 1/2/3, FedRAMP), for example SOC control names for methodology, documented security requirements, test/production segregation, **malware scans on source code builds** and a semi-annual SDL review. [READ, same source] If you ever need to show an auditor your pipeline, this is the shape of evidence they expect.

---

## What to copy [DESIGN]

| Microsoft practice | Your equivalent |
|---|---|
| Approved-tools list | A `tools.lock` file in the pipeline repo listing each scanner, pinned version/digest, owner and review date |
| Findings must be fixed before release | Blocking gate with expiring, reviewed exceptions |
| Separate human reviewer | Branch protection requiring a reviewer who isn't the author; CODEOWNERS for IaC and workflow files |
| Credential scanner in the commit pipeline | Gitleaks/TruffleHog (⚠️ UNVERIFIED in this research; see file 07) |
| Component Governance | SBOM + OSV on every build; track open-source inventory |
| Encryption scanning | Semgrep rules for weak crypto; IaC rules for unencrypted storage |
| Continuous measurement | Store each run's JSON results; trend counts over time |

## Caveats
- Microsoft's public SDL material is high-level; it doesn't publish its internal rule sets or thresholds.
- Several tools are .NET/Windows-centric and less relevant to Python/React/Terraform.
