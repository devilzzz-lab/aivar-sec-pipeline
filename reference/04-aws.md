# 04. AWS: First-Party Guidance for IaC and Pipelines

Because your stack is Terraform, CloudFormation, CDK and Kubernetes on AWS, AWS's own guidance is the most directly relevant. It recommends a set of tools rather than one, and shows a reference architecture that aggregates findings in Security Hub.

---

## 1. AWS Prescriptive Guidance: scan IaC for security problems

**AWS lists the issue classes to catch: over-permissive IAM, open security groups, unencrypted resources, access logs off.** [READ snippet] → [Scan for security vulnerabilities and formatting errors](https://docs.aws.amazon.com/prescriptive-guidance/latest/best-practices-cdk-typescript-iac/security-formatting-best-practices.html)
- Tools named there: **cfn-nag** (CloudFormation security patterns, from Stelligent: [stelligent/cfn_nag](https://github.com/stelligent/cfn_nag)), **cdk-nag** (CDK constructs against rule packs, with suppression and compliance reporting), **TFLint** (errors/deprecated syntax/best practices; may not validate provider-specific issues).
- **The Japanese edition of the same page also recommends Checkov** for Kubernetes, Terraform and CloudFormation static analysis, with JSON/JUnit XML/CLI outputs. [SNIPPET] → [AWS 規範ガイダンス (ja)](https://docs.aws.amazon.com/ja_jp/prescriptive-guidance/latest/best-practices-cdk-typescript-iac/security-formatting-best-practices.html). I did not see Checkov in the English snippet, so check the English page directly.

## 2. AWS DevOps Pipeline Accelerator (DPA) templates

**A reusable-template approach**: standardized pipeline structure, reusable stages and jobs, and integrated security tools. [SNIPPET] → [Using GitLab CI/CD to deploy Terraform, AWS CDK, and CloudFormation templates](https://docs.aws.amazon.com/prescriptive-guidance/latest/devops-pipeline-accelerator/using-gitlab-cicd.html)
- Integrated tools listed: **cdk_nag, AWS CloudFormation Linter (cfn-lint), cfn_nag, Checkov**.
- The pattern is consumers `include` shared pipeline entrypoints per IaC type (Terraform, CDK, CloudFormation), which parallels your "detect which type it is" requirement. This is the same idea as Plaid's shared templates (file 05).

## 3. cdk-nag: rule packs for CDK and CloudFormation

Sources: [cdk-nag repo](https://github.com/cdklabs/cdk-nag), [AWS DevOps blog on cdk-nag](https://aws.amazon.com/blogs/devops/manage-application-security-and-compliance-with-the-aws-cloud-development-kit-and-cdk-nag), [AWS pattern: check CDK apps or CloudFormation templates with cdk-nag](https://docs.aws.amazon.com/prescriptive-guidance/latest/patterns/check-aws-cdk-applications-or-cloudformation-templates-for-best-practices-by-using-cdk-nag-rule-packs.html) [SNIPPET]

- Packs available: **AWS Solutions, HIPAA Security, NIST 800-53 rev 4, NIST 800-53 rev 5, PCI DSS 3.2.1**. You can run several packs against the same app.
- Works through CDK Aspects, so it runs at synth time, which is useful because it sees the constructs, not just the final template.
- It can also check **CloudFormation templates** through the `cloudformation-include` module (per the AWS pattern page).
- **Suppressions need written evidence**: the example error says wildcard IAM permissions lack a suppression with evidence. Suppression and compliance reporting exist, including a CSV report in `cdk.out` listing compliant/non-compliant/suppressed findings with reasons.
- Rule validation failures can also be suppressed under the ID `CdkNagValidationFailure` (per the README).
- **Caveat:** cdk-nag only sees CDK code or CloudFormation templates you load into it. It doesn't scan Terraform.

## 4. AWS CloudFormation Guard (cfn-guard): policy-as-code you control

Sources: [What is AWS CloudFormation Guard?](https://docs.aws.amazon.com/cfn-guard/latest/ug/what-is-guard.html) [READ snippet], [cloudformation-guard repo](https://github.com/aws-cloudformation/cloudformation-guard) [SNIPPET], [2022 GA announcement](https://aws.amazon.com/about-aws/whats-new/2022/06/aws-cloudformation-guard-2-1-available) [SNIPPET]

- A **domain-specific language** for writing policy rules and validating any JSON/YAML data: CloudFormation templates, **CloudFormation change sets**, **Terraform plan in JSON**, Kubernetes configs.
- **It doesn't validate template syntax or allowed property values**; use cfn-lint for that. [same AWS page]
- **No native HCL support**; Terraform is supported via plan JSON. [repo FAQ snippet]
- Has a built-in unit-testing framework for rules, and can run in CI (GitHub Actions for PRs, CodePipeline).
- Can author **CloudFormation Hooks** so rules are enforced before create/update/delete. [AWS doc page]
- Deployment-safety use: validate change sets to block changes that would replace critical resources (example in the docs: renaming a DynamoDB table). [AWS doc page]
- **Rule library caveat**: a 2021 AWS Cloud Ops post says cfn_nag shipped 150+ rules out of the box while Guard 2.0 had about 10 example rules; Guard expects you to write your own, and notes that someone who wants ready-made rules gets immediate value from cfn_nag. [SNIPPET, dated] → [Policy-as-Code for Securing AWS and Third-Party Resource Types](https://aws.amazon.com/pt/blogs/mt/policy-as-code-for-securing-aws-and-third-party-resource-types/). The Guard docs mention an "AWS Rule Registry"; [⚠️ UNVERIFIED how complete it is today].

## 5. AWS reference DevSecOps pipeline (2021) and Security Hub aggregation

Source: [Building end-to-end AWS DevSecOps CI/CD pipeline with open source SCA, SAST and DAST tools](https://aws.amazon.com/blogs/devops/building-end-to-end-aws-devsecops-ci-cd-pipeline-with-open-source-sca-sast-and-dast-tools/) [READ in full; published 21 Jan 2021, so tool choices are dated]; sample code: [aws-samples/devsecops-cicd](https://github.com/aws-samples/devsecops-cicd)

**Flow:** commit → CodePipeline → CodeBuild packages and scans (SCA with OWASP Dependency-Check and SAST with SonarQube or PHPStan, in parallel) → if findings, a Lambda converts results to **AWS Security Finding Format (ASFF)** and posts to **Security Hub**, and uploads the raw results to S3 → if clean, deploy to staging → **DAST with OWASP ZAP** → manual approval → production.

**Ideas worth keeping from it**
- A single pane of glass for findings; Security Hub gives automated remediation hooks (Lambda).
- **Severity mapping** to Security Hub labels: 0 informational, 1–39 low, 40–69 medium, 70–89 high, 90–100 critical. A ready-made normalization scale for your own report.
- **Security of the pipeline** vs **security in the pipeline** are separate concerns: IAM roles, bucket policies, encryption, and Parameter Store for tokens protect the pipeline; the scans secure the code.
- **AWS Config rules to protect the pipeline itself**: one flags CodeBuild projects holding plaintext AWS access keys in environment variables; another checks CloudTrail log-file validation. CloudTrail alerts on pipeline/CodeBuild changes (UpdatePipeline, DeletePipeline, CreateProject, DeleteProject).
- The post recommends linting CloudFormation with cfn-nag when deploying via pipelines, and mentions IAST as a way to combine SAST and DAST.

**What's dated:** SonarQube/PHPStan/WordPress/Elastic Beanstalk are the example choices, not recommendations for your stack.

## 6. CDK bootstrap role: a hidden risk (ADDF guidance)

Source: [ADDF built-in security features](https://docs.aws.amazon.com/prescriptive-guidance/latest/addf-security-and-operations/built-in-security-features.html) [SNIPPET]
- AWS's accelerator integrates cdk-nag into its CDK modules.
- **By default the CDK deployment role created at bootstrap gets AdministratorAccess** (the `cdk-<qualifier>-cfn-exec-role-...` role), which may be too permissive; the page recommends a custom least-privilege policy and separating workloads across accounts per the Well-Architected security pillar.
- **[DESIGN]** Add a pipeline check that flags a CDK bootstrap/cfn-exec role with broad admin permissions in your accounts; it's a classic privilege-escalation path for anyone who can run a deploy.

## 7. Design philosophy from AWS

Source: [Designing a DevSecOps mechanism: best practices](https://docs.aws.amazon.com/prescriptive-guidance/latest/designing-a-devsecops-mechanism/best-practices.html) [SNIPPET]
- Security must be integrated at every stage; automated checks belong in CI/CD.
- If the mechanism's approach (prescriptive vs advisory) doesn't match the organization's culture, it won't be adopted. This matches Plaid's lesson on soft-fail rollout.

---

## What to copy [DESIGN]

| AWS practice | Your action |
|---|---|
| Multiple tools by IaC type | Detect type → run the matching tools |
| cdk-nag packs | Run `AwsSolutions` + one compliance pack in CDK synth |
| cfn-lint (syntax) + cfn-guard/cfn-nag (policy) | Two-stage CloudFormation checks |
| Terraform plan JSON checks | `terraform show -json` → cfn-guard or Conftest |
| Security Hub normalization | Reuse the severity bands in your `report.md` |
| Config/CloudTrail guards on the pipeline | Optional later: alert on CodeBuild/workflow changes |
| Least-privilege CDK exec role | Add as a custom policy |

## Open items I could not verify
- Whether Checkov appears on the English version of the AWS IaC scanning page.
- Current state of the Guard "AWS Rule Registry".
- Whether AWS now recommends something newer than the 2021 reference pipeline's tools.
