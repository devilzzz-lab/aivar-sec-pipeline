# 02. Meta: Building Your Own Analyzers (Zoncolan and Pysa)

Meta's published approach is the opposite of "buy one scanner". Security engineers and static-analysis engineers build analyzers together, encode every learned vulnerability class as a rule, and run them on every code change.

---

## Zoncolan (Hack/PHP-family code)

Source for this section: [Zoncolan: How Facebook uses static analysis to detect and prevent security issues (Aug 2019)](https://engineering.fb.com/2019/08/15/security/zoncolan/) [READ in full]

**Scale:** more than 100 million lines of Hack, changed thousands of times per day; the whole codebase can be analyzed in under 30 minutes from a cold start. [same source]

**Technique:** abstract interpretation. It builds a control-flow graph and call graph, summarizes each function, and follows all branches (a test follows one path; static analysis evaluates all paths at once). [same source]

**Rules are source → sink pairs.** A source is where untrusted data enters; a sink is where it must not end up. When a flow matches, the tool emits a full trace from source to sink. [same source]

**How rules get created and promoted** [same source]
1. Security engineers studied past vulnerability reports (bug bounty included), root causes and fixes to decide which classes suit static analysis.
2. For each new rule, a security engineer evaluates initial results and tunes away false positives.
3. When precise enough, the rule is promoted to the main list and runs on every code change.
4. Rules double as documentation of issue classes and can inform better libraries/frameworks that eliminate whole classes of bugs.

**Results reported for 2018** [same source]
- Helped find and triage 1,100+ issues rated "significant" or higher.
- 46% flagged directly to code authors (typically before landing); 33% triaged by the security on-call before landing; 21% reported to security engineers after landing, typically when a new rule was run across the whole codebase.

**Stated reasons for success:** high signal-to-noise, speed, extensibility, and a low false-negative rate, achieved by focusing on issue classes that suit static analysis. It complements bug bounty, security reviews and design reviews rather than replacing them. [same source]

---

## Pysa (Python, used for Instagram's server code)

Source for this section: [Pysa: An open source static analysis tool (Aug 2020)](https://engineering.fb.com/2020/08/07/security/pysa/) [READ in full]; project docs: [pyre-check.org Pysa basics](https://pyre-check.org/docs/pysa-basics.html), code: [facebook/pyre-check](https://github.com/facebook/pyre-check/) [links seen in the article, not opened]

**What it is:** a taint-flow analyzer built on the Pyre type checker; it uses the same algorithms as Zoncolan and shares some code. You define sources and sinks; Pysa computes summaries across function calls and reports when a source reaches a sink. [same source]

**Deployment at Meta**
- On a proposed change to Instagram's codebase, results come back in about an hour (compared with weeks or months of manual review). [same source]
- Results go either directly to the developer or to security engineers, depending on the issue type and its signal-to-noise ratio. [same source]
- Meta open-sourced Pysa with taint definitions for Django and Tornado so it can find issues in projects using those frameworks from the first run. [same source]

**False positives vs negatives** [same source]
- Pysa was built to avoid false negatives, accepting more false positives, but too many false positives cause alert fatigue.
- Two tuning tools: **sanitizers** (stop following a flow after a function/attribute) and **features** (metadata attached to flows, used to filter results later without removing them from the analysis).

**Reported results (first half of 2020)** [same source]
- Pysa detected **44%** of the issues Meta's engineers found in the Instagram server codebase.
- It detected **330 unique issues** in proposed code changes: **49 (15%)** were significant; **131 (40%)** were real but with mitigating circumstances; **150 (45%)** were false positives.
- Each detection type is tunable; refined types were moved to report 100% valid issues.

**Limitations Meta states** [same source]
- Only models **data-flow** issues. Example given: it can't ensure an authorization check ran before a privileged operation.
- Dynamic Python features (dynamic imports, method resolution without type info) cause misses; some Python features (for example decorators in the call graph) weren't supported at the time.
- There is no such thing as a perfect static analyzer.

**Newer Meta posts spotted [SNIPPET, titles only, not read]:** "Catching Bugs Before They Land: JiTTesting's Human-on-the-Loop Approach at Full Scale" (29 Oct 2026) on [engineering.fb.com security category](https://engineering.fb.com/category/security/).

---

## Lessons you can apply with open tools [DESIGN]

| Meta practice | What you can do |
|---|---|
| Rules from real incidents/bug-bounty | Write Semgrep rules (or Conftest policies for IaC) for every finding you ever fix. Store them in a rules repo. |
| New rule goes through evaluation before blocking | Soft-fail first, tune, then promote to blocking (Plaid does the same; see file 05). |
| Route by confidence | High-precision rules → comment on PR for the author; noisy rules → security review queue. |
| Pair security + tooling engineers | For a small team: keep a short "rules backlog" and review noisy rules monthly. |
| Don't expect to catch everything | Keep manual review for authorization/logic flaws; Pysa itself can't model those. |

## Caveats
- Zoncolan/Pysa are Meta-scale systems. Pysa is open source and could be used for Python taint analysis, but the effort to set up sources/sinks for your frameworks (FastAPI in your Python projects) is not covered by this article beyond "a few lines of configuration" for new frameworks. [⚠️ I did not verify FastAPI support.]
- The numbers above are Meta self-reports from 2018–2020.
