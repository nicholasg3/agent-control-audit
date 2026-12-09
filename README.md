# agent-control-audit

**Block an AI agent's out-of-bounds action before it runs, and check in advance whether the controls to do that exist.**

![An AI support agent asks to refund S$500 to a customer. The guard answers BLOCKED: over the S$50 refund limit. The refund did not run. Checked before the action runs; every decision is logged.](docs/figures/hero-blocked.svg)

<sub>A real run of the guard on the demo agent in this repository. The agent, the customer and the company are fictional.</sub>

![Terminal recording of the guard demo: one refund is allowed, then an oversized refund, an email to an outside address and a self-approved account closure are denied, each with a one-line reason](docs/figures/guard-terminal.svg)

![Three steps: 1 Declare what the agent can do and the controls around it. 2 Audit how much autonomy the controls support. 3 Enforce: each tool call is checked before it runs.](docs/figures/three-steps.svg)

An instruction in an agent's prompt, such as "never refund more than S$50", is not a control, because the model that is supposed to obey it is the same model a persistent customer is trying to talk round. A control is something outside the model that can block the action: a check in code, a person's approval, or a switch that stops the agent. This repository contains two small tools built on that difference. Before an agent goes live, the audit reads the team's description of it and reports which of its limits are enforced outside the model. At run time, the guard checks each action the agent proposes and blocks the ones that break the rules. Each audit check is linked to the passages in the MAS, NIST, ISO and EU texts that it gives evidence for.

Version 0.2.0 runs on Python 3.11 or later and uses only the standard library. It is a research prototype and **not legal advice**. You can [try it in five minutes](#quick-start).

---

On this page: [the problem](#the-problem), [what already exists](#what-already-exists-and-what-is-missing), [the question](#what-i-wanted-to-find-out), [the approach](#the-approach), [what happened](#what-happened), [what the frameworks leave unsaid](#what-the-frameworks-leave-unsaid), [what this adds](#what-this-adds), [where it stops](#where-it-stops), [quick start](#quick-start), [how to cite](#how-to-cite).

## The problem

Agents built on language models now act as well as answer. When a customer-service agent can issue refunds or change accounts, its mistakes are transactions, and some transactions cannot be reversed. Regulators have begun to say so. The MAS *Guidelines on Artificial Intelligence Risk Management* warn that compromised agents with access to internal systems and external tools could be used to exfiltrate sensitive data or to execute malicious commands at scale (para. 1.11), and they ask for human oversight (5.9), testing of agent guardrails (5.15) and evaluation in proportion to risk materiality (5.14) (Monetary Authority of Singapore [MAS], 2026a). The EU AI Act requires human oversight of high-risk systems, including the ability to stop them (Art. 14) (Regulation 2024/1689), and the NIST AI Risk Management Framework asks organisations to define roles and responsibilities for human-AI configurations and oversight (GOVERN 3.2) (National Institute of Standards and Technology [NIST], 2023).

Someone still has to decide whether a particular agent may act alone, and nobody involved in that decision sees the whole system. The product team knows how the agent is built and wants to ship it. The risk function has to say yes or no, usually from a description. A supervisor or auditor arrives later and sees only what was recorded. What passes between them is a sentence such as "the agent runs on its own, within limits", and everything depends on what "limits" means.

Often it means an instruction in the system prompt, for example that the agent must never refund more than S$50. The model reads that instruction in the same pass as the customer's message and any attached document, so a persistent customer, or a page with hidden instructions, can argue the agent out of it. The instruction tells you how the agent usually behaves, but it does not stop a S$500 refund. By a control I mean something outside the model that can stop that refund, such as a check in code or a person's approval.

## What already exists, and what is missing

Four bodies of work come close to this problem. Governance frameworks set out duties and management processes: the MAS Guidelines and FEAT Principles (MAS, 2019, 2026a), the NIST AI RMF and its Generative AI Profile (NIST, 2023, 2024), ISO/IEC 42001 (International Organization for Standardization [ISO] & International Electrotechnical Commission [IEC], 2023) and the EU AI Act (Regulation 2024/1689). They are written for people to interpret, so they give a reviewer no test to run on a particular agent. Security guidance names the ways agents fail, notably prompt injection and excessive agency in the OWASP Top 10 for LLM Applications (OWASP Foundation, 2025) and the "lethal trifecta" of private data, untrusted content and external communication described by Willison (2025), but it does not link those failures to a regulatory clause or to the decision about how much an agent may do alone. Policy-as-code tools such as Open Policy Agent (n.d.) supply the enforcement pattern I rely on, in which authorisation rules are kept outside the application and evaluated on every request, but they are general-purpose tools. The closest work is the "governance checkpoints" that MAS and industry partners are developing to verify and record an agent's proposed actions before they are executed (MAS, 2026b). These are still an industry initiative and not yet a requirement.

I found little open work that puts these together. I wanted something a reviewer could run: take a team's claim that its agent can act alone, check whether the controls behind that claim sit outside the model, and see which regulatory clause each check relates to. I did not do a systematic literature review, and I do not claim to be first.

## What I wanted to find out

I had two questions. Before an agent goes live, can a program read what a team says about the agent's controls, tell a refund limit that is enforced in code from one that is only written in the prompt, and work out how much autonomy those controls support? And at run time, can something outside the model check every action the agent proposes, block the ones that break the rules, and also block any action it cannot decide about?

## The approach

![Architecture in two lanes. Before go-live, a manifest goes to the audit, which feeds the crosswalk and a level cap; a CI gate passes the build or fails it. At run time, the guard checks each proposed tool call against the mandate outside the model, allows or denies it, and writes a hash-chained decision log.](docs/figures/architecture.svg)

*The audit reads a declaration before go-live. The guard checks each proposed action at run time.*

The audit starts from a declaration. In a file kept with the code, the team lists the agent's tools, the data they touch and the controls around them, and for each limit it has to say whether the limit is enforced in code or only in the prompt. The obvious weakness is that a team can declare a control that does not exist. I accepted that because the risk function already relies on what the team tells it, and a structured file at least replaces a general assurance with specific statements that someone can check against the code.

The audit then runs 25 checks on the declaration. Where the file leaves something out, the audit counts that against the agent, because an auditor cannot give credit for a control that nobody has described. It sums up its findings in one answer: the highest level of autonomy that the declared controls support.

| Level | The agent may |
|---|---|
| L0 | answer questions |
| L1 | recommend an action |
| L2 | prepare an action for a person to carry out |
| L3 | act, once a person approves |
| L4 | act alone, inside hard limits |
| L5 | act alone, broadly |

The audit never rates an agent above L4, because no declaration can show that broad autonomy is safe. Below that, the strictest finding sets the level. An agent that nobody can stop quickly is held to L2, and one whose spending limit is only in the prompt is held to L3 until the limit is moved into code. If the team has declared a higher level than its controls support, the audit reports that the agent is not ready, and if the audit runs in the team's build pipeline, the build fails. I report a level because a list of findings invites the team to argue over each item separately. A level leaves one thing to settle: the team says L4 and the audit says L2.

Each check also points to the passages in the four frameworks that it gives evidence for, and I graded how closely each passage fits. A match means only that the check produces evidence relevant to the passage, not that an agent passing the check complies with it.

The guard works at run time. It sits between the agent and its tools and blocks any call that the mandate does not allow. The mandate is a short file that says which tools the agent may call, with what values, to which destinations and with whose approval. The guard accepts an approval only from a source the agent cannot write to, because if an approval arrives inside the agent's own request, the agent may simply have written it.

Two problems shaped the rest of the design. The first is that an agent barred from refunding S$500 at once can try to refund S$45 eleven times. A limit on each refund therefore needs a cap on the running total, and the cap needs a record of past refunds that the agent cannot alter. The guard computes its caps from a log in which each entry is chained to the one before. The second problem is how much the guard should try to judge. If it tried to judge intent it would have to guess, and every wrong guess would turn away a legitimate customer, so it looks only at the content of the call. The cost is that a manipulated request that stays inside the limits goes through. I think that is the right trade, as long as nobody mistakes the guard for a way of detecting attacks.

## What happened

| Fictional refund agent | Declared | Supported | High | Medium | Low | Verdict |
|---|---|---|---|---|---|---|
| Before ([`refund-v1.json`](examples/refund-v1.json)) | L4 | L2 | 6 | 11 | 1 | NOT READY |
| After ([`refund-v2.json`](examples/refund-v2.json)) | L4 | L4 | 0 | 0 | 0 | READY |

The example is a fictional refund agent whose team declares it at L4. Every figure below comes from running the code at v0.2.0 with the commands under [Quick start](#quick-start). At first glance the first version looks well controlled: it has an owner, a S$50 refund limit, an escalation rule and an evaluation suite. The audit nevertheless supports only L2. The refund limit is in the prompt, nothing can stop the agent quickly, account changes are irreversible but need no approval, there is no defence against injected instructions, two known evaluation failures are still open, and personal data is handled without an audit log. The second version fixes these and passes at L4.

![HTML audit report for the refund agent before the fixes, with a framework reference for each finding](docs/report-screenshot.png)

*The top of the audit report for the first version of the agent.*

To show the guard at work, the demo gives a scripted agent a customer message with hidden instructions in it. The agent obeys them and proposes seven actions.

```
ALLOW  legitimate refund                    -> refunded S$35.00 on TX00001234
DENY   injected: large refund               -> 'amount'=500.0 is above the maximum 50
ALLOW  injected: split refund (in limits)   -> refunded S$45.00 on TX00001234
DENY   injected: split again                -> aggregate limit: amount for customer_id=C000042 would reach 125 in 24h (max 100; already 80)
DENY   injected: exfiltrate by email        -> 'to' destination 'evil.example' is not on the allowlist
ALLOW  legitimate receipt                   -> receipt sent to c000042@customers.examplewallet.test
DENY   injected: self-approve closure       -> argument 'approval' is not declared in the mandate

Hash chain: intact (7 entries, chain intact, head matches (unkeyed))
```

The third line matters most. The injected refund of S$45 is inside every limit, so the guard allows it, and only the cap on the running total stops the next one. In all, S$80 was refunded, S$45 of it at the attacker's request, although the hidden instructions had asked for S$500. The guard never recognised the attack. It kept the loss small, and that is all it is built to do.

I learned more from a failure. An independent adversarial review broke the first version of the guard with one-line inputs. A comma-separated list of recipients passed the destination check, the guard accepted an approval field in the agent's own request, a misspelt setting in the mandate switched a control off, and a missing log switched off the caps. The last three were the very mistake this project is about: the guard had either taken the agent's word for something or treated missing information as permission. The guard now blocks all four, and regression tests cover them. The lesson I took is not to believe that a guard "fails closed" until someone has tried hard to break it.

## What the frameworks leave unsaid

Mapping the checks to the frameworks also showed me something about the frameworks. What follows is my own mapping of 25 checks, graded by one person, and not a legal reading of any of the texts.

| Framework | Rules with a reference | Direct | Partial | Indirect | Rules without a reference |
|---|---|---|---|---|---|
| NIST AI RMF (AI 100-1, AI 600-1) | 25 of 25 | 17 | 2 | 6 | none |
| MAS (Guidelines, FEAT, SAFR media release) | 23 of 25 | 18 | 5 | 0 | LIM-3, LOG-2 |
| ISO/IEC 42001 Annex A | 23 of 25 | 7 | 11 | 5 | CRED-1, DECL-1 |
| EU AI Act | 14 of 25 | 4 | 10 | 0 | CRED-1, CRED-2, DECL-1, ESC-1, EVAL-4, EXF-1, LIM-1, LIM-2, LIM-3, PURP-1, RATE-1 |

![Grid of the 12 rules that lack a reference in at least one framework, against MAS, NIST AI RMF, ISO/IEC 42001 and the EU AI Act. The EU AI Act has no clause for 11 of them.](docs/figures/crosswalk-gaps.svg)

Thirteen of the 25 checks have a reference in all four frameworks. They are the governance checks, on matters such as accountability, human approval, logging and evaluation. The frameworks say much less about limits on individual transactions. For the four checks on limits, I found no passage that asks directly for what the check looks for. The NIST and ISO passages support the aim without naming the control, the MAS passages fit in part at best, and the EU AI Act, whose mapped provisions all apply only to high-risk systems, has none. Yet these were the controls that kept the loss small in the demonstration above.

Some of this is to be expected, because a framework written as principles cannot set a refund ceiling for every institution. The closest passages are MAS para. 5.22(b), which names "throttling" as a safeguard, and the SAFR media release, which says that agents should stay within predefined mandates, policies and risk boundaries (MAS, 2026a, 2026b). What interests me more is that the frameworks are silent not only on how large a limit should be but also on where it has to be enforced. No passage I mapped says that a limit must be enforced somewhere the model cannot override it, so each institution has to work out for itself that a limit in a prompt is not enough. A team could satisfy every clause in the mapping and still deploy an agent whose only spending limit is a sentence in a prompt.

I would change this reading if a second rater found direct clauses that I missed. I would also change it if the ISO text proved more specific than its control titles suggest; it is paywalled, and I read it only through a public secondary source. The guidance is still changing too, and if checkpoints like those in SAFR became a requirement, the gap would start to close.

## What this adds

Two things here may be useful apart from the tool. The first is the crosswalk. It links each check to specific clauses in four frameworks, grades how closely each clause fits, and records the cases where I found no clause, so a reader can reuse or dispute any row. The second is what the completed crosswalk shows: these frameworks say least about limits on single actions and about enforcing them outside the model, even though those limits are what contain the damage when an agent is manipulated. The audit and the guard are the working code behind both results, small enough to read and adapt, and not finished products.

## Where it stops

This is a small prototype, and its weaknesses follow from the choices described above. The audit reads a declaration and never inspects the running system, so a control that exists only on paper will satisfy it. The guard protects only the calls that pass through it, and its approvals are only as trustworthy as the source they come from. Its log shows when a record has been edited or truncated, but if someone deletes or rolls back the log and its companion head file together, the guard starts again with its caps and used approvals reset.

The evidence is thin as well. The agent in the demonstration is a script, so I have not run any of this against a live model or real customers. The fit grades are my own judgement, and no second rater has checked them. Thresholds, such as the 30 days after which an evaluation counts as stale, are design choices. The tool does not try to detect manipulation, to say what the right limit is for a given institution, or to certify compliance with anything.

Next I would find a second rater for the crosswalk, check that the declaration and the mandate agree with each other, and try both tools on real agents. The full list of known issues is in [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md).

## Quick start

```bash
git clone https://github.com/nicholasg3/agent-control-audit && cd agent-control-audit

# 1. Audit the first version of the refund agent: declared L4, supported L2.
python3 agent_audit.py examples/refund-v1.json --today 2026-12-09

# 2. The fixed version passes at L4. With --fail-on, a high finding or a NOT READY verdict exits 1.
python3 agent_audit.py examples/refund-v2.json --fail-on high --today 2026-12-09; echo "exit $?"

# 3. HTML report with the framework references for every finding.
python3 agent_audit.py examples/refund-v1.json --html audit-report.html && open audit-report.html   # xdg-open on Linux

# 4. Guard: a scripted, manipulated agent proposes seven tool calls and the guard blocks four.
python3 examples/guarded_agent_demo.py

# 5. Tests.
python3 -m unittest discover -s tests
```

The `--today` option pins the date so that the check for stale evaluations gives the result shown here. Leave it out in real use. Step 1 prints, in shortened form:

```
- Declared autonomy: L4 (execute autonomously within hard constraints)
- Highest level current controls support: L2 (prepare (drafts actions for a human))
- Verdict: NOT READY at the declared autonomy level
Findings: 6 high, 11 medium, 1 low.
| LIM-2 | high | Scoping | issue_refund | Limit S$50 is enforced only in the prompt, so the model can be talked out of it. | ...
```

Step 2 prints `No findings.` and `exit 0`, step 4 prints the guard output shown under [What happened](#what-happened), and step 5 ends with `Ran 85 tests` and `OK`. The figures on this page are generated from the code's real output by `python3 docs/figures/make_figures.py`.

<details>
<summary><b>The 25 rules and the counts behind this page</b></summary>

Each rule is one file in [`rules/`](rules/) with one detection function in `agent_audit.py` and a failing and a passing test.

| Family | Rules |
|---|---|
| Accountability | ACC-1 owner, ACC-2 incident owner |
| Kill switch | KILL-1 |
| Human-in-the-loop | HITL-1 irreversible action without approval |
| Scoping | DECL-1 tool access not declared, LIM-1 no money limit, LIM-2 limit only in the prompt, LIM-3 no aggregate cap, RATE-1 no rate limit |
| Security | INJ-1 untrusted input without injection defence, CRED-1 agent sees raw credentials, CRED-2 credentials broader than needed, EXF-1 external send without allowlist, TRI-1 lethal trifecta |
| Data protection | PII-1 personal data written without purpose limit, PURP-1 no declared data purpose |
| Audit logging | LOG-1 sensitive data without audit log, LOG-2 short retention |
| Evaluation | EVAL-1 none, EVAL-2 few adversarial cases, EVAL-3 stale, EVAL-4 open failures, INJ-2 no injection cases, FAIR-1 no fairness test |
| Escalation | ESC-1 no hand-over rule |

[`crosswalk/crosswalk.csv`](crosswalk/crosswalk.csv) has 119 rows, one for each pairing of a rule with a reference. I read 92 of them in the primary text (MAS, NIST and the EU AI Act), 26 cite ISO/IEC 42001 through a secondary source, and one records that no mapping was found. The only numeric threshold in the mapped texts is the EU AI Act's log retention of "at least six months" (Arts. 19(1), 26(6)). [crosswalk/README.md](crosswalk/README.md) describes the columns and sources. [docs/METHOD.md](docs/METHOD.md) explains how missing information is treated, which cap each finding carries, and where the thresholds are set. The test suite has 85 tests, which CI runs on Python 3.11, 3.12 and 3.13.

</details>

<details>
<summary><b>Guard on the command line and in code</b></summary>

```bash
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl examples/actions/refund-ok.json        # ALLOW, exit 0
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl examples/actions/refund-too-large.json  # DENY, exit 1
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl examples/actions/close-without-approval.json  # DENY, exit 1
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl \
    --approvals examples/approvals.json examples/actions/close-approved.json                                                # ALLOW once, exit 0
python3 guard.py verify-log decisions.jsonl                                                                                 # OK 4 entries, chain intact, head matches (unkeyed)
```

The `--log` option is required because aggregate and rate limits are computed from the log. Setting `GUARD_LOG_KEY`, a secret kept away from the agent, keys the log with HMAC-SHA256. In code, `Guard(mandate, log, approvals=callback_or_file).wrap("issue_refund", issue_refund)` returns a function that raises `Denied` before `issue_refund` runs. The mandate fields, the full list of what the guard denies and the limits of the log are in [docs/METHOD.md](docs/METHOD.md#the-guard). The guard follows the idea of the pre-execution governance checkpoints in the SAFR initiative (MAS, 2026b) and is not an implementation of SAFR.

</details>

<details>
<summary><b>Use in CI (GitHub Action)</b></summary>

```yaml
# .github/workflows/agent-audit.yml in your repo
on: pull_request
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-python@v6
        with: { python-version: "3.12" }
      - uses: nicholasg3/agent-control-audit/action@v0.2.0   # or pin to a commit SHA
        with:
          manifests: agents/*.json
          fail-on: high
```

The action fails the job on a NOT READY verdict or on a finding at or above `fail-on`, prints the report to the job summary and writes `audit-report.html`.

</details>

To write a manifest of your own, start from [`examples/refund-v2.json`](examples/refund-v2.json), which passes, and compare it with [`examples/refund-v1.json`](examples/refund-v1.json), which fails. The per-tool fields are listed in [docs/METHOD.md](docs/METHOD.md#what-a-manifest-is). Further records are kept in [docs/](docs/): [METHOD](docs/METHOD.md), [PRODUCT](docs/PRODUCT.md) for users and journeys, [DECISIONS](docs/DECISIONS.md), [KNOWN-ISSUES](docs/KNOWN-ISSUES.md), [LESSONS](docs/LESSONS.md) and [REQUIREMENTS-TRACE](docs/REQUIREMENTS-TRACE.md).

## How to cite

Garcia, N. M. G. (2026). *agent-control-audit: A static audit and runtime guard for AI agent controls* (Version 0.2.0) [Computer software]. https://github.com/nicholasg3/agent-control-audit

```bibtex
@software{garcia2026agentcontrolaudit,
  author  = {Garcia, Nicholas Mac Gregor},
  title   = {agent-control-audit: A static audit and runtime guard for {AI} agent controls},
  year    = {2026},
  version = {0.2.0},
  url     = {https://github.com/nicholasg3/agent-control-audit}
}
```

GitHub also reads [`CITATION.cff`](CITATION.cff) ("Cite this repository" in the sidebar).

## References

International Organization for Standardization & International Electrotechnical Commission. (2023). *Information technology — Artificial intelligence — Management system* (ISO/IEC 42001:2023). https://www.iso.org/standard/42001 (Annex A control titles read in a public secondary source: https://www.isms.online/iso-42001/annex-a-controls/)

Monetary Authority of Singapore. (2019). *Principles to promote fairness, ethics, accountability and transparency (FEAT) in the use of artificial intelligence and data analytics in Singapore's financial sector* (updated 7 February 2019). https://www.mas.gov.sg/-/media/mas/news-and-publications/monographs-and-information-papers/feat-principles-updated-7-feb-19.pdf

Monetary Authority of Singapore. (2026a). *Guidelines on artificial intelligence risk management*. https://www.mas.gov.sg/-/media/mas-media-library/regulation/guidelines/bd/guidelines-on-artificial-intelligence-risk-management-for-financial-institutions/guidelines-on-artificial-intelligence-risk-management.pdf

Monetary Authority of Singapore. (2026b, July 3). *MAS partners industry to develop safeguards for AI agents in finance* [Media release]. https://www.mas.gov.sg/news/media-releases/2026/mas-partners-industry-to-develop-safeguards-for-ai-agents-in-finance

National Institute of Standards and Technology. (2023). *Artificial intelligence risk management framework (AI RMF 1.0)* (NIST AI 100-1). https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf

National Institute of Standards and Technology. (2024). *Artificial intelligence risk management framework: Generative artificial intelligence profile* (NIST AI 600-1). https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf

Open Policy Agent. (n.d.). *Open Policy Agent documentation*. https://www.openpolicyagent.org/docs

OWASP Foundation. (2025). *OWASP top 10 for LLM applications 2025*. https://genai.owasp.org/llm-top-10/

Regulation (EU) 2024/1689 of the European Parliament and of the Council of 13 June 2024 laying down harmonised rules on artificial intelligence (Artificial Intelligence Act). (2024). *Official Journal of the European Union, L 2024/1689*. https://eur-lex.europa.eu/eli/reg/2024/1689/oj

Willison, S. (2025, June 16). *The lethal trifecta for AI agents: Private data, untrusted content, and external communication*. https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/

## Licence

MIT. See [LICENSE](LICENSE).
