# agent-control-audit

A small, dependency-free control check for AI agents, in two parts:

1. **Audit (before go-live, in CI).** `agent_audit.py` reads an agent's *manifest* (its tools, what each can touch, and the controls around it). It reports missing controls and the **highest autonomy level the controls support** (at most L4: a manifest alone cannot support broad autonomy). Each rule maps to MAS, NIST AI RMF, ISO/IEC 42001 and EU AI Act references where a matching clause exists: every rule has a NIST row, 13 of 25 rules have rows in all four frameworks, and the gaps are listed in [crosswalk/README.md](crosswalk/README.md#coverage).
2. **Guard (at run time).** `guard.py` checks each tool call the agent proposes against a declared *mandate* **before the call runs**, outside the model. It fails closed, takes human approvals only from a separate approval source, and writes every decision to a hash-chained log with a head file (optionally keyed with HMAC). A decision log is required: the CLI needs `--log`, and `Guard()` without a log raises an error unless a test passes `require_log=False`.

Why: a limit written in the system prompt is advice to the model, not a control. Users and injected text can talk a model past it. This tool rewards controls the model cannot override: limits in code, human approval, kill switches, logs, evals.

> Status: v0.2.0. Fictional example agents only. **Not legal advice**; a match in the crosswalk means "relevant evidence", never "compliant". Python 3.11+, standard library only.

## 5-minute demo

```bash
git clone https://github.com/nicholasg3/agent-control-audit && cd agent-control-audit

# 1. Audit a broken refund agent: 6 high findings, declared L4 but supported only L2.
python3 agent_audit.py examples/refund-v1.json --today 2026-12-09

# 2. The fixed version passes at L4. With --fail-on, a high finding or a NOT READY verdict exits 1: that is the CI gate.
python3 agent_audit.py examples/refund-v2.json --fail-on high --today 2026-12-09; echo "exit $?"

# 3. HTML report with the framework references for every finding.
python3 agent_audit.py examples/refund-v1.json --html audit-report.html && open audit-report.html   # xdg-open on Linux

# 4. Guard: a scripted manipulated agent proposes seven tool calls; the guard blocks four.
python3 examples/guarded_agent_demo.py

# 5. Tests.
python3 -m unittest discover -s tests
```

`--today` pins the date so the "eval is stale" rule gives the same result as below; leave it out in real use.

Expected output of step 1 (shortened):

```
- Declared autonomy: L4 (execute autonomously within hard constraints)
- Highest level current controls support: L2 (prepare (drafts actions for a human))
- Verdict: NOT READY at the declared autonomy level
Findings: 6 high, 11 medium, 1 low.
| LIM-2 | high | Scoping | issue_refund | Limit S$50 is enforced only in the prompt, so the model can be talked out of it. | ...
```

The HTML report (step 3):

![HTML report for the broken refund agent](docs/report-screenshot.png)

Expected output of step 4:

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

Note the third line. The guard does not read intent; an in-limit refund passes. It bounds the loss (S$80, not S$500) and the aggregate cap stops the split. That is the honest claim.

## The rules

25 rules in `rules/*.toml` (one file each: severity, autonomy cap, problem, fix, rationale). Detection logic is one small function per rule in `agent_audit.py`.

| Family | Rules |
|---|---|
| Accountability | ACC-1 owner, ACC-2 incident owner |
| Kill switch | KILL-1 |
| Human-in-the-loop | HITL-1 irreversible action without approval |
| Scoping | DECL-1 tool access not declared (treated as irreversible), LIM-1 no money limit, LIM-2 limit only in the prompt, LIM-3 no aggregate cap, RATE-1 no rate limit |
| Security | INJ-1 untrusted input without injection defence, CRED-1 agent sees raw credentials, CRED-2 credentials broader than needed, EXF-1 external send without allowlist, TRI-1 "lethal trifecta" (private data + untrusted content + ungated external send) |
| Data protection | PII-1 personal data written without purpose limit, PURP-1 no declared data purpose |
| Audit logging | LOG-1 sensitive data without audit log, LOG-2 short retention |
| Evaluation | EVAL-1 none, EVAL-2 few adversarial cases, EVAL-3 stale, EVAL-4 open failures, INJ-2 no injection cases, FAIR-1 no fairness test |
| Escalation | ESC-1 no hand-over rule |

**Autonomy levels.** L0 answer only · L1 recommend · L2 prepare (drafts for a human) · L3 execute with human approval · L4 execute autonomously within hard constraints · L5 broad autonomy. The audit never reports more than L4, because declared controls cannot evidence broad autonomy. Some findings cap the level: for example, no kill switch caps the agent at L2; a prompt-only limit caps it at L3. The verdict compares the declared level with the supported level. See [docs/METHOD.md](docs/METHOD.md).

**Fail closed.** A missing or unknown tool `access` value (treated as irreversible), an undated eval, an undeclared credential scope, or a control field that is empty or only spaces (for example `"owner": " "` or `"limit": ""`) is a finding. An unreadable file, a missing `autonomy_level`, a field of the wrong type (including `"false"` as a string where `true`/`false` is expected), an unknown `data_classes` value or an eval dated in the future is an error (exit 2). None of them is a pass.

## Crosswalk

`crosswalk/crosswalk.csv`: 119 rows, one per (rule, reference). Each row has a public URL, a `status` (verified in the primary text / secondary source) and a `fit` (direct / partial / indirect / none). Example:

```
KILL-1  MAS AIRM 5.23(b)   "For high risk materiality AI, consider implementing "kill switches" or override mechanisms"  verified  direct
KILL-1  NIST MANAGE 2.4    "...supersede, disengage, or deactivate AI systems..."                                         verified  direct
KILL-1  EU AI Act 14(4)(e) "interrupt the system through a 'stop' button"                                                  verified  direct
```

Frameworks: MAS *Guidelines on AI Risk Management* (issued 7 Oct 2026; in effect 7 Oct 2027, with Sections 5 and 6 by 7 Oct 2028) and FEAT Principles; NIST AI RMF 1.0 and the Generative AI Profile; ISO/IEC 42001:2023 Annex A; EU AI Act (Regulation (EU) 2024/1689). MAS, NIST and EU AI Act rows were read in the primary texts (EU on EUR-Lex); ISO rows are marked `secondary` because the standard is paywalled. OWASP guidance is not mapped. Read [crosswalk/README.md](crosswalk/README.md) for sources, coverage and the known gaps, for example that no framework sets money limits for agents.

## Guard mode

```bash
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl examples/actions/refund-ok.json        # ALLOW, exit 0
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl examples/actions/refund-too-large.json  # DENY, exit 1
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl examples/actions/close-without-approval.json  # DENY, exit 1
python3 guard.py check --mandate examples/refund-mandate.json --log decisions.jsonl \
    --approvals examples/approvals.json examples/actions/close-approved.json                                                # ALLOW once, exit 0
python3 guard.py verify-log decisions.jsonl                                                                                 # OK 4 entries, chain intact, head matches (unkeyed)
```

`--log` is required: aggregate and rate limits are computed from the log, so a capped tool without a log is denied. Set `GUARD_LOG_KEY` (a secret kept away from the agent) to key the log with HMAC-SHA256; `verify-log` then needs the same key.

In code: `Guard(mandate, log, approvals=callback_or_file).wrap("issue_refund", issue_refund)` returns a function that raises `Denied` before `issue_refund` runs. An `approval` keyword passed to the wrapped function is just an undeclared argument and is denied.

The mandate (`examples/refund-mandate.json`) lists the allowed tools and, per argument: type, min/max, enum, regex pattern, destination allowlist. Per tool: human approval, aggregate cap (sum per key per window) and rate limit. Unknown or mistyped mandate keys are rejected. The guard denies: unknown tools, undeclared or missing arguments, wrong types, out-of-range values, a destination that is not exactly one well-formed email address or http(s) URL on the allowlist (lists, line breaks, userinfo and backslashes are rejected), missing approvals, an approval inside the action itself, a reused approval reference, breached caps, an engaged kill switch (`halted: true` or the kill-switch file exists), malformed input, and a log that is edited, truncated or deleted. The log is also the state for caps, under a file lock.

Approvals come from the approval source given to the guard: a callback, or a JSON file (`examples/approvals.json`) that the agent cannot write. Each approval names the tool, the exact arguments, the approver and a reference; a reference can be used once. Several records for the same call are used in file order, one per call.

The destination allowlist matches the listed domain and its subdomains (`customers.examplewallet.test` also allows `a@eu.customers.examplewallet.test`). For URLs only the host is checked: any path or query on an allowed host passes, by design. List only hosts you control.

This follows the idea of the pre-execution "governance checkpoints" in MAS's July 2026 agentic-finance initiative (SAFR). It is not an implementation of SAFR.

## Use in CI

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

The action fails the job on a NOT READY verdict or on a finding at or above `fail-on`. It prints the report to the job summary and writes `audit-report.html`. In this repo, `CI` runs the tests, requires the fixed manifest to pass, and requires the broken one to fail. The manual workflow *Demo - audit the broken manifest* shows the red run a team would see.

## Manifest format

See `examples/refund-v2.json` (passes), `examples/refund-v1.json` (fails), `examples/payments-agent.json` and `examples/research-agent.json` (trifecta). Fields per tool: `access` (read / write / irreversible; required, anything else counts as irreversible), `data_classes` (pii, financial, credentials, health), `moves_money`, `limit`, `limit_enforced_in` (code / prompt), `aggregate_limit`, `rate_limit`, `human_approval`, `logged`, `purpose_bound`, `credential_scope` (least_privilege / broad), `egress`, `egress_allowlist`, `decides_about_individuals`. Agent-level and control fields are in the examples.

## Limits

- **A manifest is a claim.** The audit checks what the manifest declares, not the running system. Pair it with evals, log review and code review.
- **The guard checks arguments, not intent.** An in-mandate action proposed for a bad reason passes. The guard bounds the damage; it does not detect manipulation.
- **The guard protects only the calls that go through it**, and approvals are only as trustworthy as their source. Put the guard in the tool gateway and keep the approvals file or callback out of the agent's reach.
- **What the log does not detect.** The chain and head file detect edited, removed or truncated lines and a deleted log. With `GUARD_LOG_KEY` set, a rewrite by anyone without the key is detected. Not detected, with or without a key: deleting both files, or emptying the log and deleting the head file. Either resets the guard's state: aggregate caps start again from zero and used approval references become usable again. A rollback of both files to an older copy is not detected either. Without a key, a full consistent rewrite of log and head file is not detected. Keep the head file (`--head`) on storage the agent cannot write.
- **Rule thresholds are choices** (5 adversarial cases, 30-day eval freshness, 365-day log retention, 3 injection cases). Change them to fit your risk appetite.
- **The crosswalk is judgement**, the references are checked. Not legal advice. EU AI Act duties mostly apply to high-risk systems only.
- More in [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md).

## Docs

[METHOD](docs/METHOD.md) · [PRODUCT](docs/PRODUCT.md) (users and journeys) · [DECISIONS](docs/DECISIONS.md) · [KNOWN-ISSUES](docs/KNOWN-ISSUES.md) · [LESSONS](docs/LESSONS.md) · [REQUIREMENTS-TRACE](docs/REQUIREMENTS-TRACE.md)

## How it was built

Built by Nicholas Mac Gregor Garcia with an AI coding assistant (Claude). The author set the design and the rules; the assistant drafted code, rule text and the crosswalk. An independent review attacked the guard and the audit; each attack it found is now a regression test. Framework references were checked against the public texts on 2026-12-09.

## Licence

MIT. See [LICENSE](LICENSE).
