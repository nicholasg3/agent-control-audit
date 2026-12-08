# Product

## Users and goals

| User | Goal | What they need from this tool |
|---|---|---|
| **AI risk lead at a bank or insurer** (second line) | Decide whether an agent may go live, and at what autonomy level, with evidence that maps to the frameworks they answer to | A verdict they can defend, findings in plain words, a reference to MAS / NIST / ISO / EU text for each finding |
| **Agent developer** (first line) | Ship an agent without a late surprise from risk review | The same check, run locally and in CI, with a concrete fix per finding |
| **Platform or security engineer** | Stop an agent from doing what it was not approved to do, whatever the model decides | A pre-execution guard that fails closed, takes approvals only from a separate approval source, and keeps a tamper-evident log |
| **Internal auditor** (third line) | Check that controls exist and that decisions were recorded | A readable rule set, a hash-chained decision log, a log verifier |

## Journeys

### J1 Risk review of a new agent
1. The developer writes a manifest for the agent (start from `examples/refund-v2.json`).
2. They run `python3 agent_audit.py agent.json --html report.html`.
3. The risk lead reads the verdict, the supported level and each finding with its framework references.
4. The team fixes the high findings, or lowers the declared autonomy level to the supported level.
5. The audit passes at the agreed level; the HTML report goes in the approval pack.

**Accepted when:** the report shows declared vs supported level, a verdict, a fix per finding and at least one framework reference per finding; a manifest that passes has no high findings and a supported level ≥ declared. Missing or unknown data (for example a tool without a valid `access` value, or an eval dated in the future) never produces a pass.

### J2 Gate every change in CI
1. The team adds the action to their workflow with `fail-on: high`.
2. A pull request that adds a tool without, for example, a limit in code turns the check red.
3. The job summary shows the finding and the fix.

**Accepted when:** a manifest with a high finding, or with a NOT READY verdict, fails the job; the fixed manifest passes; the report appears in the job summary. (Shown by this repo's `CI` and `Demo` workflows.)

### J3 Enforce the mandate at run time
1. The platform team writes a mandate for the agent's tools (`examples/refund-mandate.json`).
2. They wrap each tool with `Guard.wrap`, or call `guard.py check --log ...` before each call.
3. Human approvals for sensitive tools come from the approval system (a callback or an approvals file), never from the agent's own request.
4. Out-of-mandate calls raise `Denied` before the tool runs; every decision is logged.
5. In an incident, ops creates the kill-switch file; every call is denied from then on.

**Accepted when:** 10/10 in-mandate test actions pass and 10/10 out-of-mandate ones are denied; malformed destinations, self-asserted approvals, misspelt mandate keys and capped calls without a log are denied; a tampered, truncated or deleted log makes the guard deny; the kill switch denies everything.

### J4 Audit after the fact
1. The auditor runs `python3 guard.py verify-log decisions.jsonl`.
2. They read the log to see what the agent tried, what was blocked and why.

**Accepted when:** an edited or removed line is reported with its position; a truncated or deleted log is reported against the head file; with `GUARD_LOG_KEY` set, a rewrite by someone without the key is reported. The limits (no key, or log and head both deleted) are stated in the README.

## Out of scope

- Inspecting a live system, model weights or prompts.
- Judging whether an in-mandate action is wise.
- Legal or compliance sign-off.
