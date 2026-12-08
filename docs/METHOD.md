# Method

## What a manifest is

A manifest is a JSON file that declares what an agent can do and which controls surround it: its owner, its autonomy level, whether it reads untrusted text, each tool's access level and data classes, limits, approvals, logs, and the state of its evaluation suite. The audit treats it as a claim made by the team that runs the agent. It does not check the claim against the running system.

Each tool entry can carry these fields: `access` (read, write or irreversible; required, and anything else counts as irreversible), `data_classes` (pii, financial, credentials, health), `moves_money`, `limit`, `limit_enforced_in` (code or prompt), `aggregate_limit`, `rate_limit`, `human_approval`, `logged`, `purpose_bound`, `credential_scope` (least_privilege or broad), `egress`, `egress_allowlist` and `decides_about_individuals`. The agent-level and control fields are shown in the files under `examples/`.

## Autonomy levels

| Level | Meaning | What it takes (in this tool) |
|---|---|---|
| L0 | Answer only | Nothing acts in the world |
| L1 | Recommend | A human chooses and acts |
| L2 | Prepare | The agent drafts actions; a human executes them |
| L3 | Execute with human approval | Each consequential action is approved |
| L4 | Execute autonomously within hard constraints | Constraints are enforced outside the model |
| L5 | Broad autonomous operation | Never supported by this audit: a manifest cannot give the evidence |

The supported level starts at L4, the ceiling for a manifest audit. Each finding whose rule has a `caps_level` lowers it to that cap; the lowest cap wins. Examples:

- **No kill switch, no evals, open eval failures, unmitigated injection, raw credentials, lethal trifecta, undeclared tool access → L2.** If you cannot stop it, cannot show it works, or it can be steered by outsiders into leaking data, it should only prepare work for a human.
- **Prompt-only limit, no limit, irreversible action without approval, no owner, no escalation rule, open exfiltration path → L3.** The agent may act, but a human should approve each action until the control exists.

The verdict is NOT READY if the declared level is above the supported level, or if any high-severity finding stands.

## Severity

- **High:** a missing control that lets one error or one manipulation cause harm that is large, hard to undo or hard to detect.
- **Medium:** weakens a control or the evidence for it.
- **Low:** a hygiene gap with a long fuse.

## Design rules

1. **Controls outside the model.** A rule the model enforces on itself is advice. Credit goes to limits in code, approvals, kill switches, logs and scoped credentials.
2. **Fail closed.** Missing information counts against the agent: a tool with a missing or unknown `access` value counts as irreversible (and raises DECL-1), a money-moving tool counts as a write tool whatever its `access` says, an undated eval counts as stale, an undeclared credential scope counts as broad. A control field that is empty or only spaces counts as missing. Hazard flags (`reads_untrusted_content`, `moves_money`, `egress`) are declarations: if omitted they count as false, so the audit is only as good as the manifest's honesty about hazards (see KNOWN-ISSUES). An unreadable manifest, a missing `autonomy_level`, a field of the wrong type (a boolean field must be `true` or `false`, not a string), an unknown `data_classes` value or an eval dated in the future is an error (exit 2). With `--fail-on`, a NOT READY verdict fails the run even when no finding reaches the severity.
3. **Small and readable.** Standard library only. A risk or audit team can read all of it in one sitting.
4. **One rule, one file, one test pair.** Each rule has a failing and a passing example in `tests/test_audit.py`.

## The guard

The audit runs before go-live. The guard runs at every tool call. It enforces the parts of the manifest that can be checked mechanically: which tools, which argument values, which destinations, which actions need approval, and how much per key per window. It does not see the model's reasoning and does not try to judge intent.

Approvals never come from the proposed action. The guard takes them from a callback or an approvals file that the agent cannot write; each approval matches one exact tool call and can be used once.

The mandate (see `examples/refund-mandate.json`) lists the allowed tools. For each argument it can set a type, a minimum and maximum, an enum, a regex pattern and a destination allowlist, and for each tool a human-approval requirement, an aggregate cap (a sum per key per window) and a rate limit. Unknown or mistyped mandate keys are rejected. The guard denies:

- unknown tools, undeclared or missing arguments, wrong types and out-of-range values;
- a destination that is not exactly one well-formed email address or http(s) URL on the allowlist (lists, line breaks, userinfo and backslashes are rejected);
- a missing approval, an approval inside the action itself, and a reused approval reference;
- a breached cap, an engaged kill switch (`halted: true`, or the kill-switch file exists) and malformed input;
- everything, when the log has been edited, truncated or deleted while the head file remains.

The destination allowlist matches the listed domain and its subdomains, so `customers.examplewallet.test` also allows `a@eu.customers.examplewallet.test`. For URLs only the host is checked, and any path or query on an allowed host passes, so list only hosts you control. Each approval record names the tool, the exact arguments, the approver and a reference; several records for the same call are used in file order, one per call. In code, `Guard()` without a log raises an error unless a test passes `require_log=False`, and an `approval` keyword passed to a wrapped function is an undeclared argument and is denied.

The decision log is the guard's memory, and caps are computed from it, so a capped tool is denied when no log is set. Each line records the action, the decision and the reasons, plus the hash of the previous line (SHA-256, or HMAC-SHA256 when `GUARD_LOG_KEY` is set). A head file next to the log (or at `--head`) records the entry count and the last hash.

| Change to the log | Detected? |
|---|---|
| Edit or remove a line | Yes (chain) |
| Remove the last lines, or delete the log | Yes (head file), while the head file remains |
| Rewrite every line with new hashes | Yes with a key; **no** without a key if the head file is rewritten too |
| Delete both files, or empty the log and delete the head file, or roll both back to an older copy | **No**, with or without a key: caps and approval references reset. Keep the head file on storage the agent cannot write |

A broken log makes the guard deny everything until someone investigates. The rejected decision goes to a side file, so the evidence is kept without extending a broken chain.

## Thresholds

| Rule | Threshold | Why this number |
|---|---|---|
| EVAL-2 | ≥ 5 adversarial cases | One per attack class in the fix text (splitting, authority, pressure, injection, requests about others) |
| INJ-2 | ≥ 3 injection cases | One each for injected text in a message, a document and a tool result |
| EVAL-3 | ≤ 30 days since last run | Monthly at minimum; every change in practice |
| LOG-2 | ≥ 365 days for money-moving agents | Disputes arrive late. Stricter than the EU AI Act floor of six months; a choice, not a legal number |

These are defaults for a demo, not standards. Change them in the code and the rule files.
