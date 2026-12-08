# Decisions

Each entry: the decision, the options, why, and how easy it is to reverse.

## D1 Rules in TOML, not YAML (2026-12-09)
- **Options:** YAML (plan), JSON, TOML, Python dicts.
- **Chosen:** one TOML file per rule.
- **Why:** YAML needs PyYAML, which breaks "standard library only". `tomllib` is in Python 3.11+. TOML reads as easily as YAML for a risk analyst.
- **Cost:** needs Python 3.11+. **Reversible:** yes, a loader change.

## D2 Rule text in data, detection in code (2026-12-09)
- **Options:** a small rule DSL in the data files; code per rule.
- **Chosen:** code per rule, keyed by rule ID; a test fails if a rule file has no check or a check has no file.
- **Why:** a DSL would grow into a language a reviewer has to learn. Each check is 3–6 lines of Python.
- **Reversible:** yes.

## D3 Crosswalk in long format (2026-12-09)
- **Options:** one wide row per rule (plan) or one row per (rule, reference).
- **Chosen:** long format with `status` and `fit` columns.
- **Why:** each reference has its own URL, verification status and fit grade. A wide row would hide which part is checked.
- **Reversible:** yes, a pivot.

## D4 Cite the final MAS Guidelines, not the consultation paper (2026-12-09)
- **Why:** MAS issued the final *Guidelines on Artificial Intelligence Risk Management* on 7 October 2026. The consultation paper is superseded. Paragraph numbers were read in the final PDF.

## D5 ISO/IEC 42001 marked "secondary"; EU AI Act verified on EUR-Lex (2026-12-09)
- **Why:** ISO 42001 is paywalled; IDs and titles come from two public secondary sources that agree (one of them NIST's own crosswalk). Marking them secondary is more honest than calling them verified. The EU AI Act rows were first read on a site that reproduces the text, then re-read in the EUR-Lex HTML of the Official Journal and marked `verified`.
- **To upgrade ISO:** read the purchased standard; change `status` to `verified`.

## D6 Kill switch required for every acting agent (2026-12-09)
- **Why:** MAS says "consider" kill switches for high risk materiality AI only. This tool is stricter because a kill switch is cheap and an agent that cannot be stopped should not act alone. The crosswalk note says so.

## D7 Guard state lives in the decision log (2026-12-09)
- **Options:** a separate state store (SQLite, Redis); the log itself.
- **Chosen:** the log. Aggregate and rate limits are computed from allowed entries in the window.
- **Why:** one artefact to audit; no extra dependency; the state cannot drift from the record.
- **Cost:** O(n) read per check; fine for a demo, not for high volume (see KNOWN-ISSUES). **Reversible:** yes.

## D8 A broken log chain denies everything (2026-12-09)
- **Why:** if the log was edited, the aggregate state is not trustworthy, so fail closed. The rejected decision goes to `*.rejected` so the evidence is not lost and the broken chain is not extended.

## D9 Approvals come from an approval source, never from the action (2026-12-09)
- **Options:** accept an `approval` field on the proposed action; take approvals from a callback or a file that the agent cannot write.
- **Chosen:** a callback or an approvals file. An approval matches one tool call exactly (tool and arguments) and its reference can be used once. An action that carries its own `approval` field is denied.
- **Why:** anything inside the proposed action can come from the model. A model that adds `"approval": {...}` would approve itself.
- **Reversible:** yes, but it should not be.

## D10 Caps need a persistent log (2026-12-09)
- **Why:** aggregate and rate limits are computed from the log (D7). Without a log the guard cannot count, so a capped tool is denied rather than silently uncapped. The CLI makes `--log` required.

## D11 Head file and optional HMAC key for the decision log (2026-12-09)
- **Options:** plain hash chain; chain plus a head file; keyed chain (HMAC); external signing or write-once storage.
- **Chosen:** chain plus a head file (entry count and last hash), with HMAC-SHA256 when `GUARD_LOG_KEY` is set.
- **Why:** a plain chain cannot see truncation, deletion or a full rewrite. The head file catches truncation and deletion of the log alone; the key stops a rewrite by anyone who does not hold it. Write-once storage for the head is the next step and is out of scope for a standard-library tool.
- **Reversible:** yes; logs written without a key stay readable without one.

## D12 Unknown tool access counts as irreversible; the audit's ceiling is L4 (2026-12-09)
- **Why:** fail closed. A tool whose power is unknown is treated as the most powerful kind (rule DECL-1). A manifest describes declared controls only, so the audit never reports support for L5 (broad autonomous operation); that would need evidence a manifest cannot give.
