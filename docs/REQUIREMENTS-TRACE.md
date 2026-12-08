# Requirements trace

Each requirement, where it is met, and the test or check that shows it. Status as of 2026-12-09.

## Audit

| # | Requirement | Where it is met | Evidence |
|---|---|---|---|
| R1 | One data file per rule | `rules/*.toml` (TOML; see DECISIONS D1) | `test_audit.py` loads every rule and checks that rules and checks are in sync |
| R2 | Security rules for injection, exfiltration, the lethal trifecta, credential scope, data purpose and rate limits | `INJ-1`, `INJ-2`, `EXF-1`, `TRI-1`, `CRED-1`, `CRED-2`, `PURP-1`, `RATE-1` | `RuleCoverage` tests |
| R3 | Each rule has one failing and one passing example | `tests/test_audit.py::RuleCoverage` | all 25 rules |
| R4 | Missing or unknown data never passes | Missing/unknown `access` → DECL-1 and treated as irreversible; `moves_money` counts as a write; blank control strings count as missing; a missing `autonomy_level`, string booleans, unknown `data_classes`, future eval dates and other wrong field types are errors (exit 2) | `test_string_booleans_cannot_bypass_cli_gate`, `test_boolean_fields_require_booleans`, `test_unknown_data_classes_cannot_bypass_cli_gate`, `test_data_classes_require_known_lowercase_values`, `test_blank_agent_and_control_fields_trigger_findings`, `test_tool_controls_require_nonblank_values`, `test_missing_autonomy_level_is_a_manifest_error`, `FailClosed.test_missing_or_unknown_access_is_treated_as_irreversible`, `test_tools_moving_money_require_write_controls_even_with_read_access`, `test_invalid_eval_dates_are_manifest_errors`, `test_bad_manifest_types_are_clean_cli_errors` |
| R5 | The CI gate follows the verdict | `--fail-on` exits 1 on any NOT READY verdict | `CLI.test_cli_gate_rejects_not_ready_verdict_with_medium_only_findings` |
| R6 | The audit never reports more than it can evidence | Supported level is capped at L4 (DECISIONS D12) | `Examples.test_manifest_audit_supports_at_most_l4` |
| R7 | HTML report | `report/template.html`, `--html`, `docs/report-screenshot.png` | `CLI` tests |
| R8 | GitHub Action that fails a pull request on gaps | `action/action.yml`; `CI` jobs `audit-fixed-manifest` and `broken-manifest-is-caught`; manual `Demo` workflow | CI runs |

## Crosswalk

| # | Requirement | Where it is met | Evidence |
|---|---|---|---|
| R9 | Each rule has at least one framework reference or a stated reason why none applies | `crosswalk/crosswalk.csv` | `Crosswalk.test_every_rule_mapped_or_explained` |
| R10 | Reference numbers only from the published text; a source link to the right document and a status per row | `status` column: MAS, NIST and EU AI Act rows `verified` in the primary text; ISO/IEC 42001 rows `secondary` (paywalled) | `Crosswalk.test_reference_matches_source_document` (each reference prefix links to its own document) |
| R11 | Coverage stated accurately; no invented mappings | Coverage table in `crosswalk/README.md`; README "What the frameworks leave unsaid" | manual review |

## Guard

| # | Requirement | Where it is met | Evidence |
|---|---|---|---|
| R12 | Check each tool call against a mandate before it runs | `guard.py` (`Guard.check`, `Guard.wrap`, CLI) | `GuardDecisions`: 10/10 in-mandate allowed, 10/10 out-of-mandate denied |
| R13 | Destinations: exactly one well-formed address on the allowlist | strict email / URL parsing | `Stateful.test_destination_requires_one_well_formed_address` |
| R14 | Caps cannot be bypassed by running without a log | a log is required (`Guard()` raises without one unless `require_log=False`); capped tools denied without a log; CLI `--log` required | `test_guard_requires_log_by_default`, `test_uncapped_tool_allows_explicit_no_log`, `Stateful.test_capped_tool_requires_log`, `CLI.test_check_cli_requires_log` |
| R15 | Approval only from an out-of-band source, single use | approvals callback or file; approval in the action denied; duplicate records used in file order | `test_matching_approval_records_are_used_in_order`, `Approvals` (5 tests), `CLI.test_check_cli_loads_approval_example`, `CLI.test_demo_rejects_approval_kwarg` |
| R16 | Mandate typos fail loudly | strict mandate schema | `MandateValidation` (3 tests) |
| R17 | Tamper evidence: edit, removal, truncation, deletion; full rewrite with a key | hash chain + head file + optional HMAC (DECISIONS D11) | `LogIntegrity` (7 tests, including the two documented limits), `Stateful.test_deleted_entry_detected`, `Stateful.test_corrupt_log_denies_and_records_rejection` |
| R18 | Limits of tamper evidence stated | README "Where it stops", KNOWN-ISSUES 5-6, METHOD | manual review |

## Acceptance

| # | Requirement | Evidence |
|---|---|---|
| R19 | The README demo runs from a fresh clone in about 5 minutes and its printed output matches the README | Fresh-clone run on 2026-12-09 (below) |
| R20 | CI green on Python 3.11, 3.12 and 3.13 | `CI` workflow |

## Fresh-clone run (2026-12-09)

Followed the README from a fresh clone (Python 3.14):

| Step | Result |
|---|---|
| 1 audit the broken manifest | 6 high, 11 medium, 1 low; declared L4, supported L2; NOT READY |
| 2 fixed manifest with `--fail-on high` | No findings; supported L4 (the audit ceiling); READY; exit 0 |
| 3 HTML report | Written, exit 0 |
| 4 guard demo | 3 ALLOW, 4 DENY (including the self-approval attempt); chain intact, head matches |
| 5 tests | 85 pass |
| Guard mode commands | ALLOW, DENY, DENY, ALLOW with the approvals file; `verify-log` OK, 4 entries |
