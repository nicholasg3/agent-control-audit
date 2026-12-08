# Known issues

Ordered by how much they matter to a real user.

## Scope limits (by design)

1. **The audit trusts the manifest.** A team can declare `"limit_enforced_in": "code"` without it being true. Mitigation: review the manifest with the code; a later version could link each declared control to evidence (a test, a config line). The same holds for hazard flags: an omitted `reads_untrusted_content`, `moves_money` or `egress` counts as false.
2. **The guard checks arguments, not intent.** An in-mandate action made for a bad reason passes (the demo shows one). The guard bounds loss; it does not detect manipulation.
3. **The guard is a library and a CLI, not a sidecar.** An agent that calls tools without going through the guard is not protected. In production the guard belongs in the tool gateway or the credential broker, where the agent cannot route around it.
4. **Approvals are only as trustworthy as their source.** The guard ignores any approval inside the proposed action and takes approvals from a callback or an approvals file. If the agent can write to that file or reach that callback, it can approve itself. Keep the approval source outside the agent's reach.

## What the decision log does and does not detect

5. **Detected:** an edited or removed line (hash chain); a truncated log or a deleted log while the head file remains (head file holds the entry count and last hash); with `GUARD_LOG_KEY` set, any rewrite by someone who does not hold the key, including a full rewrite with recomputed hashes; a keyed log read without the key; a keyed log that was downgraded to plain hashes.
6. **Not detected:** without a key, a full consistent rewrite of the log and the head file; with or without a key, deletion of both files or emptying the log and deleting the head file (the guard starts again from zero: aggregate caps reset and used approval references become usable again); a rollback to an older, consistent copy of both files. Mitigation: set `GUARD_LOG_KEY`, keep the key away from the agent, and copy the head file (`--head`) to storage the agent cannot write, such as a write-once bucket.

## Gaps to fix

7. **No link between manifest and mandate.** The manifest says "limit S$50"; the mandate says `max: 50`. Nothing checks they agree. Planned: derive the mandate's limits from the manifest or check consistency.
8. **Guard performance is O(log size) per check.** It reads the whole log each time. Fine for a demo and small volumes; a real deployment needs log rotation with a carried-over hash and a state index.
9. **File lock uses `fcntl`, so the guard is POSIX-only** (macOS, Linux; not native Windows).
10. **Log retention and rotation are not implemented.** Rotating the file breaks the chain unless the new file starts from the last hash.
11. **Kill-switch file path is relative to the working directory** when written as a relative path in the mandate.
12. **Money is a float.** Amounts are JSON numbers; a production guard should use integer minor units or `Decimal`.
13. **Manifest field names are not checked.** Known fields are type-checked (booleans must be `true`/`false`, `data_classes` must be known values, control strings must not be blank), but an unknown field name is ignored, so a typo (`"loged": true`) reads as "not logged". That counts against the agent, but the message does not point at the typo. (Mandate files, by contrast, reject unknown keys.)
14. **Terminal output is a Markdown table**, which is wide in a terminal. Use `--html` or `--json` for reading.
15. **Thresholds are hard-coded** (5 adversarial cases, 3 injection cases, 30 days, 365 days). They should move into the rule files.

## Crosswalk

16. **ISO/IEC 42001 rows are `secondary`.** The standard is paywalled. Upgrade by reading the purchased text.
17. **Not every rule maps to every framework.** 11 rules have no EU AI Act row, 2 have no MAS row and 2 have no ISO/IEC 42001 row; the list is in `crosswalk/README.md`. No ISO/IEC 27001 mapping for access control, credentials and egress (CRED-1, CRED-2, EXF-1). OWASP guidance is not mapped.
18. **The SAFR white paper itself is not cited**; only the MAS media release is. Its section numbers are unverified.
19. **Fit grades are one person's judgement.** A second reviewer from a risk function should check them.

## Not yet built

- A published release of the Action on the GitHub Marketplace.
- A screen recording of the demo. An animated terminal figure exists ([`docs/figures/guard-terminal.svg`](figures/guard-terminal.svg)). It is generated from the real output of the demo, not captured from a screen.
