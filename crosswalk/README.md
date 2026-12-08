# Crosswalk: rules to frameworks

`crosswalk.csv` has one row per (rule, framework reference) pair. Every rule has at least one row, and every rule has a NIST AI RMF row. Not every rule has a row for every framework: a row is added only where a real clause exists (see "Coverage" below). Pick any rule ID, filter the CSV, and follow the URL to check the reference yourself.

**This is not legal advice.** It is one practitioner's reading of where each rule touches each framework. A match means "this rule produces evidence relevant to this reference". It never means "passing this rule makes you compliant".

## Columns

| Column | Meaning |
|---|---|
| `rule_id` | Rule in `rules/` (`GUARD` = the runtime guard in `guard.py`) |
| `framework` | `MAS`, `NIST AI RMF`, `ISO/IEC 42001` or `EU AI Act` |
| `reference` | Paragraph, subcategory, control or article |
| `title_or_phrase` | The reference's title, or a short quote or close paraphrase of the relevant text. Ellipses mark cuts. |
| `url` | Public source |
| `status` | `verified`: the reference number and text were read in the primary public document. `secondary`: read in a public secondary source because the primary is paywalled (ISO/IEC 42001 only). `unverified`: not confirmed (none at present). `n/a`: a "no mapping" row. |
| `fit` | `direct`: the reference asks for what the rule checks. `partial`: the rule covers part of it. `indirect`: the reference supports the rule's aim but does not name the control. `none`: no matching reference (row explains where to look instead). |
| `note` | Scope limits and caveats |

## Sources

| Framework | Document | URL | Status |
|---|---|---|---|
| MAS | Guidelines on Artificial Intelligence Risk Management, issued 7 October 2026. Para 1.8: the Guidelines take effect on 7 October 2027; Sections 3 to 4 from 7 October 2027; Sections 5 and 6 by 7 October 2028. Most rows cite Section 5. Cited as `AIRM` + paragraph. | https://www.mas.gov.sg/-/media/mas-media-library/regulation/guidelines/bd/guidelines-on-artificial-intelligence-risk-management-for-financial-institutions/guidelines-on-artificial-intelligence-risk-management.pdf | verified (paragraph numbers read in the PDF) |
| MAS | Consultation paper on the same Guidelines (November 2025). Superseded by the final Guidelines; not cited. | https://www.mas.gov.sg/publications/consultations/2025/consultation-paper-on-guidelines-on-artificial-intelligence-risk-management | — |
| MAS | FEAT Principles (2018, updated 7 Feb 2019). 14 principles: Fairness 1–4, Ethics 5–6, Accountability 7–11, Transparency 12–14. | https://www.mas.gov.sg/-/media/mas/news-and-publications/monographs-and-information-papers/feat-principles-updated-7-feb-19.pdf | verified |
| MAS | Media release on Safeguards for Agentic Finance at Runtime (SAFR), 3 July 2026. Industry initiative, not a requirement. The SAFR white paper's own section numbers are not cited. | https://www.mas.gov.sg/news/media-releases/2026/mas-partners-industry-to-develop-safeguards-for-ai-agents-in-finance | verified |
| NIST | AI Risk Management Framework 1.0 (NIST AI 100-1), Tables 1–4 | https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf | verified (subcategory text copied from the PDF) |
| NIST | Generative AI Profile (NIST AI 600-1) | https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf | verified |
| ISO | ISO/IEC 42001:2023, Annex A control IDs and titles | https://www.isms.online/iso-42001/annex-a-controls/ ; cross-checked with NIST's AI RMF to ISO/IEC 42001 crosswalk (cites the FDIS, Annex B numbering): https://airc.nist.gov/docs/NIST_AI_RMF_to_ISO_IEC_42001_Crosswalk.pdf | secondary. The standard is paywalled and the ISO preview blocked automated reading. Check titles against a purchased copy before quoting them. |
| EU | Regulation (EU) 2024/1689 (AI Act) | https://eur-lex.europa.eu/eli/reg/2024/1689/oj | verified (article text read in the EUR-Lex HTML of the Official Journal on 2026-12-09) |

## Coverage

25 rules (plus the runtime guard). Measured from `crosswalk.csv`, counting rows with a fit other than `none`:

| Framework | Rules with at least one row | Rules without a row |
|---|---|---|
| NIST AI RMF (AI 100-1, AI 600-1) | 25 of 25 | none |
| MAS (AIRM, FEAT, SAFR media release) | 23 of 25 | LIM-3, LOG-2 |
| ISO/IEC 42001 Annex A | 23 of 25 | CRED-1, DECL-1 |
| EU AI Act | 14 of 25 | CRED-1, CRED-2, DECL-1, ESC-1, EVAL-4, EXF-1, LIM-1, LIM-2, LIM-3, PURP-1, RATE-1 |

13 rules have a row in all four frameworks. A missing row means no clause was found that asks for the control; no row was stretched to fill the table. OWASP guidance on LLM and agentic applications is not mapped.

## Known gaps (stated, not hidden)

- **No framework sets money limits, rate limits or a log retention period for AI agents** (LIM-1/2/3, RATE-1, LOG-2). Most of these rows are `indirect`. MAS AIRM 5.22(b) names "throttling" as a safeguard against adversarial threats, so RATE-1 maps to it as `partial`. The only number is the EU AI Act's "at least six months" for logs of high-risk systems; this tool's 365-day threshold for money-moving agents is a design choice.
- **ISO/IEC 42001 Annex A has no access-control or egress control** (CRED-1, CRED-2, EXF-1). Those usually map to ISO/IEC 27001 Annex A, which is not mapped here.
- **EU AI Act duties in Arts. 9–15, 17, 19, 26, 72, 73 apply to high-risk AI systems only** (for finance, mainly Annex III 5(b) credit scoring and 5(c) life and health insurance pricing). A customer-service refund agent is usually not high-risk under the Act.
- **The EU AI Act does not use the term "prompt injection".** Art. 15(5) covers inputs crafted to make the model err; the mapping is a reading, marked `partial`.
- **MAS kill-switch text says "consider" and targets high risk materiality AI** (AIRM 5.23(b)). This tool is stricter: it asks for a kill switch on every agent that acts.
- Rule-to-reference matches are judgement. The reference numbers and texts are checked; the fit is an opinion.

Sources were checked on 2026-12-09.
