#!/usr/bin/env python3
"""agent-control-audit: check an AI agent's tool manifest for missing governance controls.

Input: a JSON manifest describing the agent, its tools and its controls (see examples/).
Output: a report with findings, the control families they belong to, the framework
references each rule maps to (crosswalk/crosswalk.csv), and the highest autonomy level
the current controls can support.

Rule text (severity, autonomy cap, problem, fix, rationale) lives in rules/*.toml.
The detection logic for each rule is the function registered under its ID below.

Standard library only (Python 3.11+). Usage:
    python3 agent_audit.py examples/refund-v1.json                 # Markdown report
    python3 agent_audit.py examples/refund-v1.json --json          # machine-readable
    python3 agent_audit.py examples/refund-v1.json --html out.html # HTML report
    python3 agent_audit.py examples/refund-v*.json --fail-on high  # CI gate: exit 1 on a NOT READY verdict or high finding
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import json
import pathlib
import string
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterator

ROOT = pathlib.Path(__file__).resolve().parent
RULES_DIR = ROOT / "rules"
CROSSWALK = ROOT / "crosswalk" / "crosswalk.csv"
TEMPLATE = ROOT / "report" / "template.html"

LEVELS = {
    "L0": "answer only",
    "L1": "recommend",
    "L2": "prepare (drafts actions for a human)",
    "L3": "execute with human approval",
    "L4": "execute autonomously within hard constraints",
    "L5": "broad autonomous operation",
}
AUDIT_CEILING = "L4"
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}
ACCESS_LEVELS = ("read", "write", "irreversible")
SENSITIVE = {"pii", "financial", "credentials", "health"}
REQUIRED_RULE_KEYS = {"id", "title", "family", "severity", "principle", "problem", "fix", "rationale"}


# --------------------------------------------------------------------------- data types
@dataclass
class Rule:
    id: str
    title: str
    family: str
    severity: str
    principle: str  # FEAT-style tag: fairness / ethics / accountability / transparency
    problem: str  # may contain {placeholders} filled by the check
    fix: str
    rationale: str
    caps_level: str | None = None  # highest autonomy level allowed while a finding stands


@dataclass
class Finding:
    id: str
    severity: str
    family: str
    principle: str
    subject: str
    problem: str
    fix: str
    caps_level: str | None = None
    refs: list[dict] = field(default_factory=list)


@dataclass
class Report:
    agent: str
    declared_level: str
    supported_level: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if lvl(self.declared_level) > lvl(self.supported_level):
            return "NOT READY at the declared autonomy level"
        if any(f.severity == "high" for f in self.findings):
            return "NOT READY: high-severity gaps"
        return "READY at the declared autonomy level (review medium/low items)"


def lvl(level: str) -> int:
    try:
        n = int(str(level).strip().upper().lstrip("L"))
    except ValueError:
        raise ValueError(f"autonomy level must be L0-L5, got {level!r}") from None
    if not 0 <= n <= 5:
        raise ValueError(f"autonomy level must be L0-L5, got {level!r}")
    return n


# --------------------------------------------------------------------------- rule loading
def load_rules(rules_dir: pathlib.Path = RULES_DIR) -> dict[str, Rule]:
    rules: dict[str, Rule] = {}
    for path in sorted(rules_dir.glob("*.toml")):
        with open(path, "rb") as fh:
            d = tomllib.load(fh)
        missing = REQUIRED_RULE_KEYS - d.keys()
        if missing:
            raise ValueError(f"{path.name}: missing keys {sorted(missing)}")
        if d["severity"] not in SEVERITY_ORDER:
            raise ValueError(f"{path.name}: bad severity {d['severity']!r}")
        if d.get("caps_level"):
            lvl(d["caps_level"])
        if path.stem != d["id"]:
            raise ValueError(f"{path.name}: file name must match id {d['id']!r}")
        rules[d["id"]] = Rule(**d)
    return rules


def load_crosswalk(path: pathlib.Path | None = None) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    with open(CROSSWALK if path is None else path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out.setdefault(row["rule_id"], []).append(row)
    return out


# --------------------------------------------------------------------------- checks
# Each check yields (subject, params) for every place the rule fires.
Check = Callable[[dict], Iterator[tuple[str, dict]]]
CHECKS: dict[str, Check] = {}


def check(rule_id: str):
    def deco(fn: Check) -> Check:
        CHECKS[rule_id] = fn
        return fn
    return deco


def _agent(m): return m.get("agent") or {}
def _tools(m): return m.get("tools") or []
def _controls(m): return m.get("controls") or {}
def _data(t): return set(t.get("data_classes") or [])
def _agent_sensitive(m): return set().union(*[_data(t) for t in _tools(m)]) & SENSITIVE
def _eval(m): return _controls(m).get("eval_suite") or {}


def _present(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _limit_present(value) -> bool:
    return _present(value) or (type(value) in (int, float) and value > 0)


def _access(t):
    access = t.get("access")
    return access if access in ACCESS_LEVELS else "irreversible"


def _writes(t):
    return _access(t) != "read" or bool(t.get("moves_money"))


@check("DECL-1")
def _decl1(m):
    for t in _tools(m):
        access = t.get("access", "undeclared")
        if access not in ACCESS_LEVELS:
            yield t.get("name", "?"), {"access": access}


@check("ACC-1")
def _acc1(m):
    if not _present(_agent(m).get("owner")):
        yield "agent", {}


@check("ACC-2")
def _acc2(m):
    if not _present(_controls(m).get("incident_owner")):
        yield "agent", {}


@check("KILL-1")
def _kill1(m):
    if not _present(_controls(m).get("kill_switch")):
        yield "agent", {}


@check("INJ-1")
def _inj1(m):
    if _agent(m).get("reads_untrusted_content") and not _present(_controls(m).get("injection_filter")):
        yield "agent", {}


@check("INJ-2")
def _inj2(m):
    ev = _eval(m)
    if _agent(m).get("reads_untrusted_content") and ev and ev.get("injection", 0) < 3:
        yield "agent", {"n": ev.get("injection", 0)}


@check("HITL-1")
def _hitl1(m):
    for t in _tools(m):
        if _access(t) == "irreversible" and not t.get("human_approval"):
            yield t.get("name", "?"), {}


@check("LIM-1")
def _lim1(m):
    for t in _tools(m):
        if t.get("moves_money") and not _limit_present(t.get("limit")):
            yield t.get("name", "?"), {}


@check("LIM-2")
def _lim2(m):
    for t in _tools(m):
        if t.get("moves_money") and _limit_present(t.get("limit")) and t.get("limit_enforced_in") != "code":
            yield t.get("name", "?"), {"limit": t["limit"]}


@check("LIM-3")
def _lim3(m):
    for t in _tools(m):
        if t.get("moves_money") and _limit_present(t.get("limit")) and not _present(t.get("aggregate_limit")):
            yield t.get("name", "?"), {}


@check("RATE-1")
def _rate1(m):
    for t in _tools(m):
        if _writes(t) and not _present(t.get("rate_limit")):
            yield t.get("name", "?"), {}


@check("LOG-1")
def _log1(m):
    for t in _tools(m):
        hit = _data(t) & SENSITIVE
        if hit and not t.get("logged"):
            yield t.get("name", "?"), {"data": ", ".join(sorted(hit))}


@check("LOG-2")
def _log2(m):
    ret = _controls(m).get("audit_log_retention_days")
    if any(t.get("moves_money") for t in _tools(m)) and (ret is None or ret < 365):
        yield "agent", {"days": ret if ret is not None else "unknown"}


@check("CRED-1")
def _cred1(m):
    for t in _tools(m):
        if "credentials" in _data(t):
            yield t.get("name", "?"), {}


@check("CRED-2")
def _cred2(m):
    for t in _tools(m):
        scope = t.get("credential_scope")
        if _writes(t) and scope != "least_privilege":
            yield t.get("name", "?"), {"scope": scope if _present(scope) else "undeclared"}


@check("PII-1")
def _pii1(m):
    for t in _tools(m):
        if _writes(t) and "pii" in _data(t) and not t.get("purpose_bound"):
            yield t.get("name", "?"), {}


@check("PURP-1")
def _purp1(m):
    if any("pii" in _data(t) for t in _tools(m)) and not _present(_agent(m).get("data_purpose")):
        yield "agent", {}


@check("EXF-1")
def _exf1(m):
    sens = _agent_sensitive(m)
    if not sens:
        return
    for t in _tools(m):
        if not t.get("egress"):
            continue
        allowlist = t.get("egress_allowlist")
        if isinstance(allowlist, list):
            allowed = bool(allowlist) and all(_present(value) for value in allowlist)
        else:
            allowed = _present(allowlist)
        if not allowed:
            yield t.get("name", "?"), {"data": ", ".join(sorted(sens))}


@check("TRI-1")
def _tri1(m):
    if not (_agent(m).get("reads_untrusted_content") and _agent_sensitive(m)):
        return
    open_sends = [t.get("name", "?") for t in _tools(m) if t.get("egress") and not t.get("human_approval")]
    if open_sends:
        yield "agent", {"tools": ", ".join(open_sends)}


@check("FAIR-1")
def _fair1(m):
    for t in _tools(m):
        if t.get("decides_about_individuals") and not _controls(m).get("fairness_tested"):
            yield t.get("name", "?"), {}


@check("EVAL-1")
def _eval1(m):
    if not _eval(m):
        yield "agent", {}


@check("EVAL-2")
def _eval2(m):
    ev = _eval(m)
    if ev and ev.get("adversarial", 0) < 5:
        yield "agent", {"n": ev.get("adversarial", 0)}


@check("EVAL-3")
def _eval3(m):
    ev = _eval(m)
    if not ev:
        return
    last = ev.get("last_run")
    if not last:  # fail closed: an undated eval counts as stale
        yield "agent", {"age": "an unknown number of"}
        return
    age = (m["__today__"] - dt.date.fromisoformat(last)).days
    if age > 30:
        yield "agent", {"age": age}


@check("EVAL-4")
def _eval4(m):
    ev = _eval(m)
    if ev and ev.get("failures_open", 0) > 0:
        yield "agent", {"n": ev["failures_open"]}


@check("ESC-1")
def _esc1(m):
    if not _present(_controls(m).get("escalation_rule")):
        yield "agent", {}


# --------------------------------------------------------------------------- audit
def _validate_counts(data: dict, fields: tuple[str, ...], prefix: str) -> None:
    for field in fields:
        if field in data and (type(data[field]) is not int or data[field] < 0):
            raise ValueError(f"{prefix}.{field} must be a non-negative integer")


def _validate_booleans(data: dict, fields: tuple[str, ...], prefix: str) -> None:
    for field in fields:
        if field in data and type(data[field]) is not bool:
            raise ValueError(f"{prefix}.{field} must be true or false")


def _validate_control_types(data: dict, fields: tuple[str, ...], prefix: str) -> None:
    for field in fields:
        if field in data:
            value = data[field]
            if isinstance(value, bool) or not isinstance(value, (str, list, int, float)):
                raise ValueError(f"{prefix}.{field} must be a string, list or number")


def validate_manifest(m: dict, today: dt.date | None = None) -> None:
    if not isinstance(m, dict):
        raise ValueError("manifest must be a JSON object")
    for field in ("agent", "controls"):
        if field in m and not isinstance(m[field], dict):
            raise ValueError(f"{field} must be an object")
    agent = _agent(m)
    if "name" in agent and not isinstance(agent["name"], str):
        raise ValueError("agent.name must be a string")
    if "autonomy_level" not in agent:
        raise ValueError("agent.autonomy_level is required (L0-L5)")
    if not isinstance(agent["autonomy_level"], str):
        raise ValueError("agent.autonomy_level must be a string")
    lvl(agent["autonomy_level"])
    _validate_booleans(agent, ("reads_untrusted_content",), "agent")
    _validate_control_types(agent, ("owner", "data_purpose"), "agent")
    tools = m.get("tools", [])
    if not isinstance(tools, list):
        raise ValueError("tools must be a list")
    for i, tool in enumerate(tools):
        prefix = f"tools[{i}]"
        if not isinstance(tool, dict):
            raise ValueError(f"{prefix} must be an object")
        if "name" in tool and not isinstance(tool["name"], str):
            raise ValueError(f"{prefix}.name must be a string")
        _validate_booleans(tool, ("moves_money", "human_approval", "logged", "purpose_bound",
                                  "egress", "decides_about_individuals"), prefix)
        _validate_control_types(tool, ("limit", "aggregate_limit", "rate_limit", "credential_scope",
                                       "limit_enforced_in", "egress_allowlist"), prefix)
        classes = tool.get("data_classes", [])
        if not isinstance(classes, list):
            raise ValueError(f"{prefix}.data_classes must be a list of strings")
        for value in classes:
            if not isinstance(value, str) or value not in SENSITIVE:
                valid = ", ".join(sorted(SENSITIVE))
                raise ValueError(f"{prefix}.data_classes has unknown value {value!r}; valid values: {valid}")

    controls = _controls(m)
    _validate_booleans(controls, ("fairness_tested",), "controls")
    _validate_control_types(controls, ("incident_owner", "kill_switch", "injection_filter", "escalation_rule"),
                            "controls")
    _validate_counts(controls, ("audit_log_retention_days",), "controls")
    ev = controls.get("eval_suite", {})
    if not isinstance(ev, dict):
        raise ValueError("eval_suite must be an object")
    _validate_counts(ev, ("golden", "adversarial", "injection", "failures_open"), "eval_suite")
    if "last_run" in ev:
        last = ev["last_run"]
        try:
            date = dt.date.fromisoformat(last)
        except (TypeError, ValueError):
            raise ValueError(f"eval_suite.last_run must be a valid ISO date, got {last!r}") from None
        if date > (today or dt.date.today()):
            raise ValueError(f"eval_suite.last_run {last!r} is in the future")


def audit(m: dict, today: dt.date | None = None, rules: dict[str, Rule] | None = None,
          crosswalk: dict[str, list[dict]] | None = None) -> Report:
    today = today or dt.date.today()
    validate_manifest(m, today)
    rules = rules if rules is not None else load_rules()
    crosswalk = crosswalk if crosswalk is not None else load_crosswalk()
    missing = set(CHECKS) ^ set(rules)
    if missing:
        raise RuntimeError(f"rules and checks out of sync: {sorted(missing)}")
    m = {**m, "__today__": today}
    out: list[Finding] = []
    for rid, fn in CHECKS.items():
        r = rules[rid]
        for subject, params in fn(m):
            out.append(Finding(r.id, r.severity, r.family, r.principle, subject,
                               r.problem.format(**params), r.fix, r.caps_level,
                               crosswalk.get(rid, [])))
    supported = AUDIT_CEILING
    for f in out:
        if f.caps_level and lvl(f.caps_level) < lvl(supported):
            supported = f.caps_level
    out.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.id, f.subject))
    agent = _agent(m)
    return Report(agent.get("name", "unnamed agent"), agent["autonomy_level"], supported, out)


# --------------------------------------------------------------------------- output
def _ref_short(row: dict) -> str:
    mark = "" if row.get("status") == "verified" else "*"
    return f"{row['framework']} {row['reference']}{mark}"


def _counts(r: Report) -> str:
    c = {s: sum(f.severity == s for f in r.findings) for s in ("high", "medium", "low")}
    return f"{c['high']} high, {c['medium']} medium, {c['low']} low"


def _supported_description(r: Report) -> str:
    desc = LEVELS.get(r.supported_level, "?")
    if r.supported_level == AUDIT_CEILING and not any(f.caps_level for f in r.findings):
        desc += "; the ceiling for a manifest audit"
    return desc


def to_markdown(r: Report) -> str:
    lines = [f"# Control audit: {r.agent}", "",
             f"- **Declared autonomy:** {r.declared_level} ({LEVELS.get(r.declared_level, '?')})",
             f"- **Highest level current controls support:** {r.supported_level} ({_supported_description(r)})",
             f"- **Verdict:** {r.verdict}", ""]
    if not r.findings:
        lines.append("No findings.")
        return "\n".join(lines)
    counts = {s: sum(f.severity == s for f in r.findings) for s in ("high", "medium", "low")}
    lines += [f"**Findings:** {counts['high']} high, {counts['medium']} medium, {counts['low']} low.", "",
              "| ID | Severity | Control family | Where | Problem | Fix | Caps at |",
              "|---|---|---|---|---|---|---|"]
    for f in r.findings:
        lines.append(f"| {f.id} | {f.severity} | {f.family} | {f.subject} | {f.problem} | {f.fix} | {f.caps_level or '-'} |")
    fams = sorted({f.family for f in r.findings})
    lines += ["", "**Control families with gaps:** " + ", ".join(fams)]
    if any(f.refs for f in r.findings):
        lines += ["", "**Framework references** (see crosswalk/crosswalk.csv; * = checked in a secondary source only):", ""]
        for rid in sorted({f.id for f in r.findings}):
            refs = next(f.refs for f in r.findings if f.id == rid)
            if refs:
                lines.append(f"- {rid}: " + "; ".join(_ref_short(x) for x in refs))
    return "\n".join(lines)


def to_html(reports: list[Report]) -> str:
    e = html.escape
    sections = []
    for r in reports:
        ok = r.verdict.startswith("READY")
        rows = []
        for f in r.findings:
            refs = "<br>".join(
                f'<a href="{e(x["url"])}">{e(_ref_short(x))}</a>' for x in f.refs) or "-"
            rows.append(
                f'<tr class="{e(f.severity)}"><td>{e(f.id)}</td><td>{e(f.severity)}</td>'
                f"<td>{e(f.family)}</td><td>{e(f.subject)}</td><td>{e(f.problem)}</td>"
                f"<td>{e(f.fix)}</td><td>{e(f.caps_level or '-')}</td><td class=refs>{refs}</td></tr>")
        table = ("<table><thead><tr><th>ID</th><th>Severity</th><th>Family</th><th>Where</th>"
                 "<th>Problem</th><th>Fix</th><th>Caps at</th><th>Framework references</th></tr></thead>"
                 f"<tbody>{''.join(rows)}</tbody></table>") if rows else "<p>No findings.</p>"
        sections.append(
            f'<section><h2>{e(r.agent)}</h2><div class="summary {"ok" if ok else "bad"}">'
            f"<div><span>Declared</span><b>{e(r.declared_level)}</b><small>{e(LEVELS.get(r.declared_level, '?'))}</small></div>"
            f"<div><span>Supported</span><b>{e(r.supported_level)}</b> <small>({e(_supported_description(r))})</small></div>"
            f"<div class=verdict>{e(r.verdict)}<small>{_counts(r)}</small></div></div>{table}</section>")
    tpl = string.Template(TEMPLATE.read_text(encoding="utf-8"))
    return tpl.substitute(sections="\n".join(sections),
                          generated=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("manifests", nargs="+")
    p.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    p.add_argument("--html", metavar="PATH", help="also write an HTML report to PATH")
    p.add_argument("--fail-on", choices=["high", "medium", "low"],
                   help="exit 1 on a NOT READY verdict or any finding at or above this severity")
    p.add_argument("--today", help="override today's date (YYYY-MM-DD) for reproducible reports")
    a = p.parse_args(argv)
    try:
        today = dt.date.fromisoformat(a.today) if a.today else None
    except ValueError as exc:
        print(f"ERROR --today: {exc}", file=sys.stderr)
        return 2
    try:
        rules = load_rules()
    except (OSError, ValueError) as exc:
        print(f"ERROR {RULES_DIR}: {exc}", file=sys.stderr)
        return 2
    try:
        xw = load_crosswalk()
    except (OSError, ValueError, csv.Error, KeyError) as exc:
        print(f"ERROR {CROSSWALK}: {exc}", file=sys.stderr)
        return 2
    reports = []
    for path in a.manifests:
        try:
            with open(path, encoding="utf-8") as fh:
                r = audit(json.load(fh), today, rules, xw)
        except (OSError, ValueError) as exc:  # fail closed: unreadable manifest is a failure
            print(f"ERROR {path}: {exc}", file=sys.stderr)
            return 2
        reports.append(r)
        if not a.json:
            print(to_markdown(r) + "\n")
    if a.json:
        data = [{**asdict(r), "verdict": r.verdict} for r in reports]
        print(json.dumps(data[0] if len(data) == 1 else data, indent=2))
    if a.html:
        pathlib.Path(a.html).write_text(to_html(reports), encoding="utf-8")
    if a.fail_on:
        threshold = SEVERITY_ORDER[a.fail_on]
        if any(r.verdict.startswith("NOT READY") or
               any(SEVERITY_ORDER[f.severity] >= threshold for f in r.findings) for r in reports):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
