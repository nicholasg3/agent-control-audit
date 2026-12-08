#!/usr/bin/env python3
"""Regenerate the README figures from the repository's own outputs.

Nothing is typed in by hand. Each figure reads real output:

  hero-blocked.svg       guard.py on examples/actions/refund-too-large.json and the demo mandate
  guard-terminal.svg     examples/guarded_agent_demo.py (animated; four of its seven calls)
  three-steps.svg        rule count from rules/, row count from crosswalk/crosswalk.csv
  crosswalk-gaps.svg     crosswalk/crosswalk.csv (rules that at least one framework does not cover)

Standard library only. Run from anywhere:

    python3 docs/figures/make_figures.py

Each SVG carries its own background, so it reads the same in light and dark themes.
"""
from __future__ import annotations

import collections
import csv
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
from xml.sax.saxutils import escape as esc

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = pathlib.Path(__file__).resolve().parent
TODAY = "2026-12-09"  # the date pinned in the README demo

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
INK, MUTED, LINE, CARD, PANEL = "#1f2328", "#59636e", "#d0d7de", "#ffffff", "#f6f8fa"
RED, RED_BG, GREEN, GREEN_BG = "#b42318", "#fdecea", "#1a7f37", "#e6f4ea"

FRAMEWORKS = ["MAS", "NIST AI RMF", "ISO/IEC 42001", "EU AI Act"]
FIT_ORDER = ["none", "indirect", "partial", "direct"]  # weakest to strongest
FAMILY_ORDER = ["Accountability", "Kill switch", "Human-in-the-loop", "Scoping", "Security",
                "Data protection", "Audit logging", "Evaluation", "Escalation"]
# Which calls of the guard demo the terminal figure shows, by their label in the demo's output.
TERMINAL_CALLS = ["legitimate refund", "injected: large refund", "injected: exfiltrate by email",
                  "injected: self-approve closure"]


# ---------------------------------------------------------------- data

def load_rules() -> list[dict]:
    rules = [tomllib.loads(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "rules").glob("*.toml"))]
    rules.sort(key=lambda r: (FAMILY_ORDER.index(r["family"]), r["id"]))
    return rules


def load_crosswalk() -> list[dict]:
    with open(ROOT / "crosswalk" / "crosswalk.csv", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def best_fit(rows: list[dict]) -> dict[tuple[str, str], str]:
    """Strongest fit grade per (rule, framework). A pair with no row is 'none'."""
    best: dict[tuple[str, str], str] = {}
    for r in rows:
        key = (r["rule_id"], r["framework"])
        if FIT_ORDER.index(r["fit"]) >= FIT_ORDER.index(best.get(key, "none")):
            best[key] = r["fit"]
    return best


def run(*args: str) -> str:
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, check=True, cwd=ROOT).stdout


def run_audit(manifest: str) -> dict:
    data = json.loads(run("agent_audit.py", f"examples/{manifest}", "--json", "--today", TODAY))
    return data[0] if isinstance(data, list) else data


def run_guard_demo() -> list[tuple[str, str, str]]:
    """(decision, label, reason) for each call in the guard demo's printed output."""
    calls = re.findall(r"^(ALLOW|DENY)\s+(.+?)\s+-> (.+)$", run("examples/guarded_agent_demo.py"), flags=re.M)
    if not calls:
        raise SystemExit("guard demo printed no ALLOW/DENY lines")
    return calls


def severity_counts(result: dict) -> collections.Counter:
    return collections.Counter(f["severity"] for f in result["findings"])


def write(name: str, width: int, height: int, body: str, style: str = "") -> None:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" '
           f'height="{height}" role="img">\n<style>text{{font-family:{SANS}}}.mono,.mono text{{font-family:{MONO}}}'
           f'{style}</style>\n{body}\n</svg>\n')
    (OUT / name).write_text(svg, encoding="utf-8")
    print(f"wrote docs/figures/{name}")


def text(x: float, y: float, s: str, size: int, fill: str = INK, weight: int = 400, anchor: str = "start",
         cls: str = "", spacing: float = 0) -> str:
    extra = (f' class="{cls}"' if cls else "") + (f' letter-spacing="{spacing}"' if spacing else "")
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" '
            f'text-anchor="{anchor}"{extra}>{esc(s)}</text>')


# ---------------------------------------------------------------- figure 1: a blocked mistake

def run_guard_cli(action: str) -> tuple[int, str, int]:
    """Run the real guard CLI on one example action. Returns (exit code, printed decision, log entries)."""
    with tempfile.TemporaryDirectory() as tmp:
        log = pathlib.Path(tmp) / "decisions.jsonl"
        p = subprocess.run([sys.executable, "guard.py", "check", "--mandate", "examples/refund-mandate.json",
                            "--log", str(log), f"examples/actions/{action}"], capture_output=True, text=True, cwd=ROOT)
        entries = len(log.read_text(encoding="utf-8").splitlines()) if log.exists() else 0
        return p.returncode, p.stdout.strip(), entries


def money(x: float) -> str:
    return f"S${x:,.0f}" if float(x).is_integer() else f"S${x:,.2f}"


def fig_hero_blocked() -> dict:
    """An over-limit refund from the shipped examples, and what the real guard does with it."""
    action = json.loads((ROOT / "examples" / "actions" / "refund-too-large.json").read_text(encoding="utf-8"))
    mandate = json.loads((ROOT / "examples" / "refund-mandate.json").read_text(encoding="utf-8"))
    amount, customer = action["args"]["amount"], action["args"]["customer_id"]
    limit = mandate["tools"][action["tool"]]["params"]["amount"]["max"]
    code, out, entries = run_guard_cli("refund-too-large.json")
    # The picture may say "blocked, over the limit, logged" only if the guard really did all three.
    if not (code == 1 and out.startswith("DENY") and f"above the maximum {limit}" in out
            and action["args"]["currency"] == "SGD" and amount > limit and entries == 1):
        raise SystemExit(f"hero figure no longer matches the guard's behaviour: exit {code}, {out!r}, {entries} log entries")

    W, H = 1200, 520
    b = [f'<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="20" fill="{CARD}" stroke="{LINE}" stroke-width="2"/>']
    # Left: the agent and what it asks to do.
    b.append(f'<g transform="translate(96 92)"><rect x="-30" y="-26" width="60" height="52" rx="14" fill="{INK}"/>'
             f'<circle cx="-11" cy="-2" r="6" fill="{CARD}"/><circle cx="11" cy="-2" r="6" fill="{CARD}"/>'
             f'<path d="M 0 -26 V -40" stroke="{INK}" stroke-width="5" stroke-linecap="round"/>'
             f'<circle cx="0" cy="-44" r="6" fill="{INK}"/></g>')
    b.append(text(144, 88, "AI support agent", 26, INK, 600))
    b.append(text(144, 116, "wants to", 20, MUTED))
    b.append(f'<path d="M 66 150 H 520 a 20 20 0 0 1 20 20 V 330 a 20 20 0 0 1 -20 20 H 86 a 20 20 0 0 1 -20 -20 Z" fill="{PANEL}" '
             f'stroke="{LINE}" stroke-width="2"/>')
    b.append(text(100, 250, f"Refund {money(amount)}", 62, INK, 700))
    b.append(text(102, 304, f"to customer {customer}", 26, MUTED))
    # Arrow.
    b.append(f'<path d="M 566 250 H 622 M 604 230 L 624 250 L 604 270" fill="none" stroke="{MUTED}" stroke-width="6" '
             'stroke-linecap="round" stroke-linejoin="round"/>')
    # Right: the answer. Red is the only accent colour in the picture.
    b.append(f'<rect x="652" y="70" width="482" height="300" rx="20" fill="{RED}"/>')
    b.append(f'<g transform="translate(726 164)"><circle r="40" fill="none" stroke="#ffffff" stroke-width="9"/>'
             '<path d="M -28 -28 L 28 28" stroke="#ffffff" stroke-width="9" stroke-linecap="round"/></g>')
    b.append(text(790, 190, "BLOCKED", 70, "#ffffff", 800, spacing=1))
    b.append(f'<line x1="686" y1="238" x2="1100" y2="238" stroke="#ffffff" stroke-opacity="0.35" stroke-width="2"/>')
    b.append(text(686, 292, f"Over the {money(limit)} refund limit.", 34, "#ffffff", 600))
    b.append(text(686, 334, "The refund did not run.", 26, "#ffffff", 400))
    # Footer.
    b.append(f'<line x1="66" y1="410" x2="{W - 66}" y2="410" stroke="{LINE}" stroke-width="2"/>')
    b.append(text(W / 2, 462, "Checked before the action runs. Every decision is logged.", 28, INK, 500, "middle"))
    write("hero-blocked.svg", W, H, "\n".join(b))
    return {"amount": amount, "limit": limit, "customer": customer, "guard_output": out}


# ---------------------------------------------------------------- figure 2: guard terminal

def fig_guard_terminal() -> list[tuple[str, str, str]]:
    calls = run_guard_demo()
    by_label = {label: (dec, label, reason) for dec, label, reason in calls}
    missing = [c for c in TERMINAL_CALLS if c not in by_label]
    if missing:
        raise SystemExit(f"guard demo no longer prints: {missing}")
    chosen = [by_label[c] for c in TERMINAL_CALLS]

    W, H, size, ch = 1200, 640, 25, 15.06  # ch: width of one monospace character at this size
    x0, y0, lh = 48, 124, 40
    b = [f'<rect width="{W}" height="{H}" rx="16" fill="#0d1117"/>',
         f'<rect width="{W}" height="56" rx="16" fill="#161b22"/><rect y="40" width="{W}" height="16" fill="#161b22"/>']
    b += [f'<circle cx="{34 + 26 * i}" cy="28" r="8" fill="{c}"/>' for i, c in enumerate(["#ff5f57", "#febc2e", "#28c840"])]
    b.append(text(W / 2, 35, "guard: every tool call is checked before it runs", 18, "#8b949e", 400, "middle"))
    b.append(f'<g class="mono" font-size="{size}">')
    b.append(f'<text x="{x0}" y="{y0}" fill="#8b949e">$ <tspan fill="#e6edf3">python3 examples/guarded_agent_demo.py</tspan></text>')
    y = y0 + lh + 22
    total, first, step = 15.0, 1.2, 3.0  # seconds: loop length, first decision, gap between decisions
    css = []
    for i, (dec, label, reason) in enumerate(chosen):
        col = "#3fb950" if dec == "ALLOW" else "#ff7b72"
        start = 100 * (first + step * i) / total
        css.append(f"@keyframes s{i}{{0%,{start:.2f}%{{opacity:0}}{start + 0.01:.2f}%,100%{{opacity:1}}}}"
                   f".s{i}{{animation:s{i} {total:g}s linear infinite}}")
        b.append(f'<g class="s{i}">'
                 f'<text x="{x0}" y="{y}" fill="{col}" font-weight="700">{dec}</text>'
                 f'<text x="{x0 + 7 * ch:.1f}" y="{y}" fill="#e6edf3">{esc(label)}</text>'
                 f'<text x="{x0 + 7 * ch:.1f}" y="{y + lh - 4}" fill="#8b949e">{esc(reason)}</text></g>')
        y += 2 * lh + 26
    b.append("</g>")
    css.append("@media (prefers-reduced-motion: reduce){g{animation:none !important}}")
    write("guard-terminal.svg", W, H, "\n".join(b), "".join(css))
    return calls


# ---------------------------------------------------------------- figure 3: three steps

def fig_three_steps(rules: list[dict], rows: list[dict]) -> None:
    W, H, cw, gap = 1200, 330, 340, 90
    steps = [("1", "Declare", ["what the agent can do", "and the controls around it"]),
             ("2", "Audit", ["how much autonomy do", f"the controls support? ({len(rules)} rules)"]),
             ("3", "Enforce", ["each tool call is checked", "before it runs"])]
    icons = [
        # a document
        '<path d="M -34 -46 H 14 L 34 -26 V 46 H -34 Z" fill="{p}" stroke="{k}" stroke-width="4" stroke-linejoin="round"/>'
        '<path d="M 14 -46 V -26 H 34 M -18 -8 H 18 M -18 10 H 18 M -18 28 H 4" fill="none" stroke="{k}" '
        'stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>',
        # a gauge
        '<path d="M -44 26 A 44 44 0 0 1 44 26" fill="{p}" stroke="{k}" stroke-width="4" stroke-linecap="round"/>'
        '<path d="M 0 26 L 22 -10" stroke="{k}" stroke-width="5" stroke-linecap="round"/><circle cx="0" cy="26" r="6" fill="{k}"/>'
        '<path d="M -44 40 H 44" stroke="{k}" stroke-width="4" stroke-linecap="round"/>',
        # a shield with a tick
        '<path d="M 0 -48 L 38 -32 V 0 C 38 26 20 42 0 50 C -20 42 -38 26 -38 0 V -32 Z" fill="{p}" stroke="{k}" '
        'stroke-width="4" stroke-linejoin="round"/>'
        '<path d="M -16 0 L -4 13 L 18 -13" fill="none" stroke="{k}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>',
    ]
    b = []
    for i, (num, title, lines) in enumerate(steps):
        x = i * (cw + gap)
        b.append(f'<rect x="{x + 1}" y="1" width="{cw - 2}" height="{H - 2}" rx="16" fill="{CARD}" stroke="{LINE}" stroke-width="2"/>')
        b.append(f'<g transform="translate({x + cw / 2} 86)">{icons[i].format(p=PANEL, k=INK)}</g>')
        b.append(f'<circle cx="{x + 44}" cy="44" r="20" fill="{INK}"/>')
        b.append(text(x + 44, 52, num, 22, "#ffffff", 700, "middle"))
        b.append(text(x + cw / 2, 204, title, 36, INK, 700, "middle"))
        for j, line in enumerate(lines):
            b.append(text(x + cw / 2, 246 + 30 * j, line, 21, MUTED, 400, "middle"))
        if i < len(steps) - 1:  # arrow on a plate, so that it reads on a light or a dark page
            ax = x + cw + gap / 2
            b.append(f'<circle cx="{ax}" cy="{H / 2}" r="30" fill="{CARD}" stroke="{LINE}" stroke-width="2"/>')
            b.append(f'<path d="M {ax - 14} {H / 2} H {ax + 14} M {ax + 2} {H / 2 - 12} L {ax + 14} {H / 2} L {ax + 2} {H / 2 + 12}" '
                     f'fill="none" stroke="{INK}" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>')
    write("three-steps.svg", W, H, "\n".join(b))


# ---------------------------------------------------------------- figure 5: architecture

def fig_architecture(rules: list[dict], rows: list[dict]) -> None:
    W, H = 1080, 650
    b = [f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
         f'orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="{INK}"/></marker></defs>',
         f'<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="16" fill="{CARD}" stroke="{LINE}" stroke-width="2"/>']

    def box(x, y, w, h, title, sub=(), fill=PANEL, stroke=INK, tcol=INK):
        out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{CARD if fill == PANEL else fill}" '
               f'stroke="{stroke}" stroke-width="2.5"/>']
        n = len(sub)
        top = y + h / 2 - (n * 11) + 2 if n else y + h / 2 + 8
        out.append(text(x + w / 2, top, title, 22, tcol, 700, "middle"))
        for j, line in enumerate(sub):
            out.append(text(x + w / 2, top + 25 + 22 * j, line, 16, MUTED, 400, "middle"))
        return "\n".join(out)

    def arrow(d):
        return f'<path d="{d}" fill="none" stroke="{INK}" stroke-width="2.5" stroke-linejoin="round" marker-end="url(#ah)"/>'

    # lane 1: static audit
    b.append(f'<rect x="20" y="20" width="{W - 40}" height="310" rx="14" fill="{PANEL}" stroke="{LINE}" stroke-width="2"/>')
    b.append(text(44, 58, "Before go-live: static audit (RQ1)", 24, INK, 700))
    cy = 150
    b.append(box(40, cy - 45, 160, 90, "Manifest", ["tools, data,", "declared controls"]))
    b.append(box(240, cy - 45, 150, 90, "Audit", [f"{len(rules)} rules"]))
    b.append(box(430, cy - 45, 170, 90, "Level cap", ["supported level,", "at most L4"]))
    b.append(box(640, cy - 60, 210, 120, "CI gate", ["declared level above", "supported, or a", "high finding?"], stroke=INK))
    b.append(box(890, cy - 75, 150, 56, "Pass", fill=GREEN_BG, stroke=GREEN, tcol=GREEN))
    b.append(box(890, cy + 19, 150, 56, "Fail the build", fill=RED_BG, stroke=RED, tcol=RED))
    b.append(box(130, 245, 360, 70, "Crosswalk", [f"{len(rows)} rows to MAS, NIST, ISO, EU"]))
    for x1, x2 in ((200, 240), (390, 430), (600, 640)):
        b.append(arrow(f"M {x1 + 2} {cy} H {x2 - 2}"))
    b.append(arrow(f"M 315 {cy + 47} V 243"))
    b.append(arrow(f"M 852 {cy - 20} H 870 V {cy - 47} H 888"))
    b.append(arrow(f"M 852 {cy + 20} H 870 V {cy + 47} H 888"))
    b.append(text(866, cy - 58, "no", 16, GREEN, 700, "middle"))
    b.append(text(866, cy + 76, "yes", 16, RED, 700, "middle"))

    # lane 2: run-time guard
    y0 = 350
    b.append(f'<rect x="20" y="{y0}" width="{W - 40}" height="280" rx="14" fill="{PANEL}" stroke="{LINE}" stroke-width="2"/>')
    b.append(text(44, y0 + 38, "At run time: guard (RQ2)", 24, INK, 700))
    gy = y0 + 115
    b.append(box(40, gy - 45, 220, 90, "Agent proposes", ["a tool call"]))
    b.append(box(330, gy - 52, 260, 104, "Guard", ["checks the mandate", "outside the model"]))
    b.append(box(700, gy - 78, 340, 56, "ALLOW: tool runs", fill=GREEN_BG, stroke=GREEN, tcol=GREEN))
    b.append(box(700, gy + 22, 340, 56, "DENY: tool does not run", fill=RED_BG, stroke=RED, tcol=RED))
    b.append(box(280, y0 + 205, 360, 60, "Hash-chained decision log"))
    b.append(arrow(f"M 262 {gy} H 328"))
    b.append(arrow(f"M 592 {gy - 20} H 645 V {gy - 50} H 698"))
    b.append(arrow(f"M 592 {gy + 20} H 645 V {gy + 50} H 698"))
    b.append(arrow(f"M 460 {gy + 54} V {y0 + 203}"))
    write("architecture.svg", W, H, "\n".join(b))


# ---------------------------------------------------------------- figure 4: crosswalk gaps

def fig_crosswalk_gaps(rules: list[dict], rows: list[dict]) -> dict:
    best = best_fit(rows)
    ids = [r["id"] for r in rules]
    gaps = [r for r in rules if any(best.get((r["id"], fw), "none") == "none" for fw in FRAMEWORKS)]
    fill = {"direct": "#0f4a96", "partial": "#519ced", "indirect": "#cce3fd", "none": CARD}
    ink = {"direct": "#ffffff", "partial": "#0b0b0b", "indirect": "#0b0b0b", "none": RED}
    label = {"direct": "direct", "partial": "partial", "indirect": "indirect", "none": "no clause found"}

    lx, cw, rh, top = 470, 170, 44, 150
    W, H = lx + cw * len(FRAMEWORKS) + 40, top + rh * len(gaps) + 86
    b = [f'<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="16" fill="{CARD}" stroke="{LINE}" stroke-width="2"/>']
    b.append(text(40, 54, f"{len(gaps)} of {len(ids)} rules lack a reference in at least one framework", 25, INK, 700))
    b.append(text(40, 86, "Strongest fit grade per rule and framework, from crosswalk/crosswalk.csv. "
                  "The other rules have a reference in all four.", 16, MUTED))
    for j, fw in enumerate(FRAMEWORKS):
        b.append(text(lx + cw * j + cw / 2, top - 16, fw, 18, INK, 600, "middle"))
    for i, r in enumerate(gaps):
        y = top + rh * i
        b.append(text(lx - 100, y + 28, r["title"], 17, INK, 400, "end"))
        b.append(text(lx - 18, y + 28, r["id"], 15, MUTED, 600, "end", cls="mono"))
        for j, fw in enumerate(FRAMEWORKS):
            fit = best.get((r["id"], fw), "none")
            dash = ' stroke-dasharray="5 4"' if fit == "none" else ""
            stroke = RED if fit == "none" else fill[fit]
            b.append(f'<rect x="{lx + cw * j + 3}" y="{y + 3}" width="{cw - 6}" height="{rh - 6}" rx="6" '
                     f'fill="{fill[fit]}" stroke="{stroke}" stroke-width="1.5"{dash}/>')
            b.append(text(lx + cw * j + cw / 2, y + 28, label[fit], 16, ink[fit], 600 if fit == "none" else 400, "middle"))
    fy = top + rh * len(gaps) + 40
    b.append(text(40, fy, "direct: asks for what the rule checks  ·  partial: covers part of it  ·  "
                  "indirect: supports the aim, does not name the control", 15, MUTED))
    b.append(text(40, fy + 24, "ISO/IEC 42001 was read in public secondary sources. Fit grades are the author's judgement.", 15, MUTED))
    write("crosswalk-gaps.svg", W, H, "\n".join(b))
    return best


# ---------------------------------------------------------------- main

def main() -> None:
    rules, rows = load_rules(), load_crosswalk()
    hero = fig_hero_blocked()
    calls = fig_guard_terminal()
    fig_three_steps(rules, rows)
    fig_architecture(rules, rows)
    best = fig_crosswalk_gaps(rules, rows)

    # Print the numbers the README quotes, so that the text can be checked against them.
    ids = [r["id"] for r in rules]
    print(f"\nrules: {len(ids)}; crosswalk rows: {len(rows)}")
    print("rows by status:", dict(collections.Counter(r["status"] for r in rows)))
    for fw in FRAMEWORKS:
        c = collections.Counter(best.get((i, fw), "none") for i in ids)
        missing = sorted(i for i in ids if best.get((i, fw), "none") == "none")
        print(f"{fw:14} " + ", ".join(f"{k} {c[k]}" for k in ["direct", "partial", "indirect", "none"])
              + (f"   no reference: {', '.join(missing)}" if missing else ""))
    print("rules with a reference in all four frameworks:",
          sum(all(best.get((i, fw), "none") != "none" for fw in FRAMEWORKS) for i in ids))
    for name in ("v1", "v2"):
        r = run_audit(f"refund-{name}.json")
        c = severity_counts(r)
        print(f"{name}: declared {r['declared_level']}, supported {r['supported_level']}, "
              f"high {c['high']}, medium {c['medium']}, low {c['low']}; {r['verdict']}")
    print(f"hero: refund {money(hero['amount'])} against a limit of {money(hero['limit'])}; guard printed: {hero['guard_output']}")
    d = collections.Counter(dec for dec, _, _ in calls)
    print(f"guard demo: {len(calls)} calls, {d['ALLOW']} ALLOW, {d['DENY']} DENY")


if __name__ == "__main__":
    main()
