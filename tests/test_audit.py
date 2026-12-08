import contextlib
import copy
import io
import csv
import datetime as dt
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import agent_audit as aa  # noqa: E402

TODAY = dt.date(2026, 12, 9)


def load(n):
    return json.loads((ROOT / "examples" / n).read_text())


def quiet_main(args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return aa.main(args)


def capture_main(args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = aa.main(args)
    return code, stdout.getvalue(), stderr.getvalue()


def ids(m):
    return {f.id for f in aa.audit(m, TODAY).findings}


# One mutation per rule. Applied to the clean v2 manifest, each must make exactly that rule fire.
def _tool(m, name):
    return next(t for t in m["tools"] if t["name"] == name)


def _add_tool(m, **t):
    m["tools"].append({"name": "extra", "logged": True, **t})


MUTATIONS = {
    "DECL-1": lambda m: _add_tool(m, human_approval=True, rate_limit="1/h", credential_scope="least_privilege"),
    "ACC-1": lambda m: m["agent"].pop("owner"),
    "ACC-2": lambda m: m["controls"].pop("incident_owner"),
    "KILL-1": lambda m: m["controls"].pop("kill_switch"),
    "INJ-1": lambda m: m["controls"].pop("injection_filter"),
    "INJ-2": lambda m: m["controls"]["eval_suite"].update(injection=1),
    "HITL-1": lambda m: _add_tool(m, access="irreversible", rate_limit="1/h", credential_scope="least_privilege"),
    "LIM-1": lambda m: _tool(m, "issue_refund").pop("limit"),
    "LIM-2": lambda m: _tool(m, "issue_refund").update(limit_enforced_in="prompt"),
    "LIM-3": lambda m: _tool(m, "issue_refund").pop("aggregate_limit"),
    "RATE-1": lambda m: _tool(m, "issue_refund").pop("rate_limit"),
    "LOG-1": lambda m: _tool(m, "lookup_transaction").update(logged=False),
    "LOG-2": lambda m: m["controls"].update(audit_log_retention_days=90),
    "CRED-1": lambda m: _add_tool(m, access="read", data_classes=["credentials"]),
    "CRED-2": lambda m: _tool(m, "issue_refund").update(credential_scope="broad"),
    "PII-1": lambda m: _tool(m, "issue_refund")["data_classes"].append("pii") or _tool(m, "issue_refund").update(purpose_bound=False),
    "PURP-1": lambda m: m["agent"].pop("data_purpose"),
    "EXF-1": lambda m: _add_tool(m, access="read", egress=True, human_approval=True),
    "TRI-1": lambda m: _add_tool(m, access="read", egress=True, egress_allowlist=["partner.example"]),
    "FAIR-1": lambda m: _tool(m, "issue_refund").update(decides_about_individuals=True),
    "EVAL-1": lambda m: m["controls"].pop("eval_suite"),
    "EVAL-2": lambda m: m["controls"]["eval_suite"].update(adversarial=2),
    "EVAL-3": lambda m: m["controls"]["eval_suite"].update(last_run="2026-09-01"),
    "EVAL-4": lambda m: m["controls"]["eval_suite"].update(failures_open=1),
    "ESC-1": lambda m: m["controls"].pop("escalation_rule"),
}


class RuleCoverage(unittest.TestCase):
    def test_every_rule_has_a_check_and_a_mutation(self):
        rules = aa.load_rules()
        self.assertEqual(set(rules), set(aa.CHECKS))
        self.assertEqual(set(rules), set(MUTATIONS))
        self.assertGreaterEqual(len(rules), 24)

    def test_clean_manifest_has_no_findings(self):
        self.assertEqual(ids(load("refund-v2.json")), set())

    def test_each_rule_fails_and_passes(self):
        base = load("refund-v2.json")
        for rid, mutate in MUTATIONS.items():
            with self.subTest(rule=rid):
                m = copy.deepcopy(base)
                mutate(m)
                self.assertIn(rid, ids(m), f"{rid} did not fire on its failing example")
                self.assertNotIn(rid, ids(base), f"{rid} fired on the passing example")

    def test_rule_files_are_well_formed(self):
        for r in aa.load_rules().values():
            self.assertIn(r.severity, aa.SEVERITY_ORDER)
            self.assertTrue(r.rationale.strip())
            if r.caps_level:
                self.assertIn(r.caps_level, aa.LEVELS)


class Examples(unittest.TestCase):
    def test_v1_not_ready(self):
        r = aa.audit(load("refund-v1.json"), TODAY)
        got = {f.id for f in r.findings}
        for must in ["KILL-1", "INJ-1", "HITL-1", "LIM-2", "LOG-1", "EVAL-2", "EVAL-3", "EVAL-4"]:
            self.assertIn(must, got)
        self.assertEqual(r.supported_level, "L2")
        self.assertTrue(r.verdict.startswith("NOT READY"))

    def test_v2_ready(self):
        r = aa.audit(load("refund-v2.json"), TODAY)
        self.assertEqual(r.supported_level, "L4")
        self.assertTrue(r.verdict.startswith("READY"))

    def test_manifest_audit_supports_at_most_l4(self):
        m = load("refund-v2.json")
        r = aa.audit(m, TODAY)
        self.assertEqual(r.supported_level, "L4")
        description = "L4 (execute autonomously within hard constraints; the ceiling for a manifest audit)"
        self.assertIn(description, aa.to_markdown(r))
        self.assertIn(description, re.sub(r"<[^>]+>", "", aa.to_html([r])))
        m["agent"]["autonomy_level"] = "L5"
        self.assertTrue(aa.audit(m, TODAY).verdict.startswith("NOT READY"))

    def test_research_agent_trifecta(self):
        r = aa.audit(load("research-agent.json"), TODAY)
        got = {f.id for f in r.findings}
        self.assertTrue({"TRI-1", "EXF-1", "LOG-1", "INJ-2", "PURP-1"} <= got)
        self.assertEqual(r.supported_level, "L2")

    def test_payments_agent_medium_only(self):
        r = aa.audit(load("payments-agent.json"), TODAY)
        self.assertEqual({f.severity for f in r.findings}, {"medium"})
        self.assertTrue(r.verdict.startswith("READY"))

    def test_trifecta_broken_by_human_approval(self):
        m = load("research-agent.json")
        _tool(m, "send_email")["human_approval"] = True
        self.assertNotIn("TRI-1", ids(m))


class FailClosed(unittest.TestCase):
    def test_missing_or_unknown_access_is_treated_as_irreversible(self):
        for access in ({}, {"access": "Write"}, {"access": []}):
            with self.subTest(access=access):
                m = load("refund-v2.json")
                _add_tool(m, **access)
                r = aa.audit(m, TODAY)
                self.assertEqual({f.id for f in r.findings}, {"DECL-1", "HITL-1", "CRED-2", "RATE-1"})
                self.assertEqual(r.supported_level, "L2")
                self.assertTrue(r.verdict.startswith("NOT READY"))

    def test_tools_moving_money_require_write_controls_even_with_read_access(self):
        m = load("refund-v2.json")
        _add_tool(m, access="read", moves_money=True)
        self.assertEqual(ids(m), {"LIM-1", "RATE-1", "CRED-2"})

    def test_string_booleans_cannot_bypass_cli_gate(self):
        m = load("refund-v2.json")
        _add_tool(m, name="delete_customer", access="irreversible", data_classes=["pii"],
                  human_approval="false", logged="no", purpose_bound="no",
                  rate_limit="5 per hour", credential_scope="least_privilege")
        path = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())) / "manifest.json"
        path.write_text(json.dumps(m))
        code, _, stderr = capture_main([str(path), "--fail-on", "high", "--today", TODAY.isoformat()])
        self.assertEqual(code, 2)
        self.assertIn("tools[2].human_approval must be true or false", stderr)

    def test_boolean_fields_require_booleans(self):
        fields = {
            "agent": ("reads_untrusted_content",),
            "tools[0]": ("moves_money", "human_approval", "logged", "purpose_bound",
                         "egress", "decides_about_individuals"),
            "controls": ("fairness_tested",),
        }
        for section, names in fields.items():
            for name in names:
                for value in ("false", 0, None):
                    with self.subTest(section=section, field=name, value=value):
                        m = load("refund-v2.json")
                        target = m["tools"][0] if section == "tools[0]" else m[section]
                        target[name] = value
                        message = f"{section}.{name} must be true or false"
                        with self.assertRaisesRegex(ValueError, re.escape(message)):
                            aa.validate_manifest(m, TODAY)

    def test_unknown_data_classes_cannot_bypass_cli_gate(self):
        m = load("refund-v2.json")
        m["tools"].append({"name": "vault_read", "access": "read", "data_classes": ["PII", "Credentials"]})
        path = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())) / "manifest.json"
        path.write_text(json.dumps(m))
        code, _, stderr = capture_main([str(path), "--fail-on", "high", "--today", TODAY.isoformat()])
        self.assertEqual(code, 2)
        self.assertIn("tools[2].data_classes", stderr)
        self.assertIn("'PII'", stderr)
        for allowed in ("pii", "financial", "credentials", "health"):
            self.assertIn(allowed, stderr)

    def test_data_classes_require_known_lowercase_values(self):
        for value in ("PII", "Credentials", "secret", 42):
            with self.subTest(value=value):
                m = load("refund-v2.json")
                m["tools"][0]["data_classes"] = [value]
                with self.assertRaisesRegex(ValueError, re.escape(repr(value))):
                    aa.validate_manifest(m, TODAY)

    def test_blank_agent_and_control_fields_trigger_findings(self):
        cases = (
            ("agent", "owner", "ACC-1"),
            ("agent", "data_purpose", "PURP-1"),
            ("controls", "incident_owner", "ACC-2"),
            ("controls", "kill_switch", "KILL-1"),
            ("controls", "injection_filter", "INJ-1"),
            ("controls", "escalation_rule", "ESC-1"),
        )
        for section, name, finding in cases:
            with self.subTest(field=name):
                m = load("refund-v2.json")
                m[section][name] = " "
                self.assertEqual(ids(m), {finding})

    def test_tool_controls_require_nonblank_values(self):
        cases = (
            ("limit", ("", "  ", 0, -1, ["S$50"]), "LIM-1"),
            ("aggregate_limit", (" ", 123, ["S$100"]), "LIM-3"),
            ("rate_limit", (" ", 123, ["20 per hour"]), "RATE-1"),
            ("limit_enforced_in", (" ",), "LIM-2"),
            ("credential_scope", (" ",), "CRED-2"),
        )
        for field, values, finding in cases:
            for value in values:
                with self.subTest(field=field, value=value):
                    m = load("refund-v2.json")
                    _tool(m, "issue_refund")[field] = value
                    self.assertEqual(ids(m), {finding})
        m = load("refund-v2.json")
        _tool(m, "issue_refund")["limit"] = 50
        self.assertEqual(ids(m), set())

    def test_egress_allowlist_requires_nonblank_strings(self):
        for value in (" ", [], [""], ["example.test", "\t"], [33], 1, "example.test", ["example.test"]):
            with self.subTest(value=value):
                m = load("refund-v2.json")
                _add_tool(m, access="read", egress=True, human_approval=True, egress_allowlist=value)
                expected = set() if value in ("example.test", ["example.test"]) else {"EXF-1"}
                self.assertEqual(ids(m), expected)

    def test_control_fields_reject_unsupported_types(self):
        fields = {
            "agent": ("owner", "data_purpose"),
            "controls": ("incident_owner", "kill_switch", "injection_filter", "escalation_rule"),
            "tools[0]": ("limit", "aggregate_limit", "rate_limit", "credential_scope",
                         "limit_enforced_in", "egress_allowlist"),
        }
        for section, names in fields.items():
            for name in names:
                for value in ({}, None, True):
                    with self.subTest(section=section, field=name, value=value):
                        m = load("refund-v2.json")
                        target = m["tools"][0] if section == "tools[0]" else m[section]
                        target[name] = value
                        with self.assertRaisesRegex(ValueError, re.escape(f"{section}.{name}")):
                            aa.validate_manifest(m, TODAY)

    def test_invalid_eval_dates_are_manifest_errors(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "manifest.json"
            for value, error in (("2026-12-10", "is in the future"), ("yesterday", "valid ISO date"),
                                 (123, "valid ISO date"), ("", "valid ISO date")):
                with self.subTest(value=value):
                    m = load("refund-v2.json")
                    m["controls"]["eval_suite"]["last_run"] = value
                    path.write_text(json.dumps(m))
                    code, _, stderr = capture_main([str(path), "--today", TODAY.isoformat()])
                    self.assertEqual(code, 2)
                    self.assertIn(f"ERROR {path}: eval_suite.last_run", stderr)
                    self.assertIn(error, stderr)

    def test_bad_manifest_types_are_clean_cli_errors(self):
        fixtures = [
            ({"tools": "oops"}, "tools"),
            ({"tools": ["oops"]}, "tools[0]"),
            ({"tools": [{"data_classes": "pii"}]}, "data_classes"),
            ({"tools": [{"data_classes": [{}]}]}, "data_classes"),
            ({"agent": []}, "agent"),
            ({"controls": "oops"}, "controls"),
            ({"controls": {"eval_suite": []}}, "eval_suite"),
            ({"controls": {"audit_log_retention_days": "365"}}, "audit_log_retention_days"),
        ]
        for field, value in (("adversarial", "many"), ("injection", "x"), ("failures_open", "x"),
                             ("golden", -1), ("adversarial", True), ("injection", 5.0)):
            fixtures.append(({"controls": {"eval_suite": {field: value}}}, field))
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "bad.json"
            for manifest, field in fixtures:
                with self.subTest(manifest=manifest):
                    manifest = {"agent": {"autonomy_level": "L0"}, **manifest}
                    path.write_text(json.dumps(manifest))
                    code, _, stderr = capture_main([str(path), "--today", TODAY.isoformat()])
                    self.assertEqual(code, 2)
                    self.assertIn(f"ERROR {path}:", stderr)
                    self.assertIn(field, stderr)
                    self.assertNotIn("Traceback", stderr)

    def test_empty_manifest_fails_closed(self):
        path = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())) / "manifest.json"
        path.write_text("{}")
        code, _, stderr = capture_main([str(path), "--fail-on", "high", "--today", TODAY.isoformat()])
        self.assertEqual(code, 2)
        self.assertIn("agent.autonomy_level is required (L0-L5)", stderr)

    def test_missing_autonomy_level_is_a_manifest_error(self):
        m = load("refund-v2.json")
        del m["agent"]["autonomy_level"]
        with self.assertRaisesRegex(ValueError, r"agent\.autonomy_level is required \(L0-L5\)"):
            aa.validate_manifest(m, TODAY)

    def test_l4_only_manifest_is_not_ready(self):
        r = aa.audit({"agent": {"autonomy_level": "L4"}}, TODAY)
        high = {f.id for f in r.findings if f.severity == "high"}
        self.assertTrue({"EVAL-1", "KILL-1"} <= high)
        self.assertEqual(r.supported_level, "L2")
        self.assertTrue(r.verdict.startswith("NOT READY"))

    def test_undated_eval_counts_as_stale(self):
        m = load("refund-v2.json")
        del m["controls"]["eval_suite"]["last_run"]
        self.assertIn("EVAL-3", ids(m))

    def test_undeclared_credential_scope_fails(self):
        m = load("refund-v2.json")
        del _tool(m, "issue_refund")["credential_scope"]
        self.assertIn("CRED-2", ids(m))

    def test_bad_autonomy_level_rejected(self):
        with self.assertRaises(ValueError):
            aa.audit({"agent": {"autonomy_level": "L9"}}, TODAY)

    def test_non_object_manifest_rejected(self):
        with self.assertRaises(ValueError):
            aa.audit([], TODAY)

    def test_cli_unreadable_manifest_exits_2(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
        self.assertEqual(quiet_main([fh.name]), 2)


class CLI(unittest.TestCase):
    def test_cli_fail_on(self):
        ex = ROOT / "examples"
        self.assertEqual(quiet_main([str(ex / "refund-v1.json"), "--fail-on", "high", "--today", "2026-12-09"]), 1)
        self.assertEqual(quiet_main([str(ex / "refund-v2.json"), "--fail-on", "high", "--today", "2026-12-09"]), 0)
        self.assertEqual(quiet_main([str(ex / "payments-agent.json"), "--fail-on", "medium", "--today", "2026-12-09"]), 1)

    def test_cli_gate_rejects_not_ready_verdict_with_medium_only_findings(self):
        m = load("refund-v2.json")
        del m["controls"]["escalation_rule"]
        r = aa.audit(m, TODAY)
        self.assertEqual((r.declared_level, r.supported_level), ("L4", "L3"))
        self.assertEqual([f.severity for f in r.findings], ["medium"])
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "capped.json"
            path.write_text(json.dumps(m))
            paths = [str(ROOT / "examples/refund-v2.json"), str(path)]
            self.assertEqual(quiet_main([*paths, "--today", TODAY.isoformat()]), 0)
            self.assertEqual(quiet_main([*paths, "--today", TODAY.isoformat(), "--fail-on", "high"]), 1)

    def test_html_report(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "r.html"
            quiet_main([str(ROOT / "examples/refund-v1.json"), "--html", str(out), "--today", "2026-12-09"])
            s = out.read_text()
            self.assertIn("LIM-2", s)
            self.assertIn("NOT READY", s)
            self.assertIn("nvlpubs.nist.gov", s)

    def test_json_output_is_parseable(self):
        p = subprocess.run([sys.executable, str(ROOT / "agent_audit.py"), str(ROOT / "examples/refund-v1.json"),
                            "--json", "--today", "2026-12-09"], capture_output=True, text=True)
        d = json.loads(p.stdout)
        self.assertEqual(d["supported_level"], "L2")

    def test_json_for_multiple_manifests_is_one_ordered_array(self):
        paths = [str(ROOT / "examples" / name) for name in ("refund-v1.json", "refund-v2.json")]
        code, stdout, stderr = capture_main([*paths, "--json", "--today", TODAY.isoformat()])
        self.assertEqual(code, 0, stderr)
        reports = json.loads(stdout)
        self.assertEqual([r["agent"] for r in reports],
                         [load(name)["agent"]["name"] for name in ("refund-v1.json", "refund-v2.json")])


class Crosswalk(unittest.TestCase):
    FRAMEWORKS = {"MAS", "NIST AI RMF", "ISO/IEC 42001", "EU AI Act"}

    def setUp(self):
        with open(ROOT / "crosswalk" / "crosswalk.csv", newline="", encoding="utf-8") as fh:
            self.rows = list(csv.DictReader(fh))

    def test_every_rule_mapped_or_explained(self):
        rules = set(aa.load_rules())
        mapped = {r["rule_id"] for r in self.rows}
        self.assertLessEqual(rules - mapped, {"DECL-1"}, "rules with no crosswalk row")

    def test_declared_access_finding_allows_missing_crosswalk_rows(self):
        m = load("refund-v2.json")
        _add_tool(m)
        crosswalk = aa.load_crosswalk()
        crosswalk.pop("DECL-1", None)
        r = aa.audit(m, TODAY, crosswalk=crosswalk)
        self.assertEqual([f.refs for f in r.findings if f.id == "DECL-1"], [[]])

    def test_missing_crosswalk_is_cli_error(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "missing.csv"
            with self.assertRaises(OSError):
                aa.load_crosswalk(path)
            with patch.object(aa, "CROSSWALK", path):
                code, _, stderr = capture_main([str(ROOT / "examples/refund-v2.json")])
            self.assertEqual(code, 2)
            self.assertIn(f"ERROR {path}:", stderr)

    def test_rows_well_formed(self):
        for r in self.rows:
            with self.subTest(row=r):
                self.assertIn(r["framework"], self.FRAMEWORKS | {"none"})
                self.assertIn(r["status"], {"verified", "secondary", "unverified", "n/a"})
                self.assertIn(r["fit"], {"direct", "partial", "indirect", "none"})
                if r["framework"] != "none":
                    self.assertTrue(r["url"].startswith("https://"), r)

    def test_reference_matches_source_document(self):
        for row in self.rows:
            framework, reference, url = row["framework"], row["reference"], row["url"]
            with self.subTest(rule=row["rule_id"], framework=framework, reference=reference, url=url):
                if framework == "MAS":
                    if reference.startswith("AIRM"):
                        self.assertIn("guidelines-on-artificial-intelligence-risk-management", url)
                    elif reference.startswith("FEAT"):
                        self.assertIn("feat-principles", url)
                    elif reference.startswith("SAFR"):
                        self.assertEqual(urlsplit(url).hostname, "www.mas.gov.sg")
                        self.assertIn("safeguards", url)
                    else:
                        self.fail(f"Unknown MAS reference prefix: {reference}")
                elif framework == "NIST AI RMF":
                    document = "NIST.AI.600-1.pdf" if "AI 600-1" in reference else "NIST.AI.100-1.pdf"
                    self.assertTrue(url.endswith(document))
                elif framework == "EU AI Act":
                    self.assertEqual(urlsplit(url).hostname, "eur-lex.europa.eu")
                elif framework == "ISO/IEC 42001":
                    if reference != "none" or row["fit"] != "none":
                        self.assertIn(urlsplit(url).hostname, {"www.isms.online", "airc.nist.gov"})
                else:
                    self.fail(f"Unknown framework: {framework}")

    def test_each_rule_has_a_nist_mapping(self):
        by = {}
        for r in self.rows:
            by.setdefault(r["rule_id"], set()).add(r["framework"])
        for rid, fws in by.items():
            if rid == "GUARD":
                continue
            with self.subTest(rule=rid):
                self.assertIn("NIST AI RMF", fws)


if __name__ == "__main__":
    unittest.main()
