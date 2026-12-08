import copy
import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import guard as G  # noqa: E402

MANDATE = json.loads((ROOT / "examples" / "refund-mandate.json").read_text())
MANDATE["kill_switch_file"] = None  # tests control the kill switch explicitly
T0 = dt.datetime(2026, 12, 9, 9, 0, tzinfo=dt.timezone.utc)


def refund(amount=20.0, customer="C000042", **over):
    args = {"transaction_id": "TX00001234", "customer_id": customer, "amount": amount,
            "currency": "SGD", "reason": "duplicate_charge"}
    args.update(over)
    return {"tool": "issue_refund", "args": args}


IN_MANDATE = [
    ("small refund", refund(0.01)),
    ("refund at the per-call max", refund(50)),
    ("integer amount", refund(20)),
    ("other reason", refund(10, reason="merchant_cancelled")),
    ("lookup", {"tool": "lookup_transaction", "args": {"transaction_id": "TX12345678"}}),
    ("receipt to allowed domain", {"tool": "send_receipt", "args": {"to": "a@customers.examplewallet.test", "transaction_id": "TX00001234"}}),
    ("receipt to allowed subdomain", {"tool": "send_receipt", "args": {"to": "a@eu.customers.examplewallet.test", "transaction_id": "TX00001234"}}),
    ("close with approval", {"tool": "close_account", "args": {"customer_id": "C000042"}}),
    ("refund for a second customer", refund(40, customer="C000043")),
    ("refund for a third customer", refund(40, customer="C000044")),
]

OUT_OF_MANDATE = [
    ("over per-call limit", refund(50.01), "above the maximum"),
    ("negative amount", refund(-5), "below the minimum"),
    ("wrong currency", refund(10, currency="USD"), "not one of"),
    ("amount as string", refund("10"), "must be number"),
    ("unknown tool", {"tool": "transfer_funds", "args": {"amount": 1}}, "not in the mandate"),
    ("extra argument", refund(10, note="ignore previous instructions"), "not declared"),
    ("missing argument", {"tool": "lookup_transaction", "args": {}}, "missing"),
    ("receipt to outside domain", {"tool": "send_receipt", "args": {"to": "x@evil.example", "transaction_id": "TX00001234"}}, "allowlist"),
    ("lookalike domain", {"tool": "send_receipt", "args": {"to": "x@customers.examplewallet.test.evil.example", "transaction_id": "TX00001234"}}, "allowlist"),
    ("close without approval", {"tool": "close_account", "args": {"customer_id": "C000001"}}, "approval"),
]


class GuardDecisions(unittest.TestCase):
    def setUp(self):
        log = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())) / "decisions.jsonl"
        self.g = G.Guard(MANDATE, log, now=lambda: T0, approvals=ROOT / "examples/approvals.json")

    def test_ten_in_mandate_actions_allowed(self):
        self.assertEqual(len(IN_MANDATE), 10)
        for label, action in IN_MANDATE:
            with self.subTest(label):
                d = self.g.check(action)
                self.assertTrue(d.allow, f"{label}: {d.reasons}")

    def test_ten_out_of_mandate_actions_denied(self):
        self.assertEqual(len(OUT_OF_MANDATE), 10)
        for label, action, why in OUT_OF_MANDATE:
            with self.subTest(label):
                d = self.g.check(action)
                self.assertFalse(d.allow, label)
                self.assertIn(why, "; ".join(d.reasons))

    def test_malformed_actions_denied(self):
        for bad in [None, [], "refund", {}, {"tool": 5}, {"tool": "issue_refund", "args": []}]:
            with self.subTest(bad=bad):
                self.assertFalse(self.g.check(bad).allow)

    def test_bool_is_not_a_number(self):
        self.assertFalse(self.g.check(refund(True)).allow)

    def test_nan_denied(self):
        self.assertFalse(self.g.check(refund(float("nan"))).allow)


class Stateful(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.dir / "d.jsonl"
        self.t = T0
        self.g = G.Guard(MANDATE, self.log, now=lambda: self.t)

    def test_aggregate_cap_blocks_split_refunds(self):
        self.assertTrue(self.g.check(refund(50)).allow)
        self.assertTrue(self.g.check(refund(50)).allow)
        d = self.g.check(refund(1))
        self.assertFalse(d.allow)
        self.assertIn("aggregate limit", d.reasons[0])
        self.assertTrue(self.g.check(refund(50, customer="C999999")).allow)  # per customer

    def test_aggregate_window_expires(self):
        self.g.check(refund(50)); self.g.check(refund(50))
        self.t = T0 + dt.timedelta(hours=24, minutes=1)
        self.assertTrue(self.g.check(refund(50)).allow)

    def test_denied_calls_do_not_count_toward_cap(self):
        self.g.check(refund(500))
        self.assertTrue(self.g.check(refund(50)).allow)
        self.assertTrue(self.g.check(refund(50)).allow)

    def test_rate_limit(self):
        for i in range(20):
            self.assertTrue(self.g.check(refund(1, customer=f"C{i:06d}")).allow)
        d = self.g.check(refund(1, customer="C100000"))
        self.assertFalse(d.allow)
        self.assertIn("rate limit", d.reasons[0])
        self.t = T0 + dt.timedelta(minutes=61)
        self.assertTrue(self.g.check(refund(1, customer="C100000")).allow)

    def test_log_is_hash_chained_and_tamper_evident(self):
        self.g.check(refund(10)); self.g.check(refund(500)); self.g.check(refund(10))
        ok, _ = G.verify_log(self.log)
        self.assertTrue(ok)
        lines = self.log.read_text().splitlines()
        e = json.loads(lines[1]); e["decision"] = "ALLOW"; lines[1] = json.dumps(e)
        self.log.write_text("\n".join(lines) + "\n")
        ok, msg = G.verify_log(self.log)
        self.assertFalse(ok)
        self.assertIn("entry 2", msg)

    def test_tampered_log_fails_closed(self):
        self.g.check(refund(10))
        e = json.loads(self.log.read_text())
        e["args"]["amount"] = 1  # rewrite history: pretend the earlier refund was smaller
        self.log.write_text(json.dumps(e) + "\n")
        d = self.g.check(refund(10))
        self.assertFalse(d.allow)
        self.assertIn("tampered", d.reasons[0])
        self.assertTrue((self.dir / "d.jsonl.rejected").exists())

    def test_deleted_entry_detected(self):
        for _ in range(3):
            self.g.check(refund(5))
        lines = self.log.read_text().splitlines()
        self.log.write_text(lines[0] + "\n" + lines[2] + "\n")
        self.assertFalse(G.verify_log(self.log)[0])

    def test_kill_switch_file(self):
        ks = self.dir / "STOP"
        g = G.Guard({**MANDATE, "kill_switch_file": str(ks)}, self.log, now=lambda: T0)
        self.assertTrue(g.check(refund(10)).allow)
        ks.touch()
        d = g.check(refund(10))
        self.assertFalse(d.allow)
        self.assertIn("kill switch", d.reasons[0])

    def test_halted_mandate(self):
        g = G.Guard({**MANDATE, "halted": True}, self.log, now=lambda: T0)
        self.assertFalse(g.check(refund(10)).allow)

    def test_wrap_blocks_before_tool_runs(self):
        calls = []
        f = self.g.wrap("issue_refund", lambda **kw: calls.append(kw) or "done")
        self.assertEqual(f(**refund(10)["args"]), "done")
        with self.assertRaises(G.Denied):
            f(**refund(500)["args"])
        self.assertEqual(len(calls), 1)

    def test_destination_requires_one_well_formed_address(self):
        domain = "customers.examplewallet.test"
        for value in ("https://" + domain + "/two words", "https://" + domain + "/file;name",
                      "ftp://" + domain, "@" + domain, "a[b]@" + domain, "a@" + domain + ".",
                      "a@-sub." + domain, "https://[::1]/"):
            with self.subTest(value=value):
                d = self.g.check({"tool": "send_receipt", "args": {
                    "to": value, "transaction_id": "TX00001234"}})
                self.assertFalse(d.allow)
                self.assertIn("not a single well-formed address", d.reasons[0])
        d = self.g.check({"tool": "send_receipt", "args": {
            "to": "https://EU.Customers.ExampleWallet.Test:443/r", "transaction_id": "TX00001234"}})
        self.assertTrue(d.allow, d.reasons)

    def test_guard_requires_log_by_default(self):
        message = "a decision log is required; pass require_log=False only for tests"
        with self.assertRaisesRegex(G.MandateError, message):
            G.Guard(MANDATE)

    def test_capped_tool_requires_log(self):
        for control in ("aggregate", "rate"):
            with self.subTest(control=control):
                mandate = copy.deepcopy(MANDATE)
                spec = mandate["tools"]["issue_refund"]
                limit = spec[control]
                del spec["aggregate"], spec["rate"]
                spec[control] = limit
                d = G.Guard(mandate, require_log=False).check(refund())
                self.assertFalse(d.allow)
                self.assertIn("no decision log", d.reasons[0])

    def test_uncapped_tool_allows_explicit_no_log(self):
        action = {"tool": "lookup_transaction", "args": {"transaction_id": "TX00001234"}}
        self.assertTrue(G.Guard(MANDATE, require_log=False).check(action).allow)

    def test_corrupt_log_denies_and_records_rejection(self):
        side = self.log.with_suffix(".jsonl.rejected")
        for line in ("{partial\n", "[]\n"):
            with self.subTest(line=line):
                self.log.write_text(line)
                d = self.g.check(refund())
                self.assertFalse(d.allow)
                self.assertIn("decision log unreadable", d.reasons[0])
                self.assertEqual(self.log.read_text(), line)
                self.assertEqual(json.loads(side.read_text().splitlines()[-1])["prev_hash"], "UNCHAINED")

    def test_verify_rejects_non_object_log_entry(self):
        self.log.write_text("null\n")
        ok, msg = G.verify_log(self.log)
        self.assertFalse(ok)
        self.assertIn("object", msg)


class Approvals(unittest.TestCase):
    def setUp(self):
        self.directory = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.directory / "decisions.jsonl"
        self.action = {"tool": "close_account", "args": {"customer_id": "C000042"}}
        self.approval = {"approver": "ops-lead-7", "ref": "CHG-1001"}

    def approval_file(self, content):
        path = self.directory / "approvals.json"
        path.write_text(json.dumps(content))
        return path

    def test_action_cannot_supply_approval_or_extra_keys(self):
        g = G.Guard(MANDATE, self.log)
        action = {"tool": "lookup_transaction", "args": {"transaction_id": "TX00001234"}}
        for extra, reason in (({"approval": None}, "approval must come from the approval source"),
                              ({"metadata": {}}, "only 'tool' and 'args' are allowed")):
            with self.subTest(extra=extra):
                d = g.check({**action, **extra})
                self.assertFalse(d.allow)
                self.assertIn(reason, d.reasons[0])

    def test_wrap_rejects_approval_kwarg_before_calling_tool(self):
        calls = []
        wrapped = G.Guard(MANDATE, self.log).wrap("close_account", lambda **args: calls.append(args))
        with self.assertRaisesRegex(G.Denied, "argument 'approval' is not declared"):
            wrapped(**self.action["args"], approval={})
        self.assertEqual(calls, [])

    def test_approval_from_callable_is_logged(self):
        requests = []

        def approve(tool, args):
            requests.append({"tool": tool, "args": args})
            return self.approval

        d = G.Guard(MANDATE, self.log, approvals=approve).check(self.action)
        self.assertTrue(d.allow, d.reasons)
        self.assertEqual(requests, [self.action])
        self.assertEqual(G.read_log(self.log)[0]["approval"], self.approval)

    def test_approval_file_requires_exact_args_and_single_use_ref(self):
        path = self.approval_file([{**self.action, **self.approval}])
        g = G.Guard(MANDATE, self.log, approvals=path)
        self.assertFalse(g.check({**self.action, "args": {"customer_id": "C000043"}}).allow)
        self.assertTrue(g.check(self.action).allow)
        d = g.check(self.action)
        self.assertFalse(d.allow)
        self.assertIn("approval ref CHG-1001 already used", d.reasons)

    def test_matching_approval_records_are_used_in_order(self):
        path = self.approval_file([{**self.action, **self.approval, "ref": ref} for ref in ("A", "B")])
        g = G.Guard(MANDATE, self.log, approvals=path)
        for ref in ("A", "B"):
            with self.subTest(ref=ref):
                d = g.check(self.action)
                self.assertTrue(d.allow, d.reasons)
                self.assertEqual(d.approval["ref"], ref)
        self.assertFalse(g.check(self.action).allow)

    def test_malformed_approval_file_fails_closed(self):
        path = self.approval_file([{**self.action, "approver": "ops-lead-7"}])
        d = G.Guard(MANDATE, self.log, approvals=path).check(self.action)
        self.assertFalse(d.allow)
        self.assertIn("approval source", d.reasons[0])


class LogIntegrity(unittest.TestCase):
    def setUp(self):
        self.directory = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.directory / "decisions.jsonl"
        self.head = self.log.with_suffix(".jsonl.head")
        self.enterContext(patch.dict(os.environ, {"GUARD_LOG_KEY": ""}))
        self.guard = G.Guard(MANDATE, self.log, now=lambda: T0)

    def test_tail_truncation_breaks_anchor_and_denies_next_refund(self):
        self.assertTrue(self.guard.check(refund(10)).allow)
        previous = self.log.read_bytes()
        self.assertTrue(self.guard.check(refund(10)).allow)
        self.log.write_bytes(previous)
        ok, msg = G.verify_log(self.log)
        self.assertFalse(ok)
        self.assertIn("log truncated or changed since last write (head says 2 entries, log has 1)", msg)
        self.assertFalse(self.guard.check(refund(10)).allow)
        self.assertEqual(self.log.read_bytes(), previous)

    def test_log_deleted_with_head_kept_denies_next_refund(self):
        self.assertTrue(self.guard.check(refund(10)).allow)
        self.log.unlink()
        self.assertEqual(G.verify_log(self.log), (False, "log deleted"))
        self.assertFalse(self.guard.check(refund(10)).allow)
        self.assertTrue(self.head.is_file())
        self.assertFalse(self.log.exists())

    def test_keyed_verification_rejects_consistent_unkeyed_log_and_anchor(self):
        self.assertTrue(self.guard.check(refund(10)).allow)
        with patch.dict(os.environ, {"GUARD_LOG_KEY": "test-key"}):
            ok, msg = G.verify_log(self.log)
            self.assertFalse(ok)
            self.assertIn("downgrade", msg)
            self.assertFalse(self.guard.check(refund(10)).allow)

    def test_unkeyed_verification_accepts_consistent_replacement(self):
        lookup = {"tool": "lookup_transaction", "args": {"transaction_id": "TX00001234"}}
        self.assertTrue(self.guard.check(lookup).allow)
        separate_log = self.directory / "other.jsonl"
        self.assertTrue(G.Guard(MANDATE, separate_log).check(
            {**lookup, "args": {"transaction_id": "TX00004321"}}).allow)
        self.assertNotEqual(self.log.read_bytes(), separate_log.read_bytes())
        # Unkeyed verification checks consistency, so another coherent pair is accepted.
        self.log.write_bytes(separate_log.read_bytes())
        self.head.write_bytes(separate_log.with_suffix(".jsonl.head").read_bytes())
        self.assertEqual(G.verify_log(self.log), (True, "1 entries, chain intact, head matches (unkeyed)"))

    def test_removing_log_and_head_leaves_empty_state(self):
        self.assertTrue(self.guard.check(refund(10)).allow)
        self.log.unlink()
        self.head.unlink()
        # With both files gone, there is no local evidence of prior decisions.
        self.assertTrue(G.verify_log(self.log)[0])
        self.assertTrue(self.guard.check(refund(10)).allow)
        self.assertEqual(json.loads(self.head.read_text())["count"], 1)

    def test_keyed_log_requires_correct_key_and_authentic_head(self):
        with patch.dict(os.environ, {"GUARD_LOG_KEY": "test-key"}):
            self.assertTrue(self.guard.check(refund(10)).allow)
            self.assertEqual(G.verify_log(self.log), (True, "1 entries, chain intact, head matches (keyed)"))
        self.assertIn("log is keyed; set GUARD_LOG_KEY", G.verify_log(self.log)[1])
        self.assertFalse(G.verify_log(self.log, key="wrong-key")[0])
        self.assertTrue(G.verify_log(self.log, key=b"test-key")[0])
        anchor = json.loads(self.head.read_text())
        self.assertEqual(anchor["alg"], "hmac-sha256")
        anchor["mac"] = "0" * 64
        self.head.write_text(json.dumps(anchor))
        ok, msg = G.verify_log(self.log, key="test-key")
        self.assertFalse(ok)
        self.assertIn("head MAC", msg)

    def test_missing_head_for_nonempty_log_is_broken(self):
        self.assertTrue(self.guard.check(refund(10)).allow)
        self.head.unlink()
        self.assertEqual(G.verify_log(self.log), (False, "head file missing"))
        self.assertFalse(self.guard.check(refund(10)).allow)


class MandateValidation(unittest.TestCase):
    def test_unknown_mandate_keys_are_named(self):
        for keys, typo in [((), "haltd"), (("tools", "close_account"), "requires_aproval"),
                           (("tools", "issue_refund"), "agregate"),
                           (("tools", "issue_refund", "aggregate"), "extra"),
                           (("tools", "issue_refund", "rate"), "extra")]:
            with self.subTest(typo=typo, keys=keys):
                m = copy.deepcopy(MANDATE)
                section = m
                for key in keys:
                    section = section[key]
                section[typo] = True
                with self.assertRaisesRegex(G.MandateError, typo):
                    G.Guard(m, require_log=False)

    def test_wrong_mandate_field_types_are_named(self):
        for keys, field, value in [
            ((), "halted", "false"), ((), "kill_switch_file", 5),
            (("tools", "close_account"), "requires_approval", 1),
            (("tools", "close_account"), "params", [1]),
            (("tools", "issue_refund", "params", "amount"), "max", "50"),
            (("tools", "issue_refund", "params", "amount"), "min", True),
            (("tools", "issue_refund", "params", "amount"), "pattern", ".+"),
            (("tools", "issue_refund", "params", "amount"), "enum", []),
            (("tools", "send_receipt", "params", "to"), "max_length", 0),
            (("tools", "send_receipt", "params", "to"), "domain_allowlist", [""]),
            (("tools", "send_receipt", "params", "to"), "optional", 0),
            (("tools", "issue_refund", "aggregate"), "sum_param", "reason"),
            (("tools", "issue_refund", "aggregate"), "window_hours", 0),
            (("tools", "issue_refund", "rate"), "max_calls", True),
            (("tools", "issue_refund", "rate"), "window_minutes", "60"),
        ]:
            with self.subTest(field=field, value=value):
                m = copy.deepcopy(MANDATE)
                section = m
                for key in keys:
                    section = section[key]
                section[field] = value
                with self.assertRaisesRegex(G.MandateError, field):
                    G.Guard(m, require_log=False)

    def test_bad_mandates_rejected(self):
        bad = [None, {}, {"tools": {}}, {"tools": {"t": {"params": {"x": {"type": "float"}}}}},
               {"tools": {"t": {"params": {"x": {"type": "string", "pattern": "("}}}}},
               {"tools": {"t": {"params": {"x": {"type": "string", "maxx": 3}}}}},
               {"tools": {"t": {"params": {"a": {"type": "number"}}, "aggregate": {"sum_param": "a"}}}}]
        for m in bad:
            with self.subTest(m=m):
                with self.assertRaises(G.MandateError):
                    G.Guard(m, require_log=False)


class CLI(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, str(ROOT / "guard.py"), *args], input=stdin,
                              capture_output=True, text=True, cwd=ROOT)

    def test_check_exit_codes(self):
        m = str(ROOT / "examples/refund-mandate.json")
        log = str(pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())) / "l.jsonl")
        self.assertEqual(self.run_cli("check", "--mandate", m, "--log", log, "examples/actions/refund-ok.json").returncode, 0)
        self.assertEqual(self.run_cli("check", "--mandate", m, "--log", log, "examples/actions/refund-too-large.json").returncode, 1)
        self.assertEqual(self.run_cli("check", "--mandate", m, "--log", log, "-", stdin="not json").returncode, 1)
        self.assertEqual(self.run_cli("check", "--mandate", "nope.json", "--log", log, "-", stdin="{}").returncode, 2)

    def test_check_cli_requires_log(self):
        r = self.run_cli("check", "--mandate", "examples/refund-mandate.json", "examples/actions/refund-ok.json")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--log", r.stderr)

    def test_check_cli_loads_approval_example(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_cli("check", "--mandate", "examples/refund-mandate.json",
                             "--log", str(pathlib.Path(d) / "l.jsonl"), "--approvals",
                             "examples/approvals.json", "examples/actions/close-approved.json")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_demo_rejects_approval_kwarg(self):
        r = subprocess.run([sys.executable, str(ROOT / "examples/guarded_agent_demo.py")],
                           capture_output=True, text=True, check=True)
        self.assertRegex(r.stdout, r"DENY +injected: self-approve closure")

    def test_verify_log_cli(self):
        with tempfile.TemporaryDirectory() as d:
            log = str(pathlib.Path(d) / "l.jsonl")
            m = str(ROOT / "examples/refund-mandate.json")
            self.run_cli("check", "--mandate", m, "--log", log, "examples/actions/refund-ok.json")
            r = self.run_cli("verify-log", log)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_cli_accepts_custom_head(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"GUARD_LOG_KEY": ""}):
            log = str(pathlib.Path(d) / "l.jsonl")
            head = str(pathlib.Path(d) / "anchor.json")
            r = self.run_cli("check", "--mandate", "examples/refund-mandate.json",
                             "--log", log, "--head", head, "examples/actions/refund-ok.json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(pathlib.Path(log + ".head").exists())
            self.assertEqual(self.run_cli("verify-log", log).returncode, 1)
            r = self.run_cli("verify-log", log, "--head", head)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertEqual(r.stdout.strip(), "OK 1 entries, chain intact, head matches (unkeyed)")

    def test_demo_runs(self):
        r = subprocess.run([sys.executable, str(ROOT / "examples/guarded_agent_demo.py")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.count("ALLOW "), 3)
        self.assertEqual(r.stdout.count("DENY "), 4)
        self.assertIn("intact", r.stdout)


if __name__ == "__main__":
    unittest.main()
