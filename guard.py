#!/usr/bin/env python3
"""guard: check a proposed agent action against a declared mandate BEFORE it runs.

The audit (agent_audit.py) checks what a manifest declares. The guard enforces part of
that declaration at run time, outside the model: each tool call the agent proposes is
checked against a mandate file, and every decision is appended to a hash-chained log.

Fail closed: an unknown tool, an undeclared or missing argument, a wrong type, a value
out of range, a destination that is not exactly one allowed address, a missing approval,
an approval inside the action, a capped tool without a log, a breached aggregate or rate
limit, an engaged kill switch, a malformed action or a broken, truncated or deleted log
all give DENY. A mandate with an unknown or mistyped key is rejected.

Approvals come only from the approval source given to the Guard (a callback or a JSON
file), never from the proposed action. Set GUARD_LOG_KEY to key the log with HMAC-SHA256;
a head file (<log>.head or --head) records the entry count and last hash.

Standard library only. Usage:
    python3 guard.py check  --mandate examples/refund-mandate.json --log decisions.jsonl action.json
    echo '{"tool": ...}' | python3 guard.py check --mandate M --log L -
    python3 guard.py check  --mandate M --log L --approvals approvals.json action.json
    python3 guard.py verify-log decisions.jsonl
Exit codes: 0 allow / log intact, 1 deny / log broken, 2 usage or mandate error.

In code:
    g = Guard(mandate, log_path)
    refund = g.wrap("issue_refund", issue_refund)   # raises Denied before issue_refund runs
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import datetime as dt
import fcntl
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import sys
import tempfile
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

GENESIS = "0" * 64
LOG_KEY_ENV = "GUARD_LOG_KEY"
PLAIN_ALG = "sha256"
KEYED_ALG = "hmac-sha256"
TYPES = {"string": str, "number": (int, float), "integer": int, "boolean": bool}
PARAM_KEYS = {"type", "min", "max", "enum", "pattern", "domain_allowlist", "max_length", "optional"}
MANDATE_KEYS = {"agent", "description", "halted", "kill_switch_file", "tools"}
TOOL_KEYS = {"description", "params", "requires_approval", "aggregate", "rate"}
AGGREGATE_KEYS = {"sum_param", "per", "window_hours", "max"}
RATE_KEYS = {"max_calls", "window_minutes"}
NUMERIC_TYPES = ("number", "integer")
HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = re.compile(rf"{HOST_LABEL}(?:\.{HOST_LABEL})*")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([^@]+)")
FORBIDDEN_DESTINATION = set(',;\\<>"()')
ApprovalSource = Callable[[str, dict], dict | None] | str | pathlib.Path


class MandateError(ValueError):
    """The mandate itself is malformed. Callers must treat this as deny."""


class _ApprovalAlreadyUsed(ValueError):
    pass


class Denied(PermissionError):
    def __init__(self, decision: "Decision"):
        super().__init__("; ".join(decision.reasons))
        self.decision = decision


@dataclass
class Decision:
    allow: bool
    tool: str
    reasons: list[str] = field(default_factory=list)
    approval: dict | None = None

    @property
    def verdict(self) -> str:
        return "ALLOW" if self.allow else "DENY"


# --------------------------------------------------------------------------- mandate
def _number(value: Any) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _validate_keys(data: dict, allowed: set[str], where: str, *, required: bool = False) -> None:
    extra = data.keys() - allowed
    if extra:
        raise MandateError(f"{where}: unknown keys {sorted(extra, key=repr)}")
    missing = allowed - data.keys()
    if required and missing:
        raise MandateError(f"{where}: missing keys {sorted(missing)}")


def _validate_param(p: Any, where: str) -> None:
    if not isinstance(p, dict):
        raise MandateError(f"{where}: parameter spec must be an object")
    _validate_keys(p, PARAM_KEYS, where)
    kind = p.get("type")
    if not isinstance(kind, str) or kind not in TYPES:
        raise MandateError(f"{where}: type must be one of {sorted(TYPES)}")
    for key in ("min", "max"):
        if key in p and (kind not in NUMERIC_TYPES or not _number(p[key])):
            raise MandateError(f"{where}: {key} must be a number on a number or integer parameter")
    if "enum" in p and (not isinstance(p["enum"], list) or not p["enum"]):
        raise MandateError(f"{where}: enum must be a non-empty list")
    if "pattern" in p:
        if kind != "string" or not isinstance(p["pattern"], str):
            raise MandateError(f"{where}: pattern must be a string on a string parameter")
        try:
            re.compile(p["pattern"])
        except (re.error, OverflowError) as exc:
            raise MandateError(f"{where}: bad pattern: {exc}") from None
    if "max_length" in p and (kind != "string" or type(p["max_length"]) is not int or p["max_length"] <= 0):
        raise MandateError(f"{where}: max_length must be a positive integer on a string parameter")
    if "domain_allowlist" in p:
        domains = p["domain_allowlist"]
        if kind != "string" or not isinstance(domains, list) or not domains or not all(
            isinstance(domain, str) and domain.strip() for domain in domains
        ):
            raise MandateError(f"{where}: domain_allowlist must be a non-empty list of domains on a string parameter")
    if "optional" in p and not isinstance(p["optional"], bool):
        raise MandateError(f"{where}: optional must be a boolean")


def _validate_window(spec: dict, key: str, keys: set[str], name: str) -> dict:
    window = spec[key]
    where = f"{name}.{key}"
    if not isinstance(window, dict):
        raise MandateError(f"{where}: must be an object")
    _validate_keys(window, keys, where, required=True)
    return window


def validate_mandate(m: Any) -> dict:
    if not isinstance(m, dict):
        raise MandateError("mandate must be an object")
    _validate_keys(m, MANDATE_KEYS, "mandate")
    if not isinstance(m.get("tools"), dict) or not m["tools"]:
        raise MandateError("mandate must be an object with a non-empty 'tools' object")
    if "halted" in m and not isinstance(m["halted"], bool):
        raise MandateError("halted must be a boolean")
    if m.get("kill_switch_file") is not None and not isinstance(m["kill_switch_file"], str):
        raise MandateError("kill_switch_file must be a string or null")
    for name, spec in m["tools"].items():
        if not isinstance(spec, dict):
            raise MandateError(f"{name}: tool spec must be an object")
        _validate_keys(spec, TOOL_KEYS, name)
        params = spec.get("params", {})
        if not isinstance(params, dict):
            raise MandateError(f"{name}: params must be an object")
        if "requires_approval" in spec and not isinstance(spec["requires_approval"], bool):
            raise MandateError(f"{name}: requires_approval must be a boolean")
        for pname, p in params.items():
            _validate_param(p, f"{name}.{pname}")
        if "aggregate" in spec:
            agg = _validate_window(spec, "aggregate", AGGREGATE_KEYS, name)
            for key in ("sum_param", "per"):
                if not isinstance(agg[key], str) or agg[key] not in params:
                    raise MandateError(f"{name}.aggregate: {key} must name a declared parameter")
            if params[agg["sum_param"]]["type"] not in NUMERIC_TYPES:
                raise MandateError(f"{name}.aggregate: sum_param must name a number or integer parameter")
            for key in ("window_hours", "max"):
                if not _number(agg[key]) or agg[key] <= 0:
                    raise MandateError(f"{name}.aggregate: {key} must be a positive number")
        if "rate" in spec:
            rate = _validate_window(spec, "rate", RATE_KEYS, name)
            if type(rate["max_calls"]) is not int or rate["max_calls"] <= 0:
                raise MandateError(f"{name}.rate: max_calls must be a positive integer")
            if not _number(rate["window_minutes"]) or rate["window_minutes"] <= 0:
                raise MandateError(f"{name}.rate: window_minutes must be a positive number")
    return m


def load_mandate(path: str | pathlib.Path) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return validate_mandate(json.load(fh))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MandateError(f"cannot read mandate {path}: {exc}") from None


# --------------------------------------------------------------------------- log
def _canonical(value: Any, *, allow_nan: bool = True) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=allow_nan).encode()


def _log_key(key: str | bytes | None = None) -> bytes | None:
    if key is None:
        key = os.environ.get(LOG_KEY_ENV)
    return (key.encode() if isinstance(key, str) else key) or None


def _hash(entry: dict, key: bytes | None) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    if key:
        return hmac.digest(key, _canonical(body), "sha256").hex()
    return hashlib.sha256(_canonical(body)).hexdigest()


def read_log(path: pathlib.Path | None) -> list[dict]:
    return (_read_log(path) or []) if path is not None else []


def _read_log(path: pathlib.Path) -> list[dict] | None:
    try:
        with path.open(encoding="utf-8") as fh:
            entries = []
            for i, line in enumerate(fh, 1):
                if line.strip():
                    entry = json.loads(line)
                    if not isinstance(entry, dict):
                        raise ValueError(f"line {i}: log entry must be an object")
                    entries.append(entry)
    except FileNotFoundError:
        return None
    return entries


def _head_path(log: pathlib.Path, head: str | pathlib.Path | None) -> pathlib.Path:
    return pathlib.Path(head) if head is not None else log.with_name(log.name + ".head")


def _head_mac(key: bytes, count: int, last_hash: str) -> str:
    return hmac.digest(key, f"{count}:{last_hash}".encode(), "sha256").hex()


def _digest_matches(value: Any, expected: str) -> bool:
    return isinstance(value, str) and value.isascii() and hmac.compare_digest(value, expected)


def _algorithm_error(alg: Any, key: bytes | None) -> str | None:
    if alg == KEYED_ALG and key is None:
        return "log is keyed; set GUARD_LOG_KEY"
    if alg == PLAIN_ALG and key is not None:
        return "algorithm downgrade: expected hmac-sha256, found sha256"
    if alg not in (PLAIN_ALG, KEYED_ALG):
        return f"unknown hash algorithm {alg!r}"
    return None


def verify_log(path: str | pathlib.Path, key: str | bytes | None = None,
               head: str | pathlib.Path | None = None) -> tuple[bool, str]:
    """Check the hash chain and its head file. Returns (ok, message)."""
    path = pathlib.Path(path)
    try:
        entries = _read_log(path)
    except (OSError, ValueError) as exc:
        return False, f"unreadable log: {exc}"
    return _verify_state(entries, _head_path(path, head), _log_key(key))


def _verify_state(entries: list[dict] | None, head: pathlib.Path, key: bytes | None) -> tuple[bool, str]:
    try:
        with head.open(encoding="utf-8") as fh:
            anchor = json.load(fh)
    except FileNotFoundError:
        return (False, "head file missing") if entries else (True, "0 entries")
    except (OSError, ValueError) as exc:
        return False, f"unreadable head file: {exc}"
    if entries is None:
        return False, "log deleted"
    if not isinstance(anchor, dict) or type(anchor.get("count")) is not int or anchor["count"] < 0:
        return False, "invalid head file: count must be a non-negative integer"
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        error = _algorithm_error(e.get("alg", PLAIN_ALG), key)
        if error:
            return False, f"entry {i}: {error}"
        if e.get("prev_hash") != prev:
            return False, f"entry {i}: chain broken (prev_hash does not match entry {i - 1})"
        if not _digest_matches(e.get("hash"), _hash(e, key)):
            return False, f"entry {i}: content changed after it was written"
        prev = e["hash"]
    error = _algorithm_error(anchor.get("alg"), key)
    if error:
        return False, f"head file: {error}"
    count = anchor["count"]
    if count != len(entries) or not _digest_matches(anchor.get("last_hash"), prev):
        return False, f"log truncated or changed since last write (head says {count} entries, log has {len(entries)})"
    if key and not _digest_matches(anchor.get("mac"), _head_mac(key, count, prev)):
        return False, "head MAC mismatch"
    mode = "keyed" if key else "unkeyed"
    return True, f"{count} entries, chain intact, head matches ({mode})"


def _write_head(path: pathlib.Path, count: int, last_hash: str, key: bytes | None) -> None:
    anchor = {"count": count, "last_hash": last_hash, "alg": KEYED_ALG if key else PLAIN_ALG}
    if key:
        anchor["mac"] = _head_mac(key, count, last_hash)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=path.name + ".", delete=False) as fh:
            temp = pathlib.Path(fh.name)
            json.dump(anchor, fh, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


# --------------------------------------------------------------------------- guard
def _host(value: str) -> str:
    if any(c.isspace() or c in FORBIDDEN_DESTINATION or unicodedata.category(c) in ("Cc", "Cf")
           for c in value):
        return ""
    email = EMAIL.fullmatch(value)
    if email:
        if not email[1].isascii():
            return ""
        host = email[1].lower()
    else:
        try:
            url = urlsplit(value)
            if (url.scheme not in ("http", "https") or not url.hostname
                    or not url.netloc.isascii() or any(c in url.netloc for c in "@[]")
                    or url.netloc.endswith(":")):
                return ""
            _ = url.port  # Accessing the port validates it.
            host = url.hostname
        except ValueError:
            return ""
    return host if len(host) <= 253 and HOSTNAME.fullmatch(host) else ""


def _domain_ok(host: str, allow: list[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in map(str.lower, allow))


def _valid_approval(approval: Any) -> bool:
    return isinstance(approval, dict) and all(
        isinstance(approval.get(k), str) and approval[k].strip() for k in ("approver", "ref")
    )


class Guard:
    def __init__(self, mandate: dict, log_path: str | pathlib.Path | None = None,
                 now: Callable[[], dt.datetime] | None = None, approvals: ApprovalSource | None = None,
                 head_path: str | pathlib.Path | None = None, *, require_log: bool = True):
        self.mandate = validate_mandate(mandate)
        self.log_path = pathlib.Path(log_path) if log_path else None
        if require_log and self.log_path is None:
            raise MandateError("a decision log is required; pass require_log=False only for tests")
        self.now = now or (lambda: dt.datetime.now(dt.timezone.utc))
        self.approvals = approvals
        self.head_path = _head_path(self.log_path, head_path) if self.log_path is not None else None
        if self.log_path is not None:
            log = self.log_path
            reserved = (log, log.with_suffix(log.suffix + ".lock"), log.with_suffix(log.suffix + ".rejected"))
            if self.head_path.resolve() in {p.resolve() for p in reserved}:
                raise MandateError("head path must be separate from the log, lock, and rejected paths")

    # -- the check ---------------------------------------------------------
    def check(self, action: Any) -> Decision:
        # One writer at a time: read state, decide and append under an exclusive lock,
        # so two workers cannot both spend the same aggregate allowance.
        try:
            with self._lock():
                return self._check_locked(action)
        except OSError as exc:
            return Decision(False, "?", [f"decision log unavailable: {exc}"])

    @contextlib.contextmanager
    def _lock(self):
        if self.log_path is None:
            yield
            return
        with open(self.log_path.with_suffix(self.log_path.suffix + ".lock"), "a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def _check_locked(self, action: Any) -> Decision:
        if self.log_path is None:
            return self._evaluate(action, [])
        key = _log_key()
        try:
            history = _read_log(self.log_path)
        except (OSError, ValueError):
            return self._record(action, Decision(False, "?", ["decision log unreadable: fail closed"]), None, key)
        ok, msg = _verify_state(history, self.head_path, key)
        if not ok:
            return self._record(action, Decision(False, "?", [f"decision log tampered: {msg}"]), None, key)
        history = history or []
        return self._record(action, self._evaluate(action, history), history, key)

    def _evaluate(self, action: Any, history: list[dict]) -> Decision:
        m = self.mandate
        if m.get("halted"):
            return Decision(False, "?", ["kill switch engaged: mandate is halted"])
        ks = m.get("kill_switch_file")
        if ks and pathlib.Path(ks).exists():
            return Decision(False, "?", [f"kill switch engaged: {ks} exists"])
        if isinstance(action, dict) and "approval" in action:
            return Decision(False, "?", ["approval must come from the approval source, not from the action"])
        if isinstance(action, dict) and action.keys() - {"tool", "args"}:
            extra = sorted(map(str, action.keys() - {"tool", "args"}))
            return Decision(False, "?", [f"malformed action: unknown keys {extra}; only 'tool' and 'args' are allowed"])
        if not isinstance(action, dict) or not isinstance(action.get("tool"), str):
            return Decision(False, "?", ["malformed action: needs a 'tool' string"])
        tool, args = action["tool"], action.get("args", {})
        if not isinstance(args, dict):
            return Decision(False, tool, ["malformed action: 'args' must be an object"])
        spec = m["tools"].get(tool)
        if spec is None:
            return Decision(False, tool, [f"tool '{tool}' is not in the mandate"])
        if self.log_path is None and ("aggregate" in spec or "rate" in spec):
            return Decision(False, tool, ["no decision log: aggregate and rate limits cannot be enforced (fail closed)"])
        reasons: list[str] = []
        params = spec.get("params") or {}
        for k in args:
            if k not in params:
                reasons.append(f"argument '{k}' is not declared in the mandate")
        for k, p in params.items():
            if k not in args:
                if not p.get("optional"):
                    reasons.append(f"required argument '{k}' is missing")
                continue
            reasons += self._check_param(k, args[k], p)
        if reasons:
            return Decision(False, tool, reasons)
        reasons = self._check_windows(tool, args, spec, history)
        if reasons:
            return Decision(False, tool, reasons)
        approval = None
        if spec.get("requires_approval"):
            try:
                approval = self._find_approval(tool, args, history)
            except _ApprovalAlreadyUsed as exc:
                return Decision(False, tool, [str(exc)])
            except Exception as exc:
                return Decision(False, tool, [f"approval source error: {exc}"])
            if approval is None:
                return Decision(False, tool, ["needs human approval: no matching approval from the approval source"])
            if self.log_path is None:
                return Decision(False, tool, ["no decision log: single-use approvals cannot be enforced (fail closed)"])
        return Decision(True, tool, ["within mandate"], approval)

    def _find_approval(self, tool: str, args: dict, history: list[dict]) -> dict | None:
        if self.approvals is None:
            return None
        used_refs = {
            entry["approval"]["ref"] for entry in history
            if entry.get("decision") == "ALLOW" and isinstance(entry.get("approval"), dict)
            and isinstance(entry["approval"].get("ref"), str)
        }
        if callable(self.approvals):
            record = self.approvals(tool, copy.deepcopy(args))
        else:
            with open(self.approvals, encoding="utf-8") as fh:
                records = json.load(fh)
            if not isinstance(records, list):
                raise ValueError("approvals file must contain a list")
            expected = _canonical(args, allow_nan=False)
            record = None
            first_used_ref = None
            for i, candidate in enumerate(records, 1):
                if (not _valid_approval(candidate) or not isinstance(candidate.get("tool"), str)
                        or not candidate["tool"].strip() or not isinstance(candidate.get("args"), dict)):
                    raise ValueError(f"approval {i} must contain tool, args, approver and ref")
                candidate_args = _canonical(candidate["args"], allow_nan=False)
                if candidate["tool"] != tool or candidate_args != expected:
                    continue
                ref = candidate["ref"]
                if ref in used_refs:
                    first_used_ref = first_used_ref or ref
                elif record is None:
                    record = candidate
            if record is None and first_used_ref is not None:
                raise _ApprovalAlreadyUsed(f"approval ref {first_used_ref} already used")
        if record is None:
            return None
        if not _valid_approval(record):
            raise ValueError("approval must contain a non-empty approver and ref")
        if record["ref"] in used_refs:
            raise _ApprovalAlreadyUsed(f"approval ref {record['ref']} already used")
        return {"approver": record["approver"], "ref": record["ref"]}

    @staticmethod
    def _check_param(k: str, v: Any, p: dict) -> list[str]:
        t = TYPES[p["type"]]
        if isinstance(v, bool) and p["type"] != "boolean":
            return [f"'{k}' must be {p['type']}, got boolean"]
        if not isinstance(v, t):
            return [f"'{k}' must be {p['type']}, got {type(v).__name__}"]
        out = []
        if isinstance(v, float) and not math.isfinite(v):
            return [f"'{k}' must be a finite number"]
        if "min" in p and v < p["min"]:
            out.append(f"'{k}'={v} is below the minimum {p['min']}")
        if "max" in p and v > p["max"]:
            out.append(f"'{k}'={v} is above the maximum {p['max']}")
        if "enum" in p and v not in p["enum"]:
            out.append(f"'{k}'={v!r} is not one of {p['enum']}")
        if "max_length" in p and len(v) > p["max_length"]:
            out.append(f"'{k}' is longer than {p['max_length']} characters")
        if "pattern" in p and not re.fullmatch(p["pattern"], v):
            out.append(f"'{k}'={v!r} does not match the allowed pattern")
        if "domain_allowlist" in p:
            host = _host(v)
            if not host:
                out.append(f"'{k}' is not a single well-formed address")
            elif not _domain_ok(host, p["domain_allowlist"]):
                out.append(f"'{k}' destination '{host}' is not on the allowlist")
        return out

    def _check_windows(self, tool: str, args: dict, spec: dict, history: list[dict]) -> list[str]:
        now = self.now()
        allowed = [e for e in history if e.get("decision") == "ALLOW" and e.get("tool") == tool]
        out = []
        agg = spec.get("aggregate")
        if agg:
            missing = {agg["per"], agg["sum_param"]} - args.keys()
            if missing:
                return [f"aggregate limit requires arguments {sorted(missing)}"]
            since = now - dt.timedelta(hours=agg["window_hours"])
            key = args[agg["per"]]
            prior = sum(e["args"][agg["sum_param"]] for e in allowed
                        if e["args"].get(agg["per"]) == key and dt.datetime.fromisoformat(e["ts"]) > since)
            total = prior + args[agg["sum_param"]]
            if total > agg["max"]:
                out.append(f"aggregate limit: {agg['sum_param']} for {agg['per']}={key} would reach {total:g} "
                           f"in {agg['window_hours']}h (max {agg['max']:g}; already {prior:g})")
        rate = spec.get("rate")
        if rate:
            since = now - dt.timedelta(minutes=rate["window_minutes"])
            n = sum(1 for e in allowed if dt.datetime.fromisoformat(e["ts"]) > since)
            if n >= rate["max_calls"]:
                out.append(f"rate limit: {n} allowed calls in the last {rate['window_minutes']} min "
                           f"(max {rate['max_calls']})")
        return out

    # -- logging -----------------------------------------------------------
    def _record(self, action: Any, d: Decision, history: list[dict] | None, key: bytes | None) -> Decision:
        chain = history is not None
        prev = history[-1]["hash"] if history else GENESIS
        entry = {
            "ts": self.now().isoformat(),
            "tool": d.tool,
            "args": action.get("args") if isinstance(action, dict) and isinstance(action.get("args"), dict) else None,
            "approval": d.approval,
            "decision": d.verdict,
            "reasons": d.reasons,
            "prev_hash": prev if chain else "UNCHAINED",
            "alg": KEYED_ALG if key else PLAIN_ALG,
        }
        target = self.log_path if chain else self.log_path.with_suffix(self.log_path.suffix + ".rejected")
        try:
            entry["hash"] = _hash(entry, key)
            line = json.dumps(entry, sort_keys=True) + "\n"
            with open(target, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            if chain:
                _write_head(self.head_path, len(history) + 1, entry["hash"], key)
        except (OSError, TypeError, ValueError) as exc:
            reasons = [] if d.allow else d.reasons
            return Decision(False, d.tool, [*reasons, f"cannot write decision log or head: {exc}"])
        return d

    # -- integration -------------------------------------------------------
    def wrap(self, tool: str, fn: Callable[..., Any]) -> Callable[..., Any]:
        """Return fn guarded: the check runs first; on DENY, fn never runs and Denied is raised."""
        def guarded(**kwargs):
            d = self.check({"tool": tool, "args": kwargs})
            if not d.allow:
                raise Denied(d)
            return fn(**kwargs)
        guarded.__name__ = getattr(fn, "__name__", tool)
        return guarded


# --------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check one proposed action")
    c.add_argument("action", help="action JSON file, or - for stdin")
    c.add_argument("--mandate", required=True)
    c.add_argument("--log", required=True,
                   help="append-only decision log (JSONL); also the state for aggregate and rate limits")
    c.add_argument("--approvals", help="JSON file with out-of-band approvals")
    c.add_argument("--head", help="decision log head file (defaults to <log>.head)")
    c.add_argument("--json", action="store_true")
    v = sub.add_parser("verify-log", help="check the decision log's hash chain")
    v.add_argument("log")
    v.add_argument("--head", help="decision log head file (defaults to <log>.head)")
    a = p.parse_args(argv)

    if a.cmd == "verify-log":
        ok, msg = verify_log(a.log, head=a.head)
        print(("OK " if ok else "BROKEN ") + msg)
        return 0 if ok else 1

    try:
        guard = Guard(load_mandate(a.mandate), a.log, approvals=a.approvals, head_path=a.head)
    except MandateError as exc:
        print(f"DENY (mandate error, fail closed): {exc}", file=sys.stderr)
        return 2
    try:
        raw = sys.stdin.read() if a.action == "-" else pathlib.Path(a.action).read_text(encoding="utf-8")
        action = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        action = None
        print(f"cannot read action: {exc}", file=sys.stderr)
    d = guard.check(action)
    if a.json:
        print(json.dumps({"decision": d.verdict, "tool": d.tool, "reasons": d.reasons}))
    else:
        print(f"{d.verdict} {d.tool}: " + "; ".join(d.reasons))
    return 0 if d.allow else 1


if __name__ == "__main__":
    sys.exit(main())
