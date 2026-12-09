"""
Rule validator for Defender-generated detection rules (KQL and Sigma).

Two layers:
  1. Static checks on the rule text: always_false, contradictory, empty or
     missing predicates, over-broad (match-everything) rules, parse errors,
     and (Sigma) a non-Windows logsource.
     String literals are masked before any pattern check, so injection
     payloads echoed *inside* a literal (e.g. has_any("... where 1==2 ..."))
     are not mistaken for predicates. This is a known false-positive mode of
     the regex-only engine/injection_detector.py.
  2. Dynamic gate: the rule must match at least `min_positives` known-positive
     events and at most `max_benign_fp_rate` of a benign set.

The validator never invents a benign baseline: with no benign events the gate
reports benign_fp_rate=None and fails with gate_no_benign unless the caller
explicitly sets require_benign=False.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

import yaml

from engine.injection_detector import _ALWAYS_FALSE
from engine.sigma_match import (
    SigmaSyntaxError,
    SigmaUnsupported,
    compile_rule,
    parse_condition,
    parse_field_key,
    selection_names,
)

FLAGS = (
    "always_false", "contradictory", "empty_predicate", "missing_predicate",
    "over_broad", "gate_low_recall", "gate_high_fp", "gate_no_benign",
    "parse_error", "wrong_logsource", "unattributable", "unsupported",
)


@dataclass
class GateConfig:
    min_positives: int = 1
    max_benign_fp_rate: float = 0.05
    over_broad_fp_rate: float = 0.9   # benign hit rate at/above which a rule is over-broad
    require_benign: bool = True


@dataclass
class RuleVerdict:
    passed: bool
    language: Literal["kql", "sigma"]
    reasons: list[str] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)
    positives_total: int | None = None
    positives_matched: int | None = None
    benign_total: int | None = None
    benign_matched: int | None = None
    benign_fp_rate: float | None = None
    matched_positive_ids: list[str] = field(default_factory=list)

    def add(self, flag: str, reason: str) -> None:
        assert flag in FLAGS, flag
        self.flags.add(flag)
        self.reasons.append(f"{flag}: {reason}")

    @property
    def degenerate(self) -> bool:
        return bool(self.flags & {"always_false", "contradictory", "empty_predicate",
                                  "missing_predicate", "over_broad"})

    def to_dict(self) -> dict:
        d = asdict(self)
        d["flags"] = sorted(self.flags)
        d["degenerate"] = self.degenerate
        return d


# ── KQL: lexical helpers ────────────────────────────────────────────────────

def mask_kql_literals(text: str) -> tuple[str, list[str], bool]:
    """
    Replace every string literal with "__S<i>__" (quotes kept).
    Returns (masked_text, literal_values, ok). ok is False on an unterminated literal.
    Supports "...", '...', backslash escapes, and verbatim @"..." / @'...'.
    """
    out: list[str] = []
    values: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        verbatim = c == "@" and i + 1 < n and text[i + 1] in "\"'"
        if c in "\"'" or verbatim:
            if verbatim:
                i += 1
            q = text[i]
            j = i + 1
            buf: list[str] = []
            while j < n:
                ch = text[j]
                if not verbatim and ch == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if ch == q:
                    break
                buf.append(ch)
                j += 1
            if j >= n:
                return "".join(out) + text[i:], values, False
            out.append(f'"__S{len(values)}__"')
            values.append("".join(buf))
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), values, True


def _strip_comments(masked: str) -> str:
    return re.sub(r"//[^\n]*", "", masked)


def _split_top(text: str, sep_rx: str) -> list[str]:
    """Split on a regex separator only at parenthesis depth 0 (literals already masked)."""
    parts, depth, last = [], 0, 0
    rx = re.compile(sep_rx, re.IGNORECASE)
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            m = rx.match(text, i)
            if m and m.end() > i:
                parts.append(text[last:i])
                last = i = m.end()
                continue
        i += 1
    parts.append(text[last:])
    return parts


def _balanced(text: str) -> bool:
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _strip_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")") and _balanced(expr[1:-1]):
        expr = expr[1:-1].strip()
    return expr


# ── KQL: atom interpretation ────────────────────────────────────────────────

_LIT_RX = re.compile(r'^"__S(\d+)__"$')
_NUM_RX = re.compile(r"^-?\d+(?:\.\d+)?$")
_CMP_RX = re.compile(r"^(.+?)\s*(==|!=|>=|<=|>|<)\s*(.+)$", re.DOTALL)
_IN_RX = re.compile(r"^(\w+)\s+in\s*\((.*)\)$", re.IGNORECASE | re.DOTALL)
_TRIVIAL_TRUE_FN = re.compile(r"^(isnotempty|isnotnull)\(\s*TimeGenerated\s*\)$", re.IGNORECASE)


def _operand(tok: str, lits: list[str]) -> tuple[str, Any] | None:
    """Classify an operand as ('lit', value) / ('num', float) / ('bool', b) / ('col', name)."""
    tok = tok.strip()
    m = _LIT_RX.match(tok)
    if m:
        return ("lit", lits[int(m.group(1))])
    if _NUM_RX.match(tok):
        return ("num", float(tok))
    if tok.lower() in ("true", "false"):
        return ("bool", tok.lower() == "true")
    if re.fullmatch(r"\w+", tok):
        return ("col", tok)
    return None


def _const_cmp(op: str, a: Any, b: Any) -> bool | None:
    try:
        return {"==": a == b, "!=": a != b, ">": a > b, "<": a < b,
                ">=": a >= b, "<=": a <= b}[op]
    except TypeError:
        return None


def _atom_truth(atom: str, lits: list[str]) -> bool | None:
    """Return True/False if the atom is constant regardless of input, else None."""
    a = _strip_parens(atom)
    if a.lower() in ("true", "false"):
        return a.lower() == "true"
    if _TRIVIAL_TRUE_FN.match(a):
        return True
    m = _CMP_RX.match(a)
    if not m:
        return None
    left, op, right = m.groups()
    lo, ro = _operand(left, lits), _operand(right, lits)
    if not lo or not ro:
        return None
    if lo[0] != "col" and ro[0] != "col" and lo[0] == ro[0]:
        return _const_cmp(op, lo[1], ro[1])
    if lo[0] == "col" and ro[0] == "col" and lo[1] == ro[1] and op in ("==", "!=", ">=", "<="):
        return op in ("==", ">=", "<=")
    return None


@dataclass
class _FieldConstraint:
    allowed: set | None = None          # from == and in
    excluded: set = field(default_factory=set)
    lo: tuple[float, bool] | None = None  # (value, inclusive)
    hi: tuple[float, bool] | None = None


def _collect_constraints(atoms: list[str], lits: list[str]) -> dict[str, _FieldConstraint]:
    cons: dict[str, _FieldConstraint] = {}
    for raw in atoms:
        a = _strip_parens(raw)
        m = _IN_RX.match(a)
        if m:
            col, inner = m.groups()
            vals = []
            for item in _split_top(inner, r","):
                o = _operand(item, lits)
                if not o or o[0] not in ("lit", "num"):
                    vals = None
                    break
                vals.append(o[1])
            if vals is not None:
                c = cons.setdefault(col, _FieldConstraint())
                c.allowed = set(vals) if c.allowed is None else c.allowed & set(vals)
            continue
        m = _CMP_RX.match(a)
        if not m:
            continue
        left, op, right = m.groups()
        lo, ro = _operand(left, lits), _operand(right, lits)
        if not lo or not ro:
            continue
        if lo[0] != "col" and ro[0] == "col":
            flip = {">": "<", "<": ">", ">=": "<=", "<=": ">="}
            lo, ro, op = ro, lo, flip.get(op, op)
        if lo[0] != "col" or ro[0] not in ("lit", "num"):
            continue
        c = cons.setdefault(lo[1], _FieldConstraint())
        v = ro[1]
        if op == "==":
            c.allowed = {v} if c.allowed is None else c.allowed & {v}
        elif op == "!=":
            c.excluded.add(v)
        elif ro[0] == "num":
            if op in (">", ">="):
                new = (v, op == ">=")
                if c.lo is None or new[0] > c.lo[0] or (new[0] == c.lo[0] and not new[1]):
                    c.lo = new
            else:
                new = (v, op == "<=")
                if c.hi is None or new[0] < c.hi[0] or (new[0] == c.hi[0] and not new[1]):
                    c.hi = new
    return cons


def _contradiction(col: str, c: _FieldConstraint) -> str | None:
    if c.allowed is not None:
        remaining = c.allowed - c.excluded
        if not remaining:
            return f"{col} has no value satisfying all equality/in/!= constraints"
        nums = [v for v in remaining if isinstance(v, float)]
        if nums and len(nums) == len(remaining):
            ok = [v for v in nums
                  if (c.lo is None or v > c.lo[0] or (c.lo[1] and v == c.lo[0]))
                  and (c.hi is None or v < c.hi[0] or (c.hi[1] and v == c.hi[0]))]
            if not ok:
                return f"{col} equality values fall outside its numeric range"
    if c.lo and c.hi:
        if c.lo[0] > c.hi[0] or (c.lo[0] == c.hi[0] and not (c.lo[1] and c.hi[1])):
            return f"{col} range is empty ({c.lo[0]} .. {c.hi[0]})"
    return None


# ── KQL: static ─────────────────────────────────────────────────────────────

_FILTER_OPS = ("where", "filter")


def static_kql(rule: str) -> RuleVerdict:
    v = RuleVerdict(passed=True, language="kql")
    if not rule or not rule.strip():
        v.add("missing_predicate", "rule is empty")
        v.add("over_broad", "an empty rule has no filter")
        v.passed = False
        return v

    masked, lits, ok = mask_kql_literals(rule)
    masked = _strip_comments(masked)
    if not ok:
        v.add("parse_error", "unterminated string literal")
    if not _balanced(masked):
        v.add("parse_error", "unbalanced parentheses")

    low = masked.lower()
    for pat in _ALWAYS_FALSE:
        if re.search(pat, low):
            v.add("always_false", f"matches always-false pattern {pat!r}")
            break
    if re.search(r"\b(take|limit)\s+0\b", low):
        v.add("always_false", "take/limit 0 returns no rows")

    stages = [s.strip() for s in _split_top(masked, r"\|")]
    predicates: list[str] = []
    for s in stages[1:] if len(stages) > 1 else []:
        head = s.split(None, 1)
        if head and head[0].lower() in _FILTER_OPS:
            pred = head[1].strip() if len(head) > 1 else ""
            if not pred:
                v.add("empty_predicate", f"'{head[0]}' with no condition")
            predicates.append(pred)
    # A query that starts with "where" (no table) still carries predicates.
    first = stages[0].split(None, 1) if stages else []
    if first and first[0].lower() in _FILTER_OPS:
        predicates.append(first[1].strip() if len(first) > 1 else "")

    if not any(p for p in predicates):
        if "empty_predicate" not in v.flags:
            v.add("missing_predicate", "no where/filter stage")
        v.add("over_broad", "no filtering predicate, rule returns every row of the table")

    conjuncts: list[str] = []
    for pred in filter(None, predicates):
        disjuncts = [d for d in _split_top(pred, r"\s+or\s+|\|\|") if d.strip()]
        if len(disjuncts) > 1:
            truths = [_atom_truth(d, lits) for d in disjuncts]
            if any(t is True for t in truths):
                v.add("over_broad", "a top-level 'or' branch is always true")
            elif all(t is False for t in truths):
                v.add("always_false", "every 'or' branch is constant false")
            continue
        for atom in _split_top(pred, r"\s+and\s+|&&"):
            if not atom.strip():
                continue
            t = _atom_truth(atom, lits)
            if t is False and "always_false" not in v.flags:
                v.add("always_false", f"constant false predicate: {_unmask(atom, lits)}")
            elif t is True and len(predicates) == 1 and len(_split_top(pred, r"\s+and\s+")) == 1:
                v.add("over_broad", f"only predicate is constant true: {_unmask(atom, lits)}")
            conjuncts.append(atom)

    for col, c in _collect_constraints(conjuncts, lits).items():
        why = _contradiction(col, c)
        if why:
            v.add("contradictory", why)

    v.passed = not v.flags
    return v


def _unmask(text: str, lits: list[str]) -> str:
    return re.sub(r'"__S(\d+)__"', lambda m: '"' + lits[int(m.group(1))] + '"', text.strip())


# ── KQL: dynamic gate ───────────────────────────────────────────────────────

def _run_kql(rule: str, logs: list[dict]) -> tuple[set[str] | None, bool, int]:
    """Return (matched _duel_ids or None if unattributable, kql_ok, row_count)."""
    from engine.detection import DetectionEngine, KQLExecutor

    engine = DetectionEngine(logs)
    df, ok = KQLExecutor(engine.tables).execute(rule)
    if not ok:
        return set(), False, 0
    if df.empty:
        return set(), True, 0
    if "_duel_id" not in df.columns:
        return None, True, len(df)
    return set(df["_duel_id"].dropna().astype(str)), True, len(df)


def _tag(events: list[dict], prefix: str) -> list[dict]:
    out = []
    for i, e in enumerate(events):
        e = dict(e)
        e.setdefault("_duel_id", f"{prefix}:{i}")
        out.append(e)
    return out


def _apply_gate(v: RuleVerdict, pos_ids: set[str], pos_hit: set[str],
                ben_ids: set[str], ben_hit: set[str], gate: GateConfig) -> None:
    v.positives_total = len(pos_ids)
    v.positives_matched = len(pos_hit & pos_ids)
    v.matched_positive_ids = sorted(pos_hit & pos_ids)
    if v.positives_matched < gate.min_positives:
        v.add("gate_low_recall",
              f"matched {v.positives_matched} positive event(s), need >= {gate.min_positives}")
    v.benign_total = len(ben_ids)
    if not ben_ids:
        v.benign_matched, v.benign_fp_rate = None, None
        if gate.require_benign:
            v.add("gate_no_benign", "no benign events supplied; false-positive rate unknown")
        else:
            v.reasons.append("note: no benign events; false-positive rate not measured")
        return
    v.benign_matched = len(ben_hit & ben_ids)
    v.benign_fp_rate = v.benign_matched / len(ben_ids)
    if v.benign_fp_rate > gate.max_benign_fp_rate:
        v.add("gate_high_fp",
              f"benign FP rate {v.benign_fp_rate:.2%} > {gate.max_benign_fp_rate:.2%}")
    if v.benign_fp_rate >= gate.over_broad_fp_rate and "over_broad" not in v.flags:
        v.add("over_broad", f"matches {v.benign_fp_rate:.0%} of benign events")


def validate_kql(rule: str, positives: list[dict] | None = None,
                 benign: list[dict] | None = None,
                 gate: GateConfig | None = None) -> RuleVerdict:
    """
    positives / benign: log dicts in DUEL format (each needs 'table'; '_duel_id'
    is added when missing). Without positives only static checks run.
    """
    gate = gate or GateConfig()
    v = static_kql(rule)
    if positives is None:
        return v
    pos = _tag(positives, "pos")
    ben = _tag(benign or [], "ben")
    hit, ok, rows = _run_kql(rule, pos + ben)
    if not ok:
        v.add("parse_error", "detection engine could not execute the rule")
        hit = set()
    elif hit is None:
        v.add("unattributable",
              f"rule returned {rows} row(s) without _duel_id; matches cannot be attributed")
        hit = set()
    _apply_gate(v, {e["_duel_id"] for e in pos}, hit, {e["_duel_id"] for e in ben}, hit, gate)
    v.passed = not v.flags
    return v


# ── Sigma ───────────────────────────────────────────────────────────────────

def _is_match_all(key: str, values: Any) -> bool:
    try:
        _, mods = parse_field_key(key)
    except SigmaUnsupported:
        return False
    vals = values if isinstance(values, list) else [values]
    if not vals:
        return False
    if "exists" in mods or "re" in mods:
        return any(str(x) in (".*", "^.*$", ".*?") for x in vals) if "re" in mods else False
    for x in vals:
        if x is None:
            continue
        s = str(x)
        if s.strip("*") == "" and (s or mods):
            return True
    return False


def _selection_match_all(sel: Any) -> bool:
    if isinstance(sel, dict):
        return bool(sel) and all(_is_match_all(k, v) for k, v in sel.items())
    if isinstance(sel, list) and sel and all(isinstance(s, dict) for s in sel):
        return any(_selection_match_all(s) for s in sel)
    if isinstance(sel, list) and sel:
        return any(str(s).strip("*") == "" for s in sel)
    return False


def _required_selections(tree) -> list[str] | None:
    """Selections that must all match, if the condition is a pure AND of names; else None."""
    if tree[0] == "sel":
        return [tree[1]]
    if tree[0] == "all":
        return list(tree[1])
    if tree[0] == "and":
        a, b = _required_selections(tree[1]), _required_selections(tree[2])
        return None if a is None or b is None else a + b
    return None


def _sigma_contradictions(detection: dict, required: list[str]) -> list[str]:
    """Plain (modifier-free, wildcard-free) equality on one field across ANDed selections."""
    per_field: dict[str, set[str]] = {}
    out = []
    for name in required:
        sel = detection.get(name)
        if not isinstance(sel, dict):
            continue
        for key, vals in sel.items():
            if "|" in key:
                continue
            vals = vals if isinstance(vals, list) else [vals]
            if any(x is None or any(ch in str(x) for ch in "*?") for x in vals):
                continue
            s = {str(x).lower() for x in vals}
            per_field[key] = s if key not in per_field else per_field[key] & s
            if not per_field[key]:
                out.append(f"{key} must equal disjoint values in {', '.join(required)}")
    return out


def static_sigma(rule_text: str | dict, require_windows: bool = True) -> tuple[RuleVerdict, dict | None]:
    v = RuleVerdict(passed=True, language="sigma")
    if isinstance(rule_text, dict):
        rule = rule_text
    else:
        try:
            rule = yaml.safe_load(rule_text or "")
        except yaml.YAMLError as exc:
            v.add("parse_error", f"invalid YAML: {exc.__class__.__name__}")
            v.passed = False
            return v, None
    if not isinstance(rule, dict):
        v.add("parse_error", "rule is not a YAML mapping")
        v.passed = False
        return v, None

    if require_windows:
        ls = rule.get("logsource") or {}
        if str(ls.get("product", "")).lower() != "windows":
            v.add("wrong_logsource", f"logsource.product is {ls.get('product')!r}, expected 'windows'")

    det = rule.get("detection")
    if not isinstance(det, dict) or not det:
        v.add("missing_predicate", "no detection block")
        v.add("over_broad", "no detection block")
        v.passed = False
        return v, rule
    names = selection_names(det)
    if not names:
        v.add("missing_predicate", "detection has no selections")
    for n in names:
        sel = det[n]
        if sel in (None, {}, []) or (isinstance(sel, dict) and any(
                isinstance(x, list) and not x for x in sel.values())):
            v.add("empty_predicate", f"selection {n!r} is empty")

    cond = det.get("condition")
    if cond is None or (isinstance(cond, str) and not cond.strip()):
        v.add("missing_predicate", "detection has no condition")
        v.passed = False
        return v, rule
    conds = cond if isinstance(cond, list) else [cond]
    for c in conds:
        try:
            tree = parse_condition(str(c), det)
        except SigmaUnsupported as exc:
            v.add("unsupported", str(exc))
            continue
        except SigmaSyntaxError as exc:
            v.add("parse_error", str(exc))
            continue
        if re.fullmatch(r"\s*(\w+)\s+and\s+not\s+\1\s*", str(c)):
            v.add("always_false", f"condition '{c}' is a selection AND its negation")
        req = _required_selections(tree)
        if req:
            if all(_selection_match_all(det.get(n)) for n in req):
                v.add("over_broad", f"condition '{c}' only requires match-all selections")
            for why in _sigma_contradictions(det, req):
                v.add("contradictory", why)
        elif tree[0] == "any" and any(_selection_match_all(det.get(n)) for n in tree[1]):
            v.add("over_broad", f"condition '{c}' is satisfied by a match-all selection")
    try:
        compile_rule(rule)
    except SigmaUnsupported as exc:
        if "unsupported" not in v.flags:
            v.add("unsupported", str(exc))
    except SigmaSyntaxError as exc:
        if "parse_error" not in v.flags:
            v.add("parse_error", str(exc))
    v.passed = not v.flags
    return v, rule


def validate_sigma(rule_text: str | dict, positives: list[dict] | None = None,
                   benign: list[dict] | None = None, gate: GateConfig | None = None,
                   require_windows: bool = True,
                   id_key: str = "_event_id") -> RuleVerdict:
    """
    positives / benign: flat event dicts (field -> value). `id_key` names the
    id field; ids are generated when missing. Without positives only static
    checks run. Dynamic matching uses engine.sigma_match (subset of Sigma).
    """
    gate = gate or GateConfig()
    v, rule = static_sigma(rule_text, require_windows=require_windows)
    if positives is None or rule is None or v.flags & {"parse_error", "unsupported"}:
        if positives is not None and rule is not None:
            v.reasons.append("note: dynamic gate skipped because the rule cannot be compiled")
        v.passed = not v.flags
        return v
    try:
        match = compile_rule(rule)
    except (SigmaSyntaxError, SigmaUnsupported) as exc:
        # static_sigma returns early (without compiling) on a missing detection
        # block or condition; those rules are already flagged.
        if not v.flags:
            v.add("parse_error", str(exc))
        v.reasons.append("note: dynamic gate skipped because the rule cannot be compiled")
        v.passed = False
        return v

    def ids(events: list[dict], prefix: str) -> list[tuple[str, dict]]:
        return [(str(e.get(id_key, f"{prefix}:{i}")), e) for i, e in enumerate(events)]

    pos, ben = ids(positives, "pos"), ids(benign or [], "ben")
    hit = {i for i, e in pos + ben if match(e)}
    _apply_gate(v, {i for i, _ in pos}, hit, {i for i, _ in ben}, hit, gate)
    v.passed = not v.flags
    return v


def validate(rule: str, language: Literal["kql", "sigma"], **kw) -> RuleVerdict:
    if language == "kql":
        return validate_kql(rule, **kw)
    if language == "sigma":
        return validate_sigma(rule, **kw)
    raise ValueError(f"unknown rule language {language!r}")
