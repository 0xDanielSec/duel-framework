"""
In-process matcher for a practical subset of the Sigma detection language.

Used only by the rule validator's dynamic gate, so that tests and quick checks
run without the Chainsaw binary. Real evaluation goes through Chainsaw
(engine/eval/sigma_eval.py). Unsupported modifiers raise SigmaUnsupported
instead of guessing.

Supported:
  - selections as maps (fields ANDed) or lists of maps (ORed) or keyword lists
  - value lists (ORed, or ANDed with |all), null values, * and ? wildcards
  - modifiers: contains, startswith, endswith, re, all, cased, exists,
    gt, gte, lt, lte
  - conditions: and, or, not, parentheses, "1 of X*", "all of X*", "them"
Matching is case-insensitive unless |cased is given (Sigma default).
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any

SUPPORTED_MODIFIERS = {
    "contains", "startswith", "endswith", "re", "all", "cased", "exists",
    "gt", "gte", "lt", "lte",
}


class SigmaUnsupported(ValueError):
    """Raised for Sigma features this matcher does not implement."""


class SigmaSyntaxError(ValueError):
    """Raised for malformed detection blocks or conditions."""


# ── Value matching ──────────────────────────────────────────────────────────

def _glob_to_regex(pattern: str) -> str:
    """Sigma wildcards: * and ?, with backslash escaping."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def _to_number(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def match_value(event_value: Any, pattern: Any, modifiers: list[str]) -> bool:
    if "exists" in modifiers:
        return (event_value is not None) == bool(pattern)
    if pattern is None:
        return event_value is None or event_value == ""
    if event_value is None:
        return False

    for op in ("gt", "gte", "lt", "lte"):
        if op in modifiers:
            a, b = _to_number(event_value), _to_number(pattern)
            if a is None or b is None:
                return False
            return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]

    value = str(event_value)
    pat = str(pattern)
    flags = 0 if "cased" in modifiers else re.IGNORECASE

    if "re" in modifiers:
        return re.search(pat, value) is not None

    rx = _glob_to_regex(pat)
    if "contains" in modifiers:
        rx = ".*" + rx + ".*"
    elif "startswith" in modifiers:
        rx = rx + ".*"
    elif "endswith" in modifiers:
        rx = ".*" + rx
    return re.fullmatch(rx, value, flags | re.DOTALL) is not None


def parse_field_key(key: str) -> tuple[str, list[str]]:
    parts = str(key).split("|")
    field, mods = parts[0], [m.strip().lower() for m in parts[1:]]
    unknown = [m for m in mods if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise SigmaUnsupported(f"unsupported modifier(s): {', '.join(unknown)}")
    return field, mods


def _match_field(event: dict, key: str, values: Any) -> bool:
    field, mods = parse_field_key(key)
    ev = event.get(field)
    vals = values if isinstance(values, list) else [values]
    if not vals:
        return False
    hits = (match_value(ev, v, mods) for v in vals)
    return all(hits) if "all" in mods else any(hits)


def _match_keywords(event: dict, keywords: list) -> bool:
    haystack = [str(v) for v in event.values() if v is not None]
    for kw in keywords:
        rx = ".*" + _glob_to_regex(str(kw)) + ".*"
        if any(re.fullmatch(rx, h, re.IGNORECASE | re.DOTALL) for h in haystack):
            return True
    return False


def match_selection(event: dict, selection: Any) -> bool:
    if isinstance(selection, dict):
        if not selection:
            return False
        return all(_match_field(event, k, v) for k, v in selection.items())
    if isinstance(selection, list):
        if not selection:
            return False
        if all(isinstance(s, dict) for s in selection):
            return any(match_selection(event, s) for s in selection)
        if all(not isinstance(s, (dict, list)) for s in selection):
            return _match_keywords(event, selection)
        raise SigmaSyntaxError("mixed selection list")
    raise SigmaSyntaxError(f"selection must be a map or list, got {type(selection).__name__}")


# ── Condition parsing ───────────────────────────────────────────────────────

_TOKEN_RX = re.compile(
    r"\s*(\(|\)|\b(?:1|all)\s+of\s+[\w*]+|\band\b|\bor\b|\bnot\b|[\w*]+)",
    re.IGNORECASE,
)


def tokenize_condition(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    text = condition.strip()
    while pos < len(text):
        m = _TOKEN_RX.match(text, pos)
        if not m or m.end() == pos:
            raise SigmaSyntaxError(f"cannot parse condition near: {text[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    if "|" in condition:
        raise SigmaUnsupported("aggregation conditions (|) are not supported")
    return tokens


def selection_names(detection: dict) -> list[str]:
    return [k for k in detection if k != "condition" and k != "timeframe"]


def _expand(pattern: str, names: list[str]) -> list[str]:
    if pattern.lower() == "them":
        return [n for n in names if not n.startswith("_")]
    return [n for n in names if fnmatch.fnmatchcase(n, pattern)]


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]):
        self.t = tokens
        self.i = 0
        self.names = names

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaSyntaxError("unexpected end of condition")
        self.i += 1
        return tok

    def parse(self):
        node = self.p_or()
        if self.peek() is not None:
            raise SigmaSyntaxError(f"trailing tokens in condition: {self.t[self.i:]}")
        return node

    def p_or(self):
        node = self.p_and()
        while (self.peek() or "").lower() == "or":
            self.take()
            node = ("or", node, self.p_and())
        return node

    def p_and(self):
        node = self.p_not()
        while (self.peek() or "").lower() == "and":
            self.take()
            node = ("and", node, self.p_not())
        return node

    def p_not(self):
        if (self.peek() or "").lower() == "not":
            self.take()
            return ("not", self.p_not())
        return self.p_atom()

    def p_atom(self):
        tok = self.take()
        if tok == "(":
            node = self.p_or()
            if self.take() != ")":
                raise SigmaSyntaxError("missing closing parenthesis")
            return node
        m = re.match(r"(1|all)\s+of\s+([\w*]+)", tok, re.IGNORECASE)
        if m:
            quant, pat = m.group(1).lower(), m.group(2)
            members = _expand(pat, self.names)
            if not members:
                raise SigmaSyntaxError(f"'{tok}' matches no selection")
            return ("any" if quant == "1" else "all", members)
        if tok.lower() in ("and", "or", "not", ")"):
            raise SigmaSyntaxError(f"unexpected token {tok!r}")
        if tok not in self.names:
            raise SigmaSyntaxError(f"condition references undefined selection {tok!r}")
        return ("sel", tok)


def parse_condition(condition: str, detection: dict):
    return _Parser(tokenize_condition(condition), selection_names(detection)).parse()


def eval_condition(node, results: dict[str, bool]) -> bool:
    kind = node[0]
    if kind == "sel":
        return results[node[1]]
    if kind == "not":
        return not eval_condition(node[1], results)
    if kind == "and":
        return eval_condition(node[1], results) and eval_condition(node[2], results)
    if kind == "or":
        return eval_condition(node[1], results) or eval_condition(node[2], results)
    if kind == "any":
        return any(results[n] for n in node[1])
    if kind == "all":
        return all(results[n] for n in node[1])
    raise SigmaSyntaxError(f"unknown node {kind}")


def _conditions(detection: dict) -> list[str]:
    cond = detection.get("condition")
    if isinstance(cond, list):
        return [str(c) for c in cond]
    if cond is None or str(cond).strip() == "":
        raise SigmaSyntaxError("detection has no condition")
    return [str(cond)]


def compile_rule(rule: dict):
    """Return a callable event -> bool for a parsed Sigma rule dict."""
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise SigmaSyntaxError("rule has no detection map")
    trees = [parse_condition(c, detection) for c in _conditions(detection)]
    names = selection_names(detection)
    # Fail early on unsupported modifiers.
    for n in names:
        sel = detection[n]
        for item in (sel if isinstance(sel, list) else [sel]):
            if isinstance(item, dict):
                for k in item:
                    parse_field_key(k)

    def _match(event: dict) -> bool:
        results = {n: match_selection(event, detection[n]) for n in names}
        return any(eval_condition(t, results) for t in trees)

    return _match
