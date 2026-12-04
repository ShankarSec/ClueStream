"""
Sigma rule support for CLUESTREAM (a documented SUBSET of the Sigma specification).

Supported
  * rule files: .yml / .yaml, multi-document files, directories (recursive)
  * detection: named selections (map = AND, list of maps = OR, list of strings = keywords),
    `condition` with and / or / not / ( ) / `1 of X*` / `all of X*` / `1 of them` / `all of them`;
    a list of conditions is OR-ed
  * field modifiers: contains, startswith, endswith, all, re, cidr, exists, lt, lte, gt, gte
  * values: case-insensitive, `*` and `?` wildcards (escape with backslash), null, numbers, lists
  * metadata: title, id, status, description, level, tags (attack.tNNNN[.NNN] and tactics), references,
    falsepositives, logsource (informational only)

Not supported (rule is skipped and reported, never silently ignored)
  * aggregation / `near` / `timeframe` conditions (`| count() > 5`), correlation rules,
    modifiers such as base64, base64offset, windash, utf16, expand, fieldref.

Field names are matched case-insensitively against the normalised event (top-level fields and every
extracted key); common Sigma names (EventID, CommandLine, User, IpAddress, cs-uri-query, ...) are aliased.
Rules are trusted input: a hostile `re:` pattern can be slow, exactly as in any Sigma backend.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import investigation_identity as inv
from .identity_store import IdentityStore

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a declared dependency
    yaml = None

from .engine import _make_alert
from .mitre import TECHNIQUE_REGISTRY

log = logging.getLogger(__name__)

# Security (audit F-05): reject the classic exponential-backtracking shape
# '(a+)+', '([0-9]+)+', '(\\d+)+' etc. in third-party |re rules. Alternation-based
# groups used by the bundled rules are intentionally still allowed.
_CATASTROPHIC_REGEX = re.compile(
    r"\((?:[A-Za-z0-9_]|\[[^\]]+\]|\\[wWdDsS])[+*]\)[+*]"
)
# A quantified group whose body itself contains an unbounded wildcard, a lazy
# quantifier or another unbounded quantifier can backtrack exponentially even
# when the inner group is not a single character (audit finding SEC-01).
_NESTED_UNBOUNDED_REGEX = re.compile(
    r"\((?:[^()\\]|\\.)*?(?:\.\*|\.\+|\*\?|\+\?|\{\d+,\})(?:[^()\\]|\\.)*?\)(?:[+*]|\{\d+,\})"
)


def _unsafe_nested_quantifier(pattern: str) -> bool:
    """Conservatively reject backtracking traps the simple regexes miss.

    A group that is itself unbounded (``+``/``*``/``{n,}``) and whose body
    contains alternation or another quantifier can backtrack exponentially,
    e.g. ``(a|aa)+$``, ``(x+x+)+y`` or ``(a?)+b``.  Python's ``re`` has no
    execution timeout, so custom rules are rejected at load time.  Escaped
    characters and un-quantified groups (e.g. ``fail(ed|ure)``) are allowed.
    """
    stack: List[int] = []
    groups: List[Tuple[int, int, str, bool]] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            start = stack.pop()
            j = i + 1
            quantified = False
            if j < len(pattern) and pattern[j] in "+*":
                quantified = True
            elif j < len(pattern) and pattern[j] == "{":
                # Only OPEN-ENDED repetition is dangerous: {1,6} is bounded.
                m = re.match(r"\{\d+,\d*\}", pattern[j:])
                if m:
                    quantified = True
            groups.append((start, i, pattern[start + 1:i], quantified))
        i += 1

    def _leading_token(text: str) -> str:
        if text.startswith("?:"):
            text = text[2:]
        if not text:
            return ""
        if text[0] == "\\" and len(text) > 1:
            return text[:2]
        if text[0] == "[":
            end = text.find("]")
            return text[:end + 1] if end >= 0 else text[:1]
        return text[0]

    def _ambiguous_alternation(body: str) -> bool:
        """Alternatives that share a leading token can be split in many ways.

        ``(a|aa)+`` is exponential; ``(?:\\s|\\+|%20)+`` is linear because the
        three alternatives are distinguishable by their first character.
        """
        parts, depth, current, k = [], 0, "", 0
        while k < len(body):
            ch = body[k]
            if ch == "\\":
                current += body[k:k + 2]
                k += 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "|" and depth == 0:
                parts.append(current)
                current = ""
                k += 1
                continue
            current += ch
            k += 1
        parts.append(current)
        leading = [_leading_token(p) for p in parts]
        return len(leading) != len(set(leading))

    def _unbounded_single_token(text: str) -> bool:
        """Detect unbounded repetition of one token (``a+``, ``\\d+``, ``[a-z]*``)."""
        k = 0
        while k < len(text):
            if text[k] == "\\":
                k += 2
                continue
            if text[k] in "()":
                k += 1
                continue
            if text[k] == "[":
                end = text.find("]", k)
                token_end = end + 1 if end >= 0 else k + 1
            else:
                token_end = k + 1
            if token_end < len(text) and text[token_end] in "+*":
                return True
            k = token_end
        return False

    for _, _, body, quantified in groups:
        if not quantified:
            continue
        inner = body[2:] if body.startswith("?:") else body
        if _ambiguous_alternation(inner):
            return True
        if _unbounded_single_token(inner):
            return True
        if "?" in inner or re.search(r"\{\d+,\}", inner):
            return True
    return False

LEVEL_TO_SEVERITY = {"informational": "LOW", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
LEVEL_CONFIDENCE = {"informational": 40, "low": 50, "medium": 60, "high": 70, "critical": 80}
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "exists",
                       "lt", "lte", "gt", "gte", "i", "m", "s"}
TACTICS = {
    "reconnaissance": "Reconnaissance", "resource_development": "Resource Development",
    "initial_access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation", "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access", "discovery": "Discovery", "lateral_movement": "Lateral Movement",
    "collection": "Collection", "command_and_control": "Command and Control", "exfiltration": "Exfiltration",
    "impact": "Impact",
}
# Sigma field name (lower-case) -> normalised keys to try, in order.
ALIASES: Dict[str, Tuple[str, ...]] = {
    "eventid": ("event_id", "eventid", "event_code"),
    "event_id": ("event_id", "eventid", "event_code"),
    "user": ("username", "user", "targetusername", "subjectusername"),
    "username": ("username", "user"),
    "targetusername": ("targetuser", "username", "user"),
    "subjectusername": ("username", "user"),
    "accountname": ("username", "user"),
    "ipaddress": ("source_ip", "sourceip", "ip", "src"),
    "sourceip": ("source_ip", "sourceip", "ip", "src"),
    "sourceaddress": ("source_ip", "sourceip", "src"),
    "src_ip": ("source_ip", "src", "sourceip"),
    "c-ip": ("source_ip",), "clientip": ("source_ip",), "remote_addr": ("source_ip",),
    "destinationip": ("dest_ip", "dst"), "dst_ip": ("dest_ip", "dst"), "destinationaddress": ("dest_ip", "dst"),
    "destinationport": ("port", "dpt"), "dst_port": ("port", "dpt"), "port": ("port", "dpt"),
    "computer": ("hostname",), "computername": ("hostname",), "host": ("hostname",),
    "message": ("msg", "raw"), "msg": ("msg", "raw"),
    "cs-method": ("http_method",), "method": ("http_method",),
    "cs-uri-query": ("request", "request_path"), "cs-uri-stem": ("request_path", "request"),
    "uri": ("request", "request_path"), "url": ("request", "request_path"),
    "cs-user-agent": ("user_agent",), "useragent": ("user_agent",), "c-useragent": ("user_agent",),
    "sc-status": ("http_status",), "status": ("http_status", "status"),
    "eventtype": ("event_type",), "category": ("event_type",),
    "process": ("program", "image"), "program": ("program",),
    "commandline": ("commandline", "command_line"), "parentimage": ("parent_image", "parent_process"),
    "image": ("image", "process_name"), "originalfilename": ("process_name",),
}


class SigmaError(ValueError):
    """The rule is malformed."""


class UnsupportedRule(SigmaError):
    """The rule is valid Sigma but uses a feature outside the supported subset."""


# ─── event view ──────────────────────────────────────────────────────────────

def build_view(ev: Any) -> Dict[str, Any]:
    """Lower-case flat view of an event (ParsedEvent or dict) used for field lookups.

    Lookup order (first hit wins): top-level event fields, the parser's raw ``extra`` fields, and finally the *normalized*
    schema (``norm``: command_line, process_name, user, src_ip, http_url, ...) plus its ECS-style dotted names. Rules written
    against the normalized names therefore work for every log source, and rules written against vendor field names keep
    working through the raw fields.
    """
    d = ev if isinstance(ev, dict) else ev.to_dict()
    view: Dict[str, Any] = {}
    for k, v in (d.get("extra") or {}).items():
        view[str(k).lower()] = v
    for k, v in d.items():
        if k not in ("extra", "norm") and v is not None:
            view[str(k).lower()] = v
    for k, v in (d.get("norm") or {}).items():
        if v not in (None, ""):
            view.setdefault(str(k).lower(), v)
            dotted = _ECS_NAMES.get(k)
            if dotted:
                view.setdefault(dotted, v)
    return view


# normalized field -> ECS-style dotted name usable in rules
_ECS_NAMES = {
    "user": "user.name", "src_ip": "source.ip", "dst_ip": "destination.ip", "src_port": "source.port", "dst_port": "destination.port",
    "process_name": "process.name", "command_line": "process.command_line", "parent_process": "process.parent.name",
    "http_method": "http.request.method", "http_url": "url.original", "http_status": "http.response.status_code",
    "user_agent": "user_agent.original", "host": "host.name", "action": "event.action", "outcome": "event.outcome",
    "event_category": "event.category",
}

# Sigma logsource.category -> normalized event_category values it may run on. Events with category "other" or none always pass.
_LOGSOURCE_CATEGORIES = {
    "process_creation": {"process"}, "network_connection": {"network"}, "firewall": {"network"}, "dns_query": {"dns"}, "dns": {"dns"},
    "webserver": {"web"}, "proxy": {"web"}, "authentication": {"authentication"}, "database": {"database"},
}


def _logsource_allows(rule: "SigmaRule", view: Dict[str, Any]) -> bool:
    allowed = _LOGSOURCE_CATEGORIES.get(str((rule.logsource or {}).get("category", "")).lower())
    if not allowed:
        return True
    cat = view.get("event_category")
    return cat in (None, "", "other") or cat in allowed


def _lookup(view: Dict[str, Any], name: str) -> Any:
    key = name.lower()
    if key in view:
        return view[key]
    for alt in ALIASES.get(key, ()):
        if alt in view:
            return view[alt]
    return None


# ─── value matching ──────────────────────────────────────────────────────────

def _wildcard_regex(value: str, anchor_start: bool, anchor_end: bool) -> "re.Pattern[str]":
    parts: List[str] = []
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            parts.append(re.escape(value[i + 1]))
            i += 2
            continue
        parts.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    body = re.sub(r"(?:\.\*){2,}", ".*", "".join(parts))
    return re.compile(("^" if anchor_start else "") + body + (r"\Z" if anchor_end else ""), re.I | re.S)


def _split_wildcards(value: str):
    """Split a Sigma value into literal segments around `*`; report whether it contains a single-char `?`."""
    segs, cur, has_q, i = [], [], False, 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            cur.append(value[i + 1])
            i += 2
            continue
        if c == "*":
            segs.append("".join(cur))
            cur = []
        elif c == "?":
            has_q = True
        else:
            cur.append(c)
        i += 1
    segs.append("".join(cur))
    return segs, has_q


def _text_matcher(value: str, anchor_start: bool, anchor_end: bool) -> Callable[[str], bool]:
    """
    Case-insensitive wildcard matcher. Wildcard-free and `*`-only patterns use plain str operations
    (several times faster than regex on large inputs); patterns containing `?` fall back to the regex.
    Equivalent to _wildcard_regex(...).search (verified by a randomised equivalence test).
    """
    segs, has_q = _split_wildcards(value)
    if has_q:
        rx = _wildcard_regex(value, anchor_start, anchor_end)
        return lambda text: rx.search(text) is not None
    segs = [s.lower() for s in segs]
    if len(segs) == 1:
        lit = segs[0]
        if anchor_start and anchor_end:
            return lambda text: text.lower() == lit
        if anchor_start:
            return lambda text: text.lower().startswith(lit)
        if anchor_end:
            return lambda text: text.lower().endswith(lit)
        return lambda text: lit in text.lower()
    first, last = segs[0], segs[-1]
    head = anchor_start and first != ""
    tail = anchor_end and last != ""
    middle = segs[1:-1] if head else segs[:-1]
    if not tail:
        middle = middle + [last]

    def match(text: str) -> bool:
        t = text.lower()
        pos, end = 0, len(t)
        if head:
            if not t.startswith(first):
                return False
            pos = len(first)
        if tail:
            if not t.endswith(last) or end - len(last) < pos:
                return False
            end -= len(last)
        for seg in middle:
            if seg:
                j = t.find(seg, pos, end)
                if j < 0:
                    return False
                pos = j + len(seg)
        return True
    return match


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _value_matcher(mods: Tuple[str, ...], value: Any) -> Callable[[Any], bool]:
    if "exists" in mods:
        want = bool(value)
        return lambda actual: (actual not in (None, "")) == want
    if value is None:
        return lambda actual: actual in (None, "")
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        pattern = str(value)
        if len(pattern) > 2000:
            raise SigmaError("regular expression longer than 2000 characters")
        if (_CATASTROPHIC_REGEX.search(pattern)
                or _NESTED_UNBOUNDED_REGEX.search(pattern)
                or _unsafe_nested_quantifier(pattern)):
            raise SigmaError(
                f"regular expression {pattern!r} uses a nested unbounded quantifier "
                "(potential ReDoS); rewrite it with a bounded quantifier"
            )
        try:
            rx = re.compile(str(value), flags)
        except re.error as exc:
            raise SigmaError(f"invalid regular expression {value!r}: {exc}") from exc
        return lambda actual: actual is not None and rx.search(_as_text(actual)[:8192]) is not None
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except ValueError as exc:
            raise SigmaError(f"invalid CIDR {value!r}") from exc

        def in_net(actual: Any) -> bool:
            try:
                return ipaddress.ip_address(str(actual).strip()) in net
            except ValueError:
                return False
        return in_net
    for op, fn in (("lte", lambda a, b: a <= b), ("lt", lambda a, b: a < b),
                   ("gte", lambda a, b: a >= b), ("gt", lambda a, b: a > b)):
        if op in mods:
            try:
                limit = float(value)
            except (TypeError, ValueError) as exc:
                raise SigmaError(f"|{op} needs a number, got {value!r}") from exc

            def cmp(actual: Any, fn=fn, limit=limit) -> bool:
                try:
                    return fn(float(actual), limit)
                except (TypeError, ValueError):
                    return False
            return cmp
    text = _as_text(value)
    if "contains" in mods:
        match = _text_matcher(text, False, False)
    elif "startswith" in mods:
        match = _text_matcher(text, True, False)
    elif "endswith" in mods:
        match = _text_matcher(text, False, True)
    else:
        match = _text_matcher(text, True, True)
    return lambda actual: actual is not None and match(_as_text(actual)[:8192])


Predicate = Callable[[Dict[str, Any]], bool]


def _compile_field(key: str, value: Any) -> Predicate:
    name, *mods_raw = key.split("|")
    mods = tuple(m.lower() for m in mods_raw)
    for m in mods:
        if m not in SUPPORTED_MODIFIERS:
            raise UnsupportedRule(f"unsupported field modifier '|{m}' in '{key}'")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise SigmaError(f"field '{key}' has an empty value list")
    matchers = [_value_matcher(mods, v) for v in values]
    combine_all = "all" in mods
    if name.lower() == "keywords":
        name = "raw"
    # a missing field can only satisfy `|exists: false` or an explicit null value; skip the matchers otherwise (hot path)
    needs_value = "exists" not in mods and all(v is not None and v != "" for v in values)

    def check(view: Dict[str, Any]) -> bool:
        actual = _lookup(view, name)
        if actual is None and needs_value:
            return False
        results = (m(actual) for m in matchers)
        return all(results) if combine_all else any(results)
    return check


def _compile_selection(sel: Any) -> Predicate:
    if isinstance(sel, dict):
        if not sel:
            raise SigmaError("empty selection")
        preds = [_compile_field(k, v) for k, v in sel.items()]
        return lambda view: all(p(view) for p in preds)
    if isinstance(sel, list):
        if not sel:
            raise SigmaError("empty selection list")
        preds = [_compile_selection(item) for item in sel]
        return lambda view: any(p(view) for p in preds)
    if isinstance(sel, (str, int, float)) and not isinstance(sel, bool):
        kw = _value_matcher(("contains",), sel)
        return lambda view: kw(view.get("raw", ""))
    raise SigmaError(f"unsupported selection type {type(sel).__name__}")


# ─── condition parser ────────────────────────────────────────────────────────

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def _compile_condition(text: str, selections: Dict[str, Predicate]) -> Predicate:
    if "|" in text:
        raise UnsupportedRule("aggregation conditions (count/near/timeframe) are not supported")
    tokens = _TOKEN.findall(text)
    pos = 0

    def peek() -> Optional[str]:
        return tokens[pos].lower() if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise SigmaError(f"unexpected end of condition: {text!r}")
        pos += 1
        return tokens[pos - 1]

    def names_for(pattern: str) -> List[str]:
        if pattern.lower() == "them":
            found = list(selections)
        else:
            rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$", re.I)
            found = [n for n in selections if rx.match(n)]
        if not found:
            raise SigmaError(f"condition refers to '{pattern}' but no selection matches")
        return found

    def primary() -> Predicate:
        tok = take()
        low = tok.lower()
        if tok == "(":
            inner = or_expr()
            if take() != ")":
                raise SigmaError("missing ')' in condition")
            return inner
        if low in ("1", "all") and peek() == "of":
            take()
            preds = [selections[n] for n in names_for(take())]
            if low == "all":
                return lambda view: all(p(view) for p in preds)
            return lambda view: any(p(view) for p in preds)
        if low in ("and", "or", "not", "of", ")"):
            raise SigmaError(f"unexpected '{tok}' in condition {text!r}")
        if tok not in selections:
            raise SigmaError(f"condition refers to unknown selection '{tok}'")
        return selections[tok]

    def not_expr() -> Predicate:
        if peek() == "not":
            take()
            inner = not_expr()
            return lambda view: not inner(view)
        return primary()

    def and_expr() -> Predicate:
        parts = [not_expr()]
        while peek() == "and":
            take()
            parts.append(not_expr())
        return parts[0] if len(parts) == 1 else (lambda view: all(p(view) for p in parts))

    def or_expr() -> Predicate:
        parts = [and_expr()]
        while peek() == "or":
            take()
            parts.append(and_expr())
        return parts[0] if len(parts) == 1 else (lambda view: any(p(view) for p in parts))

    result = or_expr()
    if pos != len(tokens):
        raise SigmaError(f"unexpected '{tokens[pos]}' in condition {text!r}")
    return result


# ─── rules ───────────────────────────────────────────────────────────────────

@dataclass
class SigmaRule:
    title: str
    rule_id: str
    level: str
    status: str
    description: str
    tags: List[str]
    techniques: List[str]
    tactics: List[str]
    references: List[str]
    falsepositives: List[str]
    logsource: Dict[str, Any]
    source_file: str
    predicate: Predicate = field(repr=False, compare=False)

    @property
    def severity(self) -> str:
        return LEVEL_TO_SEVERITY[self.level]


_CLOUD_PRODUCTS = {"aws", "azure", "gcp", "m365", "okta", "github", "google_workspace", "gcp_audit", "slack", "duo", "cloud"}
_AD_TECHNIQUES = ("T1558", "T1003.006", "T1087.002", "T1069.002", "T1207", "T1484")


def rule_categories(rule: "SigmaRule") -> List[str]:
    """Categories a rule belongs to: its ATT&CK tactics plus the platform (Windows, Linux, Cloud, Active Directory,
    Containers, Kubernetes). Derived from tags and logsource, so rule files need no extra metadata."""
    cats = list(rule.tactics)
    product = str((rule.logsource or {}).get("product", "")).lower()
    if product == "windows":
        cats.append("Windows")
    elif product == "linux":
        cats.append("Linux")
    elif product in _CLOUD_PRODUCTS:
        cats.append("Cloud")
    elif product == "kubernetes":
        cats.append("Kubernetes")
    text = f"{rule.title} {rule.description}".lower()
    if any(w in text for w in ("container", "docker", "podman", "kubernetes", "pod ")) and product != "kubernetes":
        cats.append("Containers")
    if product == "kubernetes":
        cats.append("Containers")
    if (any(t.upper().startswith(_AD_TECHNIQUES) for t in rule.techniques)
            or any(w in text for w in ("active directory", "kerberos", "ldap"))):
        cats.append("Active Directory")
    return list(dict.fromkeys(cats)) or ["Uncategorised"]


@dataclass
class LoadIssue:
    path: str
    rule: Optional[str]
    kind: str          # "error" (malformed) | "unsupported" | "warning"
    message: str

    def __str__(self) -> str:
        who = f" [{self.rule}]" if self.rule else ""
        return f"{self.kind.upper()}: {self.path}{who}: {self.message}"


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    return [str(v) for v in (value if isinstance(value, list) else [value])]


def parse_rule(doc: Dict[str, Any], source_file: str = "<memory>") -> SigmaRule:
    if not isinstance(doc, dict):
        raise SigmaError("rule must be a mapping")
    if "correlation" in doc:
        raise UnsupportedRule("correlation rules are not supported")
    title = str(doc.get("title") or "").strip()
    if not title:
        raise SigmaError("missing 'title'")
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaError("missing 'detection' / 'condition'")
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVEL_TO_SEVERITY:
        raise SigmaError(f"invalid level '{level}' (use {', '.join(LEVEL_TO_SEVERITY)})")
    if "timeframe" in detection:
        raise UnsupportedRule("'timeframe' (aggregation) is not supported")

    selections = {str(name): _compile_selection(body) for name, body in detection.items()
                  if name not in ("condition", "timeframe")}
    if not selections:
        raise SigmaError("detection has no selections")
    conditions = detection["condition"]
    conditions = conditions if isinstance(conditions, list) else [conditions]
    preds = [_compile_condition(str(c), selections) for c in conditions]
    predicate: Predicate = preds[0] if len(preds) == 1 else (lambda view: any(p(view) for p in preds))

    tags = _as_list(doc.get("tags"))
    techniques, tactics = [], []
    for tag in tags:
        low = tag.lower()
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", low)
        if m:
            techniques.append(m.group(1).upper())
        elif low.startswith("attack.") and low[7:] in TACTICS:
            tactics.append(TACTICS[low[7:]])
    return SigmaRule(title=title, rule_id=str(doc.get("id") or ""), level=level,
                     status=str(doc.get("status") or "experimental").lower(),
                     description=str(doc.get("description") or "").strip(), tags=tags, techniques=techniques,
                     tactics=tactics, references=_as_list(doc.get("references")),
                     falsepositives=_as_list(doc.get("falsepositives")),
                     logsource=doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {},
                     source_file=source_file, predicate=predicate)


def bundled_rules_dir() -> Path:
    return Path(__file__).parent / "rules" / "sigma"


def _rule_files(path: Path) -> List[Path]:
    if path.is_dir():
        return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml"))
    return [path]


def load_rules(paths: Iterable[Any]) -> Tuple[List[SigmaRule], List[LoadIssue]]:
    """Load every rule under `paths`. Problems are returned as issues - one bad rule never stops the rest."""
    if yaml is None:
        raise RuntimeError("PyYAML is required for Sigma support")
    rules: List[SigmaRule] = []
    issues: List[LoadIssue] = []
    seen_ids: Dict[str, str] = {}
    for raw in paths:
        root = Path(raw).expanduser()
        if not root.exists():
            issues.append(LoadIssue(str(root), None, "error", "path does not exist"))
            continue
        for f in _rule_files(root):
            try:
                if f.stat().st_size > 1_000_000:
                    issues.append(LoadIssue(str(f), None, "error", "rule file larger than 1 MB"))
                    continue
                docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8-sig")))
            except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
                issues.append(LoadIssue(str(f), None, "error", f"cannot read YAML: {str(exc).splitlines()[0]}"))
                continue
            for doc in docs:
                if doc is None:
                    continue
                title = doc.get("title") if isinstance(doc, dict) else None
                try:
                    rule = parse_rule(doc, str(f))
                except UnsupportedRule as exc:
                    issues.append(LoadIssue(str(f), title, "unsupported", str(exc)))
                    continue
                except SigmaError as exc:
                    issues.append(LoadIssue(str(f), title, "error", str(exc)))
                    continue
                if rule.rule_id and rule.rule_id in seen_ids:
                    issues.append(LoadIssue(str(f), rule.title, "warning",
                                            f"duplicate rule id {rule.rule_id} (also in {seen_ids[rule.rule_id]}); skipped"))
                    continue
                if rule.rule_id:
                    seen_ids[rule.rule_id] = str(f)
                if rule.status == "deprecated":
                    issues.append(LoadIssue(str(f), rule.title, "warning", "status is 'deprecated'; skipped"))
                    continue
                rules.append(rule)
    return rules, issues


# ─── evaluation ──────────────────────────────────────────────────────────────

def _slug(title: str) -> str:
    return "SIGMA_" + re.sub(r"[^A-Z0-9]+", "_", title.upper()).strip("_")[:48]


def _mitre_block(rule: SigmaRule) -> Dict[str, str]:
    if rule.techniques:
        tid = rule.techniques[0]
        reg = TECHNIQUE_REGISTRY.get(tid, {})
        return {"id": tid, "name": reg.get("name", tid),
                "tactic": reg.get("tactic") or (rule.tactics[0] if rule.tactics else "Unknown"),
                "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"}
    return {"id": "Unknown", "name": "Unmapped (no ATT&CK tag on rule)",
            "tactic": rule.tactics[0] if rule.tactics else "Unknown", "url": ""}


def _entity(view: Dict[str, Any], kind: str) -> Optional[str]:
    """Best-effort source IP / host / user for an event, including raw Sigma-style field names."""
    names = {"ip": ("source_ip", "ipaddress"), "host": ("hostname", "computer"), "user": ("username", "user")}[kind]
    for n in names:
        v = _lookup(view, n)
        if v not in (None, ""):
            return str(v)
    return None


def run_sigma(events: List[Any], rules: List[SigmaRule], max_evidence: int = 25,
              identity_dir: Optional[str] = None,
              identity_limits: Optional[Dict[str, int]] = None) -> List[Dict[str, Any]]:
    """Evaluate rules against events; one alert per (rule, source IP / host / user).

    Single pass: each event's view is built once and discarded, so memory stays flat regardless of log size.
    """
    if not rules or not events:
        return []
    # per rule: entity key -> {"n": matches, "idx": first max_evidence event indexes, "ent": (ip, user, host)}
    groups: List[Dict[str, Dict[str, Any]]] = [dict() for _ in rules]
    broken = set()
    limits = identity_limits or {}
    store = None
    if identity_dir and inv.is_enrichment_enabled():
        try:
            store = IdentityStore(
                Path(identity_dir),
                max_rows=int(limits.get("max_identity_rows", 1_000_000)),
                max_mb=int(limits.get("max_identity_spool_mb", 256)),
                batch_size=int(limits.get("identity_batch_size", 5000)),
                debug=bool(limits.get("debug_identity_lifecycle", False)),
                component="sigma",
            )
        except Exception:
            store = None  # identity enrichment is best-effort; detection must continue
    # rules whose logsource.category restricts them are only tried on events of a matching category (computed once per category)
    candidates: Dict[Any, List[int]] = {}

    def _cands(cat) -> List[int]:
        got = candidates.get(cat)
        if got is None:
            got = candidates[cat] = [ri for ri, r in enumerate(rules)
                                     if cat in (None, "", "other") or not _LOGSOURCE_CATEGORIES.get(str((r.logsource or {}).get("category", "")).lower())
                                     or cat in _LOGSOURCE_CATEGORIES[str((r.logsource or {}).get("category", "")).lower()]]
        return got

    for idx, ev in enumerate(events):
        view = build_view(ev)
        for ri in _cands(view.get("event_category")):
            rule = rules[ri]
            if ri in broken:
                continue
            try:
                hit = rule.predicate(view)
            except Exception:  # a rule must never take the analysis down
                log.exception("sigma rule %r failed on event %d", rule.title, idx)
                broken.add(ri)
                continue
            if not hit:
                continue
            ip, user, host = _entity(view, "ip"), _entity(view, "user"), _entity(view, "host")
            key = ip or host or user or "-"
            g = groups[ri].get(key)
            if g is None:
                g = groups[ri][key] = {"n": 0, "idx": [], "ent": (ip, user, host), "id": f"{ri}:{key}"}
            g["n"] += 1
            if store is not None:
                canonical = inv.event_identity_string(events[idx])
                if canonical is None:
                    g["identity_incomplete"] = "unstable_event_identity"
                else:
                    try:
                        if not store.add(g["id"], canonical):
                            g["identity_incomplete"] = "identity_row_limit_reached"
                    except Exception as exc:
                        g["identity_incomplete"] = f"identity_store_failed:{type(exc).__name__}"
            if len(g["idx"]) < max_evidence:
                g["idx"].append(idx)

    alerts: List[Dict[str, Any]] = []
    for ri, rule in enumerate(rules):
        for g in groups[ri].values():
            n = g["n"]
            ip, user, host = g["ent"]
            confidence = min(LEVEL_CONFIDENCE[rule.level] + min(n - 1, 5) * 2, 90)
            fp = ("Known false positives: " + "; ".join(rule.falsepositives) + ". ") if rule.falsepositives else ""
            alerts.append(_make_alert(
                alert_type=_slug(rule.title), name=rule.title, severity=rule.severity, confidence=confidence,
                description=(rule.description or rule.title) + f" ({n} matching event(s).)",
                rationale=f"Matched Sigma rule '{rule.title}'"
                          + (f" ({rule.rule_id})" if rule.rule_id else "") + f" at level {rule.level}.",
                recommendation=fp + "Review the matched events and confirm against the original telemetry.",
                mitre_attack=_mitre_block(rule), evidence_events=[events[i] for i in g["idx"]],
                source_ip=ip, username=user, hostname=host,
                sigma={"rule_id": rule.rule_id, "level": rule.level, "status": rule.status,
                       "tags": rule.tags, "references": rule.references, "rule_file": Path(rule.source_file).name,
                       "matched_events": n, "additional_techniques": rule.techniques[1:]},
            ))
            if store is not None:
                alert = alerts[-1]
                try:
                    sig = store.signature(g["id"])
                    if g.get("identity_incomplete") or sig["unique_count"] == 0:
                        inv.attach_derived_incomplete_identity(
                            alert, g.get("identity_incomplete") or "unstable_event_identity")
                    else:
                        alert.update({
                            "evidence_signature": sig["signature"],
                            "evidence_canonical_key": None,  # canonical verification unavailable for streaming Sigma
                            "signature_method": sig["signature_method"],
                            "identity_version": sig["identity_version"],
                            "evidence_identity_complete": True,
                            "evidence_identity_reason": "",
                            "evidence_identity_count": sig["unique_count"],
                            "evidence_ref_count": sig["total_count"],
                            "evidence_preview_count": len(alert.get("evidence") or []),
                            "underlying_evidence_count": sig["total_count"],
                            "multiplicity_complete": True,
                            "evidence_multiplicity": sig["multiplicity"],
                            "evidence_integrity_digests": [],
                            "evidence_context_timestamps": [],
                        })
                except Exception as exc:
                    inv.attach_derived_incomplete_identity(
                        alert, f"identity_store_failed:{type(exc).__name__}")
    if store is not None:
        store.close()
    return alerts
