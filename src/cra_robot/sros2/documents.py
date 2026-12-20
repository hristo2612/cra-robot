"""Content rules for DDS Security permissions and governance documents.

Each function takes the bytes of one XML document (the ``.xml`` file, or the
document signed inside the ``.p7s``) and returns ``(code, detail)`` pairs.

Reading rules used throughout:

- XML comments and processing instructions are not content.
- Element values are compared with surrounding white space removed.
- Booleans follow ``xs:boolean``: ``true``/``1`` and ``false``/``0``.
- A document that declares an entity is not parsed (no entity expansion on
  untrusted input); DDS Security documents never declare one.
- ``topic_expression`` is the one value compared exactly as written: DDS
  matches it as a pattern, and `` * `` is not the catch-all ``*``.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from . import codes

GLOB_CHARS = "*?["
MAX_DOMAIN_ID = 232  # DDS: an id_range without <max> runs to the highest domain id
_ENCRYPTING = ("ENCRYPT", "ENCRYPT_WITH_ORIGIN_AUTHENTICATION")
_DATETIME = re.compile(
    r"^(-?)(\d{4,})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$"
)
_DATE_ONLY = re.compile(r"^\d{4}-\d\d-\d\d$")
_COMMENT = re.compile(rb"<!--.*?-->", re.S)
_NOT_MARKUP = re.compile(rb"<!--.*?-->|<!\[CDATA\[.*?\]\]>", re.S)


class DocumentError(ValueError):
    """The bytes are not a usable XML document."""


# -- small helpers -----------------------------------------------------------
def parse_xml(data: bytes) -> ET.Element:
    if b"<!ENTITY" in _NOT_MARKUP.sub(b"", data):
        raise DocumentError("document declares an entity")
    try:
        return ET.fromstring(data)
    except (ET.ParseError, LookupError, ValueError) as first:
        # A comment that contains "--" (say a commented-out "--enclave") is not
        # strict XML, yet the parsers DDS vendors use accept it. Comments are
        # not content, so drop them and try once more.
        try:
            return ET.fromstring(_COMMENT.sub(b"", data))
        except (ET.ParseError, LookupError, ValueError):
            raise DocumentError(f"not well-formed XML: {first}") from first


def _local(el: ET.Element) -> str:
    tag = el.tag
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _children(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in el if _local(c) == name]


def _text(el: ET.Element) -> str:
    return "".join(el.itertext()).strip()


def _bool(el: ET.Element) -> bool | None:
    t = _text(el).lower()
    if t in ("true", "1"):
        return True
    if t in ("false", "0"):
        return False
    return None


def parse_datetime(value: str) -> datetime | None:
    """An ``xs:dateTime`` as a UTC instant; no zone means UTC. None if unreadable.

    Years outside 1..9999 clamp to the earliest or latest instant Python has.
    """
    value = value.strip()
    if _DATE_ONLY.match(value):
        value += "T00:00:00"
    m = _DATETIME.match(value)
    if not m:
        return None
    neg, year, mon, day, hh, mm, ss, frac, zone = m.groups()
    y = int(year)
    if neg or y < 1:
        return datetime.min.replace(tzinfo=timezone.utc)
    if y > 9999:
        return datetime.max.replace(tzinfo=timezone.utc)
    h = int(hh)
    extra = timedelta(0)
    if h == 24:  # xs:dateTime allows 24:00:00 for the end of the day
        h, extra = 0, timedelta(days=1)
    if int(ss) == 60:  # a leap second is the instant just before the next minute
        ss, extra = "59", extra + timedelta(seconds=1)
    try:
        base = datetime(y, int(mon), int(day), h, int(mm), int(ss), tzinfo=timezone.utc)
    except ValueError:
        return None
    micro = timedelta(microseconds=int((frac or "0")[:6].ljust(6, "0")))
    offset = timedelta(0)
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        offset = sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    try:
        return base + extra + micro - offset
    except OverflowError:
        return datetime.max.replace(tzinfo=timezone.utc) if offset < timedelta(0) else datetime.min.replace(tzinfo=timezone.utc)


def _split_dn(dn: str) -> list[str]:
    """Split a distinguished name at unescaped ``,`` ``;`` and ``+``."""
    parts: list[str] = []
    cur: list[str] = []
    i = 0
    quoted = False
    while i < len(dn):
        c = dn[i]
        if c == "\\" and i + 1 < len(dn):
            cur.append(dn[i:i + 2])
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        if c in ",;+" and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def _unescape(value: str) -> str:
    def repl(m: re.Match[str]) -> str:
        g = m.group(1)
        return chr(int(g, 16)) if len(g) == 2 else g

    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return re.sub(r"\\([0-9A-Fa-f]{2}|.)", repl, value)


def normalize_dn(dn: str) -> tuple[tuple[str, str], ...] | None:
    """A distinguished name as a sorted tuple of (TYPE, value) pairs.

    Spaces around ``=`` and ``,`` are dropped, attribute types compare without
    case, values compare exactly, and the order of the parts does not matter
    (certificate tools print them in either direction).
    """
    pairs: list[tuple[str, str]] = []
    for part in _split_dn(dn.strip()):
        if not part.strip():
            continue
        key, eq, val = part.partition("=")
        if not eq:
            return None
        pairs.append((key.strip().upper(), _unescape(val.strip())))
    return tuple(sorted(pairs)) if pairs else None


def same_subject(a: str, b: str) -> bool:
    na, nb = normalize_dn(a), normalize_dn(b)
    return na is not None and na == nb


# -- permissions ---------------------------------------------------------------
def permissions_hits(data: bytes, cert_subject: str, now: datetime) -> list[tuple[str, str]]:
    """PERM-* and GRANT-* for the grants whose subject is ``cert_subject``.

    DDS Security binds a permissions grant to the identity certificate's
    subject, so grants for any other subject are never read.
    """
    root = parse_xml(data)
    hits: list[tuple[str, str]] = []
    for grant in (el for el in root.iter() if _local(el) == "grant"):
        subjects = _children(grant, "subject_name")
        if not subjects or not same_subject(_text(subjects[0]), cert_subject):
            continue
        name = grant.get("name") or _text(subjects[0])
        wild: list[str] = []  # "publish topic rt/*", in document order, once each
        for rule in _children(grant, "allow_rule"):
            for action in ("publish", "subscribe", "relay"):
                for criterion in _children(rule, action):
                    for el in criterion.iter():
                        kind = _local(el)
                        if kind in ("topic", "partition"):
                            expr = _text(el)
                            if any(ch in expr for ch in GLOB_CHARS) and f"{action} {kind} {expr}" not in wild:
                                wild.append(f"{action} {kind} {expr}")
        if wild:
            shown = "; ".join(wild[:4]) + (f"; and {len(wild) - 4} more" if len(wild) > 4 else "")
            hits.append((codes.PERM_WILDCARD, f'grant "{name}": allow_rule with wildcard {shown}'))
        for default in _children(grant, "default"):
            if _text(default) == "ALLOW":
                hits.append((codes.PERM_DEFAULT_ALLOW, f'grant "{name}": <default>ALLOW</default>'))
        for validity in _children(grant, "validity"):
            for not_after in _children(validity, "not_after"):
                raw = _text(not_after)
                when = parse_datetime(raw)
                if when is not None and when < now:
                    hits.append((codes.GRANT_EXPIRED, f'grant "{name}": not_after {raw} is before {_iso(now)}'))
    return hits


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# -- governance ----------------------------------------------------------------
def _domain_intervals(rule: ET.Element) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for domains in _children(rule, "domains"):
        for el in domains:
            kind = _local(el)
            try:
                if kind == "id":
                    n = int(_text(el))
                    out.append((n, n))
                elif kind == "id_range":
                    mins, maxs = _children(el, "min"), _children(el, "max")
                    lo = int(_text(mins[0])) if mins else 0
                    hi = int(_text(maxs[0])) if maxs else MAX_DOMAIN_ID
                    if lo <= hi:
                        out.append((lo, hi))
            except ValueError:
                continue
    return out


def _covered(lo: int, hi: int, earlier: list[tuple[int, int]]) -> bool:
    """True when every id in lo..hi lies in the union of ``earlier``."""
    cur = lo
    for a, b in sorted(earlier):
        if a > cur:
            break
        if b >= cur:
            cur = b + 1
            if cur > hi:
                return True
    return cur > hi


def _domains_label(intervals: list[tuple[int, int]]) -> str:
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in intervals) or "?"


def governance_hits(data: bytes) -> list[tuple[str, str]]:
    """GOV-* on the effective rules only (DDS Security 1.1, 9.4.1.2: first match).

    A ``domain_rule`` whose domain ids are all covered by earlier rules can
    never be selected, and neither can a ``topic_rule`` that follows a rule
    with ``topic_expression`` ``*`` or the same expression in the same domain
    rule. Such shadowed rules are skipped. A domain rule that names no domain
    id at all is malformed and is read as effective (the careful choice).
    """
    root = parse_xml(data)
    hits: list[tuple[str, str]] = []
    seen: list[tuple[int, int]] = []
    for n, rule in enumerate((el for el in root.iter() if _local(el) == "domain_rule"), 1):
        intervals = _domain_intervals(rule)
        effective = not intervals or not all(_covered(lo, hi, seen) for lo, hi in intervals)
        seen.extend(intervals)
        if not effective:
            continue
        where = f"domain_rule {n} (domains {_domains_label(intervals)})"
        for el in _children(rule, "allow_unauthenticated_participants"):
            if _bool(el) is True:
                hits.append((codes.GOV_NO_AUTH, f"{where}: allow_unauthenticated_participants is true"))
        for el in _children(rule, "enable_join_access_control"):
            if _bool(el) is False:
                hits.append((codes.GOV_NO_AUTH, f"{where}: enable_join_access_control is false"))
        for kind in ("discovery_protection_kind", "liveliness_protection_kind", "rtps_protection_kind"):
            for el in _children(rule, kind):
                if _text(el).upper() == "NONE":
                    hits.append((codes.GOV_NO_ENCRYPT, f"{where}: {kind} is NONE"))
        expressions: set[str] = set()
        for rules in _children(rule, "topic_access_rules"):
            for topic_rule in _children(rules, "topic_rule"):
                exprs = _children(topic_rule, "topic_expression")
                expr = "".join(exprs[0].itertext()) if exprs else ""
                if "*" in expressions or expr in expressions:
                    continue  # shadowed: an earlier rule always matches first
                expressions.add(expr)
                twhere = f'{where}, topic_rule "{expr}"'
                for kind in ("metadata_protection_kind", "data_protection_kind"):
                    for el in _children(topic_rule, kind):
                        if _text(el) not in _ENCRYPTING:
                            hits.append((codes.GOV_NO_ENCRYPT, f"{twhere}: {kind} is {_text(el) or 'empty'}"))
                for flag in ("enable_discovery_protection", "enable_liveliness_protection"):
                    for el in _children(topic_rule, flag):
                        if _bool(el) is False:
                            hits.append((codes.GOV_NO_ENCRYPT, f"{twhere}: {flag} is false"))
                for flag in ("enable_read_access_control", "enable_write_access_control"):
                    for el in _children(topic_rule, flag):
                        if _bool(el) is False:
                            hits.append((codes.GOV_NO_ACCESS_CONTROL, f"{twhere}: {flag} is false"))
    return hits
