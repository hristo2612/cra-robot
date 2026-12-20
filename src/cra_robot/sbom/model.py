"""Component model shared by the collectors, the resolvers and the writers.

A Component only carries what some piece of evidence says. Every collector
adds an Evidence entry (file, line, what it showed); the writers turn those
into CycloneDX properties and SPDX comments so a reader can check each claim.
Unknown stays unknown: no field is filled with a guess.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

RANGE_CHARS = re.compile(r"[<>=~^*,|\s]|^\s*$")


@dataclass
class Evidence:
    path: str            # repo-relative path, or a URL for registry data
    line: int | None = None
    note: str = ""
    source: str = ""     # collector or resolver name

    def as_text(self) -> str:
        loc = f"{self.path}:{self.line}" if self.line else self.path
        return f"{self.source}: {loc}" + (f" ({self.note})" if self.note else "")


@dataclass
class Component:
    name: str
    version: str | None = None
    purl: str | None = None
    ctype: str = "library"                 # CycloneDX component type
    group: str | None = None
    description: str | None = None
    supplier_name: str | None = None
    supplier_url: str | None = None
    license_declared: str | None = None    # SPDX expression, when one is known
    license_declared_text: str | None = None  # free text when not SPDX-mappable
    license_concluded: str | None = None
    license_source: str | None = None
    hashes: dict[str, str] = field(default_factory=dict)   # distribution artifact: alg -> hex
    filename: str | None = None
    download_url: str | None = None
    vcs_url: str | None = None
    website: str | None = None
    executable: str | None = None          # "executable" | "non-executable"
    archive: str | None = None             # "archive" | "no archive"
    structured: str | None = None          # "structured" | "unstructured"
    scope: str | None = None               # required | optional | excluded
    contexts: set[str] = field(default_factory=set)        # runtime, build, test, ci, docs, tooling
    evidence: list[Evidence] = field(default_factory=list)
    properties: dict[str, str] = field(default_factory=dict)
    depends_on: set[str] = field(default_factory=set)      # bom-refs
    sources: set[str] = field(default_factory=set)
    bom_ref: str | None = None
    version_constraint: str | None = None

    def key(self) -> str:
        """Merge key: purl without qualifiers/subpath, plus version."""
        if self.purl:
            k = purl_key(self.purl) or self.purl
            sub = self.purl.split("#", 1)[1] if "#" in self.purl else ""
            return f"{k}#{sub}@{self.version or ''}"
        return f"name:{self.name}@{self.version or ''}"

    def ref(self) -> str:
        if self.bom_ref:
            return self.bom_ref
        self.bom_ref = self.purl or f"cra-robot:{self.name}@{self.version or 'unversioned'}"
        return self.bom_ref


_PURL_RE = re.compile(r"^pkg:(?P<type>[A-Za-z][A-Za-z0-9.+-]*)/(?P<rest>.+)$")


def purl_key(purl: str) -> str | None:
    """Same reduction as the recall rule: type/namespace/name, version dropped, lower-cased."""
    m = _PURL_RE.match(purl.strip()) if isinstance(purl, str) else None
    if not m:
        return None
    ptype = m.group("type").lower()
    rest = m.group("rest").split("#", 1)[0].split("?", 1)[0]
    head, sep, tail = rest.rpartition("/")
    if "@" in tail:
        tail = tail.rsplit("@", 1)[0]
    rest = f"{head}{sep}{tail}" if sep else tail
    parts = [unquote(p) for p in rest.strip("/").split("/") if p]
    if not parts:
        return None
    name = parts[-1].lower()
    if ptype == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    ns = "/".join(p.lower() for p in parts[:-1])
    return f"{ptype}/{ns}/{name}" if ns else f"{ptype}/{name}"


def pq(s: str) -> str:
    """Percent-encode one purl segment."""
    return quote(s, safe="")


def make_purl(ptype: str, name: str, namespace: str | None = None, version: str | None = None,
              qualifiers: dict[str, str] | None = None, subpath: str | None = None) -> str:
    out = f"pkg:{ptype}/"
    if namespace:
        out += "/".join(pq(p) for p in namespace.split("/") if p) + "/"
    out += pq(name)
    if version:
        out += "@" + quote(version, safe="+~")
    if qualifiers:
        q = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in sorted(qualifiers.items()) if v)
        if q:
            out += "?" + q
    if subpath:
        out += "#" + "/".join(pq(p) for p in subpath.split("/") if p)
    return out


def pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_exact_version(v: str | None) -> bool:
    return bool(v) and not RANGE_CHARS.search(v)


def git_host_purl(url: str, version: str | None = None, subpath: str | None = None) -> str | None:
    """https://github.com/Owner/Repo(.git) -> pkg:github/Owner/Repo@version (also gitlab, bitbucket)."""
    m = re.match(r"^(?:git\+)?(?:https?://|ssh://git@|git@)(github\.com|gitlab\.com|bitbucket\.org)[/:](.+?)(?:\.git)?/*$", url.strip())
    if not m:
        return None
    host, path = m.group(1), m.group(2)
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        return None
    ptype = {"github.com": "github", "gitlab.com": "gitlab", "bitbucket.org": "bitbucket"}[host]
    return make_purl(ptype, parts[-1], "/".join(parts[:-1]), version, subpath=subpath)


def git_owner_url(url: str) -> str | None:
    m = re.match(r"^(?:git\+)?(?:https?://|ssh://git@|git@)([^/:]+)[/:](.+?)(?:\.git)?/*$", url.strip())
    if not m:
        return None
    parts = [p for p in m.group(2).split("/") if p]
    if len(parts) < 2:
        return None
    return f"https://{m.group(1)}/" + "/".join(parts[:-1])


def https_repo_url(url: str) -> str | None:
    m = re.match(r"^(?:git\+)?(?:https?://|ssh://git@|git@)([^/:]+)[/:](.+?)(?:\.git)?/*$", url.strip())
    if not m:
        return None
    return f"https://{m.group(1)}/{m.group(2)}"


class Inventory:
    """Components merged by key, plus the dependency edges between them."""

    def __init__(self) -> None:
        self.items: dict[str, Component] = {}
        self.root: Component | None = None

    def add(self, c: Component) -> Component:
        k = c.key()
        cur = self.items.get(k)
        if cur is None:
            self.items[k] = c
            return c
        merge_into(cur, c)
        return cur

    def all(self) -> list[Component]:
        return list(self.items.values())

    def find_key(self, key_prefix: str) -> list[Component]:
        return [c for c in self.items.values() if c.purl and purl_key(c.purl) == key_prefix]


def merge_into(a: Component, b: Component) -> None:
    """Fill a's empty fields from b; never overwrite a known value."""
    for f in ("description", "supplier_name", "supplier_url", "license_declared", "license_declared_text",
              "license_concluded", "license_source", "filename", "download_url", "vcs_url", "website",
              "executable", "archive", "structured", "scope", "version_constraint", "group"):
        if getattr(a, f) in (None, "") and getattr(b, f) not in (None, ""):
            setattr(a, f, getattr(b, f))
    if a.ctype == "library" and b.ctype != "library":
        a.ctype = b.ctype
    for alg, v in b.hashes.items():
        a.hashes.setdefault(alg, v)
    a.contexts |= b.contexts
    seen = {(e.path, e.line, e.source) for e in a.evidence}
    for e in b.evidence:
        if (e.path, e.line, e.source) not in seen:
            a.evidence.append(e)
            seen.add((e.path, e.line, e.source))
    for k, v in b.properties.items():
        a.properties.setdefault(k, v)
    a.depends_on |= b.depends_on
    a.sources |= b.sources
    # a required scope wins over optional/excluded when both are claimed
    order = {"required": 0, "optional": 1, "excluded": 2, None: 3}
    if order.get(b.scope, 3) < order.get(a.scope, 3):
        a.scope = b.scope
