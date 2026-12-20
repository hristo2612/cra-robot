"""Evidence collection: find files, copy them under ``evidence/``, hash the copies.

Every fact the technical file states is read from the copy it links to, so a
number and its link always agree. Repository scans are bounded (fixed folders,
depth limits, caps) so a large tree such as Zephyr stays fast.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .doc import Link

MARKER = ".cra-robot-techfile"

# Bundle kinds, discovered by suffix. Order matters: the longer suffix
# `.vex.cdx.json` must be tried before `.cdx.json`.
BUNDLE_KINDS: list[tuple[str, str, str]] = [
    ("vex_cdx", ".vex.cdx.json", "CycloneDX VEX"),
    ("sbom_cdx", ".cdx.json", "CycloneDX SBOM"),
    ("spdx", ".spdx.json", "SPDX SBOM"),
    ("sbom_report", ".sbom-report.json", "SBOM build report"),
    ("openvex", ".openvex.json", "OpenVEX"),
    ("osv", ".osv.json", "osv-scanner result"),
    ("osv_source", ".osv-source.json", "OSV lookup by source package"),
    ("vex_report", ".vex-report.json", "VEX build report"),
    ("sros2", ".sros2-findings.json", "SROS2 audit findings"),
]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Item:
    rel: str  # path relative to the techfile folder, e.g. evidence/bundle/x.cdx.json
    origin: str  # plain description of where it came from (no absolute paths)
    sha256: str
    size: int
    path: Path  # the copy on disk

    def link(self, label: str | None = None) -> Link:
        return Link(label or self.rel.split("/", 1)[-1], self.rel, self.sha256)

    def text(self, limit: int = 4 << 20) -> str:
        with open(self.path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")

    def json(self):
        """Parsed JSON, or None when the file is not valid JSON."""
        try:
            return json.loads(self.path.read_bytes())
        except (ValueError, OSError):
            return None


@dataclass
class Store:
    outdir: Path
    items: dict[str, Item] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def root(self) -> Path:
        return self.outdir / "evidence"

    def reset(self) -> None:
        """Remove a previous run's evidence folder, but only one this tool wrote."""
        if self.root.exists():
            if not (self.root / MARKER).is_file():
                raise RuntimeError(f"{self.root} exists and was not written by cra-robot techfile; refusing to replace it")
            shutil.rmtree(self.root)
        self.root.mkdir(parents=True)
        (self.root / MARKER).write_text("Evidence copied by cra-robot techfile. Safe to delete with the technical file.\n")

    def add(self, src: Path, dest: str, origin: str) -> Item | None:
        """Copy ``src`` to ``evidence/<dest>`` and hash the copy. None when unreadable."""
        key = dest
        if key in self.items:
            return self.items[key]
        target = self.root / dest
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copyfile(src, target)
        except OSError as e:
            self.notes.append(f"could not copy {origin}: {e.strerror or e}")
            return None
        it = Item(f"evidence/{dest}", origin, sha256_file(target), target.stat().st_size, target)
        self.items[key] = it
        return it

    def write_sums(self) -> Item:
        lines = [f"{it.sha256}  {it.rel.removeprefix('evidence/')}" for it in sorted(self.items.values(), key=lambda i: i.rel)]
        p = self.root / "SHA256SUMS"
        p.write_text("\n".join(lines) + "\n")
        return Item("evidence/SHA256SUMS", "digest list of every copied file (sha256sum format)", sha256_file(p), p.stat().st_size, p)


# ------------------------------------------------------------------ bundle

def classify(name: str) -> str | None:
    for kind, suffix, _ in BUNDLE_KINDS:
        if name.endswith(suffix):
            return kind
    return None


def discover_bundle(bundle: Path, hint_names: list[str]) -> tuple[str | None, dict[str, Path], list[str]]:
    """Find bundle files by suffix (top level only).

    Returns (base name, {kind: path}, notes). The base name comes from the
    CycloneDX SBOM file name; when several candidates exist for a kind, the one
    named after the base (or a hint) wins and the others are noted.
    """
    notes: list[str] = []
    found: dict[str, list[Path]] = {}
    if bundle.is_dir():
        for p in sorted(bundle.iterdir()):
            if p.is_file() and not p.name.startswith("."):
                k = classify(p.name)
                if k:
                    found.setdefault(k, []).append(p)
    suffix = {k: s for k, s, _ in BUNDLE_KINDS}

    def pick(kind: str, names: list[str]) -> Path | None:
        cands = found.get(kind) or []
        if not cands:
            return None
        chosen = next((c for n in names for c in cands if c.name == f"{n}{suffix[kind]}"), cands[0])
        for c in cands:
            if c is not chosen:
                notes.append(f"bundle has more than one {kind} file; used {chosen.name}, ignored {c.name}")
        return chosen

    base = None
    sbom = pick("sbom_cdx", hint_names)
    if sbom:
        base = sbom.name.removesuffix(".cdx.json")
    names = ([base] if base else []) + hint_names
    out = {}
    for kind, _, _ in BUNDLE_KINDS:
        p = sbom if kind == "sbom_cdx" else pick(kind, names)
        if p:
            out[kind] = p
    return base, out, notes


# -------------------------------------------------------------------- repo

SKIP_DIRS = {".git", "node_modules", "build", "install", "log", ".venv", "venv", "__pycache__", "third_party", "external"}


def walk(repo: Path, max_depth: int, cap: int, match) -> list[Path]:
    """Files under repo whose relative path satisfies match(rel: str, name: str)."""
    out: list[Path] = []
    base_depth = len(repo.parts)
    for dirpath, dirnames, filenames in os.walk(repo):
        depth = len(Path(dirpath).parts) - base_depth
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (d.startswith(".") and d not in (".github", ".devcontainer"))) if depth < max_depth else []
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(repo).as_posix()
            if p.is_file() and not p.is_symlink() and match(rel, fn):
                out.append(p)
                if len(out) >= cap:
                    return out
    return out


def top_files(repo: Path, pattern: str) -> list[Path]:
    rx = re.compile(pattern, re.I)
    return [p for p in sorted(repo.iterdir()) if p.is_file() and rx.match(p.name)] if repo.is_dir() else []


def find_policy(repo: Path) -> list[Path]:
    rx = re.compile(r"^security([_-][a-z]+)?\.(md|rst|txt|adoc)$", re.I)
    out = []
    for d in ("", ".github", "docs", "doc"):
        base = repo / d if d else repo
        if base.is_dir():
            out += [p for p in sorted(base.iterdir()) if p.is_file() and rx.match(p.name)]
    return out


def find_security_docs(repo: Path, cap: int = 20) -> list[Path]:
    out = []
    for d in ("doc/security", "docs/security", "docs/en/security"):
        base = repo / d
        if base.is_dir():
            out += [p for p in sorted(base.iterdir()) if p.is_file() and p.suffix.lower() in (".md", ".rst", ".txt", ".adoc")]
    return out[:cap]


CI_GLOBS = [".github/workflows/*.yml", ".github/workflows/*.yaml", ".gitlab-ci.yml", ".circleci/config.yml",
            "azure-pipelines.yml", ".travis.yml", "Jenkinsfile", "bitbucket-pipelines.yml"]
DEP_UPDATE_GLOBS = [".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json",
                    ".renovaterc", ".renovaterc.json"]


def find_globs(repo: Path, globs: list[str]) -> list[Path]:
    seen, out = set(), []
    for g in globs:
        for p in sorted(repo.glob(g)):
            if p.is_file() and p not in seen:
                seen.add(p)
                out.append(p)
    return out


def find_dockerfiles(repo: Path, cap: int = 25) -> list[Path]:
    rx = re.compile(r"^(dockerfile([._-].*)?|.*\.dockerfile|(docker-)?compose([._-].*)?\.ya?ml|containerfile)$", re.I)
    return walk(repo, 3, cap, lambda rel, fn: bool(rx.match(fn)))


def find_build_files(repo: Path, cap: int = 400) -> list[Path]:
    return walk(repo, 3, cap, lambda rel, fn: fn == "CMakeLists.txt" or fn.endswith(".cmake"))


# ---------------------------------------------------------------- scanners

# Security checks in CI. A term counts only on a non-comment line, and only
# when the file is named for the tool, a `uses:` line references it, a `run:`
# line calls it, or it is a sanitizer build type. Mentions in prose, path
# filters or comments (for example "# zizmor: ignore") do not count.
CI_TOOLS = ["codeql", "scorecard", "semgrep", "clang-tidy", "cppcheck", "coverity", "fuzz", "sanitizer", "osv-scanner",
            "trivy", "bandit", "zizmor", "gitleaks", "snyk", "fanalyzer", "dependency-review"]
_TOOL_RX = re.compile("|".join(re.escape(t) for t in CI_TOOLS), re.I)
_SAN_RX = re.compile(r"(Address|Thread|Memory|UndefinedBehavior|Leak)Sanitizer|-fsanitize=", re.I)


def _strip_comment(line: str) -> str:
    if line.lstrip().startswith("#"):
        return ""
    return re.split(r"\s#\s", line, maxsplit=1)[0]


def ci_security_hits(text: str, filename: str) -> list[tuple[int, str]]:
    """[(line number, tool term)] for security checks a CI file runs."""
    hits: list[tuple[int, str]] = []
    named = _TOOL_RX.search(Path(filename).stem)
    for n, raw in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw)
        if not line.strip() or re.match(r"^\s*-\s*['\"]?!", line):
            continue
        m = _SAN_RX.search(line)
        if m:
            hits.append((n, m.group(0)))
            continue
        m = _TOOL_RX.search(line)
        if not m:
            continue
        if named or re.search(r"\buses:", line) or re.search(r"\brun:", line) or re.match(r"^\s*(make\s+\S*)?" + re.escape(m.group(0)), line.strip(), re.I):
            hits.append((n, m.group(0).lower()))
    # one hit per term, first line
    seen, out = set(), []
    for n, t in hits:
        k = t.lower()
        if k not in seen:
            seen.add(k)
            out.append((n, t))
    return out


EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
REPORT_RX = re.compile(r"security/advisories|report a vulnerability|private vulnerability report|security tab|security advisor(?:y|ies)|/security/policy|reporting\.html", re.I)
# Publishing fixed-vulnerability information: a publish verb near an
# advisory/CVE/bulletin word, either order. "We receive reports through
# Security Advisories" alone is about intake, not disclosure, and does not count.
# An embargo, or an issue "made public", describes a timed public disclosure.
_PUB = r"(?:publish|disclos|announc|post)\w*"
_ADV = r"(?:advisor(?:y|ies)|CVEs?|bulletins?|release notes)"
DISCLOSE_RX = re.compile(rf"{_PUB}[^.\n]{{0,80}}\b{_ADV}|\b{_ADV}[^.\n]{{0,80}}{_PUB}|\bembargo\w*|\bmade public\b", re.I)
BAD_EMAIL = ("noreply", "no-reply", "git@github.com", "example.com", "example.org")


def first_line(text: str, rx: re.Pattern, skip=lambda m: False) -> tuple[int, str] | None:
    for n, line in enumerate(text.splitlines(), start=1):
        for m in rx.finditer(line):
            if not skip(m):
                return n, m.group(0)
    return None


def contact_in(text: str) -> tuple[int, str, str] | None:
    """(line, kind, value): an email address, else a reporting channel."""
    e = first_line(text, EMAIL_RX, lambda m: any(b in m.group(0).lower() for b in BAD_EMAIL))
    if e:
        return e[0], "email address", e[1]
    r = first_line(text, REPORT_RX)
    if r:
        return r[0], "reporting channel", r[1]
    return None


# Exploit mitigations a shipped build can carry. Sanitizers (-fsanitize) are
# test instrumentation, not shipped mitigations, so they are not counted here.
HARDENING_RX = re.compile(r"-fstack-protector[\w-]*|_FORTIFY_SOURCE|-fstack-clash-protection|-fcf-protection[\w=-]*|-Wl,-z,relro|-z,relro|-z,now|-fPIE\b|-pie\b|CONFIG_STACK_CANARIES\w*|CONFIG_HW_STACK_PROTECTION")


def hardening_hits(text: str) -> list[tuple[int, str]]:
    out, seen = [], set()
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0]
        for m in HARDENING_RX.finditer(line):
            if m.group(0) not in seen:
                seen.add(m.group(0))
                out.append((n, m.group(0)))
    return out
