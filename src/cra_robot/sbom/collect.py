"""Collectors: read a source tree and return Components with evidence.

Each collector reads one kind of manifest. Nothing here touches the network;
registry facts are added later by resolve.py. Paths in evidence are relative
to the scanned repository root.
"""

from __future__ import annotations

import base64
import configparser
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

from ..licenses import detect_license_text, to_spdx_expression
from .model import (Component, Evidence, git_host_purl, git_owner_url, https_repo_url, is_exact_version,
                    make_purl, pypi_name)

SKIP_DIRS = {".git", "node_modules", "build", "install", "log", ".tox", ".venv", "venv", "__pycache__", ".mypy_cache",
             "site-packages", ".pytest_cache", "_build", ".cache"}

# Path fragments that say what a manifest is for. A dependency used only by CI,
# docs, tests or developer tooling is not delivered with the product
# (BSI TR-03183-2 8.1.7 "scope of delivery"), so its CycloneDX scope is "excluded".
CONTEXT_RULES = [
    (re.compile(r"(^|/)\.github/"), "ci"),
    (re.compile(r"(^|/)\.gitlab-ci|(^|/)\.circleci/|(^|/)\.ci/"), "ci"),
    (re.compile(r"(^|/)docs?/"), "docs"),
    (re.compile(r"(^|/)(tests?|testing|test_\w+)/|(^|/)requirements-[\w-]*test"), "test"),
    (re.compile(r"(^|/)(tools?|scripts|Tools|ci)/"), "tooling"),
]


def context_of(rel: str) -> str:
    for rx, ctx in CONTEXT_RULES:
        if rx.search(rel):
            return ctx
    return "build"


def scope_for(ctx: str) -> str:
    return "excluded" if ctx in ("ci", "docs", "test", "tooling") else "required"


def walk_files(root: Path, pred) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d == ".github")
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if pred(p):
                out.append(p)
    return out


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def line_of(text: str, needle: str) -> int | None:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else None


def git(root: Path, *args: str) -> str:
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=env)
    return r.stdout.strip() if r.returncode == 0 else ""


# ---------------------------------------------------------------- root

LICENSE_FILES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "LICENCE.md", "COPYING", "COPYING.txt", "LICENSE.rst")


def license_file_of(d: Path) -> tuple[str | None, Path | None]:
    for n in LICENSE_FILES:
        p = d / n
        if p.is_file():
            return detect_license_text(p.read_text(errors="replace")), p
    return None, None


def collect_root(root: Path, name: str | None, version: str | None, supplier_name: str | None,
                 supplier_url: str | None, ctype: str) -> Component:
    remote = git(root, "remote", "get-url", "origin")
    sha = git(root, "rev-parse", "HEAD")
    repo_url = https_repo_url(remote) if remote else None
    purl = git_host_purl(remote, sha or None) if remote else None
    nm = name or (repo_url.rsplit("/", 1)[-1] if repo_url else root.name)
    c = Component(name=nm, version=version or sha or None, purl=purl, ctype=ctype, sources={"git"})
    c.vcs_url = f"{repo_url}" if repo_url else None
    c.supplier_name = supplier_name or (git_owner_url(remote).rsplit("/", 1)[-1] if remote else None)
    c.supplier_url = supplier_url or (git_owner_url(remote) if remote else None)
    lic, lp = license_file_of(root)
    if lic:
        c.license_concluded = lic
        c.license_source = f"text of {rel(root, lp)}"
        c.evidence.append(Evidence(rel(root, lp), None, f"licence text matches {lic}", "license-file"))
    if sha:
        c.evidence.append(Evidence(".git/HEAD", None, f"commit {sha}", "git"))
        c.properties["cra-robot:git-commit"] = sha
    # A source tree checked out at a commit: a structured collection of files
    # (git names every file), not itself an executable file, and a folder, not
    # an archive file (BSI TR-03183-2 8.1.4). With --hash-git-archives the
    # component is described by the git host's tar.gz instead, which is one.
    c.executable, c.archive, c.structured = "non-executable", "no archive", "structured"
    c.properties["cra-robot:artifact-form"] = "git source tree at the pinned commit"
    c.scope = "required"
    return c


# ---------------------------------------------------------------- scanners (syft, trivy)

def run_scanner(tool: str, binary: str, root: Path, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE="false", GOMAXPROCS=os.environ.get("GOMAXPROCS", "8"))
    if tool == "syft":
        cmd = [binary, "scan", f"dir:{root}", "-q", "-o", f"cyclonedx-json={out}"]
    elif tool == "trivy":
        cache = out.parent / "trivy-cache"
        cmd = [binary, "fs", "--quiet", "--cache-dir", str(cache), "--format", "cyclonedx", "--output", str(out), str(root)]
        env["TRIVY_DISABLE_VEX_NOTICE"] = "1"
    else:
        raise ValueError(tool)
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"{tool} failed ({r.returncode}): {r.stderr[-500:]}")
    return out


def import_cyclonedx(path: Path, tool: str) -> list[Component]:
    """Take name, version, purl, licences and file locations from a scanner's CycloneDX.

    Version ranges written as versions (syft does this for unpinned
    requirements) become version_constraint; guessed CPEs are not carried over.
    """
    doc = json.loads(path.read_text())
    out = []

    def walk(cs):
        for c in cs or []:
            yield c
            yield from walk(c.get("components"))

    for c in walk(doc.get("components")):
        if c.get("type") == "file" or not c.get("purl") or not str(c.get("name") or "").strip():
            continue
        purl = c["purl"]
        if purl.startswith("pkg:github/") and "/.github/" in purl:
            continue
        v = c.get("version") or None
        comp = Component(name=c["name"], purl=purl, sources={tool})
        if v and v != "UNKNOWN" and is_exact_version(v):
            comp.version = v
        elif v and v != "UNKNOWN":
            comp.version_constraint = v
            comp.purl = purl.split("@", 1)[0] if "@" in purl.rsplit("/", 1)[-1] else purl
            comp.purl = re.sub(r"@[^/?#]*(?=[?#]|$)", "", purl) if "@" in purl.rsplit("/", 1)[-1] else purl
        if comp.version is None and "@" in comp.purl.rsplit("/", 1)[-1]:
            comp.purl = re.sub(r"@[^/?#]*(?=[?#]|$)", "", comp.purl)
        comp.purl = re.sub(r"\?package-id=[^#]*", "", comp.purl)
        for lic in c.get("licenses") or []:
            expr = lic.get("expression") or (lic.get("license") or {}).get("id") or (lic.get("license") or {}).get("name")
            e = to_spdx_expression(expr)
            if e and not comp.license_declared:
                comp.license_declared, comp.license_source = e, f"{tool} (from the package manifest)"
        locs = []
        for pr in c.get("properties") or []:
            n = pr.get("name", "")
            if (n.startswith("syft:location:") and n.endswith(":path")) or n == "aquasecurity:trivy:FilePath":
                locs.append(pr["value"].lstrip("/"))
        for loc in locs or ["(scanner did not record a path)"]:
            comp.evidence.append(Evidence(loc, None, f"{c['name']} {v or ''}".strip(), tool))
            if locs:
                comp.contexts.add(context_of(loc))
        out.append(comp)
    return out


# ---------------------------------------------------------------- GitHub Actions

USES_RE = re.compile(r"""^\s*-?\s*uses:\s*['"]?([^'"\s#]+)['"]?""")


def collect_workflows(root: Path) -> list[Component]:
    out = []
    gh = root / ".github"
    if not gh.is_dir():
        return out
    files = [p for p in gh.rglob("*") if p.is_file() and p.suffix in (".yml", ".yaml")]
    for p in sorted(files):
        text = p.read_text(errors="replace")
        for i, line in enumerate(text.splitlines(), start=1):
            m = USES_RE.match(line)
            if not m:
                continue
            ref = m.group(1)
            if ref.startswith("./") or ref.startswith(".\\"):
                continue
            if ref.startswith("docker://"):
                img = ref[len("docker://"):]
                comp = docker_component(img)
                if comp:
                    comp.evidence.append(Evidence(rel(root, p), i, f"uses: {ref}", "workflows"))
                    comp.contexts.add("ci")
                    comp.scope = "excluded"
                    out.append(comp)
                continue
            if "@" not in ref:
                continue
            path, version = ref.rsplit("@", 1)
            parts = path.split("/")
            if len(parts) < 2:
                continue
            owner, repo, sub = parts[0], parts[1], "/".join(parts[2:]) or None
            purl = make_purl("github", repo, owner, version, subpath=None)
            comp = Component(name=f"{owner}/{repo}", version=version, purl=purl, sources={"workflows"})
            comp.supplier_name = owner
            comp.supplier_url = f"https://github.com/{owner}"
            comp.vcs_url = f"https://github.com/{owner}/{repo}"
            comp.download_url = None
            comp.contexts.add("ci")
            comp.scope = "excluded"
            comp.evidence.append(Evidence(rel(root, p), i, f"uses: {ref}", "workflows"))
            if sub:
                comp.properties["cra-robot:action-subpath"] = sub
            if re.fullmatch(r"[0-9a-f]{40}", version):
                comp.properties["cra-robot:pinned"] = "commit sha"
            else:
                comp.properties["cra-robot:pinned"] = "tag or branch (mutable)"
            git_source_form(comp)
            out.append(comp)
    return out


def git_source_form(c: Component) -> None:
    """BSI 8.1.2-8.1.5 classification of a component obtained as a git tree (a folder, so no archive)."""
    c.executable, c.archive, c.structured = "non-executable", "no archive", "structured"
    c.properties.setdefault("cra-robot:artifact-form", "git source tree at the referenced revision")


# ---------------------------------------------------------------- git submodules

def collect_submodules(root: Path, license_overrides: dict[str, tuple[str, str]] | None = None) -> list[Component]:
    gm = root / ".gitmodules"
    if not gm.is_file():
        return []
    text = gm.read_text(errors="replace")
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(text)
    except configparser.Error:
        return []
    gitlinks = {}
    for line in git(root, "ls-tree", "-r", "HEAD").splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[1] == "commit":
            gitlinks[parts[3]] = parts[2]
    out = []
    for sec in cp.sections():
        path = cp.get(sec, "path", fallback=None)
        url = cp.get(sec, "url", fallback=None)
        if not path or not url:
            continue
        sha = gitlinks.get(path)
        if url.startswith("../") or url.startswith("./"):
            base = https_repo_url(git(root, "remote", "get-url", "origin") or "") or ""
            url = base.rsplit("/", 1)[0] + "/" + url.split("/", 1)[1] if base else url
        purl = git_host_purl(url, sha)
        repo_url = https_repo_url(url) or url
        nm = repo_url.rstrip("/").rsplit("/", 1)[-1]
        if nm.endswith(".git"):
            nm = nm[:-4]
        comp = Component(name=nm, version=sha, purl=purl, sources={"gitmodules"})
        comp.vcs_url = repo_url
        comp.supplier_url = git_owner_url(url)
        comp.supplier_name = comp.supplier_url.rsplit("/", 1)[-1] if comp.supplier_url else None
        ctx = context_of(path + "/")
        comp.contexts.add("build" if ctx == "build" else ctx)
        comp.scope = "required" if ctx == "build" else "excluded"
        comp.evidence.append(Evidence(".gitmodules", line_of(text, f"path = {path}"), f"path {path} url {url}", "gitmodules"))
        if sha:
            comp.evidence.append(Evidence(path, None, f"gitlink commit {sha} in the tree of HEAD", "git ls-tree"))
        comp.properties["cra-robot:submodule-path"] = path
        if license_overrides and path in license_overrides:
            lic, src = license_overrides[path]
            e = to_spdx_expression(lic)
            if e:
                comp.license_concluded = e
                comp.license_source = src
                comp.evidence.append(Evidence(src.split(" ")[0], None, f"licence override {lic} for {path}", "license-overrides"))
        git_source_form(comp)
        out.append(comp)
    return out


def load_px4_license_overrides(root: Path) -> dict[str, tuple[str, str]]:
    """PX4 ships Tools/ci/license-overrides.yaml (path -> SPDX licence) for its submodules."""
    p = root / "Tools" / "ci" / "license-overrides.yaml"
    if not p.is_file():
        return {}
    try:
        data = yaml.safe_load(p.read_text()) or {}
    except yaml.YAMLError:
        return {}
    out = {}
    for path, v in (data.get("overrides") or {}).items():
        if isinstance(v, dict) and v.get("license"):
            out[path] = (str(v["license"]), f"Tools/ci/license-overrides.yaml (PX4 maintainers' conclusion)")
    return out


# ---------------------------------------------------------------- Zephyr west manifest

def collect_west(root: Path) -> list[Component]:
    p = root / "west.yml"
    if not p.is_file():
        return []
    text = p.read_text(errors="replace")
    try:
        data = (yaml.safe_load(text) or {}).get("manifest") or {}
    except yaml.YAMLError:
        return []
    remotes = {r["name"]: r.get("url-base", "") for r in data.get("remotes") or [] if isinstance(r, dict)}
    default_remote = (data.get("defaults") or {}).get("remote")
    group_filter = [g for g in data.get("group-filter") or []]
    disabled = {g[1:] for g in group_filter if isinstance(g, str) and g.startswith("-")}
    out = []
    for pr in data.get("projects") or []:
        if not isinstance(pr, dict) or "name" not in pr:
            continue
        name = pr["name"]
        url = pr.get("url") or (remotes.get(pr.get("remote") or default_remote, "").rstrip("/") + "/" + pr.get("repo-path", name))
        rev = str(pr.get("revision", "")) or None
        purl = git_host_purl(url, rev)
        comp = Component(name=name, version=rev, purl=purl, sources={"west"})
        comp.vcs_url = https_repo_url(url) or url
        comp.supplier_url = git_owner_url(url)
        comp.supplier_name = comp.supplier_url.rsplit("/", 1)[-1] if comp.supplier_url else None
        groups = set(pr.get("groups") or [])
        active = not (groups & disabled)
        comp.scope = "required" if active else "optional"
        comp.contexts.add("build")
        comp.properties["cra-robot:west-path"] = str(pr.get("path", name))
        if groups:
            comp.properties["cra-robot:west-groups"] = ",".join(sorted(groups)) + ("" if active else " (disabled by group-filter)")
        comp.evidence.append(Evidence("west.yml", line_of(text, f"- name: {name}\n"), f"project {name} revision {rev}", "west"))
        git_source_form(comp)
        out.append(comp)
    return out


# ---------------------------------------------------------------- ROS 2 package.xml

DEP_TAGS = {
    "depend": ("build", "exec"), "build_depend": ("build",), "build_export_depend": ("build",),
    "buildtool_depend": ("build",), "buildtool_export_depend": ("build",), "exec_depend": ("exec",),
    "run_depend": ("exec",), "test_depend": ("test",), "doc_depend": ("doc",),
}


def eval_condition(cond: str | None, env: dict[str, str]) -> bool:
    """REP 149 condition attribute, e.g. $ROS_VERSION == 2 (only == / != and and/or)."""
    if not cond:
        return True
    expr = cond
    for k, v in env.items():
        expr = expr.replace(f"${k}", repr(v))
    expr = re.sub(r"\$[A-Za-z_]+", "''", expr)
    if not re.fullmatch(r"[\s'\"\w.=!()-]+", expr):
        return True
    expr = re.sub(r"(?<![=!'\"])\b([A-Za-z_][\w.]*)\b(?!['\"])", lambda m: m.group(1) if m.group(1) in ("and", "or", "not") else repr(m.group(1)), expr)
    try:
        return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307  (only literals and comparisons remain)
    except Exception:
        return True


def collect_ros_packages(root: Path, ros_distro: str | None) -> tuple[list[Component], dict[str, dict[str, set[str]]]]:
    """Workspace packages (one Component each) and their raw dependency keys.

    Returns (packages, deps) where deps[package_name][key] = {kinds}.
    """
    env = {"ROS_VERSION": "2", "ROS_DISTRO": ros_distro or "", "ROS_PYTHON_VERSION": "3"}
    remote = git(root, "remote", "get-url", "origin")
    sha = git(root, "rev-parse", "HEAD") or None
    pkgs, deps = [], {}
    for px in walk_files(root, lambda p: p.name == "package.xml"):
        d = px.parent
        if any((d / ig).exists() for ig in ("COLCON_IGNORE", "AMENT_IGNORE", "CATKIN_IGNORE")):
            continue
        try:
            r = ET.parse(px).getroot()
        except ET.ParseError:
            continue
        if r.tag != "package":
            continue
        name = (r.findtext("name") or "").strip()
        if not name:
            continue
        version = (r.findtext("version") or "").strip() or None
        relp = rel(root, d)
        purl = git_host_purl(remote, sha, subpath=relp) if remote else make_purl("generic", name, None, version)
        comp = Component(name=name, version=version, purl=purl, sources={"package.xml"})
        comp.description = re.sub(r"\s+", " ", (r.findtext("description") or "")).strip()[:300] or None
        lics = [l.text.strip() for l in r.findall("license") if l.text and l.text.strip()]
        exprs = [to_spdx_expression(l) for l in lics]
        if lics and all(exprs):
            comp.license_declared = exprs[0] if len(set(exprs)) == 1 else " AND ".join(sorted(set(exprs)))
            comp.license_source = f"{rel(root, px)} <license>"
        elif lics:
            comp.license_declared_text = "; ".join(lics)
            comp.license_source = f"{rel(root, px)} <license> (not an SPDX id)"
        for u in r.findall("url"):
            if u.text and u.get("type", "website") == "website":
                comp.website = u.text.strip()
            elif u.text and u.get("type") == "repository":
                comp.vcs_url = u.text.strip()
        comp.vcs_url = comp.vcs_url or (https_repo_url(remote) if remote else None)
        comp.supplier_url = git_owner_url(remote) if remote else None
        comp.supplier_name = comp.supplier_url.rsplit("/", 1)[-1] if comp.supplier_url else None
        comp.evidence.append(Evidence(rel(root, px), None, f"ROS package {name} {version or ''} format {r.get('format', '1')}", "package.xml"))
        comp.contexts.add(context_of(relp + "/"))
        comp.scope = "required" if context_of(relp + "/") == "build" else "excluded"
        comp.properties["cra-robot:ros-package-path"] = relp
        comp.properties["cra-robot:artifact-form"] = "ROS 2 package source folder (package.xml manifest)"
        comp.executable, comp.archive, comp.structured = "non-executable", "no archive", "structured"
        btype = r.find("export/build_type")
        if btype is not None and btype.text:
            comp.properties["cra-robot:ros-build-type"] = btype.text.strip()
        deps[name] = {}
        text = px.read_text(errors="replace")
        for tag, kinds in DEP_TAGS.items():
            for el in r.findall(tag):
                key = (el.text or "").strip()
                if not key or not eval_condition(el.get("condition"), env):
                    continue
                deps[name].setdefault(key, set()).update(kinds)
        comp.properties["cra-robot:package-xml-line-count"] = str(text.count("\n") + 1)
        pkgs.append(comp)
    return pkgs, deps


# ---------------------------------------------------------------- pip requirements

REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(\(?[^;#\\]*?\)?)\s*(;[^#\\]*)?\s*(\\)?\s*(#.*)?$")


def requirement_files(root: Path) -> list[Path]:
    def pred(p: Path) -> bool:
        n = p.name.lower()
        return (n.endswith(".txt") or n.endswith(".in")) and n.startswith("requirements") or n in ("requirements.txt", "constraints.txt")
    return walk_files(root, pred)


def collect_requirements(root: Path) -> list[Component]:
    out = []
    for p in requirement_files(root):
        text = p.read_text(errors="replace")
        r = rel(root, p)
        ctx = context_of(r)
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            ln = i + 1
            full = line
            while full.rstrip().endswith("\\") and i + 1 < len(lines):
                i += 1
                full = full.rstrip()[:-1] + " " + lines[i]
            i += 1
            s = full.split(" #", 1)[0].strip()
            if not s or s.startswith("#") or s.startswith("-") or "://" in s.split(";")[0] or s.startswith("git+"):
                continue
            hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", s)
            s = re.sub(r"--hash=\S+", "", s).strip()
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;]*)(;.*)?$", s)
            if not m:
                continue
            name, spec, marker = m.group(1), (m.group(3) or "").strip().strip("()").strip(), (m.group(4) or "").strip("; ").strip()
            version = None
            pm = re.fullmatch(r"===?\s*([A-Za-z0-9.+!_-]+)", spec)
            if pm and "*" not in pm.group(1):
                version = pm.group(1)
            comp = Component(name=pypi_name(name), version=version,
                             purl=make_purl("pypi", pypi_name(name), None, version), sources={"requirements"})
            if not version and spec:
                comp.version_constraint = spec
            comp.supplier_name = "Python Package Index (distributor)"
            comp.supplier_url = f"https://pypi.org/project/{pypi_name(name)}/"
            comp.contexts.add(ctx)
            comp.scope = scope_for(ctx)
            note = f"{name}{(' ' + spec) if spec else ''}" + (f" ; {marker}" if marker else "")
            comp.evidence.append(Evidence(r, ln, note, "requirements"))
            if hashes:
                comp.properties["cra-robot:pip-hashes-sha256"] = ",".join(sorted(hashes))
            if marker:
                comp.properties["cra-robot:environment-marker"] = marker
            out.append(comp)
    return out


# ---------------------------------------------------------------- npm

def _b64_to_hex(integrity: str) -> tuple[str, str] | None:
    m = re.match(r"^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)", integrity.strip())
    if not m:
        return None
    alg = {"sha512": "SHA-512", "sha384": "SHA-384", "sha256": "SHA-256", "sha1": "SHA-1"}[m.group(1)]
    return alg, base64.b64decode(m.group(2)).hex()


def npm_component(name: str, version: str, resolved: str | None, integrity: str | None, license_: str | None,
                  lockfile: str, line: int | None, ctx: str) -> Component:
    if name.startswith("@"):
        scope, nm = name[1:].split("/", 1)
        purl = make_purl("npm", nm, "@" + scope, version)
    else:
        purl = make_purl("npm", name, None, version)
    c = Component(name=name, version=version, purl=purl, sources={"npm-lock"})
    c.supplier_name = "npm registry (distributor)"
    c.supplier_url = f"https://www.npmjs.com/package/{name}"
    if resolved and resolved.startswith("http"):
        c.download_url = resolved
        c.filename = resolved.split("?", 1)[0].rsplit("/", 1)[-1]
        c.executable, c.archive, c.structured = "non-executable", "archive", "structured"
        c.properties["cra-robot:artifact-form"] = "npm package tarball (package.json inside)"
    if integrity:
        for part in integrity.split():
            h = _b64_to_hex(part)
            if h:
                c.hashes.setdefault(h[0], h[1])
    e = to_spdx_expression(license_) if license_ else None
    if e:
        c.license_declared, c.license_source = e, f"{lockfile} license field"
    elif license_:
        c.license_declared_text = license_
    c.contexts.add(ctx)
    c.scope = scope_for(ctx)
    c.evidence.append(Evidence(lockfile, line, f"{name}@{version}", "npm-lock"))
    return c


def collect_npm(root: Path) -> list[Component]:
    out = []
    for p in walk_files(root, lambda p: p.name in ("package-lock.json", "npm-shrinkwrap.json")):
        r = rel(root, p)
        ctx = context_of(r)
        text = p.read_text(errors="replace")
        try:
            d = json.loads(text)
        except ValueError:
            continue
        pk = d.get("packages")
        if isinstance(pk, dict):
            root_entry = pk.get("") or {}
            if d.get("name") and (root_entry.get("version") or d.get("version")):
                out.append(_npm_project(d.get("name"), root_entry.get("version") or d.get("version"), r, ctx))
            for path, e in pk.items():
                if not path or "node_modules/" not in path or e.get("link"):
                    continue
                name = e.get("name") or path.rsplit("node_modules/", 1)[1]
                ver = e.get("version")
                if not ver:
                    continue
                c = npm_component(name, ver, e.get("resolved"), e.get("integrity"), e.get("license"), r,
                                  line_of(text, f'"{path}"'), ctx)
                deps = list((e.get("dependencies") or {}).keys())
                c.properties["cra-robot:npm-deps"] = ",".join(deps) if deps else ""
                if e.get("dev"):
                    c.properties["cra-robot:npm-dev"] = "true"
                out.append(c)
        elif isinstance(d.get("dependencies"), dict):  # lockfile v1
            def walk(deps):
                for name, e in deps.items():
                    if e.get("version") and not str(e.get("version")).startswith("file:"):
                        out.append(npm_component(name, e["version"], e.get("resolved"), e.get("integrity"), None, r,
                                                 line_of(text, f'"{name}"'), ctx))
                    walk(e.get("dependencies") or {})
            walk(d["dependencies"])
    for p in walk_files(root, lambda p: p.name == "yarn.lock"):
        r = rel(root, p)
        ctx = context_of(r)
        text = p.read_text(errors="replace")
        pj = p.parent / "package.json"
        if pj.is_file():
            try:
                pd = json.loads(pj.read_text())
                if pd.get("name") and pd.get("version"):
                    out.append(_npm_project(pd["name"], pd["version"], rel(root, pj), ctx, pd.get("license")))
            except ValueError:
                pass
        for block in re.split(r"\n\s*\n", text):
            lines = block.strip("\n").splitlines()
            if not lines or lines[0].startswith("#") or not lines[0].endswith(":"):
                continue
            head = lines[0][:-1]
            first = head.split(",")[0].strip().strip('"')
            name = first.rsplit("@", 1)[0] if not first.startswith("@") else "@" + first[1:].rsplit("@", 1)[0]
            fields = {}
            deps = []
            in_deps = False
            for ln in lines[1:]:
                if re.match(r"^  \w", ln):
                    in_deps = ln.strip().rstrip(":") in ("dependencies", "optionalDependencies")
                    kv = ln.strip().split(" ", 1)
                    if len(kv) == 2:
                        fields[kv[0]] = kv[1].strip().strip('"')
                elif in_deps and ln.startswith("    "):
                    deps.append(ln.strip().split(" ", 1)[0].strip('"'))
            ver = fields.get("version")
            if not ver:
                continue
            c = npm_component(name, ver, fields.get("resolved"), fields.get("integrity"), None, r,
                              line_of(text, lines[0]), ctx)
            c.properties["cra-robot:npm-deps"] = ",".join(deps)
            out.append(c)
    return out


def _npm_project(name: str, version: str, path: str, ctx: str, license_: str | None = None) -> Component:
    c = Component(name=name, version=version, purl=make_purl("npm", name.split("/")[-1], name.split("/")[0] if name.startswith("@") else None, version),
                  ctype="application", sources={"package.json"})
    c.contexts.add(ctx)
    c.scope = scope_for(ctx)
    e = to_spdx_expression(license_) if license_ else None
    if e:
        c.license_declared, c.license_source = e, f"{path} license field"
    c.evidence.append(Evidence(path, None, f"npm project {name}@{version} (in-repo, not from the registry)", "package.json"))
    c.properties["cra-robot:in-repo"] = "true"
    c.executable, c.archive, c.structured = "non-executable", "no archive", "structured"
    c.properties["cra-robot:artifact-form"] = "in-repo npm project folder"
    return c


# ---------------------------------------------------------------- Dockerfiles

def docker_component(ref: str) -> Component | None:
    ref = ref.strip()
    if not ref or ref.lower() == "scratch" or "$" in ref:
        return None
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    tag = None
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref, tag = ref.rsplit(":", 1)
    parts = ref.split("/")
    registry = None
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, parts = parts[0], parts[1:]
    name = parts[-1]
    ns = "/".join(parts[:-1]) or ("library" if registry in (None, "docker.io") else None)
    q = {"repository_url": registry} if registry and registry != "docker.io" else {}
    if tag:
        q["tag"] = tag
    purl = make_purl("docker", name, ns, digest or tag, qualifiers=q or None)
    c = Component(name=("/".join([ns, name]) if ns else name), version=digest or tag or None, purl=purl, ctype="container",
                  sources={"dockerfile"})
    c.supplier_name = registry or "Docker Hub"
    c.supplier_url = f"https://{registry}" if registry else (f"https://hub.docker.com/_/{name}" if ns == "library" else f"https://hub.docker.com/r/{ns}/{name}")
    if digest:
        alg, _, hexv = digest.partition(":")
        if alg == "sha256" and len(hexv) == 64:
            c.properties["cra-robot:image-digest"] = digest
    c.properties["cra-robot:artifact-form"] = "OCI container image"
    c.executable, c.archive, c.structured = "executable", "archive", "structured"
    return c


def collect_dockerfiles(root: Path) -> list[Component]:
    out = []
    files = walk_files(root, lambda p: p.name == "Dockerfile" or p.name.startswith("Dockerfile.") or p.suffix == ".Dockerfile"
                       or p.name.endswith(".dockerfile"))
    for p in files:
        r = rel(root, p)
        text = p.read_text(errors="replace")
        args: dict[str, str] = {}
        stages: set[str] = set()
        for i, line in enumerate(text.splitlines(), start=1):
            s = line.strip()
            m = re.match(r"(?i)^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)", s)
            if m:
                args.setdefault(m.group(1), m.group(2).strip('"\''))
                continue
            m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", s)
            if not m:
                continue
            ref = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda mm: args.get(mm.group(1), mm.group(0)), m.group(1))
            if m.group(2):
                stages.add(m.group(2).lower())
            if ref.lower() in stages:
                continue
            c = docker_component(ref)
            if not c:
                continue
            ctx = context_of(r)
            c.contexts.add(ctx if ctx != "build" else "container")
            c.scope = "required" if ctx == "build" else "excluded"
            note = f"FROM {m.group(1)}" + (f" (ARG default -> {ref})" if ref != m.group(1) else "")
            c.evidence.append(Evidence(r, i, note, "dockerfile"))
            out.append(c)
    return out


def inspect_local_image(c: Component, docker: str = "docker") -> None:
    """If the image is already on this machine, record its layer digests (read-only)."""
    if not shutil.which(docker):
        return
    ref = c.name + (":" + c.properties.get("cra-robot:tag", "") if False else "")
    tag = None
    m = re.search(r"[?&]tag=([^&#]+)", c.purl or "")
    if m:
        tag = m.group(1)
    image = c.name.removeprefix("library/") + (f":{tag}" if tag else "")
    r = subprocess.run([docker, "image", "inspect", image], capture_output=True, text=True)
    if r.returncode != 0:
        return
    try:
        info = json.loads(r.stdout)[0]
    except (ValueError, IndexError):
        return
    layers = (info.get("RootFS") or {}).get("Layers") or []
    if layers:
        c.properties["cra-robot:container-layers"] = ",".join(layers)
    if info.get("RepoDigests"):
        c.properties["cra-robot:local-repo-digests"] = ",".join(info["RepoDigests"])
    c.evidence.append(Evidence(f"docker image inspect {image}", None, f"{len(layers)} layers", "docker"))


# ---------------------------------------------------------------- CMake

FIND_RE = re.compile(r"(?i)\bfind_package\s*\(\s*([A-Za-z0-9_+.-]+)(?:\s+([0-9][0-9.]*))?")
FETCH_RE = re.compile(r"(?is)\b(FetchContent_Declare|ExternalProject_Add)\s*\(\s*([A-Za-z0-9_.+-]+)(.*?)\)")


def collect_cmake(root: Path) -> tuple[list[Component], dict[str, list[Evidence]]]:
    """FetchContent / ExternalProject sources become components; find_package names are evidence."""
    comps, finds = [], {}
    for p in walk_files(root, lambda p: p.name == "CMakeLists.txt" or p.suffix == ".cmake"):
        r = rel(root, p)
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for m in FIND_RE.finditer(text):
            finds.setdefault(m.group(1), []).append(Evidence(r, text.count("\n", 0, m.start()) + 1,
                                                             f"find_package({m.group(1)}{' ' + m.group(2) if m.group(2) else ''})", "cmake"))
        for m in FETCH_RE.finditer(text):
            body = m.group(3)
            gr = re.search(r"GIT_REPOSITORY\s+(\S+)", body)
            gt = re.search(r"GIT_TAG\s+(\S+)", body)
            url = re.search(r"\bURL\s+(\S+)", body)
            uh = re.search(r"URL_HASH\s+(SHA256|SHA512|MD5|SHA1)=([0-9a-fA-F]+)", body)
            name = m.group(2)
            if "${" in (gr.group(1) if gr else url.group(1) if url else "${"):
                continue
            version = gt.group(1) if gt and "${" not in gt.group(1) else None
            purl = None
            if gr:
                purl = git_host_purl(gr.group(1), version)
            elif url:
                purl = make_purl("generic", name, None, version, qualifiers={"download_url": url.group(1)})
            c = Component(name=name, version=version, purl=purl, sources={"cmake"})
            if gr:
                c.vcs_url = https_repo_url(gr.group(1)) or gr.group(1)
                c.supplier_url = git_owner_url(gr.group(1))
                c.supplier_name = c.supplier_url.rsplit("/", 1)[-1] if c.supplier_url else None
                git_source_form(c)
            if url:
                c.download_url = url.group(1)
                c.filename = url.group(1).rsplit("/", 1)[-1]
                if uh:
                    alg = {"SHA256": "SHA-256", "SHA512": "SHA-512", "MD5": "MD5", "SHA1": "SHA-1"}[uh.group(1)]
                    c.hashes[alg] = uh.group(2).lower()
                c.archive = "archive" if re.search(r"\.(zip|tar|tgz|gz|bz2|xz)$", c.filename) else None
                c.structured = "structured" if c.archive else None
                c.executable = "non-executable" if c.archive else None
            ctx = context_of(r)
            c.contexts.add(ctx)
            c.scope = scope_for(ctx)
            c.evidence.append(Evidence(r, text.count("\n", 0, m.start()) + 1, f"{m.group(1)}({name})", "cmake"))
            comps.append(c)
    return comps, finds


# ---------------------------------------------------------------- DDS middleware hints

RMW_RE = re.compile(r"RMW_IMPLEMENTATION['\"]?(?:\s*[=:]\s*|\s+value\s*=\s*|\s+)['\"]?(rmw_[a-z_]+)")


def collect_rmw_hints(root: Path) -> dict[str, list[Evidence]]:
    """RMW_IMPLEMENTATION settings in Dockerfiles, env files, launch files and CI."""
    hits: dict[str, list[Evidence]] = {}
    pred = lambda p: (p.suffix in (".env", ".yml", ".yaml", ".xml", ".py", ".sh", ".bash") or p.name.startswith("Dockerfile")) and p.stat().st_size < 2_000_000
    for p in walk_files(root, pred):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        if "RMW_IMPLEMENTATION" not in text:
            continue
        for m in RMW_RE.finditer(text):
            hits.setdefault(m.group(1), []).append(Evidence(rel(root, p), text.count("\n", 0, m.start()) + 1,
                                                            f"RMW_IMPLEMENTATION={m.group(1)}", "rmw"))
    return hits
