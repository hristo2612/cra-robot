"""Registry resolvers: add facts that public registries publish about a component.

Every value added here comes from a named public source (PyPI JSON API, npm
registry, a LICENSE file at the pinned git revision, the rosdistro cache, the
ROS and Ubuntu apt indexes) and is recorded as evidence with the URL. A
lookup that fails leaves the field empty. Requests are cached on disk and
rate-limited to one per second per host; --offline reads the cache only.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import lzma
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

from ..licenses import detect_license_text, from_classifiers, to_spdx_expression
from .model import Component, Evidence, git_owner_url, https_repo_url, make_purl, pypi_name

try:
    YLoader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    YLoader = yaml.SafeLoader

UA = "cra-robot/0.1 (SBOM resolver; polite, cached)"
ROSDISTRO_COMMIT_DEFAULT = "d75a336a1d7c88b4a841ebdaa5bb440ecb0f761a"


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Fetcher:
    def __init__(self, cache: Path, offline: bool = False, min_interval: float = 1.0, verbose: bool = False):
        self.cache = cache
        self.offline = offline
        self.min_interval = min_interval
        self.last: dict[str, float] = {}
        self.verbose = verbose
        self.requests = 0
        self.cache_hits = 0
        (cache / "http").mkdir(parents=True, exist_ok=True)
        (cache / "hashes").mkdir(parents=True, exist_ok=True)

    def _paths(self, url: str) -> tuple[Path, Path]:
        h = hashlib.sha256(url.encode()).hexdigest()
        d = self.cache / "http" / h[:2]
        return d / f"{h}.body", d / f"{h}.json"

    def _wait(self, url: str) -> None:
        host = urllib.parse.urlsplit(url).netloc
        dt = time.monotonic() - self.last.get(host, 0)
        if dt < self.min_interval:
            time.sleep(self.min_interval - dt)
        self.last[host] = time.monotonic()

    def meta(self, url: str) -> dict | None:
        _, mp = self._paths(url)
        return json.loads(mp.read_text()) if mp.is_file() else None

    def get(self, url: str) -> bytes | None:
        body, mp = self._paths(url)
        if mp.is_file():
            m = json.loads(mp.read_text())
            self.cache_hits += 1
            if m.get("status") == 200 and body.is_file():
                return body.read_bytes()
            if m.get("status") in (404, 410):
                return None
            if self.offline:
                return None
        if self.offline:
            return None
        data, status = None, None
        for attempt in range(3):
            self._wait(url)
            self.requests += 1
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
                with urllib.request.urlopen(req, timeout=90) as r:
                    data, status = r.read(), r.status
                break
            except urllib.error.HTTPError as e:
                status = e.code
                if e.code in (404, 410, 400, 403):
                    break
                time.sleep(2 * (attempt + 1))
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
                time.sleep(3 * (attempt + 1))
        if self.verbose:
            print(f"  fetch {status} {url}", file=sys.stderr)
        if status is None:
            return None  # network error: do not cache
        body.parent.mkdir(parents=True, exist_ok=True)
        if status == 200 and data is not None:
            body.write_bytes(data)
        mp.write_text(json.dumps({"url": url, "status": status, "fetched_at": now_iso(),
                                  "sha256": hashlib.sha256(data).hexdigest() if data else None}))
        return data if status == 200 else None

    def get_json(self, url: str):
        b = self.get(url)
        if b is None:
            return None
        try:
            return json.loads(b)
        except ValueError:
            return None

    def hash_url(self, url: str, max_bytes: int | None = None, tar_top_files: tuple[str, ...] | None = None) -> dict | None:
        """Download once, return {'sha512','sha256','size','fetched_at','filename'}; the body is not kept.

        With max_bytes, a download that grows past it is abandoned and remembered as
        {'too_large': True}; no hash is claimed for it. With tar_top_files (names, case
        ignored), the stream is also read as a tar.gz while it is hashed, and the text of
        those files at the archive's top level (under its single root folder) is returned
        in 'top_files' (each up to 256 KiB); 'top_listing' says the archive was read."""
        hp = self.cache / "hashes" / (hashlib.sha256(url.encode()).hexdigest() + ".json")
        if hp.is_file():
            self.cache_hits += 1
            res = json.loads(hp.read_text())
            if res.get("too_large") and (max_bytes is None or max_bytes > res.get("limit", 0)):
                pass  # a larger limit now: try again
            elif tar_top_files and not res.get("too_large") and "top_listing" not in res and not self.offline:
                pass  # cached by a version that did not read the archive: read it now, so output does not depend on cache age
            else:
                return None if res.get("too_large") else res
        if self.offline:
            return None
        hp.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(3):
            self._wait(url)
            self.requests += 1
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=300) as r:
                    cd = r.headers.get("Content-Disposition") or ""
                    fn = re.search(r'filename="?([^";]+)"?', cd)
                    reader = _HashingReader(r, max_bytes)
                    top: dict[str, str] | None = None
                    try:
                        if tar_top_files:
                            top = _read_tar_top_files(reader, {n.lower() for n in tar_top_files})
                        reader.drain()
                    except _TooLarge:
                        hp.write_text(json.dumps({"url": url, "too_large": True, "limit": max_bytes, "fetched_at": now_iso()}))
                        return None
                res = {"url": url, "sha512": reader.h512.hexdigest(), "sha256": reader.h256.hexdigest(), "size": reader.size,
                       "fetched_at": now_iso(), "filename": fn.group(1) if fn else None}
                if tar_top_files:
                    # False: asked, but the body was not a readable tar.gz (so it is not fetched again for that)
                    res["top_listing"] = top is not None
                    res["top_files"] = top or {}
                hp.write_text(json.dumps(res))
                return res
            except urllib.error.HTTPError as e:
                if e.code in (404, 410, 403):
                    return None
                time.sleep(2 * (attempt + 1))
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
                time.sleep(3 * (attempt + 1))
        return None


class _TooLarge(Exception):
    pass


class _HashingReader:
    """A file-like reader that hashes every byte that passes through it."""

    def __init__(self, raw, max_bytes: int | None):
        self.raw, self.max_bytes = raw, max_bytes
        self.h512, self.h256, self.size = hashlib.sha512(), hashlib.sha256(), 0

    def read(self, n: int = -1) -> bytes:
        b = self.raw.read(n if n and n > 0 else 1 << 20)
        if b:
            self.h512.update(b)
            self.h256.update(b)
            self.size += len(b)
            if self.max_bytes is not None and self.size > self.max_bytes:
                raise _TooLarge()
        return b

    def drain(self) -> None:
        while self.read(1 << 20):
            pass


def _read_tar_top_files(reader: "_HashingReader", wanted: set[str]) -> dict[str, str] | None:
    """Stream a tar.gz once; return {name: text} for wanted files directly under its root folder.

    None when the stream is not a readable tar.gz (the hash is still taken)."""
    import tarfile
    found: dict[str, str] = {}
    try:
        with tarfile.open(fileobj=reader, mode="r|gz") as tf:
            for m in tf:
                parts = m.name.strip("/").split("/")
                if len(parts) == 2 and m.isfile() and parts[1].lower() in wanted and m.size <= 256 * 1024:
                    fh = tf.extractfile(m)
                    if fh is not None:
                        found[parts[1]] = fh.read().decode("utf-8", "replace")
    except _TooLarge:
        raise
    except (tarfile.TarError, EOFError, OSError, zlib.error):
        return None
    return found


def _set_artifact(c: Component, filename: str, url: str, sha256: str | None, form: str) -> None:
    c.filename = filename
    c.download_url = url
    if sha256:
        c.hashes.setdefault("SHA-256", sha256)
    c.executable, c.archive, c.structured = "non-executable", "archive", "structured"
    c.properties["cra-robot:artifact-form"] = form


def add_sha512(c: Component, f: Fetcher) -> None:
    if not c.download_url or "SHA-512" in c.hashes:
        return
    res = f.hash_url(c.download_url)
    if not res:
        return
    if "SHA-256" in c.hashes and c.hashes["SHA-256"] != res["sha256"]:
        c.properties["cra-robot:hash-warning"] = f"downloaded SHA-256 {res['sha256']} differs from the registry's {c.hashes['SHA-256']}; SHA-512 not recorded"
        return
    c.hashes["SHA-512"] = res["sha512"]
    c.evidence.append(Evidence(c.download_url, None, f"SHA-512 computed by cra-robot from the downloaded file ({res['size']} bytes) at {res['fetched_at']}" +
                               (", SHA-256 matched the registry" if "SHA-256" in c.hashes else ""), "hash-artifact"))


# ---------------------------------------------------------------- PyPI

def _pick_pypi_file(files: list[dict], allowed_sha256: set[str] | None) -> dict | None:
    files = [x for x in files if not x.get("yanked")]
    if allowed_sha256:
        files = [x for x in files if (x.get("digests") or {}).get("sha256") in allowed_sha256]
    if not files:
        return None

    def rank(x):
        fn = x.get("filename", "")
        if x.get("packagetype") == "sdist":
            return (0, fn)
        if fn.endswith("-py3-none-any.whl") or fn.endswith("-py2.py3-none-any.whl"):
            return (1, fn)
        return (2, fn)
    return sorted(files, key=rank)[0]


def resolve_pypi(c: Component, f: Fetcher, resolve_unpinned: bool) -> None:
    name = pypi_name(c.name)
    if not c.version:
        if not (resolve_unpinned and c.version_constraint is not None):
            return
        meta = f.get_json(f"https://pypi.org/pypi/{name}/json")
        if not meta:
            return
        try:
            from packaging.specifiers import SpecifierSet
            from packaging.version import InvalidVersion, Version
        except ImportError:  # pragma: no cover
            return
        spec = SpecifierSet(c.version_constraint.replace(" ", "")) if c.version_constraint else SpecifierSet()
        best = None
        for vs, files in (meta.get("releases") or {}).items():
            try:
                v = Version(vs)
            except InvalidVersion:
                continue
            if v.is_prerelease or not files or all(x.get("yanked") for x in files):
                continue
            if v in spec and (best is None or v > best):
                best = v
        if best is None:
            return
        c.version = str(best)
        c.purl = make_purl("pypi", name, None, c.version)
        c.bom_ref = None
        c.properties["cra-robot:version-resolution"] = (
            f"not pinned by the project (constraint '{c.version_constraint or 'any'}'); "
            f"latest final release on PyPI matching it at {now_iso()}")
        c.evidence.append(Evidence(f"https://pypi.org/pypi/{name}/json", None, f"resolved {c.version_constraint or 'any'} -> {c.version}", "pypi"))
    url = f"https://pypi.org/pypi/{name}/{c.version}/json"
    meta = f.get_json(url)
    if not meta:
        return
    info = meta.get("info") or {}
    lic, how = None, None
    if info.get("license_expression"):
        lic, how = to_spdx_expression(info["license_expression"]), "PyPI license_expression"
    if not lic and info.get("license") and len(info["license"]) < 120 and "\n" not in info["license"].strip():
        lic, how = to_spdx_expression(info["license"]), "PyPI license field"
    if not lic:
        lic, how = from_classifiers(info.get("classifiers") or []), "PyPI licence classifier"
    if lic and not c.license_declared:
        c.license_declared, c.license_source = lic, f"{how} ({url})"
    allowed = set((c.properties.get("cra-robot:pip-hashes-sha256") or "").split(",")) - {""}
    pick = _pick_pypi_file(meta.get("urls") or [], allowed or None)
    if pick:
        form = "Python sdist archive (PKG-INFO inside)" if pick.get("packagetype") == "sdist" else "Python wheel archive (METADATA inside)"
        _set_artifact(c, pick["filename"], pick["url"], (pick.get("digests") or {}).get("sha256"), form)
        c.properties["cra-robot:artifact-choice"] = ("one of the files the project pinned by hash; " if allowed else "") + \
            "sdist preferred, then a pure-Python wheel, then the first wheel by name"
    pu = {k.lower(): v for k, v in (info.get("project_urls") or {}).items() if isinstance(v, str)}
    for k in ("source", "source code", "repository", "code", "github"):
        if pu.get(k) and https_repo_url(pu[k]):
            c.vcs_url = c.vcs_url or pu[k]
            break
    c.website = c.website or pu.get("homepage") or info.get("home_page") or None
    c.evidence.append(Evidence(url, None, f"PyPI release metadata for {name} {c.version}", "pypi"))


# ---------------------------------------------------------------- npm

def resolve_npm(c: Component, f: Fetcher) -> None:
    if not c.version or c.properties.get("cra-robot:in-repo"):
        return
    if c.license_declared and "SHA-512" in c.hashes and c.download_url:
        return
    enc = c.name.replace("/", "%2f")
    url = f"https://registry.npmjs.org/{enc}/{c.version}"
    meta = f.get_json(url)
    if not meta:
        return
    lic = meta.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    e = to_spdx_expression(lic) if isinstance(lic, str) else None
    if e and not c.license_declared:
        c.license_declared, c.license_source = e, f"npm registry license field ({url})"
    dist = meta.get("dist") or {}
    if dist.get("integrity", "").startswith("sha512-") and "SHA-512" not in c.hashes:
        import base64
        c.hashes["SHA-512"] = base64.b64decode(dist["integrity"][7:]).hex()
    if dist.get("tarball") and not c.download_url:
        _set_artifact(c, dist["tarball"].rsplit("/", 1)[-1], dist["tarball"], None, "npm package tarball (package.json inside)")
    repo = meta.get("repository")
    if isinstance(repo, dict):
        repo = repo.get("url")
    if isinstance(repo, str) and https_repo_url(repo.replace("git+", "")):
        c.vcs_url = c.vcs_url or https_repo_url(repo.replace("git+", ""))
    if isinstance(meta.get("homepage"), str):
        c.website = c.website or meta["homepage"]
    c.evidence.append(Evidence(url, None, f"npm registry metadata for {c.name}@{c.version}", "npm"))


# ---------------------------------------------------------------- git hosts: licence file at the revision

LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE", "LICENSE.rst", "COPYING.txt", "LICENSE-APACHE", "license", "License.txt")


def resolve_git_license(c: Component, f: Fetcher) -> None:
    if c.license_concluded or c.license_declared or not c.purl or not c.version:
        return
    m = re.match(r"^pkg:(github|gitlab)/(.+)/([^/@?#]+)@([^?#]+)", c.purl)
    if not m:
        return
    host, owner, repo, ref = m.group(1), urllib.parse.unquote(m.group(2)), urllib.parse.unquote(m.group(3)), urllib.parse.unquote(m.group(4))
    for n in LICENSE_NAMES:
        if host == "github":
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{n}"
        else:
            url = f"https://gitlab.com/{owner}/{repo}/-/raw/{ref}/{n}"
        body = f.get(url)
        if body is None:
            continue
        text = body.decode("utf-8", "replace")
        lic = detect_license_text(text)
        if lic:
            c.license_concluded = lic
            c.license_source = f"text of {n} at revision {ref} ({url})"
            c.evidence.append(Evidence(url, None, f"licence text matches {lic} (sha256 {hashlib.sha256(body).hexdigest()})", "license-file"))
        else:
            c.properties["cra-robot:license-file-unclassified"] = url
        return


def git_archive_url(c: Component) -> tuple[str, str] | None:
    """The host's source-archive URL for a git component pinned to a ref, and a fallback file name."""
    if not c.purl or "#" in c.purl or not c.version:
        return None
    m = re.match(r"^pkg:(github|gitlab)/(.+)/([^/@?#]+)@([^?#]+)", c.purl)
    if not m:
        return None
    host, owner, repo, ref = m.group(1), urllib.parse.unquote(m.group(2)), urllib.parse.unquote(m.group(3)), urllib.parse.unquote(m.group(4))
    if host == "github":
        return f"https://codeload.github.com/{owner}/{repo}/tar.gz/{ref}", f"{repo}-{ref}.tar.gz"
    return f"https://gitlab.com/{owner}/{repo}/-/archive/{ref}/{repo}-{ref}.tar.gz", f"{repo}-{ref}.tar.gz"


def hash_git_archive(c: Component, f: Fetcher, max_bytes: int) -> None:
    """SHA-512 of the git host's source archive (tar.gz) at the pinned ref.

    A west module or submodule is fetched with git, and a GitHub Action is fetched by the
    runner as exactly this archive; either way the archive is the deliverable snapshot of
    that ref. The hash is a measurement at fetch time and is labelled as such."""
    if "SHA-512" in c.hashes or c.download_url:
        return
    got = git_archive_url(c)
    if not got:
        return
    url, fallback = got
    res = f.hash_url(url, max_bytes=max_bytes, tar_top_files=LICENSE_NAMES)
    if not res:
        c.properties["cra-robot:archive-hash"] = f"not computed (download failed or larger than {max_bytes // (1 << 20)} MiB)"
        return
    ref_is_commit = bool(re.fullmatch(r"[0-9a-f]{40}", c.version or ""))
    c.filename = res.get("filename") or fallback
    c.download_url = url
    c.hashes["SHA-512"] = res["sha512"]
    c.executable, c.archive, c.structured = "non-executable", "archive", "structured"
    c.properties["cra-robot:artifact-form"] = "git host source archive (tar.gz) of the pinned ref"
    if not ref_is_commit:
        c.properties["cra-robot:archive-hash-note"] = (f"ref {c.version} is a movable tag or branch: the SHA-512 is of what it pointed to at "
                                                       f"{res['fetched_at']}")
    c.evidence.append(Evidence(url, None, f"SHA-512 computed by cra-robot from the source archive ({res['size']} bytes) at {res['fetched_at']}",
                               "hash-artifact"))
    if res.get("top_listing"):
        c.properties["cra-robot:archive-read"] = "yes"
        license_from_archive(c, res.get("top_files") or {}, url)


def license_from_archive(c: Component, top_files: dict[str, str], url: str) -> None:
    """Classify the top-level licence file found inside the source archive (first in LICENSE_NAMES order)."""
    if c.license_concluded or c.license_declared:
        return
    by_lower = {k.lower(): k for k in top_files}
    for n in LICENSE_NAMES:
        k = by_lower.get(n.lower())
        if k is None:
            continue
        text = top_files[k]
        lic = detect_license_text(text)
        if lic:
            c.license_concluded = lic
            c.license_source = f"text of {k} in the source archive at revision {c.version}"
            c.evidence.append(Evidence(url, None, f"{k} in the archive matches {lic} (sha256 {hashlib.sha256(text.encode()).hexdigest()})",
                                       "license-file"))
        else:
            c.properties["cra-robot:license-file-unclassified"] = f"{k} in {url}"
        return


# ---------------------------------------------------------------- ROS 2: rosdep, rosdistro, apt indexes

def parse_deb_index(data: bytes) -> dict[str, dict]:
    out: dict[str, dict] = {}
    text = data.decode("utf-8", "replace")
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        last = None
        for line in block.splitlines():
            if line.startswith(" ") and last:
                fields[last] += "\n" + line
                continue
            k, _, v = line.partition(":")
            if _:
                last = k
                fields[k] = v.strip()
        name = fields.get("Package")
        if not name:
            continue
        prev = out.get(name)
        if prev is None or _deb_ver_gt(fields.get("Version", ""), prev.get("Version", "")):
            out[name] = fields
    return out


def _deb_ver_gt(a: str, b: str) -> bool:
    """Approximate Debian version comparison (enough to pick the newest entry of one index)."""
    def key(v: str):
        epoch, _, rest = v.rpartition(":") if ":" in v else ("0", "", v)
        parts = re.findall(r"\d+|[A-Za-z]+|[~]|[^\dA-Za-z~]", rest)
        k = [int(epoch or 0)]
        for p in parts:
            k.append((2, int(p)) if p.isdigit() else ((-1, 0) if p == "~" else (1, p)))
        return k
    try:
        return key(a) > key(b)
    except TypeError:
        return a > b


@dataclass
class RosContext:
    distro: str
    platform: str              # ubuntu codename
    rosdep: dict               # key -> rule
    cache_repos: dict          # repo name -> entry
    pkg_repo: dict             # package -> repo name
    pkg_xml: dict              # package -> release package.xml text
    ros_index: dict            # apt package -> fields
    ros_index_url: str
    ubuntu_index: dict         # apt package -> fields (+ "_index" url)
    sources: list              # (url, sha256) of every index used


def load_ros_context(distro: str, f: Fetcher, rosdistro_commit: str = ROSDISTRO_COMMIT_DEFAULT) -> RosContext | None:
    base = f"https://raw.githubusercontent.com/ros/rosdistro/{rosdistro_commit}"
    sources = []

    def track(url: str, data: bytes | None):
        if data is not None:
            sources.append((url, hashlib.sha256(data).hexdigest()))
        return data

    idx_url = f"{base}/index-v4.yaml"
    idx = track(idx_url, f.get(idx_url))
    if not idx:
        return None
    index = yaml.load(idx, Loader=YLoader) or {}
    dinfo = (index.get("distributions") or {}).get(distro)
    if not dinfo:
        return None
    rosdep: dict = {}
    for name in ("base.yaml", "python.yaml"):
        u = f"{base}/rosdep/{name}"
        b = track(u, f.get(u))
        if b:
            rosdep.update(yaml.load(b, Loader=YLoader) or {})
    cache_url = dinfo.get("distribution_cache")
    cb = track(cache_url, f.get(cache_url)) if cache_url else None
    if not cb:
        return None
    cache = yaml.load(gzip.decompress(cb), Loader=YLoader) or {}
    dfile = (cache.get("distribution_file") or [{}])[0]
    platform = ((dfile.get("release_platforms") or {}).get("ubuntu") or [None])[0]
    if not platform:
        return None
    repos = dfile.get("repositories") or {}
    pkg_repo = {}
    for rname, r in repos.items():
        rel_ = (r or {}).get("release") or {}
        for p in rel_.get("packages") or ([rname] if rel_.get("version") else []):
            pkg_repo[p] = rname
    ros_index, ros_url = {}, None
    # Released distributions are in the main ROS apt repository; ROS 2 Rolling
    # binaries for a new platform may exist only in ros2-testing. The index
    # actually used is recorded on every component.
    for repo in ("ros2", "ros2-testing"):
        u = f"http://packages.ros.org/{repo}/ubuntu/dists/{platform}/main/binary-amd64/Packages.gz"
        rb = f.get(u)
        idx = parse_deb_index(gzip.decompress(rb)) if rb else {}
        if any(k.startswith(f"ros-{distro}-") for k in idx):
            track(u, rb)
            ros_index, ros_url = idx, u
            break
    for v in ros_index.values():
        v["_index"] = ros_url
    ubuntu_index: dict = {}
    for pocket in (platform, f"{platform}-updates"):
        for comp in ("main", "universe"):
            u = f"http://archive.ubuntu.com/ubuntu/dists/{pocket}/{comp}/binary-amd64/Packages.xz"
            b = track(u, f.get(u))
            if not b:
                continue
            for k, v in parse_deb_index(lzma.decompress(b)).items():
                v["_index"] = u
                cur = ubuntu_index.get(k)
                if cur is None or _deb_ver_gt(v.get("Version", ""), cur.get("Version", "")):
                    ubuntu_index[k] = v
    return RosContext(distro, platform, rosdep, repos, pkg_repo, cache.get("release_package_xmls") or {},
                      ros_index, ros_url, ubuntu_index, sources)


def ros_deb_name(distro: str, pkg: str) -> str:
    return f"ros-{distro}-{pkg.replace('_', '-')}"


def rosdep_apt_names(ctx: RosContext, key: str) -> tuple[str, list[str]] | None:
    """rosdep key -> ('apt'|'pip', [package names]) for the context's Ubuntu platform."""
    rule = ctx.rosdep.get(key)
    if rule is None:
        return None
    u = rule.get("ubuntu") if isinstance(rule, dict) else None
    if u is None:
        return None
    if isinstance(u, dict):
        sel = u.get(ctx.platform, u.get("*")) if any(k in u for k in (ctx.platform, "*")) else u
    else:
        sel = u
    if sel is None:
        return None
    if isinstance(sel, list):
        return "apt", [str(x) for x in sel]
    if isinstance(sel, dict):
        if "apt" in sel:
            a = sel["apt"]
            return "apt", [str(x) for x in (a.get("packages") if isinstance(a, dict) else a) or []]
        if "pip" in sel:
            pp = sel["pip"]
            return "pip", [str(x) for x in (pp.get("packages") if isinstance(pp, dict) else pp) or []]
        if "packages" in sel:
            return "apt", [str(x) for x in sel["packages"] or []]
        for k, v in sel.items():
            if k in ("source",):
                return None
        return None
    if isinstance(sel, str):
        return "apt", [sel]
    return None


def ros_package_component(ctx: RosContext, pkg: str) -> Component | None:
    deb = ros_deb_name(ctx.distro, pkg)
    entry = ctx.ros_index.get(deb)
    rname = ctx.pkg_repo.get(pkg)
    if not entry and not rname:
        return None
    version = entry.get("Version") if entry else None
    q = {"arch": "amd64", "distro": ctx.platform}
    c = Component(name=deb, version=version, purl=make_purl("deb", deb, "ros", version, qualifiers=q), sources={"rosdistro"})
    c.description = f"ROS 2 {ctx.distro} package {pkg}"
    c.properties["cra-robot:ros-package"] = pkg
    repo = (ctx.cache_repos.get(rname) or {}) if rname else {}
    src = ((repo.get("source") or {}).get("url")) or ((repo.get("doc") or {}).get("url"))
    if src:
        c.vcs_url = https_repo_url(src) or src
        c.supplier_url = git_owner_url(src)
        c.supplier_name = c.supplier_url.rsplit("/", 1)[-1] if c.supplier_url else None
    xml = ctx.pkg_xml.get(pkg)
    if xml:
        lics = re.findall(r"<license[^>]*>([^<]+)</license>", xml)
        exprs = [to_spdx_expression(l) for l in lics]
        if lics and all(exprs):
            c.license_declared = exprs[0] if len(set(exprs)) == 1 else " AND ".join(sorted(set(exprs)))
            c.license_source = f"released package.xml of {pkg} in the rosdistro {ctx.distro} cache"
        elif lics:
            c.license_declared_text = "; ".join(lics)
        rv = re.search(r"<version>([^<]+)</version>", xml)
        if rv:
            c.properties["cra-robot:ros-package-version"] = rv.group(1).strip()
    if entry:
        url = ctx.ros_index_url.split("/dists/")[0] + "/" + entry["Filename"]
        _set_artifact(c, entry["Filename"].rsplit("/", 1)[-1], url, entry.get("SHA256"), "Debian package archive (.deb, control metadata inside)")
        if entry.get("SHA512"):
            c.hashes["SHA-512"] = entry["SHA512"]
        c.evidence.append(Evidence(ctx.ros_index_url, None, f"{deb} {version} Filename {entry['Filename']} SHA256 {entry.get('SHA256')}", "ros-apt-index"))
        if "ros2-testing" in ctx.ros_index_url:
            c.properties["cra-robot:apt-repository"] = "packages.ros.org ros2-testing (no binary of this distribution in the main ROS repository for this platform)"
    else:
        c.properties["cra-robot:resolution"] = f"in rosdistro {ctx.distro} but no amd64 binary in the ROS apt index for {ctx.platform}"
    c.supplier_name = c.supplier_name or "ROS 2 build farm (packages.ros.org)"
    c.supplier_url = c.supplier_url or "https://packages.ros.org"
    c.evidence.append(Evidence(f"rosdistro {ctx.distro} cache", None, f"{pkg} released from repository {rname}", "rosdistro"))
    return c


def ubuntu_component(ctx: RosContext, apt: str) -> Component | None:
    entry = ctx.ubuntu_index.get(apt)
    if not entry:
        return None
    ver = entry.get("Version")
    q = {"arch": entry.get("Architecture", "amd64"), "distro": ctx.platform}
    c = Component(name=apt, version=ver, purl=make_purl("deb", apt, "ubuntu", ver, qualifiers=q), sources={"ubuntu-apt"})
    srcfield = entry.get("Source") or apt
    srcpkg = srcfield.split(" ")[0]
    m = re.search(r"\(([^)]+)\)", srcfield)
    c.properties["cra-robot:deb-source-version"] = m.group(1) if m else ver
    c.properties["cra-robot:deb-pool-dir"] = entry["Filename"].rsplit("/", 1)[0]
    c.supplier_name = "Ubuntu (Canonical)"
    c.supplier_url = f"https://launchpad.net/ubuntu/+source/{srcpkg}"
    c.website = entry.get("Homepage")
    url = "http://archive.ubuntu.com/ubuntu/" + entry["Filename"]
    _set_artifact(c, entry["Filename"].rsplit("/", 1)[-1], url, entry.get("SHA256"), "Debian package archive (.deb, control metadata inside)")
    if entry.get("SHA512"):
        c.hashes["SHA-512"] = entry["SHA512"]
    c.properties["cra-robot:deb-source-package"] = srcpkg
    c.evidence.append(Evidence(entry["_index"], None, f"{apt} {ver} Filename {entry['Filename']} SHA512 {entry.get('SHA512', 'n/a')[:16]}...", "ubuntu-apt-index"))
    return c


def ros_release_deps(ctx: RosContext, pkg: str) -> dict[str, set[str]]:
    """Runtime-relevant dependency keys of a released ROS package (from its package.xml in the cache)."""
    xml = ctx.pkg_xml.get(pkg)
    out: dict[str, set[str]] = {}
    if not xml:
        return out
    for tag, kind in (("depend", "exec"), ("exec_depend", "exec"), ("run_depend", "exec"), ("build_export_depend", "build"),
                      ("buildtool_export_depend", "build")):
        for m in re.finditer(rf"<{tag}(\s[^>]*)?>([^<]+)</{tag}>", xml):
            attrs, key = m.group(1) or "", m.group(2).strip()
            cond = re.search(r'condition="([^"]+)"', attrs)
            if cond and not _cond_ok(cond.group(1), ctx.distro):
                continue
            out.setdefault(key, set()).add(kind)
    return out


def _cond_ok(cond: str, distro: str) -> bool:
    from .collect import eval_condition
    return eval_condition(cond.replace("&quot;", '"'), {"ROS_VERSION": "2", "ROS_DISTRO": distro, "ROS_PYTHON_VERSION": "3"})


# ---------------------------------------------------------------- Debian/Ubuntu machine-readable copyright (DEP-5)

DEB_LICENSE = {
    "expat": "MIT", "mit": "MIT", "x11": "X11", "isc": "ISC", "zlib": "Zlib", "apache-2.0": "Apache-2.0", "apache-2": "Apache-2.0",
    "bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause", "bsd-4-clause": "BSD-4-Clause", "bsl-1.0": "BSL-1.0",
    "boost-1.0": "BSL-1.0", "boost": "BSL-1.0", "mpl-2.0": "MPL-2.0", "mpl-1.1": "MPL-1.1", "cc0-1.0": "CC0-1.0", "cc0": "CC0-1.0",
    "psf-2": "PSF-2.0", "psf-2.0": "PSF-2.0", "python-2.0": "Python-2.0", "openssl": "OpenSSL", "curl": "curl", "ftl": "FTL",
    "libpng": "Libpng", "libtiff": "libtiff", "ijg": "IJG", "unicode-dfs-2016": "Unicode-DFS-2016", "bsl": "BSL-1.0",
    "epl-1.0": "EPL-1.0", "epl-2.0": "EPL-2.0", "sgi-b-2.0": "SGI-B-2.0", "mit-0": "MIT-0", "0bsd": "0BSD",
}


def deb_license_to_spdx(text: str) -> str | None:
    t = text.strip().split("\n", 1)[0].strip()
    if not t:
        return None
    parts = re.split(r"\s+(or|and)\s+|\s*,\s*", t, flags=re.I)
    out = []
    for p in parts:
        if p is None:
            continue
        if p.lower() in ("or", "and"):
            out.append(p.upper())
            continue
        if not p.strip():
            continue
        n = p.strip()
        later = n.endswith("+")
        base = n.rstrip("+").lower()
        m = re.fullmatch(r"(a?l?gpl)-?(\d)(?:\.(\d))?", base)
        if m:
            fam = m.group(1).upper()
            ver = f"{m.group(2)}.{m.group(3) or '0'}"
            if fam == "LGPL" and m.group(2) == "2" and not m.group(3):
                ver = "2.0"
            out.append(f"{fam}-{ver}-{'or-later' if later else 'only'}")
            continue
        sp = DEB_LICENSE.get(base)
        if not sp or later:
            return None
        out.append(sp)
    expr = " ".join(out)
    return to_spdx_expression(expr)


def resolve_deb_copyright(c: Component, f: Fetcher) -> None:
    if c.license_declared or not c.purl or not c.purl.startswith("pkg:deb/ubuntu/"):
        return
    pool = c.properties.get("cra-robot:deb-pool-dir")
    src = c.properties.get("cra-robot:deb-source-package")
    sver = c.properties.get("cra-robot:deb-source-version")
    if not (pool and src and sver):
        return
    sver = sver.split(":", 1)[1] if ":" in sver else sver
    url = f"https://changelogs.ubuntu.com/changelogs/{pool}/{src}_{sver}/copyright"
    body = f.get(url)
    if body is None:
        return
    text = body.decode("utf-8", "replace")
    if "copyright-format/1.0" not in text.split("\n", 3)[0] + text[:300]:
        c.properties["cra-robot:license-file-unclassified"] = url + " (not machine-readable DEP-5)"
        return
    for para in re.split(r"\n\s*\n", text):
        if re.search(r"^Files:\s*\*\s*$", para, re.M):
            m = re.search(r"^License:\s*(.+)$", para, re.M)
            if m:
                e = deb_license_to_spdx(m.group(1))
                if e:
                    c.license_declared = e
                    c.license_source = f"debian/copyright (DEP-5) 'Files: *' paragraph of source {src} {sver} ({url})"
                    c.evidence.append(Evidence(url, None, f"Files: * License: {m.group(1).strip()} -> {e}", "deb-copyright"))
                else:
                    c.license_declared_text = m.group(1).strip()
                    c.license_source = f"debian/copyright 'Files: *' of {src} {sver} (short name not mapped to SPDX)"
            break
