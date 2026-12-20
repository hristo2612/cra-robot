"""`cra-robot vex`: osv-scanner over a stitched SBOM, written as OpenVEX 0.2.0 and CycloneDX 1.6 VEX.

Three lookups feed the statements:
- osv-scanner over the SBOM (by package name and version, as each registry
  names the package);
- for git source trees (submodules, Zephyr west modules, the product's own
  tree: pkg:github / pkg:gitlab / pkg:bitbucket outside CI), the public OSV
  API by pinned commit. OSV answers a {"commit": sha} query with every record
  whose GIT ranges contain that commit. Each distinct (repository, commit) is
  asked once; a tag or short SHA is first resolved to a full commit through
  the GitHub commits API, or listed as uncheckable with the reason. The report
  lists every pair (git_commit_queries) and counts them (coverage.git_commit).
  OSV knows few commits, so an empty answer usually means "no record", which
  the report says;
- for Ubuntu and Debian packages, the public OSV API by source package. OSV
  keys Ubuntu and Debian records by source package name (openssl), while the
  SBOM lists binary packages (libssl-dev), so a lookup by binary name misses
  them. The SBOM records each binary's source name and version
  (cra-robot:deb-source-package, cra-robot:deb-source-version); every record
  OSV lists for that source version is attached to each binary built from it.
  Requests are batched, at most one a second, and cached.
The report states coverage: how many components could be checked at all, how
many were, and why the rest could not be (ROS apt packages have no OSV
ecosystem). An empty result for an unchecked component is not a clean result.

Status rules (honest by construction):
- Every matched (vulnerability, component) pair is `under_investigation`
  (CycloneDX `in_triage`) unless there is evidence for another status.
- `not_affected` with justification `component_not_present` (CycloneDX
  `not_affected` / `code_not_present`) only when the SBOM itself records the
  component as outside the delivered product: CycloneDX scope `excluded` and
  every place it was found is CI configuration or documentation tooling. The
  impact statement names that evidence. Nothing is ever marked `fixed`, and
  nothing is marked `affected` without an analyst.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from . import __version__, default_cache

OSV_CMD = "mise x osv-scanner@2.7.0 -- osv-scanner"
NS = uuid.UUID("0c8b6a1e-7f3d-4b52-9c1e-5a7d3e2f9b40")
ECO_TO_PURL = {"npm": "npm", "pypi": "pypi", "github actions": "github", "go": "golang", "crates.io": "cargo",
               "maven": "maven", "nuget": "nuget", "rubygems": "gem", "packagist": "composer", "pub": "pub"}
# purl types that have an OSV ecosystem queried by package name (osv-scanner's mapping)
OSV_PURL_TYPES = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "golang": "Go", "maven": "Maven", "nuget": "NuGet",
                  "gem": "RubyGems", "composer": "Packagist", "pub": "Pub", "hex": "Hex", "conan": "ConanCenter",
                  "cran": "CRAN", "hackage": "Hackage", "swift": "SwiftURL"}
# OSV ecosystems for distribution releases, used when osv-scanner did not list the package
DISTRO_ECO = {"ubuntu": {"noble": "Ubuntu:24.04:LTS", "jammy": "Ubuntu:22.04:LTS", "focal": "Ubuntu:20.04:LTS",
                         "resolute": "Ubuntu:26.04:LTS", "bionic": "Ubuntu:18.04:LTS"},
              "debian": {"bullseye": "Debian:11", "bookworm": "Debian:12", "trixie": "Debian:13"}}
_UBUNTU_LTS = {v.split(":")[1] for v in DISTRO_ECO["ubuntu"].values() if v.endswith(":LTS")}


def distro_ecosystem(os_id: str, distro: str) -> str | None:
    """OSV ecosystem from a deb purl's distro qualifier: a code name (noble, trixie) or, as dpkg mode
    writes it, <ID>-<VERSION_ID> from os-release (debian-13 -> Debian:13, ubuntu-24.04 -> Ubuntu:24.04:LTS)."""
    os_id, distro = os_id.lower(), distro.lower()
    named = DISTRO_ECO.get(os_id, {}).get(distro)
    if named:
        return named
    m = re.fullmatch(rf"{re.escape(os_id)}-(\d+(?:\.\d+)?)", distro)
    if not m:
        return None
    ver = m.group(1)
    if os_id == "debian":
        return f"Debian:{ver.split('.')[0]}"
    if os_id == "ubuntu":
        return f"Ubuntu:{ver}:LTS" if ver in _UBUNTU_LTS or (ver.endswith(".04") and int(ver.split(".")[0]) % 2 == 0) else f"Ubuntu:{ver}"
    return None


OSV_API = "https://api.osv.dev"
GITHUB_API = "https://api.github.com"
GIT_HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}
_GIT_PURL = re.compile(r"^pkg:(github|gitlab|bitbucket)/([^@?#]+)@([^?#]+)")
_SHA40 = re.compile(r"^[0-9a-f]{40}$")
UA = f"cra-robot/{__version__} (VEX source-package lookups; polite, cached)"
UBUNTU_PRIORITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "info"}
COVERAGE_NOTE = ("Checked means OSV was asked about this package version at the time of the run. An empty result for a "
                 "component that was not checked is not a clean result: it is unknown.")


def configure(p: argparse.ArgumentParser) -> None:
    p.add_argument("sbom", help="CycloneDX JSON SBOM written by `cra-robot sbom` (file name must end in .cdx.json)")
    p.add_argument("-o", "--out-dir", required=True)
    p.add_argument("--osv-cmd", default=OSV_CMD, help=f"osv-scanner command (default: {OSV_CMD})")
    p.add_argument("--osv-json", help="use an existing osv-scanner JSON result instead of running it")
    p.add_argument("--author", default="cra-robot (automated triage; statuses need analyst review)")
    p.add_argument("--timestamp")
    p.add_argument("--osv-api", default=OSV_API, help=f"OSV API for the source-package lookups of Ubuntu/Debian packages (default: {OSV_API})")
    p.add_argument("--osv-api-cache", default=str(Path(default_cache()) / "osv-api"),
                   help="cache folder for OSV API answers (batch answers are reused for 24 hours, records by id and modified time)")
    p.add_argument("--osv-api-interval", type=float, default=1.0,
                   help="seconds between OSV API requests (never below 1 for api.osv.dev)")
    p.add_argument("--sarif", metavar="FILE", help="also write the matches as SARIF 2.1.0 (GitHub code scanning) to FILE")
    p.add_argument("--github-api", default=GITHUB_API,
                   help=f"GitHub API used to resolve a tag or short SHA of a git source tree to a full commit (default: {GITHUB_API})")
    p.add_argument("--no-git-query", action="store_true",
                   help="skip the OSV lookups by git commit for git source trees and west modules; coverage then shows them as not checked")
    p.add_argument("--no-source-query", action="store_true",
                   help="skip the OSV lookups by source package; coverage then shows Ubuntu/Debian packages as not checked")


def now(ts: str | None) -> str:
    return ts or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run_osv(cmd: str, sbom: Path, out: Path) -> tuple[int, str]:
    args = shlex.split(cmd) + ["scan", "source", "-L", str(sbom), "--format", "json", "--all-packages", "--output-file", str(out)]
    r = subprocess.run(args, capture_output=True, text=True)
    return r.returncode, (r.stderr or "")[-2000:]


class OsvApiError(RuntimeError):
    pass


class OsvApi:
    """Small client for the public OSV API: querybatch and vulns/<id>, paced and cached."""

    def __init__(self, base: str = OSV_API, cache: Path | None = None, min_interval: float = 1.0,
                 max_age_hours: float = 24.0, timeout: float = 60.0):
        self.base = base.rstrip("/")
        host = urlsplit(self.base).hostname or ""
        self.min_interval = max(min_interval, 1.0) if host.endswith("osv.dev") else max(min_interval, 0.0)
        self.cache = cache
        self.max_age = max_age_hours * 3600
        self.timeout = timeout
        self.requests = 0
        self.cache_hits = 0
        self._last = 0.0

    def _call(self, method: str, path: str, body: dict | None = None, url: str | None = None, accept: str = "application/json"):
        url = url or (self.base + path)
        host = urlsplit(url).hostname or ""
        interval = max(self.min_interval, 1.0) if host.endswith(("osv.dev", "github.com")) else self.min_interval
        data = json.dumps(body).encode() if body is not None else None
        headers = {"User-Agent": UA, "Accept": accept}
        if data is not None:
            headers["Content-Type"] = "application/json"
        err = "no answer"
        for attempt in range(3):
            dt = time.monotonic() - self._last
            if dt < interval:
                time.sleep(interval - dt)
            self._last = time.monotonic()
            self.requests += 1
            try:
                with urllib.request.urlopen(urllib.request.Request(url, data=data, method=method, headers=headers),
                                            timeout=self.timeout) as r:
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                if e.code == 404 and method == "GET":
                    return None
                err = f"HTTP {e.code}"
                if e.code in (400, 401, 403, 404):
                    break
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, ValueError) as e:
                err = str(e)[:200]
            time.sleep(interval * (2 ** attempt))
        raise OsvApiError(f"{method} {url}: {err}")

    def resolve_ref(self, github_api: str, owner_repo: str, ref: str) -> tuple[str | None, str]:
        """A tag, branch or short SHA of a GitHub repository -> (full commit or None, how / why not). Cached."""
        f = self._file("git-refs", f"{github_api}|{owner_repo}|{ref}")
        if f is not None and f.is_file():
            saved = json.loads(f.read_text())
            if time.time() - saved.get("fetched", 0) < self.max_age:
                self.cache_hits += 1
                return saved.get("sha"), saved.get("why", "")
        url = f"{github_api.rstrip('/')}/repos/{owner_repo}/commits/{quote(ref, safe='')}"
        try:
            ans = self._call("GET", "", url=url, accept="application/vnd.github+json")
        except OsvApiError as e:
            return None, f"could not resolve {ref!r} to a commit on GitHub ({e}); OSV's commit query needs a full 40-hex commit"
        sha = (ans or {}).get("sha") if isinstance(ans, dict) else None
        if not (isinstance(sha, str) and _SHA40.match(sha.lower())) or \
                (re.fullmatch(r"[0-9a-f]{4,39}", ref.lower()) and not sha.lower().startswith(ref.lower())):
            sha, why = None, (f"{ref!r} is not a commit, tag or branch GitHub knows for {owner_repo}; OSV's commit query "
                              "needs a full 40-hex commit")
        else:
            sha, why = sha.lower(), f"resolved {ref!r} to {sha.lower()} with the GitHub commits API"
        if f is not None:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps({"fetched": time.time(), "sha": sha, "why": why}))
        return sha, why

    def _file(self, kind: str, key: str) -> Path | None:
        if self.cache is None:
            return None
        h = hashlib.sha256(key.encode()).hexdigest()
        return self.cache / kind / h[:2] / f"{h}.json"

    def _post_cached(self, body: dict) -> dict:
        f = self._file("batch", json.dumps(body, sort_keys=True))
        if f is not None and f.is_file():
            saved = json.loads(f.read_text())
            if time.time() - saved.get("fetched", 0) < self.max_age:
                self.cache_hits += 1
                return saved["answer"]
        ans = self._call("POST", "/v1/querybatch", body)
        if not isinstance(ans, dict):
            raise OsvApiError("querybatch: answer is not a JSON object")
        if f is not None:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps({"fetched": time.time(), "answer": ans}))
        return ans

    def querybatch(self, queries: list[dict]) -> list[list[dict]]:
        """For each query, the OSV ids (with modified time) that affect that package version."""
        out: list[list[dict]] = [[] for _ in queries]
        for start in range(0, len(queries), 1000):
            chunk = queries[start:start + 1000]
            pending, tokens = list(range(len(chunk))), {}
            for _page in range(100):
                if not pending:
                    break
                body = {"queries": [dict(chunk[i], **({"page_token": tokens[i]} if i in tokens else {})) for i in pending]}
                res = self._post_cached(body).get("results") or []
                if len(res) != len(pending):
                    raise OsvApiError(f"querybatch answered {len(res)} results for {len(pending)} queries")
                nxt = []
                for i, r in zip(pending, res):
                    out[start + i] += [v for v in (r or {}).get("vulns") or [] if isinstance(v, dict) and v.get("id")]
                    if (r or {}).get("next_page_token"):
                        tokens[i] = r["next_page_token"]
                        nxt.append(i)
                pending = nxt
            else:
                raise OsvApiError("querybatch: more than 100 pages")
        return out

    def vuln(self, vid: str, modified: str | None) -> dict | None:
        f = self._file("vulns", f"{vid}@{modified}")
        if f is not None and f.is_file():
            self.cache_hits += 1
            return json.loads(f.read_text())
        rec = self._call("GET", f"/v1/vulns/{quote(vid, safe='')}")
        if isinstance(rec, dict) and f is not None:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps(rec))
        return rec if isinstance(rec, dict) else None


_DEB_RE = re.compile(r"^pkg:deb/([^/]+)/([^@?#]+)(?:@([^?#]*))?(?:\?([^#]*))?")


def _components(doc: dict):
    def walk(cs):
        for c in cs or []:
            if isinstance(c, dict):
                yield c
                yield from walk(c.get("components"))
    yield from walk(doc.get("components"))


def _base(purl: str) -> str:
    return purl.split("?", 1)[0].split("#", 1)[0]


def _key(purl: str) -> str:
    """Join key for a purl: no qualifiers, percent-decoded, lower case. cra-robot writes 1%3A2.41-0+deb13u1,
    osv-scanner lists 1:2.41-0%2bdeb13u1; both decode to the same text."""
    return unquote(_base(purl)).lower()


class _Listing(dict):
    """purl -> ecosystem, looked up without qualifiers and case-insensitively: osv-scanner lowercases
    GitHub owners and repositories (JasonEtco/create-an-issue is listed as jasonetco/create-an-issue)."""

    def get(self, purl, default=None):
        return super().get(_key(purl), default)


def _listing(osv: dict) -> tuple[dict[str, str], bool]:
    """purl (no qualifiers) -> ecosystem as osv-scanner listed it; and whether the list has every package
    (made with --all-packages: some entries carry no vulnerabilities)."""
    eco, full = _Listing(), False
    for res in osv.get("results") or []:
        for pk in res.get("packages") or []:
            p = pk.get("package") or {}
            if p.get("purl"):
                eco[_key(p["purl"])] = p.get("ecosystem") or ""
            if not pk.get("vulnerabilities"):
                full = True
    return eco, full


def deb_targets(doc: dict, osv: dict) -> list[tuple[dict, str | None, str, str]]:
    """(component, OSV ecosystem or None, source name, source version) for every Ubuntu/Debian package with a version."""
    listed, _ = _listing(osv)
    out = []
    for c in _components(doc):
        m = _DEB_RE.match(c.get("purl") or "")
        if not m or m.group(1).lower() not in DISTRO_ECO:
            continue
        ver = c.get("version") or unquote(m.group(3) or "")
        if not ver:
            continue
        quals = dict(q.split("=", 1) for q in (m.group(4) or "").split("&") if "=" in q)
        eco = listed.get(c["purl"]) or distro_ecosystem(m.group(1), quals.get("distro", ""))
        src = (_prop(c, "cra-robot:deb-source-package") or [c.get("name") or unquote(m.group(2))])[0]
        sver = (_prop(c, "cra-robot:deb-source-version") or [ver])[0]
        out.append((c, eco or None, src, sver))
    return out


def _slim(rec: dict, eco: str, src: str) -> dict:
    """The OSV record without other releases' and other packages' affected entries (those are the bulk)."""
    r = {k: v for k, v in rec.items() if k != "affected"}
    r["affected"] = [a for a in rec.get("affected") or []
                     if (a.get("package") or {}).get("ecosystem") == eco and (a.get("package") or {}).get("name") == src]
    return r


def source_query(doc: dict, osv: dict, api: OsvApi) -> tuple[dict, dict]:
    """Ask OSV by source package for every Ubuntu/Debian component. Returns an osv-scanner-shaped result
    (one package entry per binary component with hits) and its numbers."""
    targets = deb_targets(doc, osv)
    keys = sorted({(eco, src, sver) for _, eco, src, sver in targets if eco})
    known = {v.get("id"): v for res in osv.get("results") or [] for pk in res.get("packages") or []
             for v in pk.get("vulnerabilities") or [] if isinstance(v, dict) and v.get("id")}
    answers = api.querybatch([{"package": {"name": s, "ecosystem": e}, "version": v} for e, s, v in keys]) if keys else []
    records: dict[tuple, list[dict]] = {}
    withdrawn, missing = set(), set()
    for key, hits in zip(keys, answers):
        recs = []
        for h in hits:
            vid = h["id"]
            rec = known.get(vid) or api.vuln(vid, h.get("modified"))
            if rec is None:
                missing.add(vid)
            elif rec.get("withdrawn"):
                withdrawn.add(vid)
            else:
                recs.append(_slim(rec, key[0], key[1]))
        records[key] = recs
    packages = []
    for c, eco, src, sver in targets:
        recs = records.get((eco, src, sver)) or []
        if not recs:
            continue
        groups = [{"ids": [r["id"]], "aliases": sorted(set(r.get("aliases") or []) | set(r.get("upstream") or []) | {r["id"]})}
                  for r in recs]
        packages.append({"package": {"name": c.get("name"), "version": c.get("version"), "ecosystem": eco, "purl": c["purl"]},
                         "source_package": {"name": src, "version": sver}, "vulnerabilities": recs, "groups": groups})
    stats = {"binary_packages": len(targets), "source_packages": len(keys), "queried": len(keys),
             "with_records": sum(1 for k in keys if records.get(k)),
             "records": len({r["id"] for k in keys for r in records.get(k) or []}),
             "withdrawn_skipped": len(withdrawn), "records_not_found": sorted(missing),
             "no_known_ecosystem": sum(1 for t in targets if not t[1])}
    doc_out = {"tool": f"cra-robot {__version__}", "api": api.base,
               "method": "OSV querybatch by source package name and source version (the way OSV keys Ubuntu and Debian "
                         "records); each hit attached to every binary package built from that source version",
               "queries": [{"ecosystem": e, "source_package": s, "source_version": v, "records": len(records.get((e, s, v)) or [])}
                           for e, s, v in keys],
               "results": [{"source": {"path": "OSV API, by source package", "type": "cra-robot"}, "packages": packages}]}
    return doc_out, stats


def _contexts(c: dict) -> set[str]:
    return set(",".join(_prop(c, "cra-robot:context")).split(",")) - {""}


def git_targets(doc: dict) -> dict[tuple[str, str], list[dict]]:
    """(https repository URL, pinned ref) -> the components pinned to it: git source trees outside CI,
    the product's own tree included. The ref is the purl's @ part (a component's version field can be
    the package.xml version)."""
    out: dict[tuple[str, str], list[dict]] = {}
    meta = (doc.get("metadata") or {}).get("component") or {}
    for c in ([meta] if meta else []) + list(_components(doc)):
        m = _GIT_PURL.match(c.get("purl") or "")
        if not m or "ci" in _contexts(c):
            continue
        url = f"https://{GIT_HOSTS[m.group(1).lower()]}/{unquote(m.group(2)).strip('/')}"
        ref = unquote(m.group(3))
        if ref:
            out.setdefault((url, ref), []).append(c)
    return out


def git_query(doc: dict, osv: dict, api: OsvApi | None, github_api: str = GITHUB_API) -> tuple[list[dict], dict, dict]:
    """Ask OSV by commit for every pinned git tree. Returns (git_commit_queries, an osv-scanner-shaped feed whose
    package entries carry the component itself, status per component purl). api None: nothing is asked."""
    targets = git_targets(doc)
    pairs: dict[tuple[str, str], dict] = {}
    for (url, ref), comps in sorted(targets.items()):
        sha, ref_note, why = (ref.lower(), None, "") if _SHA40.match(ref.lower()) else (None, ref, "")
        if api is None:
            e = pairs.setdefault((url.lower(), ref.lower()), {"repo_url": url, "commit": ref, "components": [], "status": "not_queried",
                                                              "reason": "the git-commit lookup was switched off (--no-git-query)"})
        elif sha is None:
            host, path = url.split("/", 3)[2], url.split("/", 3)[3]
            if host == "github.com":
                sha, why = api.resolve_ref(github_api, path, ref)
            else:
                why = f"{ref!r} is not a full commit and cra-robot resolves refs only on GitHub; OSV's commit query needs a full commit"
            if sha is None:
                e = pairs.setdefault((url.lower(), ref.lower()), {"repo_url": url, "commit": ref, "components": [],
                                                                  "status": "uncheckable", "reason": why})
            else:
                e = pairs.setdefault((url.lower(), sha), {"repo_url": url, "commit": sha, "components": [], "status": "pending"})
                if "ref" not in e:
                    e["ref"], e["resolved"] = ref, why
                elif ref != e["ref"]:
                    e.setdefault("other_refs", []).append(ref)
        else:
            e = pairs.setdefault((url.lower(), sha), {"repo_url": url, "commit": sha, "components": [], "status": "pending"})
        e["components"] += [c for c in comps if c not in e["components"]]
    pending = [k for k, e in pairs.items() if e["status"] == "pending"]
    answers = api.querybatch([{"commit": pairs[k]["commit"]} for k in pending]) if (api is not None and pending) else []
    known = {v.get("id"): v for res in osv.get("results") or [] for pk in res.get("packages") or []
             for v in pk.get("vulnerabilities") or [] if isinstance(v, dict) and v.get("id")}
    feed_pkgs, status = [], {}
    for k, hits in zip(pending, answers):
        e = pairs[k]
        e.update({"status": "checked", "queried_by": "commit", "vulnerabilities": sorted({h["id"] for h in hits})})
        recs, withdrawn = [], []
        for h in hits:
            rec = known.get(h["id"]) or api.vuln(h["id"], h.get("modified"))
            if rec is None:
                e.setdefault("records_not_found", []).append(h["id"])
            elif rec.get("withdrawn"):
                withdrawn.append(h["id"])
            else:
                recs.append({kk: vv for kk, vv in rec.items() if kk != "affected"})
        if withdrawn:
            e["withdrawn"] = sorted(withdrawn)
        if recs:
            groups = [{"ids": [r["id"]], "aliases": sorted(set(r.get("aliases") or []) | set(r.get("upstream") or []) | {r["id"]})}
                      for r in recs]
            for c in e["components"]:
                feed_pkgs.append({"package": {"name": c.get("name"), "version": e["commit"], "ecosystem": "GIT", "purl": c.get("purl")},
                                  "_component": c, "_via": f"git commit {e['commit']} of {e['repo_url']}",
                                  "vulnerabilities": recs, "groups": groups})
    queries = []
    for e in sorted(pairs.values(), key=lambda x: (x["repo_url"].lower(), x["commit"])):
        for c in e["components"]:
            status[c.get("purl")] = e["status"]
        queries.append(dict(e, components=sorted({c.get("purl") for c in e["components"]})))
    return queries, {"results": [{"source": {"path": "OSV API, by git commit", "type": "cra-robot"}, "packages": feed_pkgs}]}, status


def coverage(doc: dict, osv: dict, src_stats: dict | None, git: tuple[list[dict], dict] | None = None) -> dict:
    """How many SBOM components could be checked against OSV, how many were, and why the rest could not be."""
    listed, full = _listing(osv)
    checked_by: Counter = Counter()
    reasons: Counter = Counter()
    checkable = n = 0
    deb_with_eco = {id(c) for c, eco, _, _ in deb_targets(doc, osv) if eco}
    git_queries, git_status = git if git is not None else (None, {})
    for c in _components(doc):
        n += 1
        purl = c.get("purl") or ""
        m = re.match(r"^pkg:([^/]+)/(.+)$", purl)
        if not m:
            reasons["no package URL (name not resolved)"] += 1
            continue
        ptype = m.group(1).lower()
        path = _base(m.group(2))
        ns = path.split("/", 1)[0].lower() if "/" in path else ""
        if not (c.get("version") or ("@" in path and path.rsplit("@", 1)[1])):
            reasons["no version (unpinned or unresolved)"] += 1
            continue
        if ptype == "deb" and ns in DISTRO_ECO:
            if id(c) not in deb_with_eco:
                reasons[f"{ns.capitalize()} release with no known OSV ecosystem"] += 1
                continue
            checkable += 1
            if src_stats is not None:
                checked_by[f"OSV by {ns.capitalize()} source package"] += 1
        elif ptype == "deb":
            reasons["ROS apt package (pkg:deb/ros): OSV has no ecosystem for packages.ros.org" if ns == "ros"
                    else f"apt package from {ns or 'an unknown archive'}: no OSV ecosystem"] += 1
        elif ptype in ("docker", "oci"):
            reasons["container image reference: OSV has no ecosystem for images (scan the image itself)"] += 1
        elif ptype == "github" and "ci" in set(",".join(_prop(c, "cra-robot:context")).split(",")):
            checkable += 1
            eco = listed.get(_base(purl), "GitHub Actions" if not full else "")
            if eco:
                checked_by[f"osv-scanner, {eco}"] += 1
        elif ptype in ("github", "gitlab", "bitbucket"):
            st = git_status.get(purl)
            if st == "uncheckable":
                reasons["git source tree pinned to a tag or short SHA that could not be resolved to a full commit"] += 1
                continue
            checkable += 1
            if st == "checked":
                checked_by["OSV by git commit"] += 1
        elif ptype in OSV_PURL_TYPES:
            checkable += 1
            eco = listed.get(_base(purl), OSV_PURL_TYPES[ptype] if not full else "")
            if eco:
                checked_by[f"osv-scanner, {eco}"] += 1
        else:
            reasons[f"no OSV ecosystem for pkg:{ptype}"] += 1
    checked = sum(checked_by.values())
    if git_queries is None:
        git_queries = git_query(doc, osv, None)[0]
    gc = {"pinned": len(git_queries), "checked": sum(1 for e in git_queries if e["status"] == "checked"),
          "uncheckable": sum(1 for e in git_queries if e["status"] == "uncheckable")}
    nq = sum(1 for e in git_queries if e["status"] == "not_queried")
    if nq:
        gc["not_queried"] = nq
    gc["with_osv_records"] = sum(1 for e in git_queries if e.get("vulnerabilities"))
    return {"git_commit": gc,"components": n, "checkable": checkable, "checked": checked, "checkable_not_checked": checkable - checked,
            "not_checkable": n - checkable, "checked_by": dict(checked_by.most_common()),
            "not_checkable_by_reason": dict(reasons.most_common()),
            "osv_scanner_listed_every_package": full,
            "ubuntu_by_source_package": src_stats or {"binary_packages": sum(1 for _ in deb_targets(doc, osv)), "queried": 0,
                                                      "skipped": "source-package query not run (--no-source-query)"},
            "note": COVERAGE_NOTE}


def _ratings(rec: dict, max_severity) -> list[dict]:
    out = []
    if max_severity:
        try:
            out.append({"score": float(max_severity), "method": "other", "source": {"name": "OSV max_severity"}})
        except (TypeError, ValueError):
            pass
    for sv in rec.get("severity") or []:
        t, score = sv.get("type"), str(sv.get("score") or "")
        if t in ("CVSS_V3", "CVSS_V4") and score:
            method = "CVSSv4" if t == "CVSS_V4" else ("CVSSv31" if score.startswith("CVSS:3.1") else "CVSSv3")
            out.append({"method": method, "vector": score, "source": {"name": f"OSV ({rec.get('id')})"}})
        elif t == "Ubuntu" and score:
            out.append({"severity": UBUNTU_PRIORITY.get(score.lower(), "unknown"), "method": "other",
                        "source": {"name": f"Ubuntu priority: {score}"}})
    return out


def _norm(ptype: str, name: str) -> str:
    n = unquote(name).lower()
    if ptype == "pypi":
        n = re.sub(r"[-_.]+", "-", n)
    return n


def sbom_index(doc: dict):
    by_purl, by_key, comps = {}, {}, {}

    def walk(cs):
        for c in cs or []:
            if isinstance(c, dict):
                yield c
                yield from walk(c.get("components"))
    meta = (doc.get("metadata") or {}).get("component") or {}
    for c in [meta] + list(walk(doc.get("components"))):
        p = c.get("purl")
        if not p:
            continue
        comps[c.get("bom-ref") or p] = c
        base = p.split("?", 1)[0].split("#", 1)[0]
        by_purl[base] = c
        m = re.match(r"^pkg:([^/]+)/(.+)@([^?#]+)", p)
        if m:
            ptype, path, ver = m.group(1).lower(), m.group(2), unquote(m.group(3))
            name = path.rsplit("/", 1)[-1]
            by_key.setdefault((ptype, _norm(ptype, name), ver), c)
            if ptype == "github":
                by_key.setdefault((ptype, _norm(ptype, unquote(path)), ver), c)
    return by_purl, by_key, comps


def match_component(pkg: dict, idx) -> dict | None:
    by_purl, by_key, _ = idx
    p = pkg.get("purl")
    if p:
        base = p.split("?", 1)[0].split("#", 1)[0]
        if base in by_purl:
            return by_purl[base]
        for k, c in by_purl.items():
            if _key(k) == _key(base):
                return c
    eco = (pkg.get("ecosystem") or "").lower()
    name, ver = pkg.get("name") or "", pkg.get("version") or ""
    if eco.startswith("ubuntu") or eco.startswith("debian"):
        ptype = "deb"
    else:
        ptype = ECO_TO_PURL.get(eco, eco)
    return by_key.get((ptype, _norm(ptype, name.rsplit("/", 1)[-1] if ptype != "github" else name), ver)) or \
        by_key.get((ptype, _norm(ptype, name), ver))


def _prop(c: dict, name: str) -> list[str]:
    return [p.get("value", "") for p in c.get("properties") or [] if p.get("name") == name]


def decide(c: dict) -> tuple[str, str | None, str | None]:
    """(openvex status, justification, impact statement) from what the SBOM records."""
    ctx = set(",".join(_prop(c, "cra-robot:context")).split(",")) - {""}
    if c.get("scope") == "excluded" and ctx and ctx <= {"ci", "docs"}:
        locs = list(dict.fromkeys(o.get("location") for o in ((c.get("evidence") or {}).get("occurrences") or []) if o.get("location")))
        where = ", ".join(locs[:5]) or "the SBOM evidence"
        what = " and ".join(sorted({"ci": "CI workflow configuration", "docs": "documentation build tooling"}[x] for x in ctx))
        return ("not_affected", "component_not_present",
                f"{c.get('name')} {c.get('version', '')} is used only by {what} ({where}); the SBOM records it with scope 'excluded', "
                "so it is not part of the delivered product. Re-assess if that changes.")
    return "under_investigation", None, None


def preferred_id(ids: list[str]) -> str:
    for pre in ("CVE-", "GHSA-"):
        for i in ids:
            if i.startswith(pre):
                return i
    return sorted(ids)[0]


def found_by(via: set[str]) -> str:
    """Plain words for how a (vulnerability, component) pair was found."""
    parts = []
    if "osv-scanner" in via:
        parts.append("osv-scanner matched this package version")
    gits = sorted(v for v in via if v.startswith("git commit "))
    if gits:
        parts.append(f"OSV lists this vulnerability for {', '.join(gits)}, the revision this component is pinned to "
                     "(whether the affected code is built into the product is not yet analysed)")
    srcs = sorted(v for v in via if v != "osv-scanner" and not v.startswith("git commit "))
    if srcs:
        parts.append(f"OSV lists this vulnerability for {', '.join(srcs)}, from which this binary package is built "
                     "(whether this binary contains the affected code is not yet analysed)")
    return " and ".join(parts) or "matched"


def build(doc: dict, osv: dict, author: str, stamp: str, sbom_name: str,
          source: dict | None = None, git: dict | None = None) -> tuple[dict, dict, dict]:
    idx = sbom_index(doc)
    root = (doc.get("metadata") or {}).get("component") or {}
    root_purl = root.get("purl") or root.get("bom-ref")
    serial = doc.get("serialNumber", "")
    pairs: dict[tuple[str, str], dict] = {}
    unmatched = []
    vuln_info: dict[str, dict] = {}
    feeds = [("scanner", res) for res in osv.get("results") or []] + \
            [("source", res) for res in (source or {}).get("results") or []] + \
            [("git", res) for res in (git or {}).get("results") or []]
    for via, res in feeds:
        for pk in res.get("packages") or []:
            if not pk.get("vulnerabilities"):
                continue  # osv-scanner --all-packages also lists packages with nothing found
            pkg = pk.get("package") or {}
            comp = pk.get("_component") or match_component(pkg, idx)
            if comp is None:
                unmatched.append(f"{pkg.get('ecosystem')}:{pkg.get('name')}@{pkg.get('version')}")
                continue
            sp = pk.get("source_package") or {}
            how = pk.get("_via") or (f"source package {sp.get('name')} {sp.get('version')}" if via == "source" else "osv-scanner")
            vulns = {v.get("id"): v for v in pk.get("vulnerabilities") or []}
            groups = pk.get("groups") or [{"ids": [i]} for i in vulns]
            for g in groups:
                ids = sorted(set(g.get("ids") or []) | set(g.get("aliases") or []))
                if not ids:
                    continue
                pid = preferred_id(ids)
                key = (pid, comp.get("bom-ref") or comp.get("purl"))
                ent = pairs.setdefault(key, {"ids": set(), "comp": comp, "max_severity": None, "via": set()})
                ent["ids"] |= set(ids)
                ent["via"].add(how)
                ent["max_severity"] = ent["max_severity"] or g.get("max_severity")
                for i in g.get("ids") or []:
                    if i in vulns:
                        vuln_info.setdefault(pid, vulns[i])
    statements, cdx_vulns = [], []
    counts = {"not_affected": 0, "under_investigation": 0}
    for (pid, ref), ent in sorted(pairs.items()):
        comp = ent["comp"]
        status, just, impact = decide(comp)
        counts[status] += 1
        aliases = sorted(i for i in ent["ids"] if i != pid)
        is_root = comp is root or (comp.get("bom-ref") and comp.get("bom-ref") == root.get("bom-ref"))
        st = {"vulnerability": {"name": pid}, "status": status,
              "products": [{"@id": root_purl}] if is_root else [{"@id": root_purl, "subcomponents": [{"@id": comp["purl"]}]}]}
        if aliases:
            st["vulnerability"]["aliases"] = aliases
        found = found_by(ent["via"])
        if just:
            st["justification"] = just
            st["impact_statement"] = impact
        else:
            st["status_notes"] = f"{found}; reachability and fix status not yet analysed."
        statements.append(st)
        v = vuln_info.get(pid) or {}
        cv = {"id": pid, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{pid}"}}
        if aliases:
            cv["references"] = [{"id": a, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{a}"}} for a in aliases]
        desc = v.get("summary") or (v.get("details") or "").strip()
        if desc:
            cv["description"] = desc[:1000]
        ratings = _ratings(v, ent.get("max_severity"))
        if ratings:
            cv["ratings"] = ratings
        cv["analysis"] = ({"state": "not_affected", "justification": "code_not_present", "detail": impact} if just
                          else {"state": "in_triage", "detail": f"{found}; not yet analysed."})
        # BOM-Link (CycloneDX): urn:cdx:<serial uuid>/<bom version>#<percent-encoded bom-ref>
        cv["affects"] = [{"ref": f"urn:cdx:{serial.removeprefix('urn:uuid:')}/{doc.get('version', 1)}#{quote(comp.get('bom-ref'), safe='')}"
                          if serial.startswith("urn:uuid:") else comp.get("bom-ref")}]
        cdx_vulns.append(cv)
    vex_id = uuid.uuid5(NS, f"{root_purl}|{stamp}")
    openvex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://cra-robot.invalid/vex/{vex_id}",
        "author": author,
        "role": "automated triage tool",
        "timestamp": stamp,
        "version": 1,
        "tooling": f"cra-robot {__version__} + osv-scanner" + (" + OSV API (source packages)" if source else "")
                   + (" + OSV API (git commits)" if git else ""),
        "statements": statements,
    }
    cdx = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(NS, f'{root_purl}|{stamp}|cdx-vex')}",
        "version": 1,
        "metadata": {"timestamp": stamp,
                     "tools": {"components": [{"type": "application", "name": "cra-robot", "version": __version__},
                                              {"type": "application", "name": "osv-scanner"}]},
                     "properties": [{"name": "cra-robot:vex-for-sbom", "value": sbom_name},
                                    {"name": "cra-robot:vex-for-sbom-serial", "value": serial}]},
        "vulnerabilities": cdx_vulns,
    }
    report = {"pairs": len(pairs), "unique_vulnerabilities": len({p for p, _ in pairs}), "status_counts": counts,
              "unmatched_osv_packages": unmatched[:50], "unmatched_count": len(unmatched)}
    return openvex, cdx, report


def run(args: argparse.Namespace) -> int:
    sbom = Path(args.sbom)
    if not sbom.is_file():
        print(f"cra-robot vex: no such file {sbom}", file=sys.stderr)
        return 2
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    base = sbom.name.removesuffix(".cdx.json").removesuffix(".json")
    osv_path = Path(args.osv_json) if args.osv_json else out / f"{base}.osv.json"
    if not args.osv_json:
        rc, err = run_osv(args.osv_cmd, sbom, osv_path)
        if rc not in (0, 1) or not osv_path.is_file():
            print(f"cra-robot vex: osv-scanner exited {rc}: {err}", file=sys.stderr)
            return 2
    doc = json.loads(sbom.read_text())
    osv = json.loads(osv_path.read_text())
    stamp = now(args.timestamp)
    source, src_stats, src_path = None, None, out / f"{base}.osv-source.json"
    # one client for every OSV / GitHub request of this run, so they are all paced together
    api = OsvApi(args.osv_api, Path(args.osv_api_cache).expanduser() if args.osv_api_cache else None, args.osv_api_interval)
    if not args.no_source_query:
        try:
            source, src_stats = source_query(doc, osv, api)
        except OsvApiError as e:
            print(f"cra-robot vex: the OSV lookup by source package failed ({e}). Nothing was written: an Ubuntu or Debian "
                  "package that was not checked must not look clean. Retry, or pass --no-source-query to record them as "
                  "not checked.", file=sys.stderr)
            return 2
        src_stats.update({"api": api.base, "requests": api.requests, "cache_hits": api.cache_hits})
        src_path.write_text(json.dumps(source, indent=1) + "\n")
    elif src_path.exists():
        src_path.unlink()  # a stale lookup from an earlier run does not describe this one
    git_path = out / f"{base}.osv-git.json"
    try:
        git_queries, git_feed, git_status = git_query(doc, osv, None if args.no_git_query else api, args.github_api)
    except OsvApiError as e:
        print(f"cra-robot vex: the OSV lookup by git commit failed ({e}). Nothing was written: a git source tree that was "
              "not checked must not look clean. Retry, or pass --no-git-query to record them as not checked.", file=sys.stderr)
        return 2
    if args.no_git_query:
        git_feed = None
        if git_path.exists():
            git_path.unlink()  # a stale lookup from an earlier run does not describe this one
    else:
        git_path.write_text(json.dumps({"tool": f"cra-robot {__version__}", "api": api.base,
                                        "method": "OSV querybatch by git commit ({\"commit\": sha}); records whose GIT ranges "
                                                  "contain the commit", "queries": git_queries,
                                        "requests": api.requests, "cache_hits": api.cache_hits}, indent=1) + "\n")
    openvex, cdx, rep = build(doc, osv, args.author, stamp, sbom.name, source, git_feed)
    rep["coverage"] = coverage(doc, osv, src_stats, (git_queries, git_status))
    rep["git_commit_queries"] = git_queries
    ov_path = out / f"{base}.openvex.json"
    if openvex["statements"]:
        ov_path.write_text(json.dumps(openvex, indent=1) + "\n")
    elif ov_path.exists():
        ov_path.unlink()  # a stale file from an earlier run would claim statements that no longer hold
    (out / f"{base}.vex.cdx.json").write_text(json.dumps(cdx, indent=1) + "\n")
    rep.update({"sbom": str(sbom), "osv_json": str(osv_path), "osv_source_json": str(src_path) if source else None,
                "osv_git_json": None if args.no_git_query else str(git_path),
                "openvex": str(ov_path) if openvex["statements"] else None,
                "cyclonedx_vex": str(out / f"{base}.vex.cdx.json")})
    if args.sarif:
        from . import sarif
        sarif.write(args.sarif, sarif.vex_log(doc, sbom.name, openvex, cdx, automation=f"vex-{base}"))
        rep["sarif"] = str(args.sarif)
    (out / f"{base}.vex-report.json").write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({k: v for k, v in rep.items() if k != "unmatched_osv_packages"}, indent=1))
    cov = rep["coverage"]
    print(f"cra-robot vex: {cov['checked']} of {cov['components']} components checked against OSV; "
          f"{cov['not_checkable']} could not be checked (see coverage in the report). An empty result for those is unknown, "
          "not clean.", file=sys.stderr)
    if not openvex["statements"]:
        print("cra-robot vex: no vulnerabilities matched. An OpenVEX document needs at least one statement, so none "
              "was written; the CycloneDX VEX file lists no vulnerabilities.", file=sys.stderr)
    return 0
