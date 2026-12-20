"""`cra-robot sbom`: stitch a CycloneDX 1.6 and an SPDX 2.3 SBOM for a source tree."""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import shutil
import sys
from pathlib import Path

from .. import __version__, default_cache
from . import collect, resolve
from .model import Component, Evidence, Inventory, merge_into, purl_key
from .write import to_cyclonedx, to_spdx, ts

REPO_DIR = Path(__file__).resolve().parents[3]
KNOWN_DISTROS = ("humble", "iron", "jazzy", "kilted", "lyrical", "rolling")
# REP 2000 lists Fast DDS (rmw_fastrtps_cpp) as the default RMW of every ROS 2
# release from Humble on; the rmw_implementation package selects it when
# RMW_IMPLEMENTATION is unset.
DEFAULT_RMW = "rmw_fastrtps_cpp"
DDS_LIBS = {"fastrtps", "fastdds", "fastcdr", "cyclonedds", "iceoryx_binding_c", "iceoryx_posh", "iceoryx_hoofs",
            "rmw_fastrtps_cpp", "rmw_fastrtps_shared_cpp", "rmw_cyclonedds_cpp", "rmw_connextdds", "rmw_zenoh_cpp", "zenoh_cpp_vendor"}


def _tool(name: str) -> str:
    local = REPO_DIR / ".tools" / name
    return str(local) if local.is_file() else name


def configure(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", nargs="?", help="source tree (a git checkout) to describe (not needed with --from-dpkg)")
    p.add_argument("--from-dpkg", metavar="STATUS",
                   help="describe an installed robot image from its /var/lib/dpkg/status instead of a source tree "
                        "(exact installed versions, no apt index, provenance installed-image)")
    p.add_argument("--os-release", metavar="FILE",
                   help="with --from-dpkg: the image's os-release (default: <root>/etc/os-release next to <root>/var/lib/dpkg/status)")
    p.add_argument("-o", "--out-dir", required=True, help="folder for <name>.cdx.json, <name>.spdx.json and <name>.sbom-report.json")
    p.add_argument("--name", help="product name (default: repository name)")
    p.add_argument("--product-version", help="product version (default: git commit)")
    p.add_argument("--component-type", default="application", choices=["application", "firmware", "framework", "library", "device"])
    p.add_argument("--supplier-name", help="who supplies the product (default: the git remote's owner)")
    p.add_argument("--supplier-url", help="supplier URL (default: the git remote's owner URL)")
    p.add_argument("--author-name", help="SBOM author (the organisation writing this SBOM)")
    p.add_argument("--author-email", help="SBOM author contact email")
    p.add_argument("--ros-distro", default="auto", help="ROS 2 distribution for rosdep resolution (auto: from Dockerfiles, CI and branch)")
    p.add_argument("--scanners", default="syft,trivy", help="comma list of scanners to run as inputs (syft, trivy) or 'none'")
    p.add_argument("--scanner-input", action="append", default=[], metavar="TOOL=FILE",
                   help="use an existing scanner CycloneDX file instead of running that scanner")
    p.add_argument("--syft", default=_tool("syft"), help="syft binary (default: .tools/syft in a source checkout, else syft on PATH)")
    p.add_argument("--trivy", default=_tool("trivy"), help="trivy binary (default: .tools/trivy in a source checkout, else trivy on PATH)")
    p.add_argument("--resolve", default="online", choices=["online", "offline", "none"],
                   help="registry lookups: online (polite, cached), offline (cache only), none")
    p.add_argument("--cache", default=default_cache())
    p.add_argument("--hash-artifacts", action="store_true", help="download registry artifacts that lack a published SHA-512 and hash them")
    p.add_argument("--hash-git-archives", action="store_true",
                   help="with --hash-artifacts: also hash the GitHub/GitLab source archive of every git component (submodules, west modules, actions, the product itself)")
    p.add_argument("--max-archive-mib", type=int, default=512, help="skip (and say so) any source archive larger than this (default 512)")
    p.add_argument("--resolve-unpinned", action="store_true", help="resolve unpinned PyPI requirements to the newest matching release (recorded as such)")
    p.add_argument("--no-transitive-ros", action="store_true", help="do not follow released ROS packages' own dependencies")
    p.add_argument("--rosdistro-commit", default=resolve.ROSDISTRO_COMMIT_DEFAULT)
    p.add_argument("--docker-inspect", action="store_true", help="record layer digests of base images already present locally")
    p.add_argument("--timestamp", help="SBOM timestamp (RFC 3339; default now)")
    p.add_argument("-v", "--verbose", action="store_true")


def detect_distro(root: Path) -> tuple[str | None, str]:
    votes = collections.Counter()
    why = {}
    for p in collect.walk_files(root, lambda p: p.name.startswith("Dockerfile") or p.suffix in (".yml", ".yaml", ".repos")):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for m in re.finditer(r"(?:ros:|osrf/ros:|ROS_DISTRO[=:\s]+['\"]?|ros-distro:\s*['\"]?|ros_distro:\s*['\"]?)(%s)\b" % "|".join(KNOWN_DISTROS), text):
            w = 3 if p.name.startswith("Dockerfile") else 1
            votes[m.group(1)] += w
            why.setdefault(m.group(1), f"{collect.rel(root, p)}")
    branch = collect.git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if branch in KNOWN_DISTROS:
        votes[branch] += 5
        why.setdefault(branch, f"git branch {branch}")
    if not votes:
        return None, "no ROS distribution named in Dockerfiles, CI files or the branch"
    d, _ = votes.most_common(1)[0]
    return d, why[d]


class Stitcher:
    def __init__(self, args):
        self.a = args
        self.root_dir = Path(args.path).resolve()
        self.log = (lambda *m: print("[sbom]", *m, file=sys.stderr))
        self.fetch = None if args.resolve == "none" else resolve.Fetcher(Path(args.cache).expanduser(), offline=args.resolve == "offline",
                                                                          verbose=args.verbose)
        self.meta_props: list[tuple[str, str]] = []
        self.tools: dict[str, str] = {}
        self.stats: dict = {}

    # ------------------------------------------------------------ gather
    def run(self) -> tuple[Component, list[Component]]:
        r = self.root_dir
        a = self.a
        root = collect.collect_root(r, a.name, a.product_version, a.supplier_name, a.supplier_url, a.component_type)
        found: list[Component] = []
        overrides = collect.load_px4_license_overrides(r)
        found += collect.collect_submodules(r, overrides)
        found += collect.collect_west(r)
        found += collect.collect_workflows(r)
        found += collect.collect_requirements(r)
        found += collect.collect_npm(r)
        docker = collect.collect_dockerfiles(r)
        if a.docker_inspect:
            for c in docker:
                collect.inspect_local_image(c)
        found += docker
        cmake_comps, finds = collect.collect_cmake(r)
        found += cmake_comps
        self.stats["collected_native"] = len(found)
        scanned = self.scanners()
        self.stats["collected_scanners"] = len(scanned)

        inv = Inventory()
        for c in found:
            inv.add(c)
        for c in scanned:
            inv.add(c)

        ros_pkgs, ros_deps = collect.collect_ros_packages(r, None)
        self.ros_edges: list[tuple[str, str]] = []
        if ros_pkgs:
            self.stitch_ros(inv, root, ros_pkgs, ros_deps, finds)
        self.npm_edges(inv)
        self.pin_from_project_locks(inv)
        if self.fetch is not None:
            self.resolve_registries(inv)
            if a.hash_artifacts and a.hash_git_archives:
                resolve.hash_git_archive(root, self.fetch, a.max_archive_mib << 20)
        comps = inv.all()
        # rebuild once more: resolution can pin unpinned components onto existing ones
        inv2 = Inventory()
        for c in comps:
            c.bom_ref = None
            inv2.add(c)
        comps = inv2.all()
        self.graph(root, comps)
        return root, comps

    def scanners(self) -> list[Component]:
        out = []
        given = dict(x.split("=", 1) for x in self.a.scanner_input)
        tools = [] if self.a.scanners in ("", "none") else [t.strip() for t in self.a.scanners.split(",") if t.strip()]
        work = Path(self.a.out_dir) / ".scanner-raw"
        for t in sorted(set(tools) | set(given)):
            try:
                if t in given:
                    path = Path(given[t])
                else:
                    binary = self.a.syft if t == "syft" else self.a.trivy
                    if not (Path(binary).is_file() or shutil.which(binary)):
                        self.log(f"{t} not found at {binary}; skipped")
                        continue
                    path = collect.run_scanner(t, binary, self.root_dir, work / f"{t}.cdx.json")
                doc = json.loads(path.read_text())
                for tc in ((doc.get("metadata") or {}).get("tools") or {}).get("components") or []:
                    if tc.get("name") in ("syft", "trivy"):
                        self.tools[tc["name"]] = tc.get("version", "")
                got = collect.import_cyclonedx(path, t)
                self.log(f"{t}: {len(got)} components")
                out += got
            except (RuntimeError, OSError, ValueError) as e:
                self.log(f"{t} failed: {e}")
        return out

    # ------------------------------------------------------------ ROS 2
    def stitch_ros(self, inv: Inventory, root: Component, pkgs: list[Component], deps, finds) -> None:
        distro = None if self.a.ros_distro == "auto" else self.a.ros_distro
        why = "--ros-distro"
        if distro is None:
            distro, why = detect_distro(self.root_dir)
        self.meta_props.append(("cra-robot:ros-distro", f"{distro or 'unknown'} ({why})"))
        ctx = None
        if distro and self.fetch is not None:
            ctx = resolve.load_ros_context(distro, self.fetch, self.a.rosdistro_commit)
            if ctx is None:
                self.log(f"ROS context for {distro} unavailable (offline cache empty or lookup failed)")
        if ctx:
            self.meta_props.append(("cra-robot:ros-platform", f"ubuntu {ctx.platform}"))
            for url, sha in ctx.sources:
                self.meta_props.append(("cra-robot:resolution-source", f"{url} sha256:{sha}"))
        own = {}
        for c in pkgs:
            c = inv.add(c)
            own[c.name] = c
        made: dict[str, list[Component]] = {}
        queue = collections.deque()
        for pname, keys in deps.items():
            for key, kinds in sorted(keys.items()):
                queue.append((own[pname], key, kinds, 0))
        # DDS middleware: the RMW the robot will load at runtime
        rmw_hints = collect.collect_rmw_hints(self.root_dir)
        rmws = set(rmw_hints) or {DEFAULT_RMW}
        for rmw in sorted(rmws):
            ev = rmw_hints.get(rmw) or [Evidence(f"REP 2000 / rmw_implementation ({distro or 'ROS 2'})", None,
                                                 "default RMW when RMW_IMPLEMENTATION is unset", "rmw")]
            queue.append((root, rmw, {"exec"}, 0, ev))
        seen_trans: set[str] = set()
        while queue:
            item = queue.popleft()
            src, key, kinds, depth = item[:4]
            extra_ev = item[4] if len(item) > 4 else []
            if key in own:
                if own[key] is not src:
                    src.depends_on.add(own[key].ref())
                continue
            if key not in made:
                made[key] = self.resolve_key(ctx, key, distro)
                for c in made[key]:
                    if key in finds:
                        c.evidence.extend(finds[key][:5])
                    if key in DDS_LIBS or key.startswith("rmw_"):
                        c.properties["cra-robot:role"] = "DDS / ROS 2 middleware"
            cs = []
            for c in made[key]:
                c.evidence.extend(extra_ev)
                c.contexts.add("runtime" if "exec" in kinds else ("test" if kinds <= {"test", "doc"} else "build"))
                runtime = "exec" in kinds
                if runtime:
                    c.scope = "required"
                elif c.scope is None:
                    c.scope = "excluded"
                c = inv.add(c)
                cs.append(c)
                src.depends_on.add(c.ref())
            made[key] = cs
            transitive = ctx and not self.a.no_transitive_ros and ("exec" in kinds or key in DDS_LIBS)
            if transitive and key in ctx.pkg_xml and key not in seen_trans and depth < 12:
                seen_trans.add(key)
                for k2, kinds2 in sorted(resolve.ros_release_deps(ctx, key).items()):
                    for c in cs:
                        queue.append((c, k2, kinds2, depth + 1))
        self.stats["ros_keys_total"] = len(made)
        self.stats["ros_keys_unresolved"] = sorted(k for k, v in made.items() if v and not v[0].purl)

    def resolve_key(self, ctx, key: str, distro: str | None) -> list[Component]:
        if ctx:
            if key in ctx.pkg_repo or resolve.ros_deb_name(ctx.distro, key) in ctx.ros_index:
                c = resolve.ros_package_component(ctx, key)
                if c:
                    c.evidence.append(Evidence(f"rosdistro {ctx.distro} cache", None, f"rosdep key {key} is a released ROS package", "rosdep"))
                    return [c]
            got = resolve.rosdep_apt_names(ctx, key)
            if got:
                kind, names = got
                out = []
                for n in names:
                    if kind == "apt":
                        c = resolve.ubuntu_component(ctx, n)
                        if c is None:
                            c = Component(name=n, sources={"rosdep"})
                            c.properties["cra-robot:resolution"] = f"rosdep maps {key} to apt {n}, not found in the Ubuntu {ctx.platform} main/universe indexes"
                    else:
                        from .model import make_purl, pypi_name
                        c = Component(name=pypi_name(n), purl=make_purl("pypi", pypi_name(n)), sources={"rosdep"})
                        c.supplier_name, c.supplier_url = "Python Package Index (distributor)", f"https://pypi.org/project/{pypi_name(n)}/"
                        c.properties["cra-robot:resolution"] = f"rosdep maps {key} to pip {n} (unpinned)"
                    c.evidence.append(Evidence(f"rosdep {key}", None, f"rosdep rule for ubuntu {ctx.platform}: {kind} {n}", "rosdep"))
                    c.properties["cra-robot:rosdep-key"] = key
                    out.append(c)
                return out
        c = Component(name=key, sources={"package.xml"})
        c.properties["cra-robot:rosdep-key"] = key
        c.properties["cra-robot:resolution"] = ("unresolved: not a released ROS package and no rosdep rule for this platform"
                                                if ctx else "unresolved: no rosdep/rosdistro data (offline or no ROS distribution)")
        c.bom_ref = f"cra-robot:rosdep/{key}"
        return [c]

    # ------------------------------------------------------------ npm graph
    def pin_from_project_locks(self, inv: Inventory) -> None:
        """An unpinned pip requirement whose package the same repository pins in its own
        lock (e.g. a uv/pip-compile output) is the same component: keep one entry at the
        locked version and record the loose declaration as extra evidence. Only when exactly
        one locked version satisfies the declared constraint; otherwise leave it unpinned."""
        from packaging.specifiers import InvalidSpecifier, SpecifierSet
        from packaging.version import InvalidVersion, Version
        pinned: dict[str, list[Component]] = {}
        loose: list[tuple[str, Component]] = []
        for k, c in inv.items.items():
            if not (c.purl or "").startswith("pkg:pypi/") or "#" in (c.purl or ""):
                continue
            if c.version:
                pinned.setdefault(purl_key(c.purl), []).append(c)
            else:
                loose.append((k, c))
        merged = 0
        for k, c in loose:
            cands = pinned.get(purl_key(c.purl), [])
            # every declaration of this package (one per requirement line) must accept the pin
            texts = {c.version_constraint or ""}
            for e in c.evidence:
                if e.source == "requirements" and e.note:
                    body = e.note.split(" ; ", 1)[0]
                    texts.add(body.split(" ", 1)[1] if " " in body else "")
            try:
                specs = [SpecifierSet(t) for t in texts]
            except InvalidSpecifier:
                continue
            ok = []
            for p in cands:
                try:
                    v = Version(p.version)
                except InvalidVersion:
                    continue
                if all(sp.contains(v, prereleases=True) for sp in specs):
                    ok.append(p)
            if len(ok) != 1:
                continue
            p = ok[0]
            locks = sorted({e.path for e in p.evidence if e.source == "requirements"})
            decl = sorted({f"{e.path}:{e.line} {e.note or ''}".strip() for e in c.evidence}) or ["(scanner)"]
            p.properties.setdefault("cra-robot:version-source", "pinned in the project's own requirement lock: " + ", ".join(locks or ["(scanner)"]))
            prev = p.properties.get("cra-robot:also-declared-unpinned", "")
            add = "; ".join(decl)
            p.properties["cra-robot:also-declared-unpinned"] = f"{prev}; {add}" if prev else add
            c.properties.pop("cra-robot:resolution", None)
            c.version_constraint = None
            merge_into(p, c)
            del inv.items[k]
            merged += 1
        self.stats["unpinned_pip_merged_into_project_lock"] = merged
        if merged:
            self.log(f"{merged} unpinned pip requirements matched the project's own lock pins")

    def npm_edges(self, inv: Inventory) -> None:
        by_lock: dict[str, dict[str, list[Component]]] = {}
        for c in inv.all():
            if c.purl and c.purl.startswith("pkg:npm/") and "npm-lock" in c.sources:
                for e in c.evidence:
                    if e.source == "npm-lock":
                        by_lock.setdefault(e.path, {}).setdefault(c.name, []).append(c)
        for lock, names in by_lock.items():
            for cs in names.values():
                for c in cs:
                    for dn in (c.properties.get("cra-robot:npm-deps") or "").split(","):
                        for t in names.get(dn, []):
                            if t is not c:
                                c.depends_on.add(t.ref())

    # ------------------------------------------------------------ registries
    def resolve_registries(self, inv: Inventory) -> None:
        f = self.fetch
        comps = inv.all()
        n = collections.Counter()
        for i, c in enumerate(comps):
            if self.a.verbose and i % 50 == 0:
                self.log(f"resolve {i}/{len(comps)} (requests {f.requests}, cache hits {f.cache_hits})")
            p = c.purl or ""
            if p.startswith("pkg:pypi/"):
                resolve.resolve_pypi(c, f, self.a.resolve_unpinned)
                n["pypi"] += 1
            elif p.startswith("pkg:npm/"):
                resolve.resolve_npm(c, f)
                n["npm"] += 1
            elif p.startswith("pkg:deb/ubuntu/"):
                resolve.resolve_deb_copyright(c, f)
                n["deb-copyright"] += 1
            elif p.startswith("pkg:github/") or p.startswith("pkg:gitlab/"):
                if self.a.hash_artifacts and self.a.hash_git_archives:
                    # one download gives the SHA-512 and the top-level licence file
                    resolve.hash_git_archive(c, f, self.a.max_archive_mib << 20)
                if c.properties.get("cra-robot:archive-read") != "yes":
                    resolve.resolve_git_license(c, f)
                n["git"] += 1
            if self.a.hash_artifacts:
                resolve.add_sha512(c, f)
                if self.a.hash_git_archives:
                    resolve.hash_git_archive(c, f, self.a.max_archive_mib << 20)
        self.stats["resolved_lookups"] = dict(n)
        self.stats["http_requests"] = f.requests
        self.stats["cache_hits"] = f.cache_hits

    # ------------------------------------------------------------ dependency graph
    def graph(self, root: Component, comps: list[Component]) -> None:
        refs = {c.ref(): c for c in comps}
        # ROS workspace packages hang off the root; npm packages of a lockfile hang off its in-repo project
        incoming = collections.Counter()
        for c in [root] + comps:
            c.depends_on = {d for d in c.depends_on if d in refs and d != c.ref()}
            for d in c.depends_on:
                incoming[d] += 1
        projects = {}
        for c in comps:
            if c.properties.get("cra-robot:in-repo") and c.purl and c.purl.startswith("pkg:npm/"):
                for e in c.evidence:
                    projects[str(Path(e.path).parent)] = c
        for c in comps:
            if incoming[c.ref()] or c.properties.get("cra-robot:in-repo") == "true" and False:
                continue
            parent = root
            if c.purl and c.purl.startswith("pkg:npm/") and not c.properties.get("cra-robot:in-repo"):
                for e in c.evidence:
                    pj = projects.get(str(Path(e.path).parent))
                    if pj is not None:
                        parent = pj
                        break
            if not incoming[c.ref()]:
                parent.depends_on.add(c.ref())
        # anything still unreachable (cycles) hangs off the root
        seen, stack = set(), [root.ref()]
        allc = {root.ref(): root, **refs}
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            stack.extend(allc[x].depends_on)
        for c in comps:
            if c.ref() not in seen:
                root.depends_on.add(c.ref())


def summarize(root: Component, comps: list[Component]) -> dict:
    n = len(comps)
    f = collections.Counter()
    for c in comps:
        f["version"] += bool(c.version)
        f["license"] += bool(c.license_declared or c.license_concluded)
        f["sha512"] += "SHA-512" in c.hashes
        f["filename"] += bool(c.filename)
        f["supplier_url"] += bool(c.supplier_url)
        f["purl"] += bool(c.purl)
    types = collections.Counter((c.purl or "nopurl").split("/")[0] for c in comps)
    scopes = collections.Counter(c.scope or "unset" for c in comps)
    found = collections.Counter(s for c in comps for s in c.sources)
    return {"components": n, "with_field": dict(f), "purl_types": dict(types), "scopes": dict(scopes), "found_by": dict(found)}


def run(args: argparse.Namespace) -> int:
    if args.from_dpkg:
        from . import dpkg
        return dpkg.run(args)
    if not args.path:
        print("cra-robot sbom: give a source tree PATH, or --from-dpkg STATUS for an installed image", file=sys.stderr)
        return 2
    root_dir = Path(args.path)
    if not root_dir.is_dir():
        print(f"cra-robot sbom: no such folder {root_dir}", file=sys.stderr)
        return 2
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    st = Stitcher(args)
    root, comps = st.run()
    comps.sort(key=lambda c: (c.purl or "", c.name, c.version or ""))
    stamp = ts(args.timestamp)
    meta = {"timestamp": stamp, "tools": st.tools, "author_name": args.author_name, "author_email": args.author_email,
            "properties": st.meta_props + [("cra-robot:source-path", str(root_dir.resolve()))]}
    cdx = to_cyclonedx(root, comps, meta)
    spdx = to_spdx(root, comps, meta)
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", root.name)
    (out / f"{base}.cdx.json").write_text(json.dumps(cdx, indent=1) + "\n")
    (out / f"{base}.spdx.json").write_text(json.dumps(spdx, indent=1) + "\n")
    rep = {"root": root.purl or root.name, "timestamp": stamp, **summarize(root, comps), **st.stats,
           "files": {"cyclonedx": str(out / f"{base}.cdx.json"), "spdx": str(out / f"{base}.spdx.json")}}
    (out / f"{base}.sbom-report.json").write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({k: rep[k] for k in ("components", "with_field", "purl_types", "files")}, indent=1))
    return 0
