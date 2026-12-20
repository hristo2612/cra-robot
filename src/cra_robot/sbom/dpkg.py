"""Installed-image SBOM from a robot image's `/var/lib/dpkg/status` (`cra-robot sbom --from-dpkg`).

The status file is the package database of the image itself: it records what is
installed, at which exact version and architecture, and from which source
package. Nothing here asks a live apt index, so the versions are the image's,
not today's archive's.

Rules (they match `dpkg-query -W -f '${Package} ${Version} ${Architecture}
${source:Package} ${source:Version}'`):
- A package counts when its dpkg status (the third word of `Status:`) is
  `installed`: `ii`, `hi` and `ri` (`deinstall ok installed`: marked for removal,
  its files still on disk). Config-files, half-installed, unpacked,
  half-configured, triggers-awaited/-pending and not-installed are left out.
- Multi-arch packages give one component per architecture.
- `Source: name (version)` gives the source package and version; with no version
  the source version is the package version; with no Source the source is the
  package itself.
- The status file carries no licences (they live in /usr/share/doc/*/copyright),
  so none are claimed.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from .. import __version__
from .model import Component, make_purl
from .write import to_cyclonedx, to_spdx, ts

_SOURCE_RE = re.compile(r"^\s*(\S+)(?:\s*\(\s*([^)\s]+)\s*\))?\s*$")
_DEP_RE = re.compile(r"^\s*([a-z0-9][a-z0-9+.\-]*)(?::([a-z0-9-]+))?")


def parse_status(text: str) -> list[dict]:
    """deb822 stanzas as dicts with lower-case field names; `_line` is the stanza's first line (1-based)."""
    out: list[dict] = []
    cur: dict | None = None
    last = None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip():
            if cur:
                out.append(cur)
            cur, last = None, None
            continue
        if line[0] in " \t":
            if cur is not None and last:
                cur[last] += "\n" + line[1:]
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        if cur is None:
            cur = {"_line": n}
        last = k.strip().lower()
        cur[last] = v.strip()
    if cur:
        out.append(cur)
    return out


def is_installed(s: dict) -> bool:
    w = (s.get("status") or "").split()
    return len(w) == 3 and w[2] == "installed" and bool(s.get("package")) and bool(s.get("version"))


def source_of(s: dict) -> tuple[str, str]:
    """(source package, source version) exactly as dpkg-query's ${source:Package} / ${source:Version}."""
    m = _SOURCE_RE.match(s.get("source") or "")
    if not m:
        return s["package"], s["version"]
    return m.group(1), m.group(2) or s["version"]


def read_os_release(p: Path) -> dict:
    d = {}
    for line in p.read_text(errors="replace").splitlines():
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"').strip("'")
    return d


def default_os_release(status: Path) -> Path | None:
    """<root>/etc/os-release (or <root>/usr/lib/os-release) next to <root>/var/lib/dpkg/status."""
    p = status.resolve()
    if p.parent.name == "dpkg" and p.parent.parent.name == "lib" and p.parent.parent.parent.name == "var":
        root = p.parents[3]
        for cand in (root / "etc" / "os-release", root / "usr" / "lib" / "os-release"):
            if cand.is_file():
                return cand
    return None


def _deps(field: str) -> list[list[tuple[str, str | None]]]:
    """Depends-style field -> groups of alternatives [(name, arch qualifier)]."""
    groups = []
    for part in (field or "").split(","):
        alts = []
        for alt in part.split("|"):
            m = _DEP_RE.match(alt.strip())
            if m:
                alts.append((m.group(1), m.group(2)))
        if alts:
            groups.append(alts)
    return groups


def components(stanzas: list[dict], distro_id: str, distro_q: str, status_label: str) -> list[Component]:
    comps: list[Component] = []
    for s in stanzas:
        if not is_installed(s):
            continue
        name, ver, arch = s["package"], s["version"], s.get("architecture") or ""
        src, sver = source_of(s)
        c = Component(name=name, version=ver, sources={"dpkg-status"},
                      purl=make_purl("deb", name, distro_id, ver, qualifiers={"arch": arch, "distro": distro_q}))
        c.bom_ref = c.purl
        c.properties["cra-robot:deb-source-package"] = src
        c.properties["cra-robot:deb-source-version"] = sver
        c.properties["cra-robot:dpkg-status"] = s.get("status", "")
        c.properties["cra-robot:provenance"] = "installed-image"
        c.properties["cra-robot:evidence"] = f"dpkg-status: {status_label} stanza at line {s['_line']}"
        if s.get("multi-arch"):
            c.properties["cra-robot:deb-multi-arch"] = s["multi-arch"]
        if s.get("installed-size"):
            c.properties["cra-robot:deb-installed-size-kib"] = s["installed-size"]
        if s.get("maintainer"):
            c.supplier_name = s["maintainer"].split("<", 1)[0].strip() or s["maintainer"]
        if (s.get("homepage") or "").startswith("http"):
            c.website = s["homepage"]
        if s.get("description"):
            c.description = s["description"].split("\n", 1)[0][:300]
        c.scope = "required"
        c.contexts.add("runtime")
        c.properties["cra-robot:license-source"] = ("not in the dpkg status file (licences are in "
                                                    f"/usr/share/doc/{name}/copyright inside the image)")
        c._stanza = s  # type: ignore[attr-defined]
        comps.append(c)
    # dependency edges between installed packages: same architecture first, then Architecture: all, then any
    by_name: dict[str, list[Component]] = {}
    for c in comps:
        by_name.setdefault(c.name, []).append(c)
        for pv in (c._stanza.get("provides") or "").split(","):  # type: ignore[attr-defined]
            m = _DEP_RE.match(pv.strip())
            if m and m.group(1) != c.name:
                by_name.setdefault(m.group(1), []).append(c)
    for c in comps:
        st = c._stanza  # type: ignore[attr-defined]
        arch = st.get("architecture") or ""
        for fld in ("pre-depends", "depends"):
            for alts in _deps(st.get(fld, "")):
                for dn, aq in alts:
                    cands = by_name.get(dn) or []
                    if not cands:
                        continue
                    want = aq if aq and aq not in ("any", "native") else arch

                    def rank(t: Component, want=want) -> int:
                        ta = t._stanza.get("architecture")  # type: ignore[attr-defined]
                        return 0 if ta == want else (1 if ta == "all" else 2)
                    pick = sorted(cands, key=lambda t: (rank(t), t.bom_ref or ""))[0]
                    if pick is not c:
                        c.depends_on.add(pick.ref())
                    break
    for c in comps:
        del c._stanza  # type: ignore[attr-defined]
    return comps


def run(args) -> int:
    status = Path(args.from_dpkg)
    if not status.is_file():
        print(f"cra-robot sbom: no such dpkg status file {status}", file=sys.stderr)
        return 2
    osr_path = Path(args.os_release) if args.os_release else default_os_release(status)
    if osr_path is None or not osr_path.is_file():
        print("cra-robot sbom: --from-dpkg needs the image's os-release (pass --os-release <root>/etc/os-release); "
              "without it the purl distro is unknown", file=sys.stderr)
        return 2
    osr = read_os_release(osr_path)
    distro_id = (osr.get("ID") or "").lower()
    if not distro_id:
        print(f"cra-robot sbom: {osr_path} has no ID", file=sys.stderr)
        return 2
    rel = osr.get("VERSION_ID") or osr.get("VERSION_CODENAME") or ""
    distro_q = f"{distro_id}-{rel}"
    raw = status.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    stanzas = parse_status(raw.decode("utf-8", errors="replace"))
    warnings = []
    label = "var/lib/dpkg/status" if str(status).endswith("var/lib/dpkg/status") else status.name
    comps = components(stanzas, distro_id, distro_q, label)
    comps.sort(key=lambda c: (c.name, c.purl or ""))
    if not comps:
        why = "it is empty" if not raw.strip() else ("it looks binary, not a dpkg status file" if b"\x00" in raw
                                                    else f"none of its {len(stanzas)} stanzas is an installed package")
        warnings.append(f"{status} lists no installed package: {why}")
    for w in warnings:
        print(f"cra-robot sbom: warning: {w}", file=sys.stderr)
    name = args.name or f"{distro_id}-{rel}-image"
    root = Component(name=name, version=args.product_version, ctype="operating-system" if args.component_type == "application"
                     else args.component_type, sources={"dpkg-status"})
    root.description = f"Installed image described from its dpkg status file ({osr.get('PRETTY_NAME') or distro_q})"
    if args.supplier_name or args.supplier_url:
        root.supplier_name, root.supplier_url = args.supplier_name, args.supplier_url
    root.bom_ref = f"cra-robot:image/{name}"
    for c in comps:
        root.depends_on.add(c.ref())
    stamp = ts(args.timestamp)
    states: dict[str, int] = {}
    for s in stanzas:
        w = (s.get("status") or "?").split()
        states[w[-1] if w else "?"] = states.get(w[-1] if w else "?", 0) + 1
    meta = {"timestamp": stamp, "tools": {}, "author_name": args.author_name, "author_email": args.author_email,
            "lifecycle": "post-build",
            "properties": [("cra-robot:provenance", "installed-image"),
                           ("cra-robot:dpkg-status-sha256", sha),
                           ("cra-robot:dpkg-status-file", label),
                           ("cra-robot:os-release", osr.get("PRETTY_NAME") or distro_q),
                           ("cra-robot:version-source", "the image's own dpkg status database; no apt index was read")]}
    cdx = to_cyclonedx(root, comps, meta)
    spdx = to_spdx(root, comps, meta)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", name)
    (out / f"{base}.cdx.json").write_text(json.dumps(cdx, indent=1) + "\n")
    (out / f"{base}.spdx.json").write_text(json.dumps(spdx, indent=1) + "\n")
    rep = {"root": name, "timestamp": stamp, "provenance": "installed-image", "dpkg_status_sha256": sha,
           "stanzas": len(stanzas), "states": states, "components": len(comps),
           "architectures": sorted({m.group(1) for c in comps if c.purl for m in [re.search(r"[?&]arch=([^&#]+)", c.purl)] if m}),
           "warnings": warnings,
           "tool": f"cra-robot {__version__}",
           "files": {"cyclonedx": str(out / f"{base}.cdx.json"), "spdx": str(out / f"{base}.spdx.json")}}
    (out / f"{base}.sbom-report.json").write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({k: rep[k] for k in ("components", "stanzas", "states", "files")}, indent=1))
    return 0
