"""`cra-robot diff OLD_DIR NEW_DIR`: compliance drift between two evidence bundles.

A bundle is the folder `cra-robot sbom/vex/audit-sros2` wrote for one product:
exactly one `<name>.cdx.json` (not counting `*.vex.cdx.json`), and optionally
`<name>.openvex.json`, `<name>.sros2-findings.json` (the audit-sros2 JSON
array) and `<name>.bsi-v2.json` (raw `sbomqs compliance --bsi-v2 --json`). A
missing optional file is an empty set (BSI: null).

What is compared (deterministic, sorted output):
- components, keyed by package URL without its `@version` (qualifiers and
  subpath kept as written), or `name:<name>` without a purl; nested components
  count. added / removed / changed version / licence list changed.
- vulnerabilities open in OpenVEX (`affected` or `under_investigation`), as
  (id, subcomponent @id) pairs (the product @id when it has no subcomponents):
  new = open only in NEW; resolved = open in OLD and not open in NEW.
- SROS2 findings as (code, file): new and fixed.
- BSI TR-03183-2 v2 score as a percentage, round(100 x total / max, 2), and the
  delta.

A regression is any new open vulnerability, any new SROS2 finding, or a BSI
score drop. `--fail-on-regression` makes that exit 1 (for CI gates); the
output is the same either way. JSON (default) or a Markdown PR comment.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

OPEN = {"affected", "under_investigation"}
_PURL = re.compile(r"^(pkg:[^@?#]+)(@[^?#]*)?(\?[^#]*)?(#.*)?$")


def configure(p: argparse.ArgumentParser) -> None:
    p.add_argument("old", metavar="OLD_DIR", help="earlier evidence bundle (folder with one <name>.cdx.json)")
    p.add_argument("new", metavar="NEW_DIR", help="later evidence bundle")
    p.add_argument("--format", choices=("json", "markdown"), default="json",
                   help="json (default) or markdown (a pull-request comment)")
    p.add_argument("--fail-on-regression", action="store_true",
                   help="exit 1 when there is a regression (new open vulnerability, new SROS2 finding, or a lower BSI score)")
    p.add_argument("-o", "--output", metavar="FILE", help="also write the result to FILE")


class BundleError(ValueError):
    pass


def comp_key(c: dict) -> str:
    p = c.get("purl")
    if p:
        m = _PURL.match(p)
        return (m.group(1) + (m.group(3) or "") + (m.group(4) or "")) if m else p
    return "name:" + (c.get("name") or "")


def licences(c: dict) -> list[str]:
    out = []
    for entry in c.get("licenses") or []:
        if "expression" in entry:
            out.append(entry["expression"])
        else:
            lic = entry.get("license") or {}
            out.append(lic.get("id") or lic.get("name") or "")
    return sorted(out)


def _all_components(doc: dict) -> list[dict]:
    out, stack = [], list(doc.get("components") or [])
    while stack:
        c = stack.pop()
        if not isinstance(c, dict):
            continue
        out.append(c)
        stack.extend(c.get("components") or [])
    return out


def repeated_keys(doc: dict) -> set[str]:
    """Keys that more than one version of a package shares inside one SBOM (lodash 4.17.11 beside 4.17.21)."""
    seen: dict[str, set] = {}
    for c in _all_components(doc):
        seen.setdefault(comp_key(c), set()).add(c.get("version"))
    return {k for k, vs in seen.items() if len(vs) > 1}


def components(doc: dict, versioned: set[str] = frozenset()) -> dict[str, dict]:
    """key -> component. A key in `versioned` (repeated in either bundle) is keyed with its version too,
    so a second installed version is an addition, not hidden behind the first."""
    out: dict[str, dict] = {}
    for c in _all_components(doc):
        k = comp_key(c)
        if k in versioned:
            k = c.get("purl") or f"{k}@{c.get('version')}"
        out[k] = c
    return out


def open_vulns(vex: dict | None) -> set[tuple[str, str]]:
    return set(open_vuln_names(vex))


def open_vuln_names(vex: dict | None) -> dict[tuple[str, str], set[str]]:
    """(vulnerability name, component) -> the name plus its aliases, for every open statement."""
    s: dict[tuple[str, str], set[str]] = {}
    for st in (vex or {}).get("statements") or []:
        if st.get("status") not in OPEN:
            continue
        v = st.get("vulnerability") or {}
        vid = v.get("name")
        names = {vid, *(v.get("aliases") or [])} - {None, ""}
        for prod in st.get("products") or []:
            for sc in (prod.get("subcomponents") or []) or [prod]:
                s.setdefault((vid, sc.get("@id")), set()).update(names)
    return s


def _only_in(a: dict[tuple[str, str], set[str]], b: dict[tuple[str, str], set[str]]) -> set[tuple[str, str]]:
    """Pairs of `a` with no pair in `b` on the same component that shares a name or alias
    (OSV adds CVE aliases over time, so GHSA-x in one run and CVE-y in the next are one finding)."""
    by_comp: dict[str, list[set[str]]] = {}
    for (_, comp), names in b.items():
        by_comp.setdefault(comp, []).append(names)
    return {k for k, names in a.items() if not any(names & other for other in by_comp.get(k[1], []))}


def sros2_pairs(findings: list | None) -> set[tuple[str, str]]:
    return {(f.get("code"), f.get("file")) for f in findings or [] if isinstance(f, dict)}


def bsi_pct(doc: dict | None) -> float | None:
    if not doc:
        return None
    s = doc.get("summary") or {}
    try:
        return round(100.0 * float(s["total_score"]) / float(s["max_score"]), 2)
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return None


def load_bundle(d: Path) -> dict:
    if not d.is_dir():
        raise BundleError(f"{d} is not a folder")
    sboms = sorted(p for p in d.glob("*.cdx.json") if not p.name.endswith(".vex.cdx.json"))
    if len(sboms) != 1:
        raise BundleError(f"{d} must hold exactly one <name>.cdx.json (found {len(sboms)})")
    name = sboms[0].name[: -len(".cdx.json")]

    def read(suffix: str):
        f = d / f"{name}{suffix}"
        if not f.exists():
            return None
        try:
            return json.loads(f.read_text())
        except ValueError as e:
            raise BundleError(f"{f} is not JSON: {e}") from e
    try:
        cdx = json.loads(sboms[0].read_text())
    except ValueError as e:
        raise BundleError(f"{sboms[0]} is not JSON: {e}") from e
    return {"name": name, "cdx": cdx, "vex": read(".openvex.json"), "sros2": read(".sros2-findings.json"), "bsi": read(".bsi-v2.json")}


def diff(old: dict, new: dict) -> dict:
    rep = repeated_keys(old["cdx"]) | repeated_keys(new["cdx"])
    oc, nc = components(old["cdx"], rep), components(new["cdx"], rep)
    added = sorted(({"key": k, "name": nc[k].get("name"), "version": nc[k].get("version")} for k in nc.keys() - oc.keys()),
                   key=lambda x: x["key"])
    removed = sorted(({"key": k, "name": oc[k].get("name"), "version": oc[k].get("version")} for k in oc.keys() - nc.keys()),
                     key=lambda x: x["key"])
    both = oc.keys() & nc.keys()
    changed = sorted(({"key": k, "name": nc[k].get("name"), "old_version": oc[k].get("version"), "new_version": nc[k].get("version")}
                      for k in both if oc[k].get("version") != nc[k].get("version")), key=lambda x: x["key"])
    lic = sorted(({"key": k, "name": nc[k].get("name"), "old": licences(oc[k]), "new": licences(nc[k])}
                  for k in both if licences(oc[k]) != licences(nc[k])), key=lambda x: x["key"])
    ov, nv = open_vuln_names(old["vex"]), open_vuln_names(new["vex"])
    os_, ns_ = sros2_pairs(old["sros2"]), sros2_pairs(new["sros2"])
    bo, bn = bsi_pct(old["bsi"]), bsi_pct(new["bsi"])
    delta = round(bn - bo, 2) if bo is not None and bn is not None else None
    key2 = lambda t: (str(t[0]), str(t[1]))
    new_v = [{"id": a, "component": b} for a, b in sorted(_only_in(nv, ov), key=key2)]
    res_v = [{"id": a, "component": b} for a, b in sorted(_only_in(ov, nv), key=key2)]
    new_s = [{"code": a, "file": b} for a, b in sorted(ns_ - os_, key=key2)]
    fix_s = [{"code": a, "file": b} for a, b in sorted(os_ - ns_, key=key2)]
    reasons = []
    if new_v:
        reasons.append(f"{len(new_v)} new open vulnerabilit{'y' if len(new_v) == 1 else 'ies'}")
    if new_s:
        reasons.append(f"{len(new_s)} new SROS2 finding{'s' if len(new_s) != 1 else ''}")
    if delta is not None and delta < 0:
        reasons.append(f"BSI TR-03183-2 score fell by {-delta:.2f} points")
    return {"old": old["name"], "new": new["name"],
            "components": {"added": added, "removed": removed, "changed": changed, "license_changed": lic},
            "vulnerabilities": {"new": new_v, "resolved": res_v},
            "sros2": {"new": new_s, "fixed": fix_s},
            "bsi": {"old_pct": bo, "new_pct": bn, "delta_pct": delta},
            "regression": bool(reasons), "regression_reasons": reasons,
            "counts": {"components_old": len(oc), "components_new": len(nc), "open_vulnerabilities_old": len(ov),
                       "open_vulnerabilities_new": len(nv), "sros2_findings_old": len(os_), "sros2_findings_new": len(ns_)}}


def _md_cell(s) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def _signed(x) -> str:
    return "" if x is None else f"{x:+.2f}"


def markdown(d: dict) -> str:
    out = ["# cra-robot diff: REGRESSION" if d["regression"] else "# cra-robot diff: no regression", ""]
    if d["regression"]:
        out += [f"Regression: {'; '.join(d['regression_reasons'])}.", ""]
    else:
        out += ["No new open vulnerability, no new SROS2 finding and no lower BSI score.", ""]
    c, v, s, b = d["components"], d["vulnerabilities"], d["sros2"], d["bsi"]
    out += ["| | Old | New | Change |", "|---|---|---|---|",
            f"| Components | {d['counts']['components_old']} | {d['counts']['components_new']} | "
            f"+{len(c['added'])} / -{len(c['removed'])} / {len(c['changed'])} version changes |",
            f"| Open vulnerabilities (OpenVEX) | {d['counts']['open_vulnerabilities_old']} | {d['counts']['open_vulnerabilities_new']} | "
            f"{len(v['new'])} new / {len(v['resolved'])} resolved |",
            f"| SROS2 findings | {d['counts']['sros2_findings_old']} | {d['counts']['sros2_findings_new']} | "
            f"{len(s['new'])} new / {len(s['fixed'])} fixed |",
            f"| BSI TR-03183-2 v2 score | {_md_cell(b['old_pct'])} | {_md_cell(b['new_pct'])} | {_signed(b['delta_pct'])} |", ""]

    def section(title: str, header: str, rows: list[str]):
        if rows:
            out.extend([f"## {title}", "", header, "|" + "---|" * header.count("|", 1), *rows, ""])
    section("New open vulnerabilities", "| Vulnerability | Component |",
            [f"| {_md_cell(x['id'])} | `{_md_cell(x['component'])}` |" for x in v["new"]])
    section("New SROS2 findings", "| Code | File |", [f"| {_md_cell(x['code'])} | `{_md_cell(x['file'])}` |" for x in s["new"]])
    section("Resolved vulnerabilities", "| Vulnerability | Component |",
            [f"| {_md_cell(x['id'])} | `{_md_cell(x['component'])}` |" for x in v["resolved"]])
    section("Fixed SROS2 findings", "| Code | File |", [f"| {_md_cell(x['code'])} | `{_md_cell(x['file'])}` |" for x in s["fixed"]])
    section("Added components", "| Component | Version | Key |",
            [f"| {_md_cell(x['name'])} | {_md_cell(x['version'])} | `{_md_cell(x['key'])}` |" for x in c["added"]])
    section("Removed components", "| Component | Version | Key |",
            [f"| {_md_cell(x['name'])} | {_md_cell(x['version'])} | `{_md_cell(x['key'])}` |" for x in c["removed"]])
    section("Changed versions", "| Component | Old | New | Key |",
            [f"| {_md_cell(x['name'])} | {_md_cell(x['old_version'])} | {_md_cell(x['new_version'])} | `{_md_cell(x['key'])}` |"
             for x in c["changed"]])
    section("Changed licences", "| Component | Old | New |",
            [f"| {_md_cell(x['name'])} | {_md_cell(', '.join(x['old']))} | {_md_cell(', '.join(x['new']))} |" for x in c["license_changed"]])
    out.append(f"_cra-robot diff of `{_md_cell(d['old'])}` (old) and `{_md_cell(d['new'])}` (new). Vulnerability statuses are "
               "automated triage until an analyst reviews them._")
    return "\n".join(out) + "\n"


def run(args: argparse.Namespace) -> int:
    try:
        old, new = load_bundle(Path(args.old)), load_bundle(Path(args.new))
    except BundleError as e:
        print(f"cra-robot diff: {e}", file=sys.stderr)
        return 2
    d = diff(old, new)
    text = markdown(d) if args.format == "markdown" else json.dumps(d, indent=1) + "\n"
    sys.stdout.write(text)
    if args.output:
        Path(args.output).write_text(text)
    if d["regression"]:
        print(f"cra-robot diff: regression: {'; '.join(d['regression_reasons'])}", file=sys.stderr)
    return 1 if (d["regression"] and args.fail_on_regression) else 0
