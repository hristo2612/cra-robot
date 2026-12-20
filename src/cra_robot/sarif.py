"""SARIF 2.1.0 output for GitHub code scanning (`audit-sros2 --sarif`, `vex --sarif`).

One log, one run, tool `cra-robot`. Every rule has a short description and
help text; every result has a level, a message, a location and a
`partialFingerprints` entry that depends only on the finding itself (rule and
location relative to the scanned folder, or rule and package URL), never on
where the inputs sit on disk, so the same finding keeps its fingerprint
between runs and machines.

- audit-sros2: one result per (case, code), the same unit as the JSON report.
  Its location is the first file the code fired on, relative to PATH, with the
  line that holds the setting when one can be found (else line 1). A missing
  signed document (.p7s) points at the .xml it should sign. Further places go
  to relatedLocations.
- vex: one result per (vulnerability, component). The logical location is the
  component's package URL; the physical location is where the SBOM says the
  component was declared (else the SBOM file itself). A rule per vulnerability
  lists every alias in properties.aliases. Pairs recorded as not_affected are
  level `note`; open pairs are `error` when OSV's severity is 7.0 or more, else
  `warning`.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import __version__

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def _fp(*parts: str) -> dict:
    return {"craRobotFindingHash/v1": hashlib.sha256("\x1f".join(parts).encode("utf-8", "backslashreplace")).hexdigest()}


def _log(rules: list[dict], results: list[dict], automation: str) -> dict:
    return {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "cra-robot", "version": __version__, "semanticVersion": __version__,
                                "rules": rules}},
            "automationDetails": {"id": f"cra-robot/{automation}/"},
            "invocations": [{"executionSuccessful": True}],
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    }


def write(path: Path | str, doc: dict) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


# ------------------------------------------------------------------ audit-sros2

# level, GitHub security-severity, what to do
SROS2_RULES: dict[str, tuple[str, str, str]] = {
    "SROS2-PERM-WILDCARD": ("warning", "5.0", "Replace wildcard topics and partitions in the enclave's allow rules with the exact names it needs."),
    "SROS2-PERM-DEFAULT-ALLOW": ("error", "8.0", "End the grant in <default>DENY</default> and allow only the named topics."),
    "SROS2-GRANT-EXPIRED": ("error", "7.0", "Re-issue the permissions with a validity that covers the deployment and sign them again."),
    "SROS2-GOV-NO-ENCRYPT": ("error", "8.0", "Set the protection kinds of the governance rule to ENCRYPT (or at least SIGN) and re-sign governance."),
    "SROS2-GOV-NO-AUTH": ("error", "8.5", "Set allow_unauthenticated_participants to false and enable_join_access_control to true, then re-sign."),
    "SROS2-GOV-NO-ACCESS-CONTROL": ("error", "8.0", "Enable read and write access control on every topic rule, then re-sign governance."),
    "SROS2-CERT-EXPIRED": ("error", "7.0", "Issue a new certificate (and the keys that depend on it) before deploying."),
    "SROS2-CERT-EXPIRING": ("warning", "4.0", "Plan the certificate renewal: it expires within 30 days of the reference date."),
    "SROS2-P7S-MISSING": ("error", "7.5", "Sign the document with the permissions CA (ros2 security create_permission / create_enclave)."),
    "SROS2-P7S-MISMATCH": ("error", "7.5", "Re-sign the XML with the keystore's permissions CA so the .p7s signs exactly the document beside it."),
    "SROS2-ENV-DISABLED": ("error", "9.0", "Set ROS_SECURITY_ENABLE=true in every runtime context of the robot."),
    "SROS2-ENV-PERMISSIVE": ("warning", "6.5", "Set ROS_SECURITY_STRATEGY=Enforce so a node without valid security files does not start."),
    "SROS2-ENV-KEYSTORE-MISMATCH": ("warning", "6.0", "Point ROS_SECURITY_KEYSTORE and the enclave at this project's keystore."),
    "SROS2-KEY-PERMS": ("error", "7.5", "Make private keys readable by their owner only (mode 0600 or stricter)."),
}

# patterns that find the line holding the setting a code is about (first match wins)
LINE_HINTS: dict[str, list[str]] = {
    "SROS2-ENV-DISABLED": [r"ROS_SECURITY_ENABLE"],
    "SROS2-ENV-PERMISSIVE": [r"ROS_SECURITY_STRATEGY", r"ROS_SECURITY_ENABLE"],
    "SROS2-ENV-KEYSTORE-MISMATCH": [r"ROS_SECURITY_KEYSTORE", r"ROS_SECURITY_ENCLAVE", r"--enclave", r"enclave"],
    "SROS2-GOV-NO-ENCRYPT": [r"protection_kind>\s*NONE", r"protection_kind>\s*SIGN", r"protection_kind", r"<enable_\w*protection>\s*false"],
    "SROS2-GOV-NO-AUTH": [r"allow_unauthenticated_participants>\s*true", r"enable_join_access_control>\s*false",
                          r"allow_unauthenticated_participants", r"enable_join_access_control"],
    "SROS2-GOV-NO-ACCESS-CONTROL": [r"enable_(read|write)_access_control>\s*false", r"access_control"],
    "SROS2-PERM-WILDCARD": [r"<(topic|partition)>[^<]*[*?\[]", r"[*?]"],
    "SROS2-PERM-DEFAULT-ALLOW": [r"<default>\s*ALLOW"],
    "SROS2-GRANT-EXPIRED": [r"<not_after>"],
    "SROS2-CERT-EXPIRED": [r"-----BEGIN CERTIFICATE"],
    "SROS2-CERT-EXPIRING": [r"-----BEGIN CERTIFICATE"],
}


def _line(path: Path, code: str) -> int:
    try:
        lines = path.read_bytes().decode("utf-8", "replace").splitlines()
    except OSError:
        return 1
    for pat in LINE_HINTS.get(code, []):
        rx = re.compile(pat, re.I)
        for i, text in enumerate(lines, 1):
            if rx.search(text):
                return i
    return 1


def _safe_rel(rel: str) -> bool:
    return (bool(rel) and not rel.startswith("/") and ".." not in rel.split("/") and not re.match(r"^[a-z][a-z0-9+.-]*:", rel, re.I)
            and not re.search(r"\s", rel))


def _path_occurrence(c: dict) -> dict | None:
    """The first evidence occurrence that is a relative file path (never "rosdep <key>" or similar)."""
    occs = [o for o in (c.get("evidence") or {}).get("occurrences") or [] if _safe_rel(str(o.get("location") or ""))]
    occs.sort(key=lambda o: not str(o["location"]).endswith("package.xml"))
    return occs[0] if occs else None


def _declaring_files(sbom: dict) -> dict[str, dict]:
    """bom-ref -> the occurrence (a file in the repository) of the nearest component that pulls it in,
    found by walking the dependency graph upwards; package.xml wins over other files at the same distance."""
    comps = {c.get("bom-ref"): c for c in [*_components(sbom), (sbom.get("metadata") or {}).get("component") or {}] if c.get("bom-ref")}
    parents: dict[str, list[str]] = {}
    for d in sbom.get("dependencies") or []:
        for t in d.get("dependsOn") or []:
            parents.setdefault(t, []).append(d.get("ref"))
    memo: dict[str, dict | None] = {}

    def find(ref: str) -> dict | None:
        if ref in memo:
            return memo[ref]
        memo[ref] = None
        seen, frontier = {ref}, [ref]
        while frontier:
            hits = [o for o in (_path_occurrence(comps.get(r) or {}) for r in frontier) if o]
            if hits:
                hits.sort(key=lambda o: not str(o["location"]).endswith("package.xml"))
                memo[ref] = hits[0]
                break
            nxt = []
            for r in frontier:
                for p in parents.get(r, []):
                    if p not in seen:
                        seen.add(p)
                        nxt.append(p)
            frontier = sorted(nxt)
        return memo[ref]
    return {r: find(r) for r in comps}


def _existing(case_dir: Path, rel: str) -> str | None:
    """The file a finding is about, as an existing path relative to the case. A missing or dangling
    .p7s points at the .xml it should sign; failing that, at an existing file in the same folder."""
    rel = rel.replace("\\", "/")
    if _safe_rel(rel) and (case_dir / rel).is_file():
        return rel
    if rel.endswith(".p7s"):
        xml = rel[:-4] + ".xml"
        if _safe_rel(xml) and (case_dir / xml).is_file():
            return xml
    folder = (case_dir / rel).parent if _safe_rel(rel) else case_dir
    while True:
        if folder.is_dir():
            files = sorted(p for p in folder.iterdir() if p.is_file())
            if files:
                return files[0].relative_to(case_dir).as_posix()
        if folder == case_dir or case_dir not in folder.parents:
            return None
        folder = folder.parent


def sros2_log(reports, root: Path, suite: bool, base_prefix: str = "") -> dict:
    """base_prefix: PATH's own location below the folder the paths should start from (see --sarif-root)."""
    from .sros2.codes import CODES
    order = list(CODES)
    rule_ids = [c for c in order if any(h.code == c for r in reports for h in r.hits)]
    rules = []
    for code in rule_ids:
        level, sev, fix = SROS2_RULES.get(code, ("warning", "5.0", "Review the finding."))
        rules.append({"id": code, "name": "".join(w.capitalize() for w in code.lower().split("-")),
                      "shortDescription": {"text": CODES[code]},
                      "fullDescription": {"text": CODES[code]},
                      "help": {"text": f"{CODES[code]} Fix: {fix}", "markdown": f"{CODES[code]}\n\n**Fix:** {fix}"},
                      "defaultConfiguration": {"level": level},
                      "properties": {"tags": ["security", "sros2", "ros2", "cra-annex-i"], "security-severity": sev,
                                     "precision": "high"}})
    index = {c: i for i, c in enumerate(rule_ids)}
    results = []
    for rep in reports:
        case_dir = root / rep.name if suite else root
        prefix = base_prefix + (f"{rep.name}/" if suite else "")
        for code in order:
            hits = [h for h in rep.hits if h.code == code]
            if not hits:
                continue
            locs = []
            for h in hits:
                rel = _existing(case_dir, h.file)
                if rel is None:
                    continue
                loc = {"physicalLocation": {"artifactLocation": {"uri": prefix + rel},
                                            "region": {"startLine": _line(case_dir / rel, code)}},
                       "message": {"text": f"{h.file}: {h.detail}"}}
                if loc not in locs:
                    locs.append(loc)
            if not locs:
                continue
            primary = locs[0]
            uri = primary["physicalLocation"]["artifactLocation"]["uri"]
            evidence = []
            for h in hits:
                e = f"{h.file}: {h.detail}"
                if e not in evidence:
                    evidence.append(e)
            res = {"ruleId": code, "ruleIndex": index[code], "level": SROS2_RULES.get(code, ("warning",))[0],
                   "message": {"text": f"{CODES[code]} Case {rep.name}: " + "; ".join(evidence)[:2000]},
                   "locations": [{"physicalLocation": primary["physicalLocation"]}],
                   "partialFingerprints": _fp("sros2", code, uri)}
            related = [dict(l, id=i) for i, l in enumerate(locs[1:], 1)]
            if related:
                res["relatedLocations"] = related
            results.append(res)
    return _log(rules, results, "audit-sros2")


# ------------------------------------------------------------------ vex

def _components(doc: dict):
    stack = list(doc.get("components") or [])
    while stack:
        c = stack.pop(0)
        if isinstance(c, dict):
            yield c
            stack.extend(c.get("components") or [])


def vex_log(sbom: dict, sbom_name: str, openvex: dict, cdx_vex: dict, automation: str = "vex") -> dict:
    by_purl: dict[str, dict] = {}
    for c in _components(sbom):
        if c.get("purl"):
            by_purl.setdefault(c["purl"], c)
    info = {v.get("id"): v for v in cdx_vex.get("vulnerabilities") or []}
    declared = _declaring_files(sbom)
    rules: dict[str, dict] = {}
    results: dict[tuple[str, str], dict] = {}
    for st in openvex.get("statements") or []:
        pid = (st.get("vulnerability") or {}).get("name")
        aliases = set((st.get("vulnerability") or {}).get("aliases") or [])
        status = st.get("status")
        for prod in st.get("products") or []:
            for sub in prod.get("subcomponents") or [{"@id": prod.get("@id")}]:
                purl = sub.get("@id")
                if not pid or not purl or (pid, purl) in results:
                    continue
                v = info.get(pid) or {}
                desc = (v.get("description") or "").strip()
                score = None
                for r in v.get("ratings") or []:
                    if isinstance(r.get("score"), (int, float)):
                        score = float(r["score"])
                        break
                rule = rules.get(pid)
                if rule is None:
                    rule = {"id": pid, "shortDescription": {"text": (desc.splitlines()[0][:200] if desc else f"Known vulnerability {pid}")},
                            "help": {"text": (desc[:1500] + "\n\n" if desc else "") +
                                     f"OSV record: https://osv.dev/vulnerability/{pid}. Triage it and record the outcome in the VEX "
                                     "documents (OpenVEX / CycloneDX VEX) cra-robot wrote beside this file."},
                            "helpUri": f"https://osv.dev/vulnerability/{pid}",
                            "properties": {"tags": ["security", "vulnerability", "cra-annex-i"], "aliases": []}}
                    if desc:
                        rule["fullDescription"] = {"text": desc[:1000]}
                    if score is not None:
                        rule["properties"]["security-severity"] = f"{score:.1f}"
                    rules[pid] = rule
                rule["properties"]["aliases"] = sorted(set(rule["properties"]["aliases"]) | aliases)
                comp = by_purl.get(purl) or {}
                if status == "not_affected":
                    level = "note"
                elif score is not None and score >= 7.0:
                    level = "error"
                else:
                    level = "warning"
                why = st.get("impact_statement") or st.get("status_notes") or ""
                name = f"{comp.get('name') or purl} {comp.get('version') or ''}".strip()
                occ = _path_occurrence(comp) or declared.get(comp.get("bom-ref"))
                if occ:
                    phys = {"artifactLocation": {"uri": str(occ["location"])}}
                    if isinstance(occ.get("line"), int) and occ["line"] >= 1:
                        phys["region"] = {"startLine": occ["line"]}
                else:
                    phys = {"artifactLocation": {"uri": sbom_name}}
                results[(pid, purl)] = {
                    "ruleId": pid, "level": level,
                    "message": {"text": f"{pid} affects {name} ({purl}). VEX status: {status}. {why}".strip()},
                    "locations": [{"physicalLocation": phys,
                                   "logicalLocations": [{"fullyQualifiedName": purl, "kind": "package"}]}],
                    "partialFingerprints": _fp("vex", pid, purl),
                    "properties": {"vexStatus": status, "purl": purl}}
    rule_list = [rules[k] for k in sorted(rules)]
    index = {r["id"]: i for i, r in enumerate(rule_list)}
    out = []
    for key in sorted(results):
        r = results[key]
        r["ruleIndex"] = index[r["ruleId"]]
        out.append(r)
    return _log(rule_list, out, automation)
