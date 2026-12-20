"""Assemble the technical file: collect evidence, judge each requirement, render.

Status words:
- EVIDENCE: a linked artifact directly supports the requirement.
- PARTIAL: some linked evidence, and the row names what is still missing.
- GAP: nothing found by this tool's checks; the row says what it looked for.
Nothing here ever says a product meets a requirement: the rows say what files
exist and what they show.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import evidence as ev
from .doc import H, P, UL, Code, Comment, Doc, Ext, Link, Strong, Table
from .regs import CHECKED, CRA, CRA_DATES, CRA_URL, GROUPS, MR, MR_DATES, MR_URL, OJ_SOURCES, REQS, SOURCE_NOTE

EVIDENCE, PARTIAL, GAP = "EVIDENCE", "PARTIAL", "GAP"

SROS2_ACCESS = {"SROS2-PERM-WILDCARD", "SROS2-PERM-DEFAULT-ALLOW", "SROS2-GRANT-EXPIRED", "SROS2-GOV-NO-AUTH",
                "SROS2-GOV-NO-ACCESS-CONTROL", "SROS2-CERT-EXPIRED", "SROS2-CERT-EXPIRING", "SROS2-KEY-PERMS",
                "SROS2-ENV-KEYSTORE-MISMATCH"}
SROS2_CONFID = {"SROS2-GOV-NO-ENCRYPT", "SROS2-ENV-DISABLED", "SROS2-ENV-PERMISSIVE", "SROS2-KEY-PERMS"}
SROS2_INTEGRITY = {"SROS2-P7S-MISSING", "SROS2-P7S-MISMATCH", "SROS2-GOV-NO-ENCRYPT"}
SROS2_DEFAULT = {"SROS2-ENV-DISABLED", "SROS2-ENV-PERMISSIVE", "SROS2-PERM-DEFAULT-ALLOW"}


@dataclass
class Row:
    status: str
    shows: list
    links: list = field(default_factory=list)


@dataclass
class Facts:
    """What the evidence says, each value read from a copied, linked file."""

    product: str
    manufacturer: str | None
    purpose: str | None
    stamp: str
    bundle: dict = field(default_factory=dict)  # kind -> Item
    bundle_missing: list = field(default_factory=list)
    sbom: dict | None = None
    spdx: dict | None = None
    sbom_report: dict | None = None
    openvex: dict | None = None
    vex_cdx: dict | None = None
    osv: dict | None = None
    osv_source: dict | None = None
    vex_report: dict | None = None
    sros2: list | None = None
    policy: list = field(default_factory=list)  # Items
    security_docs: list = field(default_factory=list)
    ci: list = field(default_factory=list)
    dep_update: list = field(default_factory=list)
    docker: list = field(default_factory=list)
    licenses: list = field(default_factory=list)
    readme: list = field(default_factory=list)
    hardening: list = field(default_factory=list)  # (Item, [(line, term)])
    notes: list = field(default_factory=list)


# ------------------------------------------------------------- collection

def collect(repo: Path, bundle: Path, store: ev.Store, sros2_file: Path | None, args) -> tuple[str, Facts]:
    base, files, notes = ev.discover_bundle(bundle, [repo.name, bundle.name])
    name = base or repo.name
    f = Facts(product=args.product_name or "", manufacturer=args.manufacturer, purpose=args.intended_purpose, stamp=args.timestamp)
    f.notes += notes
    if sros2_file is not None:
        if sros2_file.is_file():
            files["sros2"] = sros2_file
        else:
            f.notes.append(f"--sros2-findings file {sros2_file.name} does not exist; treated as missing")
    for kind, suffix, label in ev.BUNDLE_KINDS:
        p = files.get(kind)
        if not p:
            f.bundle_missing.append((kind, suffix, label))
            continue
        external = kind == "sros2" and p == sros2_file
        origin = "SROS2 findings file given with --sros2-findings" if external else f"evidence bundle file {p.name}"
        it = store.add(p, f"{'sros2' if external else 'bundle'}/{p.name}", origin)
        if it is None:
            f.bundle_missing.append((kind, suffix, label))
            continue
        f.bundle[kind] = it
        data = it.json()
        if data is None:
            f.notes.append(f"{p.name} is not valid JSON; its contents were not used")
        want = list if kind == "sros2" else dict
        if data is not None and not isinstance(data, want) and not (kind == "sros2" and isinstance(data, dict)):
            f.notes.append(f"{p.name} is valid JSON but not the expected shape; its contents were not used")
            data = None
        setattr(f, {"sbom_cdx": "sbom"}.get(kind, kind), data)
    if isinstance(f.sros2, dict) and isinstance(f.sros2.get("findings"), list):
        f.sros2 = f.sros2["findings"]
    if f.sros2 is not None and not isinstance(f.sros2, list):
        f.notes.append("the SROS2 findings file is not a JSON array of findings; its contents were not used")
        f.sros2 = None
    if not f.product:
        root = ((f.sbom or {}).get("metadata") or {}).get("component") or {}
        f.product = root.get("name") or name

    repo_real = repo.resolve()

    def take(paths):
        out = []
        for p in paths:
            rel = p.relative_to(repo).as_posix()
            if not p.resolve().is_relative_to(repo_real):
                f.notes.append(f"skipped repository file {rel}: it links to a place outside the repository")
                continue
            it = store.add(p, f"repo/{rel}", f"repository file {rel}")
            if it:
                out.append(it)
        return out

    if repo.is_dir():
        f.policy = take(ev.find_policy(repo))
        f.security_docs = take(ev.find_security_docs(repo))
        f.ci = take(ev.find_globs(repo, ev.CI_GLOBS))
        f.dep_update = take(ev.find_globs(repo, ev.DEP_UPDATE_GLOBS))
        f.docker = take(ev.find_dockerfiles(repo))
        f.licenses = take(ev.top_files(repo, r"^(licen[cs]e|copying|notice)([._-].*)?$|^readme\.license$"))
        f.readme = take(ev.top_files(repo, r"^readme(\.(md|rst|txt))?$"))
        hard = []
        for p in ev.find_build_files(repo):
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            if ev.hardening_hits(text):
                hard.append(p)
                if len(hard) >= 6:
                    break
        for it in take(hard):
            f.hardening.append((it, ev.hardening_hits(it.text())))
    else:
        f.notes.append(f"source repository folder {repo.name} not found; repository checks skipped")
    f.notes += store.notes
    return name, f


# ------------------------------------------------------------- numbers

def walk_components(cs):
    for c in cs or []:
        if isinstance(c, dict):
            yield c
            yield from walk_components(c.get("components"))


def sbom_numbers(d: dict) -> dict:
    comps = list(walk_components(d.get("components")))
    root = (d.get("metadata") or {}).get("component") or {}
    return {"count": len(comps), "excluded": sum(1 for c in comps if c.get("scope") == "excluded"),
            "with_purl": sum(1 for c in comps if c.get("purl")), "root": root,
            "spec": d.get("specVersion"), "timestamp": (d.get("metadata") or {}).get("timestamp")}


def openvex_numbers(d: dict) -> Counter:
    return Counter(s.get("status", "unknown") if isinstance(s, dict) else "unreadable" for s in d.get("statements") or [])


def osv_numbers(d: dict) -> tuple[int, int]:
    pk = vu = 0
    for r in d.get("results") or []:
        for p in (r.get("packages") or []) if isinstance(r, dict) else []:
            if isinstance(p, dict) and p.get("vulnerabilities"):
                pk += 1
                vu += len(p.get("vulnerabilities"))
    return pk, vu


def coverage_text(cov) -> tuple[str, bool]:
    """The coverage sentence of the (2)(a) row, read from the VEX report, and whether it shows a gap."""
    if not isinstance(cov, dict) or not isinstance(cov.get("components"), int):
        return (" Gap: the VEX report gives no coverage numbers, so it is not known which components were checked "
                "against a vulnerability database.", True)
    n, checked = cov.get("components", 0), cov.get("checked", 0)
    by = cov.get("checked_by") or {}
    txt = f" Coverage (VEX report): {checked} of {plural(n, 'SBOM component')} checked against OSV"
    txt += (" (" + ", ".join(f"{v} {k}" for k, v in by.items()) + ")." if by else ".")
    gap = False
    ub = cov.get("ubuntu_by_source_package") or {}
    if ub.get("queried"):
        txt += (f" Ubuntu/Debian packages were looked up by source package, the way OSV keys them: "
                f"{plural(int(ub.get('source_packages', 0)), 'source package')}, {ub.get('with_records', 0)} with OSV records "
                f"({plural(int(ub.get('records', 0)), 'record')}).")
    gc = cov.get("git_commit") or {}
    if gc.get("pinned"):
        pinned, ck, un, nq = (int(gc.get(k) or 0) for k in ("pinned", "checked", "uncheckable", "not_queried"))
        txt += (f" Git source trees and modules: {plural(pinned, 'pinned git commit')}, {ck} checked on OSV by commit "
                f"({int(gc.get('with_osv_records') or 0)} with OSV records), {un} uncheckable (a tag or short SHA that could not "
                "be resolved to a full commit).")
        if nq:
            txt += f" Gap: {plural(nq, 'pinned git commit')} not looked up on OSV (the git-commit lookup was switched off)."
            gap = True
        elif un:
            gap = True
    missed = int(cov.get("checkable_not_checked") or 0)
    if missed:
        txt += f" Gap: {plural(missed, 'component')} could have been checked but were not."
        gap = True
    reasons = cov.get("not_checkable_by_reason") or {}
    if cov.get("not_checkable"):
        txt += (f" Gap: {plural(int(cov['not_checkable']), 'component')} could not be checked: "
                + "; ".join(f"{v} {k}" for k, v in reasons.items())
                + ". For these an empty result is unknown, not clean.")
        gap = True
    return txt, gap


def vex_sbom_serial(vex) -> str | None:
    if not isinstance(vex, dict):
        return None
    for p in (vex.get("metadata") or {}).get("properties") or []:
        if isinstance(p, dict) and p.get("name") == "cra-robot:vex-for-sbom-serial":
            return p.get("value") or None
    return None


def sros2_counts(findings: list, codes: set) -> Counter:
    return Counter(x.get("code") for x in findings if isinstance(x, dict) and x.get("code") in codes)


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


# ------------------------------------------------------------- assessment

def assess(f: Facts) -> dict[str, Row]:
    b = f.bundle
    R: dict[str, Row] = {}
    sbom_links = [b[k].link() for k in ("sbom_cdx", "spdx") if k in b]
    sn = sbom_numbers(f.sbom) if isinstance(f.sbom, dict) else None

    # ---- vulnerabilities, Annex I Part I (2)(a)
    ov = openvex_numbers(f.openvex) if isinstance(f.openvex, dict) else None
    osvn = osv_numbers(f.osv) if isinstance(f.osv, dict) else None
    osvs = osv_numbers(f.osv_source) if isinstance(f.osv_source, dict) else None
    vex_links = [b[k].link() for k in ("openvex", "vex_cdx", "osv", "osv_source", "vex_report") if k in b]
    if ov is None:
        R["I-2a"] = Row(GAP, ["No readable OpenVEX document in the bundle, so there is no record of known vulnerabilities and their status."], vex_links)
    else:
        total = sum(ov.values())
        open_ = ov.get("under_investigation", 0) + ov.get("affected", 0)
        parts = [f"OpenVEX lists {plural(total, 'statement')}: " + ", ".join(f"{v} {k}" for k, v in sorted(ov.items())) + "." if total
                 else "OpenVEX lists no statements."]
        if osvn is not None:
            parts.append(f" osv-scanner result: {plural(osvn[0], 'package')} with {plural(osvn[1], 'vulnerability entry', 'vulnerability entries')}.")
        if osvs is not None:
            parts.append(f" OSV lookup by source package: {plural(osvs[0], 'binary package')} with {plural(osvs[1], 'vulnerability entry', 'vulnerability entries')}.")
        unmatched = (f.vex_report or {}).get("unmatched_count") if isinstance(f.vex_report, dict) else None
        if open_:
            parts.append(f" Gap: {open_} open ({ov.get('under_investigation', 0)} under_investigation, {ov.get('affected', 0)} affected) need analysis before this point has evidence.")
            st = PARTIAL
        elif osvn is None:
            parts.append(" Gap: the osv-scanner result is missing, so the scan behind the VEX cannot be checked.")
            st = PARTIAL
        else:
            parts.append(" No open items.")
            st = EVIDENCE
            # A not_affected status set by an automated rule is a triage
            # proposal, not an analysis: the VEX says so in author/role.
            who = f"{f.openvex.get('author', '')} {f.openvex.get('role', '')}".lower()
            na = ov.get("not_affected", 0)
            if na and "automated" in who:
                parts.append(f" Gap: the {na} not_affected statuses were set by automated triage (OpenVEX author/role) and need analyst review.")
                st = PARTIAL
        if unmatched:
            parts.append(f" {plural(int(unmatched), 'osv package')} could not be matched to an SBOM component (VEX report).")
            if st == EVIDENCE:
                st = PARTIAL
        cov_text, cov_gap = coverage_text((f.vex_report or {}).get("coverage") if isinstance(f.vex_report, dict) else None)
        parts.append(cov_text)
        if cov_gap and st == EVIDENCE:
            st = PARTIAL
        # The CycloneDX VEX records the serial number of the SBOM it was made
        # for. A VEX made for another SBOM run does not describe these files.
        made_for = vex_sbom_serial(f.vex_cdx)
        serial = f.sbom.get("serialNumber") if isinstance(f.sbom, dict) else None
        if made_for and serial:
            if made_for == serial:
                parts.append(" The CycloneDX VEX names this SBOM's serial number, so it was made for this SBOM.")
            else:
                parts.append(f" Gap: the CycloneDX VEX was made for SBOM {made_for}, not this SBOM ({serial}); re-run the VEX.")
                st = GAP if st == GAP else PARTIAL
        R["I-2a"] = Row(st, ["".join(parts)], vex_links)

    # ---- SROS2 rows
    def sros2_row(codes: set, what: str) -> Row:
        if f.sros2 is None:
            missing = "no SROS2 audit findings file in the bundle" if "sros2" not in b else "the SROS2 findings file is not a JSON array"
            return Row(GAP, [f"Gap: {missing}; nothing shows {what}. Run ", Code("cra-robot audit-sros2"), " on the deployed keystore and launch configuration."],
                       [b["sros2"].link()] if "sros2" in b else [])
        c = sros2_counts(f.sros2, codes)
        if c:
            listed = ", ".join(f"{k} x{v}" for k, v in sorted(c.items()))
            text = f"SROS2 static audit has {plural(sum(c.values()), 'finding')} against {what}: {listed}. Gap: these findings are open."
        else:
            text = (f"SROS2 static audit has {plural(len(f.sros2), 'finding')} in total and none against {what}. "
                    "Gap: a clean static audit of configuration files does not show the mechanism is deployed and enforced.")
        return Row(PARTIAL, [text], [b["sros2"].link()])

    R["I-2d"] = sros2_row(SROS2_ACCESS, "access control")
    R["I-2e"] = sros2_row(SROS2_CONFID, "confidentiality")
    sros2_f = sros2_row(SROS2_INTEGRITY, "integrity protection of DDS traffic and signed policy documents")
    if f.sros2 is None:
        sros2_f = Row(GAP, ["Gap: no integrity evidence found (no SROS2 findings file, no signed-update or integrity check records)."], sros2_f.links)
    R["I-2f"] = sros2_f
    if f.sros2 is not None and sros2_counts(f.sros2, SROS2_DEFAULT):
        c = sros2_counts(f.sros2, SROS2_DEFAULT)
        R["I-2b"] = Row(PARTIAL, [f"SROS2 audit shows security not enforced in some runtime contexts: " + ", ".join(f"{k} x{v}" for k, v in sorted(c.items()))
                                  + ". Gap: no record of a secure default configuration or reset to original state."], [b["sros2"].link()])
    else:
        R["I-2b"] = Row(GAP, ["Gap: no record of the default configuration or of a reset to original state was found."
                              + (" The SROS2 audit has no default-security findings, which alone does not show a secure default." if f.sros2 is not None else "")],
                        [b["sros2"].link()] if f.sros2 is not None else [])

    R["I-1"] = Row(GAP, ["Gap: needs the manufacturer's cybersecurity risk assessment (Article 13); none was found in the bundle or the repository."])
    R["I-2c"] = Row(GAP, ["Gap: no record of a security update mechanism for the product (for example signed packages or an update client)."])
    for k, what in [("I-2g", "data minimisation"), ("I-2h", "availability or denial-of-service resilience"),
                    ("I-2i", "impact on other devices or networks"), ("I-2j", "attack surface reduction"),
                    ("I-2l", "security logging and monitoring"), ("I-2m", "secure data removal or transfer")]:
        R[k] = Row(GAP, [f"Gap: no artifact about {what} was found. This tool does not inspect product behaviour."])
    if f.hardening:
        terms = []
        for it, hits in f.hardening:
            terms.append(f"{it.rel.removeprefix('evidence/repo/')} " + ", ".join(f"{t} (line {n})" for n, t in hits[:4]))
        R["I-2k"] = Row(PARTIAL, ["Build files set exploit-mitigation options: " + "; ".join(terms)
                                  + ". Gap: no record that the shipped build uses them throughout."],
                        [it.link() for it, _ in f.hardening])
    else:
        R["I-2k"] = Row(GAP, ["Gap: no exploit-mitigation compiler or kernel options found in the top-level build files checked (CMake, depth 3)."])

    # ---- Part II
    if sn is not None:
        spdx_n = len((f.spdx or {}).get("packages") or []) if isinstance(f.spdx, dict) else None
        root = sn["root"]
        txt = (f"CycloneDX {sn['spec']} SBOM for {root.get('name', '?')} at version {root.get('version', '?')} lists "
               f"{plural(sn['count'], 'component')} ({sn['excluded']} with scope excluded, {sn['with_purl']} with a package URL)")
        txt += f"; SPDX {(f.spdx or {}).get('spdxVersion', '').removeprefix('SPDX-')} document lists {plural(spdx_n, 'package')}." if spdx_n is not None else "; no SPDX document."
        if isinstance(f.sbom_report, dict) and isinstance(f.sbom_report.get("components"), int) and f.sbom_report["components"] != sn["count"]:
            txt += f" Note: the SBOM build report states {f.sbom_report['components']} components, which differs."
        R["II-1"] = Row(EVIDENCE, [txt], sbom_links + ([b["sbom_report"].link()] if "sbom_report" in b else []))
    elif sbom_links:
        R["II-1"] = Row(PARTIAL, ["An SBOM file exists but the CycloneDX SBOM could not be read. Gap: a readable machine-readable SBOM."], sbom_links)
    else:
        R["II-1"] = Row(GAP, ["Gap: no SBOM file in the bundle."])

    rem = []
    if ov is not None:
        rem.append(f"VEX triage record ({plural(sum(ov.values()), 'statement')})")
    if f.dep_update:
        rem.append("automated dependency update configuration")
    R["II-2"] = Row(PARTIAL if rem else GAP,
                    [("Found: " + " and ".join(rem) + ". Gap: no record of remediations or security updates delivered." if rem
                      else "Gap: no VEX triage record and no dependency update configuration found.")],
                    ([b["openvex"].link()] if "openvex" in b else []) + [it.link() for it in f.dep_update])

    sec = [(it, ev.ci_security_hits(it.text(), it.path.name)) for it in f.ci]
    sec = [(it, h) for it, h in sec if h]
    if sec:
        terms = "; ".join(f"{it.path.name}: " + ", ".join(f"{t} (line {n})" for n, t in h[:3]) for it, h in sec[:10])
        # A keyword in a CI file shows a check is configured, not that it runs, passes or covers
        # the product (a "codeql" line can be a SARIF upload step), so this is PARTIAL.
        R["II-3"] = Row(PARTIAL, [f"{plural(len(sec), 'CI file')} of {len(f.ci)} name security checks (keyword match): {terms}"
                                  + ("" if len(sec) <= 10 else f"; and {len(sec) - 10} more") + ". All CI files are in the evidence index."
                                  + " Gap: a keyword shows a check is configured, not that it runs regularly, passes or covers the product;"
                                  " keep the CI run records (logs, results) as evidence of effective and regular testing."],
                        [it.link() for it, _ in sec[:10]])
    elif f.ci:
        R["II-3"] = Row(PARTIAL, [f"{plural(len(f.ci), 'CI file')} build or test the code, but none runs a recognised security check (static analysis, fuzzing, sanitizers, dependency scanning). Gap: security testing."],
                        [it.link() for it in f.ci[:10]])
    else:
        R["II-3"] = Row(GAP, ["Gap: no CI configuration found (.github/workflows, .gitlab-ci.yml and similar)."])

    rep_docs = [it for it in f.security_docs if any(w in it.path.stem.lower() for w in ("report", "vulnerab"))]
    disclose = [(it, ev.first_line(it.text(), ev.DISCLOSE_RX)) for it in f.policy + rep_docs]
    disclose = [(it, h) for it, h in disclose if h]
    if disclose:
        R["II-4"] = Row(PARTIAL, ["Policy says fixed vulnerabilities are published: " + "; ".join(f"{it.rel.removeprefix('evidence/repo/')} line {h[0]} ({h[1]})" for it, h in disclose)
                                  + ". Gap: no record of disclosures actually published for fixed vulnerabilities."], [it.link() for it, _ in disclose])
    else:
        R["II-4"] = Row(GAP, ["Gap: no policy or record about publishing information on fixed vulnerabilities was found."])

    if f.policy:
        R["II-5"] = Row(EVIDENCE, [f"Security policy file(s) in the source repository: " + ", ".join(it.rel.removeprefix("evidence/repo/") for it in f.policy)
                                   + ". This is the repository maintainers' policy; a manufacturer that is not the maintainer needs its own."],
                        [it.link() for it in f.policy])
    else:
        R["II-5"] = Row(GAP, ["Gap: no SECURITY.md or similar policy file in the repository root, .github, doc or docs."])

    contacts = []
    for it in f.policy + rep_docs:
        c = ev.contact_in(it.text())
        if c:
            contacts.append((it, c))
    if contacts:
        R["II-6"] = Row(EVIDENCE, ["Reporting contact: " + "; ".join(f"{it.rel.removeprefix('evidence/repo/')} line {c[0]} gives {'an' if c[1][0] in 'aeiou' else 'a'} {c[1]} ({c[2]})" for it, c in contacts) + "."],
                        [it.link() for it, _ in contacts])
    elif f.policy:
        R["II-6"] = Row(PARTIAL, ["A security policy exists but no email address or reporting channel was recognised in it. Gap: a contact address."], [it.link() for it in f.policy])
    else:
        R["II-6"] = Row(GAP, ["Gap: no vulnerability reporting contact found."])

    R["II-7"] = Row(GAP, ["Gap: no record of a secure update distribution mechanism (signed artifacts, update channel) for the product."])
    R["II-8"] = Row(GAP, ["Gap: no record of how security updates are disseminated to users, at what cost, or with which advisories."])

    # ---- Annex VII
    v1, v1l = [], []
    v1.append(f"Intended purpose (manufacturer statement, not evidence): {f.purpose}." if f.purpose else "Gap: intended purpose not stated.")
    if sn is not None:
        v1.append(f" Software version from the SBOM: {sn['root'].get('name', '?')} {sn['root'].get('version', '?')}.")
        v1l.append(b["sbom_cdx"].link())
    if f.readme:
        v1.append(" Repository README describes the software.")
        v1l += [it.link() for it in f.readme]
    v1.append(" Gap: hardware photos or illustrations and the Annex II user information and instructions.")
    R["VII-1"] = Row(PARTIAL if (v1l or f.purpose) else GAP, ["".join(v1)], v1l)

    have, miss, links = [], [], []
    if sbom_links:
        have.append("SBOM")
        links += sbom_links
    else:
        miss.append("SBOM")
    if f.policy:
        have.append("vulnerability disclosure policy")
        links += [it.link() for it in f.policy]
    else:
        miss.append("vulnerability disclosure policy")
    (have if contacts else miss).append("reporting contact")
    if f.docker:
        have.append(f"{plural(len(f.docker), 'container build file')} (build environment)")
        links += [it.link() for it in f.docker[:8]]
    if f.ci:
        have.append(f"{plural(len(f.ci), 'CI file')} (build and test process, listed in the evidence index)")
    miss += ["system architecture description", "secure update distribution solution", "production monitoring and its validation"]
    R["VII-2"] = Row(PARTIAL if have else GAP, [("Found: " + ", ".join(have) + ". " if have else "") + "Gap: " + ", ".join(miss) + "."], links)

    threat = [it for it in f.security_docs if any(w in it.path.stem.lower() for w in ("threat", "risk"))]
    if threat:
        R["VII-3"] = Row(PARTIAL, ["Repository security documents discuss threats: " + ", ".join(it.rel.removeprefix("evidence/repo/") for it in threat)
                                   + ". Gap: the manufacturer's own risk assessment for this product."], [it.link() for it in threat])
    else:
        R["VII-3"] = Row(GAP, ["Gap: no cybersecurity risk assessment found."])
    R["VII-4"] = Row(GAP, ["Gap: no support period or the information used to set it was found."])
    R["VII-5"] = Row(GAP, ["Gap: no list of harmonised standards, common specifications or certification schemes applied."])
    reports = [b[k].link() for k in ("sbom_report", "vex_report") if k in b]
    R["VII-6"] = Row(PARTIAL if reports or sec else GAP,
                     [("Machine-generated reports of the SBOM and vulnerability scans exist. " if reports else "")
                      + ("CI security checks exist (see Annex I Part II (3)). " if sec else "")
                      + "Gap: test reports against each Annex I requirement."], reports)
    R["VII-7"] = Row(GAP, ["Gap: no EU declaration of conformity (it is drawn up after the conformity assessment)."])
    R["VII-8"] = Row(EVIDENCE, ["The SBOM files are kept with this technical file and can be supplied on request."], sbom_links) if sbom_links else Row(GAP, ["Gap: no SBOM."])

    # ---- articles
    R["A13"] = Row(PARTIAL if sbom_links else GAP,
                   [("Supporting records exist (SBOM, vulnerability triage and policy rows above). " if sbom_links else "")
                    + "Gap: risk assessment, support period, conformity assessment."], sbom_links[:1])
    R["A14"] = Row(GAP, ["Gap: no procedure for notifying actively exploited vulnerabilities or severe incidents through the single reporting platform was found."])
    R["A31"] = Row(PARTIAL, ["This draft collects the available Annex VII elements with digests. Gap: every GAP and PARTIAL row in this file."],
                   [Link("SHA256SUMS", "evidence/SHA256SUMS", "")] )  # digest filled in at render time

    # ---- Machinery Regulation
    mr19, mr19l = [], []
    if sn is not None:
        mr19.append(f"The SBOM identifies {plural(sn['count'], 'software component')}, which supports identifying installed software.")
        mr19l.append(b["sbom_cdx"].link())
    if f.sros2 is not None:
        c = sros2_counts(f.sros2, SROS2_INTEGRITY | SROS2_ACCESS)
        mr19.append(f" SROS2 audit: {plural(sum(c.values()), 'finding')} on access control or signed policy integrity.")
        mr19l.append(b["sros2"].link())
    mr19.append(" Gap: protection of safety-critical software and data against corruption, and evidence of interventions.")
    R["MR-1.1.9"] = Row(PARTIAL if mr19l else GAP, ["".join(mr19).strip()], mr19l)
    if f.sros2 is not None:
        R["MR-1.2.1"] = Row(PARTIAL, ["SROS2 audit findings bear on malicious attempts against control traffic (see Annex I Part I (2)(d)). Gap: safety and reliability analysis of the control system."], [b["sros2"].link()])
    else:
        R["MR-1.2.1"] = Row(GAP, ["Gap: no control-system safety or reliability analysis found."])
    R["MR-A10"] = Row(GAP, ["Gap: no record of the essential health and safety requirements assessment, conformity assessment, declaration or CE marking."])
    R["MR-IV"] = Row(PARTIAL if sbom_links else GAP, [("Software description (SBOM) is available. " if sbom_links else "")
                                                      + "Gap: machine description, drawings, risk assessment, standards, test reports, instructions."], sbom_links[:1])
    return R


# ------------------------------------------------------------- document

def status_cell(s: str) -> list:
    return [Strong(s)]


def build_doc(f: Facts, rows: dict[str, Row], store: ev.Store, sums: ev.Item, versions: dict) -> Doc:
    d = Doc(f"Draft technical file: {f.product}")
    d.add(P([Strong("Draft."), " Generated by cra-robot techfile from repository files and an evidence bundle. It records which evidence exists "
             "and which is missing. It is not a conformity assessment and not legal advice. Every evidence link points to a copy in the evidence "
             "folder, with that copy's SHA-256 beside it."]))
    meta = [["Product", f.product], ["Manufacturer", f.manufacturer or "GAP: not stated"],
            ["Intended purpose", f.purpose or "GAP: not stated"], ["Generated", f.stamp],
            ["Tool", f"cra-robot {versions.get('cra_robot', '?')}"]]
    if isinstance(f.sbom, dict):
        root = sbom_numbers(f.sbom)["root"]
        meta.insert(1, ["Source version (from the SBOM)", f"{root.get('purl') or root.get('name', '?')}"])
    d.add(H(2, "Summary"), Table(["Field", "Value"], [[[k], [v]] for k, v in meta], css="kv"))
    count = Counter(r.status for r in rows.values())
    d.add(P([f"{len(rows)} requirement rows: {count.get(EVIDENCE, 0)} EVIDENCE, {count.get(PARTIAL, 0)} PARTIAL, {count.get(GAP, 0)} GAP. "
             "EVIDENCE means a linked file directly supports the point; PARTIAL names what is still missing; GAP means this tool found nothing."]))

    d.add(H(2, "Regulations and dates"))
    dates = list(CRA_DATES)
    if f.stamp[:10] >= "2026-09-11":
        dates.insert(2, f"On this draft's date ({f.stamp[:10]}) the Article 14 reporting obligations already apply.")
    d.add(P([Ext(CRA, CRA_URL), "."]), UL([[x] for x in dates]))
    d.add(P([Ext(MR, MR_URL), "."]), UL([[x] for x in MR_DATES]))
    d.add(P(["Whether each regulation applies to this product (for example the open-source provisions of the CRA, or whether software is a "
             "safety component under the Machinery Regulation) is the manufacturer's decision and is not assessed here."]))

    by_group: dict[str, list] = {}
    for r in REQS:
        by_group.setdefault(r.group, []).append(r)
    for g, title in GROUPS:
        d.add(H(2, title))
        trs = []
        for req in by_group[g]:
            row = rows[req.key]
            links = []
            for i, l in enumerate(row.links):
                if l.path == "evidence/SHA256SUMS":
                    l = sums.link()
                links += ([", "] if i else []) + [l]
            trs.append([[req.point], [req.text], status_cell(row.status), row.shows, links or ["none"]])
        d.add(Table(["Point", "Requirement (paraphrase)", "Status", "What the evidence shows", "Evidence"], trs, css="cards req"))

    d.add(H(2, "Evidence bundle inventory"))
    inv = []
    for kind, suffix, label in ev.BUNDLE_KINDS:
        it = f.bundle.get(kind)
        inv.append([[label], [Code(f"*{suffix}")], status_cell("EVIDENCE") if it else status_cell("GAP"),
                    [it.link()] if it else ["missing from the bundle"]])
    d.add(Table(["Artifact", "Suffix", "Status", "File"], inv))

    if f.licenses or f.security_docs:
        d.add(H(2, "Other repository files"))
        items = [[f"Licence file: ", it.link()] for it in f.licenses] + [[f"Security documentation: ", it.link()] for it in f.security_docs]
        d.add(UL(items))

    d.add(H(2, "Evidence index"))
    d.add(P(["Every copied file with its size and digest. ", sums.link(), " lists the same digests; run ", Code("sha256sum -c SHA256SUMS"),
             " inside the evidence folder to check the copies."]))
    idx = [[[it.origin], [f"{it.size} bytes"], [it.link()]] for it in sorted(store.items.values(), key=lambda i: i.rel)]
    d.add(Table(["Origin", "Size", "Copy"], idx))

    if f.notes:
        d.add(H(2, "Notes from generation"), UL([[n] for n in f.notes]))

    d.add(H(2, "Source check"))
    d.add(Comment("Source check: point numbers and dates checked 2026-12-19 against the Publications Office copies of the Official Journal: " + "; ".join(CHECKED)))
    d.add(P([SOURCE_NOTE]), UL([[x] for x in CHECKED]))
    d.add(P(["Official Journal copies: "] + [x for i, (label, url) in enumerate(OJ_SOURCES) for x in ([", "] if i else []) + [Ext(label, url)]] + ["."]))
    d.add(P(["Requirement texts above are short paraphrases, not quotations. Read the Official Journal text before relying on any row."]))
    return d


def versions() -> dict:
    try:
        from .. import __version__
    except ImportError:  # pragma: no cover
        __version__ = "?"
    return {"cra_robot": __version__}


def dump_json(rows: dict[str, Row]) -> str:
    return json.dumps({k: r.status for k, r in rows.items()}, indent=1, sort_keys=True)
