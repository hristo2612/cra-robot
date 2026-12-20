"""CycloneDX 1.6 and SPDX 2.3 JSON writers.

BSI TR-03183-2 v2.0.0 fields are written where the standard says:
CycloneDX properties bsi:component:filename / executable / archive /
structured, the deployable-file hash on the "distribution" external
reference (and on the component), creator as supplier URL. Nothing is
written for a field whose value is unknown.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from .. import __version__
from ..licenses import to_spdx_id
from .model import Component

CDX_ALG = {"SHA-512": "SHA-512", "SHA-256": "SHA-256", "SHA-1": "SHA-1", "SHA-384": "SHA-384", "MD5": "MD5"}
SPDX_ALG = {"SHA-512": "SHA512", "SHA-256": "SHA256", "SHA-1": "SHA1", "SHA-384": "SHA384", "MD5": "MD5"}
NS = uuid.UUID("6f0c6b3e-1d2a-4f7e-9b1a-3c5d7e9f0a12")


def ts(value: str | None = None) -> str:
    if value:
        return value
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _lic_entry(expr: str, ack: str) -> dict:
    if to_spdx_id(expr) == expr or expr.startswith("LicenseRef-"):
        return {"license": {"id": expr, "acknowledgement": ack}} if not expr.startswith("LicenseRef-") else {"license": {"name": expr, "acknowledgement": ack}}
    return {"expression": expr, "acknowledgement": ack}


def cdx_licenses(c: Component) -> list[dict] | None:
    entries = []
    if c.license_declared:
        entries.append(_lic_entry(c.license_declared, "declared"))
    elif c.license_declared_text:
        entries.append({"license": {"name": c.license_declared_text[:250], "acknowledgement": "declared"}})
    if c.license_concluded:
        entries.append(_lic_entry(c.license_concluded, "concluded"))
    if not entries:
        return None
    if any("expression" in e for e in entries):
        return [entries[0]]
    return entries


def _props(c: Component) -> list[dict]:
    out = []
    if c.filename:
        out.append({"name": "bsi:component:filename", "value": c.filename})
    for k, v in (("bsi:component:executable", c.executable), ("bsi:component:archive", c.archive),
                 ("bsi:component:structured", c.structured)):
        if v:
            out.append({"name": k, "value": v})
    if c.version_constraint:
        out.append({"name": "cra-robot:version-constraint", "value": c.version_constraint})
    if c.license_source:
        out.append({"name": "cra-robot:license-source", "value": c.license_source})
    if c.contexts:
        out.append({"name": "cra-robot:context", "value": ",".join(sorted(c.contexts))})
    if c.sources:
        out.append({"name": "cra-robot:found-by", "value": ",".join(sorted(c.sources))})
    for k, v in sorted(c.properties.items()):
        if v != "":
            out.append({"name": k, "value": str(v)})
    for e in c.evidence:
        if e.path.startswith("http") or e.path.startswith("rosdistro") or e.path.startswith("docker "):
            out.append({"name": "cra-robot:evidence", "value": e.as_text()})
    return out


def _ext_refs(c: Component) -> list[dict]:
    out = []
    if c.download_url:
        r = {"type": "distribution", "url": c.download_url}
        hs = [{"alg": CDX_ALG[a], "content": v} for a, v in sorted(c.hashes.items()) if a in CDX_ALG]
        if hs:
            r["hashes"] = hs
        out.append(r)
    if c.vcs_url:
        out.append({"type": "vcs", "url": c.vcs_url})
    if c.website and c.website.startswith("http"):
        out.append({"type": "website", "url": c.website})
    return out


def cdx_component(c: Component) -> dict:
    d: dict = {"type": c.ctype, "bom-ref": c.ref(), "name": c.name}
    if c.group:
        d["group"] = c.group
    if c.version:
        d["version"] = c.version
    if c.description:
        d["description"] = c.description
    if c.supplier_name or c.supplier_url:
        s = {"name": c.supplier_name or c.supplier_url}
        if c.supplier_url:
            s["url"] = [c.supplier_url]
        d["supplier"] = s
    if c.scope:
        d["scope"] = c.scope
    hs = [{"alg": CDX_ALG[a], "content": v} for a, v in sorted(c.hashes.items()) if a in CDX_ALG]
    if hs and c.download_url:
        d["hashes"] = hs
    lic = cdx_licenses(c)
    if lic:
        d["licenses"] = lic
    if c.purl:
        d["purl"] = c.purl
    er = _ext_refs(c)
    if er:
        d["externalReferences"] = er
    occ = []
    seen = set()
    for e in c.evidence:
        if e.path.startswith("http") or e.path.startswith("rosdistro") or e.path.startswith("docker ") or e.path.startswith("("):
            continue
        key = (e.path, e.line)
        if key in seen:
            continue
        seen.add(key)
        o = {"location": e.path}
        if e.line:
            o["line"] = e.line
        if e.note:
            o["additionalContext"] = f"{e.source}: {e.note}"[:500]
        occ.append(o)
    if occ:
        d["evidence"] = {"occurrences": occ[:200]}
    pr = _props(c)
    if pr:
        d["properties"] = pr
    return d


def to_cyclonedx(root: Component, comps: list[Component], meta: dict) -> dict:
    serial = uuid.uuid5(NS, f"{root.purl or root.name}|{meta['timestamp']}|cdx")
    md: dict = {
        "timestamp": meta["timestamp"],
        "lifecycles": [{"phase": meta.get("lifecycle", "pre-build")}],
        "tools": {"components": [{"type": "application", "name": "cra-robot", "version": __version__,
                                  "description": "ROS 2 / PX4 / Zephyr SBOM stitcher"}] +
                  [{"type": "application", "name": t, "version": v} for t, v in meta.get("tools", {}).items()]},
        "component": cdx_component(root),
    }
    if meta.get("author_email") or meta.get("author_name"):
        a = {"name": meta.get("author_name") or meta.get("author_email")}
        if meta.get("author_email"):
            a["email"] = meta["author_email"]
        md["authors"] = [a]
    if root.supplier_name or root.supplier_url:
        md["supplier"] = {"name": root.supplier_name or root.supplier_url}
        if root.supplier_url:
            md["supplier"]["url"] = [root.supplier_url]
    if meta.get("properties"):
        md["properties"] = [{"name": k, "value": v} for k, v in meta["properties"]]
    refs = {c.ref() for c in comps} | {root.ref()}
    deps = []
    for c in [root] + comps:
        deps.append({"ref": c.ref(), "dependsOn": sorted(d for d in c.depends_on if d in refs and d != c.ref())})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": md,
        "components": [cdx_component(c) for c in comps],
        "dependencies": deps,
        "compositions": [{"aggregate": "incomplete", "assemblies": [root.ref()],
                          "dependencies": [root.ref()]}],
    }


# ---------------------------------------------------------------- SPDX 2.3

def _spdx_id(i: int, name: str) -> str:
    return f"SPDXRef-Package-{i}-" + (re.sub(r"[^A-Za-z0-9.-]+", "-", name).strip("-")[:60] or "x")


def _spdx_supplier(c: Component) -> str:
    if not c.supplier_name:
        return "NOASSERTION"
    n = re.sub(r"[()]", "", c.supplier_name).strip()
    return f"Organization: {n}"


def _spdx_lic(expr: str | None) -> str:
    return expr if expr else "NOASSERTION"


def spdx_package(c: Component, sid: str, purpose: str) -> dict:
    p: dict = {"SPDXID": sid, "name": c.name, "filesAnalyzed": False}
    if c.version:
        p["versionInfo"] = c.version
    p["supplier"] = _spdx_supplier(c)
    if c.download_url:
        p["downloadLocation"] = c.download_url
    elif c.vcs_url and c.version and c.vcs_url.startswith("https://"):
        p["downloadLocation"] = f"git+{c.vcs_url}@{c.version}"
    else:
        p["downloadLocation"] = "NOASSERTION"
    if c.filename:
        p["packageFileName"] = c.filename
    cs = [{"algorithm": SPDX_ALG[a], "checksumValue": v} for a, v in sorted(c.hashes.items()) if a in SPDX_ALG]
    if cs and c.download_url:
        p["checksums"] = cs
    if c.website and c.website.startswith("http"):
        p["homepage"] = c.website
    p["licenseConcluded"] = _spdx_lic(c.license_concluded)
    p["licenseDeclared"] = _spdx_lic(c.license_declared)
    if c.license_source:
        p["licenseComments"] = f"Source: {c.license_source}"
    p["copyrightText"] = "NOASSERTION"
    if c.description:
        p["description"] = c.description
    refs = []
    if c.purl:
        refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl})
    if refs:
        p["externalRefs"] = refs
    p["primaryPackagePurpose"] = purpose
    ev = [e.as_text() for e in c.evidence[:20]]
    extra = [f"scope={c.scope}"] if c.scope else []
    for k in ("bsi:component:executable", "bsi:component:archive", "bsi:component:structured"):
        pass
    bsi = [f"{k}={v}" for k, v in (("executable", c.executable), ("archive", c.archive), ("structured", c.structured)) if v]
    p["comment"] = "; ".join(extra + bsi + ev)[:4000] if (extra or bsi or ev) else None
    if p["comment"] is None:
        del p["comment"]
    return p


def _purpose(c: Component) -> str:
    if c.ctype == "container":
        return "CONTAINER"
    if c.ctype == "firmware":
        return "FIRMWARE"
    if c.ctype == "application":
        return "APPLICATION"
    if c.archive == "archive" and c.filename:
        return "ARCHIVE" if c.filename.endswith((".tar.gz", ".tgz", ".zip")) else "LIBRARY"
    return "LIBRARY"


def to_spdx(root: Component, comps: list[Component], meta: dict) -> dict:
    ns_id = uuid.uuid5(NS, f"{root.purl or root.name}|{meta['timestamp']}|spdx")
    ids: dict[str, str] = {}
    pkgs = []
    for i, c in enumerate([root] + comps):
        sid = _spdx_id(i, c.name)
        ids[c.ref()] = sid
        pkgs.append(spdx_package(c, sid, "SOURCE" if c is root and root.ctype == "application" else _purpose(c)))
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": ids[root.ref()]}]
    for c in [root] + comps:
        for d in sorted(c.depends_on):
            if d in ids and d != c.ref():
                rels.append({"spdxElementId": ids[c.ref()], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ids[d]})
    creators = [f"Tool: cra-robot-{__version__}"] + [f"Tool: {t}-{v}" for t, v in meta.get("tools", {}).items()]
    if meta.get("author_name") or meta.get("author_email"):
        nm = re.sub(r"[()]", "", meta.get("author_name") or "SBOM author")
        creators.append(f"Organization: {nm}" + (f" ({meta['author_email']})" if meta.get("author_email") else ""))
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{root.name}-{root.version or 'unversioned'}",
        "documentNamespace": f"https://cra-robot.invalid/spdxdocs/{re.sub(r'[^A-Za-z0-9.-]+', '-', root.name)}-{ns_id}",
        "creationInfo": {"created": meta["timestamp"], "creators": creators,
                         "comment": "Stitched by cra-robot from the source tree and public registry metadata; see each package comment for evidence."},
        "documentDescribes": [ids[root.ref()]],
        "packages": pkgs,
        "relationships": rels,
    }
