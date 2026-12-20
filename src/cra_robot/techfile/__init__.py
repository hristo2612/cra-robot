"""`cra-robot techfile`: an evidence-linked draft technical file (EU CRA + Machinery Regulation).

    cra-robot techfile REPO --bundle DIR -o OUTDIR [--product-name N] [--intended-purpose TEXT]
        [--manufacturer N] [--sros2-findings FILE] [--timestamp ISO]

Writes OUTDIR/<name>.techfile.md, OUTDIR/<name>.techfile.html and
OUTDIR/evidence/. <name> is the base name of the bundle's CycloneDX SBOM
(``<name>.cdx.json``), or the repository folder name when there is none.

Every requirement row is EVIDENCE, PARTIAL or GAP. Every evidence link is
``[label](evidence/...) sha256:<hex>`` on one line, the format the frozen
lane 3 referee (check_evidence_links.py) checks. Missing evidence is written
as GAP, never as meeting the requirement.

Why copy the evidence instead of linking the files in place:
- The bundle folder is rewritten whenever `cra-robot sbom` or `vex` runs
  again (the lane 3 pipeline regenerates out/<repo>/ during the day). A link
  to a file in place would keep its path but lose its digest, so the file
  would silently stop proving what the row says. A copy freezes exactly the
  bytes the numbers were read from.
- OUTDIR becomes self-contained and portable: a customer or a market
  surveillance authority gets one folder whose relative links resolve
  anywhere, plus evidence/SHA256SUMS for `sha256sum -c`.
- Absolute source paths of the machine that generated it never appear in
  the file; origins are written as "evidence bundle file X" or
  "repository file Y".
The cost is disk space (a few MB per repository for the SBOM JSON), which is
small next to the clarity.

Re-running into the same OUTDIR replaces the evidence folder, but only when it
carries the marker file this tool writes; any other folder is left alone and
the run fails.

Requirement numbers and paraphrases live in regs.py, which also records which
numbers could not be re-checked against EUR-Lex.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import build as _build
from . import evidence as _ev
from .doc import to_html, to_markdown


def configure(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo", metavar="REPO", help="source repository folder (read only)")
    p.add_argument("--bundle", required=True, metavar="DIR", help="folder with the files `cra-robot sbom` and `cra-robot vex` wrote")
    p.add_argument("-o", "--out-dir", required=True, metavar="OUTDIR", help="where to write the technical file and its evidence folder")
    p.add_argument("--product-name", metavar="N", help="product name (default: the SBOM's root component name)")
    p.add_argument("--intended-purpose", metavar="TEXT", help="intended purpose, as the manufacturer states it")
    p.add_argument("--manufacturer", metavar="N", help="manufacturer name")
    p.add_argument("--sros2-findings", metavar="FILE", help="SROS2 audit findings JSON (default: <name>.sros2-findings.json in the bundle)")
    p.add_argument("--timestamp", metavar="ISO", help="generation time to print (default: now, UTC); fix it for reproducible output")


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run(args: argparse.Namespace) -> int:
    repo, bundle, out = Path(args.repo), Path(args.bundle), Path(args.out_dir)
    if not repo.is_dir():
        print(f"cra-robot techfile: no such repository folder {repo}", file=sys.stderr)
        return 2
    if not bundle.is_dir():
        print(f"cra-robot techfile: no such bundle folder {bundle}", file=sys.stderr)
        return 2
    if args.timestamp:
        try:
            datetime.fromisoformat(args.timestamp.replace("Z", "+00:00"))
        except ValueError:
            print(f"cra-robot techfile: --timestamp is not ISO 8601: {args.timestamp}", file=sys.stderr)
            return 2
    else:
        args.timestamp = _now()
    out.mkdir(parents=True, exist_ok=True)
    store = _ev.Store(out)
    try:
        store.reset()
    except RuntimeError as e:
        print(f"cra-robot techfile: {e}", file=sys.stderr)
        return 2
    sros2 = Path(args.sros2_findings) if args.sros2_findings else None
    name, facts = _build.collect(repo, bundle, store, sros2, args)
    rows = _build.assess(facts)
    sums = store.write_sums()
    doc = _build.build_doc(facts, rows, store, sums, _build.versions())
    md, html = out / f"{name}.techfile.md", out / f"{name}.techfile.html"
    md.write_text(to_markdown(doc), encoding="utf-8")
    html.write_text(to_html(doc), encoding="utf-8")
    counts = {s: sum(1 for r in rows.values() if r.status == s) for s in (_build.EVIDENCE, _build.PARTIAL, _build.GAP)}
    print(f"cra-robot techfile: wrote {md} and {html} ({len(store.items)} evidence files; "
          f"{counts['EVIDENCE']} EVIDENCE, {counts['PARTIAL']} PARTIAL, {counts['GAP']} GAP)")
    return 0
