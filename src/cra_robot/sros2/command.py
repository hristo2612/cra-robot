"""``cra-robot audit-sros2``: read-only static audit of an SROS2 deployment.

    cra-robot audit-sros2 PATH [--now 2026-12-19T00:00:00Z] [--suite]
                               [--format json|text] [-o FILE] [--fs-modes]

PATH is one project folder (``keystore/`` plus optional ``runtime.env``,
``docker-compose.yml`` or ``compose.yaml``, ``Dockerfile``,
``launch/*.launch.xml``/``.launch.py``/``.launch.yaml``, ``deployed_modes.txt``).
With ``--suite`` it is a folder whose immediate subfolders are each one
project; a subfolder with no keystore and no runtime file is skipped and named
on stderr.

JSON output is an array with one object per finding::

    {"case": "<folder name>", "code": "SROS2-...", "file": "<first file, relative to the case>",
     "message": "<what the code means>", "evidence": ["<file>: <what was found there>", ...]}

Exit code: 0 no findings, 1 findings, 2 usage error (or a case that could not
be audited to the end; the partial report is still written). Warnings (a file
that cannot be read) go to stderr and never change the exit code.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import audit, openssl
from .codes import CODES
from .documents import parse_datetime

PROG = "cra-robot audit-sros2"


def configure(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("path", metavar="PATH", help="project folder holding keystore/ (with --suite: a folder of such folders)")
    parser.add_argument("--now", metavar="DATETIME", help="reference date for every date rule, e.g. 2026-12-19T00:00:00Z (default: the current UTC time)")
    parser.add_argument("--suite", action="store_true", help="treat every immediate subfolder of PATH as one case")
    parser.add_argument("--format", choices=("json", "text"), default="text", help="output format (default: text)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout (never inside PATH)")
    parser.add_argument("--sarif", metavar="FILE", help="also write the findings as SARIF 2.1.0 (GitHub code scanning) to FILE (never inside PATH)")
    parser.add_argument("--sarif-root", metavar="DIR", help="write SARIF paths relative to DIR, for example the repository root "
                        "that GitHub code scanning resolves them against (default: relative to PATH); DIR must contain PATH")
    parser.add_argument("--fs-modes", action="store_true", help="when a case has no deployed_modes.txt, read private key modes from the file system")
    parser.epilog = "Finding codes: " + ", ".join(CODES)


def _fail(message: str) -> int:
    print(f"{PROG}: error: {message}", file=sys.stderr)
    return 2


def _text_report(reports: list[audit.CaseReport], now: datetime) -> str:
    lines: list[str] = []
    flagged = 0
    total = 0
    for report in reports:
        findings = report.findings()
        if not findings:
            continue
        flagged += 1
        total += len(findings)
        lines.append(report.name)
        for f in findings:
            lines.append(f"  {f['code']}  {f['message']}")
            lines.extend(f"      {line}" for line in f["evidence"])  # type: ignore[union-attr]
    when = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    cases = f"{len(reports)} case{'s' if len(reports) != 1 else ''}"
    if total:
        lines.append("")
        lines.append(f"{total} finding{'s' if total != 1 else ''} in {flagged} of {cases} (reference date {when})")
    else:
        lines.append(f"No findings in {cases} (reference date {when})")
    return "\n".join(lines) + "\n"


def run(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.is_dir():
        return _fail(f"{args.path} is not a folder")
    if args.now:
        now = parse_datetime(args.now)
        if now is None:
            return _fail(f"--now {args.now!r} is not a date like 2026-12-19T00:00:00Z")
    else:
        now = datetime.now(timezone.utc).replace(microsecond=0)
    out_path = Path(args.output) if args.output else None
    if out_path is not None:
        inside = os.path.commonpath([os.path.realpath(root), os.path.realpath(out_path)]) == os.path.realpath(root)
        if inside:
            return _fail(f"-o {args.output} is inside PATH; the audit never writes into the audited folder")
    sarif_path = Path(args.sarif) if args.sarif else None
    sarif_prefix = ""
    if getattr(args, "sarif_root", None):
        base, here = os.path.realpath(args.sarif_root), os.path.realpath(root)
        if os.path.commonpath([base, here]) != base:
            return _fail(f"--sarif-root {args.sarif_root} does not contain {args.path}")
        rel = os.path.relpath(here, base).replace(os.sep, "/")
        sarif_prefix = "" if rel == "." else rel + "/"
    if sarif_path is not None and os.path.commonpath([os.path.realpath(root), os.path.realpath(sarif_path)]) == os.path.realpath(root):
        return _fail(f"--sarif {args.sarif} is inside PATH; the audit never writes into the audited folder")
    if not args.suite and not audit.looks_like_case(root):
        return _fail(f"{args.path} holds no keystore/ and no runtime file (for a folder of cases use --suite)")

    try:
        openssl.executable()
        if args.suite:
            skipped: list[str] = []
            reports = audit.audit_suite(root, now, fs_modes=args.fs_modes, skipped=skipped)
            for name in skipped:
                print(f"{PROG}: note: {name}/ skipped, not a case (no keystore/ and no runtime file)", file=sys.stderr)
        else:
            reports = [audit.audit_case(root, now, fs_modes=args.fs_modes)]
    except openssl.OpenSSLUnavailable as e:
        return _fail(str(e))

    failed = False
    for report in reports:
        for warning in report.warnings:
            print(f"{PROG}: warning: {report.name}: {warning}", file=sys.stderr)
        if report.error:
            failed = True
            print(f"{PROG}: error: {report.name}: {report.error}", file=sys.stderr)

    findings = [f for report in reports for f in report.findings()]
    if args.format == "json":
        text = json.dumps(findings, indent=2, ensure_ascii=False) + "\n"
    else:
        text = _text_report(reports, now)
    if out_path is not None:
        try:
            out_path.write_text(text, encoding="utf-8")
        except OSError as e:
            return _fail(f"cannot write {args.output}: {e}")
        print(f"{PROG}: {len(findings)} finding{'s' if len(findings) != 1 else ''} in {len(reports)} case{'s' if len(reports) != 1 else ''}, written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if sarif_path is not None:
        from .. import sarif
        try:
            sarif.write(sarif_path, sarif.sros2_log(reports, root, args.suite, sarif_prefix))
        except OSError as e:
            return _fail(f"cannot write {args.sarif}: {e}")
    if failed:
        return 2  # the report above is incomplete; never pass that off as a result
    return 1 if findings else 0
