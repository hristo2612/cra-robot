"""Command-line entry point.

Each subcommand lives in its own module, which exposes two functions:

    configure(parser: argparse.ArgumentParser) -> None   # add its arguments
    run(args: argparse.Namespace) -> int                 # do the work, return an exit code

Modules are imported only when their subcommand runs, so a broken optional
module never stops the others.
"""

from __future__ import annotations

import argparse
import importlib
import sys

from . import __version__

SUBCOMMANDS = {
    "sbom": ("cra_robot.sbom.command", "Stitch a CycloneDX 1.6 and SPDX 2.3 SBOM for a ROS 2 / PX4 / Zephyr source tree"),
    "vex": ("cra_robot.vex", "Scan a stitched SBOM with osv-scanner and write OpenVEX + CycloneDX VEX"),
    "audit-sros2": ("cra_robot.sros2.command", "Read-only static audit of SROS2 keystores, governance, permissions and runtime config"),
    "diff": ("cra_robot.diff", "Compare two evidence bundles: component, vulnerability, SROS2 and BSI drift (JSON or a Markdown PR comment)"),
    "techfile": ("cra_robot.techfile", "Draft an evidence-linked EU CRA + Machinery Regulation technical file (Markdown + HTML)"),
}


def build_parser(argv: list[str] | None = None) -> argparse.ArgumentParser:
    """Build the parser; only the subcommand named in argv imports its module."""
    argv = sys.argv[1:] if argv is None else argv
    chosen = next((a for a in argv if a in SUBCOMMANDS), None)
    p = argparse.ArgumentParser(prog="cra-robot", description="EU CRA + Machinery Regulation evidence for ROS 2 robots: SBOM, VEX, SROS2 audit, technical file.")
    p.add_argument("--version", action="version", version=f"cra-robot {__version__}")
    sub = p.add_subparsers(dest="command", metavar="<command>")
    for name, (mod, help_) in SUBCOMMANDS.items():
        sp = sub.add_parser(name, help=help_, description=help_)
        sp.set_defaults(_module=mod)
        if name != chosen:
            continue
        try:
            importlib.import_module(mod).configure(sp)
        except (ImportError, AttributeError) as e:  # module not built yet, or broken
            sp.set_defaults(_missing=f"{type(e).__name__}: {e}")
            sp.add_argument("_rest", nargs=argparse.REMAINDER)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser(argv)
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    if getattr(args, "_missing", None):
        print(f"cra-robot {args.command}: not available ({args._missing})", file=sys.stderr)
        return 2
    return int(importlib.import_module(args._module).run(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
