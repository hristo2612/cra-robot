"""The auditor on its own unit fixtures (tests/fixtures/sros2_unit).

``build_fixtures.py`` makes the case folders and ``EXPECTED.json``. For every
finding code there is at least one fixture where the code fires and at least
one look-alike where it must stay silent.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cra_robot.sros2 import CODES, audit_case

UNIT = Path(__file__).parent / "fixtures" / "sros2_unit"
CASES = UNIT / "cases"
MANIFEST = json.loads((UNIT / "EXPECTED.json").read_text())
FIXTURES: dict[str, dict] = MANIFEST["fixtures"]
NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)


def _codes(name: str) -> list[str]:
    report = audit_case(CASES / name, NOW)
    assert report.warnings == []
    return sorted(f["code"] for f in report.findings())


def test_reference_date_and_folders_agree_with_the_manifest():
    assert MANIFEST["reference_date"] == "2026-12-19T00:00:00Z"
    assert sorted(p.name for p in CASES.iterdir()) == sorted(FIXTURES)


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_fixture_gives_exactly_the_expected_codes(name):
    assert _codes(name) == FIXTURES[name]["expected"], FIXTURES[name]["about"]


@pytest.mark.parametrize("code", list(CODES))
def test_every_code_has_a_firing_and_a_silent_lookalike_fixture(code):
    firing = [n for n, f in FIXTURES.items() if code in f["fires"]]
    silent = [n for n, f in FIXTURES.items() if code in f["lookalike_for"] and n != "clean-baseline"]
    assert firing and silent
    for name in firing:
        assert code in FIXTURES[name]["expected"] and code in _codes(name)
    for name in silent:
        assert code not in FIXTURES[name]["expected"] and code not in _codes(name)


def test_manifest_names_only_known_codes():
    for name, f in FIXTURES.items():
        assert set(f["expected"]) | set(f["fires"]) | set(f["lookalike_for"]) <= set(CODES), name
        assert set(f["fires"]) <= set(f["expected"]), name


def _openssl_version() -> tuple[int, int]:
    try:
        out = subprocess.run(["openssl", "version"], capture_output=True, text=True, check=False).stdout
    except OSError:
        return (0, 0)
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


@pytest.mark.skipif(_openssl_version() < (3, 4), reason="the builder needs OpenSSL 3.4+ (deterministic ECDSA, x509 -not_after)")
def test_committed_fixtures_are_what_the_builder_makes(tmp_path):
    spec = importlib.util.spec_from_file_location("sros2_unit_builder", UNIT / "build_fixtures.py")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    manifest = builder.build(tmp_path / "cases")
    assert builder.differences(tmp_path / "cases", manifest) == []
