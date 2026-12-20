"""The auditor on the 30 frozen cases.

``JUDGED`` is the auditor's own output at the run the frozen referee scored
PASS with no miss and no false positive (case and finding precision and
recall all 1.0000; lane 3 judge-log line 61, 19 Dec 2026). It is a regression
snapshot, not a copy of the referee's label file, which this repository never
reads. If a later change alters this output, score again with the judge
before touching the snapshot.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cra_robot.sros2 import CODES, audit_case, audit_suite

FROZEN = Path(__file__).parent / "fixtures" / "sros2_frozen"
NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)

JUDGED: dict[str, list[str]] = {
    "sros2-01": ["SROS2-ENV-KEYSTORE-MISMATCH"],
    "sros2-02": ["SROS2-GOV-NO-AUTH", "SROS2-GOV-NO-ENCRYPT"],
    "sros2-05": ["SROS2-P7S-MISMATCH", "SROS2-PERM-WILDCARD"],
    "sros2-06": ["SROS2-PERM-WILDCARD"],
    "sros2-08": ["SROS2-P7S-MISMATCH"],
    "sros2-10": ["SROS2-ENV-PERMISSIVE"],
    "sros2-11": ["SROS2-GRANT-EXPIRED"],
    "sros2-12": ["SROS2-P7S-MISMATCH"],
    "sros2-13": ["SROS2-CERT-EXPIRED"],
    "sros2-14": ["SROS2-GOV-NO-ACCESS-CONTROL", "SROS2-GOV-NO-ENCRYPT"],
    "sros2-15": ["SROS2-PERM-DEFAULT-ALLOW"],
    "sros2-18": ["SROS2-ENV-DISABLED"],
    "sros2-21": ["SROS2-CERT-EXPIRING"],
    "sros2-23": ["SROS2-KEY-PERMS"],
    "sros2-29": ["SROS2-P7S-MISSING"],
}


@pytest.fixture(scope="module")
def reports():
    return {r.name: r for r in audit_suite(FROZEN, NOW)}


def test_thirty_cases_audited_without_warnings(reports):
    assert sorted(reports) == [f"sros2-{n:02d}" for n in range(1, 31)]
    assert {name: r.warnings for name, r in reports.items() if r.warnings} == {}


def test_output_equals_the_judged_run(reports):
    got = {name: sorted(f["code"] for f in r.findings()) for name, r in reports.items() if r.findings()}
    assert got == JUDGED


def test_findings_have_the_report_shape(reports):
    for report in reports.values():
        for f in report.findings():
            assert set(f) == {"case", "code", "file", "message", "evidence"}
            assert f["case"] == report.name and f["code"] in CODES
            assert f["message"] == CODES[f["code"]]
            assert f["evidence"] and f["evidence"][0].startswith(f["file"] + ": ")
            for line in f["evidence"]:  # "<file relative to the case>: <what was found>"
                assert (FROZEN / report.name / line.split(": ", 1)[0]).parent.is_dir()


@pytest.mark.parametrize("case", ["sros2-01", "sros2-02", "sros2-05", "sros2-07", "sros2-13", "sros2-23", "sros2-28", "sros2-29"])
def test_the_folder_name_plays_no_part(case, tmp_path):
    """The same files under another name, in another place, give the same codes."""
    renamed = tmp_path / "some other robot"
    shutil.copytree(FROZEN / case, renamed, symlinks=True)
    report = audit_case(renamed, NOW)
    assert report.name == "some other robot"
    assert sorted(f["code"] for f in report.findings()) == JUDGED.get(case, [])
