"""The auditor on a blind set it was not built against.

tests/fixtures/sros2_blind/ holds 24 cases (12 broken, 12 near-miss clean ones)
written by a separate agent from the frozen taxonomy text alone, without access to
this auditor or its fixtures (build.py and selfcheck.py are that agent's; its
selfcheck re-derives every label from the files). Scored with the frozen referee's
metric on 19 Dec 2026: case and finding precision and recall all 1.0000.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from cra_robot.sros2 import audit_suite

BLIND = Path(__file__).parent / "fixtures" / "sros2_blind"
NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)


def test_blind_labels_match_exactly():
    labels = json.loads((BLIND / "LABELS.json").read_text())
    expected = {c["id"]: sorted(c["expected_codes"]) for c in labels["cases"]}
    got = {r.name: sorted({f["code"] for f in r.findings()}) for r in audit_suite(BLIND / "cases", NOW)}
    assert got == expected
