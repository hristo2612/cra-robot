"""Launch kit: the audit offer and the SECURE grant kit, checked offline (the live checks are the frozen judge's)."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LAUNCH = REPO / "launch"
ADDRESS = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def kit_files() -> list[Path]:
    return sorted(p for p in LAUNCH.rglob("*") if p.is_file())


def test_launch_kit_ships_no_company_list():
    # The kit is demo output, the audit offer and the grant kit. A list of companies to write to is not public material.
    assert [p.name for p in kit_files() if p.suffix.lower() in (".csv", ".tsv", ".xlsx", ".ods")] == []


def test_public_docs_do_not_point_at_a_company_list():
    for doc in (REPO / "README.md", LAUNCH / "README.md", LAUNCH / "pitch.md"):
        assert not re.search(r"targets\.csv|score_targets", doc.read_text()), doc.name


def test_launch_kit_carries_no_contact_addresses():
    for p in kit_files():
        if p.suffix.lower() in (".md", ".txt", ".csv", ".tsv", ".cast", ".json"):
            assert ADDRESS.findall(p.read_text()) == [], p.name


def test_secure_kit_files_are_complete_and_cite_the_call():
    alltxt = ""
    for name in ("GRANT_TEMPLATE.md", "ELIGIBILITY_CHECKLIST.md", "WORK_PACKAGES.md"):
        t = (LAUNCH / "secure-grant-kit" / name).read_text()
        alltxt += t
        assert len(re.findall(r"\w+", t)) >= 400, name
        assert re.search(r"29 January 2027", t) and "secure4sme.eu" in t, name
        assert not re.search(r"\bTODO\b|\bTBD\b|lorem ipsum", t, re.I), name
        assert "\u2014" not in t, name
    for needle in (r"EUR 30,000", r"50%", r"Annex I\b", r"Annex VII\b", r"1\.1\.9", r"1\.2\.1", r"Annex IV\b"):
        assert re.search(needle, alltxt), needle


def test_secure_kit_states_the_four_annex_1_rules_that_can_sink_an_application():
    kit = LAUNCH / "secure-grant-kit"
    text = "".join((kit / n).read_text() for n in ("GRANT_TEMPLATE.md", "ELIGIBILITY_CHECKLIST.md", "WORK_PACKAGES.md"))
    assert re.search(r"180 calendar days", text)
    assert not re.search(r"\b6-month|\bsix-month|\b6 months", text, re.I)          # 6 months is 181 to 184 days
    assert "National Cybersecurity Coordination Centre" in text and "NCC" in text
    assert re.search(r"Ultimate Beneficial Owner", text) and re.search(r"ownership and control", text, re.I)
    assert re.search(r"after the signature of the Sub-Grant Agreement", text)


def test_pitch_does_not_claim_the_machinery_regulation_asks_for_an_sbom():
    text = (LAUNCH / "pitch.md").read_text()
    assert "Both expect a software bill of materials" not in text
    assert re.search(r"Machinery Regulation[^.]*technical file|technical file[^.]*Machinery Regulation", text)
