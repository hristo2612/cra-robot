"""Tests for `cra-robot techfile` (fixtures in tests/fixtures/techfile)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

import pytest

from cra_robot.cli import main
from cra_robot.techfile import evidence as ev
from cra_robot.techfile.doc import H, P, Code, Doc, Link, Table, to_html, to_markdown

FIX = Path(__file__).parent / "fixtures" / "techfile"
REPO, BUNDLE = FIX / "repo", FIX / "bundle"
ORACLE = Path(os.environ.get("CRA_ROBOT_ORACLE", Path.home() / "data/empirical-swarm/lane3/oracle")) / "check_evidence_links.py"
STAMP = "2026-12-19T12:00:00+02:00"
LINK = re.compile(r"\[([^\[\]]*)\]\(([^)\s]+)\) sha256:([0-9a-f]{64})")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def gen(tmp: Path, bundle: Path = BUNDLE, repo: Path = REPO, *extra: str) -> tuple[Path, Path, str]:
    out = tmp / "out"
    rc = main(["techfile", str(repo), "--bundle", str(bundle), "-o", str(out), "--timestamp", STAMP, *extra])
    assert rc == 0
    md = next(out.glob("*.techfile.md"))
    return md, md.with_suffix(".html"), md.read_text()


def row(md: str, point: str) -> str:
    """The table line for a requirement point."""
    lines = [l for l in md.splitlines() if l.startswith(f"| {point} |")]
    assert len(lines) == 1, (point, lines)
    return lines[0]


def status(md: str, point: str) -> str:
    return re.search(r"\*\*(EVIDENCE|PARTIAL|GAP)\*\*", row(md, point)).group(1)


def partial_bundle(tmp: Path, keep: set[str]) -> Path:
    b = tmp / "bundle"
    b.mkdir()
    for p in BUNDLE.iterdir():
        if ev.classify(p.name) in keep:
            shutil.copy(p, b / p.name)
    return b


# ------------------------------------------------------------------ links

def test_every_link_resolves_with_its_digest(tmp_path):
    md_path, _, md = gen(tmp_path)
    links = LINK.findall(md)
    assert len(links) > 20
    for _, href, digest in links:
        target = md_path.parent / unquote(href)
        assert target.is_file(), href
        assert sha(target) == digest, href
    # no link without a digest outside the regulation URLs
    for m in re.finditer(r"\]\(([^)\s]+)\)( sha256:)?", md):
        assert m.group(2) or m.group(1).startswith("https://"), m.group(0)


@pytest.mark.skipif(not ORACLE.is_file(), reason="frozen lane 3 referee not on this machine")
def test_frozen_referee_passes(tmp_path):
    md_path, _, _ = gen(tmp_path)
    r = subprocess.run([sys.executable, str(ORACLE), str(md_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
    assert "ok_pct: 100.00" in r.stdout


def test_evidence_is_a_frozen_copy(tmp_path):
    """Changing the bundle after generation must not break the techfile."""
    b = partial_bundle(tmp_path, {k for k, _, _ in ev.BUNDLE_KINDS})
    md_path, _, md = gen(tmp_path, b)
    (b / "demo.cdx.json").write_text("{}\n")
    for _, href, digest in LINK.findall(md):
        assert sha(md_path.parent / unquote(href)) == digest
    assert "/home/" not in md and str(BUNDLE) not in md  # no absolute source paths


def test_sha256sums_matches_copies(tmp_path):
    md_path, _, _ = gen(tmp_path)
    ev_dir = md_path.parent / "evidence"
    lines = (ev_dir / "SHA256SUMS").read_text().splitlines()
    assert lines
    for line in lines:
        digest, rel = line.split("  ", 1)
        assert sha(ev_dir / rel) == digest


def test_path_with_space_is_percent_encoded(tmp_path):
    _, _, md = gen(tmp_path)
    assert "(evidence/repo/tools%20dir/Dockerfile) sha256:" in md


def test_rerun_replaces_own_evidence_but_refuses_foreign_folder(tmp_path):
    gen(tmp_path)
    gen(tmp_path)  # same OUTDIR again: fine
    other = tmp_path / "other"
    (other / "evidence").mkdir(parents=True)
    (other / "evidence" / "keep.txt").write_text("not ours")
    rc = main(["techfile", str(REPO), "--bundle", str(BUNDLE), "-o", str(other)])
    assert rc == 2
    assert (other / "evidence" / "keep.txt").read_text() == "not ours"


def test_deterministic_with_fixed_timestamp(tmp_path):
    _, h1, a = gen(tmp_path / "a")
    _, h2, b = gen(tmp_path / "b")
    assert a == b and h1.read_text() == h2.read_text()


# ---------------------------------------------------------------- content

def test_numbers_are_read_from_the_linked_files(tmp_path):
    _, _, md = gen(tmp_path)
    sbom = json.loads((BUNDLE / "demo.cdx.json").read_text())
    n = 0
    stack = list(sbom["components"])
    while stack:
        c = stack.pop()
        n += 1
        stack += c.get("components") or []
    r = row(md, "Annex I Part II (1)")
    assert f"lists {n} components (1 with scope excluded, 4 with a package URL)" in r
    assert "SPDX 2.3 document lists 6 packages" in r
    assert status(md, "Annex I Part II (1)") == "EVIDENCE"
    assert "(evidence/bundle/demo.cdx.json) sha256:" in r


def test_open_vex_items_make_2a_partial_never_evidence(tmp_path):
    _, _, md = gen(tmp_path)
    r = row(md, "Annex I Part I (2)(a)")
    assert status(md, "Annex I Part I (2)(a)") == "PARTIAL"
    assert "2 under_investigation" in r and "1 not_affected" in r
    assert "Gap: 2 open" in r
    assert "osv-scanner result: 3 packages with 4 vulnerability entries" in r


def full_coverage_report(b: Path) -> None:
    rep = json.loads((BUNDLE / "demo.vex-report.json").read_text())
    rep["coverage"].update({"checkable": 4, "checked": 4, "not_checkable": 0, "not_checkable_by_reason": {}})
    (b / "demo.vex-report.json").write_text(json.dumps(rep))


def test_2a_evidence_only_when_nothing_open(tmp_path):
    b = partial_bundle(tmp_path, {"sbom_cdx", "spdx", "osv", "vex_report"})
    full_coverage_report(b)
    vex = json.loads((BUNDLE / "demo.openvex.json").read_text())
    for s in vex["statements"]:
        s["status"] = "not_affected"
    (b / "demo.openvex.json").write_text(json.dumps(vex))
    _, _, md = gen(tmp_path, b)
    assert status(md, "Annex I Part I (2)(a)") == "EVIDENCE"


def test_2a_states_coverage_and_never_calls_unchecked_clean(tmp_path):
    _, _, md = gen(tmp_path)
    r = row(md, "Annex I Part I (2)(a)")
    assert "Coverage (VEX report): 3 of 4 SBOM components checked against OSV" in r
    assert "looked up by source package, the way OSV keys them: 1 source package, 1 with OSV records" in r
    assert "OSV lookup by source package: 1 binary package with 1 vulnerability entry" in r
    assert "Gap: 1 component could not be checked: 1 no package URL (name not resolved)" in r
    assert "an empty result is unknown, not clean" in r
    assert "(evidence/bundle/demo.osv-source.json) sha256:" in r


def test_2a_ros_gap_is_said_plainly_and_blocks_evidence(tmp_path):
    b = partial_bundle(tmp_path, {"sbom_cdx", "spdx", "osv", "vex_report"})
    vex = json.loads((BUNDLE / "demo.openvex.json").read_text())
    for s in vex["statements"]:
        s["status"] = "not_affected"
    (b / "demo.openvex.json").write_text(json.dumps(vex))
    rep = json.loads((BUNDLE / "demo.vex-report.json").read_text())
    rep["coverage"].update({"components": 277, "not_checkable": 273,
                            "not_checkable_by_reason": {"ROS apt package (pkg:deb/ros): OSV has no ecosystem for packages.ros.org": 273}})
    (b / "demo.vex-report.json").write_text(json.dumps(rep))
    _, _, md = gen(tmp_path, b)
    r = row(md, "Annex I Part I (2)(a)")
    assert status(md, "Annex I Part I (2)(a)") == "PARTIAL"
    assert "Gap: 273 components could not be checked: 273 ROS apt package (pkg:deb/ros): OSV has no ecosystem for packages.ros.org" in r


def test_2a_without_coverage_numbers_is_partial(tmp_path):
    b = partial_bundle(tmp_path, {"sbom_cdx", "spdx", "osv", "vex_report"})
    vex = json.loads((BUNDLE / "demo.openvex.json").read_text())
    for s in vex["statements"]:
        s["status"] = "not_affected"
    (b / "demo.openvex.json").write_text(json.dumps(vex))
    rep = json.loads((BUNDLE / "demo.vex-report.json").read_text())
    del rep["coverage"]
    (b / "demo.vex-report.json").write_text(json.dumps(rep))
    _, _, md = gen(tmp_path, b)
    assert status(md, "Annex I Part I (2)(a)") == "PARTIAL"
    assert "Gap: the VEX report gives no coverage numbers" in row(md, "Annex I Part I (2)(a)")


def test_missing_bundle_files_are_gaps(tmp_path):
    b = partial_bundle(tmp_path, {"sbom_cdx", "spdx"})
    _, _, md = gen(tmp_path, b)
    for p in ("Annex I Part I (2)(a)", "Annex I Part I (2)(d)", "Annex I Part I (2)(e)"):
        assert status(md, p) == "GAP", p
    for label in ("OpenVEX", "osv-scanner result", "CycloneDX VEX", "VEX build report", "SROS2 audit findings", "SBOM build report"):
        line = next(l for l in md.splitlines() if l.startswith(f"| {label} |"))
        assert "**GAP**" in line and "missing from the bundle" in line


def test_empty_bundle_still_writes_a_file_of_gaps(tmp_path):
    b = tmp_path / "empty"
    b.mkdir()
    _, _, md = gen(tmp_path, b)
    assert status(md, "Annex I Part II (1)") == "GAP"
    assert status(md, "Annex VII (8)") == "GAP"


def test_sros2_rows_use_findings(tmp_path):
    _, _, md = gen(tmp_path)
    assert status(md, "Annex I Part I (2)(d)") == "PARTIAL"
    assert "SROS2-PERM-DEFAULT-ALLOW x1" in row(md, "Annex I Part I (2)(d)")
    e = row(md, "Annex I Part I (2)(e)")
    assert "SROS2-ENV-DISABLED x1" in e and "SROS2-GOV-NO-ENCRYPT x1" in e
    assert "(evidence/bundle/demo.sros2-findings.json) sha256:" in e


def test_sros2_findings_flag_overrides_bundle(tmp_path):
    b = partial_bundle(tmp_path, {"sbom_cdx"})
    f = tmp_path / "audit.json"
    f.write_text("[]\n")
    _, _, md = gen(tmp_path, b, REPO, "--sros2-findings", str(f))
    r = row(md, "Annex I Part I (2)(d)")
    assert "PARTIAL" in r and "0 findings in total" in r
    assert "(evidence/sros2/audit.json) sha256:" in r


def test_repository_evidence(tmp_path):
    _, _, md = gen(tmp_path)
    r3 = row(md, "Annex I Part II (3)")
    # a keyword in a CI file is a configured check, not proof of effective, regular testing
    assert status(md, "Annex I Part II (3)") == "PARTIAL"
    assert "ci.yml: codeql (line 13)" in r3 and "(keyword match)" in r3 and "keep the CI run records" in r3
    assert "docs.yml" not in r3  # comments, prose and path filters do not count
    assert status(md, "Annex I Part II (5)") == "EVIDENCE"
    r6 = row(md, "Annex I Part II (6)")
    assert "SECURITY.md line 5 gives an email address (security@robot-maker.test)" in r6
    assert status(md, "Annex I Part II (6)") == "EVIDENCE"
    assert status(md, "Annex I Part II (4)") == "PARTIAL"
    assert status(md, "Annex I Part II (2)") == "PARTIAL"
    assert "dependabot.yml" in row(md, "Annex I Part II (2)")
    k = row(md, "Annex I Part I (2)(k)")
    assert "-fstack-protector-strong (line 4)" in k and "_FORTIFY_SOURCE" in k
    assert status(md, "Annex VII (3)") == "PARTIAL"
    assert "threat-model.md" in row(md, "Annex VII (3)")


def test_bare_repo_has_gaps(tmp_path):
    repo = tmp_path / "bare"
    repo.mkdir()
    _, _, md = gen(tmp_path, BUNDLE, repo)
    for p in ("Annex I Part II (3)", "Annex I Part II (5)", "Annex I Part II (6)", "Annex I Part I (2)(k)"):
        assert status(md, p) == "GAP", p


def test_never_claims_compliance(tmp_path):
    _, html, md = gen(tmp_path)
    for text in (md, html.read_text()):
        assert not re.search(r"\bcomplian|\bcomplies\b|\bcompliant\b|\bconforms\b|\bfulfils\b|\bsatisfies\b", text, re.I)
    assert "not legal advice" in md


def test_every_requirement_point_present(tmp_path):
    _, _, md = gen(tmp_path)
    points = ["Annex I Part I (1)"] + [f"Annex I Part I (2)({c})" for c in "abcdefghijklm"] + \
             [f"Annex I Part II ({i})" for i in range(1, 9)] + [f"Annex VII ({i})" for i in range(1, 9)] + \
             ["Article 13", "Article 14", "Article 31", "Article 10", "Annex III 1.1.9", "Annex III 1.2.1", "Annex IV"]
    for p in points:
        assert status(md, p) in ("EVIDENCE", "PARTIAL", "GAP")
    assert "11 December 2027" in md and "11 September 2026" in md and "20 January 2027" in md
    assert "11 June 2026" in md
    # the source check names the Official Journal copies the numbers were checked against
    assert "checked on 19 December 2026 against the Publications Office copies" in md
    assert "32024R2847" in md and "32023R1230R(01)" in md
    assert "not re-checked" not in md


def test_paraphrases_follow_the_official_journal_wording(tmp_path):
    _, _, md = gen(tmp_path)
    assert "by the product itself or by connected devices" in md  # CRA Annex I Part I (2)(i)
    iv = next(l for l in md.splitlines() if "| Annex IV |" in l)
    assert "declaration of incorporation of built-in partly completed machinery" in iv
    assert "instructions, declaration)" not in iv
    assert "twentieth day after publication" in md  # entry into force is derived, Article 71(1)


def test_options_appear(tmp_path):
    _, _, md = gen(tmp_path, BUNDLE, REPO, "--product-name", "Demo Bot", "--manufacturer", "Acme Robotics",
                   "--intended-purpose", "Indoor delivery robot")
    assert "# Draft technical file: Demo Bot" in md
    assert "| Manufacturer | Acme Robotics |" in md
    assert "Indoor delivery robot" in row(md, "Annex VII (1)")


# ------------------------------------------------------------------- HTML

def test_html_has_same_links_and_no_external_assets(tmp_path):
    _, html_path, md = gen(tmp_path)
    html = html_path.read_text()
    md_links = [(h, d) for _, h, d in LINK.findall(md)]
    html_links = re.findall(r'<a href="([^"]+)">[^<]*</a> <code class="sha">sha256:([0-9a-f]{64})</code>', html)
    assert html_links == md_links
    assert '<meta name="viewport"' in html
    assert not re.search(r"<(script|link|img|iframe)\b", html, re.I)
    assert "url(" not in html and "@import" not in html


def test_markdown_escaping_cannot_forge_links(tmp_path):
    d = Doc("t [x](y)")
    d.add(H(2, "a_b *c*"), P(["see [fake](evidence/nothing) and ", Code("a|b"), " ", Link("f [1]", "e/a b.txt", "0" * 64)]),
          Table(["A"], [[["x | y"]]]))
    md = to_markdown(d)
    assert "[fake]" not in md and "(fake)(evidence/nothing)" in md
    assert "[f (1)](e/a%20b.txt) sha256:" + "0" * 64 in md
    assert "a_b \\*c\\*" in md and "x \\| y" in md and "`a/b`" in md
    h = to_html(d)
    assert "(fake)(evidence/nothing)" in h
    assert 'href="e/a%20b.txt"' in h


# ---------------------------------------------------------------- scanners

def test_ci_scanner_ignores_comments_and_filters():
    text = "# - run: codeql here\n  - '!.clang-tidy'\n  runs-on: x  # zizmor: ignore\n  - run: semgrep scan\n  build_type: AddressSanitizer\n"
    assert ev.ci_security_hits(text, "build.yml") == [(4, "semgrep"), (5, "AddressSanitizer")]
    assert ev.ci_security_hits("steps:\n  - run: make\n", "fuzzing.yml") == []
    assert ev.ci_security_hits("steps:\n  - run: ./fuzz-all\n", "fuzzing.yml") == [(2, "fuzz")]


def test_contact_detection():
    assert ev.contact_in("mail git@github.com\nwrite to sec@acme.io\n") == (2, "email address", "sec@acme.io")
    assert ev.contact_in("Click Report a Vulnerability\n")[1] == "reporting channel"
    assert ev.contact_in("nothing here\n") is None


def test_bundle_discovery_prefers_named_files(tmp_path):
    for n in ("a.cdx.json", "demo.cdx.json", "demo.vex.cdx.json", "demo.openvex.json", "x.openvex.json"):
        (tmp_path / n).write_text("{}")
    base, files, notes = ev.discover_bundle(tmp_path, ["demo"])
    assert base == "demo"
    assert files["sbom_cdx"].name == "demo.cdx.json" and files["vex_cdx"].name == "demo.vex.cdx.json"
    assert files["openvex"].name == "demo.openvex.json"
    assert any("ignored a.cdx.json" in n for n in notes)


def test_invalid_json_is_noted_not_used(tmp_path):
    b = partial_bundle(tmp_path, {"sbom_cdx", "spdx"})
    (b / "demo.openvex.json").write_text("{ truncated")
    _, _, md = gen(tmp_path, b)
    assert status(md, "Annex I Part I (2)(a)") == "GAP"
    assert "demo.openvex.json is not valid JSON" in md


def test_missing_inputs_exit_2(tmp_path):
    assert main(["techfile", str(tmp_path / "nope"), "--bundle", str(BUNDLE), "-o", str(tmp_path / "o")]) == 2
    assert main(["techfile", str(REPO), "--bundle", str(tmp_path / "nope"), "-o", str(tmp_path / "o")]) == 2
    assert main(["techfile", str(REPO), "--bundle", str(BUNDLE), "-o", str(tmp_path / "o"), "--timestamp", "yesterday"]) == 2


def test_disclosure_needs_a_publish_statement():
    assert ev.first_line("We receive reports through GitHub Security Advisories.\n", ev.DISCLOSE_RX) is None
    assert ev.first_line("Intro.\nIf warranted we publish an advisory or a CVE.\n", ev.DISCLOSE_RX)[0] == 2
    assert ev.first_line("Fixed issues are published as security advisories.\n", ev.DISCLOSE_RX)[0] == 1
    assert ev.first_line("x\ny\nAfter the embargo period the page is updated.\n", ev.DISCLOSE_RX)[0] == 3


def test_sanitizers_are_not_hardening():
    assert ev.hardening_hits("set(FLAGS -fsanitize=address)\n") == []
    assert ev.hardening_hits("add_compile_options(-fstack-protector-strong)\n") == [(1, "-fstack-protector-strong")]


def test_symlink_out_of_repo_is_not_copied(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(REPO, repo)
    secret = tmp_path / "secret.txt"
    secret.write_text("private")
    (repo / "SECURITY.md").unlink()
    (repo / "SECURITY.md").symlink_to(secret)
    md_path, _, md = gen(tmp_path, BUNDLE, repo)
    assert not (md_path.parent / "evidence/repo/SECURITY.md").exists()
    assert "skipped repository file SECURITY.md" in md
    assert status(md, "Annex I Part II (5)") == "GAP"


def test_wrong_json_shapes_do_not_crash(tmp_path):
    b = tmp_path / "bundle"
    b.mkdir()
    (b / "demo.cdx.json").write_text("[1, 2]")
    (b / "demo.openvex.json").write_text('{"statements": ["x", null]}')
    (b / "demo.osv.json").write_text('{"results": [1, {"packages": [2]}]}')
    (b / "demo.sros2-findings.json").write_text('"text"')
    _, _, md = gen(tmp_path, b)
    assert status(md, "Annex I Part II (1)") == "PARTIAL"
    assert "demo.cdx.json is valid JSON but not the expected shape" in md
    assert status(md, "Annex I Part I (2)(d)") == "GAP"


def test_commented_hardening_flag_is_not_evidence(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "CMakeLists.txt").write_text("# TODO add -fstack-protector-strong\nproject(x)\n")
    _, _, md = gen(tmp_path, BUNDLE, repo)
    assert status(md, "Annex I Part I (2)(k)") == "GAP"


def test_vex_made_for_another_sbom_is_never_evidence(tmp_path):
    _, _, md = gen(tmp_path / "match")
    assert "names this SBOM's serial number" in row(md, "Annex I Part I (2)(a)")
    b = partial_bundle(tmp_path, {"sbom_cdx", "spdx", "osv", "vex_report"})
    vex = json.loads((BUNDLE / "demo.openvex.json").read_text())
    for s in vex["statements"]:
        s["status"] = "not_affected"
    (b / "demo.openvex.json").write_text(json.dumps(vex))
    cdx = json.loads((BUNDLE / "demo.vex.cdx.json").read_text())
    cdx["metadata"]["properties"][1]["value"] = "urn:uuid:99999999-0000-4000-8000-000000000009"
    (b / "demo.vex.cdx.json").write_text(json.dumps(cdx))
    _, _, md = gen(tmp_path / "stale", b)
    r = row(md, "Annex I Part I (2)(a)")
    assert status(md, "Annex I Part I (2)(a)") == "PARTIAL"
    assert "made for SBOM urn:uuid:99999999" in r


def test_automated_not_affected_needs_analyst(tmp_path):
    b = partial_bundle(tmp_path, {"sbom_cdx", "spdx", "osv", "vex_report", "vex_cdx"})
    vex = json.loads((BUNDLE / "demo.openvex.json").read_text())
    for s in vex["statements"]:
        s["status"] = "not_affected"
    vex["author"] = "cra-robot (automated triage; statuses need analyst review)"
    (b / "demo.openvex.json").write_text(json.dumps(vex))
    _, _, md = gen(tmp_path, b)
    assert status(md, "Annex I Part I (2)(a)") == "PARTIAL"
    assert "3 not_affected statuses were set by automated triage" in row(md, "Annex I Part I (2)(a)")


def test_coverage_text_states_git_commit_lookup():
    from cra_robot.techfile.build import coverage_text
    cov = {"components": 10, "checked": 8, "checked_by": {"OSV by git commit": 5}, "not_checkable": 2,
           "not_checkable_by_reason": {"no version (unpinned or unresolved)": 2},
           "git_commit": {"pinned": 38, "checked": 36, "uncheckable": 2, "with_osv_records": 1}}
    txt, gap = coverage_text(cov)
    assert "38 pinned git commits" in txt and "36 checked on OSV by commit" in txt and "2 uncheckable" in txt
    assert "1 with OSV records" in txt and gap
    cov["git_commit"] = {"pinned": 3, "checked": 0, "uncheckable": 0, "not_queried": 3, "with_osv_records": 0}
    txt, gap = coverage_text(cov)
    assert "not looked up" in txt and gap
