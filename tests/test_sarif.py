"""SARIF 2.1.0 output of `audit-sros2 --sarif` and `vex --sarif` (GitHub code scanning)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft4Validator, Draft7Validator

FIX = Path(__file__).parent / "fixtures"
SCHEMA = json.loads((FIX / "sarif" / "sarif-schema-2.1.0.json").read_text())
NOW = "2026-12-19T00:00:00Z"
# the auditor's judged output on the 30 frozen cases (see test_sros2_frozen_suite.JUDGED)
from test_sros2_frozen_suite import JUDGED  # noqa: E402


def cli(*args, cwd=None):
    return subprocess.run([sys.executable, "-m", "cra_robot.cli", *args], capture_output=True, text=True, cwd=cwd)


def schema_errors(doc) -> list[str]:
    out = []
    for v in (Draft4Validator, Draft7Validator):
        out += [f"{v.__name__}: {e.message[:200]}" for e in v(SCHEMA).iter_errors(doc)]
    return out


def check_common(doc):
    assert schema_errors(doc) == []
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert run["tool"]["driver"]["name"] == "cra-robot"
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    for r in rules:
        assert r["shortDescription"]["text"].strip()
        assert r.get("help", {}).get("text", "").strip() or r.get("helpUri")
    seen = set()
    for res in run["results"]:
        assert res["ruleId"] in ids
        assert ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note", "none")
        assert res["message"]["text"].strip()
        fp = res["partialFingerprints"]
        assert fp and all(isinstance(v, str) and v for v in fp.values())
        key = (res["ruleId"], json.dumps(fp, sort_keys=True))
        assert key not in seen
        seen.add(key)
    return run


def sros2_sarif(tmp_path: Path, src: Path, name: str, suite: bool):
    root = tmp_path / name
    shutil.copytree(src, root, symlinks=True)
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    sarif = out / f"{name}.sarif"
    r = cli("audit-sros2", str(root), *(["--suite"] if suite else []), "--now", NOW, "--format", "json",
            "-o", str(out / f"{name}.json"), "--sarif", str(sarif))
    return r, root, json.loads(sarif.read_text())


def test_sros2_suite_sarif_matches_findings_and_points_at_real_lines(tmp_path):
    r, root, doc = sros2_sarif(tmp_path, FIX / "sros2_frozen", "suite", True)
    assert r.returncode == 1, r.stderr          # findings: exit code unchanged
    assert (tmp_path / "out" / "suite.json").is_file()  # the normal output is still written
    run = check_common(doc)
    want = {(case, code) for case, codes in JUDGED.items() for code in codes}
    got = set()
    for res in run["results"]:
        pl = res["locations"][0]["physicalLocation"]
        uri, line = pl["artifactLocation"]["uri"], pl["region"]["startLine"]
        assert not uri.startswith("/") and ".." not in uri.split("/") and "://" not in uri
        f = root / uri
        assert f.is_file(), uri
        assert 1 <= line <= max(1, len(f.read_bytes().splitlines()))
        assert str(tmp_path) not in json.dumps(res["partialFingerprints"]) + json.dumps(res["locations"])
        got.add((uri.split("/", 1)[0], res["ruleId"]))
    assert got == want


def test_sros2_fingerprints_stable_across_folders(tmp_path):
    a = sros2_sarif(tmp_path / "a", FIX / "sros2_frozen", "x", True)[2]
    b = sros2_sarif(tmp_path / "b", FIX / "sros2_frozen", "y", True)[2]
    key = lambda d: sorted((r["ruleId"], json.dumps(r["partialFingerprints"], sort_keys=True),
                            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) for r in d["runs"][0]["results"])
    assert key(a) == key(b)


def test_p7s_missing_points_at_the_xml_it_concerns(tmp_path):
    r, root, doc = sros2_sarif(tmp_path, FIX / "sros2_frozen" / "sros2-29", "case29", False)
    res = [x for x in doc["runs"][0]["results"] if x["ruleId"] == "SROS2-P7S-MISSING"]
    assert res
    uri = res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.endswith(".xml") and (root / uri).is_file()


def test_sros2_line_found_for_runtime_setting(tmp_path):
    r, root, doc = sros2_sarif(tmp_path, FIX / "sros2_frozen" / "sros2-18", "case18", False)
    res = [x for x in doc["runs"][0]["results"] if x["ruleId"] == "SROS2-ENV-DISABLED"][0]
    pl = res["locations"][0]["physicalLocation"]
    text = (root / pl["artifactLocation"]["uri"]).read_text().splitlines()
    assert "ROS_SECURITY_ENABLE" in text[pl["region"]["startLine"] - 1]


def test_sros2_clean_case_has_zero_results(tmp_path):
    clean = next(n for n in sorted(p.name for p in (FIX / "sros2_frozen").iterdir()) if n not in JUDGED)
    r, root, doc = sros2_sarif(tmp_path, FIX / "sros2_frozen" / clean, "clean", False)
    assert r.returncode == 0, r.stderr
    run = check_common(doc)
    assert run["results"] == []


# ---------------------------------------------------------------- vex

SERIAL = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"
SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": SERIAL, "version": 1,
    "metadata": {"timestamp": NOW, "component": {"type": "application", "bom-ref": "pkg:github/example/robot@abc",
                                                 "name": "robot", "purl": "pkg:github/example/robot@abc"}},
    "components": [
        {"type": "library", "bom-ref": "pkg:npm/vite@5.4.21", "name": "vite", "version": "5.4.21", "purl": "pkg:npm/vite@5.4.21",
         "scope": "excluded", "properties": [{"name": "cra-robot:context", "value": "docs"}],
         "evidence": {"occurrences": [{"location": "docs/package-lock.json", "line": 42}]}},
        {"type": "library", "bom-ref": "pkg:pypi/scipy@1.8.0", "name": "scipy", "version": "1.8.0", "purl": "pkg:pypi/scipy@1.8.0",
         "properties": [{"name": "cra-robot:context", "value": "runtime"}]},
    ],
}
OSV = {"results": [{"source": {"path": "x", "type": "sbom"}, "packages": [
    {"package": {"name": "vite", "version": "5.4.21", "ecosystem": "npm", "purl": "pkg:npm/vite@5.4.21"},
     "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-0001"], "summary": "vite path traversal"},
                         {"id": "GHSA-dddd-eeee-ffff", "summary": "vite other"}],
     "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc"], "aliases": ["CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"], "max_severity": "7.5"},
                {"ids": ["GHSA-dddd-eeee-ffff"], "aliases": ["GHSA-dddd-eeee-ffff"], "max_severity": "4.3"}]},
    {"package": {"name": "scipy", "version": "1.8.0", "ecosystem": "PyPI", "purl": "pkg:pypi/scipy@1.8.0"},
     "vulnerabilities": [{"id": "PYSEC-2023-102", "summary": "scipy use after free"}],
     "groups": [{"ids": ["PYSEC-2023-102"], "aliases": ["PYSEC-2023-102"]}]},
]}]}


def vex_sarif(tmp_path: Path, osv: dict):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "robot.cdx.json").write_text(json.dumps(SBOM))
    (tmp_path / "osv.json").write_text(json.dumps(osv))
    r = cli("vex", str(tmp_path / "robot.cdx.json"), "-o", str(tmp_path / "out"), "--osv-json", str(tmp_path / "osv.json"),
            "--no-source-query", "--no-git-query", "--timestamp", NOW, "--sarif", str(tmp_path / "out" / "vex.sarif"))
    assert r.returncode == 0, r.stderr
    return json.loads((tmp_path / "out" / "vex.sarif").read_text())


def test_vex_sarif_one_result_per_vulnerability_and_component(tmp_path):
    doc = vex_sarif(tmp_path, OSV)
    run = check_common(doc)
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    pairs = set()
    for res in run["results"]:
        fq = [ll["fullyQualifiedName"] for loc in res["locations"] for ll in loc.get("logicalLocations", [])]
        assert len(fq) == 1
        ids = set(rules[res["ruleId"]].get("properties", {}).get("aliases", [])) | {res["ruleId"]}
        for i in ids:
            pairs.add((i, fq[0]))
    for want in (("GHSA-aaaa-bbbb-cccc", "pkg:npm/vite@5.4.21"), ("GHSA-dddd-eeee-ffff", "pkg:npm/vite@5.4.21"),
                 ("PYSEC-2023-102", "pkg:pypi/scipy@1.8.0")):
        assert want in pairs
    assert len(run["results"]) == 3
    by = {res["ruleId"]: res for res in run["results"]}
    # the CVE alias is the preferred id, as in the OpenVEX statements
    assert "CVE-2026-0001" in by and rules["CVE-2026-0001"]["helpUri"].startswith("https://osv.dev/")
    # vite is only docs tooling (scope excluded): not_affected -> note; scipy is open -> warning or error
    assert by["CVE-2026-0001"]["level"] == "note"
    assert by["PYSEC-2023-102"]["level"] in ("warning", "error")
    # a physical location from the SBOM evidence, for GitHub code scanning
    pl = by["CVE-2026-0001"]["locations"][0]["physicalLocation"]
    assert pl["artifactLocation"]["uri"] == "docs/package-lock.json" and pl["region"]["startLine"] == 42
    assert rules["CVE-2026-0001"]["properties"]["security-severity"] == "7.5"


def test_vex_sarif_fingerprints_stable_across_folders(tmp_path):
    a = vex_sarif(tmp_path / "a", OSV)
    b = vex_sarif(tmp_path / "b", OSV)
    fps = lambda d: sorted(json.dumps(r["partialFingerprints"], sort_keys=True) for r in d["runs"][0]["results"])
    assert fps(a) == fps(b)
    assert str(tmp_path) not in json.dumps(a["runs"][0]["results"])


def test_vex_sarif_empty_scan_has_zero_results(tmp_path):
    doc = vex_sarif(tmp_path, {"results": []})
    run = check_common(doc)
    assert run["results"] == []


def _vex_inputs(occ_of_vulnerable: str):
    sbom = {"metadata": {"component": {"bom-ref": "root", "name": "robot", "purl": "pkg:github/acme/robot@1"}},
            "components": [
                {"bom-ref": "own", "name": "acme_driver", "purl": "pkg:generic/acme_driver@1.0.0",
                 "evidence": {"occurrences": [{"location": "acme_driver/package.xml"}]}},
                {"bom-ref": "rosdeb", "name": "ros-jazzy-image-transport", "purl": "pkg:deb/ros/ros-jazzy-image-transport@5.1.0-1noble"},
                {"bom-ref": "key", "name": "graphicsmagick", "purl": "pkg:deb/ubuntu/graphicsmagick@1.4-1?distro=noble",
                 "evidence": {"occurrences": [{"location": occ_of_vulnerable}]}},
                {"bom-ref": "lone", "name": "lonely", "purl": "pkg:deb/ubuntu/lonely@1.0-1?distro=noble",
                 "evidence": {"occurrences": [{"location": "rosdep lonely"}]}}],
            "dependencies": [{"ref": "root", "dependsOn": ["own"]}, {"ref": "own", "dependsOn": ["rosdeb"]},
                             {"ref": "rosdeb", "dependsOn": ["key"]}]}
    ov = {"statements": [{"vulnerability": {"name": "CVE-2026-1"}, "status": "under_investigation",
                          "products": [{"@id": "pkg:github/acme/robot@1", "subcomponents": [{"@id": c}]}]}
                         for c in ("pkg:deb/ubuntu/graphicsmagick@1.4-1?distro=noble", "pkg:deb/ubuntu/lonely@1.0-1?distro=noble")]}
    return sbom, ov


def test_vex_sarif_never_uses_a_non_path_location():
    from cra_robot import sarif
    sbom, ov = _vex_inputs("rosdep graphicsmagick")
    log = sarif.vex_log(sbom, "robot.cdx.json", ov, {"vulnerabilities": []})
    uris = {r["properties"]["purl"].split("/")[2].split("@")[0]: r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in log["runs"][0]["results"]}
    assert uris == {"graphicsmagick": "acme_driver/package.xml", "lonely": "robot.cdx.json"}
    assert not schema_errors(log)


def test_sros2_sarif_root_makes_paths_relative_to_the_repository(tmp_path):
    repo = tmp_path / "repo"
    case = repo / "robot" / "security" / "sros2-29"
    shutil.copytree(FIX / "sros2_frozen" / "sros2-29", case, symlinks=True)
    out = tmp_path / "out"
    out.mkdir()
    r = cli("audit-sros2", str(case), "--now", NOW, "--format", "json", "-o", str(out / "f.json"),
            "--sarif", str(out / "s.sarif"), "--sarif-root", str(repo))
    assert r.returncode == 1, r.stderr
    doc = json.loads((out / "s.sarif").read_text())
    assert not schema_errors(doc)
    for res in doc["runs"][0]["results"]:
        for loc in res["locations"] + res.get("relatedLocations", []):
            uri = loc["physicalLocation"]["artifactLocation"]["uri"]
            assert uri.startswith("robot/security/sros2-29/") and (repo / uri).is_file(), uri
    bad = cli("audit-sros2", str(case), "--now", NOW, "--format", "json", "-o", str(out / "g.json"),
              "--sarif", str(out / "t.sarif"), "--sarif-root", str(tmp_path / "elsewhere"))
    assert bad.returncode == 2 and "--sarif-root" in bad.stderr
