"""VEX: osv-scanner results joined to a stitched SBOM (offline: a saved osv JSON is used)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path

from cra_robot import vex

# The frozen lane 3 referees live outside this repository: set CRA_ROBOT_ORACLE and CRA_ROBOT_JUDGE_PY
# to run these extra checks; without them the checks are skipped.
ORACLE = Path(os.environ.get("CRA_ROBOT_ORACLE", Path.home() / "data/empirical-swarm/lane3/oracle"))
JUDGE_PY = Path(os.environ.get("CRA_ROBOT_JUDGE_PY", Path.home() / "data/empirical-swarm/lane3/venv/bin/python"))
SERIAL = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"


def comp(name, purl, ver, scope=None, ctx="build", loc="package.xml"):
    c = {"type": "library", "bom-ref": purl, "name": name, "version": ver, "purl": purl,
         "properties": [{"name": "cra-robot:context", "value": ctx}],
         "evidence": {"occurrences": [{"location": loc}, {"location": loc}]}}
    if scope:
        c["scope"] = scope
    return c


SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": SERIAL, "version": 1,
    "metadata": {"timestamp": "2026-12-19T00:00:00Z",
                 "component": {"type": "application", "bom-ref": "pkg:github/example/robot@abc", "name": "robot",
                               "purl": "pkg:github/example/robot@abc"}},
    "components": [
        comp("lz4", "pkg:deb/ubuntu/lz4@1.9.4-1build1.1?arch=amd64&distro=noble", "1.9.4-1build1.1"),
        comp("orjson", "pkg:pypi/orjson@3.13.0", "3.13.0", scope="excluded", ctx="docs", loc="doc/requirements.txt"),
        comp("jinja2", "pkg:pypi/jinja2@3.1.0", "3.1.0", scope="excluded", ctx="docs,tooling", loc="scripts/req.txt"),
    ],
}


def osv_pkg(name, ver, eco, ids, aliases=(), purl=None):
    p = {"name": name, "version": ver, "ecosystem": eco}
    if purl:
        p["purl"] = purl
    return {"package": p, "vulnerabilities": [{"id": i, "summary": f"summary of {i}"} for i in ids],
            "groups": [{"ids": list(ids), "aliases": list(aliases), "max_severity": "7.5"}]}


OSV = {"results": [{"source": {"path": "x", "type": "sbom"}, "packages": [
    osv_pkg("lz4", "1.9.4-1build1.1", "Ubuntu:24.04:LTS", ["UBUNTU-CVE-2025-62813"], ["CVE-2025-62813"],
            purl="pkg:deb/ubuntu/lz4@1.9.4-1build1.1?arch=amd64&distro=noble"),
    osv_pkg("orjson", "3.13.0", "PyPI", ["GHSA-aaaa-bbbb-cccc"], ["CVE-2026-111182"]),
    osv_pkg("jinja2", "3.1.0", "PyPI", ["GHSA-dddd-eeee-ffff"]),
    osv_pkg("left-pad", "1.3.0", "npm", ["GHSA-gggg-hhhh-iiii"]),
]}]}


def test_decide_is_conservative():
    st, just, impact = vex.decide(SBOM["components"][1])
    assert (st, just) == ("not_affected", "component_not_present")
    assert impact.count("doc/requirements.txt") == 1  # duplicate evidence paths are listed once
    # docs + tooling is not docs-only: tooling may run at build time, so it stays open
    assert vex.decide(SBOM["components"][2])[0] == "under_investigation"
    assert vex.decide(SBOM["components"][0])[0] == "under_investigation"


def test_build_prefers_cve_ids_and_reports_unmatched():
    ov, cdx, rep = vex.build(SBOM, OSV, "t", "2026-12-19T00:00:00Z", "robot.cdx.json")
    names = [s["vulnerability"]["name"] for s in ov["statements"]]
    assert names == ["CVE-2025-62813", "CVE-2026-111182", "GHSA-dddd-eeee-ffff"]
    assert rep["unmatched_osv_packages"] == ["npm:left-pad@1.3.0"]  # not in the SBOM: reported, never invented
    assert rep["status_counts"] == {"not_affected": 1, "under_investigation": 2}
    ref = cdx["vulnerabilities"][0]["affects"][0]["ref"]
    assert ref.startswith("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#pkg%3Adeb%2Fubuntu%2Flz4")


def run_cli(tmp_path, osv):
    sbom = tmp_path / "robot.cdx.json"
    sbom.write_text(json.dumps(SBOM))
    osvp = tmp_path / "osv.json"
    osvp.write_text(json.dumps(osv))
    p = argparse.ArgumentParser()
    vex.configure(p)
    # no network in tests: the OSV source-package lookup has its own tests (test_vex_source.py)
    a = p.parse_args([str(sbom), "-o", str(tmp_path / "out"), "--osv-json", str(osvp), "--timestamp", "2026-12-19T00:00:00Z",
                      "--no-source-query", "--osv-api-cache", str(tmp_path / "osvcache")])
    assert vex.run(a) == 0
    return sbom, tmp_path / "out"


def test_outputs_pass_the_frozen_vex_referee(tmp_path):
    sbom, out = run_cli(tmp_path, OSV)
    if not (ORACLE / "check_vex.py").is_file():
        return
    for f in ("robot.openvex.json", "robot.vex.cdx.json"):
        r = subprocess.run([str(JUDGE_PY), str(ORACLE / "check_vex.py"), str(out / f), str(sbom)], capture_output=True, text=True)
        assert r.returncode == 0 and "result: PASS" in r.stdout, r.stdout + r.stderr


def test_no_vulnerabilities_writes_no_openvex(tmp_path):
    _, out = run_cli(tmp_path, {"results": []})
    assert not (out / "robot.openvex.json").exists()
    cdx = json.loads((out / "robot.vex.cdx.json").read_text())
    assert cdx["vulnerabilities"] == []
