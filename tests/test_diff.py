"""`cra-robot diff OLD NEW`: compliance drift between two evidence bundles."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = {"type": "application", "bom-ref": "pkg:github/acme/robot@1", "name": "robot", "purl": "pkg:github/acme/robot@1"}


def cdx(components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": ROOT}, "components": components}


def comp(name, purl, version, lic=None, children=None):
    c = {"type": "library", "name": name, "bom-ref": purl or name, "version": version}
    if purl:
        c["purl"] = purl
    if lic:
        c["licenses"] = lic
    if children:
        c["components"] = children
    return c


BASE = [
    comp("libc6", "pkg:deb/ubuntu/libc6@2.39-0ubuntu8?arch=amd64&distro=noble", "2.39-0ubuntu8", [{"license": {"id": "LGPL-2.1-only"}}]),
    comp("rclcpp", "pkg:deb/ros/ros-jazzy-rclcpp@28.1.0-1noble?arch=amd64", "28.1.0-1noble", [{"expression": "Apache-2.0"}],
         children=[comp("vendored", "pkg:generic/vendored@1.0#third_party/v", "1.0")]),
    comp("loose", None, "0.1"),
]


def vex(*stmts):
    return {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
        {"vulnerability": {"name": v}, "status": s,
         "products": [{"@id": ROOT["purl"], **({"subcomponents": [{"@id": p}]} if p else {})}]} for v, p, s in stmts]}


def bsi(total, mx=58.0):
    return {"summary": {"total_score": total, "max_score": mx}}


def write(d: Path, components, statements=None, findings=None, bsi_doc=None, name="robot"):
    d.mkdir(parents=True)
    (d / f"{name}.cdx.json").write_text(json.dumps(cdx(components)))
    (d / f"{name}.vex.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": []}))
    if statements is not None:
        (d / f"{name}.openvex.json").write_text(json.dumps(vex(*statements)))
    if findings is not None:
        (d / f"{name}.sros2-findings.json").write_text(json.dumps([{"case": "x", "code": c, "file": f, "message": "", "evidence": []}
                                                                     for c, f in findings]))
    if bsi_doc is not None:
        (d / f"{name}.bsi-v2.json").write_text(json.dumps(bsi_doc))


def run(old, new, *extra):
    return subprocess.run([sys.executable, "-m", "cra_robot.cli", "diff", str(old), str(new), *extra], capture_output=True, text=True)


LIBC = "pkg:deb/ubuntu/libc6@2.39-0ubuntu8?arch=amd64&distro=noble"


def test_identical_bundles_no_regression(tmp_path):
    for d in ("a", "b"):
        write(tmp_path / d, BASE, [("CVE-1", LIBC, "under_investigation")], [("SROS2-KEY-PERMS", "keystore/private/ca.key.pem")], bsi(56))
    r = run(tmp_path / "a", tmp_path / "b", "--format", "json", "--fail-on-regression")
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["components"] == {"added": [], "removed": [], "changed": [], "license_changed": []}
    assert d["vulnerabilities"] == {"new": [], "resolved": []} and d["sros2"] == {"new": [], "fixed": []}
    assert d["bsi"] == {"old_pct": 96.55, "new_pct": 96.55, "delta_pct": 0.0}
    assert d["regression"] is False
    md = run(tmp_path / "a", tmp_path / "b", "--format", "markdown")
    assert md.returncode == 0 and md.stdout.strip().splitlines()[0] == "# cra-robot diff: no regression"


def test_every_kind_of_change(tmp_path):
    new = copy.deepcopy(BASE)
    new[0]["version"] = "2.39-0ubuntu8.4"
    new[0]["purl"] = LIBC.replace("0ubuntu8?", "0ubuntu8.4?")
    new[1]["licenses"] = [{"license": {"name": "Apache License 2.0"}}]
    new[1]["components"] = []                                    # nested component removed
    new = [c for c in new if c["name"] != "loose"]               # no-purl component removed
    new.append(comp("fastdds", "pkg:deb/ros/ros-jazzy-fastrtps@2.14.4-1noble?arch=amd64", "2.14.4-1noble"))
    write(tmp_path / "a", BASE, [("CVE-1", LIBC, "under_investigation"), ("CVE-2", LIBC, "affected"), ("CVE-9", None, "affected")],
          [("SROS2-KEY-PERMS", "keystore/private/ca.key.pem")], bsi(56))
    libc_new = new[0]["purl"]
    write(tmp_path / "b", new, [("CVE-1", libc_new, "under_investigation"), ("CVE-2", LIBC, "fixed"), ("CVE-9", None, "affected"),
                                ("CVE-3", libc_new, "not_affected")],
          [("SROS2-ENV-DISABLED", "runtime.env")], bsi(50))
    r = run(tmp_path / "a", tmp_path / "b", "--format", "json", "--fail-on-regression")
    assert r.returncode == 1, r.stderr
    d = json.loads(r.stdout)
    c = d["components"]
    assert c["changed"] == [{"key": "pkg:deb/ubuntu/libc6?arch=amd64&distro=noble", "name": "libc6",
                             "old_version": "2.39-0ubuntu8", "new_version": "2.39-0ubuntu8.4"}]
    assert {x["key"] for x in c["removed"]} == {"pkg:generic/vendored#third_party/v", "name:loose"}
    assert [x["key"] for x in c["added"]] == ["pkg:deb/ros/ros-jazzy-fastrtps?arch=amd64"]
    assert c["license_changed"] == [{"key": "pkg:deb/ros/ros-jazzy-rclcpp?arch=amd64", "name": "rclcpp",
                                     "old": ["Apache-2.0"], "new": ["Apache License 2.0"]}]
    # CVE-1 moved to the new libc purl: new on the new purl, resolved on the old one; CVE-2 fixed -> resolved
    assert d["vulnerabilities"]["new"] == [{"id": "CVE-1", "component": libc_new}]
    assert sorted((x["id"], x["component"]) for x in d["vulnerabilities"]["resolved"]) == [("CVE-1", LIBC), ("CVE-2", LIBC)]
    assert d["sros2"] == {"new": [{"code": "SROS2-ENV-DISABLED", "file": "runtime.env"}],
                          "fixed": [{"code": "SROS2-KEY-PERMS", "file": "keystore/private/ca.key.pem"}]}
    assert d["bsi"] == {"old_pct": 96.55, "new_pct": 86.21, "delta_pct": -10.34}
    assert d["regression"] is True
    plain = run(tmp_path / "a", tmp_path / "b", "--format", "json")
    assert plain.returncode == 0 and json.loads(plain.stdout) == d
    md = run(tmp_path / "a", tmp_path / "b", "--format", "markdown")
    assert md.returncode == 0
    assert md.stdout.strip().splitlines()[0] == "# cra-robot diff: REGRESSION"
    for s in ("libc6", "vendored", "loose", "fastdds", "rclcpp", "CVE-1", "CVE-2", "SROS2-ENV-DISABLED", "SROS2-KEY-PERMS"):
        assert s in md.stdout


def test_missing_optional_files_are_empty_sets_and_null_bsi(tmp_path):
    write(tmp_path / "a", BASE)
    write(tmp_path / "b", BASE, [("CVE-5", LIBC, "affected")])
    r = run(tmp_path / "a", tmp_path / "b", "--format", "json", "--fail-on-regression")
    d = json.loads(r.stdout)
    assert d["bsi"] == {"old_pct": None, "new_pct": None, "delta_pct": None}
    assert d["vulnerabilities"]["new"] == [{"id": "CVE-5", "component": LIBC}] and d["regression"] is True and r.returncode == 1


def test_bsi_rise_and_fixes_only_is_not_a_regression(tmp_path):
    write(tmp_path / "a", BASE, [("CVE-1", LIBC, "affected")], [("SROS2-KEY-PERMS", "k.pem")], bsi(50))
    write(tmp_path / "b", BASE, [], [], bsi(56))
    r = run(tmp_path / "a", tmp_path / "b", "--format", "json", "--fail-on-regression")
    assert r.returncode == 0 and json.loads(r.stdout)["regression"] is False


def test_bundle_must_hold_exactly_one_sbom(tmp_path):
    write(tmp_path / "a", BASE)
    write(tmp_path / "b", BASE)
    (tmp_path / "b" / "other.cdx.json").write_text(json.dumps(cdx([])))
    r = run(tmp_path / "a", tmp_path / "b", "--format", "json")
    assert r.returncode == 2 and "exactly one" in r.stderr
    r = run(tmp_path / "a", tmp_path / "nope", "--format", "json")
    assert r.returncode == 2


AUDIT = Path(__file__).parent / "fixtures" / "diff_audit"   # pairs from the Wave 2 blind audit


def _diff_json(old: Path, new: Path):
    r = subprocess.run([sys.executable, "-m", "cra_robot.cli", "diff", str(old), str(new), "--format", "json",
                        "--fail-on-regression"], capture_output=True, text=True)
    return r.returncode, json.loads(r.stdout)


def test_a3_vulnerability_renamed_to_its_alias_is_not_a_regression():
    rc, d = _diff_json(AUDIT / "A3-cve-vs-ghsa-alias" / "old", AUDIT / "A3-cve-vs-ghsa-alias" / "new")
    assert d["vulnerabilities"] == {"new": [], "resolved": []} and d["regression"] is False and rc == 0


def test_a7_second_version_of_a_package_is_seen():
    rc, d = _diff_json(AUDIT / "A7-second-version-of-same-package-added" / "old",
                       AUDIT / "A7-second-version-of-same-package-added" / "new")
    assert [(a["name"], a["version"]) for a in d["components"]["added"]] == [("lodash", "4.17.11")]
    assert d["components"]["removed"] == [] and d["components"]["changed"] == []
