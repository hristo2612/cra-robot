"""`sbom --from-dpkg` then `vex`: epoch and '+' versions must be checked (blind audit B2).

dpkg mode writes `1%3A2.41.5-0+deb13u1` and `distro=debian-13`; osv-scanner lists the same package as
`1:2.41.5-0%2bdeb13u1`. Both sides must meet, and the distro qualifier alone must name the OSV ecosystem."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

import test_vex_source as fake
from cra_robot import vex
from cra_robot.sbom import dpkg

STATUS = """Package: bsdutils
Status: install ok installed
Architecture: amd64
Source: util-linux (2.41.5-0+deb13u1)
Version: 1:2.41.5-0+deb13u1

Package: libc6
Status: install ok installed
Architecture: amd64
Source: glibc
Version: 2.41-12+deb13u6

Package: libacl1
Status: install ok installed
Architecture: amd64
Source: acl
Version: 2.3.2-2
"""
OS_RELEASE = 'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n'


def _sbom(tmp_path: Path) -> Path:
    (tmp_path / "status").write_text(STATUS)
    (tmp_path / "os-release").write_text(OS_RELEASE)
    p = argparse.ArgumentParser()
    from cra_robot.sbom import command
    command.configure(p)
    a = p.parse_args(["--from-dpkg", str(tmp_path / "status"), "--os-release", str(tmp_path / "os-release"),
                      "-o", str(tmp_path / "bundle"), "--timestamp", "2026-12-19T00:00:00Z"])
    assert command.run(a) == 0
    return next((tmp_path / "bundle").glob("*.cdx.json"))


def _scanner_listing(sbom: Path) -> dict:
    """What osv-scanner 2.7.0 prints for these packages: ':' bare, '+' as %2b."""
    pk = []
    for c in json.loads(sbom.read_text())["components"]:
        base, q = c["purl"].split("?", 1)
        name, ver = base.split("@", 1)
        pk.append({"package": {"name": c["name"], "version": c["version"], "ecosystem": "Debian:13",
                               "purl": f"{name}@{ver.replace('%3A', ':').replace('+', '%2b')}"}, "vulnerabilities": []})
    return {"results": [{"source": {"path": str(sbom), "type": "sbom"}, "packages": pk}]}


@pytest.mark.parametrize("listing", ["osv-scanner", "empty"])
def test_dpkg_sbom_with_epoch_and_plus_versions_is_fully_checked(tmp_path, listing):
    sbom = _sbom(tmp_path)
    osv = _scanner_listing(sbom) if listing == "osv-scanner" else {"results": []}
    (tmp_path / "osv.json").write_text(json.dumps(osv))
    p = argparse.ArgumentParser()
    vex.configure(p)
    a = p.parse_args([str(sbom), "-o", str(tmp_path / "out"), "--osv-json", str(tmp_path / "osv.json"),
                      "--timestamp", "2026-12-19T00:00:00Z", "--osv-api", f"http://127.0.0.1:{fake.PORT}",
                      "--osv-api-cache", str(tmp_path / "cache"), "--osv-api-interval", "0.2", "--no-git-query"])
    with fake.FakeOsv() as srv:
        assert vex.run(a) == 0
    cov = json.loads(next((tmp_path / "out").glob("*.vex-report.json")).read_text())["coverage"]
    assert cov["components"] == 3 and cov["not_checkable"] == 0 and cov["checked"] == 3, cov
    asked = {(q["package"]["ecosystem"], q["package"]["name"], q["version"])
             for _, m, path, body in srv.log if m == "POST" for q in body["queries"]}
    assert ("Debian:13", "util-linux", "2.41.5-0+deb13u1") in asked
    assert ("Debian:13", "glibc", "2.41-12+deb13u6") in asked


@pytest.mark.parametrize("os_id,distro,eco", [("debian", "debian-13", "Debian:13"), ("debian", "debian-12", "Debian:12"),
                                              ("ubuntu", "ubuntu-24.04", "Ubuntu:24.04:LTS"), ("ubuntu", "ubuntu-22.04", "Ubuntu:22.04:LTS"),
                                              ("ubuntu", "noble", "Ubuntu:24.04:LTS"), ("debian", "trixie", "Debian:13")])
def test_distro_qualifier_names_the_osv_ecosystem(os_id, distro, eco):
    assert vex.distro_ecosystem(os_id, distro) == eco


def test_scanner_hit_on_an_encoded_purl_finds_its_sbom_component():
    sbom = {"components": [{"name": "bsdutils", "version": "1:2.41.5-0+deb13u1",
                            "purl": "pkg:deb/debian/bsdutils@1%3A2.41.5-0+deb13u1?arch=amd64&distro=debian-13"}]}
    hit = {"purl": "pkg:deb/debian/bsdutils@1:2.41.5-0%2bdeb13u1", "name": "bsdutils", "version": "", "ecosystem": ""}
    assert vex.match_component(hit, vex.sbom_index(sbom)) is sbom["components"][0]
