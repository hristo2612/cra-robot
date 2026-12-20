"""`cra-robot sbom --from-dpkg`: installed-image SBOM from /var/lib/dpkg/status.

The edge fixture is a real Ubuntu 24.04 status file with hand-edited states; its
dpkg-query.tsv is what the real dpkg-query printed for it (--admindir), so the
truth does not come from cra-robot.
"""

from __future__ import annotations

import collections
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

import pytest

from cra_robot.sbom import dpkg

FIX = Path(__file__).parent / "fixtures" / "dpkg"


def _run(*args, cwd=None):
    return subprocess.run([sys.executable, "-m", "cra_robot.cli", *args], capture_output=True, text=True, cwd=cwd)


def _truth(tsv: str) -> collections.Counter:
    c = collections.Counter()
    for line in tsv.splitlines():
        f = line.split("\t")
        if len(f) >= 6 and f[5][1:2] == "i":
            c[tuple(f[:5])] += 1
    return c


def _props(o: dict) -> dict:
    d: dict = {}
    for p in o.get("properties") or []:
        d.setdefault(p["name"], []).append(p["value"])
    return d


def _got(doc: dict) -> collections.Counter:
    got = collections.Counter()
    for c in doc["components"]:
        purl = c["purl"]
        q = dict(kv.split("=", 1) for kv in purl.split("?", 1)[1].split("&"))
        pr = _props(c)
        got[(c["name"], c["version"], q["arch"], pr["cra-robot:deb-source-package"][0], pr["cra-robot:deb-source-version"][0])] += 1
    return got


def test_parse_status_continuations_crlf_and_case():
    text = ("package: a\r\nStatus: install ok installed\r\nVersion: 1:2.0-1\r\nArchitecture: amd64\r\n"
            "Description: short\r\n long line one\r\n .\r\n\r\n"
            "Package: b\nStatus: purge ok not-installed\nArchitecture: amd64\n\n\n"
            "Package: c\nStatus: install ok triggers-pending\nVersion: 3\nArchitecture: all\n")
    st = dpkg.parse_status(text)
    assert [s["package"] for s in st] == ["a", "b", "c"]
    assert st[0]["version"] == "1:2.0-1"
    assert st[0]["description"].startswith("short")
    assert st[0]["_line"] == 1 and st[1]["_line"] == 9
    assert [dpkg.is_installed(s) for s in st] == [True, False, False]


@pytest.mark.parametrize("field,ver,want", [
    (None, "1.0-1", ("pkg", "1.0-1")),
    ("glibc", "2.39-0ubuntu8", ("glibc", "2.39-0ubuntu8")),
    ("gcc-14 (14.2.0-4ubuntu2~24.04)", "14.2.0-4ubuntu2~24.04.2", ("gcc-14", "14.2.0-4ubuntu2~24.04")),
    ("util-linux (2.39.3-9ubuntu6.7)", "1:2.39.3-9ubuntu6.7", ("util-linux", "2.39.3-9ubuntu6.7")),
])
def test_source_field(field, ver, want):
    s = {"package": "pkg", "version": ver}
    if field:
        s["source"] = field
    assert dpkg.source_of(s) == want


def test_edge_fixture_exact_parity_with_dpkg_query(tmp_path):
    r = _run("sbom", "--from-dpkg", str(FIX / "edge" / "status"), "--os-release", str(FIX / "edge" / "os-release"),
             "-o", str(tmp_path), "--name", "edge")
    assert r.returncode == 0, r.stderr
    doc = json.loads((tmp_path / "edge.cdx.json").read_text())
    assert doc["specVersion"] == "1.6"
    assert _got(doc) == _truth((FIX / "edge" / "dpkg-query.tsv").read_text())
    names = {c["name"] for c in doc["components"]}
    assert "libsmartcols1" in names                 # ri: deinstall ok installed, files still on disk
    assert "libdebconfclient0" in names             # hi
    for gone in ("libsemanage-common", "libaudit-common", "libpam-runtime", "libcap2"):  # rc, iHR, iU, iF
        assert gone not in names
    libc = [c for c in doc["components"] if c["name"] == "libc6"]
    assert sorted(c["purl"] for c in libc) == [
        "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.13?arch=amd64&distro=ubuntu-24.04",
        "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.13?arch=i386&distro=ubuntu-24.04"]
    assert len({c["bom-ref"] for c in doc["components"]}) == len(doc["components"])
    bsd = next(c for c in doc["components"] if c["name"] == "bsdutils")
    assert bsd["purl"] == "pkg:deb/ubuntu/bsdutils@1%3A2.39.3-9ubuntu6.7?arch=amd64&distro=ubuntu-24.04"
    assert unquote(bsd["purl"].split("@", 1)[1].split("?")[0]) == bsd["version"] == "1:2.39.3-9ubuntu6.7"
    mp = _props(doc["metadata"])
    assert mp["cra-robot:provenance"] == ["installed-image"]
    assert mp["cra-robot:dpkg-status-sha256"] == [hashlib.sha256((FIX / "edge" / "status").read_bytes()).hexdigest()]


def test_dependencies_follow_depends_within_installed(tmp_path):
    r = _run("sbom", "--from-dpkg", str(FIX / "edge" / "status"), "--os-release", str(FIX / "edge" / "os-release"),
             "-o", str(tmp_path), "--name", "edge")
    assert r.returncode == 0, r.stderr
    doc = json.loads((tmp_path / "edge.cdx.json").read_text())
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    refs = {c["bom-ref"] for c in doc["components"]} | {doc["metadata"]["component"]["bom-ref"]}
    assert all(x in refs for v in deps.values() for x in v)
    dash = next(c["bom-ref"] for c in doc["components"] if c["name"] == "dash")
    libc64 = next(c["bom-ref"] for c in doc["components"] if c["name"] == "libc6" and "amd64" in c["purl"])
    assert libc64 in deps[dash]                        # Pre-Depends: libc6 (>= 2.38), same architecture


def test_no_path_and_no_dpkg_is_an_error(tmp_path):
    r = _run("sbom", "-o", str(tmp_path))
    assert r.returncode == 2


def test_missing_status_file(tmp_path):
    r = _run("sbom", "--from-dpkg", str(tmp_path / "nope"), "-o", str(tmp_path))
    assert r.returncode == 2


def test_os_release_defaults_to_neighbour_of_status(tmp_path):
    # an image root: <root>/var/lib/dpkg/status and <root>/etc/os-release
    root = tmp_path / "img"
    (root / "var/lib/dpkg").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "var/lib/dpkg/status").write_bytes((FIX / "edge" / "status").read_bytes())
    (root / "etc/os-release").write_bytes((FIX / "edge" / "os-release").read_bytes())
    r = _run("sbom", "--from-dpkg", str(root / "var/lib/dpkg/status"), "-o", str(tmp_path / "o"), "--name", "img")
    assert r.returncode == 0, r.stderr
    doc = json.loads((tmp_path / "o" / "img.cdx.json").read_text())
    assert all("distro=ubuntu-24.04" in c["purl"] for c in doc["components"])


def _osr(tmp_path):
    (tmp_path / "os-release").write_text('ID=debian\nVERSION_ID="13"\n')
    return str(tmp_path / "os-release")


def test_stanza_without_architecture_does_not_crash(tmp_path):
    (tmp_path / "status").write_text("Package: noarch\nStatus: install ok installed\nVersion: 1.0-1\n\n"
                                      "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2-1\n")
    r = _run("sbom", "--from-dpkg", str(tmp_path / "status"), "--os-release", _osr(tmp_path), "-o", str(tmp_path / "o"))
    assert r.returncode == 0, r.stderr
    rep = json.loads(next((tmp_path / "o").glob("*.sbom-report.json")).read_text())
    assert rep["components"] == 2 and rep["architectures"] == ["amd64"]


@pytest.mark.parametrize("content", [b"", b"\x00\x01\x02\xff\xfe binary \x00" * 50])
def test_empty_or_binary_status_file_is_warned_about(tmp_path, content):
    (tmp_path / "status").write_bytes(content)
    r = _run("sbom", "--from-dpkg", str(tmp_path / "status"), "--os-release", _osr(tmp_path), "-o", str(tmp_path / "o"))
    assert "warning" in r.stderr.lower() and "no installed package" in r.stderr
    rep = json.loads(next((tmp_path / "o").glob("*.sbom-report.json")).read_text())
    assert rep["components"] == 0 and rep["warnings"]
