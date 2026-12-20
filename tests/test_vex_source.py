"""VEX: Ubuntu packages are checked by their source package.

OSV keys Ubuntu records by source package name (openssl), while an SBOM lists
binary packages (libssl-dev, libssl3t64). osv-scanner queries the binary name
and so finds nothing for most Ubuntu packages. `cra-robot vex` also asks the
OSV API by the source name and version the SBOM records, attaches every hit to
each binary built from that source as under_investigation, and states how many
components could be checked at all. No network: a local stand-in serves the
OSV API on port 47153.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

from cra_robot import vex

# The frozen lane 3 referees live outside this repository: set CRA_ROBOT_ORACLE and CRA_ROBOT_JUDGE_PY
# to run these extra checks; without them the checks are skipped.
ORACLE = Path(os.environ.get("CRA_ROBOT_ORACLE", Path.home() / "data/empirical-swarm/lane3/oracle"))
JUDGE_PY = Path(os.environ.get("CRA_ROBOT_JUDGE_PY", Path.home() / "data/empirical-swarm/lane3/venv/bin/python"))
SERIAL = "urn:uuid:5b1f3c2e-8a4d-4e6f-9b7a-2c1d0e9f8a7b"
PORT = 47153
OPENSSL_VER = "3.0.13-0ubuntu3.18"


def comp(name, purl, ver, ctx="runtime", scope=None, src=None):
    c = {"type": "library", "bom-ref": purl or f"cra-robot:{name}@unversioned", "name": name, "version": ver,
         "properties": [{"name": "cra-robot:context", "value": ctx}]}
    if purl:
        c["purl"] = purl
    if scope:
        c["scope"] = scope
    if src:
        c["properties"] += [{"name": "cra-robot:deb-source-package", "value": src[0]},
                            {"name": "cra-robot:deb-source-version", "value": src[1]}]
    return c


LIBSSL_DEV = f"pkg:deb/ubuntu/libssl-dev@{OPENSSL_VER}?arch=amd64&distro=noble"
LIBSSL3 = f"pkg:deb/ubuntu/libssl3t64@{OPENSSL_VER}?arch=amd64&distro=noble"
LZ4 = "pkg:deb/ubuntu/lz4@1.9.4-1build1.1?arch=amd64&distro=noble"
ROS = "pkg:deb/ros/ros-jazzy-rclcpp@28.1.9-1noble?arch=amd64&distro=noble"
ORJSON = "pkg:pypi/orjson@3.13.0"
CHECKOUT = "pkg:github/actions/checkout@v4"
SUBMOD = "pkg:github/example/submodule@0123456789abcdef0123456789abcdef01234567"

SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": SERIAL, "version": 1,
    "metadata": {"timestamp": "2026-12-19T00:00:00Z",
                 "component": {"type": "application", "bom-ref": "pkg:github/example/robot@abc", "name": "robot",
                               "purl": "pkg:github/example/robot@abc"}},
    "components": [
        comp("libssl-dev", LIBSSL_DEV, OPENSSL_VER, src=("openssl", OPENSSL_VER)),
        comp("libssl3t64", LIBSSL3, OPENSSL_VER, src=("openssl", OPENSSL_VER)),
        comp("lz4", LZ4, "1.9.4-1build1.1", src=("lz4", "1.9.4-1build1.1")),
        comp("ros-jazzy-rclcpp", ROS, "28.1.9-1noble"),
        comp("orjson", ORJSON, "3.13.0", ctx="docs", scope="excluded"),
        comp("requests", "pkg:pypi/requests", ""),
        comp("ruby", None, ""),
        comp("checkout", CHECKOUT, "v4", ctx="ci", scope="excluded"),
        comp("submodule", SUBMOD, "0123456789abcdef0123456789abcdef01234567", ctx="build"),
    ],
}


def listed(name, ver, eco, purl, vulns=(), aliases=()):
    p = {"package": {"name": name, "version": ver, "ecosystem": eco, "purl": purl}}
    if vulns:
        p["vulnerabilities"] = [{"id": i, "summary": f"summary of {i}", "upstream": list(aliases)} for i in vulns]
        p["groups"] = [{"ids": list(vulns), "aliases": sorted(set(vulns) | set(aliases)), "max_severity": "5.9"}]
    return p


# What osv-scanner --all-packages wrote: lz4 matched by binary name (binary == source),
# libssl-dev listed but no hit (binary name != source name); libssl3t64 not listed.
OSV = {"results": [{"source": {"path": "robot.cdx.json", "type": "sbom"}, "packages": [
    listed("libssl-dev", OPENSSL_VER, "Ubuntu:24.04:LTS", LIBSSL_DEV),
    listed("lz4", "1.9.4-1build1.1", "Ubuntu:24.04:LTS", LZ4, ["UBUNTU-CVE-2025-62813"], ["CVE-2025-62813"]),
    listed("ros-jazzy-rclcpp", "28.1.9-1noble", "", ROS),
    listed("orjson", "3.13.0", "PyPI", ORJSON, ["GHSA-aaaa-bbbb-cccc"], ["CVE-2026-111182"]),
    listed("requests", "", "PyPI", "pkg:pypi/requests"),
    listed("actions/checkout", "v4", "GitHub Actions", CHECKOUT),
    listed("example/submodule", "0123456789abcdef0123456789abcdef01234567", "GitHub Actions", SUBMOD),
]}]}

RECORDS = {
    "UBUNTU-CVE-2024-13176": {"id": "UBUNTU-CVE-2024-13176", "modified": "2026-11-01T00:00:00Z", "upstream": ["CVE-2024-13176"],
                              "details": "Timing side-channel in ECDSA signature computation.",
                              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"},
                                           {"type": "Ubuntu", "score": "low"}]},
    "UBUNTU-CVE-2025-9230": {"id": "UBUNTU-CVE-2025-9230", "modified": "2026-11-02T00:00:00Z", "withdrawn": "2026-11-02T00:00:00Z",
                             "upstream": ["CVE-2025-9230"], "details": "withdrawn record"},
    "UBUNTU-CVE-2025-62813": {"id": "UBUNTU-CVE-2025-62813", "modified": "2026-11-03T00:00:00Z", "upstream": ["CVE-2025-62813"]},
}
RECORDS["OSV-2023-273"] = {"id": "OSV-2023-273", "modified": "2026-10-01T00:00:00Z", "summary": "Heap overflow in the submodule",
                           "aliases": ["CVE-2023-99999"],
                           "affected": [{"ranges": [{"type": "GIT", "repo": "https://github.com/example/submodule"}]}]}
ANSWERS = {("Ubuntu:24.04:LTS", "openssl", OPENSSL_VER): ["UBUNTU-CVE-2024-13176", "UBUNTU-CVE-2025-9230"],
           ("Ubuntu:24.04:LTS", "lz4", "1.9.4-1build1.1"): ["UBUNTU-CVE-2025-62813"]}
SUBMOD_SHA = "0123456789abcdef0123456789abcdef01234567"
# OSV answers by git commit, and the GitHub commits API for refs that are not a full commit
COMMIT_ANSWERS = {SUBMOD_SHA: ["OSV-2023-273"]}
GITHUB_REFS: dict[str, str] = {}


class FakeOsv:
    """Stand-in for the public OSV API (querybatch + vulns/<id>), recording every request."""

    def __init__(self, fail: bool = False):
        self.log: list[tuple[float, str, str, dict | None]] = []
        self.fail = fail
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.log.append((time.monotonic(), "POST", self.path, body))
                if outer.fail:
                    return self._send(503, {"error": "unavailable"})
                if self.path != "/v1/querybatch":
                    return self._send(404, {})
                res = []
                for q in body["queries"]:
                    if "commit" in q:
                        ids = COMMIT_ANSWERS.get(q["commit"], [])
                        res.append({"vulns": [{"id": i, "modified": RECORDS[i]["modified"]} for i in ids]} if ids else {})
                        continue
                    key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
                    res.append({"vulns": [{"id": i, "modified": RECORDS[i]["modified"]} for i in ANSWERS.get(key, [])]} if key in ANSWERS else {})
                self._send(200, {"results": res})

            def do_GET(self):
                outer.log.append((time.monotonic(), "GET", self.path, None))
                if self.path.startswith("/repos/"):
                    sha = GITHUB_REFS.get(self.path)
                    return self._send(200, {"sha": sha}) if sha and not outer.fail else self._send(404, {"message": "Not Found"})
                vid = self.path.rsplit("/", 1)[-1]
                if outer.fail or vid not in RECORDS:
                    return self._send(404 if not outer.fail else 503, {})
                self._send(200, RECORDS[vid])

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


def run_cli(tmp_path, extra=(), osv=OSV, cache=None) -> tuple[int, Path, Path]:
    sbom = tmp_path / "robot.cdx.json"
    sbom.write_text(json.dumps(SBOM))
    osvp = tmp_path / "osv.json"
    osvp.write_text(json.dumps(osv))
    out = tmp_path / "out"
    p = argparse.ArgumentParser()
    vex.configure(p)
    a = p.parse_args([str(sbom), "-o", str(out), "--osv-json", str(osvp), "--timestamp", "2026-12-19T00:00:00Z",
                      "--osv-api", f"http://127.0.0.1:{PORT}", "--github-api", f"http://127.0.0.1:{PORT}",
                      "--osv-api-cache", str(cache or tmp_path / "osvcache"),
                      "--osv-api-interval", "0.2", *extra])
    return vex.run(a), sbom, out


def statements(out: Path) -> list[tuple[str, str, str]]:
    ov = json.loads((out / "robot.openvex.json").read_text())
    return sorted((s["vulnerability"]["name"], s["products"][0]["subcomponents"][0]["@id"], s["status"]) for s in ov["statements"])


def test_ubuntu_binaries_get_the_hits_of_their_source_package(tmp_path):
    with FakeOsv():
        rc, _, out = run_cli(tmp_path)
    assert rc == 0
    got = statements(out)
    assert ("CVE-2024-13176", LIBSSL_DEV, "under_investigation") in got
    assert ("CVE-2024-13176", LIBSSL3, "under_investigation") in got
    # the hit osv-scanner already found by binary name is not doubled
    assert [g for g in got if g[0] == "CVE-2025-62813"] == [("CVE-2025-62813", LZ4, "under_investigation")]
    # a withdrawn OSV record is not a vulnerability
    assert not [g for g in got if g[0] == "CVE-2025-9230"]
    # the submodule's pinned commit has an OSV record (asked by git commit); its CVE alias is the preferred id
    assert ("CVE-2023-99999", SUBMOD, "under_investigation") in got
    assert len(got) == 5
    ov = json.loads((out / "robot.openvex.json").read_text())
    st = next(s for s in ov["statements"] if s["products"][0]["subcomponents"][0]["@id"] == LIBSSL_DEV)
    assert "source package openssl 3.0.13-0ubuntu3.18" in st["status_notes"]
    assert "UBUNTU-CVE-2024-13176" in st["vulnerability"]["aliases"]
    cdx = json.loads((out / "robot.vex.cdx.json").read_text())
    v = next(v for v in cdx["vulnerabilities"] if v["id"] == "CVE-2024-13176")
    assert v["analysis"]["state"] == "in_triage"
    assert {"method": "CVSSv31", "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "source": {"name": "OSV (UBUNTU-CVE-2024-13176)"}} in v["ratings"]


def test_coverage_says_what_was_and_was_not_checked(tmp_path):
    with FakeOsv():
        rc, _, out = run_cli(tmp_path)
    rep = json.loads((out / "robot.vex-report.json").read_text())
    cov = rep["coverage"]
    assert (cov["components"], cov["checkable"], cov["checked"], cov["not_checkable"]) == (9, 6, 6, 3)
    assert cov["checked_by"] == {"OSV by Ubuntu source package": 3, "osv-scanner, PyPI": 1, "osv-scanner, GitHub Actions": 1,
                                 "OSV by git commit": 1}
    reasons = cov["not_checkable_by_reason"]
    assert reasons["ROS apt package (pkg:deb/ros): OSV has no ecosystem for packages.ros.org"] == 1
    assert reasons["no version (unpinned or unresolved)"] == 1
    assert reasons["no package URL (name not resolved)"] == 1
    assert not [k for k in reasons if "git" in k]
    # the submodule's commit was checked; the product's own ref "abc" is not a commit and GitHub does not know it
    assert {k: cov["git_commit"][k] for k in ("pinned", "checked", "uncheckable")} == {"pinned": 2, "checked": 1, "uncheckable": 1}
    assert cov["git_commit"]["with_osv_records"] == 1
    ub = cov["ubuntu_by_source_package"]
    assert (ub["binary_packages"], ub["source_packages"], ub["queried"], ub["with_records"], ub["records"]) == (3, 2, 2, 2, 2)
    assert "not a clean result" in cov["note"]
    # the source-package answers are kept as evidence next to the osv-scanner result
    src = json.loads((out / "robot.osv-source.json").read_text())
    assert {p["package"]["name"] for r in src["results"] for p in r["packages"]} == {"libssl-dev", "libssl3t64", "lz4"}


def test_source_queries_are_batched_paced_and_cached(tmp_path):
    cache = tmp_path / "osvcache"
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    with FakeOsv() as fake:
        run_cli(tmp_path / "a", cache=cache)
        first = list(fake.log)
        run_cli(tmp_path / "b", cache=cache)
        second = fake.log[len(first):]
    posts = [r for r in first if r[1] == "POST" and "package" in r[3]["queries"][0]]
    assert len(posts) == 1  # one batch, openssl asked once for its two binaries
    assert len(posts[0][3]["queries"]) == 2
    commit_posts = [r for r in first if r[1] == "POST" and "commit" in r[3]["queries"][0]]
    assert len(commit_posts) == 1 and commit_posts[0][3]["queries"] == [{"commit": SUBMOD_SHA}]
    gets = sorted(r[2] for r in first if r[1] == "GET" and r[2].startswith("/v1/vulns/UBUNTU"))
    # lz4's record came with the osv-scanner result, so only the two new ids are fetched
    assert gets == ["/v1/vulns/UBUNTU-CVE-2024-13176", "/v1/vulns/UBUNTU-CVE-2025-9230"]
    times = [r[0] for r in first]
    assert all(b - a >= 0.19 for a, b in zip(times, times[1:]))
    assert second == []  # everything came from the cache


def test_public_api_is_never_asked_faster_than_once_a_second():
    api = vex.OsvApi("https://api.osv.dev", None, min_interval=0.01)
    assert api.min_interval >= 1.0


def test_api_failure_is_reported_not_a_clean_result(tmp_path):
    with FakeOsv(fail=True):
        rc, _, out = run_cli(tmp_path)
    assert rc == 2
    assert not (out / "robot.vex-report.json").exists()


def test_skipping_the_source_query_is_visible_in_coverage(tmp_path):
    rc, _, out = run_cli(tmp_path, extra=["--no-source-query", "--no-git-query"])
    assert rc == 0
    cov = json.loads((out / "robot.vex-report.json").read_text())["coverage"]
    assert (cov["checkable"], cov["checked"]) == (6, 2)
    assert cov["ubuntu_by_source_package"]["queried"] == 0


def test_outputs_with_source_hits_pass_the_frozen_vex_referee(tmp_path):
    with FakeOsv():
        rc, sbom, out = run_cli(tmp_path)
    assert rc == 0
    if not (ORACLE / "check_vex.py").is_file():
        pytest.skip("oracle not on this machine")
    for f in ("robot.openvex.json", "robot.vex.cdx.json"):
        r = subprocess.run([str(JUDGE_PY), str(ORACLE / "check_vex.py"), str(out / f), str(sbom)], capture_output=True, text=True)
        assert r.returncode == 0 and "result: PASS" in r.stdout, r.stdout + r.stderr


def test_coverage_matches_osv_scanner_listing_regardless_of_case(tmp_path):
    """osv-scanner lowercases GitHub purls (jasonetco/create-an-issue); the SBOM keeps the owner's case."""
    sbom = json.loads(json.dumps(SBOM))
    sbom["components"].append(comp("create-an-issue", "pkg:github/JasonEtco/create-an-issue@v2", "v2", ctx="ci", scope="excluded"))
    osv = json.loads(json.dumps(OSV))
    osv["results"][0]["packages"].append(listed("jasonetco/create-an-issue", "v2", "GitHub Actions", "pkg:github/jasonetco/create-an-issue@v2"))
    cov = vex.coverage(sbom, osv, None)
    assert cov["checkable"] == 7 and cov["checked_by"]["osv-scanner, GitHub Actions"] == 2
    assert cov["checkable_not_checked"] == 4  # the three Ubuntu packages and the git submodule: no OSV API query in this call
