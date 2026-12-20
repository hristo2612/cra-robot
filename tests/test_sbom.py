"""Offline tests of the SBOM stitcher on the fixture workspace (no network, no scanners)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import lzma
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from cra_robot.sbom import collect, resolve
from cra_robot.sbom.command import Stitcher, configure, run
from cra_robot.sbom.model import Component, purl_key

FIX = Path(__file__).parent / "fixtures" / "sbom"
# The frozen lane 3 referees live outside this repository: set CRA_ROBOT_ORACLE and CRA_ROBOT_JUDGE_PY
# to run these extra checks; without them the checks are skipped.
ORACLE = Path(os.environ.get("CRA_ROBOT_ORACLE", Path.home() / "data/empirical-swarm/lane3/oracle"))
SCHEMA_REFEREE = ORACLE / "validate_schema.py"
JUDGE_PY = Path(os.environ.get("CRA_ROBOT_JUDGE_PY", Path.home() / "data/empirical-swarm/lane3/venv/bin/python"))


@pytest.fixture()
def ws(tmp_path):
    d = tmp_path / "demo_ws"
    shutil.copytree(FIX / "demo_ws", d)
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com", "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    for cmd in (["git", "init", "-q", "-b", "jazzy"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "fixture"],
                ["git", "remote", "add", "origin", "https://github.com/example/demo_ws.git"]):
        subprocess.run(cmd, cwd=d, check=True, env=env)
    return d


def args_for(ws: Path, out: Path, **kw) -> argparse.Namespace:
    p = argparse.ArgumentParser()
    configure(p)
    a = p.parse_args([str(ws), "-o", str(out), "--scanners", "none", "--resolve", "none", "--timestamp", "2026-12-19T00:00:00Z"])
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def by_name(comps):
    return {c.name: c for c in comps}


def test_offline_stitch_finds_every_manifest(ws, tmp_path):
    root, comps = Stitcher(args_for(ws, tmp_path / "out")).run()
    assert root.purl.startswith("pkg:github/example/demo_ws@")
    assert root.license_concluded == "Apache-2.0"
    n = by_name(comps)
    # ROS workspace package from package.xml, licence normalised to SPDX
    assert n["demo_robot"].version == "0.3.1" and n["demo_robot"].license_declared == "Apache-2.0"
    # rosdep keys without resolver data stay unresolved, never guessed
    for key in ("rclcpp", "std_msgs", "eigen", "python3-yaml"):
        assert key in n and n[key].purl is None and "unresolved" in n[key].properties["cra-robot:resolution"]
    assert "roscpp" not in n  # condition $ROS_VERSION == 1 is false
    # pinned pip requirement with its hash list; unpinned one keeps only the constraint
    assert n["pyyaml"].purl == "pkg:pypi/pyyaml@6.0.1"
    assert n["pyyaml"].properties["cra-robot:pip-hashes-sha256"].endswith("01")
    assert n["requests"].version is None and n["requests"].version_constraint == ">=2.31"
    # npm lockfile: SHA-512 from integrity, filename from resolved URL, docs scope excluded
    lp = n["left-pad"]
    assert lp.hashes["SHA-512"].startswith("5c8e4c3f354d02") and lp.filename == "left-pad-1.3.0.tgz"
    assert lp.scope == "excluded" and "docs" in lp.contexts
    # GitHub Action: CI only
    co = n["actions/checkout"]
    assert co.purl == "pkg:github/actions/checkout@v4" and co.scope == "excluded"
    # Dockerfile ARG default resolved, later stage name not a second image
    imgs = [c for c in comps if c.ctype == "container"]
    assert [c.purl for c in imgs] == ["pkg:docker/library/ros@jazzy-ros-base?tag=jazzy-ros-base"]
    # CMake FetchContent
    assert n["fmt"].purl == "pkg:github/fmtlib/fmt@10.2.1"
    # DDS middleware from the launch file's RMW_IMPLEMENTATION
    assert n["rmw_cyclonedds_cpp"].properties.get("cra-robot:role") == "DDS / ROS 2 middleware"


def test_graph_has_no_orphans_and_no_dangling_refs(ws, tmp_path):
    root, comps = Stitcher(args_for(ws, tmp_path / "out")).run()
    refs = {c.ref() for c in comps}
    seen, stack = set(), [root.ref()]
    allc = {c.ref(): c for c in comps} | {root.ref(): root}
    while stack:
        x = stack.pop()
        if x not in seen:
            seen.add(x)
            stack.extend(allc[x].depends_on)
    assert refs <= seen
    for c in comps + [root]:
        assert c.depends_on <= refs


def test_writers_emit_bsi_fields_and_valid_documents(ws, tmp_path):
    out = tmp_path / "out"
    assert run(args_for(ws, out)) == 0
    cdx = json.loads((out / "demo_ws.cdx.json").read_text())
    spdx = json.loads((out / "demo_ws.spdx.json").read_text())
    assert cdx["specVersion"] == "1.6" and spdx["spdxVersion"] == "SPDX-2.3"
    lp = next(c for c in cdx["components"] if c["name"] == "left-pad")
    props = {p["name"]: p["value"] for p in lp["properties"]}
    assert props["bsi:component:filename"] == "left-pad-1.3.0.tgz"
    assert props["bsi:component:archive"] == "archive" and props["bsi:component:executable"] == "non-executable"
    dist = next(r for r in lp["externalReferences"] if r["type"] == "distribution")
    assert dist["hashes"][0]["alg"] == "SHA-512"
    # WTFPL is an SPDX id; a rosdep key with no data carries no licence, version or hash
    assert lp["licenses"][0]["license"]["id"] == "WTFPL"
    rc = next(c for c in cdx["components"] if c["name"] == "rclcpp")
    assert "version" not in rc and "licenses" not in rc and "hashes" not in rc
    if SCHEMA_REFEREE.is_file() and JUDGE_PY.is_file():
        for f in ("demo_ws.cdx.json", "demo_ws.spdx.json"):
            r = subprocess.run([str(JUDGE_PY), str(SCHEMA_REFEREE), str(out / f)], capture_output=True, text=True)
            assert "errors: 0" in r.stdout, r.stdout


def test_scanner_import_drops_ranges_and_guessed_cpes(tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "numpy", "version": ">=1.20", "purl": "pkg:pypi/numpy@%3E%3D1.20", "cpe": "cpe:2.3:a:numpy:numpy:*",
         "properties": [{"name": "syft:location:0:path", "value": "/tools/requirements.txt"}]},
        {"type": "library", "name": "./.github/actions/x", "version": "UNKNOWN"},
        {"type": "file", "name": "a.c", "purl": "pkg:generic/a"}]}
    p = tmp_path / "s.json"
    p.write_text(json.dumps(doc))
    got = collect.import_cyclonedx(p, "syft")
    assert len(got) == 1
    assert got[0].version is None and got[0].version_constraint == ">=1.20" and got[0].purl == "pkg:pypi/numpy"
    assert got[0].contexts == {"tooling"}


def test_deb_index_and_ros_resolution_with_seeded_cache(tmp_path):
    """Resolution reads only what the indexes say: version, file name, hashes, licence."""
    commit = "c0ffee"
    base = f"https://raw.githubusercontent.com/ros/rosdistro/{commit}"
    f = resolve.Fetcher(tmp_path / "cache", offline=False)

    def seed(url, body: bytes):
        b, m = f._paths(url)
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_bytes(body)
        m.write_text(json.dumps({"url": url, "status": 200, "fetched_at": "x", "sha256": hashlib.sha256(body).hexdigest()}))

    seed(f"{base}/index-v4.yaml", b"distributions:\n  jazzy:\n    distribution_cache: http://cache.example/jazzy-cache.yaml.gz\n")
    seed(f"{base}/rosdep/base.yaml", b"eigen:\n  ubuntu: [libeigen3-dev]\n")
    seed(f"{base}/rosdep/python.yaml", b"python3-yaml:\n  ubuntu:\n    noble: [python3-yaml]\n")
    cache = ("distribution_file:\n- release_platforms: {ubuntu: [noble]}\n  repositories:\n"
             "    rclcpp: {release: {packages: [rclcpp], version: 28.1.24-1}, source: {type: git, url: 'https://github.com/ros2/rclcpp.git'}}\n"
             "release_package_xmls:\n  rclcpp: '<package format=\"2\"><name>rclcpp</name><version>28.1.24</version>"
             "<license>Apache License 2.0</license><depend>rcl</depend></package>'\n")
    seed("http://cache.example/jazzy-cache.yaml.gz", gzip.compress(cache.encode()))
    ros = ("Package: ros-jazzy-rclcpp\nVersion: 28.1.24-1noble.1\nArchitecture: amd64\n"
           "Filename: pool/main/r/ros-jazzy-rclcpp/ros-jazzy-rclcpp_28.1.24-1noble.1_amd64.deb\nSHA256: " + "ab" * 32 + "\n\n")
    seed("http://packages.ros.org/ros2/ubuntu/dists/noble/main/binary-amd64/Packages.gz", gzip.compress(ros.encode()))
    ub = ("Package: libeigen3-dev\nArchitecture: all\nVersion: 3.4.0-4build0.24.04.1\nSource: eigen3\n"
          "Filename: pool/universe/e/eigen3/libeigen3-dev_3.4.0-4build0.24.04.1_all.deb\nSHA256: " + "cd" * 32 +
          "\nSHA512: " + "ef" * 64 + "\n\n")
    for pocket in ("noble", "noble-updates"):
        for comp in ("main", "universe"):
            body = ub if (pocket, comp) == ("noble", "universe") else ""
            seed(f"http://archive.ubuntu.com/ubuntu/dists/{pocket}/{comp}/binary-amd64/Packages.xz", lzma.compress(body.encode()))
    f.offline = True
    ctx = resolve.load_ros_context("jazzy", f, commit)
    assert ctx and ctx.platform == "noble"
    rc = resolve.ros_package_component(ctx, "rclcpp")
    assert rc.purl == "pkg:deb/ros/ros-jazzy-rclcpp@28.1.24-1noble.1?arch=amd64&distro=noble"
    assert rc.license_declared == "Apache-2.0" and rc.hashes == {"SHA-256": "ab" * 32} and "SHA-512" not in rc.hashes
    assert rc.filename.endswith("_amd64.deb") and rc.supplier_url == "https://github.com/ros2"
    kind, names = resolve.rosdep_apt_names(ctx, "eigen")
    eg = resolve.ubuntu_component(ctx, names[0])
    assert eg.version == "3.4.0-4build0.24.04.1" and eg.hashes["SHA-512"] == "ef" * 64
    assert eg.properties["cra-robot:deb-pool-dir"] == "pool/universe/e/eigen3"
    assert resolve.ros_release_deps(ctx, "rclcpp") == {"rcl": {"exec"}}


@pytest.mark.parametrize("text,expected", [
    ("Expat", "MIT"), ("GPL-2+", "GPL-2.0-or-later"), ("LGPL-2.1+", "LGPL-2.1-or-later"), ("BSD-3-clause", "BSD-3-Clause"),
    ("GPL-2+ or Artistic", None), ("X11", "X11"), ("Apache-2.0 or GPL-3+", "Apache-2.0 OR GPL-3.0-or-later"), ("public-domain", None)])
def test_dep5_short_names(text, expected):
    assert resolve.deb_license_to_spdx(text) == expected


def test_pypi_resolution_uses_pinned_hash_file(tmp_path):
    f = resolve.Fetcher(tmp_path / "c", offline=True)
    url = "https://pypi.org/pypi/pyyaml/6.0.1/json"
    body = json.dumps({"info": {"license": "MIT", "classifiers": [], "project_urls": {"Source": "https://github.com/yaml/pyyaml"}},
                       "urls": [{"filename": "PyYAML-6.0.1.tar.gz", "url": "https://files.example/PyYAML-6.0.1.tar.gz", "packagetype": "sdist",
                                 "digests": {"sha256": "aa" * 32}},
                                {"filename": "PyYAML-6.0.1-cp312-cp312-manylinux.whl", "url": "https://files.example/w.whl",
                                 "packagetype": "bdist_wheel", "digests": {"sha256": "bb" * 32}}]}).encode()
    b, m = f._paths(url)
    b.parent.mkdir(parents=True)
    b.write_bytes(body)
    m.write_text(json.dumps({"status": 200}))
    c = Component(name="pyyaml", version="6.0.1", purl="pkg:pypi/pyyaml@6.0.1")
    c.properties["cra-robot:pip-hashes-sha256"] = "bb" * 32
    resolve.resolve_pypi(c, f, False)
    assert c.license_declared == "MIT"
    assert c.filename == "PyYAML-6.0.1-cp312-cp312-manylinux.whl"  # the pinned hash wins over the sdist preference
    assert c.hashes == {"SHA-256": "bb" * 32} and c.vcs_url == "https://github.com/yaml/pyyaml"


def test_purl_key_matches_recall_rule():
    assert purl_key("pkg:pypi/PyYAML_x@1.0?a=b#c") == "pypi/pyyaml-x"
    assert purl_key("pkg:github/PX4/PX4-Autopilot@abc") == "github/px4/px4-autopilot"
    assert purl_key("pkg:npm/%40scope/name@1") == "npm/@scope/name"


def test_unpinned_requirement_merges_into_project_lock_pin(ws, tmp_path):
    (ws / "requirements-loose.txt").write_text("flask\nidna>=3\n")
    (ws / "tools").mkdir()
    (ws / "tools" / "requirements-old.txt").write_text("idna<3\n")
    (ws / "requirements-lock.txt").write_text("requests==2.32.3 \\\n    --hash=sha256:" + "11" * 32 + "\nidna==3.7\n")
    root, comps = Stitcher(args_for(ws, tmp_path / "out")).run()
    req = [c for c in comps if c.name == "requests"]
    # >=2.31 (requirements.txt) is satisfied by the lock pin, so it merges into it
    assert [(c.version, c.version_constraint) for c in req] == [("2.32.3", None)]
    # idna is declared twice (>=3 and <3); the pin 3.7 does not satisfy both, so no merge
    idna = sorted(((c.version or ""), (c.version_constraint or "")) for c in comps if c.name == "idna")
    assert idna[0][0] == "" and idna[1] == ("3.7", "")
    pin = next(c for c in req if c.version)
    assert pin.properties["cra-robot:version-source"].endswith("requirements-lock.txt")
    assert "requirements.txt:" in pin.properties["cra-robot:also-declared-unpinned"]
    assert next(c for c in comps if c.name == "flask").version is None


def test_git_archive_hash_is_labelled_and_capped(tmp_path, monkeypatch):
    f = resolve.Fetcher(tmp_path / "c", offline=False)
    calls = []

    def fake(url, max_bytes=None, tar_top_files=None):
        calls.append((url, max_bytes))
        if "huge" in url:
            return None
        return {"sha512": "ab" * 64, "sha256": "cd" * 32, "size": 10, "fetched_at": "2026-12-19T00:00:00Z", "filename": "checkout-4.tar.gz"}

    monkeypatch.setattr(f, "hash_url", fake)
    tag = Component(name="actions/checkout", version="v4", purl="pkg:github/actions/checkout@v4")
    resolve.hash_git_archive(tag, f, 1 << 20)
    assert calls[0] == ("https://codeload.github.com/actions/checkout/tar.gz/v4", 1 << 20)
    assert tag.hashes["SHA-512"] == "ab" * 64 and tag.filename == "checkout-4.tar.gz" and tag.archive == "archive"
    assert "movable tag" in tag.properties["cra-robot:archive-hash-note"]
    sha = "a" * 40
    mod = Component(name="huge", version=sha, purl=f"pkg:github/x/huge@{sha}")
    resolve.hash_git_archive(mod, f, 1 << 20)
    assert "SHA-512" not in mod.hashes and mod.filename is None and "not computed" in mod.properties["cra-robot:archive-hash"]
    sub = Component(name="pkg", version=sha, purl=f"pkg:github/x/y@{sha}#src/pkg")
    resolve.hash_git_archive(sub, f, 1 << 20)
    assert len(calls) == 2  # an in-repo subpath package is not a separate archive


def test_hash_url_streams_and_respects_the_cap(tmp_path):
    import http.server
    import threading

    body = b"x" * (3 << 20)

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Disposition", 'attachment; filename="demo-1.0.tar.gz"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 47151), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        f = resolve.Fetcher(tmp_path / "c", offline=False)
        url = "http://127.0.0.1:47151/a.tar.gz"
        assert f.hash_url(url, max_bytes=1 << 20) is None
        assert f.hash_url(url, max_bytes=1 << 20) is None  # remembered, not fetched again
        n = f.requests
        res = f.hash_url(url, max_bytes=10 << 20)  # a larger cap retries
        assert f.requests == n + 1
        assert res["sha512"] == hashlib.sha512(body).hexdigest() and res["size"] == len(body) and res["filename"] == "demo-1.0.tar.gz"
        assert f.hash_url(url) == res  # cached
    finally:
        srv.shutdown()
        srv.server_close()


def test_archive_stream_gives_hash_and_top_level_licence(tmp_path):
    import http.server
    import io
    import tarfile
    import threading

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in (("mod-abc/LICENSE", b"Apache License\nVersion 2.0, January 2004\n"),
                           ("mod-abc/sub/COPYING", b"GNU GENERAL PUBLIC LICENSE Version 2"),
                           ("mod-abc/src/x.c", b"int x;\n" * 50000)):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    body = buf.getvalue()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        f = resolve.Fetcher(tmp_path / "c", offline=False)
        url = f"http://127.0.0.1:{port}/mod.tar.gz"
        res = f.hash_url(url, tar_top_files=resolve.LICENSE_NAMES)
        # the hash covers every byte even though the tar reader stopped early
        assert res["sha512"] == hashlib.sha512(body).hexdigest() and res["size"] == len(body)
        assert list(res["top_files"]) == ["LICENSE"]  # sub/COPYING is not top level
        c = Component(name="mod", version="a" * 40, purl="pkg:github/x/mod@" + "a" * 40)
        resolve.license_from_archive(c, res["top_files"], url)
        assert c.license_concluded == "Apache-2.0" and "source archive" in c.license_source
        # a body that is not a tar.gz is still hashed, and no listing is claimed
        reader = resolve._HashingReader(io.BytesIO(b"plain text, not gzip"), None)
        assert resolve._read_tar_top_files(reader, {"license"}) is None
        reader.drain()
        assert reader.h512.hexdigest() == hashlib.sha512(b"plain text, not gzip").hexdigest()
        # a hash record cached by an older version (no archive listing) is fetched again when the
        # listing is wanted, so the licence read does not depend on how old the cache is
        f2 = resolve.Fetcher(tmp_path / "c2", offline=False)
        hp = f2.cache / "hashes" / (hashlib.sha256(url.encode()).hexdigest() + ".json")
        hp.write_text(json.dumps({"url": url, "sha512": "0" * 128, "sha256": "0" * 64, "size": 1, "fetched_at": "2026-12-01T00:00:00Z"}))
        before = f2.requests
        res2 = f2.hash_url(url, tar_top_files=resolve.LICENSE_NAMES)
        assert f2.requests == before + 1 and list(res2["top_files"]) == ["LICENSE"]
        assert res2["sha512"] == hashlib.sha512(body).hexdigest()
        # without a listing request the old record is still good enough
        assert f2.hash_url(url)["sha512"] == hashlib.sha512(body).hexdigest() and f2.requests == before + 1
        # offline, the old record is used as it is (nothing is fetched)
        hp.write_text(json.dumps({"url": url, "sha512": "1" * 128, "sha256": "1" * 64, "size": 1, "fetched_at": "2026-12-01T00:00:00Z"}))
        f3 = resolve.Fetcher(tmp_path / "c2", offline=True)
        assert f3.hash_url(url, tar_top_files=resolve.LICENSE_NAMES)["sha512"] == "1" * 128
    finally:
        srv.shutdown()
        srv.server_close()


def test_archive_property_is_true_per_component(ws, tmp_path):
    """BSI TR-03183-2 8.1.4: an archive is a file that combines components. A source folder or a
    git checkout is not one ("no archive"); a .deb, wheel, npm tarball, image or source tarball is."""
    out = tmp_path / "out"
    assert run(args_for(ws, out)) == 0
    cdx = json.loads((out / "demo_ws.cdx.json").read_text())
    comps = [cdx["metadata"]["component"]] + cdx["components"]
    seen_folder = 0
    for c in comps:
        props = {p["name"]: p["value"] for p in c.get("properties") or []}
        form, archive = props.get("cra-robot:artifact-form", ""), props.get("bsi:component:archive")
        if re.search(r"folder|source tree", form):
            seen_folder += 1
            assert archive == "no archive", (c["name"], form, archive)
        elif archive == "archive":
            assert re.search(r"archive|tarball|image", form), (c["name"], form)
    assert seen_folder >= 2  # the product's own tree and its ROS package folders
