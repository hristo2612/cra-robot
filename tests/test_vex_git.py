"""VEX: git source trees and west modules are checked on OSV by their pinned commit.

OSV's querybatch accepts {"commit": <sha>} and answers with every record whose
GIT ranges contain that commit. `cra-robot vex` asks it for each distinct
(repository, commit) the SBOM pins (submodules, west modules, the product's own
tree), records checked and uncheckable pairs in vex-report.json, and turns hits
into under_investigation statements. A tag or short SHA is resolved to a full
commit through the GitHub commits API, or listed as uncheckable with a reason.
No network: the local stand-in from test_vex_source serves both APIs.
"""

from __future__ import annotations

import json

import test_vex_source as T
from test_vex_source import FakeOsv, run_cli

NAV = "0f0e0d0c0b0a09080706050403020100ffeeddcc"


def sbom_with(*comps):
    s = json.loads(json.dumps(T.SBOM))
    s["components"] += list(comps)
    return s


def run_with(tmp_path, sbom, extra=()):
    T_SBOM = T.SBOM
    T.SBOM = sbom
    try:
        return run_cli(tmp_path, extra=["--no-source-query", *extra])
    finally:
        T.SBOM = T_SBOM


def report(out):
    return json.loads((out / "robot.vex-report.json").read_text())


def test_one_query_per_distinct_commit_with_every_component_listed(tmp_path):
    a = T.comp("nav2_amcl", f"pkg:github/ros-navigation/navigation2@{NAV}#nav2_amcl", "1.5.0", ctx="build")
    b = T.comp("nav2_bt", f"pkg:github/ros-navigation/navigation2@{NAV}#nav2_behavior_tree", "1.5.0", ctx="build")
    with FakeOsv() as fake:
        rc, _, out = run_with(tmp_path, sbom_with(a, b))
    assert rc == 0
    q = {(e["repo_url"], e["commit"]): e for e in report(out)["git_commit_queries"]}
    nav = q[("https://github.com/ros-navigation/navigation2", NAV)]
    assert nav["status"] == "checked" and nav["queried_by"] == "commit" and nav["vulnerabilities"] == []
    assert sorted(nav["components"]) == sorted([a["purl"], b["purl"]])
    sub = q[("https://github.com/example/submodule", T.SUBMOD_SHA)]
    assert sub["vulnerabilities"] == ["OSV-2023-273"] and sub["components"] == [T.SUBMOD]
    sent = [x["commit"] for r in fake.log if r[1] == "POST" for x in r[3]["queries"]]
    assert sorted(sent) == sorted([NAV, T.SUBMOD_SHA])   # each commit asked once, in one batch


def test_hits_become_under_investigation_statements_naming_the_commit(tmp_path):
    with FakeOsv():
        rc, _, out = run_with(tmp_path, sbom_with())
    ov = json.loads((out / "robot.openvex.json").read_text())
    st = next(s for s in ov["statements"] if s["vulnerability"]["name"] == "CVE-2023-99999")
    assert st["status"] == "under_investigation"
    assert st["products"][0]["subcomponents"] == [{"@id": T.SUBMOD}]
    assert "OSV-2023-273" in st["vulnerability"]["aliases"]
    assert f"git commit {T.SUBMOD_SHA}" in st["status_notes"]


def test_tags_and_short_shas_resolved_or_uncheckable(tmp_path):
    full = "aaaabbbbccccddddeeeeffff0000111122223333"
    T.GITHUB_REFS["/repos/google/googletest/commits/v1.16.0"] = full
    try:
        gt = T.comp("googletest", "pkg:github/google/googletest@v1.16.0", "v1.16.0", ctx="build")
        lr = T.comp("librobotcontrol", "pkg:github/beagleboard/librobotcontrol@290e14f", "290e14f", ctx="build")
        with FakeOsv():
            rc, _, out = run_with(tmp_path, sbom_with(gt, lr))
    finally:
        del T.GITHUB_REFS["/repos/google/googletest/commits/v1.16.0"]
    rep = report(out)
    q = {e["repo_url"]: e for e in rep["git_commit_queries"]}
    g = q["https://github.com/google/googletest"]
    assert (g["status"], g["commit"], g["ref"]) == ("checked", full, "v1.16.0")
    l = q["https://github.com/beagleboard/librobotcontrol"]
    assert l["status"] == "uncheckable" and l["commit"] == "290e14f" and "290e14f" in l["reason"]
    gc = rep["coverage"]["git_commit"]
    entries = rep["git_commit_queries"]
    assert {k: gc[k] for k in ("pinned", "checked", "uncheckable")} == {"pinned": len(entries), "checked": sum(e["status"] == "checked" for e in entries),
                  "uncheckable": sum(e["status"] == "uncheckable" for e in entries)}


def test_ci_actions_are_left_to_osv_scanner(tmp_path):
    with FakeOsv() as fake:
        rc, _, out = run_with(tmp_path, sbom_with())
    urls = {e["repo_url"] for e in report(out)["git_commit_queries"]}
    assert "https://github.com/actions/checkout" not in urls


def test_no_git_query_lists_pairs_as_not_queried_and_sends_nothing(tmp_path):
    rc, _, out = run_with(tmp_path, sbom_with(), extra=["--no-git-query"])  # no stand-in running: any request would fail
    assert rc == 0
    rep = report(out)
    assert {e["status"] for e in rep["git_commit_queries"]} == {"not_queried"}
    gc = rep["coverage"]["git_commit"]
    assert gc["checked"] == 0 and gc["uncheckable"] == 0 and gc["not_queried"] == gc["pinned"] == 2


def test_osv_failure_writes_nothing(tmp_path):
    with FakeOsv(fail=True):
        rc, _, out = run_with(tmp_path, sbom_with())
    assert rc == 2 and not (out / "robot.vex-report.json").exists()
