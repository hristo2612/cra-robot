"""Static checks of .github/workflows/cra-robot.yml (supply chain and evidence upload).

The workflow itself is exercised by scripts/run_workflow_locally.py; these
checks keep the properties that matter from sliding back.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml

WF = Path(os.environ.get("CRA_ROBOT_WORKFLOW", Path(__file__).resolve().parents[1] / ".github" / "workflows" / "cra-robot.yml"))


def load():
    wf = yaml.safe_load(WF.read_text())
    on = wf.get("on") or wf.get(True)
    steps = next(iter(wf["jobs"].values()))["steps"]
    return wf, on, steps


def test_third_party_actions_are_pinned_by_commit():
    _, _, steps = load()
    uses = [s["uses"] for s in steps if "uses" in s]
    assert uses
    for u in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u), u


def test_inputs_reach_shell_only_through_env():
    _, _, steps = load()
    for s in steps:
        assert "${{" not in s.get("run", ""), s.get("name")


def test_no_default_install_of_a_name_we_do_not_own():
    _, on, steps = load()
    spec = on["workflow_call"]["inputs"]["cra-robot-spec"]
    assert spec.get("default", "") == ""
    install = next(s for s in steps if s.get("name") == "Install cra-robot")
    assert not re.search(r"pip install\s+[\"']?cra-robot\b", install["run"])
    assert "::error::" in install["run"]


def test_evidence_is_uploaded_even_when_a_step_fails_and_the_gate_comes_after():
    _, _, steps = load()
    names = [s.get("name") for s in steps]
    up = names.index("Upload evidence")
    assert "always()" in str(steps[up].get("if", ""))
    sros2 = next(i for i, s in enumerate(steps) if "audit-sros2" in s.get("run", "") and "-o" in s.get("run", ""))
    code = [l for l in steps[sros2]["run"].splitlines() if not l.strip().startswith("#")]
    assert not any(re.search(r"(^|[;&|]|\bthen|\belse)\s*exit(\s|$)", l.strip()) for l in code)  # the audit step records its exit code, it does not fail the job
    gate = next(i for i, s in enumerate(steps) if "sros2-exit" in s.get("run", "") and "cat" in s.get("run", ""))
    assert gate > up and "always()" in str(steps[gate].get("if", ""))


# ---------------------------------------------------------------- SARIF (GitHub code scanning)

CS = WF.parent / "cra-robot-code-scanning.yml"


def test_sarif_files_go_into_the_evidence_artifact():
    _, _, steps = load()
    vex = next(s for s in steps if "cra-robot vex" in s.get("run", ""))
    sros2 = next(s for s in steps if "cra-robot audit-sros2" in s.get("run", ""))
    assert '--sarif "$OUT/sarif/' in vex["run"] and '--sarif "$OUT/sarif/' in sros2["run"]


def test_main_workflow_never_asks_for_security_events():
    # a called workflow may not ask for more than its caller grants: asking here would break default callers
    wf, _, _ = load()
    assert wf["permissions"] == {"contents": "read"}
    assert all("permissions" not in j for j in wf["jobs"].values())


def test_code_scanning_upload_is_a_separate_opt_in_workflow():
    wf = yaml.safe_load(CS.read_text())
    on = wf.get("on") or wf.get(True)
    assert "workflow_call" in on
    assert wf["permissions"] == {"contents": "read", "actions": "read", "security-events": "write"}
    steps = next(iter(wf["jobs"].values()))["steps"]
    for s in steps:
        if "uses" in s:
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", s["uses"]), s["uses"]
        assert "${{" not in s.get("run", "")
    up = next(s for s in steps if s.get("uses", "").startswith("github/codeql-action/upload-sarif@"))
    assert up["with"]["sarif_file"].endswith("/sarif")


def test_sros2_sarif_paths_start_at_the_repository_root():
    text = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "cra-robot.yml").read_text()
    line = next(l for l in text.splitlines() if "cra-robot audit-sros2" in l)
    assert '--sarif-root "$GITHUB_WORKSPACE"' in line


def test_upload_sarif_is_pinned_to_the_commit_not_the_tag_object():
    # api.github.com, 19 Dec 2026: refs/tags/v4.39.7 -> tag object faf3e3d1..., which points at commit 536ab0cf...
    text = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "cra-robot-code-scanning.yml").read_text()
    assert "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7" in text
    assert "faf3e3d1797bc5b1e86869552ce4a683cbc8d678" not in text
