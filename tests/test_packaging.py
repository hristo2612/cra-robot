"""Packaging: the Dockerfile and the wheel metadata (the clean-room run itself is the frozen Docker check)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import cra_robot

ROOT = Path(__file__).resolve().parents[1]


def dockerfile() -> list[str]:
    return [l.strip() for l in (ROOT / "Dockerfile").read_text().splitlines() if l.strip() and not l.strip().startswith("#")]


def test_first_stage_is_python_312_slim_and_final_user_is_not_root():
    lines = dockerfile()
    froms = [l for l in lines if l.upper().startswith("FROM ")]
    assert froms[0].split()[1].startswith("python:3.12-slim")
    assert all(f.split()[1].startswith("python:3.12-slim") or f.split()[1] in {x.split()[-1] for x in froms} for f in froms)
    users = [l.split()[1] for l in lines if l.upper().startswith("USER ")]
    assert users and users[-1] not in ("root", "0") and not users[-1].startswith(("0:", "root:"))
    assert any(re.fullmatch(r'ENTRYPOINT \["cra-robot"\]', l) for l in lines)


def test_no_scanner_tools_are_bundled():
    text = "\n".join(dockerfile()).lower()  # instructions, not comments
    for tool in ("syft", "trivy", "osv-scanner", "sbomqs"):
        assert tool not in text


def test_image_installs_the_built_wheel_and_the_tools_the_commands_need():
    text = (ROOT / "Dockerfile").read_text()
    assert "pip wheel" in text and ".whl" in text
    assert re.search(r"apt-get install[^\n]*\bgit\b", text) and re.search(r"apt-get install[^\n]*\bopenssl\b", text)


def test_version_is_one_place():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert meta["project"]["version"] == cra_robot.__version__ == "1.1.1"


def test_cache_falls_back_to_a_writable_folder_when_home_is_not_writable(tmp_path, monkeypatch):
    # `docker run --user $(id -u):$(id -g)` gives a user with no passwd entry: HOME is "/", and /.cache is not writable
    from cra_robot import default_cache
    home = tmp_path / "ro-home"
    home.mkdir()
    home.chmod(0o500)
    try:
        monkeypatch.delenv("CRA_ROBOT_CACHE", raising=False)
        monkeypatch.setenv("HOME", str(home))
        got = Path(default_cache())
        assert not str(got).startswith(str(home))
        got.mkdir(parents=True, exist_ok=True)
        (got / "probe").write_text("ok")
        monkeypatch.setenv("CRA_ROBOT_CACHE", str(tmp_path / "set"))
        assert default_cache() == str(tmp_path / "set")
    finally:
        home.chmod(0o700)


def test_readme_docker_command_runs_as_the_calling_user():
    text = (ROOT / "README.md").read_text()
    block = text[text.index("docker run"): text.index("```", text.index("docker run"))]
    assert '--user "$(id -u):$(id -g)"' in block and "mkdir -p out" in text[text.index("docker build"): text.index("docker run")]
