"""``cra-robot audit-sros2`` as a command: arguments, output, exit codes, read-only.

Most tests drive ``cra_robot.sros2.command`` (``configure`` + ``run``) through
its own parser, so they do not depend on the state of the other subcommands.
Two wiring tests go through the real ``cra-robot`` entry point; they skip, with
the reason, while another subcommand module stops the shared parser from
building.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cra_robot import cli
from cra_robot.sros2 import CODES, command, openssl

FIXTURES = Path(__file__).parent / "fixtures"
FROZEN = FIXTURES / "sros2_frozen"
UNIT = FIXTURES / "sros2_unit" / "cases"
NOW = ["--now", "2026-12-19T00:00:00Z"]


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cra-robot audit-sros2")
    command.configure(p)
    return p


def run(capsys, *args: str) -> tuple[int, str, str]:
    code = command.run(parser().parse_args(list(args)))
    out = capsys.readouterr()
    return code, out.out, out.err


def _shared_cli_fault() -> str:
    try:
        cli.build_parser()
    except Exception as e:  # another subcommand's module is broken or half built
        return f"{type(e).__name__}: {e}"
    return ""


needs_shared_cli = pytest.mark.skipif(bool(_shared_cli_fault()), reason=f"the shared cra-robot parser does not build ({_shared_cli_fault()})")


def snapshot(root: Path) -> dict[str, tuple]:
    """Path -> (kind, mode, mtime, content hash or link target) for everything under ``root``."""
    out: dict[str, tuple] = {}
    for folder, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(folder) / name
            st = os.lstat(path)
            if path.is_symlink():
                body = os.readlink(path)
            elif path.is_file():
                body = hashlib.sha256(path.read_bytes()).hexdigest()
            else:
                body = ""
            out[str(path.relative_to(root))] = (st.st_mode, st.st_mtime_ns, body)
    return out


def test_clean_case_exits_0_with_an_empty_json_array(capsys):
    code, out, err = run(capsys, str(UNIT / "clean-baseline"), *NOW, "--format", "json")
    assert (code, json.loads(out), err) == (0, [], "")


def test_case_with_findings_exits_1_and_names_the_folder(capsys):
    code, out, _ = run(capsys, str(UNIT / "perm-default-allow-signed-only"), *NOW, "--format", "json")
    findings = json.loads(out)
    assert code == 1
    assert [(f["case"], f["code"]) for f in findings] == [
        ("perm-default-allow-signed-only", "SROS2-PERM-DEFAULT-ALLOW"),
        ("perm-default-allow-signed-only", "SROS2-P7S-MISMATCH"),
    ]
    for f in findings:
        assert set(f) == {"case", "code", "file", "message", "evidence"}
        assert f["file"] == "keystore/enclaves/talker_listener/listener/permissions.p7s"
        assert f["message"] == CODES[f["code"]] and all(e.startswith(f["file"] + ": ") for e in f["evidence"])


def test_suite_reports_each_subfolder_under_its_name(capsys):
    code, out, _ = run(capsys, str(FROZEN), "--suite", *NOW, "--format", "json")
    findings = json.loads(out)
    assert code == 1 and len(findings) == 18
    assert len({(f["case"], f["code"]) for f in findings}) == 18  # one object per (case, code)
    assert {f["case"] for f in findings} <= {p.name for p in FROZEN.iterdir()}


def test_text_format_is_the_default_and_readable(capsys):
    code, out, _ = run(capsys, str(UNIT / "key-perms-other-read"), *NOW)
    assert code == 1
    assert out.splitlines()[0] == "key-perms-other-read"
    assert "  SROS2-KEY-PERMS  A private key file is accessible to other users." in out
    assert "      keystore/enclaves/talker_listener/talker/key.pem: private key has mode 0604" in out
    assert out.rstrip().endswith("1 finding in 1 of 1 case (reference date 2026-12-19T00:00:00Z)")
    code, out, _ = run(capsys, str(UNIT / "clean-baseline"), *NOW)
    assert (code, out) == (0, "No findings in 1 case (reference date 2026-12-19T00:00:00Z)\n")


def test_now_moves_every_date_rule(capsys):
    case = str(UNIT / "clean-baseline")
    assert run(capsys, case, "--now", "2036-11-20T00:00:00Z", "--format", "json")[0] == 1  # inside the last 30 days
    code, out, _ = run(capsys, case, "--now", "2040-01-01T00:00:00+02:00", "--format", "json")
    assert code == 1 and {f["code"] for f in json.loads(out)} == {"SROS2-CERT-EXPIRED", "SROS2-GRANT-EXPIRED"}
    code, out, _ = run(capsys, case, "--format", "json")  # default: the current time, long before 2036
    assert (code, json.loads(out)) == (0, [])


def test_output_file(capsys, tmp_path):
    target = tmp_path / "findings.json"
    code, out, err = run(capsys, str(UNIT / "key-perms-other-read"), *NOW, "--format", "json", "-o", str(target))
    assert code == 1 and out == "" and "1 finding in 1 case" in err
    assert [f["code"] for f in json.loads(target.read_text())] == ["SROS2-KEY-PERMS"]


@pytest.mark.parametrize("args, message", [
    (["/no/such/folder"], "is not a folder"),
    ([str(UNIT / "clean-baseline"), "--now", "yesterday"], "--now"),
    ([str(UNIT)], "use --suite"),  # a folder of cases given without --suite
    ([str(UNIT / "clean-baseline"), "-o", str(UNIT / "clean-baseline" / "keystore" / "out.json")], "never writes into the audited folder"),
    ([str(UNIT), "--suite", "-o", str(UNIT / "report.json")], "never writes into the audited folder"),
])
def test_usage_errors_exit_2_and_write_nothing(capsys, args, message):
    code, out, err = run(capsys, *args)
    assert code == 2 and out == "" and message in err
    assert not (UNIT / "report.json").exists() and not (UNIT / "clean-baseline" / "keystore" / "out.json").exists()


def test_bad_arguments_exit_2(capsys):
    for args in ([], ["x", "--format", "yaml"], ["x", "--unknown"]):
        with pytest.raises(SystemExit) as e:
            parser().parse_args(args)
        assert e.value.code == 2
    capsys.readouterr()


@needs_shared_cli
def test_subcommand_is_wired_into_cra_robot(capsys):
    code = cli.main(["audit-sros2", str(UNIT / "key-perms-other-read"), *NOW, "--format", "json"])
    out = capsys.readouterr().out
    assert code == 1 and [f["code"] for f in json.loads(out)] == ["SROS2-KEY-PERMS"]
    assert cli.main(["audit-sros2", str(UNIT / "clean-baseline"), *NOW]) == 0
    capsys.readouterr()


def test_missing_openssl_is_an_error_not_a_clean_report(capsys, monkeypatch):
    monkeypatch.setattr(openssl, "_exe", None)
    monkeypatch.setenv("CRA_ROBOT_OPENSSL", "")
    monkeypatch.setenv("PATH", "/nonexistent")
    code, out, err = run(capsys, str(UNIT / "p7s-mismatch-foreign-ca"), *NOW, "--format", "json")
    assert code == 2 and out == "" and "openssl" in err


def test_the_audited_folder_is_never_written(capsys, tmp_path):
    suite = tmp_path / "suite"
    suite.mkdir()
    for name in ("perm-default-allow-signed-only", "cert-expired-ca-signatures-still-valid", "env-keystore-lookalikes", "p7s-mismatch-not-smime"):
        shutil.copytree(UNIT / name, suite / name, symlinks=True)
    for folder, dirs, files in os.walk(suite):  # a read-only tree: any write attempt would fail loudly
        for name in files:
            if not (Path(folder) / name).is_symlink():
                os.chmod(Path(folder) / name, 0o444)
        os.chmod(folder, 0o555)
    try:
        before = snapshot(suite)
        code, out, err = run(capsys, str(suite), "--suite", *NOW, "--format", "json")
        assert code == 1 and err == "" and len(json.loads(out)) == 4
        assert snapshot(suite) == before
    finally:
        for folder, dirs, files in os.walk(suite):
            os.chmod(folder, 0o755)


def test_key_modes_come_from_deployed_modes_txt_never_from_the_disk(capsys, tmp_path):
    case = tmp_path / "case"
    shutil.copytree(UNIT / "clean-baseline", case, symlinks=True)
    key = case / "keystore" / "enclaves" / "talker_listener" / "talker" / "key.pem"
    os.chmod(key, 0o644)  # world-readable on disk, 0600 in deployed_modes.txt
    assert run(capsys, str(case), *NOW, "--format", "json")[0] == 0
    (case / "deployed_modes.txt").unlink()  # no mode list: not checked, and said so
    code, out, err = run(capsys, str(case), *NOW, "--format", "json")
    assert (code, json.loads(out)) == (0, []) and "deployed_modes.txt is missing" in err
    code, out, _ = run(capsys, str(case), *NOW, "--format", "json", "--fs-modes")  # opt in to the disk
    assert code == 1 and [f["code"] for f in json.loads(out)] == ["SROS2-KEY-PERMS"]


@needs_shared_cli
def test_installed_entry_point_runs(tmp_path):
    exe = Path(sys.executable).parent / "cra-robot"
    if not exe.exists():
        pytest.skip("cra-robot is not installed in this environment")
    target = tmp_path / "out.json"
    r = subprocess.run([str(exe), "audit-sros2", str(UNIT / "p7s-missing-root-governance"), *NOW, "--format", "json", "-o", str(target)],
                       capture_output=True, text=True, check=False)
    assert r.returncode == 1 and r.stdout == ""
    assert [f["code"] for f in json.loads(target.read_text())] == ["SROS2-P7S-MISSING"]


def test_suite_skips_a_folder_that_is_not_a_case(capsys, tmp_path):
    """The oracle folder holds EVIDENCE/ beside the cases; it is not a case and must not be counted."""
    suite = tmp_path / "suite"
    suite.mkdir()
    for name in ("clean-baseline", "key-perms-other-read"):
        shutil.copytree(UNIT / name, suite / name, symlinks=True)
    (suite / "EVIDENCE").mkdir()
    (suite / "EVIDENCE" / "notes.md").write_text("how the labels were checked\n")
    code, out, err = run(capsys, str(suite), "--suite", *NOW)
    assert code == 1
    assert out.rstrip().endswith("1 finding in 1 of 2 cases (reference date 2026-12-19T00:00:00Z)")
    assert "EVIDENCE/ skipped, not a case" in err
