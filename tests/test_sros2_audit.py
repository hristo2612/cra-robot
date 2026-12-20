"""Whole-case behaviour of the SROS2 audit on unusual folders: links, odd files, broken input.

Each test copies a clean fixture and changes one thing. Nothing here may crash:
a case that cannot be read gives a warning (or an error on the report), never a
traceback and never a silent pass.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cra_robot.sros2 import audit, audit_case, command, openssl

UNIT = Path(__file__).parent / "fixtures" / "sros2_unit" / "cases"
NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)
ENC = Path("keystore/enclaves")
TALKER = ENC / "talker_listener" / "talker"


@pytest.fixture
def case(tmp_path) -> Path:
    """A clean case with keystore, runtime.env, docker-compose.yml and a launch file."""
    shutil.copytree(UNIT / "clean-baseline", tmp_path / "case", symlinks=True)
    return tmp_path / "case"


def codes_of(case: Path) -> list[str]:
    report = audit_case(case, NOW)
    assert report.error == ""
    return sorted(f["code"] for f in report.findings())


def test_the_copied_baseline_is_clean(case):
    report = audit_case(case, NOW)
    assert (report.findings(), report.warnings, report.error) == ([], [], "")


# -- links ---------------------------------------------------------------------------
@pytest.mark.parametrize("rel", ["keystore/public/self.pem", "keystore/private/loop.key.pem", "keystore/enclaves/loop.xml"])
def test_a_link_that_points_at_itself_is_skipped(case, rel):
    (case / rel).symlink_to(Path(rel).name)
    assert codes_of(case) == []


def test_a_signed_document_that_is_a_link_loop_counts_as_missing(case):
    p7s = case / TALKER / "permissions.p7s"
    p7s.unlink()
    p7s.symlink_to("permissions.p7s")
    assert codes_of(case) == ["SROS2-P7S-MISSING"]


def test_a_folder_link_back_into_the_keystore_ends(case):
    (case / "keystore" / "again").symlink_to("..")
    (case / ENC / "up").symlink_to("../enclaves")
    assert codes_of(case) == []


def test_an_enclave_reached_under_a_second_name_is_an_enclave_under_both(case):
    (case / ENC / "aaa").symlink_to("talker_listener/talker")
    (case / ENC / "zzz").symlink_to("talker_listener/listener")
    assert sorted(audit._Case(case, NOW, False).enclaves()) == ["/aaa", "/talker_listener/listener", "/talker_listener/talker", "/zzz"]
    assert codes_of(case) == []  # the real names still resolve, whichever name sorts first
    (case / "runtime.env").write_text("ROS_SECURITY_KEYSTORE=keystore\nROS_SECURITY_ENABLE=true\nROS_SECURITY_STRATEGY=Enforce\nROS_SECURITY_ENCLAVE_OVERRIDE=/zzz\n")
    assert codes_of(case) == []


def test_keystore_that_is_itself_a_link_is_read_through_it(case):
    (case / "keystore").rename(case / "keystore_v2")
    (case / "keystore").symlink_to("keystore_v2")
    modes = (case / "deployed_modes.txt").read_text().replace(" keystore/", " keystore_v2/")
    (case / "deployed_modes.txt").write_text(modes)
    assert codes_of(case) == []
    (case / "deployed_modes.txt").write_text(modes.replace("0600 keystore_v2/private/ca.key.pem", "0604 keystore_v2/private/ca.key.pem"))
    assert codes_of(case) == ["SROS2-KEY-PERMS"]


# -- certificates and keys ---------------------------------------------------------------
def test_each_certificate_file_counts_once_and_bundles_are_read_whole(case):
    expired = (UNIT / "cert-expired-one-second-ago" / TALKER / "cert.pem").read_text()
    good = (case / "keystore/public/ca.cert.pem").read_text()
    (case / "keystore/public/bundle.pem").write_text(good + expired)  # the expired one is second in the file
    (case / "keystore/public/alias.pem").symlink_to("bundle.pem")
    report = audit_case(case, NOW)
    (finding,) = report.findings()
    assert finding["code"] == "SROS2-CERT-EXPIRED" and finding["file"] == "keystore/public/bundle.pem"
    assert len(finding["evidence"]) == 1


@pytest.mark.parametrize("name, content", [
    ("notes.pem", "not a certificate\n"),
    ("empty.pem", ""),
    ("broken.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
    ("request.pem", "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"),
])
def test_pem_files_that_are_not_certificates_are_no_finding(case, name, content):
    (case / "keystore/public" / name).write_text(content)
    assert codes_of(case) == []


@pytest.mark.parametrize("line, fires", [
    ("0600 keystore/private/ca.key.pem", False),
    ("0640 keystore/private/ca.key.pem", False),
    ("0604 keystore/private/ca.key.pem", True),
    ("604\tkeystore/private/ca.key.pem", True),
    ("0602   ./keystore/private/ca.key.pem", True),
    ("100666 keystore/private/ca.key.pem", True),
    ("", False),  # no line for the key: nothing known, nothing claimed
    ("rw-r--r-- keystore/private/ca.key.pem", False),  # not an octal mode
])
def test_key_mode_lines(case, line, fires):
    modes = case / "deployed_modes.txt"
    modes.write_text(modes.read_text().replace("0600 keystore/private/ca.key.pem", line))
    assert codes_of(case) == (["SROS2-KEY-PERMS"] if fires else [])


def test_key_name_rule(case):
    for name in ("keystore/private/backup.key.pem", "keystore/enclaves/spare/key.pem"):
        (case / name).parent.mkdir(exist_ok=True)
        (case / name).write_text("x")
    for name in ("keystore/private/mykey.pem", "keystore/private/key.pem.bak", "old/key.pem"):
        (case / name).parent.mkdir(exist_ok=True)
        (case / name).write_text("x")
    modes = case / "deployed_modes.txt"
    base = modes.read_text()
    for name in ("keystore/private/mykey.pem", "keystore/private/key.pem.bak", "old/key.pem"):
        modes.write_text(base + f"0666 {name}\n")
        assert codes_of(case) == [], name
    for name in ("keystore/private/backup.key.pem", "keystore/enclaves/spare/key.pem"):
        modes.write_text(base + f"0666 {name}\n")
        assert codes_of(case) == ["SROS2-KEY-PERMS"], name


# -- signed documents --------------------------------------------------------------------
@pytest.mark.parametrize("content", [b"", b"\x00\x01\x02 not text", b"MIME-Version: 1.0\n\nhello\n", b"-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----\n"])
def test_a_p7s_that_is_not_smime_is_a_mismatch(case, content):
    (case / TALKER / "permissions.p7s").write_bytes(content)
    assert codes_of(case) == ["SROS2-P7S-MISMATCH"]


def test_text_changed_inside_the_p7s_is_a_mismatch_and_is_still_read(case):
    p7s = case / TALKER / "permissions.p7s"
    text = p7s.read_text()
    assert text.count("<default>DENY</default>") == 1
    p7s.write_text(text.replace("<default>DENY</default>", "<default>ALLOW</default>"))
    assert codes_of(case) == ["SROS2-P7S-MISMATCH", "SROS2-PERM-DEFAULT-ALLOW"]


def test_xml_line_endings_are_compared_as_they_are(case):
    """The signed text is normalised to LF; the XML beside it is compared byte for byte."""
    xml = case / TALKER / "permissions.xml"
    xml.write_bytes(xml.read_bytes().replace(b"\n", b"\r\n"))
    assert codes_of(case) == ["SROS2-P7S-MISMATCH"]


def test_a_missing_xml_beside_a_good_p7s_is_no_finding(case):
    (case / TALKER / "permissions.xml").unlink()
    assert codes_of(case) == []


def test_enclave_documents_are_verified_with_the_enclaves_own_ca_link(case):
    link = case / TALKER / "permissions_ca.cert.pem"
    link.unlink()
    link.symlink_to("cert.pem")  # the enclave now trusts the wrong certificate
    report = audit_case(case, NOW)
    (finding,) = report.findings()
    assert finding["code"] == "SROS2-P7S-MISMATCH"
    assert sorted(e.split(": ")[0] for e in finding["evidence"]) == [str(TALKER / "governance.p7s"), str(TALKER / "permissions.p7s")]


@pytest.mark.parametrize("rel, strong, weak, code", [
    (ENC / "governance.xml", "<data_protection_kind>ENCRYPT</data_protection_kind>", "<data_protection_kind>NONE</data_protection_kind>", "SROS2-GOV-NO-ENCRYPT"),
    (TALKER / "permissions.xml", "<default>DENY</default>", "<default>ALLOW</default>", "SROS2-PERM-DEFAULT-ALLOW"),
])
def test_xml_weakened_after_signing_is_judged_on_its_own_text(case, rel, strong, weak, code):
    """The content rules read the XML too, not only the signed copy: the weak XML is named, and so is the mismatch."""
    text = (case / rel).read_text()
    assert text.count(strong) == 1
    (case / rel).write_text(text.replace(strong, weak))
    found = {f["code"]: f["evidence"] for f in audit_case(case, NOW).findings()}
    assert sorted(found) == sorted([code, "SROS2-P7S-MISMATCH"])
    assert [e.split(": ")[0] for e in found[code]] == [str(rel)]  # the signed copy is still strong


def test_a_signer_trusted_by_the_machine_is_still_not_the_permissions_ca(case, tmp_path, monkeypatch):
    """Only the keystore's permissions CA counts. OpenSSL's default trust folder and file must not."""
    exe = openssl.executable()
    key, cert = tmp_path / "other.key.pem", tmp_path / "other.cert.pem"  # outside the case: not part of the keystore

    def ssl(*args: object) -> str:
        return subprocess.run([exe, *map(str, args)], capture_output=True, text=True, check=True).stdout.strip()

    ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=a CA this machine trusts", "-days", "3650")
    ssl("smime", "-sign", "-text", "-in", case / TALKER / "permissions.xml", "-signer", cert, "-inkey", key, "-out", case / TALKER / "permissions.p7s")
    trusted = tmp_path / "machine-trust"
    trusted.mkdir()
    shutil.copy(cert, trusted / f"{ssl('x509', '-noout', '-subject_hash', '-in', cert)}.0")
    monkeypatch.setenv("SSL_CERT_DIR", str(trusted))
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    assert codes_of(case) == ["SROS2-P7S-MISMATCH"]  # same text, valid signature, wrong signer


def test_a_signer_the_permissions_ca_issued_verifies_against_it(case):
    """Reading of rule (b): "verify against the CA" is OpenSSL's chain check, not "signed by the CA key itself".

    With one CA for identities and permissions (the sros2 default) an enclave's own
    key therefore signs a document that verifies. Pinned here so a stricter rule is
    a deliberate change, not an accident.
    """
    exe, talker = openssl.executable(), case / TALKER
    subprocess.run([exe, "smime", "-sign", "-text", "-in", str(talker / "permissions.xml"), "-signer", str(talker / "cert.pem"),
                    "-inkey", str(talker / "key.pem"), "-out", str(talker / "permissions.p7s")], capture_output=True, check=True)
    assert codes_of(case) == []


# -- documents that cannot be read ------------------------------------------------------------
@pytest.mark.parametrize("rel", ["keystore/enclaves/governance.xml", "keystore/enclaves/talker_listener/talker/permissions.xml"])
@pytest.mark.parametrize("content", [b"", b"<dds>", b'<?xml version="1.0" encoding="klingon"?><dds/>', b"\xff\xfe\x00junk", b'<!DOCTYPE d [<!ENTITY e "x">]><dds/>'])
def test_unreadable_xml_is_warned_about_and_the_signed_copy_still_judged(case, rel, content):
    (case / rel).write_bytes(content)
    report = audit_case(case, NOW)
    assert report.error == ""
    assert [f["code"] for f in report.findings()] == ["SROS2-P7S-MISMATCH"]  # the XML no longer is what was signed
    assert len(report.warnings) == 1 and report.warnings[0].startswith(rel)


def test_unreadable_files_are_warnings(case):
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    for rel in ("keystore/enclaves/governance.xml", "runtime.env", "docker-compose.yml", "launch/talker_listener.launch.xml"):
        os.chmod(case / rel, 0)
    try:
        report = audit_case(case, NOW)
    finally:
        for rel in ("keystore/enclaves/governance.xml", "runtime.env", "docker-compose.yml", "launch/talker_listener.launch.xml"):
            os.chmod(case / rel, 0o644)
    assert report.error == "" and report.findings() == []
    assert sorted(w.split(":")[0] for w in report.warnings) == ["docker-compose.yml", "keystore/enclaves/governance.xml", "launch/talker_listener.launch.xml", "runtime.env"]


def test_missing_parts_of_a_keystore(case):
    shutil.rmtree(case / "keystore" / "private")
    assert codes_of(case) == []  # CA keys are not needed on the robot
    shutil.rmtree(case / "keystore" / "public")  # the CA links dangle: nothing to verify against
    assert codes_of(case) == ["SROS2-P7S-MISMATCH"]
    shutil.rmtree(case / "keystore" / "enclaves")
    assert codes_of(case) == ["SROS2-ENV-KEYSTORE-MISMATCH", "SROS2-P7S-MISSING"]  # no enclaves left to name
    shutil.rmtree(case / "keystore")
    assert codes_of(case) == ["SROS2-ENV-KEYSTORE-MISMATCH"]


def test_only_the_documented_paths_are_configuration(case):
    weak = UNIT / "gov-no-auth-open-range-second-rule"
    shutil.copytree(weak / "keystore", case / "archive" / "2025" / "keystore", symlinks=True)
    shutil.copy(weak / ENC / "governance.xml", case / "governance.xml")
    (case / "policy.xml").write_text("<policy><topic>*</topic></policy>")
    (case / "launch" / "old.launch.py").write_text("ROS_SECURITY_ENABLE = 'false'\n")
    (case / "launch" / "notes.xml").write_text('<launch><set_env name="ROS_SECURITY_ENABLE" value="false"/></launch>')
    (case / ".env").write_text("ROS_SECURITY_ENABLE=false\n")
    assert codes_of(case) == []


# -- runtime files -------------------------------------------------------------------------
def test_compose_with_a_quoted_command_over_two_lines_is_still_read(case):
    compose = case / "docker-compose.yml"
    text = compose.read_text()
    old = "command: ros2 run demo_nodes_cpp talker --ros-args --enclave /talker_listener/talker"
    assert text.count(old) == 1
    compose.write_text(text.replace(old, 'command: "ros2 run demo_nodes_cpp talker\n      --ros-args --enclave /talker_listener/nope"'))
    report = audit_case(case, NOW)
    assert report.warnings == [] and [f["code"] for f in report.findings()] == ["SROS2-ENV-KEYSTORE-MISMATCH"]


def test_bytes_that_are_not_utf8_never_break_the_report(case, capsys):
    (case / "runtime.env").write_bytes(b"ROS_SECURITY_ENABLE=true\nROS_SECURITY_STRATEGY=Enforce\nROS_SECURITY_KEYSTORE=key\xffstore\n")
    parser = argparse.ArgumentParser()
    command.configure(parser)
    for fmt in ("json", "text"):
        assert command.run(parser.parse_args([str(case), "--now", "2026-12-19T00:00:00Z", "--format", fmt])) == 1
        out = capsys.readouterr().out
        out.encode("utf-8")
        assert "\\udcff" in out
    assert command.run(parser.parse_args([str(case), "--now", "2026-12-19T00:00:00Z", "--format", "json", "-o", str(case.parent / "o.json")])) == 1
    assert [f["code"] for f in json.loads((case.parent / "o.json").read_text())] == ["SROS2-ENV-KEYSTORE-MISMATCH"]
    capsys.readouterr()


# -- when the audit itself fails ---------------------------------------------------------------
def test_an_internal_fault_in_one_case_is_an_error_not_a_clean_result(tmp_path, monkeypatch, capsys):
    suite = tmp_path / "suite"
    for name in ("a-broken", "b-fine"):
        shutil.copytree(UNIT / "key-perms-other-read", suite / name, symlinks=True)
    real = audit._Case.audit_keystore

    def faulty(self):
        if self.dir.name == "a-broken":
            raise RuntimeError("boom")
        return real(self)

    monkeypatch.setattr(audit._Case, "audit_keystore", faulty)
    parser = argparse.ArgumentParser()
    command.configure(parser)
    code = command.run(parser.parse_args([str(suite), "--suite", "--now", "2026-12-19T00:00:00Z", "--format", "json"]))
    out = capsys.readouterr()
    assert code == 2  # not 0 and not 1: the report is incomplete
    assert "a-broken: audit stopped early" in out.err and "boom" in out.err
    assert [(f["case"], f["code"]) for f in json.loads(out.out)] == [("b-fine", "SROS2-KEY-PERMS")]  # the other case is still reported
