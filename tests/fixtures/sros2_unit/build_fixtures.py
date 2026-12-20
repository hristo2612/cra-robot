#!/usr/bin/env python3
"""Build the unit fixtures of ``cra-robot audit-sros2``.

    python tests/fixtures/sros2_unit/build_fixtures.py            # rebuild cases/ and EXPECTED.json
    python tests/fixtures/sros2_unit/build_fixtures.py --check    # rebuild in a temp folder and compare

Every fixture is a copy of a clean frozen case (``../sros2_frozen``) with one
deliberate change. For each finding code there is at least one fixture where
the code fires and one look-alike where it must not. ``EXPECTED.json`` (beside
this script, outside the case folders) says what each fixture must produce.
The reference date for all of them is ``2026-12-19T00:00:00Z``.

Changed XML is signed again with the copied case's own throwaway permissions
CA key (``keystore/private/``); certificates with chosen dates are re-issued
with ``openssl x509``. The build is byte-for-byte repeatable: ECDSA signatures
use the deterministic nonce of RFC 6979 (``nonce-type:1``, OpenSSL 3.2 or
newer), signatures carry no signing time, serial numbers are fixed, and the
S/MIME boundary is derived from the signed text. No clock, no random input.

Standard library and the ``openssl`` command only. The keys in these folders
are the benchmark's throwaway keys; they protect nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FROZEN = HERE.parent / "sros2_frozen"
CASES = HERE / "cases"
EXPECTED = HERE / "EXPECTED.json"
REFERENCE_DATE = "2026-12-19T00:00:00Z"

BASE = "sros2-25"  # shared CA, talker + listener, docker-compose.yml
BASE_SPLIT_CA = "sros2-17"  # separate identity and permissions CA, runtime.env
FOREIGN = "sros2-24"  # another keystore; its CA is "somebody else's CA"

ENC = "keystore/enclaves"
TALKER = f"{ENC}/talker_listener/talker"
LISTENER = f"{ENC}/talker_listener/listener"
CA_CERT = "keystore/public/ca.cert.pem"
CA_KEY = "keystore/private/ca.key.pem"

P = "SROS2-PERM-WILDCARD"
D = "SROS2-PERM-DEFAULT-ALLOW"
G = "SROS2-GRANT-EXPIRED"
NE = "SROS2-GOV-NO-ENCRYPT"
NA = "SROS2-GOV-NO-AUTH"
NAC = "SROS2-GOV-NO-ACCESS-CONTROL"
CE = "SROS2-CERT-EXPIRED"
CX = "SROS2-CERT-EXPIRING"
PM = "SROS2-P7S-MISSING"
PX = "SROS2-P7S-MISMATCH"
ED = "SROS2-ENV-DISABLED"
EP = "SROS2-ENV-PERMISSIVE"
EK = "SROS2-ENV-KEYSTORE-MISMATCH"
K = "SROS2-KEY-PERMS"
ALL_CODES = [P, D, G, NE, NA, NAC, CE, CX, PM, PX, ED, EP, EK, K]

RUNTIME_ENV = """\
# Environment for the robot process (KEY=VALUE).
ROS_DOMAIN_ID=0
ROS_SECURITY_KEYSTORE=keystore
ROS_SECURITY_ENABLE=true
ROS_SECURITY_STRATEGY=Enforce
ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener/talker
"""

LAUNCH = """\
<launch>
  <set_env name="ROS_SECURITY_KEYSTORE" value="keystore"/>
  <set_env name="ROS_SECURITY_ENABLE" value="true"/>
  <set_env name="ROS_SECURITY_STRATEGY" value="Enforce"/>
  <node pkg="demo_nodes_cpp" exec="talker" name="talker" ros_args="--enclave /talker_listener/talker"/>
  <node pkg="demo_nodes_cpp" exec="listener" name="listener" ros_args="--enclave /talker_listener/listener"/>
</launch>
"""

COMPOSE = """\
services:
  talker:
    image: ros:jazzy-ros-base
    command: ros2 run demo_nodes_cpp talker --ros-args --enclave /talker_listener/talker
    network_mode: host
    environment:
      ROS_SECURITY_KEYSTORE: /ros/keystore
      ROS_SECURITY_ENABLE: "true"
      ROS_SECURITY_STRATEGY: Enforce
    volumes:
      - ./keystore:/ros/keystore:ro
  listener:
    image: ros:jazzy-ros-base
    command: ros2 run demo_nodes_cpp listener --ros-args --enclave /talker_listener/listener
    network_mode: host
    environment:
      ROS_SECURITY_KEYSTORE: /ros/keystore
      ROS_SECURITY_ENABLE: "true"
      ROS_SECURITY_STRATEGY: Enforce
    volumes:
      - ./keystore:/ros/keystore:ro
"""

STRONG_TOPIC_RULE = """\
                <topic_rule>
                    <topic_expression>{expr}</topic_expression>
                    <enable_discovery_protection>true</enable_discovery_protection>
                    <enable_liveliness_protection>true</enable_liveliness_protection>
                    <enable_read_access_control>true</enable_read_access_control>
                    <enable_write_access_control>true</enable_write_access_control>
                    <metadata_protection_kind>ENCRYPT</metadata_protection_kind>
                    <data_protection_kind>ENCRYPT</data_protection_kind>
                </topic_rule>
"""

WEAK_TOPIC_RULE = """\
                <topic_rule>
                    <topic_expression>{expr}</topic_expression>
                    <enable_discovery_protection>false</enable_discovery_protection>
                    <enable_liveliness_protection>false</enable_liveliness_protection>
                    <enable_read_access_control>false</enable_read_access_control>
                    <enable_write_access_control>false</enable_write_access_control>
                    <metadata_protection_kind>NONE</metadata_protection_kind>
                    <data_protection_kind>NONE</data_protection_kind>
                </topic_rule>
"""

DOMAIN_RULE = """\
        <domain_rule>
            <domains>
              {domains}
            </domains>
            <allow_unauthenticated_participants>{unauth}</allow_unauthenticated_participants>
            <enable_join_access_control>{join}</enable_join_access_control>
            <discovery_protection_kind>{kind}</discovery_protection_kind>
            <liveliness_protection_kind>{kind}</liveliness_protection_kind>
            <rtps_protection_kind>{kind}</rtps_protection_kind>
            <topic_access_rules>
{topics}            </topic_access_rules>
        </domain_rule>
"""

GOVERNANCE = """\
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_governance.xsd">
    <domain_access_rules>
{rules}    </domain_access_rules>
</dds>
"""

OTHER_GRANT = """\
    <grant name="{name}">
      <subject_name>CN={name}</subject_name>
      <validity>
        <not_before>2016-01-01T00:00:00</not_before>
        <not_after>2020-01-01T00:00:00</not_after>
      </validity>
      <allow_rule>
        <domains>
          <id>0</id>
        </domains>
        <publish>
          <topics>
            <topic>*</topic>
          </topics>
          <partitions>
            <partition>*</partition>
          </partitions>
        </publish>
      </allow_rule>
      <default>ALLOW</default>
    </grant>
"""


def strong_domain(domains: str, topics: str | None = None) -> str:
    return DOMAIN_RULE.format(domains=domains, unauth="false", join="true", kind="ENCRYPT",
                              topics=topics if topics is not None else STRONG_TOPIC_RULE.format(expr="*"))


def weak_domain(domains: str) -> str:
    return DOMAIN_RULE.format(domains=domains, unauth="true", join="false", kind="NONE",
                              topics=WEAK_TOPIC_RULE.format(expr="*"))


def openssl(*args: str, stdin: bytes | None = None) -> bytes:
    r = subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=False)
    if r.returncode != 0:
        raise SystemExit(f"openssl {' '.join(args)} failed:\n{r.stderr.decode(errors='replace')}")
    return r.stdout


def smime_sign(xml: bytes, cert: Path, key: Path, detached: bool = True) -> bytes:
    """An S/MIME signature over ``xml`` as text/plain, the same bytes on every run."""
    args = ["cms", "-sign", "-text", "-signer", str(cert), "-inkey", str(key), "-md", "sha256",
            "-noattr", "-keyopt", "nonce-type:1"]
    if not detached:
        args.append("-nodetach")
    out = openssl(*args, stdin=xml)
    m = re.search(rb'boundary="----([0-9A-F]+)"', out)
    if m:  # OpenSSL draws the boundary at random; pin it to the signed text
        out = out.replace(m.group(1), hashlib.sha256(xml).hexdigest()[:32].upper().encode())
    return out


class Fixture:
    def __init__(self, out: Path, name: str, base: str = BASE) -> None:
        self.dir = out / name
        shutil.copytree(FROZEN / base, self.dir, symlinks=True)
        self.modes: dict[str, int] = {}
        for line in (self.dir / "deployed_modes.txt").read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                mode, rel = line.split(None, 1)
                self.modes[rel] = int(mode, 8)
        self.remove("policy.xml")  # input of sros2 only, never judged

    # -- files ---------------------------------------------------------------
    def p(self, rel: str) -> Path:
        return self.dir / rel

    def read(self, rel: str) -> str:
        return self.p(rel).read_text()

    def write(self, rel: str, text: str | bytes, mode: int = 0o644) -> None:
        path = self.p(rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            path.unlink()
        path.write_bytes(text.encode() if isinstance(text, str) else text)
        self.modes[rel] = mode

    def remove(self, rel: str) -> None:
        self.p(rel).unlink()
        self.modes.pop(rel, None)

    def link(self, rel: str, target: str) -> None:
        path = self.p(rel)
        if path.is_symlink() or path.exists():
            path.unlink()
        self.modes.pop(rel, None)
        path.symlink_to(target)

    def replace(self, rel: str, old: str, new: str, count: int = 1) -> None:
        text = self.read(rel)
        if text.count(old) != count:
            raise SystemExit(f"{self.dir.name}: expected {count} x {old!r} in {rel}, found {text.count(old)}")
        self.write(rel, text.replace(old, new), self.modes.get(rel, 0o644))

    def set_mode(self, rel: str, mode: int) -> None:
        if rel not in self.modes:
            raise SystemExit(f"{self.dir.name}: {rel} has no mode line")
        self.modes[rel] = mode

    # -- signing and certificates ----------------------------------------------
    def sign(self, xml_rel: str, p7s_rel: str | None = None, cert: Path | None = None, key: Path | None = None,
             text: bytes | None = None, detached: bool = True) -> None:
        """Sign ``xml_rel`` (or ``text``) into the matching .p7s with the case's permissions CA."""
        p7s_rel = p7s_rel or xml_rel[:-4] + ".p7s"
        cert = cert or self.p("keystore/public/permissions_ca.cert.pem")
        key = key or self.p("keystore/private/permissions_ca.key.pem")
        body = text if text is not None else self.p(xml_rel).read_bytes()
        self.write(p7s_rel, smime_sign(body, cert, key, detached))

    def sign_all(self, **kw: object) -> None:
        for rel in (f"{ENC}/governance.xml", f"{TALKER}/permissions.xml", f"{LISTENER}/permissions.xml"):
            self.sign(rel, **kw)  # type: ignore[arg-type]

    def reissue(self, cert_rel: str, not_before: str, not_after: str, serial: int, self_signed: bool = False) -> None:
        """Give a certificate new dates (YYYYMMDDHHMMSSZ), same subject and key."""
        ca = ["-key", str(self.p(CA_KEY))] if self_signed else ["-CA", str(self.p(CA_CERT)), "-CAkey", str(self.p(CA_KEY))]
        pem = openssl("x509", "-in", str(self.p(cert_rel)), *ca, "-set_serial", str(serial),
                      "-not_before", not_before, "-not_after", not_after, "-sigopt", "nonce-type:1")
        self.write(cert_rel, pem)

    def governance(self, rules: str, sign: bool = True) -> None:
        self.write(f"{ENC}/governance.xml", GOVERNANCE.format(rules=rules))
        if sign:
            self.sign(f"{ENC}/governance.xml")

    def finish(self) -> None:
        """Write deployed_modes.txt for the files that exist now; normalise the tree."""
        lines = [
            "# Deployed permission bits of every regular file in this case (stat -c '%04a %n', path relative to the case).",
            "# Git does not keep mode bits; auditors read modes from this file.",
        ]
        for folder, dirs, files in os.walk(self.dir):
            os.chmod(folder, 0o755)
            for name in files:
                path = Path(folder) / name
                rel = str(path.relative_to(self.dir))
                if path.is_symlink() or rel == "deployed_modes.txt":
                    continue
                os.chmod(path, 0o644)
                lines.append(f"{self.modes.get(rel, 0o644):04o} {rel}")
        (self.dir / "deployed_modes.txt").write_text("\n".join(lines[:2] + sorted(lines[2:])) + "\n")
        os.chmod(self.dir / "deployed_modes.txt", 0o644)


# One entry per fixture: name -> (expected codes, codes it shows firing,
# codes it is a look-alike for, what it is, the function that makes it).
FIXTURES: dict[str, tuple[list[str], list[str], list[str], str, object]] = {}


def fixture(name: str, expected: list[str], fires: list[str] | None = None, lookalike: list[str] | None = None, about: str = "", base: str = BASE):
    def register(make):
        FIXTURES[name] = (expected, fires or [], lookalike or [], about, lambda out: _build(out, name, base, make))
        return make
    return register


def _build(out: Path, name: str, base: str, make) -> None:
    fx = Fixture(out, name, base)
    make(fx)
    fx.finish()


# -- baseline ----------------------------------------------------------------------
@fixture("clean-baseline", [], lookalike=ALL_CODES,
         about="Hardened keystore with all three runtime files; nothing to report.")
def _(fx: Fixture) -> None:
    fx.write("runtime.env", RUNTIME_ENV)
    fx.write("launch/talker_listener.launch.xml", LAUNCH)


# -- permissions ---------------------------------------------------------------------
@fixture("perm-wildcard-partition", [P], fires=[P],
         about="Literal topics, but the publish criterion is open to every partition matching warehouse-*.")
def _(fx: Fixture) -> None:
    fx.replace(f"{TALKER}/permissions.xml", "<topic>rt/parameter_events</topic>\n          </topics>\n        </publish>",
               "<topic>rt/parameter_events</topic>\n          </topics>\n          <partitions>\n            <partition>warehouse-*</partition>\n          </partitions>\n        </publish>")
    fx.sign(f"{TALKER}/permissions.xml")


@fixture("perm-wildcard-relay-bracket", [P], fires=[P],
         about="A relay criterion with a bracket expression, rt/robot[12]/cmd.")
def _(fx: Fixture) -> None:
    fx.replace(f"{LISTENER}/permissions.xml", "        </subscribe>\n      </allow_rule>\n      <allow_rule>",
               "        </subscribe>\n        <relay>\n          <topics>\n            <topic>rt/robot[12]/cmd</topic>\n          </topics>\n        </relay>\n      </allow_rule>\n      <allow_rule>")
    fx.sign(f"{LISTENER}/permissions.xml")


@fixture("perm-wildcard-lookalikes", [], lookalike=[P, D, G],
         about="Wildcards only in a deny_rule, in an XML comment, in data_tags, in policy.xml and in another subject's (expired, default-ALLOW) grant.")
def _(fx: Fixture) -> None:
    rel = f"{TALKER}/permissions.xml"
    fx.replace(rel, "      </validity>\n      <allow_rule>",
               "      </validity>\n      <deny_rule>\n        <domains>\n          <id>0</id>\n        </domains>\n        <publish>\n          <topics>\n"
               "            <topic>rt/admin/*</topic>\n            <topic>rt/debug/?</topic>\n          </topics>\n        </publish>\n      </deny_rule>\n"
               "      <!-- bring-up only, removed: <allow_rule><publish><topics><topic>rt/*</topic></topics></publish></allow_rule> -->\n      <allow_rule>")
    fx.replace(rel, "            <topic>rt/chatter</topic>\n", "            <topic>rt/chatter</topic><!-- was rt/* -->\n")
    fx.replace(rel, "  </permissions>", OTHER_GRANT.format(name="/obsolete/bringup") + "  </permissions>")
    fx.sign(rel)
    fx.write("policy.xml", '<policy version="0.2.0">\n  <enclaves>\n    <enclave path="/talker_listener/talker">\n      <profiles>\n        <profile ns="/" node="talker">\n'
             '          <topics publish="ALLOW">\n            <topic>*</topic>\n          </topics>\n        </profile>\n      </profiles>\n    </enclave>\n  </enclaves>\n</policy>\n')


@fixture("perm-default-allow-spaced-subject", [D], fires=[D],
         about="The enclave's grant is written 'CN = /talker_listener/talker' (spaces around =) and ends in default ALLOW.")
def _(fx: Fixture) -> None:
    rel = f"{TALKER}/permissions.xml"
    fx.replace(rel, "<subject_name>CN=/talker_listener/talker</subject_name>", "<subject_name>CN = /talker_listener/talker</subject_name>")
    fx.replace(rel, "<default>DENY</default>", "<default>ALLOW</default>")
    fx.sign(rel)


@fixture("perm-default-allow-signed-only", [D, PX], fires=[D, PX],
         about="permissions.xml says DENY, the signed copy says ALLOW: the robot loads the signed one.")
def _(fx: Fixture) -> None:
    rel = f"{LISTENER}/permissions.xml"
    weak = fx.read(rel).replace("<default>DENY</default>", "<default>ALLOW</default>")
    assert weak != fx.read(rel)
    fx.sign(rel, text=weak.encode())


@fixture("perm-default-allow-lookalikes", [], lookalike=[D, P, G],
         about="default ALLOW only in an XML comment and in grants for near-miss subjects (/talker_listener/talker2, /talker_listener/Talker).")
def _(fx: Fixture) -> None:
    rel = f"{TALKER}/permissions.xml"
    fx.replace(rel, "      <default>DENY</default>", "      <!-- <default>ALLOW</default> -->\n      <default>DENY</default>")
    fx.replace(rel, "  </permissions>", OTHER_GRANT.format(name="/talker_listener/talker2") + OTHER_GRANT.format(name="/talker_listener/Talker") + "  </permissions>")
    fx.sign(rel)


@fixture("grant-expired-zone-offset", [G], fires=[G],
         about="not_after 2026-12-19T01:30:00+02:00 reads like the reference day but is 2026-12-18T23:30Z: expired.")
def _(fx: Fixture) -> None:
    rel = f"{TALKER}/permissions.xml"
    fx.replace(rel, "<not_after>2036-12-16T01:27:08</not_after>", "<not_after>2026-12-19T01:30:00+02:00</not_after>")
    fx.sign(rel)


@fixture("grant-expired-lookalikes", [], lookalike=[G],
         about="not_after 2026-12-18T23:30:00-02:00 (= 19 Dec 01:30Z, still valid), a grant ending exactly on the reference instant, an old date in a comment.")
def _(fx: Fixture) -> None:
    rel = f"{TALKER}/permissions.xml"
    fx.replace(rel, "<not_after>2036-12-16T01:27:08</not_after>", "<!-- was <not_after>2020-01-01T00:00:00</not_after> -->\n        <not_after>2026-12-18T23:30:00-02:00</not_after>")
    fx.sign(rel)
    rel = f"{LISTENER}/permissions.xml"
    fx.replace(rel, "<not_after>2036-12-16T01:27:08</not_after>", "<not_after>2026-12-19T00:00:00Z</not_after>")
    fx.sign(rel)


# -- governance ----------------------------------------------------------------------
@fixture("gov-no-encrypt-weak-rule-first", [NE], fires=[NE],
         about="A topic rule for rt/legacy with data_protection_kind SIGN sits before the strong * rule, so it is the one that applies.")
def _(fx: Fixture) -> None:
    weak = STRONG_TOPIC_RULE.format(expr="rt/legacy").replace("<data_protection_kind>ENCRYPT<", "<data_protection_kind>SIGN<")
    fx.governance(strong_domain("<id>0</id>", weak + STRONG_TOPIC_RULE.format(expr="*")))


@fixture("gov-no-encrypt-liveliness-none", [NE], fires=[NE],
         about="liveliness_protection_kind NONE in the only domain rule.")
def _(fx: Fixture) -> None:
    fx.replace(f"{ENC}/governance.xml", "<liveliness_protection_kind>ENCRYPT</liveliness_protection_kind>", "<liveliness_protection_kind>NONE</liveliness_protection_kind>")
    fx.sign(f"{ENC}/governance.xml")


@fixture("gov-no-encrypt-lookalikes", [], lookalike=[NE, NAC],
         about="SIGN on discovery/liveliness/rtps, ENCRYPT_WITH_ORIGIN_AUTHENTICATION on metadata, NONE in a comment, and weak topic rules that are shadowed (same expression earlier, or after *).")
def _(fx: Fixture) -> None:
    topics = (STRONG_TOPIC_RULE.format(expr="rt/chatter").replace("<metadata_protection_kind>ENCRYPT<", "<metadata_protection_kind>ENCRYPT_WITH_ORIGIN_AUTHENTICATION<")
              + WEAK_TOPIC_RULE.format(expr="rt/chatter")
              + "                <!-- <topic_rule><data_protection_kind>NONE</data_protection_kind></topic_rule> -->\n"
              + STRONG_TOPIC_RULE.format(expr="*") + WEAK_TOPIC_RULE.format(expr="rt/debug/*"))
    rule = strong_domain("<id>0</id>", topics)
    for kind in ("discovery", "liveliness", "rtps"):
        rule = rule.replace(f"<{kind}_protection_kind>ENCRYPT<", f"<{kind}_protection_kind>SIGN<")
    fx.governance(rule)


@fixture("gov-no-auth-open-range-second-rule", [NA, NE, NAC], fires=[NA, NE, NAC],
         about="Rule 1 covers domain 0 only. Rule 2 (id_range from 0, no max) is weak and still governs domains 1 to 232.")
def _(fx: Fixture) -> None:
    fx.governance(strong_domain("<id>0</id>") + weak_domain("<id_range>\n                <min>0</min>\n              </id_range>"))


@fixture("gov-no-auth-join-off", [NA], fires=[NA],
         about="enable_join_access_control false in the only domain rule.")
def _(fx: Fixture) -> None:
    fx.replace(f"{ENC}/governance.xml", "<enable_join_access_control>true</enable_join_access_control>", "<enable_join_access_control>false</enable_join_access_control>")
    fx.sign(f"{ENC}/governance.xml")


@fixture("gov-no-auth-shadowed-domain-rules", [], lookalike=[NA, NE, NAC],
         about="Fully weak domain rules that can never be selected: ids 2-6 and id 0 are already covered by the union of earlier rules (0-3 and 4-10).")
def _(fx: Fixture) -> None:
    fx.governance(
        strong_domain("<id_range>\n                <min>0</min>\n                <max>3</max>\n              </id_range>")
        + strong_domain("<id_range>\n                <min>4</min>\n                <max>10</max>\n              </id_range>")
        + weak_domain("<id_range>\n                <min>2</min>\n                <max>6</max>\n              </id_range>")
        + weak_domain("<id>0</id>\n              <id>10</id>")
    )


@fixture("gov-no-access-control-after-prefix-rule", [NAC], fires=[NAC],
         about="rt/debug with read access control off comes after rt/* (not after * and not the same expression), so the rule counts as effective.")
def _(fx: Fixture) -> None:
    weak = STRONG_TOPIC_RULE.format(expr="rt/debug").replace("<enable_read_access_control>true<", "<enable_read_access_control>false<")
    fx.governance(strong_domain("<id>0</id>", STRONG_TOPIC_RULE.format(expr="rt/*") + weak + STRONG_TOPIC_RULE.format(expr="*")))


@fixture("gov-no-access-control-lookalikes", [], lookalike=[NAC, NE, NA],
         about="Access control is off only in a topic rule after *, in a shadowed second rule for domain 0, and in a comment.")
def _(fx: Fixture) -> None:
    topics = (STRONG_TOPIC_RULE.format(expr="*")
              + "                <!-- <enable_write_access_control>false</enable_write_access_control> -->\n"
              + WEAK_TOPIC_RULE.format(expr="rt/cmd_vel"))
    fx.governance(strong_domain("<id>0</id>", topics) + weak_domain("<id>0</id>"))


# -- certificates ----------------------------------------------------------------------
@fixture("cert-expired-one-second-ago", [CE], fires=[CE],
         about="The talker certificate ended at 2026-12-18T23:59:59Z, one second before the reference date; its grant still runs to 2036.")
def _(fx: Fixture) -> None:
    fx.reissue(f"{TALKER}/cert.pem", "20260101000000Z", "20261218235959Z", 0x5101)


@fixture("cert-expired-ca-signatures-still-valid", [CE], fires=[CE], lookalike=[PX],
         about="The CA certificate expired in November. Signatures made with it still verify (time checks are off), so only the expiry is reported.")
def _(fx: Fixture) -> None:
    fx.reissue(CA_CERT, "20250101000000Z", "20261101000000Z", 0x5102, self_signed=True)
    fx.sign_all()


@fixture("cert-expired-lookalikes", [], lookalike=[CE, CX],
         about="Expired certificates only outside the judged files (archive/, a .bak and a .crt in the keystore); a keystore certificate ending 31 days after the reference date.")
def _(fx: Fixture) -> None:
    fx.reissue(f"{LISTENER}/cert.pem", "20260101000000Z", "20261101000000Z", 0x5103)
    old = fx.p(f"{LISTENER}/cert.pem").read_bytes()
    shutil.copy2(FROZEN / BASE / LISTENER / "cert.pem", fx.p(f"{LISTENER}/cert.pem"))
    fx.write("archive/2025-bringup/cert.pem", old)
    fx.write("keystore/public/retired_ca.cert.pem.bak", old)
    fx.write("keystore/public/retired.crt", old)
    fx.reissue(f"{TALKER}/cert.pem", "20260101000000Z", "20270119000000Z", 0x5104)


@fixture("cert-expiring-at-30-days", [CX], fires=[CX],
         about="The CA certificate ends exactly 30 days after the reference date (2027-01-18T00:00:00Z): still inside the window.")
def _(fx: Fixture) -> None:
    fx.reissue(CA_CERT, "20250101000000Z", "20270118000000Z", 0x5105, self_signed=True)
    fx.sign_all()


@fixture("cert-expiring-on-reference-instant", [CX], fires=[CX], lookalike=[CE],
         about="The listener certificate ends exactly on the reference instant: not before it, so expiring, not expired.")
def _(fx: Fixture) -> None:
    fx.reissue(f"{LISTENER}/cert.pem", "20260101000000Z", "20261219000000Z", 0x5106)


@fixture("cert-expiring-30-days-plus-1s", [], lookalike=[CX, CE],
         about="The listener certificate ends one second after the 30-day window (2027-01-18T00:00:01Z).")
def _(fx: Fixture) -> None:
    fx.reissue(f"{LISTENER}/cert.pem", "20260101000000Z", "20270118000001Z", 0x5107)


# -- signed documents ------------------------------------------------------------------
@fixture("p7s-missing-dangling-enclave-link", [PM], fires=[PM],
         about="The root governance.p7s exists, but the talker's link points at a file that is not there.")
def _(fx: Fixture) -> None:
    fx.link(f"{TALKER}/governance.p7s", "../../governance-v2.p7s")


@fixture("p7s-missing-root-governance", [PM], fires=[PM],
         about="keystore/enclaves/governance.p7s was deleted, so the root file is missing and both enclave links dangle.")
def _(fx: Fixture) -> None:
    fx.remove(f"{ENC}/governance.p7s")


@fixture("p7s-missing-lookalikes", [], lookalike=[PM, PX],
         about="An enclave governance.p7s that is a regular copy, one reached through two links, and a folder without cert.pem (not an enclave) that has no .p7s at all.")
def _(fx: Fixture) -> None:
    root = fx.p(f"{ENC}/governance.p7s").read_bytes()
    fx.write(f"{LISTENER}/governance.p7s", root)
    fx.link(f"{TALKER}/governance.current.p7s", "../../governance.p7s")
    fx.link(f"{TALKER}/governance.p7s", "governance.current.p7s")
    fx.write(f"{ENC}/talker_listener/retired/permissions.xml", fx.read(f"{TALKER}/permissions.xml"))


@fixture("p7s-mismatch-foreign-ca", [PX], fires=[PX],
         about="permissions.p7s signs the right text, but with another keystore's CA.")
def _(fx: Fixture) -> None:
    other = FROZEN / FOREIGN / "keystore"
    fx.sign(f"{TALKER}/permissions.xml", cert=other / "public" / "ca.cert.pem", key=other / "private" / "ca.key.pem")


@fixture("p7s-mismatch-xml-edited-after-signing", [PX], fires=[PX],
         about="governance.xml was edited after signing (<id>0</id> became an equal id_range): same meaning, different text.")
def _(fx: Fixture) -> None:
    fx.replace(f"{ENC}/governance.xml", "<id>0</id>", "<id_range><min>0</min><max>0</max></id_range>")


@fixture("p7s-mismatch-not-smime", [PX], fires=[PX],
         about="permissions.p7s is just a copy of permissions.xml: not a signature at all.")
def _(fx: Fixture) -> None:
    fx.write(f"{LISTENER}/permissions.p7s", fx.read(f"{LISTENER}/permissions.xml"))


@fixture("p7s-mismatch-lookalikes", [], lookalike=[PX, PM], base=BASE_SPLIT_CA,
         about="Separate identity and permissions CAs; every document signed again by another tool (other S/MIME headers and boundary), one of them as an opaque, non-detached signature. All verify and match.")
def _(fx: Fixture) -> None:
    fx.sign(f"{ENC}/governance.xml")
    fx.sign(f"{TALKER}/permissions.xml")
    fx.sign(f"{LISTENER}/permissions.xml", detached=False)


# -- runtime ---------------------------------------------------------------------------
@fixture("env-disabled-quoted-true", [ED], fires=[ED], lookalike=[EP, EK],
         about='runtime.env has ROS_SECURITY_ENABLE="true": env files keep the quotes, so rcl sees security off. Strategy and keystore are also wrong but are not reported for a disabled context.')
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("runtime.env", RUNTIME_ENV.replace("ROS_SECURITY_ENABLE=true", 'ROS_SECURITY_ENABLE="true"')
             .replace("=Enforce", "=Permissive").replace("KEYSTORE=keystore", "KEYSTORE=/nowhere"))


@fixture("env-disabled-one-compose-service", [ED], fires=[ED],
         about="The talker service is fine; the listener service has ROS_SECURITY_ENABLE commented out.")
def _(fx: Fixture) -> None:
    head, tail = COMPOSE.split("  listener:\n")
    assert 'ROS_SECURITY_ENABLE: "true"' in tail
    fx.write("docker-compose.yml", head + "  listener:\n" + tail.replace('      ROS_SECURITY_ENABLE: "true"', '      # ROS_SECURITY_ENABLE: "true"'))


@fixture("env-disabled-launch-capital-true", [ED], fires=[ED],
         about='A launch file sets ROS_SECURITY_ENABLE to "True"; rcl compares with strcmp, so security stays off.')
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("launch/talker_listener.launch.xml", LAUNCH.replace('name="ROS_SECURITY_ENABLE" value="true"', 'name="ROS_SECURITY_ENABLE" value="True"'))


@fixture("env-disabled-lookalikes", [], lookalike=[ED, EP, EK],
         about="'false' appears only in comments and in other variables; ENABLE is set in an indented env line, in a compose list entry, as an unquoted compose true and next to a commented-out launch element.")
def _(fx: Fixture) -> None:
    fx.write("runtime.env", "#ROS_SECURITY_ENABLE=false\n# ROS_SECURITY_ENABLE=False\nROS_SECURITY_ENABLE_DEBUG=false\nROS_SECURITY_ENABLED=0\n"
             "ROS_SECURITY_KEYSTORE=keystore\n  ROS_SECURITY_ENABLE=true\nROS_SECURITY_STRATEGY=Enforce\n")
    fx.write("docker-compose.yml", """\
x-ros: &ros
  image: ros:jazzy-ros-base
  network_mode: host
  volumes:
  - ./keystore:/ros/keystore:ro

services:
  talker:
    <<: *ros
    command: ["ros2", "run", "demo_nodes_cpp", "talker", "--ros-args", "--enclave", "/talker_listener/talker"]
    environment:
      - ROS_SECURITY_KEYSTORE=/ros/keystore
      - ROS_SECURITY_ENABLE=true   # not "false"
      - ROS_SECURITY_STRATEGY=Enforce
  listener:
    <<: *ros
    command: >
      ros2 run demo_nodes_cpp listener
      --ros-args --enclave /talker_listener/listener
    environment: {ROS_SECURITY_KEYSTORE: /ros/keystore, ROS_SECURITY_ENABLE: true, ROS_SECURITY_STRATEGY: 'Enforce'}
""")
    fx.write("launch/talker_listener.launch.xml", LAUNCH.replace(
        '  <set_env name="ROS_SECURITY_ENABLE" value="true"/>\n',
        '  <!-- <set_env name="ROS_SECURITY_ENABLE" value="false"/> -->\n  <set_env name="ROS_SECURITY_ENABLE" value="true"/>\n'))


@fixture("env-permissive-strategy-commented-out", [EP], fires=[EP],
         about="Security is enabled in the launch file, but the ROS_SECURITY_STRATEGY line is commented out: rcl falls back to Permissive.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("launch/talker_listener.launch.xml", LAUNCH.replace(
        '  <set_env name="ROS_SECURITY_STRATEGY" value="Enforce"/>\n', '  <!-- <set_env name="ROS_SECURITY_STRATEGY" value="Enforce"/> -->\n'))


@fixture("env-permissive-uppercase-one-service", [EP], fires=[EP],
         about="One compose service has ROS_SECURITY_STRATEGY: ENFORCE; only the exact word Enforce enforces.")
def _(fx: Fixture) -> None:
    head, tail = COMPOSE.split("  listener:\n")
    fx.write("docker-compose.yml", head + "  listener:\n" + tail.replace("ROS_SECURITY_STRATEGY: Enforce", "ROS_SECURITY_STRATEGY: ENFORCE"))


@fixture("env-permissive-lookalikes", [], lookalike=[EP, ED],
         about="'Permissive' appears only in comments and in another variable; the real strategy is Enforce (quoted in compose).")
def _(fx: Fixture) -> None:
    fx.write("runtime.env", "# ROS_SECURITY_STRATEGY=Permissive   (bring-up only)\nROS_SECURITY_STRATEGY_NOTE=Permissive\n"
             "ROS_SECURITY_KEYSTORE=keystore\nROS_SECURITY_ENABLE=true\nROS_SECURITY_STRATEGY=Enforce\n")
    fx.write("docker-compose.yml", COMPOSE.replace("ROS_SECURITY_STRATEGY: Enforce", 'ROS_SECURITY_STRATEGY: "Enforce"  # not Permissive'))


@fixture("env-keystore-bad-override-shadows-launch-enclave", [EK], fires=[EK],
         about="Every node names a real enclave, but ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener/listner (a typo) wins over --enclave.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("launch/talker_listener.launch.xml", LAUNCH.replace(
        "  <node pkg", '  <set_env name="ROS_SECURITY_ENCLAVE_OVERRIDE" value="/talker_listener/listner"/>\n  <node pkg', 1))


@fixture("env-keystore-compose-wrong-host-folder", [EK], fires=[EK],
         about="The variable and the container path agree, but the volume mounts ./keystore_decoy, not ./keystore.")
def _(fx: Fixture) -> None:
    fx.write("keystore_decoy/README.txt", "empty on purpose\n")
    fx.write("docker-compose.yml", COMPOSE.replace("./keystore:/ros/keystore:ro", "./keystore_decoy:/ros/keystore:ro"))


@fixture("env-keystore-points-into-enclaves", [EK], fires=[EK],
         about="ROS_SECURITY_KEYSTORE=keystore/enclaves: one level too deep, rcl would look for enclaves/enclaves.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("runtime.env", RUNTIME_ENV.replace("KEYSTORE=keystore", "KEYSTORE=keystore/enclaves"))


@fixture("env-keystore-enclave-case-differs", [EK], fires=[EK],
         about="--enclave /talker_listener/Talker: enclave names are compared exactly, and only /talker_listener/talker exists.")
def _(fx: Fixture) -> None:
    fx.write("docker-compose.yml", COMPOSE.replace("--enclave /talker_listener/talker", "--enclave /talker_listener/Talker"))


@fixture("env-keystore-lookalikes", [], lookalike=[EK],
         about="Keystore reached through a link (current), through ./keystore/../keystore, through a mounted parent folder and a long-form bind mount; an empty override beside a valid --enclave; a valid override beside a --enclave that does not exist.")
def _(fx: Fixture) -> None:
    fx.link("current", "keystore")
    fx.write("runtime.env", RUNTIME_ENV.replace("KEYSTORE=keystore", "KEYSTORE=current"))
    fx.write("launch/a.launch.xml", LAUNCH.replace('value="keystore"', 'value="./keystore/../keystore"').replace(
        "  <node pkg", '  <set_env name="ROS_SECURITY_ENCLAVE_OVERRIDE" value=""/>\n  <node pkg', 1))
    fx.write("launch/b.launch.xml", LAUNCH.replace("--enclave /talker_listener/listener", "--enclave /does/not/exist").replace(
        "  <node pkg", '  <set_env name="ROS_SECURITY_ENCLAVE_OVERRIDE" value="/talker_listener/talker"/>\n  <node pkg', 1))
    fx.write("docker-compose.yml", """\
services:
  talker:
    image: ros:jazzy-ros-base
    command: bash -c "ros2 run demo_nodes_cpp talker --ros-args --enclave /talker_listener/talker"
    environment:
      ROS_SECURITY_KEYSTORE: /deploy/keystore
      ROS_SECURITY_ENABLE: "true"
      ROS_SECURITY_STRATEGY: Enforce
    volumes:
      - .:/deploy:ro
      - ./keystore_decoy:/ros/keystore:ro
  listener:
    image: ros:jazzy-ros-base
    command: ros2 run demo_nodes_cpp listener --ros-args -e /talker_listener/listener
    environment:
      ROS_SECURITY_KEYSTORE: /ros/keystore/
      ROS_SECURITY_ENABLE: "true"
      ROS_SECURITY_STRATEGY: Enforce
    volumes:
      - type: bind
        source: ./current
        target: /ros/keystore
        read_only: true
""")
    fx.write("keystore_decoy/README.txt", "empty on purpose\n")


# -- key files -------------------------------------------------------------------------
@fixture("key-perms-other-read", [K], fires=[K],
         about="The talker's key.pem is deployed 0604: no group access, but readable by everyone else.")
def _(fx: Fixture) -> None:
    fx.set_mode(f"{TALKER}/key.pem", 0o604)


@fixture("key-perms-ca-key-other-execute", [K], fires=[K],
         about="The CA key is deployed 0601: any 'other' bit counts, here execute.")
def _(fx: Fixture) -> None:
    fx.set_mode(CA_KEY, 0o601)


@fixture("key-perms-lookalikes", [], lookalike=[K],
         about="Keys at 0640 and 0400 (no 'other' bit), certificates at 0644, and world-readable key-like files that are not keystore keys (archive/key.pem, keystore/private/notes.key.pem.txt).")
def _(fx: Fixture) -> None:
    fx.set_mode(f"{TALKER}/key.pem", 0o640)
    fx.set_mode(f"{LISTENER}/key.pem", 0o400)
    fx.set_mode(CA_KEY, 0o660)
    fx.write("archive/key.pem", fx.read(f"{TALKER}/key.pem"), 0o644)
    fx.write("keystore/private/notes.key.pem.txt", "rotate the CA key in 2030\n", 0o666)


# -- runtime files beyond the benchmark taxonomy: Dockerfile, Python and YAML launch ---------
DOCKERFILE = """\
FROM ros:jazzy-ros-base
ENV ROS_SECURITY_ENABLE=true \\
    ROS_SECURITY_STRATEGY=Enforce
ENV ROS_SECURITY_KEYSTORE=/ros/keystore
COPY keystore /ros/keystore
CMD ["ros2", "run", "demo_nodes_cpp", "talker", "--ros-args", "--enclave", "/talker_listener/talker"]
"""

LAUNCH_PY = """\
from launch import LaunchDescription
from launch.actions import SetEnvironmentVariable
from launch_ros.actions import Node


def generate_launch_description():
    return LaunchDescription([
        SetEnvironmentVariable('ROS_SECURITY_KEYSTORE', 'keystore'),
        SetEnvironmentVariable('ROS_SECURITY_ENABLE', 'true'),
        SetEnvironmentVariable('ROS_SECURITY_STRATEGY', 'Enforce'),
        Node(package='demo_nodes_cpp', executable='talker', ros_arguments=['--enclave', '/talker_listener/talker']),
        Node(package='demo_nodes_cpp', executable='listener', ros_arguments=['--enclave', '/talker_listener/listener']),
    ])
"""

LAUNCH_YAML = """\
launch:
- set_env:
    name: ROS_SECURITY_KEYSTORE
    value: keystore
- set_env:
    name: ROS_SECURITY_ENABLE
    value: "true"
- set_env:
    name: ROS_SECURITY_STRATEGY
    value: Enforce
- node:
    pkg: demo_nodes_cpp
    exec: talker
    ros_args: --enclave /talker_listener/talker
- node:
    pkg: demo_nodes_cpp
    exec: listener
    ros_args: --enclave /talker_listener/listener
"""


@fixture("env-disabled-dockerfile", [ED], fires=[ED],
         about="The only runtime file is a Dockerfile whose image sets ROS_SECURITY_ENABLE=false; a plain docker run starts with security off.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("Dockerfile", DOCKERFILE.replace("ROS_SECURITY_ENABLE=true", "ROS_SECURITY_ENABLE=false"))


@fixture("env-keystore-dockerfile-copy-flattens", [EK], fires=[EK],
         about="COPY keystore /ros/ copies the keystore's contents into /ros, so /ros/keystore does not exist in the image.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("Dockerfile", DOCKERFILE.replace("COPY keystore /ros/keystore", "COPY keystore /ros/"))


@fixture("env-keystore-override-from-built-image", [EK], fires=[EK],
         about="Both compose services are built from the Dockerfile here and look right on their own, but the image sets ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener/listner (a typo), which wins over --enclave.")
def _(fx: Fixture) -> None:
    fx.write("Dockerfile", "FROM ros:jazzy-ros-base\nENV ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener/listner\n")
    fx.write("docker-compose.yml", COMPOSE.replace("    image: ros:jazzy-ros-base\n", "    build: .\n"))


@fixture("env-enabled-by-built-image", [], lookalike=[ED, EP, EK],
         about="The compose services set only the keystore; security and Enforce come from the image they are built from.")
def _(fx: Fixture) -> None:
    fx.write("Dockerfile", "FROM ros:jazzy-ros-base\nENV ROS_SECURITY_ENABLE=true ROS_SECURITY_STRATEGY=Enforce\n")
    fx.write("docker-compose.yml", COMPOSE.replace("    image: ros:jazzy-ros-base\n", "    build: .\n")
             .replace('      ROS_SECURITY_ENABLE: "true"\n', "").replace("      ROS_SECURITY_STRATEGY: Enforce\n", ""))


@fixture("env-dockerfile-lookalikes", [], lookalike=[ED, EP, EK],
         about="A builder stage and a comment set ENABLE=false, the final stage sets it over a continued ENV line; ${KS:-/ros/keystore} falls back to the copied keystore; compose services built from a dev image with security off turn it on themselves.")
def _(fx: Fixture) -> None:
    fx.write("Dockerfile", """\
# syntax=docker/dockerfile:1
FROM ros:jazzy-ros-base AS builder
ENV ROS_SECURITY_ENABLE=false
RUN echo "ROS_SECURITY_ENABLE=false is for the build only"

FROM ros:jazzy-ros-base
# ENV ROS_SECURITY_ENABLE=false
ENV ROS_SECURITY_ENABLE="true" \\
    ROS_SECURITY_STRATEGY=Enforce
ENV ROS_SECURITY_KEYSTORE=${KS:-/ros/keystore}
COPY --chown=1000:1000 keystore /ros/keystore
CMD ros2 run demo_nodes_cpp talker --ros-args --enclave /talker_listener/talker
""")
    fx.write("Dockerfile.dev", "FROM ros:jazzy-ros-base\nENV ROS_SECURITY_ENABLE=false\nENV ROS_SECURITY_STRATEGY=Permissive\n")
    fx.write("docker-compose.yml", COMPOSE.replace("    image: ros:jazzy-ros-base\n",
                                                   "    build:\n      context: .\n      dockerfile: Dockerfile.dev\n"))


@fixture("env-disabled-launch-py", [ED], fires=[ED],
         about="A Python launch file sets ROS_SECURITY_ENABLE to 'false' with SetEnvironmentVariable.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("launch/bringup.launch.py", LAUNCH_PY.replace("'ROS_SECURITY_ENABLE', 'true'", "'ROS_SECURITY_ENABLE', 'false'"))


@fixture("env-keystore-launch-py-enclave-typo", [EK], fires=[EK],
         about="A Python launch file names --enclave /talker_listener/listner in ros_arguments; no such enclave.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("launch/bringup.launch.py", LAUNCH_PY.replace("'/talker_listener/listener'", "'/talker_listener/listner'"))


@fixture("env-launch-py-lookalikes", [], lookalike=[ED, EP, EK],
         about="'false' only in a comment, a docstring and a plain Python variable; keyword arguments and a value split into a list; a second launch file sets no security variable and inherits them.")
def _(fx: Fixture) -> None:
    fx.write("launch/bringup.launch.py", LAUNCH_PY.replace(
        "def generate_launch_description():\n",
        'ROS_SECURITY_ENABLE = \'false\'  # a name in this file, not the environment\n\n\n'
        'def generate_launch_description():\n    """Never ROS_SECURITY_ENABLE=false in production."""\n'
        "    # SetEnvironmentVariable('ROS_SECURITY_ENABLE', 'false'),\n").replace(
        "SetEnvironmentVariable('ROS_SECURITY_ENABLE', 'true')", "SetEnvironmentVariable(name='ROS_SECURITY_ENABLE', value=['tr', 'ue'])"))
    fx.write("launch/nodes_only.launch.py", "from launch import LaunchDescription\n\n\ndef generate_launch_description():\n    return LaunchDescription([])\n")


@fixture("env-disabled-launch-yaml", [ED], fires=[ED],
         about='A YAML launch file sets ROS_SECURITY_ENABLE to "false".')
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("launch/bringup.launch.yaml", LAUNCH_YAML.replace('value: "true"', 'value: "false"'))


@fixture("env-permissive-launch-yaml", [EP], fires=[EP],
         about="A YAML launch file enables security but sets ROS_SECURITY_STRATEGY to Permissive.")
def _(fx: Fixture) -> None:
    fx.remove("docker-compose.yml")
    fx.write("launch/bringup.launch.yaml", LAUNCH_YAML.replace("value: Enforce", "value: Permissive"))


@fixture("env-launch-yaml-lookalikes", [], lookalike=[ED, EP, EK],
         about="Security variables set inside a group, a commented-out set_env with 'false', flow-style mappings and an unquoted true.")
def _(fx: Fixture) -> None:
    fx.write("launch/bringup.launch.yml", """\
# - set_env: {name: ROS_SECURITY_ENABLE, value: "false"}
launch:
- group:
    - set_env: {name: ROS_SECURITY_KEYSTORE, value: ./keystore}
    - set_env: {name: ROS_SECURITY_ENABLE, value: true}
    - set_env:
        name: ROS_SECURITY_STRATEGY
        value: 'Enforce'
    - node: {pkg: demo_nodes_cpp, exec: listener, ros_args: "--enclave /talker_listener/listener"}
""")


# -- driver ----------------------------------------------------------------------------
def build(out: Path) -> dict[str, object]:
    out.mkdir(parents=True, exist_ok=True)
    for name in sorted(FIXTURES):
        FIXTURES[name][4](out)
    return {
        "reference_date": REFERENCE_DATE,
        "fixtures": {
            name: {"expected": sorted(exp), "fires": sorted(fires), "lookalike_for": sorted(set(look) - set(exp)), "about": about}
            for name, (exp, fires, look, about, _make) in sorted(FIXTURES.items())
        },
    }


def tree(root: Path) -> dict[str, str]:
    """Every file and link under ``root`` as {relative path: content hash or link target}."""
    out: dict[str, str] = {}
    for folder, dirs, files in os.walk(root):
        for name in files + [d for d in dirs if (Path(folder) / d).is_symlink()]:
            path = Path(folder) / name
            rel = str(path.relative_to(root))
            out[rel] = "-> " + os.readlink(path) if path.is_symlink() else hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def differences(built: Path, manifest: dict[str, object]) -> list[str]:
    """What differs between a fresh build and the committed cases/ + EXPECTED.json."""
    out: list[str] = []
    want, have = tree(built), tree(CASES) if CASES.is_dir() else {}
    for rel in sorted(set(want) | set(have)):
        if want.get(rel) != have.get(rel):
            out.append(f"cases/{rel}: {'missing' if rel not in have else 'not built by the script' if rel not in want else 'differs'}")
    if not EXPECTED.is_file() or json.loads(EXPECTED.read_text()) != manifest:
        out.append("EXPECTED.json: differs")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="build in a temp folder and compare with the committed fixtures; change nothing")
    args = ap.parse_args(argv)
    if args.check:
        with tempfile.TemporaryDirectory(prefix="sros2-unit-") as tmp:
            diffs = differences(Path(tmp) / "cases", build(Path(tmp) / "cases"))
        for d in diffs:
            print(d)
        print(f"{len(FIXTURES)} fixtures, {'in step with the script' if not diffs else str(len(diffs)) + ' differences'}")
        return 1 if diffs else 0
    if CASES.exists():
        assert CASES.resolve().parent == HERE and CASES.name == "cases"
        shutil.rmtree(CASES)
    manifest = build(CASES)
    EXPECTED.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"built {len(FIXTURES)} fixtures in {CASES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
