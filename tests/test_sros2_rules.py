"""Rule-level tests of the SROS2 audit: documents, the YAML reader, runtime contexts.

No fixture folders here; every input is spelled out in the test.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cra_robot.sros2 import codes, documents, miniyaml, runtime
from cra_robot.sros2.documents import governance_hits, parse_datetime, permissions_hits, same_subject
from cra_robot.sros2.miniyaml import Plain, YAMLError, load

NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)
SUBJECT = "CN=/talker_listener/talker"


def utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=timezone.utc)


# -- dates and names ---------------------------------------------------------------
@pytest.mark.parametrize("text, expected", [
    ("2026-12-19T00:00:00Z", utc(2026, 12, 19)),
    ("2026-12-19T00:00:00", utc(2026, 12, 19)),  # no zone means UTC
    ("2026-12-19T02:00:00+02:00", utc(2026, 12, 19)),
    ("2026-12-18T19:00:00-05:00", utc(2026, 12, 19)),
    ("2026-12-18T24:00:00Z", utc(2026, 12, 19)),  # xs:dateTime end of day
    ("2026-12-19T00:00:00.250Z", utc(2026, 12, 19, 0, 0, 0, 250000)),
    ("  2036-12-16T01:27:08\n", utc(2036, 12, 16, 1, 27, 8)),
    ("2026-12-19", utc(2026, 12, 19)),
    ("12026-01-01T00:00:00Z", datetime.max.replace(tzinfo=timezone.utc)),
    ("19 December 2026", None),
    ("2026-13-01T00:00:00Z", None),
])
def test_parse_datetime(text, expected):
    assert parse_datetime(text) == expected


@pytest.mark.parametrize("a, b, same", [
    ("CN=/talker_listener/talker", "CN=/talker_listener/talker", True),
    ("CN = /talker_listener/talker", "CN=/talker_listener/talker", True),
    (" cn=/talker_listener/talker ", "CN=/talker_listener/talker", True),
    ("CN=/robot, O=Acme", "O=Acme,CN=/robot", True),  # either print direction
    ("CN=/talker_listener/Talker", "CN=/talker_listener/talker", False),
    ("CN=/talker_listener/talker2", "CN=/talker_listener/talker", False),
    ("CN=/talker_listener/talker,O=Acme", "CN=/talker_listener/talker", False),
    ("", "", False),
    ("/talker_listener/talker", "CN=/talker_listener/talker", False),
])
def test_same_subject(a, b, same):
    assert same_subject(a, b) is same


# -- permissions --------------------------------------------------------------------
def permissions(body: str, subject: str = SUBJECT, not_after: str = "2036-12-16T01:27:08", default: str = "DENY") -> bytes:
    return f"""<dds><permissions><grant name="g">
      <subject_name>{subject}</subject_name>
      <validity><not_before>2026-01-01T00:00:00</not_before><not_after>{not_after}</not_after></validity>
      {body}
      <default>{default}</default>
    </grant></permissions></dds>""".encode()


def rule(kind: str, action: str, inner: str) -> str:
    return f"<{kind}><domains><id>0</id></domains><{action}>{inner}</{action}></{kind}>"


def perm_codes(data: bytes, subject: str = SUBJECT) -> list[str]:
    return sorted({code for code, _ in permissions_hits(data, subject, NOW)})


@pytest.mark.parametrize("action", ["publish", "subscribe", "relay"])
@pytest.mark.parametrize("inner", [
    "<topics><topic>rt/*</topic></topics>",
    "<topics><topic>rt/scan?</topic></topics>",
    "<topics><topic>rt/robot[12]/cmd</topic></topics>",
    "<topics><topic>rt/chatter</topic></topics><partitions><partition>warehouse-*</partition></partitions>",
    "<topics><topic>rt/chatter</topic><topic>rt/a?</topic></topics>",
])
def test_wildcard_in_allow_rule_fires(action, inner):
    assert perm_codes(permissions(rule("allow_rule", action, inner))) == [codes.PERM_WILDCARD]


@pytest.mark.parametrize("body", [
    rule("allow_rule", "publish", "<topics><topic>rt/chatter</topic><topic>ros_discovery_info</topic></topics>"),
    rule("deny_rule", "publish", "<topics><topic>*</topic></topics><partitions><partition>*</partition></partitions>"),
    rule("allow_rule", "publish", "<topics><topic>rt/chatter</topic><!-- <topic>rt/*</topic> --></topics>"),
    rule("allow_rule", "publish", "<topics><topic>rt/chatter</topic></topics><data_tags><tag><name>*</name><value>?</value></tag></data_tags>"),
    "<!-- " + rule("allow_rule", "publish", "<topics><topic>*</topic></topics>").replace("--", "") + " -->",
])
def test_wildcard_lookalikes_stay_silent(body):
    assert perm_codes(permissions(body)) == []


def test_only_the_grant_for_the_certificate_subject_is_read():
    weak = rule("allow_rule", "publish", "<topics><topic>*</topic></topics>")
    data = permissions(weak, subject="CN=/obsolete", not_after="2020-01-01T00:00:00", default="ALLOW")
    assert perm_codes(data) == []
    assert perm_codes(data, subject="CN=/obsolete") == [codes.GRANT_EXPIRED, codes.PERM_DEFAULT_ALLOW, codes.PERM_WILDCARD]


def test_grant_subject_is_matched_as_a_name_not_as_text():
    data = permissions("", subject=" CN = /talker_listener/talker ", default="ALLOW")
    assert perm_codes(data) == [codes.PERM_DEFAULT_ALLOW]


@pytest.mark.parametrize("default, fires", [
    ("ALLOW", True), (" ALLOW\n", True), ("<!-- DENY -->ALLOW", True),
    ("DENY", False), ("<!-- ALLOW -->DENY", False), ("DE<!-- ALLOW -->NY", False),
])
def test_default_allow(default, fires):
    assert perm_codes(permissions("", default=default)) == ([codes.PERM_DEFAULT_ALLOW] if fires else [])


@pytest.mark.parametrize("not_after, expired", [
    ("2026-12-18T23:59:59", True),
    ("2026-12-18T23:59:59Z", True),
    ("2026-12-19T01:30:00+02:00", True),  # 18 Dec 23:30 UTC
    ("2026-12-19T00:00:00", False),  # the reference instant itself is not before it
    ("2026-12-18T23:30:00-02:00", False),  # 19 Dec 01:30 UTC
    ("2026-12-25T00:00:00", False),  # ends within 30 days: not a finding
    ("2036-12-16T01:27:08", False),
])
def test_grant_expired(not_after, expired):
    assert perm_codes(permissions("", not_after=not_after)) == ([codes.GRANT_EXPIRED] if expired else [])


def test_namespaced_permissions_are_read_the_same():
    data = permissions(rule("allow_rule", "publish", "<topics><topic>rt/*</topic></topics>"), default="ALLOW")
    data = data.replace(b"<dds>", b'<dds xmlns="urn:example:dds">')
    assert perm_codes(data) == [codes.PERM_DEFAULT_ALLOW, codes.PERM_WILDCARD]


def test_comment_with_double_dash_is_still_only_a_comment():
    data = permissions("<!-- old: --allow-all <default>ALLOW</default> -->" + rule("allow_rule", "publish", "<topics><topic>rt/a</topic></topics>"))
    assert perm_codes(data) == []
    assert perm_codes(data.replace(b"<topic>rt/a</topic>", b"<topic>rt/*</topic>")) == [codes.PERM_WILDCARD]


def test_entity_declarations_are_refused_and_bad_xml_reported():
    for bad in (b'<!DOCTYPE dds [<!ENTITY a "ALLOW">]><dds/>', b"<dds><permissions>", b'<?xml version="1.0" encoding="no-such-codec"?><dds/>', b""):
        with pytest.raises(documents.DocumentError):
            documents.parse_xml(bad)


@pytest.mark.parametrize("prefix", [
    b"<!DOCTYPE dds>",  # a doctype without entities is harmless
    b"<!-- <!DOCTYPE x> <!ENTITY y> -->",  # markup words inside a comment are not markup
    b'<?xml version="1.0" encoding="UTF-8"?>',
    b"\xef\xbb\xbf",  # a byte order mark
])
def test_document_is_still_read_behind_harmless_prologs(prefix):
    data = prefix + permissions(rule("allow_rule", "publish", "<topics><topic>rt/*</topic><topic><![CDATA[<!ENTITY ]]></topic></topics>"))
    assert perm_codes(data) == [codes.PERM_WILDCARD]


def test_leap_second_is_the_next_minute():
    assert parse_datetime("2026-12-18T23:59:60") == utc(2026, 12, 19)
    assert perm_codes(permissions("", not_after="2026-12-18T23:59:60Z")) == []


# -- governance ---------------------------------------------------------------------
def topic(expr: str = "*", **over: str) -> str:
    v = {"enable_discovery_protection": "true", "enable_liveliness_protection": "true", "enable_read_access_control": "true",
         "enable_write_access_control": "true", "metadata_protection_kind": "ENCRYPT", "data_protection_kind": "ENCRYPT", **over}
    return f"<topic_rule><topic_expression>{expr}</topic_expression>" + "".join(f"<{k}>{val}</{k}>" for k, val in v.items()) + "</topic_rule>"


def domain(domains: str = "<id>0</id>", topics: str | None = None, **over: str) -> str:
    v = {"allow_unauthenticated_participants": "false", "enable_join_access_control": "true", "discovery_protection_kind": "ENCRYPT",
         "liveliness_protection_kind": "ENCRYPT", "rtps_protection_kind": "SIGN", **over}
    return (f"<domain_rule><domains>{domains}</domains>" + "".join(f"<{k}>{val}</{k}>" for k, val in v.items())
            + f"<topic_access_rules>{topic() if topics is None else topics}</topic_access_rules></domain_rule>")


WEAK_TOPIC = dict(enable_discovery_protection="false", enable_liveliness_protection="false", enable_read_access_control="false",
                  enable_write_access_control="false", metadata_protection_kind="NONE", data_protection_kind="NONE")
WEAK_DOMAIN = dict(allow_unauthenticated_participants="true", enable_join_access_control="false", discovery_protection_kind="NONE",
                   liveliness_protection_kind="NONE", rtps_protection_kind="NONE")
ALL_GOV = [codes.GOV_NO_ACCESS_CONTROL, codes.GOV_NO_AUTH, codes.GOV_NO_ENCRYPT]


def gov_codes(*rules: str) -> list[str]:
    data = f"<dds><domain_access_rules>{''.join(rules)}</domain_access_rules></dds>".encode()
    return sorted({code for code, _ in governance_hits(data)})


def id_range(lo: int | None, hi: int | None) -> str:
    return "<id_range>" + (f"<min>{lo}</min>" if lo is not None else "") + (f"<max>{hi}</max>" if hi is not None else "") + "</id_range>"


def test_sros2_default_governance_is_clean():
    assert gov_codes(domain()) == []


@pytest.mark.parametrize("over, code", [
    (dict(discovery_protection_kind="NONE"), codes.GOV_NO_ENCRYPT),
    (dict(liveliness_protection_kind="NONE"), codes.GOV_NO_ENCRYPT),
    (dict(rtps_protection_kind="NONE"), codes.GOV_NO_ENCRYPT),
    (dict(allow_unauthenticated_participants="true"), codes.GOV_NO_AUTH),
    (dict(allow_unauthenticated_participants="1"), codes.GOV_NO_AUTH),  # xs:boolean
    (dict(enable_join_access_control="false"), codes.GOV_NO_AUTH),
    (dict(enable_join_access_control="0"), codes.GOV_NO_AUTH),
])
def test_weak_domain_setting_fires(over, code):
    assert gov_codes(domain(**over)) == [code]


@pytest.mark.parametrize("over", [
    dict(discovery_protection_kind="SIGN", liveliness_protection_kind="SIGN", rtps_protection_kind="SIGN"),
    dict(discovery_protection_kind="ENCRYPT_WITH_ORIGIN_AUTHENTICATION", rtps_protection_kind="SIGN_WITH_ORIGIN_AUTHENTICATION"),
    dict(rtps_protection_kind="ENCRYPT<!-- NONE -->"),
])
def test_signed_or_encrypted_domain_kinds_are_not_findings(over):
    assert gov_codes(domain(**over)) == []


@pytest.mark.parametrize("over, code", [
    (dict(metadata_protection_kind="SIGN"), codes.GOV_NO_ENCRYPT),
    (dict(metadata_protection_kind="SIGN_WITH_ORIGIN_AUTHENTICATION"), codes.GOV_NO_ENCRYPT),
    (dict(metadata_protection_kind="NONE"), codes.GOV_NO_ENCRYPT),
    (dict(data_protection_kind="SIGN"), codes.GOV_NO_ENCRYPT),
    (dict(data_protection_kind="NONE"), codes.GOV_NO_ENCRYPT),
    (dict(enable_discovery_protection="false"), codes.GOV_NO_ENCRYPT),
    (dict(enable_liveliness_protection="false"), codes.GOV_NO_ENCRYPT),
    (dict(enable_read_access_control="false"), codes.GOV_NO_ACCESS_CONTROL),
    (dict(enable_write_access_control="false"), codes.GOV_NO_ACCESS_CONTROL),
])
def test_weak_topic_setting_fires(over, code):
    assert gov_codes(domain(topics=topic(**over))) == [code]


def test_encrypt_with_origin_authentication_on_metadata_is_clean():
    assert gov_codes(domain(topics=topic(metadata_protection_kind="ENCRYPT_WITH_ORIGIN_AUTHENTICATION"))) == []


@pytest.mark.parametrize("first, second, effective", [
    ("<id>0</id>", "<id>0</id>", False),
    ("<id>0</id>", "<id>1</id>", True),
    (id_range(0, 10), "<id>5</id>", False),
    (id_range(0, 10), id_range(5, 11), True),
    (id_range(0, None), id_range(100, 232), False),  # no max runs to 232
    (id_range(0, None), "<id>233</id>", True),
    (id_range(None, 5), "<id>0</id><id>5</id>", False),  # no min starts at 0
    ("<id>0</id>", id_range(0, None), True),  # the later rule still governs 1..232
    ("<id>0</id><id>2</id>", id_range(0, 2), True),  # 1 is not covered
    ("<id>0</id><id>1</id><id>2</id>", id_range(0, 2), False),
    (id_range(3, 9) + id_range(0, 4), id_range(0, 9), False),  # union, out of order
])
def test_domain_rule_is_effective_only_if_it_covers_a_new_domain(first, second, effective):
    assert gov_codes(domain(first), domain(second, topics=topic(**WEAK_TOPIC), **WEAK_DOMAIN)) == (ALL_GOV if effective else [])


def test_coverage_is_the_union_of_all_earlier_rules():
    weak = domain(id_range(2, 6), topics=topic(**WEAK_TOPIC), **WEAK_DOMAIN)
    assert gov_codes(domain(id_range(0, 3)), domain(id_range(4, 10)), weak) == []
    assert gov_codes(domain(id_range(0, 3)), domain(id_range(5, 10)), weak) == ALL_GOV  # 4 is new


def test_weak_rule_before_a_strong_one_is_effective():
    assert gov_codes(domain(**WEAK_DOMAIN), domain()) == [codes.GOV_NO_AUTH, codes.GOV_NO_ENCRYPT]
    assert gov_codes(domain(topics=topic("rt/cmd_vel", **WEAK_TOPIC) + topic())) == [codes.GOV_NO_ACCESS_CONTROL, codes.GOV_NO_ENCRYPT]


@pytest.mark.parametrize("earlier, expr, shadowed", [
    (" * ", "rt/debug", False),  # "exactly *": a padded star is a pattern that matches almost nothing
    ("rt/a ", "rt/a", False),
    ("<!-- every topic -->*", "rt/debug", True),  # a comment is not part of the expression
    ("<![CDATA[*]]>", "rt/debug", True),
    ("*", "rt/debug/*", True),
    ("*", "*", True),
    ("rt/chatter", "rt/chatter", True),
    ("rt/*", "rt/debug", False),  # only * and the same expression shadow
    ("rt/chatter", "rt/chatter2", False),
    ("**", "rt/debug", False),
    ("rt/debug", "*", False),
])
def test_topic_rule_shadowing(earlier, expr, shadowed):
    got = gov_codes(domain(topics=topic(earlier) + topic(expr, **WEAK_TOPIC)))
    assert got == ([] if shadowed else [codes.GOV_NO_ACCESS_CONTROL, codes.GOV_NO_ENCRYPT])


def test_topic_rules_of_a_shadowed_domain_rule_are_never_read():
    assert gov_codes(domain(), domain(topics=topic(**WEAK_TOPIC))) == []


def test_topic_shadowing_does_not_cross_domain_rules():
    assert gov_codes(domain("<id>0</id>"), domain("<id>1</id>", topics=topic("rt/x", **WEAK_TOPIC))) == [codes.GOV_NO_ACCESS_CONTROL, codes.GOV_NO_ENCRYPT]


# -- the YAML reader ----------------------------------------------------------------
def test_yaml_compose_shapes():
    doc = load("""\
# a comment
x-common: &common
  image: ros:jazzy-ros-base   # trailing comment
  volumes:
  - ./keystore:/ros/keystore:ro
services:
  a:
    <<: *common
    command: ["ros2", "run", 'pkg', node, "--ros-args", "--enclave", "/a"]
    environment:
      ROS_SECURITY_ENABLE: "true"
      PLAIN: true
      EMPTY:
      QUOTED_HASH: "a # b"
      URL: http://host:8080/path
  b:
    <<: [*common]
    image: other
    command: >-
      ros2 run pkg node
      --ros-args --enclave /b
    environment:
      - ROS_SECURITY_ENABLE=true
      - 'ROS_SECURITY_STRATEGY=Enforce'
      - PASS_THROUGH
    volumes:
      - type: bind
        source: ./keystore
        target: /ros/keystore
      - cache:/var/cache
  c: {image: x, environment: {A: '1', B: two words, C: "x,y"}, ports: [ "80:80", 443 ]}
  d:
    command: ros2 run pkg node
      --ros-args --enclave /d
    entrypoint: |
      line one
      line two
""")
    s = doc["services"]
    assert s["a"]["image"] == "ros:jazzy-ros-base" and s["a"]["volumes"] == ["./keystore:/ros/keystore:ro"]
    assert s["a"]["command"] == ["ros2", "run", "pkg", "node", "--ros-args", "--enclave", "/a"]
    assert s["a"]["environment"] == {"ROS_SECURITY_ENABLE": "true", "PLAIN": "true", "EMPTY": None, "QUOTED_HASH": "a # b", "URL": "http://host:8080/path"}
    assert isinstance(s["a"]["environment"]["PLAIN"], Plain) and not isinstance(s["a"]["environment"]["ROS_SECURITY_ENABLE"], Plain)
    assert s["b"]["image"] == "other"  # an explicit key wins over the merged one
    assert s["b"]["command"] == "ros2 run pkg node --ros-args --enclave /b"
    assert s["b"]["environment"] == ["ROS_SECURITY_ENABLE=true", "ROS_SECURITY_STRATEGY=Enforce", "PASS_THROUGH"]
    assert s["b"]["volumes"] == [{"type": "bind", "source": "./keystore", "target": "/ros/keystore"}, "cache:/var/cache"]
    assert s["c"] == {"image": "x", "environment": {"A": "1", "B": "two words", "C": "x,y"}, "ports": ["80:80", "443"]}
    assert s["d"]["command"] == "ros2 run pkg node --ros-args --enclave /d"
    assert s["d"]["entrypoint"] == "line one\nline two\n"


@pytest.mark.parametrize("text, expected", [
    ("a: 1\nb:\n  - x\n  -\n    k: v\n  - - n1\n    - n2\n", {"a": "1", "b": ["x", {"k": "v"}, ["n1", "n2"]]}),
    ("---\na: 'it''s'\nb: \"tab\\there \\u00e9\"\n", {"a": "it's", "b": "tab\there \u00e9"}),
    ("a: [1, [2, 3], {k: v}]\nb: {}\nc: []\n", {"a": ["1", ["2", "3"], {"k": "v"}], "b": {}, "c": []}),
    ("a: [1,\n  2,\n  3]\nb: x\n", {"a": ["1", "2", "3"], "b": "x"}),
    ("- a: 1\n  b: 2\n- c\n", [{"a": "1", "b": "2"}, "c"]),
    ("a: |+\n  keep\n\nb: >\n  folded\n  text\n\n  para\n", {"a": "keep\n\n", "b": "folded text\npara\n"}),
    ("a: &x {k: v}\nb: *x\n", {"a": {"k": "v"}, "b": {"k": "v"}}),
    ('"quoted key": v\n? not: used\n' if False else '"quoted key": v\n', {"quoted key": "v"}),
    ("key: value # c\nother: 'v' # c\n", {"key": "value", "other": "v"}),
    ("", None),
    ("# only a comment\n", None),
    ('a: "one\n  two\n  three"\nb: \'x\n  y\'\nc: z\n', {"a": "one two three", "b": "x y", "c": "z"}),  # quoted scalars over several lines
    ('a: "join\\\n  ed"\nb: 1\n', {"a": "joined", "b": "1"}),  # an escaped line break joins without a space
    ('- "a\n  b"\n- c\n', ["a b", "c"]),
    ("--- # start\na: 1\n... # end\n", {"a": "1"}),
    ("a: 1\n--- # nothing after\n", {"a": "1"}),
    ("%YAML 1.2\n---\na: 1\n", {"a": "1"}),
    ("a:\n  long plain\n  value\nb: 2\n", {"a": "long plain value", "b": "2"}),
    ("a: !!str 1\nb: &n [x]\nc: *n\n", {"a": "1", "b": ["x"], "c": ["x"]}),
    ("a:   spaced   \r\nb: 'q'   \r\n", {"a": "spaced", "b": "q"}),  # CRLF and trailing spaces
])
def test_yaml_values(text, expected):
    assert load(text) == expected


@pytest.mark.parametrize("text", [
    "a:\n\tb: 1\n",  # tab indentation
    "a: [1, 2\n",  # flow never closes
    "a: \"open\n",  # quote never closes
    "a: *missing\n",
    "a: 1\n---\nb: 2\n",  # two documents
    "a: 1\n  b: 2\n   c: 3\n- x\n",
])
def test_yaml_outside_the_subset_is_an_error_not_a_guess(text):
    with pytest.raises(YAMLError):
        load(text)


# -- runtime contexts ---------------------------------------------------------------
def test_env_file_is_read_like_docker_env_file():
    env = runtime.parse_env_file(
        "# comment\n"
        "#ROS_SECURITY_ENABLE=false\n"
        "A=1\r\n"
        "  INDENTED=yes\n"
        'QUOTED="true"\n'
        "TRAILING=true \n"
        "INLINE=true # not a comment\n"
        "EQUALS=a=b\n"
        "EMPTY=\n"
        "NOVALUE\n"
        "export EXPORTED=1\n"
        "SPACED = 1\n"
        "A=2"
    )
    assert env == {
        "A": "2", "INDENTED": "yes", "QUOTED": '"true"', "TRAILING": "true ", "INLINE": "true # not a comment",
        "EQUALS": "a=b", "EMPTY": "", "export EXPORTED": "1", "SPACED ": " 1",
    }


@pytest.mark.parametrize("tokens, ros_scope, expected", [
    (["ros2", "run", "p", "n", "--ros-args", "--enclave", "/a"], False, ["/a"]),
    (["--enclave", "/a", "--enclave", "/b"], True, ["/a", "/b"]),
    (["node", "-e", "/not-ros"], False, []),  # -e outside ROS arguments is someone else's flag
    (["node", "--ros-args", "-e", "/a", "--", "-e", "/not-ros"], False, ["/a"]),
    (["bash", "-c", "ros2 run p n --ros-args --enclave '/a b'"], False, ["/a b"]),
    (["--enclave"], True, []),
    (["--enclave=/a"], True, []),  # rcl has no = form
])
def test_enclave_arguments(tokens, ros_scope, expected):
    assert runtime.enclave_arguments(tokens, ros_scope) == expected


def make_case(tmp_path: Path) -> Path:
    for name in ("talker", "listener"):
        folder = tmp_path / "keystore" / "enclaves" / "talker_listener" / name
        folder.mkdir(parents=True)
        (folder / "cert.pem").write_text("")
    (tmp_path / "current").symlink_to("keystore")
    (tmp_path / "elsewhere").mkdir()
    return tmp_path


ENCLAVES = {"/talker_listener/talker", "/talker_listener/listener"}
GOOD = {"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "Enforce", "ROS_SECURITY_KEYSTORE": "keystore"}


def env_codes(case: Path, env: dict[str, str], enclave_args: list[str] | None = None, volumes=None, working_dir=None) -> list[str]:
    ctx = runtime.Context(file="runtime.env", label="test", env=env, enclave_args=enclave_args or [], volumes=volumes, working_dir=working_dir)
    return sorted({h.code for h in runtime.context_hits(ctx, case, ENCLAVES)})


@pytest.mark.parametrize("value", [None, "True", "TRUE", "1", "yes", "false", "", "true ", " true", '"true"'])
def test_enable_must_be_exactly_true(tmp_path, value):
    env = {**GOOD, "ROS_SECURITY_STRATEGY": "Permissive", "ROS_SECURITY_KEYSTORE": "/nowhere"}
    if value is None:
        del env["ROS_SECURITY_ENABLE"]
    else:
        env["ROS_SECURITY_ENABLE"] = value
    # a disabled context reports only that
    assert env_codes(make_case(tmp_path), env) == [codes.ENV_DISABLED]


@pytest.mark.parametrize("value", [None, "Permissive", "enforce", "ENFORCE", "", "Enforce "])
def test_strategy_must_be_exactly_enforce(tmp_path, value):
    env = dict(GOOD)
    if value is None:
        del env["ROS_SECURITY_STRATEGY"]
    else:
        env["ROS_SECURITY_STRATEGY"] = value
    assert env_codes(make_case(tmp_path), env) == [codes.ENV_PERMISSIVE]


@pytest.mark.parametrize("keystore, ok", [
    ("keystore", True), ("./keystore", True), ("keystore/", True), ("current", True), ("elsewhere/../keystore", True),
    (None, False), ("", False), ("keystore/enclaves", False), ("elsewhere", False), ("missing", False), ("/opt/keystore", False), ("Keystore", False),
])
def test_keystore_must_resolve_to_the_case_keystore(tmp_path, keystore, ok):
    case = make_case(tmp_path)
    env = dict(GOOD)
    if keystore is None:
        del env["ROS_SECURITY_KEYSTORE"]
    else:
        env["ROS_SECURITY_KEYSTORE"] = keystore
    assert env_codes(case, env) == ([] if ok else [codes.ENV_KEYSTORE_MISMATCH])
    if ok and keystore:  # the absolute path of the same folder is as good
        assert env_codes(case, {**env, "ROS_SECURITY_KEYSTORE": os.path.abspath(case / keystore)}) == []


@pytest.mark.parametrize("override, args, ok", [
    (None, ["/talker_listener/talker", "/talker_listener/listener"], True),
    (None, [], True),  # no enclave named: nothing to check
    ("", ["/talker_listener/talker"], True),  # empty override counts as unset
    ("/talker_listener/talker", ["/does/not/exist"], True),  # a set override wins
    ("/talker_listener/listner", ["/talker_listener/talker"], False),
    (None, ["/talker_listener/talker", "/talker_listener/Talker"], False),
    (None, ["talker_listener/talker"], False),
    (None, ["/talker_listener/talker/"], False),
    (None, ["/talker_listener"], False),  # a folder without cert.pem is not an enclave
    (None, ["/"], False),
])
def test_named_enclave_must_exist(tmp_path, override, args, ok):
    env = dict(GOOD)
    if override is not None:
        env["ROS_SECURITY_ENCLAVE_OVERRIDE"] = override
    assert env_codes(make_case(tmp_path), env, args) == ([] if ok else [codes.ENV_KEYSTORE_MISMATCH])


@pytest.mark.parametrize("keystore, volumes, working_dir, ok", [
    # volumes are (container path, host folder); the host folder is None for a named volume
    ("/ros/keystore", [("/ros/keystore", "./keystore")], None, True),
    ("/ros/keystore", [("/ros/keystore", "keystore")], None, True),  # host side relative to the case folder
    ("/ros/keystore/", [("/ros/keystore/", "./keystore")], None, True),
    ("/ros/keystore", [("/ros/keystore", "./current")], None, True),  # host side is a link to the keystore
    ("/deploy/keystore", [("/deploy", ".")], None, True),  # the parent folder is mounted
    ("/deploy/keystore", [("/deploy", "."), ("/deploy/other", "./elsewhere")], None, True),
    ("keystore", [("/deploy", ".")], "/deploy", True),
    ("/ros/keystore", [("/ros/keystore", "./elsewhere")], None, False),
    ("/ros/sros2_keystore", [("/ros/keystore", "./keystore")], None, False),
    ("/ros/keystore/enclaves", [("/ros/keystore", "./keystore")], None, False),
    ("/deploy/keystore", [("/deploy", "."), ("/deploy/keystore", "./elsewhere")], None, False),  # the deeper mount hides it
    ("/ros/keystore", [("/ros/keystore", None)], None, False),  # a named volume
    ("/ros/keystore", [("/ros/keystore", "/opt/keystore")], None, False),
    ("/ros/keystore", [], None, False),
    ("keystore", [("/ros/keystore", "./keystore")], None, False),  # relative path inside the container
    ("./keystore", [("/ros/keystore", "./keystore")], None, False),  # the host path is not the container path
])
def test_compose_keystore_must_sit_on_a_volume_from_the_case_keystore(tmp_path, keystore, volumes, working_dir, ok):
    env = {**GOOD, "ROS_SECURITY_KEYSTORE": keystore}
    assert env_codes(make_case(tmp_path), env, volumes=volumes, working_dir=working_dir) == ([] if ok else [codes.ENV_KEYSTORE_MISMATCH])


def test_odd_bytes_in_a_keystore_value_never_resolve_and_never_crash(tmp_path):
    case = make_case(tmp_path)
    assert env_codes(case, {**GOOD, "ROS_SECURITY_KEYSTORE": "key\x00store"}) == [codes.ENV_KEYSTORE_MISMATCH]
    assert env_codes(case, {**GOOD, "ROS_SECURITY_KEYSTORE": "\udcff"}) == [codes.ENV_KEYSTORE_MISMATCH]


def test_compose_contexts_one_per_service():
    contexts = runtime.compose_contexts("""\
services:
  talker:
    command: ros2 run demo talker --ros-args --enclave /talker_listener/talker
    working_dir: /ws
    environment:
      ROS_SECURITY_ENABLE: "true"
      ROS_SECURITY_STRATEGY: Enforce
      FROM_HOST:
      ALSO_FROM_HOST: null
      QUOTED_NULL: "null"
    volumes:
      - ./keystore:/ros/keystore:ro
      - /var/run/docker.sock
      - type: volume
        source: data
        target: /data
  listener:
    command: [ros2, run, demo, listener, --ros-args, -e, /talker_listener/listener]
    environment:
      - ROS_SECURITY_ENABLE=True
      - ROS_SECURITY_STRATEGY="Enforce"
      - FROM_HOST
  bare:
""", "docker-compose.yml")
    talker, listener, bare = contexts
    assert (talker.label, listener.label, bare.label) == ("service talker", "service listener", "service bare")
    assert talker.env == {"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "Enforce", "QUOTED_NULL": "null"}
    assert talker.enclave_args == ["/talker_listener/talker"] and talker.working_dir == "/ws"
    assert talker.volumes == [("/ros/keystore", "./keystore"), ("/data", None)]
    assert listener.env == {"ROS_SECURITY_ENABLE": "True", "ROS_SECURITY_STRATEGY": '"Enforce"'}
    assert listener.enclave_args == ["/talker_listener/listener"]
    assert bare.env == {} and bare.enclave_args == [] and bare.volumes == []


def test_bare_volume_name_is_a_named_volume_only_when_the_file_declares_it():
    service = "services:\n  s:\n    volumes:\n      - keystore:/ros/keystore:ro\n      - data:/data\n"
    (ctx,) = runtime.compose_contexts(service, "c.yml")
    assert ctx.volumes == [("/ros/keystore", "keystore"), ("/data", "data")]  # host side relative to the case folder
    (ctx,) = runtime.compose_contexts(service + "volumes:\n  keystore:\n  data: {}\n", "c.yml")
    assert ctx.volumes == [("/ros/keystore", None), ("/data", None)]


def test_unquoted_compose_scalars_are_taken_as_written():
    (ctx,) = runtime.compose_contexts("services:\n  s:\n    environment:\n      A: true\n      B: True\n      C: 'true'\n      D: 1\n", "c.yml")
    assert ctx.env == {"A": "true", "B": "True", "C": "true", "D": "1"}


def test_launch_file_is_one_context():
    (ctx,) = runtime.launch_contexts(b"""<launch>
  <!-- <set_env name="ROS_SECURITY_ENABLE" value="false"/> -->
  <arg name="ROS_SECURITY_STRATEGY" default="Permissive"/>
  <set_env name="ROS_SECURITY_ENABLE" value="false"/>
  <set_env name="ROS_SECURITY_ENABLE" value="true"/>
  <set_env name="GONE" value="x"/>
  <unset_env name="GONE"/>
  <group>
    <set_env name="ROS_SECURITY_KEYSTORE" value="keystore"/>
    <node pkg="p" exec="a" ros_args="--enclave /a --log-level debug"/>
  </group>
  <node pkg="p" exec="b" ros_args="-e /b" args="--flag -e /not-ros --enclave /only-ros_args-counts"/>
  <!-- <node pkg="p" exec="d" ros_args="--enclave /d"/> (the "--" makes this comment loose XML; it is still only a comment) -->
</launch>""", "launch/x.launch.xml")
    assert ctx.env == {"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_KEYSTORE": "keystore"}
    assert ctx.enclave_args == ["/a", "/b"]
    assert ctx.volumes is None and ctx.file == "launch/x.launch.xml"


def test_launch_reading_follows_the_spec_only_set_env_counts():
    """<set_env> sets a variable for every node in the file; a node's own <env> is not modelled."""
    (ctx,) = runtime.launch_contexts(b"""<launch>
  <node pkg="p" exec="a" ros_args="--enclave /a"><env name="ROS_SECURITY_ENABLE" value="false"/></node>
  <set_env name="ROS_SECURITY_ENABLE" value="true"/>
</launch>""", "launch/x.launch.xml")
    assert ctx.env == {"ROS_SECURITY_ENABLE": "true"} and ctx.enclave_args == ["/a"]


def test_find_contexts_reads_known_runtime_files_and_names_the_rest(tmp_path):
    case = make_case(tmp_path)
    (case / "runtime.env").write_text("ROS_SECURITY_ENABLE=true\n")
    (case / "other.env").write_text("ROS_SECURITY_ENABLE=false\n")
    (case / "docker-compose.yml").write_text("services:\n  a: {}\n  b: {}\n")
    (case / "docker-compose.override.yml").write_text("services:\n  z: {}\n")
    (case / "launch").mkdir()
    (case / "launch" / "b.launch.xml").write_text("<launch/>")
    (case / "launch" / "a.launch.xml").write_text("<launch/>")
    (case / "launch" / "c.launch.py").write_text("")
    (case / "launch" / "nested").mkdir()
    (case / "launch" / "nested" / "d.launch.xml").write_text("<launch/>")
    (case / "archive").mkdir()
    (case / "archive" / "runtime.env").write_text("ROS_SECURITY_ENABLE=false\n")
    contexts, warnings = runtime.find_contexts(case)
    # files that mention the security variables but are not read are named, never passed over in silence
    assert warnings == [
        "other.env: mentions ROS_SECURITY_ but cra-robot does not read this kind of file; check it by hand",
        "archive/runtime.env: mentions ROS_SECURITY_ but cra-robot does not read this kind of file; check it by hand",
    ]
    # an empty .launch.py sets no security variable, so it is not a context
    assert [(c.file, c.label) for c in contexts] == [
        ("runtime.env", "env file"), ("docker-compose.yml", "service a"), ("docker-compose.yml", "service b"),
        ("launch/a.launch.xml", "launch file"), ("launch/b.launch.xml", "launch file"),
    ]


def test_unreadable_runtime_files_are_warned_about_not_guessed(tmp_path):
    case = make_case(tmp_path)
    (case / "docker-compose.yml").write_text("services:\n\ta: {}\n")
    (case / "launch").mkdir()
    (case / "launch" / "x.launch.xml").write_text("<launch>")
    contexts, warnings = runtime.find_contexts(case)
    assert contexts == [] and len(warnings) == 2
    assert warnings[0].startswith("docker-compose.yml: not read") and warnings[1].startswith("launch/x.launch.xml: not read")


def test_miniyaml_is_only_a_subset():
    assert miniyaml.__all__ == ["Plain", "YAMLError", "load"]


# -- runtime files beyond the benchmark taxonomy -----------------------------------------
def test_dockerfile_final_stage_env_copy_and_cmd(tmp_path):
    img = runtime.dockerfile_image(
        "ARG BASE=ros:jazzy\nFROM ${BASE} AS build\nENV ROS_SECURITY_ENABLE=false A=1\n"
        "FROM build AS run\nWORKDIR /ws\nENV ROS_SECURITY_STRATEGY Enforce now\nENV K=${A}/x B=${MISSING} C=${MISSING:-d}\n"
        "COPY --from=build /opt /opt\nCOPY ./keystore sec/\nADD https://example.invalid/x.tar /x\n"
        'ENTRYPOINT ["ros2"]\nCMD run demo talker --ros-args \\\n  --enclave /a/b\n')
    assert img.env == {"ROS_SECURITY_ENABLE": "false", "A": "1", "ROS_SECURITY_STRATEGY": "Enforce now",
                       "K": "1/x", "B": "${MISSING}", "C": "d"}
    assert img.copies == [("/opt", None), ("/ws/sec", "./keystore"), ("/x", None)]
    assert img.workdir == "/ws"
    assert runtime.enclave_arguments(img.entrypoint + img.cmd, False) == ["/a/b"]


def test_a_dockerfile_that_sets_no_security_variable_is_not_a_context(tmp_path):
    case = make_case(tmp_path)
    (case / "Dockerfile").write_text("FROM ros:jazzy-ros-base\nENV ROS_DOMAIN_ID=3\n")
    assert runtime.find_contexts(case) == ([], [])


def test_compose_yaml_is_read_like_docker_compose_yml(tmp_path):
    case = make_case(tmp_path)
    (case / "compose.yaml").write_text("services:\n  a:\n    environment:\n      ROS_SECURITY_ENABLE: 'false'\n")
    contexts, warnings = runtime.find_contexts(case)
    assert warnings == [] and [(c.file, c.label, c.env) for c in contexts] == [("compose.yaml", "service a", {"ROS_SECURITY_ENABLE": "false"})]


def test_compose_built_from_a_folder_elsewhere_is_named(tmp_path):
    case = make_case(tmp_path)
    (case / "docker-compose.yml").write_text("services:\n  a:\n    build: ./docker\n")
    _, warnings = runtime.find_contexts(case)
    assert warnings == ["docker-compose.yml: service a is built from docker/Dockerfile, which is not in this folder; its image defaults are not known"]


def test_launch_py_is_parsed_never_run(tmp_path):
    case = make_case(tmp_path)
    (case / "launch").mkdir()
    marker = tmp_path / "ran"
    (case / "launch" / "x.launch.py").write_text(
        f"open({str(marker)!r}, 'w').write('ran')\nimport os\n"
        "from launch.actions import SetEnvironmentVariable as S\n"
        "os.environ['ROS_SECURITY_ENABLE'] = 'true'\n"
        "SetEnvironmentVariable('ROS_SECURITY_STRATEGY', LaunchConfiguration('strategy'))\n")
    contexts, warnings = runtime.find_contexts(case)
    assert not marker.exists()
    assert warnings == []
    assert contexts[0].env == {"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "<expression LaunchConfiguration('strategy')>"}


def test_broken_launch_py_and_yaml_are_warned_about(tmp_path):
    case = make_case(tmp_path)
    (case / "launch").mkdir()
    (case / "launch" / "a.launch.py").write_text("def broken(:\n")
    (case / "launch" / "b.launch.yaml").write_text("launch:\n\t- set_env: {}\n")
    contexts, warnings = runtime.find_contexts(case)
    assert contexts == []
    assert [w.split(":")[0] for w in warnings] == ["launch/a.launch.py", "launch/b.launch.yaml"]
    assert all(": not read, " in w for w in warnings)


def test_unknown_formats_that_mention_security_are_named(tmp_path):
    case = make_case(tmp_path)
    (case / "deploy").mkdir()
    (case / "deploy" / "robot.service").write_text("[Service]\nEnvironment=ROS_SECURITY_ENABLE=false\n")
    (case / "keystore" / "notes.txt").write_text("ROS_SECURITY_ENABLE lives elsewhere\n")  # inside keystore/: not configuration
    (case / "launch").mkdir()
    (case / "launch" / "robot.launch").write_text('<launch><env name="ROS_SECURITY_ENABLE" value="false"/></launch>')
    _, warnings = runtime.find_contexts(case)
    assert warnings == [
        "deploy/robot.service: mentions ROS_SECURITY_ but cra-robot does not read this kind of file; check it by hand",
        "launch/robot.launch: mentions ROS_SECURITY_ but cra-robot does not read this kind of file; check it by hand",
    ]
