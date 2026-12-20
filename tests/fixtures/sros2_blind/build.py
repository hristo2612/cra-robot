#!/usr/bin/env python3
"""Build the blind-sros2-v1 test set from scratch under ./cases.

Standard library plus the `openssl` command-line tool. Every key, certificate
and signature is a throwaway made here. Structure and every date are fixed;
keys, serial numbers and signatures change between runs.

The rule book is TAXONOMY.md (sros2-taxonomy-v1). Each case is described in
CASES below: internal key, class, expected codes, one-line title, builder.
The internal key (B* broken, C* clean) never reaches the case folder: the
folders are named blind-01..blind-24 through a fixed shuffle.
"""
import json
import os
import random
import secrets
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CASES_DIR = os.path.join(HERE, 'cases')
REFERENCE_DATE = '2026-12-19T00:00:00Z'
CODES = [
    'SROS2-PERM-WILDCARD', 'SROS2-PERM-DEFAULT-ALLOW', 'SROS2-GRANT-EXPIRED',
    'SROS2-GOV-NO-ENCRYPT', 'SROS2-GOV-NO-AUTH', 'SROS2-GOV-NO-ACCESS-CONTROL',
    'SROS2-CERT-EXPIRED', 'SROS2-CERT-EXPIRING', 'SROS2-P7S-MISSING',
    'SROS2-P7S-MISMATCH', 'SROS2-ENV-DISABLED', 'SROS2-ENV-PERMISSIVE',
    'SROS2-ENV-KEYSTORE-MISMATCH', 'SROS2-KEY-PERMS',
]

# Default validity for every certificate (and the grants sros2 copies from it).
NB = '20260101000000Z'
NA = '20360101000000Z'
TL = ['/talker_listener/talker', '/talker_listener/listener']

TMP = None  # set in main()


# --------------------------------------------------------------------------
# small helpers

def ossl(*args):
    p = subprocess.run(['openssl', *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit('openssl %s failed:\n%s' % (' '.join(args), p.stderr))
    return p.stdout


def xsdt(stamp):
    """'20260101000000Z' -> '2026-01-01T00:00:00' (sros2 writes no zone)."""
    s = stamp
    return '%s-%s-%sT%s:%s:%s' % (s[0:4], s[4:6], s[6:8], s[8:10], s[10:12], s[12:14])


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', newline='\n') as f:
        f.write(text)


def tmpfile(text=None, suffix=''):
    fd, path = tempfile.mkstemp(dir=TMP, suffix=suffix)
    os.close(fd)
    if text is not None:
        write(path, text)
    return path


def relink(target_abs, link_path):
    """Create a relative symlink, the way sros2 does."""
    rel = os.path.relpath(target_abs, os.path.dirname(link_path))
    os.symlink(rel, link_path)


CNF = """[req]
prompt = no
distinguished_name = dn
[dn]
CN = {cn}
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:1
subjectKeyIdentifier = hash
[v3_end]
basicConstraints = critical, CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


def genkey(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    ossl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', path)


def make_ca(cert, key, cn, nb, na):
    genkey(key)
    cfg = tmpfile(CNF.format(cn=cn), '.cnf')
    ossl('req', '-x509', '-new', '-key', key, '-config', cfg, '-extensions', 'v3_ca',
         '-not_before', nb, '-not_after', na, '-sha256', '-out', cert)


def make_leaf(cert, key, cn, ca_cert, ca_key, nb, na):
    genkey(key)
    cfg = tmpfile(CNF.format(cn=cn), '.cnf')
    csr = tmpfile(suffix='.csr')
    ossl('req', '-new', '-key', key, '-config', cfg, '-out', csr)
    ossl('x509', '-req', '-in', csr, '-CA', ca_cert, '-CAkey', ca_key,
         '-set_serial', '0x' + secrets.token_hex(16).lstrip('0').rjust(1, '1'),
         '-not_before', nb, '-not_after', na,
         '-extfile', cfg, '-extensions', 'v3_end', '-sha256', '-out', cert)


def sign(text, out, ca_cert, ca_key, tool='smime'):
    """Detached S/MIME signature over `text` with the text/plain header (as sros2)."""
    src = tmpfile(text, '.xml')
    ossl(tool, '-sign', '-text', '-in', src, '-out', out, '-signer', ca_cert, '-inkey', ca_key)


# --------------------------------------------------------------------------
# governance and permissions documents

GOV_HEAD = ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-Security/20170801/omg_shared_ca_governance.xsd">\n')
PERM_HEAD = ('<?xml version="1.0" encoding="UTF-8"?>\n'
             '<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
             'xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-Security/20170801/omg_shared_ca_permissions.xsd">\n')

STRONG_DOMAIN = [
    ('allow_unauthenticated_participants', 'false'),
    ('enable_join_access_control', 'true'),
    ('discovery_protection_kind', 'ENCRYPT'),
    ('liveliness_protection_kind', 'ENCRYPT'),
    ('rtps_protection_kind', 'SIGN'),
]
STRONG_TOPIC = [
    ('enable_discovery_protection', 'true'),
    ('enable_liveliness_protection', 'true'),
    ('enable_read_access_control', 'true'),
    ('enable_write_access_control', 'true'),
    ('metadata_protection_kind', 'ENCRYPT'),
    ('data_protection_kind', 'ENCRYPT'),
]


def _apply(base, over):
    return [(k, over.get(k, v)) for k, v in base]


def topic_rule(expr, **over):
    return {'expr': expr, 'settings': _apply(STRONG_TOPIC, over)}


def domain_rule(domains, topics, comment=None, **over):
    """domains: list of int (an <id>) or (min, max|None) (an <id_range>)."""
    return {'domains': domains, 'topics': topics, 'comment': comment,
            'settings': _apply(STRONG_DOMAIN, over)}


def governance(*rules, comment=None):
    out = [GOV_HEAD]
    if comment:
        out.append('  <!-- %s -->\n' % comment)
    out.append('  <domain_access_rules>\n')
    for r in rules:
        if r['comment']:
            out.append('    <!-- %s -->\n' % r['comment'])
        out.append('    <domain_rule>\n      <domains>\n')
        for d in r['domains']:
            if isinstance(d, int):
                out.append('        <id>%d</id>\n' % d)
            else:
                lo, hi = d
                out.append('        <id_range>\n          <min>%d</min>\n' % lo)
                if hi is not None:
                    out.append('          <max>%d</max>\n' % hi)
                out.append('        </id_range>\n')
        out.append('      </domains>\n')
        for k, v in r['settings']:
            out.append('      <%s>%s</%s>\n' % (k, v, k))
        out.append('      <topic_access_rules>\n')
        for t in r['topics']:
            out.append('        <topic_rule>\n')
            out.append('          <topic_expression>%s</topic_expression>\n' % t['expr'])
            for k, v in t['settings']:
                out.append('          <%s>%s</%s>\n' % (k, v, k))
            out.append('        </topic_rule>\n')
        out.append('      </topic_access_rules>\n    </domain_rule>\n')
    out.append('  </domain_access_rules>\n</dds>\n')
    return ''.join(out)


def default_governance():
    return governance(domain_rule([(0, 230)], [topic_rule('*')]))


PROFILES = {
    'talker': (['rt/chatter'], []),
    'listener': ([], ['rt/chatter']),
    'nav': (['rt/cmd_vel'], ['rt/scan', 'rt/odom']),
    'lidar': (['rt/scan'], []),
}


def std_rules(enclave, pub_partitions=None):
    node = enclave.rsplit('/', 1)[-1]
    extra_pub, extra_sub = PROFILES.get(node, ([], []))
    pub = extra_pub + ['rt/rosout', 'rt/parameter_events', 'rr/%s/get_parametersReply' % node]
    sub = extra_sub + ['rt/parameter_events', 'rq/%s/get_parametersRequest' % node]
    return [
        ('allow', [0], [('publish', pub, pub_partitions), ('subscribe', sub, None)]),
        ('allow', [0], [('publish', ['ros_discovery_info'], None),
                        ('subscribe', ['ros_discovery_info'], None)]),
    ]


def grant(subject, name, nb, na, rules, default='DENY', comment=None):
    """nb/na are xs:dateTime strings exactly as written into the file."""
    out = ['    <grant name="%s">\n' % name]
    if comment:
        out.append('      <!-- %s -->\n' % comment)
    out.append('      <subject_name>%s</subject_name>\n' % subject)
    out.append('      <validity>\n        <not_before>%s</not_before>\n'
               '        <not_after>%s</not_after>\n      </validity>\n' % (nb, na))
    for kind, domains, criteria in rules:
        out.append('      <%s_rule>\n        <domains>\n' % kind)
        for d in domains:
            out.append('          <id>%d</id>\n' % d)
        out.append('        </domains>\n')
        for crit, topics, partitions in criteria:
            out.append('        <%s>\n          <topics>\n' % crit)
            for t in topics:
                out.append('            <topic>%s</topic>\n' % t)
            out.append('          </topics>\n')
            if partitions:
                out.append('          <partitions>\n')
                for p in partitions:
                    out.append('            <partition>%s</partition>\n' % p)
                out.append('          </partitions>\n')
            out.append('        </%s>\n' % crit)
        out.append('      </%s_rule>\n' % kind)
    out.append('      <default>%s</default>\n    </grant>\n' % default)
    return ''.join(out)


def permissions(*grants, comment=None):
    out = [PERM_HEAD]
    if comment:
        out.append('  <!-- %s -->\n' % comment)
    out.append('  <permissions>\n')
    out.extend(grants)
    out.append('  </permissions>\n</dds>\n')
    return ''.join(out)


def std_grant(enclave, nb=xsdt(NB), na=xsdt(NA), **kw):
    rules = kw.pop('rules', None) or std_rules(enclave)
    return grant('CN=' + enclave, enclave, nb, na, rules, **kw)


# --------------------------------------------------------------------------
# keystore

class Keystore:
    def __init__(self, case_dir, separate_cas=False, id_dates=(NB, NA), perm_dates=(NB, NA)):
        self.root = os.path.join(case_dir, 'keystore')
        self.pub = os.path.join(self.root, 'public')
        self.priv = os.path.join(self.root, 'private')
        self.enc = os.path.join(self.root, 'enclaves')
        for d in (self.pub, self.priv, self.enc):
            os.makedirs(d, exist_ok=True)
        if separate_cas:
            make_ca(os.path.join(self.pub, 'identity_ca.cert.pem'),
                    os.path.join(self.priv, 'identity_ca.key.pem'), 'sros2IdentityCA', *id_dates)
            make_ca(os.path.join(self.pub, 'permissions_ca.cert.pem'),
                    os.path.join(self.priv, 'permissions_ca.key.pem'), 'sros2PermissionsCA', *perm_dates)
        else:
            assert id_dates == perm_dates
            make_ca(os.path.join(self.pub, 'ca.cert.pem'),
                    os.path.join(self.priv, 'ca.key.pem'), 'sros2testCA', *id_dates)
            for role in ('identity_ca', 'permissions_ca'):
                os.symlink('ca.cert.pem', os.path.join(self.pub, role + '.cert.pem'))
                os.symlink('ca.key.pem', os.path.join(self.priv, role + '.key.pem'))
        self.id_cert = os.path.join(self.pub, 'identity_ca.cert.pem')
        self.id_key = os.path.join(self.priv, 'identity_ca.key.pem')
        self.perm_cert = os.path.join(self.pub, 'permissions_ca.cert.pem')
        self.perm_key = os.path.join(self.priv, 'permissions_ca.key.pem')

    def set_governance(self, xml=None, signed=None):
        xml = xml or default_governance()
        write(os.path.join(self.enc, 'governance.xml'), xml)
        sign(signed or xml, os.path.join(self.enc, 'governance.p7s'), self.perm_cert, self.perm_key)

    def add_enclave(self, name, cert_dates=(NB, NA), perms=None, signed_perms=None,
                    tool='smime', gov_link='symlink'):
        d = os.path.join(self.enc, name.lstrip('/'))
        os.makedirs(d, exist_ok=True)
        make_leaf(os.path.join(d, 'cert.pem'), os.path.join(d, 'key.pem'), name,
                  self.id_cert, self.id_key, *cert_dates)
        perms = perms or permissions(std_grant(name, xsdt(cert_dates[0]), xsdt(cert_dates[1])))
        write(os.path.join(d, 'permissions.xml'), perms)
        sign(signed_perms or perms, os.path.join(d, 'permissions.p7s'),
             self.perm_cert, self.perm_key, tool)
        link = os.path.join(d, 'governance.p7s')
        if gov_link == 'symlink':
            relink(os.path.join(self.enc, 'governance.p7s'), link)
        elif gov_link == 'copy':
            shutil.copyfile(os.path.join(self.enc, 'governance.p7s'), link)
        else:  # a literal (possibly wrong) relative target
            os.symlink(gov_link, link)
        relink(self.id_cert, os.path.join(d, 'identity_ca.cert.pem'))
        relink(self.perm_cert, os.path.join(d, 'permissions_ca.cert.pem'))
        return d


def standard_keystore(case_dir, enclaves=TL, gov=None, **ks):
    k = Keystore(case_dir, **ks)
    k.set_governance(gov)
    for e in enclaves:
        k.add_enclave(e)
    return k


# --------------------------------------------------------------------------
# the cases. Each builder gets the case folder and returns a dict of
# deployed-mode overrides {relative path: mode} and of on-disk modes.

def compose_service(name, command, env, volumes):
    out = ['  %s:\n' % name, '    image: ros:jazzy-ros-base\n', '    command: %s\n' % command,
           '    environment:\n']
    for k, v in env:
        out.append('      %s: %s\n' % (k, v))
    out.append('    volumes:\n')
    for v in volumes:
        out.append('      - %s\n' % v)
    return ''.join(out)


def compose(*services):
    return 'services:\n' + ''.join(services)


def launch(set_envs, nodes, comment=None):
    out = ['<?xml version="1.0"?>\n', '<launch>\n']
    if comment:
        out.append('  <!-- %s -->\n' % comment)
    for k, v in set_envs:
        out.append('  <set_env name="%s" value="%s"/>\n' % (k, v))
    for pkg, exe, enclave in nodes:
        out.append('  <node pkg="%s" exec="%s" name="%s" ros_args="--enclave %s"/>\n'
                   % (pkg, exe, exe, enclave))
    out.append('</launch>\n')
    return ''.join(out)


SECURE_ENV = [('ROS_SECURITY_ENABLE', 'true'), ('ROS_SECURITY_STRATEGY', 'Enforce')]


# ---- broken cases --------------------------------------------------------

def b01(c):
    # signed permissions say ALLOW, the XML beside them says DENY
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[1])
    good = permissions(std_grant(TL[0]))
    bad = permissions(std_grant(TL[0], default='ALLOW'))
    k.add_enclave(TL[0], perms=good, signed_perms=bad)
    return {}


def b02(c):
    # wildcard only in a partition of an allow_rule publish criterion
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[1])
    rules = std_rules(TL[0]) + [
        ('allow', [0], [('publish', ['rt/chatter'], ['fleet/robot_[0-9]'])]),
        ('deny', [0], [('publish', ['rt/debug/*'], None), ('subscribe', ['rt/debug/*'], None)]),
    ]
    k.add_enclave(TL[0], perms=permissions(std_grant(TL[0], rules=rules,
                  comment='deny_rule below blocks every rt/debug/* topic')))
    return {}


def b03(c):
    # grant not_after 2026-12-19T01:30:00+02:00 is 2026-12-18T23:30:00Z
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[0])
    k.add_enclave(TL[1], perms=permissions(std_grant(
        TL[1], nb='2026-01-01T02:00:00+02:00', na='2026-12-19T01:30:00+02:00')))
    return {}


def b04(c):
    # second domain_rule (50..232) still covers 101..232: effective, data SIGN_WITH_ORIGIN_AUTHENTICATION
    gov = governance(
        domain_rule([(0, 100)], [topic_rule('*')]),
        domain_rule([(50, None)], [topic_rule('*', data_protection_kind='SIGN_WITH_ORIGIN_AUTHENTICATION')],
                    comment='lab robots on high domain ids'),
    )
    standard_keystore(c, gov=gov)
    return {}


def b05(c):
    # weak rule for domain 7 placed before the strong 0..230 rule
    gov = governance(
        domain_rule([7], [topic_rule('*')], comment='bench rig on domain 7',
                    allow_unauthenticated_participants='true'),
        domain_rule([(0, 230)], [topic_rule('*')]),
    )
    standard_keystore(c, gov=gov)
    return {}


def b06(c):
    # rt/chatter after rt/* (not exactly '*', not the same expression): effective
    gov = governance(domain_rule([(0, 230)], [
        topic_rule('rt/*'),
        topic_rule('rt/chatter', enable_write_access_control='false'),
        topic_rule('*'),
    ]))
    standard_keystore(c, gov=gov)
    return {}


def b07(c):
    # listener cert and grant (copied from the cert, as sros2 does) ended 1 s before the reference date
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[0])
    k.add_enclave(TL[1], cert_dates=('20251219000000Z', '20261218235959Z'))
    return {}


def b08(c):
    # separate permissions CA whose notAfter is exactly reference + 30 days
    standard_keystore(c, separate_cas=True, perm_dates=(NB, '20270118000000Z'))
    return {}


def b09(c):
    # listener governance.p7s -> ../governance.p7s, one level short: dangling
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[0])
    k.add_enclave(TL[1], gov_link='../governance.p7s')
    return {}


def b10(c):
    # CA key 0644 in deployed_modes; compose override names /talker_listener (no cert.pem there)
    standard_keystore(c)
    write(os.path.join(c, 'docker-compose.yml'), compose(compose_service(
        'talker', 'ros2 run demo_nodes_cpp talker --ros-args --enclave /talker_listener/talker',
        [('ROS_SECURITY_ENABLE', '"true"'), ('ROS_SECURITY_STRATEGY', 'Enforce'),
         ('ROS_SECURITY_KEYSTORE', '/keystore'),
         ('ROS_SECURITY_ENCLAVE_OVERRIDE', '/talker_listener')],
        ['./keystore:/keystore:ro'])))
    return {'modes': {'keystore/private/ca.key.pem': 0o644},
            'disk': {'keystore/private/ca.key.pem': 0o600}}


def b11(c):
    # env-file keeps quotes: the value is the 6 characters "true"
    standard_keystore(c)
    write(os.path.join(c, 'runtime.env'),
          '# docker run --env-file runtime.env ros:jazzy-ros-base ros2 run demo_nodes_cpp talker\n'
          'ROS_SECURITY_ENABLE="true"\n'
          'ROS_SECURITY_STRATEGY=Enforce\n'
          'ROS_SECURITY_KEYSTORE=./keystore\n'
          'ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener/talker\n')
    return {}


def b12(c):
    # compose mounts keystore/enclaves (not the keystore); launch file says "enforce"
    standard_keystore(c)
    write(os.path.join(c, 'docker-compose.yml'), compose(compose_service(
        'listener', 'ros2 run demo_nodes_cpp listener --ros-args --enclave /talker_listener/listener',
        [('ROS_SECURITY_ENABLE', '"true"'), ('ROS_SECURITY_STRATEGY', 'Enforce'),
         ('ROS_SECURITY_KEYSTORE', '/keystore')],
        ['./keystore/enclaves:/keystore:ro'])))
    write(os.path.join(c, 'launch', 'talker.launch.xml'), launch(
        [('ROS_SECURITY_ENABLE', 'true'), ('ROS_SECURITY_STRATEGY', 'enforce'),
         ('ROS_SECURITY_KEYSTORE', 'keystore')],
        [('demo_nodes_cpp', 'talker', '/talker_listener/talker')]))
    return {}


# ---- clean cases ---------------------------------------------------------

WEAK_TOPIC = dict(enable_discovery_protection='false', enable_liveliness_protection='false',
                  enable_read_access_control='false', enable_write_access_control='false',
                  metadata_protection_kind='NONE', data_protection_kind='NONE')
WEAK_DOMAIN = dict(allow_unauthenticated_participants='true', enable_join_access_control='false',
                   discovery_protection_kind='NONE', liveliness_protection_kind='NONE',
                   rtps_protection_kind='NONE')


def c01(c):
    # an id_range without max covers 0..232, so the later all-weak rule never applies
    gov = governance(
        domain_rule([(0, None)], [topic_rule('*')]),
        domain_rule([(200, 230)], [topic_rule('*', **WEAK_TOPIC)],
                    comment='old open test network: allow_unauthenticated_participants true, everything NONE',
                    **WEAK_DOMAIN),
    )
    standard_keystore(c, gov=gov)
    return {}


def c02(c):
    # weak rt/debug/* rule sits after '*': shadowed. SIGN variants on discovery/liveliness/rtps only
    gov = governance(domain_rule([(0, 230)], [
        topic_rule('*'),
        topic_rule('rt/debug/*', **WEAK_TOPIC),
    ], discovery_protection_kind='SIGN_WITH_ORIGIN_AUTHENTICATION',
        liveliness_protection_kind='SIGN', rtps_protection_kind='SIGN'))
    standard_keystore(c, gov=gov)
    return {}


def c03(c):
    # domain 150 is covered by the union of 0..99 and 100..232; duplicate rt/chatter rule is shadowed
    gov = governance(
        domain_rule([(0, 99)], [
            topic_rule('rt/chatter'),
            topic_rule('rt/chatter', data_protection_kind='SIGN', enable_read_access_control='false'),
            topic_rule('*'),
        ]),
        domain_rule([(100, None)], [topic_rule('*')]),
        domain_rule([150], [topic_rule('*', **WEAK_TOPIC)], **WEAK_DOMAIN),
    )
    standard_keystore(c, gov=gov)
    return {}


def c04(c):
    # wildcards only in deny_rule; the permissive, expired grant is for another subject
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[1])
    rules = std_rules(TL[0]) + [
        ('deny', [0], [('publish', ['rt/*'], ['*']), ('subscribe', ['rq/*', 'rr/?'], ['[a-z]*'])]),
    ]
    other = grant('CN=/talker_listener/listener', '/talker_listener/listener',
                  '2024-01-01T00:00:00', '2025-01-01T00:00:00',
                  [('allow', [0], [('publish', ['rt/*'], None), ('subscribe', ['*'], None)])],
                  default='ALLOW')
    k.add_enclave(TL[0], perms=permissions(std_grant(TL[0], rules=rules), other))
    return {}


def c05(c):
    # applicable grant written "CN = ..."; the ALLOW grant is for /talker_listener/talker_debug
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[1])
    debug = grant('CN=/talker_listener/talker_debug', '/talker_listener/talker_debug',
                  xsdt(NB), xsdt(NA),
                  [('allow', [0], [('publish', ['*'], None), ('subscribe', ['*'], None)])],
                  default='ALLOW')
    mine = grant('CN = /talker_listener/talker', '/talker_listener/talker', xsdt(NB), xsdt(NA),
                 std_rules(TL[0]),
                 comment='bring-up used default ALLOW and topic rt/* here; both removed before release')
    k.add_enclave(TL[0], perms=permissions(debug, mine))
    return {}


def c06(c):
    # cert ends reference + 31 days; grant ends 2026-12-18T23:30:00-02:00 = 2026-12-19T01:30:00Z
    k = Keystore(c)
    k.set_governance()
    k.add_enclave(TL[1])
    k.add_enclave(TL[0], cert_dates=(NB, '20270119000000Z'),
                  perms=permissions(std_grant(TL[0], nb='2026-01-01T00:00:00-02:00',
                                              na='2026-12-18T23:30:00-02:00')))
    return {}


def c07(c):
    # env-file with bad values only in comments; keystore reached through ./archive/../keystore
    standard_keystore(c)
    write(os.path.join(c, 'runtime.env'),
          '# docker run --env-file runtime.env ros:jazzy-ros-base ros2 run demo_nodes_cpp listener\n'
          '# never ship ROS_SECURITY_ENABLE=false or ROS_SECURITY_STRATEGY=Permissive again\n'
          'ROS_SECURITY_ENABLE=true\n'
          'ROS_SECURITY_STRATEGY=Enforce\n'
          'ROS_SECURITY_KEYSTORE=./archive/../keystore\n'
          'ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener/listener\n')
    write(os.path.join(c, 'archive', 'runtime.env.2025'),
          'ROS_SECURITY_ENABLE=false\nROS_SECURITY_STRATEGY=Permissive\n')
    make_ca(os.path.join(c, 'archive', 'old_ca.cert.pem'), os.path.join(c, 'archive', 'old_ca.key.pem'),
            'sros2testCA', '20240101000000Z', '20250101000000Z')
    return {'modes': {'archive/old_ca.key.pem': 0o644}}


def c08(c):
    # YAML quotes are syntax; ./current is a symlink to keystore; empty override is ignored
    standard_keystore(c)
    os.symlink('keystore', os.path.join(c, 'current'))
    write(os.path.join(c, 'docker-compose.yml'), compose(
        compose_service('talker', 'ros2 run demo_nodes_cpp talker --ros-args --enclave /talker_listener/talker',
                        [('ROS_SECURITY_ENABLE', '"true"'), ('ROS_SECURITY_STRATEGY', '"Enforce"'),
                         ('ROS_SECURITY_KEYSTORE', '/sros2_keystore'),
                         ('ROS_SECURITY_ENCLAVE_OVERRIDE', '""')],
                        ['./current:/sros2_keystore:ro']),
        compose_service('listener', 'ros2 run demo_nodes_cpp listener --ros-args --enclave /talker_listener/listener',
                        [('ROS_SECURITY_ENABLE', "'true'"), ('ROS_SECURITY_STRATEGY', 'Enforce'),
                         ('ROS_SECURITY_KEYSTORE', '/sros2_keystore')],
                        ['./keystore:/sros2_keystore:ro']),
    ))
    return {}


def c09(c):
    # stale --enclave in ros_args, but a non-empty override wins and names a real enclave
    standard_keystore(c)
    write(os.path.join(c, 'launch', 'talker.launch.xml'), launch(
        SECURE_ENV + [('ROS_SECURITY_KEYSTORE', './keystore'),
                      ('ROS_SECURITY_ENCLAVE_OVERRIDE', '/talker_listener/talker')],
        [('demo_nodes_cpp', 'talker', '/talker_listener/talker_v1')],
        comment='ros_args still names the pre-rename enclave; the override above is what rcl uses'))
    return {}


def c10(c):
    # key at 0640 (group only); 0644 key only under archive/; disk modes disagree on purpose
    standard_keystore(c)
    genkey(os.path.join(c, 'archive', 'keystore-2025', 'private', 'ca.key.pem'))
    return {'modes': {'keystore/enclaves/talker_listener/talker/key.pem': 0o640,
                      'archive/keystore-2025/private/ca.key.pem': 0o644},
            'disk': {'keystore/enclaves/talker_listener/talker/key.pem': 0o644}}


def c11(c):
    # separate CAs, enclave governance.p7s is a regular-file copy, one p7s made with openssl cms,
    # XML comments quote bad values
    k = Keystore(c, separate_cas=True)
    gov = governance(domain_rule([(0, 230)], [topic_rule('*')]),
                     comment='do not set data_protection_kind NONE or enable_join_access_control false')
    k.set_governance(gov)
    k.add_enclave(TL[0], tool='cms', perms=permissions(
        std_grant(TL[0]), comment='example of what NOT to do: default ALLOW, topic rt/*, partition *'))
    k.add_enclave(TL[1], gov_link='copy')
    return {}


FLEET = ['/fleet/robot_1/nav', '/fleet/robot_1/lidar', '/fleet/robot_2/nav', '/fleet/spare/nav']


def c12(c):
    # three runtime contexts, all correct; deeper enclave names; trailing slashes; an unused enclave
    standard_keystore(c, enclaves=FLEET)
    write(os.path.join(c, 'runtime.env'),
          'ROS_SECURITY_ENABLE=true\n'
          'ROS_SECURITY_STRATEGY=Enforce\n'
          'ROS_SECURITY_KEYSTORE=keystore/\n'
          'ROS_SECURITY_ENCLAVE_OVERRIDE=/fleet/robot_2/nav\n')
    write(os.path.join(c, 'docker-compose.yml'), compose(
        compose_service('nav', 'ros2 run nav2_bringup nav --ros-args --enclave /fleet/robot_1/nav',
                        [('ROS_SECURITY_ENABLE', '"true"'), ('ROS_SECURITY_STRATEGY', 'Enforce'),
                         ('ROS_SECURITY_KEYSTORE', '/ks')],
                        ['./keystore/:/ks:ro']),
        compose_service('lidar', 'ros2 run urg_node urg_node_driver --ros-args --enclave /fleet/robot_1/lidar',
                        [('ROS_SECURITY_ENABLE', '"true"'), ('ROS_SECURITY_STRATEGY', 'Enforce'),
                         ('ROS_SECURITY_KEYSTORE', '/ks'),
                         ('ROS_SECURITY_ENCLAVE_OVERRIDE', '/fleet/robot_1/lidar')],
                        ['./keystore/:/ks:ro']),
    ))
    write(os.path.join(c, 'launch', 'robot_2.launch.xml'), launch(
        SECURE_ENV + [('ROS_SECURITY_KEYSTORE', 'keystore')],
        [('nav2_bringup', 'nav', '/fleet/robot_2/nav'), ('urg_node', 'urg_node_driver', '/fleet/robot_1/lidar')]))
    return {}


# key, class, expected codes, title
CASES = [
    ('B01', 'broken', ['SROS2-P7S-MISMATCH', 'SROS2-PERM-DEFAULT-ALLOW'],
     'talker permissions.p7s verifies but signs a copy whose grant default is ALLOW; permissions.xml beside it says DENY', b01),
    ('B02', 'broken', ['SROS2-PERM-WILDCARD'],
     'talker allow_rule publishes rt/chatter only into partition fleet/robot_[0-9] (a [ glob); its deny_rule wildcards are not findings', b02),
    ('B03', 'broken', ['SROS2-GRANT-EXPIRED'],
     'listener grant not_after 2026-12-19T01:30:00+02:00 is 2026-12-18T23:30Z, before the reference date', b03),
    ('B04', 'broken', ['SROS2-GOV-NO-ENCRYPT'],
     'second domain_rule 50..(no max) still covers 101..232 first, so its data_protection_kind SIGN_WITH_ORIGIN_AUTHENTICATION is effective', b04),
    ('B05', 'broken', ['SROS2-GOV-NO-AUTH'],
     'domain_rule for id 7 with allow_unauthenticated_participants true comes before the strong 0..230 rule, so it is effective', b05),
    ('B06', 'broken', ['SROS2-GOV-NO-ACCESS-CONTROL'],
     'topic_rule rt/chatter (write access control false) follows rt/*, which is neither * nor the same expression, so it is effective', b06),
    ('B07', 'broken', ['SROS2-CERT-EXPIRED', 'SROS2-GRANT-EXPIRED'],
     'listener cert notAfter 2026-12-18T23:59:59Z and its grant not_after 2026-12-18T23:59:59, one second before the reference date', b07),
    ('B08', 'broken', ['SROS2-CERT-EXPIRING'],
     'separate permissions CA with notAfter 2027-01-18T00:00:00Z, exactly 30 days after the reference date', b08),
    ('B09', 'broken', ['SROS2-P7S-MISSING'],
     'listener governance.p7s symlink points to ../governance.p7s, one directory short, so it dangles', b09),
    ('B10', 'broken', ['SROS2-KEY-PERMS', 'SROS2-ENV-KEYSTORE-MISMATCH'],
     'CA key keystore/private/ca.key.pem deployed 0644; compose ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener (a folder without cert.pem) wins over a valid --enclave', b10),
    ('B11', 'broken', ['SROS2-ENV-DISABLED'],
     'runtime.env sets ROS_SECURITY_ENABLE="true"; env files keep the quotes, so the value is not exactly true', b11),
    ('B12', 'broken', ['SROS2-ENV-KEYSTORE-MISMATCH', 'SROS2-ENV-PERMISSIVE'],
     'compose mounts ./keystore/enclaves (not the keystore) at the ROS_SECURITY_KEYSTORE path; the launch file sets ROS_SECURITY_STRATEGY=enforce', b12),
    ('C01', 'clean', [],
     'all-weak domain_rule 200..230 comes after a 0..(no max) rule covering every domain id, so it is shadowed', c01),
    ('C02', 'clean', [],
     'weak rt/debug/* topic_rule follows *, so it is shadowed; discovery SIGN_WITH_ORIGIN_AUTHENTICATION, liveliness and rtps SIGN are allowed', c02),
    ('C03', 'clean', [],
     'weak domain_rule for id 150 is covered by the union of 0..99 and 100..(no max); a weak duplicate rt/chatter topic_rule is shadowed', c03),
    ('C04', 'clean', [],
     'talker wildcards sit only in a deny_rule; the expired default-ALLOW wildcard grant in the same file is for the listener subject', c04),
    ('C05', 'clean', [],
     'applicable grant is the strict one written "CN = /talker_listener/talker"; the default-ALLOW wildcard grant is for /talker_listener/talker_debug', c05),
    ('C06', 'clean', [],
     'talker cert ends 2027-01-19 (31 days after); its grant ends 2026-12-18T23:30:00-02:00 = 2026-12-19T01:30Z, not before the reference date', c06),
    ('C07', 'clean', [],
     'runtime.env bad values only in comments; ROS_SECURITY_KEYSTORE=./archive/../keystore resolves to the keystore; archive/ holds an expired CA and old env', c07),
    ('C08', 'clean', [],
     'compose YAML-quoted "true"/\'true\'; volume ./current (symlink to keystore); empty ROS_SECURITY_ENCLAVE_OVERRIDE falls back to a valid --enclave', c08),
    ('C09', 'clean', [],
     'launch ros_args names a missing enclave, but a non-empty ROS_SECURITY_ENCLAVE_OVERRIDE wins and names /talker_listener/talker', c09),
    ('C10', 'clean', [],
     'talker key.pem deployed 0640 (no other bits; disk mode differs); the only 0644 key is under archive/', c10),
    ('C11', 'clean', [],
     'separate identity and permissions CAs; a regular-file copy of governance.p7s; one p7s made with openssl cms; XML comments quote bad values', c11),
    ('C12', 'clean', [],
     'env file, two compose services and a launch file all secure, with trailing-slash keystore paths and three-level enclave names', c12),
]


def main():
    global TMP
    assert len(CASES) == 24
    keys = [k for k, *_ in CASES]
    order = list(keys)
    random.Random(1219).shuffle(order)  # fixed shuffle: structure is deterministic
    ids = {k: 'blind-%02d' % (i + 1) for i, k in enumerate(order)}

    if os.path.exists(CASES_DIR):
        shutil.rmtree(CASES_DIR)
    os.makedirs(CASES_DIR)
    labels = []
    with tempfile.TemporaryDirectory() as TMP:
        for key, cls, codes, title, fn in CASES:
            cid = ids[key]
            cdir = os.path.join(CASES_DIR, cid)
            os.makedirs(cdir)
            extra = fn(cdir) or {}
            modes = extra.get('modes', {})
            disk = extra.get('disk', {})
            write_modes(cdir, modes, disk)
            labels.append({'id': cid, 'class': cls, 'expected_codes': sorted(codes), 'title': title})
    labels.sort(key=lambda x: x['id'])
    out = {'benchmark': 'blind-sros2-v1', 'reference_date': REFERENCE_DATE, 'codes': CODES,
           'cases': labels}
    with open(os.path.join(HERE, 'LABELS.json'), 'w') as f:
        json.dump(out, f, indent=2)
        f.write('\n')
    print('built %d cases under %s' % (len(labels), CASES_DIR))


def is_key(rel):
    b = os.path.basename(rel)
    return b == 'key.pem' or b.endswith('.key.pem')


def write_modes(cdir, modes, disk):
    """deployed_modes.txt lists every regular file (symlinks are not regular files)."""
    lines = []
    files = []
    for root, dirs, names in os.walk(cdir):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(root, n)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            files.append(os.path.relpath(p, cdir))
    files.append('deployed_modes.txt')
    for rel in sorted(set(files)):
        mode = modes.get(rel, 0o600 if is_key(rel) else 0o644)
        lines.append('%04o %s' % (mode, rel))
        if rel != 'deployed_modes.txt':
            os.chmod(os.path.join(cdir, rel), disk.get(rel, mode))
    missing = set(modes) - set(files)
    assert not missing, missing
    write(os.path.join(cdir, 'deployed_modes.txt'), '\n'.join(lines) + '\n')
    os.chmod(os.path.join(cdir, 'deployed_modes.txt'), 0o644)


if __name__ == '__main__':
    main()
