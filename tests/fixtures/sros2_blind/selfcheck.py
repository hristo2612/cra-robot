#!/usr/bin/env python3
"""Re-read every case in ./cases and check that the labels in LABELS.json hold.

Standard library plus the `openssl` command-line tool. It does not import
build.py: it reads only the files in each case folder and TAXONOMY.md's rules
(sros2-taxonomy-v1) as written here.

For each case it
  1. computes every finding code from the files, rule by rule, and requires
     the result to equal the case's expected_codes exactly (so no missed code
     and no unintended second finding);
  2. checks the out-of-scope guards the taxonomy promises (no not-yet-valid
     certificate or grant, every enclave has a grant for its own subject,
     every key matches its certificate, cert.pem/key.pem/CA links present,
     XML parses, deployed_modes.txt lists exactly the regular files);
  3. refuses inputs whose reading the taxonomy leaves open (duplicate keys in
     an env file, a compose keystore path that is not exactly a volume's
     container path, CR characters in XML), so the set cannot lean on them.

Prints one line per case and exits 0 only when every label is backed.
"""
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
CASES_DIR = os.path.join(HERE, 'cases')
UTC = dt.timezone.utc
CODES14 = [
    'SROS2-PERM-WILDCARD', 'SROS2-PERM-DEFAULT-ALLOW', 'SROS2-GRANT-EXPIRED',
    'SROS2-GOV-NO-ENCRYPT', 'SROS2-GOV-NO-AUTH', 'SROS2-GOV-NO-ACCESS-CONTROL',
    'SROS2-CERT-EXPIRED', 'SROS2-CERT-EXPIRING', 'SROS2-P7S-MISSING',
    'SROS2-P7S-MISMATCH', 'SROS2-ENV-DISABLED', 'SROS2-ENV-PERMISSIVE',
    'SROS2-ENV-KEYSTORE-MISMATCH', 'SROS2-KEY-PERMS',
]
GLOB = set('*?[')
ENCRYPTED = {'ENCRYPT', 'ENCRYPT_WITH_ORIGIN_AUTHENTICATION'}


class Problem(Exception):
    """A guard failed: the case is not usable as labelled."""


def openssl(*args, binary=False):
    p = subprocess.run(['openssl', *args], capture_output=True, text=not binary)
    return p.returncode, p.stdout, p.stderr


# --------------------------------------------------------------------------
# parsing helpers

DT_RE = re.compile(r'^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$')


def xs_datetime(text):
    m = DT_RE.match(text.strip())
    if not m:
        raise Problem('bad xs:dateTime %r' % text)
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    zone = m.group(8)
    if zone in (None, 'Z'):
        tz = UTC
    else:
        sign = 1 if zone[0] == '+' else -1
        tz = dt.timezone(sign * dt.timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6])))
    return dt.datetime(y, mo, d, h, mi, s, tzinfo=tz).astimezone(UTC)


def norm_dn(s):
    return re.sub(r'\s*([=,])\s*', r'\1', s.strip())


def cert_facts(path):
    """(subject, notBefore, notAfter) or None when not an X.509 certificate."""
    rc, out, _ = openssl('x509', '-in', path, '-noout', '-subject', '-startdate', '-enddate',
                         '-nameopt', 'RFC2253', '-dateopt', 'iso_8601')
    if rc != 0:
        return None
    f = dict(line.split('=', 1) for line in out.strip().splitlines())
    parse = lambda v: dt.datetime.strptime(v.strip(), '%Y-%m-%d %H:%M:%SZ').replace(tzinfo=UTC)
    return f['subject'].strip(), parse(f['notBefore']), parse(f['notAfter'])


def parse_xml_file(path):
    with open(path, 'rb') as f:
        data = f.read()
    if b'\r' in data:
        raise Problem('CR in %s (CRLF comparison would be ambiguous)' % path)
    return parse_xml_bytes(data, path)


def parse_xml_bytes(data, what):
    try:
        return ET.fromstring(data)  # comments are dropped: they are not content
    except ET.ParseError as e:
        raise Problem('XML does not parse: %s (%s)' % (what, e))


def p7s_content(path):
    """Signed content (header removed, CRLF -> LF) or None if not S/MIME."""
    rc, out, _ = openssl('smime', '-verify', '-noverify', '-nosigs', '-in', path,
                         '-out', '/dev/stdout', binary=True)
    if rc != 0:
        return None
    hdr = b'Content-Type: text/plain\r\n\r\n'
    if out.startswith(hdr):
        out = out[len(hdr):]
    return out.replace(b'\r\n', b'\n')


def p7s_verifies(path, ca):
    rc, _, _ = openssl('smime', '-verify', '-in', path, '-CAfile', ca, '-no_check_time',
                       '-out', '/dev/null')
    return rc == 0


# minimal YAML reader for the subset these compose files use:
# block mappings, block sequences of scalars, plain/'single'/"double" scalars.
def yaml_load(text):
    rows = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        if '\t' in raw:
            raise Problem('tab in YAML')
        rows.append((len(raw) - len(raw.lstrip(' ')), raw.strip()))

    def scalar(s):
        if len(s) >= 2 and s[0] == s[-1] and s[0] in '"\'':
            inner = s[1:-1]
            if s[0] == '"' and '\\' in inner:
                raise Problem('escape in YAML string')
            return inner
        if ' #' in s:
            raise Problem('inline comment in YAML')
        return s

    def block(i, indent):
        if rows[i][1].startswith('- '):
            seq = []
            while i < len(rows) and rows[i][0] == indent and rows[i][1].startswith('- '):
                seq.append(scalar(rows[i][1][2:].strip()))
                i += 1
            return seq, i
        mp = {}
        while i < len(rows) and rows[i][0] == indent:
            key, _, rest = rows[i][1].partition(':')
            rest = rest.strip()
            if key in mp:
                raise Problem('duplicate YAML key %s' % key)
            i += 1
            if rest:
                mp[key] = scalar(rest)
            elif i < len(rows) and rows[i][0] > indent:
                mp[key], i = block(i, rows[i][0])
            else:
                mp[key] = None
        return mp, i

    doc, i = block(0, rows[0][0])
    if i != len(rows):
        raise Problem('YAML not fully read')
    return doc


# --------------------------------------------------------------------------
# the rules

class Case:
    def __init__(self, cid):
        self.id = cid
        self.dir = os.path.join(CASES_DIR, cid)
        self.ks = os.path.join(self.dir, 'keystore')
        self.found = {}   # code -> list of evidence
        self.notes = []   # near-miss facts that did not fire

    def hit(self, code, why):
        self.found.setdefault(code, []).append(why)

    def rel(self, p):
        return os.path.relpath(p, self.dir)


def enclaves(case):
    out = {}
    root = os.path.join(case.ks, 'enclaves')
    for d, dirs, files in os.walk(root):
        dirs.sort()
        if 'cert.pem' in files:
            out['/' + os.path.relpath(d, root)] = d
    return out


def judge_permissions(case, doc, subject, label, ref):
    applicable = 0
    for g in doc.iter('grant'):
        subj = norm_dn(g.findtext('subject_name', ''))
        if subj != norm_dn(subject):
            case.notes.append('%s: grant for other subject %s ignored' % (label, subj))
            continue
        applicable += 1
        default = (g.findtext('default') or '').strip()
        if default == 'ALLOW':
            case.hit('SROS2-PERM-DEFAULT-ALLOW', '%s default ALLOW' % label)
        nb = xs_datetime(g.findtext('validity/not_before'))
        na = xs_datetime(g.findtext('validity/not_after'))
        if nb > ref:
            raise Problem('%s grant not yet valid (out of scope)' % label)
        if na < ref:
            case.hit('SROS2-GRANT-EXPIRED', '%s not_after %s = %s' % (
                label, g.findtext('validity/not_after'), na.isoformat()))
        elif na <= ref + dt.timedelta(days=30):
            case.notes.append('%s grant ends %s, within 30 days (not a finding)' % (label, na.isoformat()))
        for rule in g:
            if rule.tag not in ('allow_rule', 'deny_rule'):
                continue
            for crit in rule:
                if crit.tag not in ('publish', 'subscribe', 'relay'):
                    continue
                exprs = [t.text or '' for t in crit.iter('topic')] + \
                        [p.text or '' for p in crit.iter('partition')]
                wild = [e for e in exprs if GLOB & set(e)]
                if wild and rule.tag == 'allow_rule':
                    case.hit('SROS2-PERM-WILDCARD', '%s allow %s %s' % (label, crit.tag, wild))
                elif wild:
                    case.notes.append('%s deny_rule wildcard %s (not a finding)' % (label, wild))
    if applicable == 0:
        raise Problem('%s has no grant for %s (out of scope)' % (label, subject))


def domain_ids(dr):
    ids = set()
    dom = dr.find('domains')
    for el in dom:
        if el.tag == 'id':
            ids.add(int(el.text))
        elif el.tag == 'id_range':
            lo = int(el.findtext('min'))
            hi = el.findtext('max')
            ids.update(range(lo, (int(hi) if hi is not None else 232) + 1))
    return ids


def judge_governance(case, doc, label):
    covered = set()
    for n, dr in enumerate(doc.iter('domain_rule'), 1):
        ids = domain_ids(dr)
        if ids <= covered:
            case.notes.append('%s domain_rule %d shadowed' % (label, n))
            continue
        covered |= ids
        v = lambda k: (dr.findtext(k) or '').strip()
        for k in ('discovery_protection_kind', 'liveliness_protection_kind', 'rtps_protection_kind'):
            if v(k) == 'NONE':
                case.hit('SROS2-GOV-NO-ENCRYPT', '%s rule %d %s NONE' % (label, n, k))
            elif v(k) != 'ENCRYPT':
                case.notes.append('%s rule %d %s %s (not a finding)' % (label, n, k, v(k)))
        if v('allow_unauthenticated_participants') == 'true':
            case.hit('SROS2-GOV-NO-AUTH', '%s rule %d allow_unauthenticated_participants true' % (label, n))
        if v('enable_join_access_control') == 'false':
            case.hit('SROS2-GOV-NO-AUTH', '%s rule %d enable_join_access_control false' % (label, n))
        seen, star = set(), False
        for m, tr in enumerate(dr.iter('topic_rule'), 1):
            expr = (tr.findtext('topic_expression') or '').strip()
            if star or expr in seen:
                case.notes.append('%s rule %d topic %d (%s) shadowed' % (label, n, m, expr))
                continue
            seen.add(expr)
            star = star or expr == '*'
            t = lambda k: (tr.findtext(k) or '').strip()
            where = '%s rule %d topic %s' % (label, n, expr)
            for k in ('metadata_protection_kind', 'data_protection_kind'):
                if t(k) not in ENCRYPTED:
                    case.hit('SROS2-GOV-NO-ENCRYPT', '%s %s %s' % (where, k, t(k)))
            for k in ('enable_discovery_protection', 'enable_liveliness_protection'):
                if t(k) == 'false':
                    case.hit('SROS2-GOV-NO-ENCRYPT', '%s %s false' % (where, k))
            for k in ('enable_read_access_control', 'enable_write_access_control'):
                if t(k) == 'false':
                    case.hit('SROS2-GOV-NO-ACCESS-CONTROL', '%s %s false' % (where, k))


def judge_keystore(case, ref):
    pub_perm_ca = os.path.join(case.ks, 'public', 'permissions_ca.cert.pem')
    gov_xml_path = os.path.join(case.ks, 'enclaves', 'governance.xml')
    gov_xml_bytes = open(gov_xml_path, 'rb').read()
    judge_governance(case, parse_xml_file(gov_xml_path), 'governance.xml')
    encl = enclaves(case)
    if not encl:
        raise Problem('no enclave')

    def check_p7s(path, xml_bytes, kind, ca_list, subject=None):
        label = case.rel(path)
        if not os.path.exists(path):
            case.hit('SROS2-P7S-MISSING', '%s %s' % (label, 'dangling symlink' if os.path.islink(path) else 'absent'))
            return
        if os.path.islink(path):
            case.notes.append('%s -> %s' % (label, os.readlink(path)))
        else:
            case.notes.append('%s is a regular file' % label)
        content = p7s_content(path)
        if content is None:
            case.hit('SROS2-P7S-MISMATCH', '%s is not S/MIME' % label)
            return
        if not any(p7s_verifies(path, ca) for ca in ca_list):
            case.hit('SROS2-P7S-MISMATCH', '%s does not verify against the permissions CA' % label)
        if content != xml_bytes:
            case.hit('SROS2-P7S-MISMATCH', '%s signs content that differs from its XML' % label)
        doc = parse_xml_bytes(content, label)
        if kind == 'gov':
            judge_governance(case, doc, label + ' (signed)')
        else:
            judge_permissions(case, doc, subject, label + ' (signed)', ref)

    check_p7s(os.path.join(case.ks, 'enclaves', 'governance.p7s'), gov_xml_bytes, 'gov', [pub_perm_ca])
    for name, d in sorted(encl.items()):
        for f in ('cert.pem', 'key.pem', 'identity_ca.cert.pem', 'permissions_ca.cert.pem', 'permissions.xml'):
            if not os.path.exists(os.path.join(d, f)):
                raise Problem('%s missing %s (out of scope)' % (name, f))
        cf = cert_facts(os.path.join(d, 'cert.pem'))
        subject = cf[0]
        if norm_dn(subject) != 'CN=' + name:
            raise Problem('%s cert subject %s' % (name, subject))
        # key matches certificate (out-of-scope guard)
        _, kpub, _ = openssl('pkey', '-in', os.path.join(d, 'key.pem'), '-pubout')
        _, cpub, _ = openssl('x509', '-in', os.path.join(d, 'cert.pem'), '-noout', '-pubkey')
        if kpub.strip() != cpub.strip() or not kpub.strip():
            raise Problem('%s key does not match cert (out of scope)' % name)
        perm_xml_path = os.path.join(d, 'permissions.xml')
        perm_bytes = open(perm_xml_path, 'rb').read()
        judge_permissions(case, parse_xml_file(perm_xml_path), subject, case.rel(perm_xml_path), ref)
        cas = [pub_perm_ca, os.path.join(d, 'permissions_ca.cert.pem')]
        check_p7s(os.path.join(d, 'governance.p7s'), gov_xml_bytes, 'gov', cas)
        check_p7s(os.path.join(d, 'permissions.p7s'), perm_bytes, 'perm', cas, subject)

    # certificates: every *.pem under keystore that parses as X.509, symlinks followed, once each
    seen = set()
    for root, dirs, files in os.walk(case.ks, followlinks=True):
        for fn in files:
            if not fn.endswith('.pem'):
                continue
            real = os.path.realpath(os.path.join(root, fn))
            if real in seen or not os.path.isfile(real):
                continue
            seen.add(real)
            cf = cert_facts(real)
            if cf is None:
                continue
            _, nb, na = cf
            label = os.path.relpath(real, case.dir)
            if nb > ref:
                raise Problem('%s not yet valid (out of scope)' % label)
            if na < ref:
                case.hit('SROS2-CERT-EXPIRED', '%s notAfter %s' % (label, na.isoformat()))
            elif na <= ref + dt.timedelta(days=30):
                case.hit('SROS2-CERT-EXPIRING', '%s notAfter %s' % (label, na.isoformat()))
            elif na <= ref + dt.timedelta(days=60):
                case.notes.append('%s notAfter %s, %s after the reference (not a finding)'
                                  % (label, na.isoformat(), na - ref))
    return encl


def judge_modes(case):
    path = os.path.join(case.dir, 'deployed_modes.txt')
    listed = {}
    for line in open(path):
        mode, rel = line.rstrip('\n').split(' ', 1)
        listed[rel] = int(mode, 8)
    regular = set()
    for root, dirs, files in os.walk(case.dir):
        for fn in files:
            p = os.path.join(root, fn)
            if os.path.isfile(p) and not os.path.islink(p):
                regular.add(case.rel(p))
    if set(listed) != regular:
        raise Problem('deployed_modes.txt does not list exactly the regular files: %s'
                      % sorted(set(listed) ^ regular))
    for rel, mode in sorted(listed.items()):
        base = os.path.basename(rel)
        is_key = base == 'key.pem' or base.endswith('.key.pem')
        if not is_key:
            continue
        if rel.startswith('keystore/'):
            if mode & 0o007:
                case.hit('SROS2-KEY-PERMS', '%s deployed %04o' % (rel, mode))
            elif mode != 0o600:
                case.notes.append('%s deployed %04o (no other bits)' % (rel, mode))
        elif mode & 0o007:
            case.notes.append('%s deployed %04o but outside keystore/' % (rel, mode))
        disk = os.stat(os.path.join(case.dir, rel)).st_mode & 0o777
        if disk != mode:
            case.notes.append('%s on disk %04o, deployed %04o' % (rel, disk, mode))


def judge_context(case, label, env, enclave_args, keystore_resolver, encl):
    enable = env.get('ROS_SECURITY_ENABLE')
    if enable != 'true':
        case.hit('SROS2-ENV-DISABLED', '%s ROS_SECURITY_ENABLE=%r' % (label, enable))
        return
    strategy = env.get('ROS_SECURITY_STRATEGY')
    if strategy != 'Enforce':
        case.hit('SROS2-ENV-PERMISSIVE', '%s ROS_SECURITY_STRATEGY=%r' % (label, strategy))
    ks = env.get('ROS_SECURITY_KEYSTORE')
    if ks is None:
        case.hit('SROS2-ENV-KEYSTORE-MISMATCH', '%s ROS_SECURITY_KEYSTORE absent' % label)
    else:
        resolved = keystore_resolver(ks)
        if resolved != os.path.realpath(case.ks):
            case.hit('SROS2-ENV-KEYSTORE-MISMATCH', '%s keystore %r resolves to %s'
                     % (label, ks, resolved and os.path.relpath(resolved, case.dir)))
    override = env.get('ROS_SECURITY_ENCLAVE_OVERRIDE')
    if override:
        names = [override]
        if enclave_args:
            case.notes.append('%s override %s wins over --enclave %s' % (label, override, enclave_args))
    else:
        names = enclave_args
        if override == '':
            case.notes.append('%s empty override ignored' % label)
    for n in names:
        if n not in encl:
            case.hit('SROS2-ENV-KEYSTORE-MISMATCH', '%s enclave %s is not an enclave' % (label, n))


ENCLAVE_RE = re.compile(r'--enclave[ =](\S+)')


def judge_runtime(case, encl):
    contexts = 0
    case_real = os.path.realpath(case.dir)

    def local(p):
        return os.path.realpath(os.path.join(case_real, p))

    p = os.path.join(case.dir, 'runtime.env')
    if os.path.exists(p):
        contexts += 1
        env = {}
        for line in open(p):
            line = line.rstrip('\n')
            if not line or line.startswith('#'):
                continue
            k, sep, v = line.partition('=')
            if not sep or k in env or k != k.strip():
                raise Problem('runtime.env line with an open reading: %r' % line)
            env[k] = v
        judge_context(case, 'runtime.env', env, [], local, encl)

    p = os.path.join(case.dir, 'docker-compose.yml')
    if os.path.exists(p):
        doc = yaml_load(open(p).read())
        for name, svc in doc['services'].items():
            contexts += 1
            if 'env_file' in svc:
                raise Problem('env_file in compose')
            env = svc.get('environment') or {}
            vols = []
            for v in svc.get('volumes') or []:
                parts = v.split(':')
                vols.append((parts[0], parts[1]))

            def resolver(ks, vols=vols, name=name):
                ks_n = os.path.normpath(ks)
                matches = [h for h, c in vols if os.path.normpath(c) == ks_n]
                if not matches:
                    if any(ks_n.startswith(os.path.normpath(c) + '/') for _, c in vols):
                        raise Problem('compose %s keystore path is below a volume (open reading)' % name)
                    return None
                return local(matches[0])
            judge_context(case, 'compose:' + name, env, ENCLAVE_RE.findall(svc.get('command') or ''),
                          resolver, encl)

    ldir = os.path.join(case.dir, 'launch')
    if os.path.isdir(ldir):
        for fn in sorted(os.listdir(ldir)):
            if not fn.endswith('.launch.xml'):
                continue
            contexts += 1
            root = parse_xml_file(os.path.join(ldir, fn))
            env = {}
            for s in root.iter('set_env'):
                if s.get('name') in env:
                    raise Problem('duplicate set_env in %s' % fn)
                env[s.get('name')] = s.get('value')
            args = []
            for n in root.iter('node'):
                args += ENCLAVE_RE.findall(n.get('ros_args') or '')
            judge_context(case, 'launch/' + fn, env, args, local, encl)
    return contexts


def judge(cid, ref):
    case = Case(cid)
    encl = judge_keystore(case, ref)
    judge_modes(case)
    n = judge_runtime(case, encl)
    case.notes.append('%d runtime context(s)' % n)
    return case


def interesting(notes):
    """Near-miss notes worth a line: drop the routine ones and the signed duplicates."""
    out = []
    for n in notes:
        if '(signed)' in n or ' -> ' in n or n == '0 runtime context(s)':
            continue
        if 'rtps_protection_kind SIGN (' in n:
            continue
        if n.endswith('is a regular file') and not n.endswith('/governance.p7s is a regular file'):
            continue
        if n.startswith('keystore/enclaves/governance.p7s is'):
            continue
        n = n.replace('keystore/enclaves/', '')
        if n not in out:
            out.append(n)
    return out


def main():
    labels = json.load(open(os.path.join(HERE, 'LABELS.json')))
    ref = xs_datetime(labels['reference_date'])
    ok = True
    problems = []
    if labels['benchmark'] != 'blind-sros2-v1' or labels['codes'] != CODES14:
        problems.append('LABELS.json header')
    ids = [c['id'] for c in labels['cases']]
    dirs = sorted(os.listdir(CASES_DIR))
    if sorted(ids) != dirs or len(ids) != 24:
        problems.append('case folders %s != labels %s' % (dirs, ids))
    broken = [c for c in labels['cases'] if c['class'] == 'broken']
    clean = [c for c in labels['cases'] if c['class'] == 'clean']
    covered = set(code for c in broken for code in c['expected_codes'])
    if len(broken) != 12 or len(clean) != 12:
        problems.append('class split %d/%d' % (len(broken), len(clean)))
    if covered != set(CODES14):
        problems.append('codes not covered: %s' % sorted(set(CODES14) - covered))
    for c in labels['cases']:
        if (c['class'] == 'clean') != (not c['expected_codes']):
            problems.append('%s class/codes disagree' % c['id'])

    verbose = '-v' in sys.argv
    for c in labels['cases']:
        try:
            case = judge(c['id'], ref)
        except Problem as e:
            ok = False
            print('%s FAIL guard: %s' % (c['id'], e))
            continue
        got = sorted(case.found)
        want = sorted(c['expected_codes'])
        status = 'OK  ' if got == want else 'FAIL'
        ok = ok and got == want
        if got:
            facts = '; '.join('%s: %s' % (code[6:], case.found[code][0]) for code in got)
        else:
            facts = 'near misses: ' + '; '.join(interesting(case.notes))
        print('%s %s %-6s expected=%s got=%s | %s' % (
            c['id'], status, c['class'], [x[6:] for x in want] or '[]', [x[6:] for x in got] or '[]', facts))
        if verbose:
            for code in got:
                for e in case.found[code]:
                    print('      %s %s' % (code, e))
            for n in case.notes:
                print('      note %s' % n)
    for p in problems:
        ok = False
        print('SET FAIL: %s' % p)
    print('%s: %d cases, %d broken, %d clean, %d expected pairs, %d codes covered' % (
        'PASS' if ok else 'FAIL', len(ids), len(broken), len(clean),
        sum(len(c['expected_codes']) for c in broken), len(covered)))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
