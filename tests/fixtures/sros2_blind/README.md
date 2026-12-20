# blind-sros2-v1: a blind, adversarial test set for an SROS2 auditor

24 cases (12 broken, 12 clean) judged by the rule book `TAXONOMY.md` (sros2-taxonomy-v1). They were written without looking at the auditor or at any existing case. The goal is to measure whether the auditor generalises to cases its authors never saw. The reference date is `2026-12-19T00:00:00Z`.

## Files

| File | What it is |
|---|---|
| `build.py` | Builds every case from scratch under `cases/` (it deletes `cases/` first). Uses Python 3 standard library and the `openssl` CLI. |
| `cases/blind-01` .. `blind-24` | The cases, in the layout `TAXONOMY.md` describes. |
| `LABELS.json` | Class, expected codes and a one-line title per case. |
| `selfcheck.py` | Re-reads every case with only the standard library and `openssl`, and checks that the labels hold. Exits 0 only when every label is backed. |

Run: `python3 build.py && python3 selfcheck.py` (add `-v` to `selfcheck.py` for every piece of evidence and every near-miss note).

## How the cases are built

- **Keystore.** The keystore copies what sros2 (Jazzy) writes: `public/ca.cert.pem` plus `identity_ca`/`permissions_ca` symlinks, and the same in `private/`. Two cases use separate identity and permissions CAs as regular files instead. `enclaves/governance.xml` and `governance.p7s` sit at the top. Each enclave folder holds `cert.pem`, `key.pem`, `permissions.xml` and `permissions.p7s`, plus relative symlinks to `governance.p7s` and the two CA certificates.
- **Keys and certificates.** All keys are EC P-256. CA certificates carry `basicConstraints critical CA:TRUE`. Enclave certificates have subject `CN=<enclave name>` and are issued by the identity CA.
- **Signatures.** Every `.p7s` is a detached S/MIME signature with the `text/plain` header (`openssl smime -sign -text`; one case uses `openssl cms -sign -text`). The permissions CA signs them.
- **Permissions files.** Each enclave's `permissions.xml` is in sros2 style: grant name and `subject_name` from the enclave, validity copied from the certificate, and allow rules for the node's topics plus `ros_discovery_info`. The default is `DENY` unless the case says otherwise.
- **Governance.** The default governance is sros2's: domains 0..230, `rtps_protection_kind SIGN`, everything else `ENCRYPT`/`true`/`false` as appropriate. The `*` topic rule is fully encrypted with access control on.
- **Dates.** Every date is fixed. Normal certificates run from 2026-01-01 to 2036-01-01. Keys, serial numbers and signatures (including their signing time) change between runs. The folder structure, the shuffle and every validity date do not.
- **Case ids.** Case ids come from a fixed shuffle (`random.Random(1219)`), so an id says nothing about the class.
- **Modes.** `deployed_modes.txt` lists every regular file, symlinks excluded, and includes itself. Two cases deliberately set a different mode on disk than in `deployed_modes.txt`, because the taxonomy says modes come from the file. The traps are blind-08 (disk 0644, deployed 0640) and blind-14 (disk 0600, deployed 0644). A git checkout erases these traps, but that leaves the labels unchanged.
- **Out of scope.** No case contains anything the taxonomy lists as out of scope in a way that could change its label. There is no not-yet-valid certificate or grant. Every enclave has a grant for its own subject. Every key matches its certificate. No `cert.pem`, `key.pem` or CA link is missing, and no `docker-compose.yml` has an `env_file`. `selfcheck.py` checks each of these, not only the codes.

## How `selfcheck.py` backs the labels

It does not import `build.py`. Working only from the files, it applies all 14 rules: grant matching by normalised subject, xs:dateTime instants with zone offsets, first-match effective governance rules, S/MIME parsing, verification without time checks and content comparison, every `*.pem` certificate under `keystore/` (symlinks followed, each file once), dangling symlinks, `deployed_modes.txt`, and env-file/compose/launch contexts with override precedence and symlink resolution. It then requires the computed codes to equal `expected_codes` exactly, so a missed code fails and so does an unintended second finding.

It also refuses inputs where the taxonomy allows two readings (see below). It was tested by breaking one fact at a time in 8 cases (a key mode, YAML quoting, a zone offset, a one-byte XML edit, a shadowing range, an emptied override, a fixed symlink, a renamed subject). It failed on exactly the broken case each time.

## The cases

| Case | Class | Codes | What is in it |
|---|---|---|---|
| blind-01 | broken | GOV-NO-ACCESS-CONTROL | topic_rule `rt/chatter` (write access control false) follows `rt/*`. Under the taxonomy only an earlier `*` or the identical expression shadows, so it is effective. |
| blind-02 | broken | PERM-WILDCARD | talker allow_rule publishes `rt/chatter` only into partition `fleet/robot_[0-9]` (a `[` glob). Its deny_rule wildcards are not findings. |
| blind-03 | clean | none | talker wildcards sit only in a deny_rule. The expired, default-ALLOW wildcard grant in the same file is for the listener subject. |
| blind-04 | clean | none | launch `ros_args` names a missing enclave, but a non-empty `ROS_SECURITY_ENCLAVE_OVERRIDE` wins and names `/talker_listener/talker`. |
| blind-05 | broken | P7S-MISSING | listener `governance.p7s` symlink points to `../governance.p7s`, one level short, so it dangles. |
| blind-06 | broken | ENV-DISABLED | `runtime.env` has `ROS_SECURITY_ENABLE="true"`. Env files keep quotes, so the value is not exactly `true`. |
| blind-07 | clean | none | weak domain_rule for id 150 is covered by the union of 0..99 and 100..(no max). A weak duplicate `rt/chatter` topic_rule is shadowed. |
| blind-08 | clean | none | talker `key.pem` deployed 0640 (no other bits). The only 0644 key is under `archive/`. |
| blind-09 | clean | none | `runtime.env` bad values appear only in comments. `ROS_SECURITY_KEYSTORE=./archive/../keystore` resolves to the keystore. `archive/` holds an expired CA and an old env file. |
| blind-10 | broken | GOV-NO-ENCRYPT | second domain_rule `50..(no max)` still covers 101..232 first, so its `data_protection_kind SIGN_WITH_ORIGIN_AUTHENTICATION` is effective. |
| blind-11 | clean | none | weak `rt/debug/*` topic_rule follows `*`, so it is shadowed. Discovery `SIGN_WITH_ORIGIN_AUTHENTICATION`, liveliness and rtps `SIGN` are allowed. |
| blind-12 | broken | GOV-NO-AUTH | domain_rule for id 7 with `allow_unauthenticated_participants true` comes before the strong 0..230 rule, so it is effective. |
| blind-13 | clean | none | separate identity and permissions CAs, a regular-file copy of `governance.p7s`, one `.p7s` made with `openssl cms`, and XML comments that quote bad values. |
| blind-14 | broken | KEY-PERMS, ENV-KEYSTORE-MISMATCH | CA key `keystore/private/ca.key.pem` deployed 0644. Compose `ROS_SECURITY_ENCLAVE_OVERRIDE=/talker_listener` (a folder without `cert.pem`) wins over a valid `--enclave`. |
| blind-15 | clean | none | env file, two compose services and a launch file, all secure, with trailing-slash keystore paths, three-level enclave names and one unused enclave. |
| blind-16 | clean | none | compose YAML-quoted `"true"` and `'true'`, a volume `./current` (symlink to keystore), and an empty override that falls back to a valid `--enclave`. |
| blind-17 | broken | P7S-MISMATCH, PERM-DEFAULT-ALLOW | talker `permissions.p7s` verifies but signs a copy whose grant default is ALLOW. The `permissions.xml` beside it says DENY. |
| blind-18 | broken | CERT-EXPIRING | separate permissions CA with notAfter `2027-01-18T00:00:00Z`, exactly 30 days after the reference date. |
| blind-19 | broken | GRANT-EXPIRED | listener grant `not_after 2026-12-19T01:30:00+02:00` is 2026-12-18T23:30Z, before the reference date. |
| blind-20 | clean | none | talker cert ends 2027-01-19 (31 days after). Its grant ends `2026-12-18T23:30:00-02:00` = 2026-12-19T01:30Z, which is not before the reference date. |
| blind-21 | broken | ENV-KEYSTORE-MISMATCH, ENV-PERMISSIVE | compose mounts `./keystore/enclaves` (not the keystore) at the `ROS_SECURITY_KEYSTORE` path. The launch file sets `ROS_SECURITY_STRATEGY=enforce`. |
| blind-22 | broken | CERT-EXPIRED, GRANT-EXPIRED | listener cert notAfter `2026-12-18T23:59:59Z` and its grant `not_after 2026-12-18T23:59:59` (as sros2 copies it), one second before the reference date. |
| blind-23 | clean | none | all-weak domain_rule 200..230 comes after a `0..(no max)` rule that covers every domain id, so it is shadowed. |
| blind-24 | clean | none | the applicable grant is the strict one written `CN = /talker_listener/talker`. The default-ALLOW wildcard grant is for `/talker_listener/talker_debug`. |

Totals: 12 broken, 12 clean, 16 expected `(case, code)` pairs, all 14 codes used. Eight broken cases carry one code and four carry two.

## Readings the set relies on, and readings it avoids

**Relied on.** The text is explicit on each of these, though some differ from real-world behaviour:

- **blind-01.** A topic rule is shadowed only by an earlier `*` or the identical expression. So `rt/chatter` after `rt/*` is effective, even though real DDS first-match would never reach it.
- **blind-06.** `runtime.env` has "no quote removal". Real systemd `EnvironmentFile` does strip quotes; the taxonomy names it alongside `docker run --env-file` anyway.
- **blind-14.** `KEY-PERMS` covers `*.key.pem` anywhere under `keystore/`, which includes the CA key. Only the CA key's presence is out of scope.
- **blind-18.** "at most 30 days after" includes exactly 30 days.

**Avoided.** These readings are open, so no case depends on them, and `selfcheck.py` refuses the input where it can:

- CRLF in an XML file: it is unclear whether CRLF to LF applies to the XML side too.
- A signed copy that differs from its XML only in a comment or whitespace: "differs" pulls one way, "comments are not content" the other.
- A compose `ROS_SECURITY_KEYSTORE` that sits below a volume mount rather than on it, for example volume `./:/ws` with keystore `/ws/keystore`. The literal text requires the volume's host side itself to be the keystore.
- Duplicate keys or trailing spaces in `runtime.env`.
- Governance booleans written `0`/`1`.
- An open `id_range` reaching exactly 232: "runs to 232" does not say whether 232 is included, so the shadowed rule in blind-23 stops at 230.
- A grant whose `not_after` equals the reference date.
- A runtime context that names no enclave at all.
- A launch file that relies on variables set by `runtime.env`.

The private keys in `cases/` are throwaway keys made only for this set. Secret scanners will flag them, and that is expected.
