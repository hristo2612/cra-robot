# cra-robot

EU Cyber Resilience Act and Machinery Regulation evidence for ROS 2 robots, from the command line.

| Command | What it writes |
|---|---|
| `cra-robot sbom <repo> -o <dir>` | A CycloneDX 1.6 and an SPDX 2.3 SBOM that stitches the ROS 2 `package.xml` graph, rosdep keys resolved to the exact apt/pip packages, git submodules, Zephyr west modules, pip and npm lockfiles, GitHub Actions, CMake `FetchContent`/`ExternalProject`, Dockerfile base images and the DDS middleware, with syft and trivy as extra inputs. With `--from-dpkg <image>/var/lib/dpkg/status` it lists what is actually installed in a robot image instead. |
| `cra-robot vex <sbom.cdx.json> -o <dir>` | osv-scanner over that SBOM plus OSV lookups of every Ubuntu/Debian package by its source package and of every pinned git tree (submodules, west modules) by its commit, written as OpenVEX 0.2.0 and CycloneDX 1.6 VEX (and SARIF 2.1.0 with `--sarif`), with a coverage count of what could and could not be checked. |
| `cra-robot audit-sros2 <project>` | A read-only static audit of an SROS2 keystore and its runtime settings in env files, compose files, Dockerfiles and XML, Python and YAML launch files (14 finding codes), optionally as SARIF 2.1.0 (`--sarif`). |
| `cra-robot diff <old bundle> <new bundle>` | What changed between two evidence bundles: components added, removed or changed, licences, open vulnerabilities, SROS2 findings and the BSI SBOM score, as JSON or Markdown; `--fail-on-regression` exits 1 on a new vulnerability, a new SROS2 finding or a lower score. |
| `cra-robot techfile <repo> --bundle <dir> -o <out>` | A draft technical file (Markdown + HTML) mapped to CRA Annex I and Annex VII and Machinery Regulation Annex III 1.1.9 / 1.2.1 and Annex IV, where every claim links to a copied evidence file with its SHA-256. |

Status: working prototype, scored by independent frozen referees (numbers below). It is not legal advice and not a conformity assessment.

## Install

```sh
python3 -m venv .venv && .venv/bin/pip install 'git+https://github.com/hristo2612/cra-robot@v1.1.1'   # Python 3.11+
.venv/bin/cra-robot --help
```

From a clone of https://github.com/hristo2612/cra-robot, `.venv/bin/pip install .` does the same. The only dependencies are `pyyaml` and `packaging`.

Or as a container (Python 3.12 slim, runs as a non-root user, brings `git` and `openssl`, no scanners):

```sh
docker build -t cra-robot .
mkdir -p out
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/work:ro" -v "$PWD/out:/out" cra-robot \
  sbom /work -o /out/bundle --scanners none --resolve offline
```

The image installs the wheel it builds in a first stage (`pip wheel`); `uv build --wheel` or `pip wheel .` gives the same `cra_robot-1.1.1-py3-none-any.whl` outside Docker. Clean-room check (frozen referee `score_docker.sh`: `git archive HEAD` as the only build context, `--network none`, `sbom`, `vex` and `techfile` on `demo_ws`): all three steps exit 0, outputs pass the schema referee, no host path in any output (lane A judge-log line 64, at the v1.1 fix-round head, 19 Dec 2026).

Optional tools, used when present: `syft` 1.58.0 and `trivy` 0.77.0 (extra SBOM inputs, `--syft/--trivy`), `osv-scanner` 2.7.0 (for `vex`), `openssl` (for `audit-sros2` signature and certificate checks).

### Why Python

- The people who run this already have Python 3: colcon, rosdep, `ros2 launch` and sros2 are Python, and so are the PX4 and Zephyr build helpers. `pip install` is the shortest path for them, and the code needs only the standard library plus `pyyaml` and `packaging`.
- The formats it reads are Python's home ground: rosdep YAML, PEP 440/508 requirement specifiers (`packaging`), Debian control files, package.xml, ROS launch XML.
- A Go or Rust single binary would ease distribution, but nothing here needs their speed: a full run is bound by polite registry requests (one a second per host), not CPU.
- Build-machine note: the project brief said there is no `rustc`/`cargo` on the build machine. That turned out to be wrong (Rust 1.100.1 is installed under `~/.cargo/bin`, just not on the session PATH), so it was not a reason for this choice; the points above are.

## Demo numbers (frozen referees, pinned commits)

All numbers below come from the frozen lane 3 referees, run through `judge.py` on 19 December 2026 at cra-robot commit `6f36691` (stage `fixround`, after the blind audit's fixes; judge-log lines 248 to 284). The oracle folder is checked against its sha256 manifest before every run. Commands used: `cra-robot sbom <repo> --hash-artifacts --hash-git-archives` (syft and trivy outputs as extra inputs), then `cra-robot vex` (osv-scanner 2.7.0 plus the OSV API by source package) and `cra-robot techfile`.

| Repository (pinned commit) | Components | Schema errors CycloneDX / SPDX | BSI-v2 on CycloneDX, total / required | Missed components | VEX check (OpenVEX and CycloneDX VEX) | Technical file evidence links |
|---|---|---|---|---|---|---|
| Nav2, ros-navigation/navigation2 `098196f` (ROS 2 Rolling) | 416 | 0 / 0 | 94.62% / 93.30% | 0.00% of 7 | pass: 254 statements, all under investigation | 55 of 55 ok |
| TurtleBot4, turtlebot/turtlebot4 `7fd29fb` (ROS 2 Jazzy) | 418 | 0 / 0 | 98.10% / 97.59% | 0.00% of 3 | pass: 220 statements, all under investigation | 43 of 43 ok |
| PX4-Autopilot `597f590` | 458 | 0 / 0 | 95.56% / 94.30% | 0.00% of 364 | pass: 24 statements, 15 not affected (packages used only to build the docs site), 9 under investigation | 100 of 100 ok |
| Zephyr `1fc23b8` | 494 | 0 / 0 | 95.61% / 94.47% | 0.00% of 359 | pass: 4 statements, all not affected (documentation build tooling) | 130 of 130 ok |

Bars: 0 schema errors, BSI-v2 at least 85% (total and required), at most 5% missed components, VEX check passes, 100% of evidence links resolve to a file with the stated SHA-256. For comparison, syft's and trivy's own CycloneDX output scored 30.8% to 41.2% on the same BSI check.

"Missed components" is measured against the union of syft, trivy and, where the project ships one, its own SBOM generator (PX4's `generate_sbom.py`, Zephyr's `west spdx`). For Nav2 and TurtleBot4 that truth holds only their GitHub Actions, because neither scanner reads `package.xml`; the next section shows what the stitched SBOM adds there.

The VEX referee checks format and SBOM references only; it cannot see a missed vulnerability. That is why the statement counts above changed so much after the audit: before it, Ubuntu packages were looked up only by their binary names, which OSV does not use, and Nav2 had 5 statements and TurtleBot4 2. Coverage, from each run's `vex-report.json` ("checkable" means OSV has an ecosystem for the component and it has a version):

| Repository | Components | Checked against OSV | Not checkable | Main reasons not checkable |
|---|---|---|---|---|
| Nav2 | 416 | 153 of 153 checkable (146 Ubuntu packages through 98 source packages, 20 of them with records; 7 GitHub Actions) | 263 | 199 ROS apt packages, 46 git source trees, 11 without a version |
| TurtleBot4 | 418 | 139 of 139 (136 Ubuntu packages through 94 source packages, 19 with records; 3 GitHub Actions) | 279 | 273 ROS apt packages, 4 git source trees |
| PX4-Autopilot | 458 | 328 of 328 (274 npm, 34 GitHub Actions, 12 Ubuntu, 8 PyPI) | 130 | 56 ROS apt packages, 40 git source trees, 30 without a version |
| Zephyr | 494 | 392 of 392 (220 PyPI, 124 npm, 48 GitHub Actions) | 102 | 80 git source trees (west modules), 21 without a version |

(The table above is the Wave 1 run at `6f36691`, before the git-commit lookup below existed; the git source trees it counts as not checkable are now asked on OSV by commit.)

**Gap, stated plainly:** ROS apt packages (packages.ros.org) have no ecosystem in OSV. For those components an empty VEX result means unknown, not clean; the technical file's Annex I Part I (2)(a) row says so with these counts.

### OSV lookup by git commit

Git submodules, Zephyr west modules, CMake `FetchContent` refs and the product's own tree have no package ecosystem, so osv-scanner cannot check them. Since v1.1, `cra-robot vex` asks the OSV API by pinned commit (`/v1/querybatch` with `{"commit": sha}`): OSV answers with every record whose git ranges contain that commit. Each distinct (repository, commit) is asked once, at most one request a second, and cached. A tag or short SHA (PX4 pins googletest at `v1.16.0` and librobotcontrol at `290e14f`) is first resolved to a full commit with the GitHub commits API; one that cannot be resolved is listed as uncheckable with the reason. `vex-report.json` lists every pair in `git_commit_queries` (repository, commit, components, status, OSV ids) and counts them in `coverage.git_commit`; hits become `under_investigation` statements on the components pinned to that commit. `--no-git-query` switches the lookup off and the report then says the pairs were not looked up.

On the frozen Wave 1 SBOMs (19 December 2026, OSV answers cached under the lane's `cache/osv-api-gitvex`; frozen referee `score_gitvex.py`: 118 of 118 required commits checked, lane A judge-log line 61, at the v1.1 fix-round head, 19 Dec 2026):

| Repository | Pinned git commits | Checked by commit | Uncheckable |
|---|---|---|---|
| Nav2 | 1 | 1 | 0 |
| TurtleBot4 | 1 | 1 | 0 |
| PX4-Autopilot | 38 | 38 | 0 |
| Zephyr | 81 | 81 | 0 |

- Nav2's "46 git source trees" and TurtleBot4's 4 are the repository's own ROS packages at one commit each, so one query each. PX4's 38 are 35 submodules, its own tree (shared by its 3 own packages) and the 2 CMake refs above, both resolved. Zephyr's 81 are its 80 west modules and Zephyr's own tree.
- **OSV knows very few of these commits.** Of the 121 commits, OSV returned records for 2: PX4's cyclonedds submodule `314887c` (OSV-2023-273, OSV-2023-556) and Zephyr's openthread module `123c5b2` (CVE-2026-146831). For the other 119, "checked" means OSV was asked and has no record for that exact commit. OSV builds commit ranges mostly from OSS-Fuzz and from CVE records with fix commits, so this is a real but thin check: an empty answer for a commit is "no known record", not proof that the code is clean.

SPDX 2.3: the same SBOMs in SPDX pass the schema with 0 errors and miss 0.00% of components, but score about 55% to 59% on BSI-v2. That is a limit of the scorer, not of the data: sbomqs v2.1.4 never credits the executable, archive and structured fields for SPDX 2.x and reads only `licenseConcluded`, so even a hand-made SPDX document with every field filled scores about 75 to 77% (75.51% for ours, judge-log lines 95 and 96; 77.14% for the blind auditor's two-package file, line 194). Use the CycloneDX file where BSI TR-03183-2 conformance matters.

## What the SBOM adds beyond the scanners

Counted with the referee's own component key (package type, namespace and name; version dropped), on the same final SBOMs:

| Repository | Keys found by syft + trivy | Keys in the cra-robot SBOM | Beyond the scanners | From package.xml and rosdep | Scanner keys cra-robot misses |
|---|---|---|---|---|---|
| TurtleBot4 | 3 | 413 | 410 | 410: 273 ROS apt packages, 136 Ubuntu apt packages, the repository's own ROS packages | 0 |
| Nav2 | 7 | 367 | 360 | 351: 204 ROS apt packages, 146 Ubuntu apt packages, the repository's own ROS packages | 0 |
| PX4-Autopilot | 300 | 436 | 136 | 69: PX4's ROS 2 message packages and their rosdep closure (56 ROS and 12 Ubuntu apt packages) | 0 |
| Zephyr | 358 | 458 | 100 | none (Zephyr has no ROS packages): 80 west modules, 19 pip requirements, 1 container image | 0 |

Each ROS and Ubuntu apt package that the apt index lists carries the exact version, the `.deb` file name and its SHA-512 or SHA-256 from the apt index for the distribution the repository targets (Rolling on Ubuntu 26.04 for Nav2, Jazzy on Ubuntu 24.04 for TurtleBot4 and PX4), plus the licence from its release `package.xml` or Debian copyright file. Rolling binaries for Ubuntu 26.04 exist only in the ROS testing apt repository on the day of the run; the resolver falls back to it and records that on each component it affects.

**These deb versions are what the apt index offered on the day of the run, not what is installed on a given robot.** A repository says which packages it needs, not which build of each one a robot runs; the SBOM records the version an install from that day's index would get, and each component's evidence line names the index it came from. For a shipped robot, describe the installed image instead.

## SROS2 auditor

`cra-robot audit-sros2` reads a keystore and its runtime files (`runtime.env`; `docker-compose.yml` or `compose.yaml`, including services built from a Dockerfile in the folder; a `Dockerfile`'s `ENV`, `COPY` and `CMD`; `launch/*.launch.xml`, `*.launch.py` read with Python's `ast` and never run, and `*.launch.yaml`) and reports 14 codes: wildcard and default-ALLOW permissions, expired grants, governance without encryption, authentication or access control (with DDS Security first-match rule order), expired and expiring certificates, missing or mismatched signed documents (checked with `openssl` against the keystore's own CA), security disabled or permissive at runtime, keystore or enclave mismatches, and private keys readable by others. It never changes the files it reads and decides from file contents only. Any other file outside `keystore/` that mentions `ROS_SECURITY_` is named in a warning, so a format it does not read is never passed over in silence. With `--suite`, a subfolder that holds no keystore and no runtime file (such as the benchmark's `EVIDENCE/`) is skipped and named on stderr, not counted as a case.

| Test set | Case precision | Case recall | Finding precision | Finding recall |
|---|---|---|---|---|
| Frozen benchmark, 30 cases (15 broken, 18 expected findings) | 1.0000 (15/15) | 1.0000 (15/15) | 1.0000 (18/18) | 1.0000 (18/18) |
| Blind set: 24 cases written from the taxonomy text alone by a separate agent that never saw this auditor (a same-vendor fallback agent, not another vendor's model) (12 broken, 16 expected findings) | 1.0000 (12/12) | 1.0000 (12/12) | 1.0000 (16/16) | 1.0000 (16/16) |
| Audit set: 28 cases written by the independent blind auditor from mutated frozen bases, re-signed with `openssl` (17 broken, 20 expected findings) | 1.0000 (17/17) | 1.0000 (17/17) | 1.0000 (20/20) | 1.0000 (20/20) |

Frozen benchmark: judge-log line 284 (stage fixround, commit `6f36691`). The audit set scored the same before the fix round. The auditor's three extra cases outside the taxonomy, a `Dockerfile` `ENV`, a `.launch.py` and a `.launch.yaml` that each turn security off, gave no finding then and now give `SROS2-ENV-DISABLED`. Blind set: scored with the same metric by `score_blind.py` in the lane folder; the set is in `tests/fixtures/sros2_blind/` with its own build and self-check scripts. None of the four demo repositories ships an SROS2 keystore, so their technical files list Annex I Part I (2)(d) and (2)(e) as gaps.

The unit tests add 56 own fixtures (every code has at least one case that fires and one look-alike that must stay silent) and a sha256-checked copy of the frozen suite.

## Installed robot images (dpkg)

`cra-robot sbom --from-dpkg <root>/var/lib/dpkg/status -o <dir>` reads the dpkg status database of an unpacked robot image (a mounted disk, a `docker export` tarball unpacked, a rootfs) without starting it. It lists only packages whose status is installed (`install ok installed`, and `deinstall ok installed`, which is still on disk), each with `pkg:deb/<distro>/<name>@<version>?arch=<arch>&distro=<id>-<version_id>` read from the image's own `etc/os-release` (or `--os-release FILE`), its source package (`Source:` with its own version when given), and the dependency edges from `Depends` and `Pre-Depends`. The SBOM is marked as lifecycle `post-build` and records the status file's SHA-256, so it describes what ships, not what the source tree asks for. Then `cra-robot vex` checks every package against OSV by its source package, including versions with an epoch (`1:2.41.5-0+deb13u1`): on the stock `python:3.12-slim` image (Debian 13) all 87 of 87 packages are checked and the VEX names 90 vulnerabilities.

Frozen referee `score_dpkg.py` (dpkg-query parity on 7 cases: 3 real image status files, 2 hand-made edge-case files and 2 generated at scoring time; held out: Debian 12 slim and one edge-case file): 907 of 907 installed packages, 0 extra, 0 non-installed listed, both SBOMs schema-valid (lane A judge-log line 58, at the v1.1 fix-round head, 19 Dec 2026).

## SARIF and GitHub code scanning

`audit-sros2 --sarif FILE` and `vex --sarif FILE` write SARIF 2.1.0 that validates against the OASIS schema. Each rule has a short description and help text; each result has a level, a message and a stable `partialFingerprints` hash with no absolute path in it. SROS2 results point at the file and line relative to the audited folder, or to the repository root with `--sarif-root DIR` (a missing `.p7s` points at its `.xml`); VEX results point at a real file of the repository (the component's own file, else the nearest `package.xml` that pulls it in, else the SBOM) and carry the package URL as a logical location, the advisory aliases, and `not_affected` as level `note`. Frozen referee `score_sarif.py`: 5 of 5 scenarios pass, 0 schema errors (lane A judge-log line 59, at the v1.1 fix-round head, 19 Dec 2026).

The reusable workflow writes both SARIF files into the evidence artifact under `sarif/`. Uploading them to GitHub code scanning needs `security-events: write`, which a called workflow cannot give itself, so it lives in a second, opt-in workflow, `.github/workflows/cra-robot-code-scanning.yml`: call it after the main one with the same artifact name and it downloads the artifact and runs `github/codeql-action/upload-sarif` (pinned by commit). The main workflow still asks only for `contents: read`.

## Compare two releases (`diff`)

`cra-robot diff <old> <new>` compares two evidence bundles (folders with one SBOM `.cdx.json`, and the VEX, SROS2 and BSI files when present). Components are matched by package URL without the version (qualifiers kept), or by name when there is none, so a version bump shows as a change, not a removal plus an addition; when one SBOM holds two versions of the same package, those are matched with their versions. A vulnerability counts as the same across runs when its name or an alias matches (GHSA in one run, CVE in the next). Open vulnerabilities are those with VEX status `affected` or `under_investigation`. `--format markdown` starts with `# cra-robot diff: REGRESSION` or `# cra-robot diff: no regression`, so a CI log or pull request comment says it in one line. Exit 1 only with `--fail-on-regression` and a regression; exit 2 when a bundle cannot be read. Frozen referee `score_diff.py`: 12 of 12 frozen pairs and 2 of 2 generated pairs exact (lane A judge-log line 60, at the v1.1 fix-round head, 19 Dec 2026).

## Honesty rules in the output

- No invented versions, hashes or licences. A rosdep key with no resolver data, an unpinned pip requirement or a ROS package with no binary for the platform keeps an empty version and says why (`cra-robot:resolution`).
- Version ranges stay as `cra-robot:version-constraint`, never as a version.
- An unpinned pip requirement is merged into the repository's own lock pin only when exactly one locked version satisfies every declared constraint; the loose declarations stay as evidence.
- Hashes come from the registry index (Ubuntu and ROS apt `Packages`, PyPI, npm integrity) or are computed by downloading the file (`--hash-artifacts`). Git components (submodules, west modules, GitHub Actions, the product itself) get the SHA-512 of the host's source archive at the pinned ref (`--hash-git-archives`); movable tags are labelled as such.
- Licences come from the package's own metadata (package.xml, PyPI, npm, Debian `copyright` DEP-5 files, the LICENSE file at the pinned ref). An ambiguous name such as "BSD" is never turned into a guessed SPDX id: CycloneDX keeps it as a licence name (`{"name": "BSD"}`) and SPDX writes `NOASSERTION`. SPDX `licenseConcluded` stays `NOASSERTION` unless a licence text was actually classified.
- The licence of an Ubuntu package comes from the `Files: *` paragraph of its source package's copyright file, labelled with that source and marked as declared. Mixed-licence sources (ffmpeg, Qt and similar) carry other licences for some of their files, so they are less simple than one line suggests.
- The BSI fields executable, archive and structured are set by rule from each component's artifact form (`cra-robot:artifact-form`), not read from a file: a `.deb`, wheel, sdist, npm tarball, container image or a git host's source tarball is an archive; a source folder or git checkout is "no archive"; only container images are "executable". sbomqs credits any non-empty value, so these fields lift the score; without them TurtleBot4 scores 74.55% (judge-log line 196).
- Registry suppliers are named as distributors ("Python Package Index (distributor)"), not as authors.
- CI, documentation, test and tooling components are listed with CycloneDX scope `excluded`.
- VEX statuses start as `under_investigation`. `not_affected` is written only for components that are both `excluded` and used only by CI or docs.
- OSV keys Ubuntu and Debian advisories by source package (openssl), while the SBOM lists binary packages (libssl-dev), so a lookup by binary name finds almost nothing. `cra-robot vex` also asks the OSV API by the source name and version the SBOM records (batched, at most one request a second, cached) and attaches each hit to every binary built from that source, as `under_investigation`. ROS apt packages have no OSV ecosystem at all: the VEX report and the technical file count them as not checkable and say that an empty result for them is unknown, not clean.

## CI: reusable GitHub workflow

`.github/workflows/cra-robot.yml` is a reusable workflow (`workflow_call`). It installs cra-robot from the source you pin in `cra-robot-spec` (for example `git+https://github.com/hristo2612/cra-robot@<commit sha>`; cra-robot is not on PyPI, and the workflow never installs a package name it does not own), downloads syft, trivy and osv-scanner at pinned versions and checks their SHA-256 against the values recorded in the workflow, then runs `sbom`, `vex`, `audit-sros2` (when `sros2-path` is set) and `techfile`. The evidence folder is uploaded even when a step fails; a failing SROS2 audit fails the job only after the upload. Caller inputs reach the shell only through `env:`, and the four GitHub actions are pinned by commit SHA. `vex` and `audit-sros2` also write SARIF into `sarif/` in the evidence folder (see SARIF and GitHub code scanning above).

Verified locally, without `act`: act needs multi-gigabyte runner images, so `scripts/run_workflow_locally.py` executes the workflow file itself. Every `run:` step runs for real with GitHub's shell flags (`bash --noprofile --norc -eo pipefail`), with step `env:` blocks, `if:` (including `always()` and `!cancelled()`) and the workflow `env:` handled, and a `run:` script that interpolates `${{ inputs.* }}` is refused; the platform actions are stood in for and say so in the log (checkout copies the repository, setup-python makes a fresh venv, cache restores a local copy, upload-artifact copies the folder; for the code-scanning workflow, download-artifact copies a seeded folder and upload-sarif validates each SARIF file against the schema and writes what it would send to `code-scanning.json`, sending nothing).

Run on the fixture repository `tests/fixtures/sbom/demo_ws` plus an SROS2 keystore (19 Dec 2026, commit `6f36691`): all 11 steps ok, the scanner checksums verified, and the uploaded evidence scored by the frozen referees (judge-log lines 242 to 247): CycloneDX and SPDX schema 0 errors, BSI-v2 97.24% (required 96.49%), OpenVEX and CycloneDX VEX pass (16 statements), technical file 57 of 57 evidence links ok. With a broken keystore (a Dockerfile that sets `ROS_SECURITY_ENABLE=false`) the evidence is still uploaded and the last step fails on `SROS2-ENV-DISABLED`. With no `cra-robot-spec` the install step stops with an error that says what to set.

```sh
python3 scripts/run_workflow_locally.py --repo <fixture repo> --work <scratch dir> \
  --input cra-robot-spec=<path or pip spec> --input ros-distro=jazzy --input sros2-path=sros2
```

## Launch kit

- [launch/pitch.md](launch/pitch.md): the fixed-price EUR 1,500 readiness audit offer.
- [launch/secure-grant-kit/](launch/secure-grant-kit/): a proposal draft, an eligibility checklist and five work packages for the EU SECURE second open call (up to EUR 30,000 per grant at 50% co-financing, deadline 29 January 2027, secure4sme.eu), written for a ROS 2 robot maker using cra-robot.
- The grant kit passed the frozen referee's kit check with 0 problems (lane A judge-log line 63); the Wave 1 referees re-run on this version through `run_wave1.py`: lane A judge-log line 62 (at the v1.1 fix-round head, 19 Dec 2026).
- [launch/walkthrough.cast](launch/walkthrough.cast) (asciicast v2, play with `asciinema play`) and [launch/walkthrough.txt](launch/walkthrough.txt): the real commands on TurtleBot4, then the frozen referees.

## Regulations cited

- Regulation (EU) 2024/2847 (Cyber Resilience Act): https://eur-lex.europa.eu/eli/reg/2024/2847/oj. Annex I Part I (security requirements) and Part II (vulnerability handling; point (1) asks for an SBOM), Annex VII (technical documentation), Chapter IV (notified conformity assessment bodies, Articles 35 to 51, from 11 June 2026), Article 14 (reporting, from 11 September 2026), Article 71 (application dates; most obligations from 11 December 2027).
- Regulation (EU) 2023/1230 (Machinery Regulation): https://eur-lex.europa.eu/eli/reg/2023/1230/oj. Annex III point 1.1.9 (protection against corruption) and point 1.2.1 (safety and reliability of control systems), Annex IV (technical documentation), applies from 20 January 2027 (Article 54).
- BSI TR-03183-2 v2.0.0 (SBOM field list scored by sbomqs `--bsi-v2`).
- Every point number and date the technical file cites was checked on 19 December 2026 against the Publications Office copies of the Official Journal texts (CELEX 32024R2847, 32023R1230 and its corrigendum 32023R1230R(01)) by the blind audit; none was wrong. EUR-Lex itself refuses automated reads (HTTP 202) and was left alone.

## Tests

```sh
.venv/bin/pip install '.[test]' && .venv/bin/python -m pytest -q    # pytest and jsonschema
```

Unit tests (521) cover every SBOM collector and resolver on a fixture workspace (`tests/fixtures/sbom/demo_ws`, offline, with seeded caches and a local test server), the licence normaliser, VEX (including the OSV source-package lookup against a local test server and the frozen VEX referee on the output; a test guard refuses any network connection that is not to localhost), every SROS2 rule (own fixtures in `tests/fixtures/sros2_unit/`, the blind set in `tests/fixtures/sros2_blind/`, and a sha256-checked copy of the frozen suite in `tests/fixtures/sros2_frozen/`), the technical file, the dpkg reader (on an edge-case status file), SARIF output against the OASIS 2.1.0 schema, `diff`, the workflow files and the Dockerfile. The private keys under `tests/fixtures/` are throwaway keys made only for these tests.

## Licence

MIT, see [LICENSE](LICENSE). Some test fixtures are third-party material kept under their own terms: the OASIS SARIF 2.1.0 schema, and the public Debian and Ubuntu package metadata (names, versions, maintainers) inside the recorded SBOM fixtures.
