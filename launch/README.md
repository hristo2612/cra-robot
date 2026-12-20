# Launch kit: demo output

Real output of `cra-robot` v1.1.1 on four public robot code bases at pinned commits, run on 19 December 2026, and the frozen independent referee verdicts on it. The project [README](../README.md) explains each number; [walkthrough.cast](walkthrough.cast) and [walkthrough.txt](walkthrough.txt) show the same commands live on TurtleBot4.

Kit contents: [pitch.md](pitch.md) (the EUR 1,500 audit offer), [secure-grant-kit/](secure-grant-kit/) (SECURE open call material), the walkthrough recording.

## secure-grant-kit/

For a robot maker applying to the EU SECURE second open call (secure4sme.eu: up to EUR 30,000 per grant, 50% co-financing, deadline 29 January 2027):

- [GRANT_TEMPLATE.md](secure-grant-kit/GRANT_TEMPLATE.md): proposal text by evaluation criterion.
- [ELIGIBILITY_CHECKLIST.md](secure-grant-kit/ELIGIBILITY_CHECKLIST.md): what to check before writing.
- [WORK_PACKAGES.md](secure-grant-kit/WORK_PACKAGES.md): five work packages mapped to CRA Annex I, Annex VII and Machinery Regulation Annex III 1.1.9 / 1.2.1 and Annex IV, each with the cra-robot command that produces the evidence.

The call facts come from the SECURE site as read on 19 December 2026. The call's own documents decide eligibility and costs, and the kit says so where it matters.

Deb versions in these SBOMs are what the apt index offered on the day of the run, not what is installed on a robot.

## Nav2 (ros-navigation/navigation2 at 098196f, ROS 2 Rolling)

`cra-robot sbom` summary:

```json
{
 "components": 416,
 "with_field": {
  "version": 401,
  "license": 328,
  "sha512": 352,
  "filename": 352,
  "supplier_url": 412,
  "purl": 412
 },
 "purl_types": {
  "nopurl": 4,
  "pkg:deb": 350,
  "pkg:docker": 3,
  "pkg:github": 53,
  "pkg:pypi": 6
 }
}
```

`cra-robot vex` summary (coverage: what could be checked against OSV at all):

```json
{
 "pairs": 254,
 "unique_vulnerabilities": 212,
 "status_counts": {
  "not_affected": 0,
  "under_investigation": 254
 },
 "unmatched_count": 0,
 "coverage": {
  "components": 416,
  "checkable": 199,
  "checked": 199,
  "not_checkable": 217,
  "checked_by": {
   "OSV by Ubuntu source package": 146,
   "OSV by git commit": 46,
   "osv-scanner, GitHub Actions": 7
  },
  "not_checkable_by_reason": {
   "ROS apt package (pkg:deb/ros): OSV has no ecosystem for packages.ros.org": 199,
   "no version (unpinned or unresolved)": 11,
   "no package URL (name not resolved)": 4,
   "container image reference: OSV has no ecosystem for images (scan the image itself)": 3
  },
  "ubuntu_by_source_package": {
   "binary_packages": 146,
   "source_packages": 98,
   "with_records": 20,
   "records": 212
  }
 }
}
```

`cra-robot techfile`:

```
cra-robot techfile: wrote wave1-out/navigation2/techfile/navigation2.techfile.md and wave1-out/navigation2/techfile/navigation2.techfile.html (21 evidence files; 2 EVIDENCE, 10 PARTIAL, 25 GAP)
```

Frozen referees:

| Check | Result |
|---|---|
| `schema navigation2.cdx.json` | errors: 0 result: PASS judge-log line: 207 |
| `schema navigation2.spdx.json` | errors: 0 result: PASS judge-log line: 208 |
| `bsi navigation2.cdx.json` | score_pct: 94.62 required_elements_pct: 93.30 result: PASS judge-log line: 209 |
| `recall navigation2 navigation2.cdx.json` | total: 7 missed_pct: 0.00 result: PASS judge-log line: 210 |
| `recall navigation2 navigation2.spdx.json` | total: 7 missed_pct: 0.00 result: PASS judge-log line: 211 |
| `vex navigation2.openvex.json navigation2.cdx.json` | statements: 254 bad_statements: 0 result: PASS judge-log line: 212 |
| `vex navigation2.vex.cdx.json navigation2.cdx.json` | statements: 254 bad_statements: 0 result: PASS judge-log line: 213 |
| `links navigation2.techfile.md` | ok: 55 ok_pct: 100.00 result: PASS judge-log line: 214 |

## TurtleBot4 (turtlebot/turtlebot4 at 7fd29fb, ROS 2 Jazzy)

`cra-robot sbom` summary:

```json
{
 "components": 418,
 "with_field": {
  "version": 416,
  "license": 339,
  "sha512": 412,
  "filename": 412,
  "supplier_url": 416,
  "purl": 416
 },
 "purl_types": {
  "nopurl": 2,
  "pkg:deb": 409,
  "pkg:github": 7
 }
}
```

`cra-robot vex` summary (coverage: what could be checked against OSV at all):

```json
{
 "pairs": 220,
 "unique_vulnerabilities": 189,
 "status_counts": {
  "not_affected": 0,
  "under_investigation": 220
 },
 "unmatched_count": 0,
 "coverage": {
  "components": 418,
  "checkable": 143,
  "checked": 143,
  "not_checkable": 275,
  "checked_by": {
   "OSV by Ubuntu source package": 136,
   "OSV by git commit": 4,
   "osv-scanner, GitHub Actions": 3
  },
  "not_checkable_by_reason": {
   "ROS apt package (pkg:deb/ros): OSV has no ecosystem for packages.ros.org": 273,
   "no package URL (name not resolved)": 2
  },
  "ubuntu_by_source_package": {
   "binary_packages": 136,
   "source_packages": 94,
   "with_records": 19,
   "records": 188
  }
 }
}
```

`cra-robot techfile`:

```
cra-robot techfile: wrote wave1-out/turtlebot4/techfile/turtlebot4.techfile.md and wave1-out/turtlebot4/techfile/turtlebot4.techfile.html (13 evidence files; 2 EVIDENCE, 10 PARTIAL, 25 GAP)
```

Frozen referees:

| Check | Result |
|---|---|
| `schema turtlebot4.cdx.json` | errors: 0 result: PASS judge-log line: 199 |
| `schema turtlebot4.spdx.json` | errors: 0 result: PASS judge-log line: 200 |
| `bsi turtlebot4.cdx.json` | score_pct: 98.10 required_elements_pct: 97.59 result: PASS judge-log line: 201 |
| `recall turtlebot4 turtlebot4.cdx.json` | total: 3 missed_pct: 0.00 result: PASS judge-log line: 202 |
| `recall turtlebot4 turtlebot4.spdx.json` | total: 3 missed_pct: 0.00 result: PASS judge-log line: 203 |
| `vex turtlebot4.openvex.json turtlebot4.cdx.json` | statements: 220 bad_statements: 0 result: PASS judge-log line: 204 |
| `vex turtlebot4.vex.cdx.json turtlebot4.cdx.json` | statements: 220 bad_statements: 0 result: PASS judge-log line: 205 |
| `links turtlebot4.techfile.md` | ok: 43 ok_pct: 100.00 result: PASS judge-log line: 206 |

## PX4-Autopilot (at 597f590)

`cra-robot sbom` summary:

```json
{
 "components": 458,
 "with_field": {
  "version": 426,
  "license": 410,
  "sha512": 418,
  "filename": 418,
  "supplier_url": 453,
  "purl": 456
 },
 "purl_types": {
  "nopurl": 2,
  "pkg:deb": 68,
  "pkg:docker": 3,
  "pkg:github": 71,
  "pkg:gitlab": 3,
  "pkg:npm": 274,
  "pkg:pypi": 37
 }
}
```

`cra-robot vex` summary (coverage: what could be checked against OSV at all):

```json
{
 "pairs": 26,
 "unique_vulnerabilities": 25,
 "status_counts": {
  "not_affected": 15,
  "under_investigation": 11
 },
 "unmatched_count": 0,
 "coverage": {
  "components": 458,
  "checkable": 368,
  "checked": 368,
  "not_checkable": 90,
  "checked_by": {
   "osv-scanner, npm": 274,
   "OSV by git commit": 40,
   "osv-scanner, GitHub Actions": 34,
   "OSV by Ubuntu source package": 12,
   "osv-scanner, PyPI": 8
  },
  "not_checkable_by_reason": {
   "ROS apt package (pkg:deb/ros): OSV has no ecosystem for packages.ros.org": 56,
   "no version (unpinned or unresolved)": 30,
   "no package URL (name not resolved)": 2,
   "container image reference: OSV has no ecosystem for images (scan the image itself)": 2
  },
  "ubuntu_by_source_package": {
   "binary_packages": 12,
   "source_packages": 11,
   "with_records": 3,
   "records": 7
  }
 }
}
```

`cra-robot techfile`:

```
cra-robot techfile: wrote wave1-out/PX4-Autopilot/techfile/PX4-Autopilot.techfile.md and wave1-out/PX4-Autopilot/techfile/PX4-Autopilot.techfile.html (56 evidence files; 4 EVIDENCE, 11 PARTIAL, 22 GAP)
```

Frozen referees:

| Check | Result |
|---|---|
| `schema PX4-Autopilot.cdx.json` | errors: 0 result: PASS judge-log line: 215 |
| `schema PX4-Autopilot.spdx.json` | errors: 0 result: PASS judge-log line: 216 |
| `bsi PX4-Autopilot.cdx.json` | score_pct: 95.56 required_elements_pct: 94.30 result: PASS judge-log line: 217 |
| `recall PX4-Autopilot PX4-Autopilot.cdx.json` | total: 364 missed_pct: 0.00 result: PASS judge-log line: 218 |
| `recall PX4-Autopilot PX4-Autopilot.spdx.json` | total: 364 missed_pct: 0.00 result: PASS judge-log line: 219 |
| `vex PX4-Autopilot.openvex.json PX4-Autopilot.cdx.json` | statements: 26 bad_statements: 0 result: PASS judge-log line: 220 |
| `vex PX4-Autopilot.vex.cdx.json PX4-Autopilot.cdx.json` | statements: 26 bad_statements: 0 result: PASS judge-log line: 221 |
| `links PX4-Autopilot.techfile.md` | ok: 100 ok_pct: 100.00 result: PASS judge-log line: 222 |

## Zephyr (at 1fc23b8)

`cra-robot sbom` summary:

```json
{
 "components": 494,
 "with_field": {
  "version": 473,
  "license": 386,
  "sha512": 469,
  "filename": 469,
  "supplier_url": 471,
  "purl": 494
 },
 "purl_types": {
  "pkg:docker": 1,
  "pkg:github": 128,
  "pkg:npm": 124,
  "pkg:pypi": 241
 }
}
```

`cra-robot vex` summary (coverage: what could be checked against OSV at all):

```json
{
 "pairs": 5,
 "unique_vulnerabilities": 5,
 "status_counts": {
  "not_affected": 4,
  "under_investigation": 1
 },
 "unmatched_count": 0,
 "coverage": {
  "components": 494,
  "checkable": 472,
  "checked": 472,
  "not_checkable": 22,
  "checked_by": {
   "osv-scanner, PyPI": 220,
   "osv-scanner, npm": 124,
   "OSV by git commit": 80,
   "osv-scanner, GitHub Actions": 48
  },
  "not_checkable_by_reason": {
   "no version (unpinned or unresolved)": 21,
   "container image reference: OSV has no ecosystem for images (scan the image itself)": 1
  },
  "ubuntu_by_source_package": {
   "binary_packages": 0,
   "source_packages": 0,
   "with_records": 0,
   "records": 0
  }
 }
}
```

`cra-robot techfile`:

```
cra-robot techfile: wrote wave1-out/zephyr/techfile/zephyr.techfile.md and wave1-out/zephyr/techfile/zephyr.techfile.html (75 evidence files; 4 EVIDENCE, 13 PARTIAL, 20 GAP)
```

Frozen referees:

| Check | Result |
|---|---|
| `schema zephyr.cdx.json` | errors: 0 result: PASS judge-log line: 223 |
| `schema zephyr.spdx.json` | errors: 0 result: PASS judge-log line: 224 |
| `bsi zephyr.cdx.json` | score_pct: 95.61 required_elements_pct: 94.47 result: PASS judge-log line: 225 |
| `recall zephyr zephyr.cdx.json` | total: 359 missed_pct: 0.00 result: PASS judge-log line: 226 |
| `recall zephyr zephyr.spdx.json` | total: 359 missed_pct: 0.00 result: PASS judge-log line: 227 |
| `vex zephyr.openvex.json zephyr.cdx.json` | statements: 5 bad_statements: 0 result: PASS judge-log line: 228 |
| `vex zephyr.vex.cdx.json zephyr.cdx.json` | statements: 5 bad_statements: 0 result: PASS judge-log line: 229 |
| `links zephyr.techfile.md` | ok: 130 ok_pct: 100.00 result: PASS judge-log line: 230 |

## SROS2 auditor on the 30 frozen cases

| Check | Result |
|---|---|
| `sros2` | case_precision: 1.0000 (15/15) case_recall: 1.0000 (15/15) finding_precision: 1.0000 (18/18) finding_recall: 1.0000 (18/18) result: PASS judge-log line: 231 |

The BSI score is shown for the CycloneDX files only: the scorer cannot credit three required fields in SPDX 2.x, so SPDX tops out at about 75 to 77% (see the project README), and the Wave 2 run scores CycloneDX alone.
