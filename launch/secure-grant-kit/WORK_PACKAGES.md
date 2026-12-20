# SECURE Second Open Call: work packages for a ROS 2 robot maker

A ready-made project plan that a robot company can adapt for its SECURE proposal. Each work package names the CRA or Machinery Regulation clause it serves, the `cra-robot` command that produces the evidence (https://github.com/hristo2612/cra-robot, MIT licence), and the result an evaluator can check. Call facts (grant up to EUR 30,000, 50% co-financing, deadline 29 January 2027) are from https://www.secure4sme.eu/, read on 19 December 2026. The days are an example for a small team; put in your own.

## WP1. Know what ships (inventory)

- **Clause:** CRA Annex I Part II (1): identify and document the components of the product, including a software bill of materials. The SBOM is also point (8) of the technical documentation in CRA Annex VII.
- **Work:** SBOM of the source workspace (`cra-robot sbom`), covering ROS 2 packages, Python and system dependencies, vendored code and pinned git submodules; SBOM of the image actually installed on the robot (`cra-robot sbom --from-dpkg`), read from the image's dpkg status file without starting it; agree a naming rule for components you build yourselves.
- **Result:** CycloneDX 1.6 and SPDX 2.3 files per release, every component with a version, a licence where known and a package URL.
- **Example effort:** 6 days.

## WP2. Handle vulnerabilities (vulnerability handling)

- **Clause:** CRA Annex I Part I (2)(a), no known exploitable vulnerabilities at release, and Annex I Part II (2) to (8): address and remediate vulnerabilities without delay, test regularly, share information, coordinated disclosure, distribute security updates.
- **Work:** check every SBOM component against OSV by package, by source package and by pinned git commit (`cra-robot vex`); record a decision per vulnerability in OpenVEX and CycloneDX VEX; publish findings as SARIF into GitHub code scanning; write and publish a coordinated vulnerability disclosure policy and a security contact.
- **Result:** a VEX document per release in which every open vulnerability has a status and a reason; counts of components that could not be checked, stated rather than hidden.
- **Example effort:** 10 days.

## WP3. Secure the robot's own traffic (secure configuration)

- **Clause:** CRA Annex I Part I (2)(b) secure by default configuration, (2)(d) protection from unauthorised access, (2)(e) and (2)(f) confidentiality and integrity of data; Machinery Regulation Annex III 1.1.9 protection against corruption and 1.2.1 safety and reliability of control systems.
- **Work:** switch on SROS2 with enforcement; write access-control policies per node; audit keystore, governance and permissions read-only (`cra-robot audit-sros2`) and fix every high finding; record why any remaining finding is accepted.
- **Result:** an SROS2 audit with no high findings, kept as SARIF and JSON in the technical file.
- **Example effort:** 12 days.

## WP4. Write the technical file (documentation)

- **Clause:** CRA Annex VII points (1) to (8), the risk assessment of CRA Article 13 and the support period; Machinery Regulation Annex IV technical documentation, with the cybersecurity parts of Annex III 1.1.9 and 1.2.1.
- **Work:** generate the draft (`cra-robot techfile`), in which every claim links to a file with its SHA-256 and every gap is named; write the parts no tool can, such as the intended purpose, the risk assessment and the support period; choose the conformity assessment route for your product category.
- **Result:** one technical file that serves both regulations, with the remaining GAP rows listed and owned.
- **Example effort:** 14 days.

## WP5. Keep it true release after release (monitoring)

- **Clause:** CRA Annex I Part II (3) regular tests and reviews, and the obligation to keep the technical file up to date over the support period.
- **Work:** run the evidence workflow in CI on every release; compare each release with the last (`cra-robot diff --fail-on-regression`), so a new vulnerability, a new SROS2 finding or a lower BSI SBOM score stops the release; keep each bundle with its digest.
- **Result:** a release gate and a dated history of evidence bundles.
- **Example effort:** 5 days.

## Timeline and budget

The call's Annex 1 caps a project at 180 calendar days, and six calendar months are 181 to 184 days, so plan 170 days at most: WP1 and WP3 in days 1 to 50, WP2 from day 30, WP4 in days 60 to 140, WP5 in days 140 to 170, with WP2 continuing as routine. Only costs incurred after the signature of the Sub-Grant Agreement are eligible (Annex 1), so the clock and the spending start on that day, not on the submission date. Use the call's Annex 1.2 cost rules and its Annex 1.3 budget sheet. With 47 example days and your own day rate, the total project cost follows; at 50% co-financing the grant is half of the eligible cost, capped at EUR 30,000. Whether an outside service counts as eligible is decided by the call's Annex 2, so check it before you plan one. Submit on the SECURE platform via secure4sme.eu before 29 January 2027.
