# CRA + Machinery Regulation readiness audit for ROS 2 robots

**Fixed price: EUR 1,500 (excl. VAT). Delivered in 5 working days. No code changes, read-only access.**

## Why now

- The EU Machinery Regulation, Regulation (EU) 2023/1230, applies from **20 January 2027** (Article 54). Its essential requirements now cover software and cybersecurity of machines: Annex III point 1.1.9 (protection against corruption) and point 1.2.1 (safety and reliability of control systems, including reasonably foreseeable malicious attempts by third parties). Annex IV lists the technical documentation you must hold.
- The Cyber Resilience Act, Regulation (EU) 2024/2847, adds cybersecurity requirements for every product with digital elements sold in the EU. Its rules on notified conformity assessment bodies (Chapter IV, Articles 35 to 51) apply from 11 June 2026, its reporting obligations (Article 14) from 11 September 2026, and the rest from 11 December 2027 (Article 71). Annex I sets the requirements, Annex VII the technical documentation, and Annex I Part II point (1) asks for a software bill of materials.
- A ROS 2 robot pulls in hundreds of packages that ordinary SBOM scanners do not see: on the TurtleBot4 and Nav2 sources, syft and trivy list only the CI actions (3 and 7 components). Their package.xml and rosdep graph is invisible to them.

## What you get

1. **SBOM** of your robot software in CycloneDX 1.6 and SPDX 2.3: ROS 2 packages and their rosdep keys resolved to the exact apt and pip packages, git submodules, Zephyr west modules, PX4 submodules, npm and pip lockfiles, CMake FetchContent, Docker base images and the DDS middleware your robot loads. Every entry carries the file and line it came from, and registry facts (version, licence, SHA-512 of the deployable file) only where a public source states them.
2. **Vulnerability triage (VEX)**: osv-scanner over that SBOM, plus a lookup of every Ubuntu package by its source package (the way the vulnerability database keys them), written as OpenVEX and CycloneDX VEX. Open items stay "under investigation" until someone has looked; nothing is marked safe without evidence. The report says how many components could be checked at all: ROS apt packages have no entry in the public vulnerability database, so for them an empty result means unknown, not clean, and we say so.
3. **SROS2 security audit**: a read-only check of your keystore, governance, permissions, certificates and launch/Docker settings (encryption, access control, expiring certificates, unsigned or mismatched policy files, security switched off or permissive at runtime).
4. **Draft technical file** (Markdown and HTML) mapped to CRA Annex I and Annex VII and Machinery Regulation Annex III 1.1.9 / 1.2.1 and Annex IV. Every claim links to a concrete file with its SHA-256; every missing piece is listed as a gap, never as compliance.
5. **A 60-minute call** to walk through the gaps, in order of what to fix first.

## Proof on public robots

We ran the tool on Nav2, TurtleBot4, PX4 and Zephyr at pinned commits and scored the output with independent, frozen referees (official CycloneDX/SPDX schemas, sbomqs BSI TR-03183-2 v2.0, component recall against syft, trivy and the SBOM generators PX4 and Zephyr ship themselves). The tool is open source under the MIT licence: https://github.com/hristo2612/cra-robot. The numbers are in the project [README](../README.md), the demo output in [launch/README.md](README.md), and the recorded walkthrough in [walkthrough.cast](walkthrough.cast) ([plain transcript](walkthrough.txt)).

## Funding you may be able to use

The EU-funded SECURE project's **Second Open Call** supports micro, small and medium-sized enterprises preparing for the CRA. Its page (https://secure4sme.eu/, read on 19 December 2026) states: opened 1 October 2026, application deadline **extended to 29 January 2027**, total budget EUR 11.5 million, funding **up to EUR 30,000 per grant** for micro, small and medium-sized enterprises, **50% co-financing**. Whether an external audit like this one is an eligible cost is set by the call documents, not by us: check the call rules before you rely on it. We can supply the quote and the deliverables in whatever form your application needs.

## What this is not

Not legal advice, not a notified-body conformity assessment, not a penetration test. It is the evidence pack and gap list your engineers and your conformity assessor will need anyway.

## Next step

Reply with the repository (public link, or read-only access) and the robot it ships in. We confirm scope within one working day.

---

### Short first message (for a company's generic contact address or contact form)

Subject: CRA and Machinery Regulation evidence for your ROS 2 robot (fixed EUR 1,500)

Hello,

From 20 January 2027 the EU Machinery Regulation covers the cybersecurity of machine control software, and the Cyber Resilience Act follows. Both expect a technical file; the Cyber Resilience Act also asks for a software bill of materials (Annex I Part II point (1)), which the Machinery Regulation does not. For ROS 2 robots the usual SBOM scanners miss almost everything: on the public TurtleBot4 and Nav2 code they find only the CI actions.

We run a fixed-price readiness audit (EUR 1,500, 5 working days, read-only): a full SBOM of your ROS 2 stack, vulnerability triage, an SROS2 security configuration check, and a draft technical file where every claim links to a file with its SHA-256 and every gap is named. SMEs may be able to co-finance it through the EU SECURE open call (deadline 29 January 2027, see secure4sme.eu).

The tool is open source, so you can try it on your own code first: https://github.com/hristo2612/cra-robot (demo output on Nav2, TurtleBot4, PX4 and Zephyr in launch/README.md). Would a short call next week be useful?

Kind regards,
[sender name, company, website]
