# SECURE Second Open Call: eligibility and readiness checklist

Tick each line before you spend time on the proposal. Every fact about the call comes from https://www.secure4sme.eu/ and its "Second Open Call" page, read on 19 December 2026. Where the published page does not settle a question, the line names the call document that does; read that document yourself, because this checklist does not replace it.

## A. The call itself

- [ ] The deadline is **29 January 2027**, extended from the original date. The call opened on 1 October 2026. Plan to submit at least a week early: the platform needs an account first.
- [ ] The grant is **up to EUR 30,000** per applicant and the co-financing is **50%**, so your own money must cover at least the other half of the project cost.
- [ ] You have downloaded every call document from the call page: Annex 1 (Open Call Application Guidelines), Annex 1.1 (Proposal Template), Annex 1.2 (Proposal Budget Guidelines), Annex 1.3 (Proposal Budget Template), Annex 2 (CRA Scope and Eligible Activities, Services and Goods), Annex 3 (Ownership Control Declaration) and Annex 5 (Sub-Grant Agreement, sample).
- [ ] You have read the version marked "Call 2_V2" of each document, the one listed on the page on 19 December 2026.

## B. Your company

- [ ] You are a micro, small or medium-sized enterprise. The call targets MSMEs; the size test and the country rules are in the call's Annex 1.
- [ ] You are established in a country the call's Annex 1 accepts. The SECURE project describes itself as support for MSMEs "across the European Union".
- [ ] Ownership and control sit in the EU or EEA. Annex 1 (Appendix A) asks that the applicant's Ultimate Beneficial Owner is a citizen of an eligible country and that the company is controlled from an EU Member State or an eligible EEA country. A subsidiary of a US, Chinese or Japanese group is likely to fail this test, whatever its own seat.
- [ ] You can sign the Ownership Control Declaration (call Annex 3) truthfully, with a qualified electronic signature, and attach the ownership chart Annex 1 asks for.
- [ ] Your country's National Cybersecurity Coordination Centre (NCC) supports the SECURE call. The NCC does the company eligibility check; Annex 1 warns that an applicant whose NCC does not support the call may fail that check, and recommends contacting the NCC before applying (list: cybersecurity-centre.europa.eu/nccs_en).
- [ ] You have not already received a SECURE grant, or Annex 1 allows a second one. Check this in Annex 1 before writing.
- [ ] You can pay your 50% share and wait for the grant payments on the schedule in the sample Sub-Grant Agreement (call Annex 5).
- [ ] Your plan fits in 180 calendar days, the maximum project length in Annex 1, and spends nothing before the Sub-Grant Agreement: only costs incurred after the signature of the Sub-Grant Agreement are eligible.

## C. Your product is in CRA scope

- [ ] Your robot or robot component is a product with digital elements under the Cyber Resilience Act, Regulation (EU) 2024/2847: it contains software and a data connection, direct or indirect, to a device or network.
- [ ] You know which CRA category it falls in. Most robots are default-category products; a few component types are listed as important products (CRA Annex III) or critical products (CRA Annex IV). Note your answer, because it decides the conformity route.
- [ ] Your planned work fits the scope in the call's Annex 2 (CRA Scope and Eligible Activities, Services and Goods). Map each work package to one Annex 2 activity.

## D. Machinery overlap

- [ ] If your product is machinery, Regulation (EU) 2023/1230 also applies from 20 January 2027. Its Annex III section 1.1.9 (protection against corruption) and section 1.2.1 (safety and reliability of control systems) cover the same software you are securing for the CRA.
- [ ] Your technical file plan covers both the CRA technical documentation (CRA Annex VII, points 1 to 8) and the machinery technical documentation (Machinery Regulation Annex IV), so one evidence set serves both.

## E. Your evidence starting point

Run `cra-robot` once on your own code before writing; the numbers go straight into the proposal. The tool is open source at https://github.com/hristo2612/cra-robot; install it with `pip install 'git+https://github.com/hristo2612/cra-robot@v1.1.1'` (Python 3.11 or later).

- [ ] SBOM: `cra-robot sbom <workspace>` for the source tree, and `cra-robot sbom --from-dpkg <image>/var/lib/dpkg/status` for what is installed on the robot. Note the component count and the components without a version or licence.
- [ ] Vulnerabilities: `cra-robot vex` on the SBOM. Note how many components could be checked at all, and how many open vulnerabilities there are. An empty answer for an unchecked component is unknown, not clean.
- [ ] Security configuration: `cra-robot audit-sros2` on your SROS2 keystore and policies, or a note that SROS2 is not yet switched on.
- [ ] Technical file: `cra-robot techfile` gives a draft in which each CRA Annex I requirement is EVIDENCE, PARTIAL or GAP. The GAP rows are your project.

## F. The proposal

- [ ] Each of the three evaluation criteria (excellence and relevance, impact and clarity, implementation) has its own section with numbers from part E.
- [ ] The budget uses the call's Annex 1.3 sheet and the cost rules of Annex 1.2.
- [ ] Everything is submitted on the SECURE platform via secure4sme.eu before 29 January 2027.
