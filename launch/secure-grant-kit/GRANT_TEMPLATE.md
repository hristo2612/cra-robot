# SECURE Second Open Call: proposal draft for a ROS 2 robot maker

A fill-in draft for a micro, small or medium-sized robot company that wants SECURE co-funding for its Cyber Resilience Act (CRA) work, with `cra-robot` doing the evidence part. cra-robot is open source under the MIT licence: https://github.com/hristo2612/cra-robot (release v1.1.1). Replace every text in angle brackets with your own facts. The official form is the call's own proposal template; this draft gives you the content to paste into it.

## The call, as published

Source: the SECURE project site, https://www.secure4sme.eu/ and its page "Second Open Call" (https://www.secure4sme.eu/cascade-funding/second-open-call), read on 19 December 2026.

- Project: SECURE, Strengthening EU SMEs Cyber Resilience, Grant Agreement No. 101190325, funded by the EU under the Digital Europe Programme (DIGITAL-ECCC-2024-DEPLOY-CYBER-06, topic STRENGTHENCRA).
- Second call: open 1 October 2026, application deadline extended to **29 January 2027**.
- Total budget of the call: EUR 11.5 million.
- Funding per grant: **up to EUR 30,000**.
- Co-financing: **50%**. You pay at least half of the project cost yourself.
- Who may apply: micro, small and medium-sized enterprises (MSMEs), owned and controlled in the EU or EEA, whose country's National Cybersecurity Coordination Centre (NCC) supports the call (call Annex 1; see ELIGIBILITY_CHECKLIST.md).
- Where to apply: create an account and submit on the SECURE platform linked from secure4sme.eu.
- Documents to download from the call page: call Annex 1 (Open Call Application Guidelines), Annex 1.1 (Proposal Template), Annex 1.2 (Proposal Budget Guidelines), Annex 1.3 (Proposal Budget Template), Annex 2 (CRA Scope and Eligible Activities, Services and Goods), Annex 3 (Ownership Control Declaration) and Annex 5 (Sub-Grant Agreement, sample).

The call's numbered annexes (Annex 1, 2, 3, 5) are SECURE documents. The Roman-numbered annexes below (Annex I, Annex VII, Annex IV) are annexes of the regulations. Keep the two apart in your text.

## 1. Applicant

- Company name, country, registration number: <...>
- Size (micro, small or medium) and the figures behind it: <...>
- What you sell: <robot or robot component, for example an autonomous mobile robot running ROS 2 Jazzy on Ubuntu 24.04>
- Who uses it and where it is sold in the EU: <...>
- Contact for this proposal (a role address such as info@ or office@): <...>

## 2. Excellence and relevance (evaluation criterion 1)

The call scores "quality, clarity, and credibility of the proposed action in relation to the objectives of the Cyber Resilience Act". Write in this order.

**The product and why the CRA applies.** Our <product> is a product with digital elements under Regulation (EU) 2024/2847: it runs software and connects to <networks, cloud, fleet manager>. It is also machinery under Regulation (EU) 2023/1230, so its control system must meet Annex III, sections 1.1.9 (protection against corruption) and 1.2.1 (safety and reliability of control systems).

**Where we stand today.** State the honest starting point, for example: no software bill of materials, no record of which known vulnerabilities affect the shipped image, SROS2 security not switched on, no technical file. A first `cra-robot` run on your own code gives the numbers for this paragraph: component count, unchecked components, open vulnerabilities, SROS2 findings and the list of GAP rows in the draft technical file.

**What the project changes.** One sentence per work package (see WORK_PACKAGES.md), each tied to a CRA clause: the essential requirements of CRA Annex I Part I and the vulnerability handling of Annex I Part II, the technical documentation of CRA Annex VII, and the machinery technical documentation of Machinery Regulation Annex IV.

## 3. Impact and clarity (evaluation criterion 2)

Name measurable results, each with today's number and the target:

- share of shipped components listed in the SBOM with version and licence: <today> to 100%;
- known vulnerabilities in the shipped image with a recorded VEX decision: <today> to 100%;
- SROS2 audit findings of high severity: <today> to 0;
- CRA Annex VII points with evidence in the technical file: <today> to 8 of 8;
- release builds that fail on a new vulnerability or a weaker security score: 0 to every release.

Say who benefits: your customers receive a declaration they can check, integrators receive an SBOM, and market surveillance receives a technical file whose every claim links to a file with its SHA-256.

## 4. Implementation (evaluation criterion 3)

Keep the whole plan within 180 calendar days (the Annex 1 maximum) and start the clock at the signature of the Sub-Grant Agreement, the first day costs count. Copy the work package table from WORK_PACKAGES.md, with names of the people who do each task and their days. Add the risks and how you handle them: key person absent, supplier SBOMs missing, robot hardware not available for the installed-image scan.

## 5. Budget

Use the call's Annex 1.2 and Annex 1.3 for the cost rules and the sheet. The arithmetic of a 50% rate: a project of EUR 60,000 total eligible cost can receive at most EUR 30,000, and a project of EUR 20,000 at most EUR 10,000. Whether an external service such as a fixed-price evidence audit counts as an eligible cost is set by the call's Annex 2, not by this draft.

## 6. Before you submit

Run ELIGIBILITY_CHECKLIST.md line by line, attach the Ownership Control Declaration, and submit on the SECURE platform before 29 January 2027.
