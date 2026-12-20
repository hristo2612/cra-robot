"""Requirement catalogue: point numbers and short paraphrases, never quotes.

Source check: EUR-Lex answers automated reads with HTTP 202 and an empty body
(its automated-client check), so it was left alone. On 19 December 2026 the
blind audit of this tool checked every point number and date below against
the Publications Office copies of the Official Journal texts: CELEX
32024R2847 (CRA), 32023R1230 (Machinery Regulation) and its corrigendum
32023R1230R(01). Wrong numbers: none.
  CRA 2024/2847: Annex I Part I (1), (2)(a)-(m); Annex I Part II (1)-(8);
  Annex VII (1)-(8); Articles 13, 13(2), 13(8), 14, 31, 71 and the dates in
  Article 71 (Article 14 from 11 September 2026; Chapter IV, Articles 35-51,
  from 11 June 2026; the rest from 11 December 2027). Entry into force on
  10 December 2024 is derived: the twentieth day after publication on
  20 November 2024 (Article 71(1)).
  Machinery Regulation 2023/1230: Article 10; Annex III 1.1.9 and 1.2.1;
  Annex IV; application from 20 January 2027 (Article 54, as corrected).
The technical file repeats this list in its "Source check" section.
"""

from __future__ import annotations

from dataclasses import dataclass

CRA = "Regulation (EU) 2024/2847 (Cyber Resilience Act)"
CRA_URL = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj"
MR = "Regulation (EU) 2023/1230 (Machinery Regulation)"
MR_URL = "https://eur-lex.europa.eu/eli/reg/2023/1230/oj"

CHECKED = [
    "CRA Annex I Part I points (1) and (2)(a) to (2)(m)",
    "CRA Annex I Part II points (1) to (8)",
    "CRA Annex VII points (1) to (8)",
    "CRA Articles 13 (including 13(2) and 13(8)), 14, 31 and 71, and the Article 71 dates",
    "Machinery Regulation Article 10, Annex III points 1.1.9 and 1.2.1, Annex IV, and the 20 January 2027 application date (Article 54, as corrected by the corrigendum)",
]
OJ_SOURCES = [
    ("CELEX 32024R2847 (CRA)", "https://publications.europa.eu/resource/celex/32024R2847"),
    ("CELEX 32023R1230 (Machinery Regulation)", "https://publications.europa.eu/resource/celex/32023R1230"),
    ("CELEX 32023R1230R(01) (its corrigendum)", "https://publications.europa.eu/resource/celex/32023R1230R(01)"),
]
SOURCE_NOTE = ("The point numbers and dates in this file were checked on 19 December 2026 against the Publications Office "
               "copies of the Official Journal texts (CELEX 32024R2847, 32023R1230 and its corrigendum 32023R1230R(01)); "
               "no wrong number was found. EUR-Lex itself refuses automated reads (HTTP 202, empty body) and was not used. "
               "Checked:")

CRA_DATES = [
    "Entry into force: 10 December 2024, the twentieth day after publication in the Official Journal on 20 November 2024 (Article 71(1)).",
    "Article 14 reporting obligations apply from 11 September 2026 (Article 71).",
    "Chapter IV (notification of conformity assessment bodies, Articles 35 to 51) applies from 11 June 2026 (Article 71).",
    "All other provisions apply from 11 December 2027 (Article 71).",
]
MR_DATES = ["Applies from 20 January 2027 (Article 54), with a few earlier provisions."]


@dataclass(frozen=True)
class Req:
    key: str
    group: str
    point: str
    text: str


REQS: list[Req] = [
    # CRA Annex I Part I
    Req("I-1", "cra-p1", "Annex I Part I (1)", "Designed, developed and produced to ensure an appropriate level of cybersecurity based on the risks."),
    Req("I-2a", "cra-p1", "Annex I Part I (2)(a)", "Made available on the market without known exploitable vulnerabilities."),
    Req("I-2b", "cra-p1", "Annex I Part I (2)(b)", "Secure by default configuration, with a way to reset the product to its original state."),
    Req("I-2c", "cra-p1", "Annex I Part I (2)(c)", "Vulnerabilities can be addressed through security updates, automatic where applicable, with a user opt-out."),
    Req("I-2d", "cra-p1", "Annex I Part I (2)(d)", "Protection from unauthorised access by appropriate control mechanisms (authentication, identity or access management), and reporting of possible unauthorised access."),
    Req("I-2e", "cra-p1", "Annex I Part I (2)(e)", "Confidentiality of stored, transmitted or otherwise processed data, for example by state-of-the-art encryption at rest and in transit."),
    Req("I-2f", "cra-p1", "Annex I Part I (2)(f)", "Integrity of stored, transmitted or processed data, commands, programs and configuration against unauthorised change, and reporting of corruption."),
    Req("I-2g", "cra-p1", "Annex I Part I (2)(g)", "Process only data that is adequate, relevant and limited to what is necessary (data minimisation)."),
    Req("I-2h", "cra-p1", "Annex I Part I (2)(h)", "Protect the availability of essential and basic functions, also after an incident, including resilience against denial-of-service attacks."),
    Req("I-2i", "cra-p1", "Annex I Part I (2)(i)", "Minimise the negative impact, by the product itself or by connected devices, on the availability of services provided by other devices or networks."),
    Req("I-2j", "cra-p1", "Annex I Part I (2)(j)", "Limit attack surfaces, including external interfaces."),
    Req("I-2k", "cra-p1", "Annex I Part I (2)(k)", "Reduce the impact of an incident using appropriate exploitation mitigation mechanisms and techniques."),
    Req("I-2l", "cra-p1", "Annex I Part I (2)(l)", "Record and monitor relevant internal activity to provide security-related information, with a user opt-out."),
    Req("I-2m", "cra-p1", "Annex I Part I (2)(m)", "Let users securely and easily remove all data and settings permanently, and transfer data securely where transfer is possible."),
    # CRA Annex I Part II
    Req("II-1", "cra-p2", "Annex I Part II (1)", "Identify and document vulnerabilities and components, including a software bill of materials in a commonly used machine-readable format covering at least the top-level dependencies."),
    Req("II-2", "cra-p2", "Annex I Part II (2)", "Address and remediate vulnerabilities without delay, including by security updates, separate from functionality updates where technically feasible."),
    Req("II-3", "cra-p2", "Annex I Part II (3)", "Apply effective and regular tests and reviews of the product's security."),
    Req("II-4", "cra-p2", "Annex I Part II (4)", "Once a security update is available, publicly disclose information about fixed vulnerabilities (description, affected product, impact, severity, remediation help)."),
    Req("II-5", "cra-p2", "Annex I Part II (5)", "Put in place and enforce a policy on coordinated vulnerability disclosure."),
    Req("II-6", "cra-p2", "Annex I Part II (6)", "Facilitate sharing of information about potential vulnerabilities, including a contact address for reporting them."),
    Req("II-7", "cra-p2", "Annex I Part II (7)", "Provide mechanisms to distribute updates securely, automatically where applicable for security updates."),
    Req("II-8", "cra-p2", "Annex I Part II (8)", "Disseminate available security updates without delay and free of charge (unless agreed otherwise for a tailor-made product), with advisory messages."),
    # CRA Annex VII
    Req("VII-1", "cra-a7", "Annex VII (1)", "General description: intended purpose, software versions relevant to the essential requirements, hardware photos or illustrations, user information and instructions (Annex II)."),
    Req("VII-2", "cra-a7", "Annex VII (2)", "Design, development, production and vulnerability handling: system architecture, the SBOM, the coordinated vulnerability disclosure policy, a reporting contact address, the secure update distribution solution, production and monitoring processes."),
    Req("VII-3", "cra-a7", "Annex VII (3)", "Assessment of the cybersecurity risks (Article 13), including how the Annex I Part I requirements apply."),
    Req("VII-4", "cra-a7", "Annex VII (4)", "Information taken into account to determine the support period (Article 13(8))."),
    Req("VII-5", "cra-a7", "Annex VII (5)", "Harmonised standards, common specifications or certification schemes applied, or a description of the solutions adopted instead."),
    Req("VII-6", "cra-a7", "Annex VII (6)", "Reports of the tests carried out to verify the product and its vulnerability handling against Annex I Parts I and II."),
    Req("VII-7", "cra-a7", "Annex VII (7)", "A copy of the EU declaration of conformity."),
    Req("VII-8", "cra-a7", "Annex VII (8)", "Where applicable, the SBOM, further to a reasoned request from a market surveillance authority."),
    # CRA articles
    Req("A13", "cra-art", "Article 13", "Manufacturer obligations: cybersecurity risk assessment, due diligence on third-party components, vulnerability handling for the support period, technical documentation and conformity assessment before placing on the market."),
    Req("A14", "cra-art", "Article 14", "Reporting obligations: notify actively exploited vulnerabilities and severe incidents through the single reporting platform (early warning within 24 hours, notification within 72 hours, final report later)."),
    Req("A31", "cra-art", "Article 31", "Technical documentation: drawn up before placing on the market, kept up to date during the support period, containing at least the Annex VII elements."),
    # Machinery Regulation
    Req("MR-A10", "mr", "Article 10", "Manufacturer obligations: meet the essential health and safety requirements, draw up the technical documentation (Annex IV), carry out conformity assessment, draw up the EU declaration of conformity and affix the CE marking."),
    Req("MR-1.1.9", "mr", "Annex III 1.1.9", "Protection against corruption: connected or remote devices must not lead to a hazardous situation; software and data critical for the requirements are protected against accidental or intentional corruption; interventions are evidenced; installed safety-relevant software is identified."),
    Req("MR-1.2.1", "mr", "Annex III 1.2.1", "Safety and reliability of control systems, including withstanding malicious attempts by third parties that lead to a hazardous situation."),
    Req("MR-IV", "mr", "Annex IV", "Technical documentation for machinery and related products (description, drawings, risk assessment, standards applied, test reports, instructions; where relevant, the declaration of incorporation of built-in partly completed machinery and copies of the EU declarations of conformity of products built into the machine)."),
]

GROUPS = [
    ("cra-p1", f"{CRA}: Annex I Part I, essential cybersecurity requirements"),
    ("cra-p2", f"{CRA}: Annex I Part II, vulnerability handling requirements"),
    ("cra-a7", f"{CRA}: Annex VII, technical documentation contents"),
    ("cra-art", f"{CRA}: manufacturer articles"),
    ("mr", f"{MR}"),
]
